"""Volatile SBC scan state machine.

Nothing here persists a global permission. Each scan carries its own signed
consent; revoke only stops future transfer and never deletes recorded evidence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import consent as consent_module
from .bundle import build_bundle
from .candidates import build_candidate_manifest
from .consent import validate_github_repo_url, validate_repo_subdir
from .errors import BundleError, ConsentError, SbcAgentError
from .github_adapter import GitTransport, scan_github_repo
from .local_adapter import scan_local_root

_STATES = {
    "IDLE", "CONSENT_PENDING", "SCANNING", "CANDIDATES_READY",
    "AWAITING_SELECTION", "TRANSFERRING", "INGESTING", "GRAPH_BUILDING",
    "COMPLETE", "PARTIAL", "CANCELLED", "ERROR", "EXPIRED",
}


class ScanSession:
    def __init__(
        self,
        private_key_path: Path | str,
        roots_file: Path | str | None = None,
        *,
        git_transport: GitTransport | None = None,
    ):
        self.private_key_path = Path(private_key_path)
        self.roots_file = roots_file
        self._git_transport = git_transport
        self.state = "IDLE"
        self.consent: dict | None = None
        self.records: list[dict] = []
        self.candidate_manifest: dict | None = None
        self.selected_file_ids: list[str] = []

    def status(self) -> dict:
        manifest = self.candidate_manifest or {}
        return {
            "state": self.state,
            "consent_id": (self.consent or {}).get("consent_id"),
            "expires_at": (self.consent or {}).get("expires_at"),
            "scan_id": manifest.get("scan_id"),
            "counts": manifest.get("counts"),
        }

    def _reset_scan(self) -> None:
        self.records = []
        self.candidate_manifest = None
        self.selected_file_ids = []

    def create_consent(self, **kwargs: Any) -> dict:
        kwargs.setdefault("private_key", self.private_key_path)
        kwargs.setdefault("roots_file", self.roots_file)
        self.consent = consent_module.create_consent(**kwargs)
        self._reset_scan()
        self.state = "CONSENT_PENDING"
        return self.consent

    def _require_consent(self) -> dict:
        if not self.consent:
            raise ConsentError("no consent has been granted for this scan")
        if consent_module.consent_is_expired(self.consent):
            self.state = "EXPIRED"
            raise ConsentError("consent has expired")
        return self.consent

    def scan_local(self, root: Path | str, known_hashes: set[str] | None = None) -> dict:
        consent = self._require_consent()
        if consent["scope"]["source_type"] != "local":
            raise ConsentError("consent does not authorize a local root")
        self.state = "SCANNING"
        try:
            self.records = scan_local_root(
                root,
                roots_file=self.roots_file,
                consent=consent,
                known_hashes=known_hashes,
            )
            self.candidate_manifest = build_candidate_manifest(consent, self.records)
        except Exception:
            self._reset_scan()
            self.state = "ERROR"
            raise
        self.state = "CANDIDATES_READY"
        return self.candidate_manifest

    def scan_github(
        self,
        repo_url: str,
        repo_subdir: str | None = None,
        *,
        known_hashes: set[str] | None = None,
        credential: str | None = None,
    ) -> dict:
        """Scan one signed, commit-pinned GitHub scope; never store credentials."""
        consent = self._require_consent()
        if consent["scope"]["source_type"] != "github":
            raise ConsentError("consent does not authorize a GitHub repository")
        try:
            if validate_github_repo_url(repo_url) != consent["scope"].get("repo_url"):
                raise ConsentError("repo_url does not match the signed consent")
            if validate_repo_subdir(repo_subdir) != consent["scope"].get("repo_subdir"):
                raise ConsentError("repo_subdir does not match the signed consent")
        except ConsentError:
            self.state = "ERROR"
            raise

        self.state = "SCANNING"
        try:
            self.records = scan_github_repo(
                consent,
                known_hashes=known_hashes,
                credential=credential,
                transport=self._git_transport,
            )
            self.candidate_manifest = build_candidate_manifest(consent, self.records)
        except Exception:
            self._reset_scan()
            self.state = "ERROR"
            raise
        self.state = "CANDIDATES_READY"
        return self.candidate_manifest

    def select(self, selected_file_ids: list[str]) -> dict:
        self._require_consent()
        if not self.candidate_manifest:
            raise BundleError("no candidate manifest is available")
        if not isinstance(selected_file_ids, list) or not selected_file_ids:
            raise BundleError("selection must name at least one file")
        candidates = {row["file_id"]: row for row in self.candidate_manifest["files"]}
        for file_id in selected_file_ids:
            if file_id not in candidates:
                raise BundleError("unknown selected file_id")
            if candidates[file_id]["classification"] == "blocked":
                raise BundleError("blocked file cannot be selected")
        self.selected_file_ids = list(selected_file_ids)
        self.state = "AWAITING_SELECTION"
        return {"selected_file_ids": self.selected_file_ids}

    def build_bundle(self, *, session_name: str, session_target: str,
                     metadata: dict[str, dict] | None = None) -> dict:
        consent = self._require_consent()
        if not self.candidate_manifest:
            raise BundleError("no candidate manifest is available")
        result = build_bundle(
            consent=consent,
            candidate_manifest=self.candidate_manifest,
            selected_file_ids=self.selected_file_ids,
            records=self.records,
            session_name=session_name,
            session_target=session_target,
            private_key=self.private_key_path,
            metadata=metadata,
        )
        self.state = "TRANSFERRING"
        return result

    def revoke(self) -> dict:
        if self.state not in {"COMPLETE", "PARTIAL"}:
            self.state = "IDLE"
        self.consent = None
        self.records = []
        self.candidate_manifest = None
        self.selected_file_ids = []
        return {"revoked": True, "state": self.state}

    def cancel(self) -> dict:
        if self.state in {"TRANSFERRING", "INGESTING", "GRAPH_BUILDING", "COMPLETE", "PARTIAL"}:
            raise SbcAgentError("cannot cancel after transfer has begun")
        self.state = "CANCELLED"
        return {"cancelled": True}

    def mark(self, state: str) -> dict:
        if state not in _STATES:
            raise SbcAgentError("unknown SBC scan state")
        self.state = state
        return {"state": state}
