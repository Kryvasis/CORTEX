"""Redacted candidate manifests published by the SBC agent."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any

from . import config, __version__
from .consent import consent_is_expired
from .errors import ConsentError, BundleError

_NON_DEVICE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def suggest_device_id(relative_path: str, used: set[str]) -> str:
    """Derive a stable, injection-safe device ID from a relative path."""
    stem = Path(relative_path).stem
    base = _NON_DEVICE_CHARS.sub("-", stem).strip("-._").lower()
    if not base or not config.DEVICE_ID_RE.match(base):
        base = "SBC-file"
    candidate = base[:128]
    if not candidate:
        candidate = "SBC-file"
    suffix = 1
    while candidate in used:
        suffix += 1
        tail = f"-{suffix}"
        candidate = base[: 128 - len(tail)] + tail
    used.add(candidate)
    return candidate


def build_candidate_manifest(
    consent: dict,
    records: list[dict],
    *,
    scan_id: str | None = None,
    now: Any = None,
) -> dict:
    """Build the small, redacted candidate manifest shown in the workspace."""
    if consent_is_expired(consent, now):
        raise ConsentError("consent expired before candidates were ready")
    scope = consent.get("scope") or {}
    counts = {"total": len(records), "blocked": 0, "flagged": 0, "review": 0, "clean": 0}
    used_ids: set[str] = set()
    files: list[dict] = []

    for record in records:
        classification = record.get("classification")
        if classification not in counts:
            raise BundleError("candidate record has an invalid classification")
        counts[classification] += 1
        files.append({
            "file_id": record["file_id"],
            "relative_path": record["relative_path"],
            "sha256": record.get("sha256"),
            "bytes": record["bytes"],
            "vendor_hint": record["vendor_hint"],
            "classification": classification,
            "flags": record["flags"],
            "suggested_device_id": suggest_device_id(record["relative_path"], used_ids),
            "default_selected": classification in {"flagged", "review"},
        })

    return {
        "schema": config.CANDIDATES_SCHEMA,
        "agent_version": __version__,
        "scan_id": scan_id or "scan_" + secrets.token_hex(8),
        "consent_id": consent["consent_id"],
        "source": {
            "source_type": scope.get("source_type"),
            "local_root": scope.get("local_root"),
            "repo_url": scope.get("repo_url"),
            "repo_subdir": scope.get("repo_subdir"),
            "resolved_commit": scope.get("resolved_commit"),
        },
        "counts": counts,
        "files": files,
        "expires_at": consent["expires_at"],
    }


def candidate_index(manifest: dict) -> dict[str, dict]:
    return {row["file_id"]: row for row in manifest.get("files", [])}
