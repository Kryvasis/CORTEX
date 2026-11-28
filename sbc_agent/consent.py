"""Expiring, signed SBC consent scope (cortex.sbc-consent.v1)."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import config
from .errors import ConsentError
from .keys import (
    Ed25519PrivateKey,
    load_private_key,
    public_key_id,
    sign_canonical,
    verify_canonical,
)
from .util import (
    canonical_json,
    iso_z,
    parse_iso_z,
    sha256_bytes,
    utc_now,
    valid_device_id,
    valid_metadata,
)


def _key_or_path(private_key: Any) -> Ed25519PrivateKey:
    if isinstance(private_key, Ed25519PrivateKey):
        return private_key
    return load_private_key(Path(private_key))


def load_allowed_roots(roots_file: Path | str | None = None) -> list[Path]:
    """Read and canonicalize the SBC-side root allowlist."""
    path = Path(roots_file) if roots_file is not None else config.DEFAULT_ROOTS_FILE
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConsentError("SBC root allowlist is missing or invalid") from exc

    entries = parsed.get("roots") if isinstance(parsed, dict) else parsed
    if not isinstance(entries, list) or not entries:
        raise ConsentError("SBC root allowlist must contain at least one root")

    roots: list[Path] = []
    for raw in entries:
        if not isinstance(raw, str) or not raw.strip():
            raise ConsentError("SBC root allowlist contains an invalid path")
        candidate = Path(raw).expanduser().resolve(strict=True)
        if not candidate.is_dir():
            raise ConsentError("SBC root allowlist entry is not a directory")
        roots.append(candidate)
    return roots


def canonicalize_local_root(root: Path | str, roots_file: Path | str | None = None) -> str:
    """Resolve a candidate root and require containment in the SBC allowlist."""
    try:
        candidate = Path(root).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ConsentError("local root does not exist or cannot be resolved") from exc
    if not candidate.is_dir():
        raise ConsentError("local root is not a directory")

    for allowed in load_allowed_roots(roots_file):
        if candidate == allowed or candidate.is_relative_to(allowed):
            return str(candidate)
    raise ConsentError("local root is outside the SBC allowlist")


def validate_github_repo_url(url: Any) -> str:
    """Accept only a canonical HTTPS github.com owner/repo URL."""
    if not isinstance(url, str):
        raise ConsentError("GitHub repo URL must be a string")
    match = config.GITHUB_REPO_RE.match(url.strip())
    if not match:
        raise ConsentError("GitHub repo URL must be https://github.com/<owner>/<repo>")
    owner, repo = match.group(1), match.group(2)
    if owner in {".", ".."} or repo in {".", ".."}:
        raise ConsentError("GitHub repo URL contains an invalid path segment")
    return f"https://github.com/{owner}/{repo}.git"


def validate_repo_subdir(subdir: Any) -> str | None:
    if subdir is None or subdir == "":
        return None
    if not isinstance(subdir, str) or "\\" in subdir or "\x00" in subdir:
        raise ConsentError("GitHub subdirectory must be a relative path")
    candidate = Path(subdir)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ConsentError("GitHub subdirectory must stay inside the clone")
    return candidate.as_posix()


def create_consent(
    *,
    source_type: str,
    private_key: Any,
    roots_file: Path | str | None = None,
    local_root: Path | str | None = None,
    repo_url: str | None = None,
    repo_subdir: str | None = None,
    resolved_commit: str | None = None,
    device_id: str = "sbc-edge-01",
    method: str = "physical_button",
    approved_by: str = "local-operator",
    max_files: int = config.MAX_FILES,
    max_bytes: int = config.MAX_SCAN_BYTES,
    now: datetime | None = None,
) -> dict:
    """Create and sign a non-renewable 300-second consent scope."""
    if source_type not in {"local", "github"}:
        raise ConsentError("source_type must be local or github")
    if method not in {"physical_button", "ui_confirmation"}:
        raise ConsentError("unsupported consent method")
    if not valid_device_id(device_id):
        raise ConsentError("device_id must be short injection-safe text")
    if not isinstance(approved_by, str) or not approved_by.strip() or not valid_metadata(approved_by):
        raise ConsentError("approved_by must be short injection-safe text")
    if not isinstance(max_files, int) or not (1 <= max_files <= config.MAX_FILES):
        raise ConsentError("max_files exceeds the SBC scan cap")
    if not isinstance(max_bytes, int) or not (1 <= max_bytes <= config.MAX_SCAN_BYTES):
        raise ConsentError("max_bytes exceeds the SBC scan cap")

    canonical_root = None
    canonical_repo = None
    canonical_subdir = None
    canonical_commit = None
    if source_type == "local":
        if local_root is None:
            raise ConsentError("local consent requires local_root")
        canonical_root = canonicalize_local_root(local_root, roots_file)
        if repo_url or repo_subdir or resolved_commit:
            raise ConsentError("local consent cannot carry GitHub scope")
    else:
        if repo_url is None:
            raise ConsentError("github consent requires repo_url")
        canonical_repo = validate_github_repo_url(repo_url)
        canonical_subdir = validate_repo_subdir(repo_subdir)
        if not isinstance(resolved_commit, str) or not config.COMMIT_RE.fullmatch(resolved_commit):
            raise ConsentError("github consent requires a resolved 40-hex commit")
        canonical_commit = resolved_commit.lower()
        if local_root is not None:
            raise ConsentError("github consent cannot carry a local root")

    issued = (now or utc_now()).replace(microsecond=0)
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    expires = issued + timedelta(seconds=config.CONSENT_TTL_SECONDS)
    key = _key_or_path(private_key)

    consent = {
        "schema": config.CONSENT_SCHEMA,
        "consent_id": "con_" + secrets.token_hex(16),
        "device_id": device_id,
        "created_at": iso_z(issued),
        "expires_at": iso_z(expires),
        "method": method,
        "approved_by": approved_by.strip(),
        "scope": {
            "source_type": source_type,
            "local_root": canonical_root,
            "repo_url": canonical_repo,
            "repo_subdir": canonical_subdir,
            "resolved_commit": canonical_commit,
            "max_files": max_files,
            "max_bytes": max_bytes,
        },
        "public_key_id": public_key_id(key),
    }
    consent["signature"] = sign_canonical(key, consent)
    return consent


def consent_is_expired(consent: dict, now: datetime | None = None) -> bool:
    try:
        expires = parse_iso_z(consent["expires_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ConsentError("consent expiry is invalid") from exc
    current = (now or utc_now()).replace(microsecond=0)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current > expires


def consent_fingerprint(consent: dict) -> str:
    unsigned = dict(consent)
    unsigned.pop("signature", None)
    return sha256_bytes(canonical_json(unsigned))[:12]


def validate_consent(
    consent: Any,
    public_key: str | None = None,
    *,
    now: datetime | None = None,
    roots_file: Path | str | None = None,
    verify_signature: bool = True,
    verify_scope_paths: bool = True,
) -> dict:
    """Validate structure, expiry, scope and signature; returns the consent.

    Host-side verifiers pass ``verify_scope_paths=False`` because the SBC-side
    root allowlist does not exist on the Cortex host; structure is still checked.
    """
    if not isinstance(consent, dict):
        raise ConsentError("consent must be an object")
    if consent.get("schema") != config.CONSENT_SCHEMA:
        raise ConsentError("unsupported consent schema")
    if not isinstance(consent.get("consent_id"), str) or not consent["consent_id"].startswith("con_"):
        raise ConsentError("consent_id is invalid")
    if consent.get("method") not in {"physical_button", "ui_confirmation"}:
        raise ConsentError("unsupported consent method")
    if not valid_metadata(consent.get("approved_by")) or not str(consent.get("approved_by", "")).strip():
        raise ConsentError("approved_by is invalid")
    if not valid_device_id(consent.get("device_id")):
        raise ConsentError("consent device_id is invalid")
    try:
        created = parse_iso_z(consent["created_at"])
        expires = parse_iso_z(consent["expires_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ConsentError("consent timestamps are invalid") from exc
    if expires <= created or expires - created > timedelta(seconds=config.CONSENT_TTL_SECONDS):
        raise ConsentError("consent TTL must not exceed 300 seconds")
    if consent_is_expired(consent, now):
        raise ConsentError("consent has expired")

    scope = consent.get("scope")
    if not isinstance(scope, dict):
        raise ConsentError("consent scope is invalid")
    source_type = scope.get("source_type")
    if source_type not in {"local", "github"}:
        raise ConsentError("consent source_type is invalid")
    if not isinstance(scope.get("max_files"), int) or not (1 <= scope["max_files"] <= config.MAX_FILES):
        raise ConsentError("consent max_files is invalid")
    if not isinstance(scope.get("max_bytes"), int) or not (1 <= scope["max_bytes"] <= config.MAX_SCAN_BYTES):
        raise ConsentError("consent max_bytes is invalid")

    if source_type == "local":
        local_root = scope.get("local_root")
        if not isinstance(local_root, str) or not local_root.strip() or "\x00" in local_root or "\n" in local_root or "\r" in local_root:
            raise ConsentError("consent local_root is invalid")
        if verify_scope_paths:
            try:
                canonicalize_local_root(local_root, roots_file)
            except ConsentError as exc:
                raise ConsentError("consent local_root is outside the SBC allowlist") from exc
        else:
            candidate = Path(local_root)
            if not candidate.is_absolute() or ".." in candidate.parts:
                raise ConsentError("consent local_root is not canonical")
        if scope.get("repo_url") or scope.get("repo_subdir") or scope.get("resolved_commit"):
            raise ConsentError("local consent carries GitHub scope")
    else:
        try:
            validate_github_repo_url(scope.get("repo_url"))
        except ConsentError as exc:
            raise ConsentError("consent repo_url is invalid") from exc
        validate_repo_subdir(scope.get("repo_subdir"))
        if not isinstance(scope.get("resolved_commit"), str) or not config.COMMIT_RE.fullmatch(scope["resolved_commit"]):
            raise ConsentError("consent resolved_commit is invalid")
        if scope.get("local_root"):
            raise ConsentError("github consent carries a local root")

    if not isinstance(consent.get("public_key_id"), str) or len(consent["public_key_id"]) != 16:
        raise ConsentError("public_key_id is invalid")
    if verify_signature:
        if not public_key:
            raise ConsentError("consent signature cannot be verified without a public key")
        unsigned = dict(consent)
        signature = unsigned.pop("signature", None)
        if not isinstance(signature, str) or not verify_canonical(public_key, unsigned, signature):
            raise ConsentError("consent signature is invalid")
    return consent
