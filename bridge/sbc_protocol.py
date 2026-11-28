"""Shared SBC transfer protocol checks and private local state files.

This module is used by both the host relay and the loopback-only Flask API.
It never creates verdicts or scores and never accepts SBC configuration content
into an activity trace, candidate manifest, graph digest or chat payload.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sbc_agent import config as sbc_config
from sbc_agent.consent import (
    validate_consent,
    validate_github_repo_url,
    validate_repo_subdir,
)
from sbc_agent.errors import SbcAgentError
from sbc_agent.keys import verify_canonical
from sbc_agent.util import (
    canonical_json,
    iso_z,
    parse_iso_z,
    sha256_bytes,
    utc_now,
    valid_device_id,
    valid_metadata,
    valid_session_name,
    valid_vendor,
)

try:
    from bridge.config_validation import is_web_document, looks_like_html
except ImportError:  # pragma: no cover - direct-module fallback
    from config_validation import is_web_document, looks_like_html


MAX_BUNDLE_FILES = 50
MAX_BUNDLE_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
PAIRING_TTL_SECONDS = 300
PAIRING_MAX_ATTEMPTS = 5
REPLAY_TTL_SECONDS = 24 * 60 * 60

PAIRING_CODE_RE = re.compile(r"^[0-9]{6}$")
FILE_ID_RE = re.compile(r"^f_[0-9a-f]{12}$")
SCAN_ID_RE = re.compile(r"^scan_[A-Za-z0-9]{1,32}$")
CONSENT_ID_RE = re.compile(r"^con_[A-Za-z0-9]{1,64}$")
BUNDLE_ID_RE = re.compile(r"^bun_[A-Za-z0-9]{1,32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PF_FLAG_RE = re.compile(r"^PF-0(?:0[1-9]|10)$")
TOKEN_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

STATES = {
    "IDLE", "CONSENT_PENDING", "SCANNING", "CANDIDATES_READY",
    "AWAITING_SELECTION", "TRANSFERRING", "INGESTING", "GRAPH_BUILDING",
    "COMPLETE", "PARTIAL", "CANCELLED", "ERROR", "EXPIRED",
}
CLASSIFICATIONS = {"blocked", "flagged", "review", "clean"}
SELECTION_REASONS = {"operator_selected", "default_flag"}
FORBIDDEN_STATE_KEYS = {
    "content", "raw", "raw_config", "config_content", "file_bytes",
    "config_bytes", "secret", "token", "private_key",
}

SBC_STORE_LOCK = threading.RLock()


class SbcProtocolError(Exception):
    """A SBC payload or local state file violates the transfer contract."""


def _as_utc(value: datetime | None) -> datetime:
    current = (value or utc_now()).replace(microsecond=0)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _cortex_dir(root: Path | str) -> Path:
    return Path(root) / ".cortex"


def device_store_path(root: Path | str) -> Path:
    return _cortex_dir(root) / "sbc-devices.json"


def pairing_store_path(root: Path | str) -> Path:
    return _cortex_dir(root) / "sbc-pairing.json"


def replay_store_path(root: Path | str) -> Path:
    return _cortex_dir(root) / "sbc-replay.json"


def state_store_path(root: Path | str) -> Path:
    return _cortex_dir(root) / "sbc-state.json"


def inbox_root(root: Path | str) -> Path:
    return _cortex_dir(root) / "device-inbox"


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _read_private_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return json.loads(json.dumps(default))
    if path.is_symlink() or not path.is_file():
        raise SbcProtocolError("SBC state file is not a regular file")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise SbcProtocolError("SBC state file must be mode 0600")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SbcProtocolError("SBC state file is unreadable") from exc
    if not isinstance(data, dict):
        raise SbcProtocolError("SBC state file must contain an object")
    return data


def _empty_device_store() -> dict:
    return {"schema": "cortex.sbc-devices.v1", "devices": {}}


def _empty_pairing_store() -> dict:
    return {"schema": "cortex.sbc-pairing.v1", "pending": {}}


def _empty_replay_store() -> dict:
    return {"schema": "cortex.sbc-replay.v1", "used": {}}


def _empty_state_store() -> dict:
    return {"schema": "cortex.sbc-state.v1", "states": {}}


def normalize_public_key(value: Any) -> tuple[str, str]:
    """Return (canonical base64 raw key, 16-hex key id)."""
    if not isinstance(value, str) or not value.strip():
        raise SbcProtocolError("public key must be base64 text")
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (ValueError, TypeError) as exc:
        raise SbcProtocolError("public key is not valid base64") from exc
    if len(raw) != 32:
        raise SbcProtocolError("public key must be a 32-byte Ed25519 key")
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise SbcProtocolError("public key is not a valid Ed25519 point") from exc
    canonical = base64.b64encode(raw).decode("ascii")
    return canonical, sha256_bytes(raw)[:16]


def _public_key_id(public_key: str) -> str:
    _, key_id = normalize_public_key(public_key)
    return key_id


def stage_pairing_challenge(
    root: Path | str,
    device_id: str,
    code: str,
    public_key: str,
    *,
    now: datetime | None = None,
    ttl_seconds: int = PAIRING_TTL_SECONDS,
) -> dict:
    """Write a one-time, expiring pairing challenge for the relay to redeem."""
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    if not isinstance(code, str) or not PAIRING_CODE_RE.fullmatch(code):
        raise SbcProtocolError("pairing code must be six digits")
    if not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= PAIRING_TTL_SECONDS):
        raise SbcProtocolError("invalid pairing TTL")
    canonical_key, key_id = normalize_public_key(public_key)
    issued = _as_utc(now)
    expires = issued + timedelta(seconds=ttl_seconds)

    with SBC_STORE_LOCK:
        store = _read_private_json(pairing_store_path(root), _empty_pairing_store())
        pending = store.setdefault("pending", {})
        if not isinstance(pending, dict):
            raise SbcProtocolError("pairing store is invalid")
        current = issued
        for existing_id, entry in list(pending.items()):
            try:
                expired = current > parse_iso_z(entry["expires_at"])
            except (KeyError, TypeError, ValueError):
                expired = True
            if expired:
                pending.pop(existing_id, None)
        pending[device_id] = {
            "code_sha256": sha256_bytes(code.encode("utf-8")),
            "public_key": canonical_key,
            "public_key_id": key_id,
            "created_at": iso_z(issued),
            "expires_at": iso_z(expires),
            "attempts": 0,
        }
        _atomic_write_json(pairing_store_path(root), store)
    return {"device_id": device_id, "public_key_id": key_id, "expires_at": iso_z(expires)}


def consume_pairing_challenge(
    root: Path | str,
    device_id: str,
    code: str,
    public_key: str,
    *,
    now: datetime | None = None,
) -> dict:
    """Redeem a pairing challenge once; wrong material burns an attempt."""
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    if not isinstance(code, str) or not PAIRING_CODE_RE.fullmatch(code):
        raise SbcProtocolError("pairing code must be six digits")
    try:
        canonical_key, key_id = normalize_public_key(public_key)
    except SbcProtocolError:
        canonical_key, key_id = "", ""

    current = _as_utc(now)
    with SBC_STORE_LOCK:
        path = pairing_store_path(root)
        store = _read_private_json(path, _empty_pairing_store())
        pending = store.setdefault("pending", {})
        entry = pending.get(device_id)
        if not isinstance(entry, dict):
            raise SbcProtocolError("no pending pairing for this device")
        try:
            if current > parse_iso_z(entry["expires_at"]):
                pending.pop(device_id, None)
                _atomic_write_json(path, store)
                raise SbcProtocolError("pairing challenge has expired")
        except (KeyError, TypeError, ValueError) as exc:
            pending.pop(device_id, None)
            _atomic_write_json(path, store)
            raise SbcProtocolError("pairing challenge is invalid") from exc

        attempts = entry.get("attempts", 0)
        if not isinstance(attempts, int) or attempts < 0:
            attempts = 0
        expected_hash = str(entry.get("code_sha256") or "")
        expected_key = str(entry.get("public_key") or "")
        supplied_hash = sha256_bytes(code.encode("utf-8"))
        code_ok = bool(expected_hash) and bool(TOKEN_HASH_RE.fullmatch(expected_hash)) and hmac.compare_digest(expected_hash, supplied_hash)
        key_ok = bool(canonical_key) and hmac.compare_digest(expected_key, canonical_key)

        if not code_ok or not key_ok:
            attempts += 1
            entry["attempts"] = attempts
            if attempts >= PAIRING_MAX_ATTEMPTS:
                pending.pop(device_id, None)
            _atomic_write_json(path, store)
            raise SbcProtocolError("pairing material was rejected")

        pending.pop(device_id, None)
        _atomic_write_json(path, store)
        return {
            "device_id": device_id,
            "public_key": expected_key,
            "public_key_id": key_id or str(entry.get("public_key_id") or ""),
        }


def issue_device_token(root: Path | str, device_id: str, public_key: str) -> dict:
    """Store only the SHA-256 of a fresh 32-byte bearer token."""
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    canonical_key, key_id = normalize_public_key(public_key)
    token = secrets.token_urlsafe(32)
    record = {
        "token_sha256": sha256_bytes(token.encode("utf-8")),
        "public_key": canonical_key,
        "public_key_id": key_id,
        "paired_at": iso_z(utc_now()),
    }
    with SBC_STORE_LOCK:
        store = _read_private_json(device_store_path(root), _empty_device_store())
        devices = store.setdefault("devices", {})
        if not isinstance(devices, dict):
            raise SbcProtocolError("device store is invalid")
        devices[device_id] = record
        _atomic_write_json(device_store_path(root), store)
    return {"token": token, "device_id": device_id, "public_key_id": key_id}


def authenticate_device(root: Path | str, device_id: str, authorization: str | None) -> bool:
    if not valid_device_id(device_id) or not isinstance(authorization, str):
        return False
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    token = parts[1].strip()
    if not token or len(token) > 128:
        return False
    supplied_hash = sha256_bytes(token.encode("utf-8"))
    with SBC_STORE_LOCK:
        store = _read_private_json(device_store_path(root), _empty_device_store())
        devices = store.get("devices")
        if not isinstance(devices, dict):
            return False
        record = devices.get(device_id)
        if not isinstance(record, dict) or record.get("revoked"):
            return False
        expected = str(record.get("token_sha256") or "")
        return bool(TOKEN_HASH_RE.fullmatch(expected)) and hmac.compare_digest(expected, supplied_hash)


def get_device_public_key(root: Path | str, device_id: str) -> str:
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    with SBC_STORE_LOCK:
        store = _read_private_json(device_store_path(root), _empty_device_store())
        devices = store.get("devices")
        record = devices.get(device_id) if isinstance(devices, dict) else None
        if not isinstance(record, dict) or record.get("revoked"):
            raise SbcProtocolError("device is not paired")
        public_key = str(record.get("public_key") or "")
    canonical, _ = normalize_public_key(public_key)
    return canonical


def revoke_device(root: Path | str, device_id: str) -> bool:
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    with SBC_STORE_LOCK:
        device_path = device_store_path(root)
        store = _read_private_json(device_path, _empty_device_store())
        devices = store.get("devices")
        removed = isinstance(devices, dict) and device_id in devices
        if isinstance(devices, dict):
            devices.pop(device_id, None)
        _atomic_write_json(device_path, store)

        state_path = state_store_path(root)
        state_store = _read_private_json(state_path, _empty_state_store())
        states = state_store.get("states")
        if isinstance(states, dict):
            states.pop(device_id, None)
            _atomic_write_json(state_path, state_store)
    return removed


def _assert_no_raw_material(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_STATE_KEYS:
                raise SbcProtocolError("state payload contains forbidden raw material")
            _assert_no_raw_material(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_raw_material(item)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raise SbcProtocolError("state payload contains binary material")


def _validate_counts(counts: Any) -> dict:
    if not isinstance(counts, dict):
        raise SbcProtocolError("counts must be an object")
    allowed = {"total", "blocked", "flagged", "review", "clean"}
    result: dict[str, int] = {}
    for key, value in counts.items():
        if key not in allowed or not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise SbcProtocolError("invalid candidate count")
        result[key] = value
    return result


def _validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value or "\r" in value or "\n" in value:
        raise SbcProtocolError("invalid relative path")
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts or "\\" in value:
        raise SbcProtocolError("relative path must stay inside the source root")
    return value


def validate_candidate_manifest(manifest: Any) -> dict:
    if not isinstance(manifest, dict) or manifest.get("schema") != sbc_config.CANDIDATES_SCHEMA:
        raise SbcProtocolError("unsupported candidate manifest")
    if not isinstance(manifest.get("scan_id"), str) or not SCAN_ID_RE.fullmatch(manifest["scan_id"]):
        raise SbcProtocolError("invalid scan_id")
    if not isinstance(manifest.get("consent_id"), str) or not CONSENT_ID_RE.fullmatch(manifest["consent_id"]):
        raise SbcProtocolError("invalid consent_id")
    source = manifest.get("source")
    if not isinstance(source, dict) or source.get("source_type") not in {"local", "github"}:
        raise SbcProtocolError("invalid candidate source")
    if source["source_type"] == "github":
        try:
            canonical_repo = validate_github_repo_url(source.get("repo_url"))
            validate_repo_subdir(source.get("repo_subdir"))
        except Exception as exc:
            raise SbcProtocolError("invalid candidate GitHub source") from exc
        if canonical_repo != source.get("repo_url"):
            raise SbcProtocolError("candidate repo_url is not canonical")
        commit = source.get("resolved_commit")
        if not isinstance(commit, str) or not sbc_config.COMMIT_RE.fullmatch(commit):
            raise SbcProtocolError("invalid candidate resolved_commit")
    elif source.get("repo_url") or source.get("repo_subdir") or source.get("resolved_commit"):
        raise SbcProtocolError("local candidate carries GitHub source fields")
    counts = _validate_counts(manifest.get("counts"))
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) > MAX_BUNDLE_FILES:
        raise SbcProtocolError("candidate file list exceeds the cap")
    seen: set[str] = set()
    for row in files:
        if not isinstance(row, dict):
            raise SbcProtocolError("candidate row must be an object")
        file_id = row.get("file_id")
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id) or file_id in seen:
            raise SbcProtocolError("invalid or duplicate file_id")
        seen.add(file_id)
        _validate_relative_path(row.get("relative_path"))
        digest = row.get("sha256")
        if row.get("classification") == "blocked":
            if digest is not None and (not isinstance(digest, str) or not HEX64_RE.fullmatch(digest)):
                raise SbcProtocolError("invalid blocked candidate hash")
        elif not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise SbcProtocolError("candidate hash is missing")
        if not isinstance(row.get("bytes"), int) or isinstance(row.get("bytes"), bool) or not (0 <= row["bytes"] <= MAX_FILE_BYTES):
            raise SbcProtocolError("candidate byte count is invalid")
        if row.get("classification") not in CLASSIFICATIONS:
            raise SbcProtocolError("invalid candidate classification")
        if row.get("vendor_hint") not in {"cisco", "juniper", "fortios", "panos", "aws", "sonic", "unknown"}:
            raise SbcProtocolError("invalid candidate vendor hint")
        flags = row.get("flags")
        if not isinstance(flags, list) or len(flags) > 32:
            raise SbcProtocolError("invalid candidate flags")
        for flag in flags:
            if not isinstance(flag, dict) or not PF_FLAG_RE.fullmatch(str(flag.get("rule_id") or "")):
                raise SbcProtocolError("invalid candidate flag")
        suggested = row.get("suggested_device_id")
        if not valid_device_id(suggested) or not isinstance(row.get("default_selected"), bool):
            raise SbcProtocolError("invalid candidate selection metadata")
    _assert_no_raw_material(manifest)
    return manifest


def publish_scan_state(
    root: Path | str,
    device_id: str,
    payload: dict,
    *,
    now: datetime | None = None,
) -> dict:
    if not valid_device_id(device_id):
        raise SbcProtocolError("invalid device_id")
    if not isinstance(payload, dict) or payload.get("schema") != "cortex.sbc-scan-state.v1":
        raise SbcProtocolError("unsupported scan state")
    state = payload.get("state")
    if state not in STATES:
        raise SbcProtocolError("invalid scan state")
    scan_id = payload.get("scan_id")
    if scan_id is not None and (not isinstance(scan_id, str) or not SCAN_ID_RE.fullmatch(scan_id)):
        raise SbcProtocolError("invalid scan_id")
    consent_id = payload.get("consent_id")
    if consent_id is not None and (not isinstance(consent_id, str) or not CONSENT_ID_RE.fullmatch(consent_id)):
        raise SbcProtocolError("invalid consent_id")
    counts = payload.get("counts")
    if counts is not None:
        counts = _validate_counts(counts)
    _assert_no_raw_material(payload)
    record = {
        "schema": "cortex.sbc-scan-state.v1",
        "device_id": device_id,
        "state": state,
        "scan_id": scan_id,
        "consent_id": consent_id,
        "expires_at": payload.get("expires_at"),
        "counts": counts,
        "candidates": payload.get("candidates"),
        "selection": payload.get("selection"),
        "updated_at": iso_z(_as_utc(now)),
    }
    with SBC_STORE_LOCK:
        path = state_store_path(root)
        store = _read_private_json(path, _empty_state_store())
        states = store.setdefault("states", {})
        if not isinstance(states, dict):
            raise SbcProtocolError("state store is invalid")
        states[device_id] = record
        _atomic_write_json(path, store)
    return record


def publish_candidates(root: Path | str, device_id: str, manifest: dict) -> dict:
    validated = validate_candidate_manifest(manifest)
    return publish_scan_state(root, device_id, {
        "schema": "cortex.sbc-scan-state.v1",
        "state": "CANDIDATES_READY",
        "scan_id": validated["scan_id"],
        "consent_id": validated["consent_id"],
        "expires_at": validated.get("expires_at"),
        "counts": validated["counts"],
        "candidates": validated,
    })


def publish_selection(root: Path | str, device_id: str, payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise SbcProtocolError("selection payload must be an object")
    scan_id = payload.get("scan_id")
    bundle_id = payload.get("bundle_id")
    selected = payload.get("selected_file_ids")
    if not isinstance(scan_id, str) or not SCAN_ID_RE.fullmatch(scan_id):
        raise SbcProtocolError("invalid scan_id")
    if not isinstance(bundle_id, str) or not BUNDLE_ID_RE.fullmatch(bundle_id):
        raise SbcProtocolError("invalid bundle_id")
    if not isinstance(selected, list) or not selected or len(selected) > MAX_BUNDLE_FILES:
        raise SbcProtocolError("invalid selection")
    if any(not isinstance(item, str) or not FILE_ID_RE.fullmatch(item) for item in selected):
        raise SbcProtocolError("invalid selected file_id")
    if len(set(selected)) != len(selected):
        raise SbcProtocolError("duplicate selected file_id")
    _assert_no_raw_material(payload)
    with SBC_STORE_LOCK:
        path = state_store_path(root)
        store = _read_private_json(path, _empty_state_store())
        states = store.get("states")
        record = states.get(device_id) if isinstance(states, dict) else None
        if not isinstance(record, dict):
            record = {
                "schema": "cortex.sbc-scan-state.v1", "device_id": device_id,
                "state": "AWAITING_SELECTION", "scan_id": scan_id,
                "consent_id": None, "expires_at": None, "counts": None,
                "candidates": None, "selection": None, "updated_at": iso_z(utc_now()),
            }
            states = store.setdefault("states", {})
            states[device_id] = record
        record["state"] = "AWAITING_SELECTION"
        record["selection"] = {
            "scan_id": scan_id,
            "bundle_id": bundle_id,
            "selected_file_ids": list(selected),
        }
        record["updated_at"] = iso_z(utc_now())
        _atomic_write_json(path, store)
    return record


def get_scan_state(root: Path | str, device_id: str | None = None) -> list[dict] | dict | None:
    with SBC_STORE_LOCK:
        store = _read_private_json(state_store_path(root), _empty_state_store())
        states = store.get("states")
        if not isinstance(states, dict):
            return [] if device_id is None else None
        if device_id is not None:
            return states.get(device_id)
        return list(states.values())


def _bundle_provenance_summary(normalized: dict) -> dict | None:
    """Return only redacted provenance suitable for a derived evidence graph."""
    if not isinstance(normalized, dict):
        return None
    consent = normalized.get("consent") if isinstance(normalized.get("consent"), dict) else {}
    scope = consent.get("scope") if isinstance(consent.get("scope"), dict) else {}
    source = {
        "source_type": scope.get("source_type"),
        "local_root": scope.get("local_root"),
        "repo_url": scope.get("repo_url"),
        "repo_subdir": scope.get("repo_subdir"),
        "resolved_commit": scope.get("resolved_commit"),
    }
    rows = []
    for row in normalized.get("rows", []) if isinstance(normalized.get("rows"), list) else []:
        if not isinstance(row, dict):
            continue
        rows.append({
            "sha256": row.get("sha256"),
            "relative_path": row.get("relative_path"),
            "bytes": row.get("bytes"),
            "classification": row.get("classification"),
            "selection_reason": row.get("selection_reason"),
            "pf_flags": [
                {"rule_id": flag} for flag in row.get("pf_flags", []) if isinstance(flag, str)
            ],
        })
    agent = normalized.get("device_agent") if isinstance(normalized.get("device_agent"), dict) else {}
    summary = {
        "scan_id": normalized.get("scan_id"),
        "bundle_id": normalized.get("bundle_id"),
        "device_agent": {
            "device_id": agent.get("device_id"),
            "agent_version": agent.get("agent_version"),
            "public_key_id": agent.get("public_key_id"),
        },
        "consent": {
            "consent_id": consent.get("consent_id"),
            "created_at": consent.get("created_at"),
            "expires_at": consent.get("expires_at"),
            "method": consent.get("method"),
        },
        "source": source,
        "files": rows,
    }
    _assert_no_raw_material(summary)
    return summary


def check_and_mark_bundle(
    root: Path | str,
    bundle_id: str,
    device_id: str,
    session: str,
    *,
    provenance: dict | None = None,
) -> None:
    if not isinstance(bundle_id, str) or not BUNDLE_ID_RE.fullmatch(bundle_id):
        raise SbcProtocolError("invalid bundle_id")
    if not valid_device_id(device_id) or not valid_session_name(session):
        raise SbcProtocolError("invalid bundle scope")
    current = utc_now()
    with SBC_STORE_LOCK:
        path = replay_store_path(root)
        store = _read_private_json(path, _empty_replay_store())
        used = store.setdefault("used", {})
        if not isinstance(used, dict):
            raise SbcProtocolError("replay store is invalid")
        for old_id, entry in list(used.items()):
            try:
                stale = current > parse_iso_z(entry["used_at"]) + timedelta(seconds=REPLAY_TTL_SECONDS)
            except (KeyError, TypeError, ValueError):
                stale = True
            if stale:
                used.pop(old_id, None)
        if bundle_id in used:
            raise SbcProtocolError("bundle has already been ingested")
        entry = {
            "device_id": device_id,
            "session": session,
            "used_at": iso_z(current),
        }
        summary = _bundle_provenance_summary(provenance) if provenance is not None else None
        if summary is not None:
            entry["provenance"] = summary
        used[bundle_id] = entry
        _atomic_write_json(path, store)


def stage_bundle_files(
    root: Path | str,
    device_id: str,
    bundle_id: str,
    files: dict[str, bytes],
) -> dict[str, Path]:
    if not valid_device_id(device_id) or not BUNDLE_ID_RE.fullmatch(bundle_id or ""):
        raise SbcProtocolError("invalid staging scope")
    destination = inbox_root(root) / device_id / bundle_id
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    staged: dict[str, Path] = {}
    for file_id, raw in files.items():
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
            raise SbcProtocolError("invalid staged file_id")
        target = destination / f"{sha256_bytes(raw)}.txt"
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
        staged[file_id] = target
    return staged


def cleanup_staged_files(staged: dict[str, Path]) -> None:
    directories: set[Path] = set()
    for path in staged.values():
        try:
            path.unlink(missing_ok=True)
            directories.add(path.parent)
        except OSError:
            pass
    for directory in sorted(directories, key=lambda item: len(item.parts), reverse=True):
        try:
            directory.rmdir()
        except OSError:
            pass


def read_staged_file(root: Path | str, device_id: str, bundle_id: str, digest: str) -> bytes:
    if not valid_device_id(device_id) or not BUNDLE_ID_RE.fullmatch(bundle_id or ""):
        raise SbcProtocolError("invalid staged file scope")
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        raise SbcProtocolError("invalid staged file hash")
    base = (inbox_root(root) / device_id / bundle_id).resolve()
    target = (base / f"{digest}.txt").resolve()
    if target.parent != base or not target.is_file() or target.is_symlink():
        raise SbcProtocolError("staged file is missing or outside the device inbox")
    mode = stat.S_IMODE(target.stat().st_mode)
    if mode & 0o077:
        raise SbcProtocolError("staged file must be mode 0600")
    return target.read_bytes()


def validate_bundle(
    bundle: Any,
    files: dict[str, bytes] | None,
    public_key: str,
    *,
    now: datetime | None = None,
) -> dict:
    """Verify signature, consent, caps, metadata and every selected file hash."""
    if not isinstance(bundle, dict) or bundle.get("schema") != sbc_config.BUNDLE_SCHEMA:
        raise SbcProtocolError("unsupported bundle schema")
    if not isinstance(bundle.get("bundle_id"), str) or not BUNDLE_ID_RE.fullmatch(bundle["bundle_id"]):
        raise SbcProtocolError("invalid bundle_id")
    if not isinstance(bundle.get("scan_id"), str) or not SCAN_ID_RE.fullmatch(bundle["scan_id"]):
        raise SbcProtocolError("invalid scan_id")
    canonical_key, expected_key_id = normalize_public_key(public_key)
    unsigned = dict(bundle)
    signature = unsigned.pop("signature", None)
    if not isinstance(signature, str) or not verify_canonical(canonical_key, unsigned, signature):
        raise SbcProtocolError("bundle signature is invalid")

    consent = validate_consent(
        bundle.get("consent"), canonical_key, now=now, verify_scope_paths=False
    )
    device = bundle.get("device")
    if not isinstance(device, dict) or not valid_device_id(device.get("device_id")):
        raise SbcProtocolError("invalid bundle device")
    if device["device_id"] != consent["device_id"]:
        raise SbcProtocolError("bundle device does not match consent")
    if device.get("public_key_id") != expected_key_id:
        raise SbcProtocolError("bundle public key id does not match paired key")

    session = bundle.get("session")
    if not isinstance(session, dict) or not valid_session_name(session.get("name")):
        raise SbcProtocolError("invalid bundle session")
    if not valid_metadata(session.get("target")) or not str(session.get("target") or "").strip():
        raise SbcProtocolError("invalid bundle session target")

    rows = bundle.get("files")
    if not isinstance(rows, list) or not (1 <= len(rows) <= MAX_BUNDLE_FILES):
        raise SbcProtocolError("bundle file count is outside the cap")
    seen: set[str] = set()
    total = 0
    for row in rows:
        if not isinstance(row, dict):
            raise SbcProtocolError("bundle file row must be an object")
        file_id = row.get("file_id")
        if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id) or file_id in seen:
            raise SbcProtocolError("invalid or duplicate bundle file_id")
        seen.add(file_id)
        _validate_relative_path(row.get("relative_path"))
        digest = row.get("sha256")
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise SbcProtocolError("invalid bundle file hash")
        size = row.get("bytes")
        if not isinstance(size, int) or isinstance(size, bool) or not (1 <= size <= MAX_FILE_BYTES):
            raise SbcProtocolError("bundle file byte count is outside the cap")
        if not valid_device_id(row.get("device_id")):
            raise SbcProtocolError("invalid bundle device_id")
        if not valid_vendor(row.get("vendor")):
            raise SbcProtocolError("invalid bundle vendor")
        for field in ("serial_number", "hardware_model", "os_version"):
            if not valid_metadata(row.get(field, "")):
                raise SbcProtocolError("invalid bundle hardware metadata")
        if row.get("ingestion_method") != "sbc_device":
            raise SbcProtocolError("bundle ingestion method must be sbc_device")
        if row.get("selection_reason") not in SELECTION_REASONS:
            raise SbcProtocolError("invalid bundle selection reason")
        pf_flags = row.get("pf_flags")
        if not isinstance(pf_flags, list) or any(not isinstance(item, str) or not PF_FLAG_RE.fullmatch(item) for item in pf_flags):
            raise SbcProtocolError("invalid bundle PF flags")
        total += size

    if total > MAX_BUNDLE_BYTES:
        raise SbcProtocolError("bundle exceeds the transfer cap")

    if files is not None:
        if set(files) != seen:
            raise SbcProtocolError("bundle file set does not match the manifest")
        for row in rows:
            raw = files[row["file_id"]]
            if not isinstance(raw, bytes) or len(raw) != row["bytes"] or sha256_bytes(raw) != row["sha256"]:
                raise SbcProtocolError("bundle file hash or size mismatch")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SbcProtocolError("bundle file is not UTF-8 text") from exc
            if is_web_document(text) or looks_like_html(text):
                raise SbcProtocolError("bundle file is a web document")

    _assert_no_raw_material(bundle)
    return {
        "bundle_id": bundle.get("bundle_id"),
        "scan_id": bundle.get("scan_id"),
        "device_id": device["device_id"],
        "device_agent": {
            "device_id": device["device_id"],
            "agent_version": device.get("agent_version"),
            "public_key_id": expected_key_id,
        },
        "session": session["name"],
        "consent": consent,
        "rows": rows,
        "files": files or {},
    }


def bundle_digest(bundle: dict) -> str:
    unsigned = dict(bundle)
    unsigned.pop("signature", None)
    return sha256_bytes(canonical_json(unsigned))
