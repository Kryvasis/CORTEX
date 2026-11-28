"""Signed, explicitly selected device bundles (cortex.device-bundle.v1)."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from . import __version__, config
from .candidates import candidate_index
from .consent import consent_is_expired
from .errors import BundleError, ConsentError
from .keys import (
    Ed25519PrivateKey,
    load_private_key,
    public_key_id,
    sign_canonical,
    verify_canonical,
)
from .util import (
    canonical_json,
    sha256_bytes,
    valid_device_id,
    valid_metadata,
    valid_session_name,
    valid_vendor,
)


def _key_or_path(private_key: Any) -> Ed25519PrivateKey:
    if isinstance(private_key, Ed25519PrivateKey):
        return private_key
    return load_private_key(Path(private_key))


def build_bundle(
    *,
    consent: dict,
    candidate_manifest: dict,
    selected_file_ids: list[str],
    records: list[dict],
    session_name: str,
    session_target: str,
    private_key: Any,
    metadata: dict[str, dict] | None = None,
    now: Any = None,
) -> dict:
    """Build and sign a bundle containing only explicitly selected files.

    Returns {"manifest": {...}, "files": {file_id: raw_bytes}}. The raw bytes
    are handed to the relay only; they are never included in the manifest.
    """
    if consent_is_expired(consent, now):
        raise ConsentError("consent expired before bundle creation")
    if candidate_manifest.get("consent_id") != consent.get("consent_id"):
        raise BundleError("candidate manifest belongs to a different consent")
    if consent.get("schema") != config.CONSENT_SCHEMA:
        raise BundleError("bundle requires a complete cortex.sbc-consent.v1 object")
    if not valid_session_name(session_name):
        raise BundleError("invalid Cortex session name")
    if not valid_metadata(session_target) or not str(session_target or "").strip():
        raise BundleError("invalid session target")
    if not isinstance(selected_file_ids, list) or not selected_file_ids:
        raise BundleError("at least one file must be selected")
    if len(set(selected_file_ids)) != len(selected_file_ids):
        raise BundleError("duplicate selected_file_ids")

    candidates = candidate_index(candidate_manifest)
    record_by_id = {row["file_id"]: row for row in records}
    metadata = metadata or {}
    key = _key_or_path(private_key)
    bundle_files: list[dict] = []
    transfer_files: dict[str, bytes] = {}
    total_bytes = 0

    for file_id in selected_file_ids:
        candidate = candidates.get(file_id)
        record = record_by_id.get(file_id)
        if not candidate or not record:
            raise BundleError("selected file is not in the candidate manifest")
        if candidate["classification"] == "blocked":
            raise BundleError("blocked files cannot be selected")
        if candidate.get("sha256") != record.get("sha256"):
            raise BundleError("candidate hash does not match the staged file")
        raw = record.get("content")
        if not isinstance(raw, bytes) or sha256_bytes(raw) != candidate["sha256"]:
            raise BundleError("selected file hash mismatch")
        if len(raw) > config.MAX_FILE_BYTES or candidate["bytes"] != len(raw):
            raise BundleError("selected file exceeds the byte cap")

        extra = metadata.get(file_id) or {}
        device_id = extra.get("device_id") or candidate["suggested_device_id"]
        vendor = extra.get("vendor") or "auto"
        serial = extra.get("serial_number") or ""
        hardware = extra.get("hardware_model") or ""
        os_version = extra.get("os_version") or ""
        if not valid_device_id(device_id) or not valid_vendor(vendor):
            raise BundleError("selected file has invalid device metadata")
        if not all(valid_metadata(value) for value in (serial, hardware, os_version)):
            raise BundleError("selected file metadata contains injection characters")

        total_bytes += len(raw)
        if len(bundle_files) > config.MAX_FILES or total_bytes > config.MAX_SCAN_BYTES:
            raise BundleError("selected bundle exceeds SBC transfer caps")
        bundle_files.append({
            "file_id": file_id,
            "relative_path": candidate["relative_path"],
            "sha256": candidate["sha256"],
            "bytes": candidate["bytes"],
            "device_id": device_id,
            "vendor": vendor,
            "serial_number": serial,
            "hardware_model": hardware,
            "os_version": os_version,
            "ingestion_method": "sbc_device",
            "selection_reason": "operator_selected",
            "pf_flags": [flag["rule_id"] for flag in candidate.get("flags", [])],
        })
        transfer_files[file_id] = raw

    bundle = {
        "schema": config.BUNDLE_SCHEMA,
        "bundle_id": "bun_" + secrets.token_hex(8),
        "scan_id": candidate_manifest["scan_id"],
        "agent_version": __version__,
        "device": {
            "device_id": consent.get("device_id") or "sbc-edge-01",
            "agent_version": __version__,
            "public_key_id": public_key_id(key),
        },
        "consent": dict(consent),
        "session": {"name": session_name, "target": session_target},
        "files": bundle_files,
    }
    if not valid_device_id(bundle["device"]["device_id"]):
        raise BundleError("consent device_id is invalid")
    bundle["signature"] = sign_canonical(key, bundle)
    return {"manifest": bundle, "files": transfer_files}


def verify_bundle_signature(bundle: dict, public_key: str) -> bool:
    if not isinstance(bundle, dict) or bundle.get("schema") != config.BUNDLE_SCHEMA:
        return False
    unsigned = dict(bundle)
    signature = unsigned.pop("signature", None)
    if not isinstance(signature, str):
        return False
    return verify_canonical(public_key, unsigned, signature)


def bundle_digest(bundle: dict) -> str:
    unsigned = dict(bundle)
    unsigned.pop("signature", None)
    return sha256_bytes(canonical_json(unsigned))
