"""Loopback-only SBC device API.

The SBC never calls these routes directly. Only the host-side relay, dialing in
over pinned mTLS, may publish SBC state and call the per-file ingest endpoint.
All blueprints reuse the existing request boundary, validation helpers,
activity recorder and single-process expensive-operation guard in app.py.
"""

from __future__ import annotations

import hashlib
import json
import os
from functools import wraps
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, request

from bridge import sbc_protocol as protocol

sbc_bp = Blueprint("sbc", __name__)

_ENABLED_VALUES = {"1", "true", "yes", "on"}


def sbc_enabled() -> bool:
    return os.getenv("TRINETRA_SBC_ENABLED", "false").strip().lower() in _ENABLED_VALUES


def _module():
    """Import the host app lazily to avoid a blueprint registration cycle."""
    from bridge import app as app_module
    return app_module


def _root() -> Path:
    return Path(_module().TRINETRA_ROOT)


def _disabled() -> tuple[Any, int]:
    return jsonify(error="not found"), 404


def _error(message: str, status: int = 400) -> tuple[Any, int]:
    return _module().error_response(message, status)


def _json_body() -> dict | None:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def expensive_guard(view):
    """Apply the existing app.py busy guard without importing it at module load."""
    @wraps(view)
    def guarded(*args, **kwargs):
        if not sbc_enabled():
            return _disabled()
        return _module().guard_expensive_operation(view)(*args, **kwargs)
    return guarded


def _authorized_device(explicit: str | None = None) -> str | None:
    module = _module()
    device_id = str(explicit or request.headers.get("X-Cortex-Sbc-Device") or "").strip()
    if not device_id or not module.validate_device(device_id):
        return None
    if not protocol.authenticate_device(_root(), device_id, request.headers.get("Authorization")):
        return None
    return device_id


def _session_exists(root: Path, name: str) -> bool:
    module = _module()
    if not module.validate_session(name):
        return False
    folder = root / "sessions" / name
    target = folder / f"{name}.json"
    try:
        resolved_folder = folder.resolve(strict=True)
        resolved_file = target.resolve(strict=True)
    except OSError:
        return False
    return (
        resolved_file.parent == resolved_folder
        and resolved_file.is_file()
        and not target.is_symlink()
    )


@sbc_bp.post("/api/sbc/pair")
def pair_device():
    if not sbc_enabled():
        return _disabled()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    device_id = str(data.get("device_id") or "").strip()
    code = str(data.get("code") or data.get("pairing_code") or "").strip()
    public_key = data.get("public_key")
    try:
        challenge = protocol.consume_pairing_challenge(_root(), device_id, code, public_key)
        issued = protocol.issue_device_token(_root(), challenge["device_id"], challenge["public_key"])
    except protocol.SbcProtocolError:
        return _error("pairing was rejected", 401)
    return jsonify({
        "device_id": issued["device_id"],
        "public_key_id": issued["public_key_id"],
        "token": issued["token"],
    }), 201


@sbc_bp.delete("/api/sbc/devices/<device_id>")
def revoke_sbc_device(device_id: str):
    if not sbc_enabled():
        return _disabled()
    if not _authorized_device(device_id):
        return _error("an authorized SBC device is required", 401)
    try:
        removed = protocol.revoke_device(_root(), device_id)
    except protocol.SbcProtocolError:
        return _error("invalid device_id", 400)
    return jsonify({"device_id": device_id, "revoked": removed, "evidence_retained": True}), 200


@sbc_bp.post("/api/sbc/state")
def publish_state():
    if not sbc_enabled():
        return _disabled()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    device_id = _authorized_device(str(data.get("device_id") or ""))
    if not device_id:
        return _error("an authorized SBC device is required", 401)
    payload = data.get("state") if isinstance(data.get("state"), dict) else data
    try:
        record = protocol.publish_scan_state(_root(), device_id, payload)
    except protocol.SbcProtocolError:
        return _error("scan state was rejected", 400)
    return jsonify({"device_id": device_id, "state": record["state"], "updated_at": record["updated_at"]}), 202


@sbc_bp.post("/api/sbc/candidates")
def publish_candidate_list():
    if not sbc_enabled():
        return _disabled()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    device_id = _authorized_device(str(data.get("device_id") or ""))
    if not device_id:
        return _error("an authorized SBC device is required", 401)
    manifest = data.get("manifest") or data.get("candidates")
    try:
        record = protocol.publish_candidates(_root(), device_id, manifest)
    except protocol.SbcProtocolError:
        return _error("candidate manifest was rejected", 400)
    return jsonify({"device_id": device_id, "state": record["state"], "counts": record["counts"]}), 202


@sbc_bp.post("/api/sbc/select")
def publish_selection():
    if not sbc_enabled():
        return _disabled()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    device_id = _authorized_device(str(data.get("device_id") or ""))
    if not device_id:
        return _error("an authorized SBC device is required", 401)
    payload = data.get("selection") if isinstance(data.get("selection"), dict) else data
    try:
        record = protocol.publish_selection(_root(), device_id, payload)
    except protocol.SbcProtocolError:
        return _error("selection was rejected", 400)
    return jsonify({"device_id": device_id, "state": record["state"], "selection": record["selection"]}), 202


@sbc_bp.get("/api/sbc/status")
def sbc_status():
    if not sbc_enabled():
        return _disabled()
    device_id = request.args.get("device_id")
    if device_id is not None:
        if not _module().validate_device(device_id):
            return _error("invalid device_id", 400)
        state = protocol.get_scan_state(_root(), device_id)
        return jsonify({"devices": [state] if state else []}), 200
    states = protocol.get_scan_state(_root())
    return jsonify({"devices": states or []}), 200


@sbc_bp.post("/api/sbc/fetch")
def sdk_fetch():
    """Start an SDK-only collection from the Upload & collect workspace.

    The request carries no configuration bytes. The host relay obtains only the
    signed, operator-confirmed files from the enrolled Debian SDK.
    """
    if not sbc_enabled():
        return _disabled()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    session = str(data.get("session") or "").strip()
    source_type = str(data.get("source_type") or "").strip()
    target = str(data.get("target") or "").strip()
    repo_subdir = data.get("repo_subdir")
    vendor = str(data.get("vendor") or "auto").strip()
    if not protocol.valid_session_name(session) or not _session_exists(_root(), session):
        return _error("session not found", 404)
    if source_type not in {"local", "github"}:
        return _error("SDK source_type must be local or github", 400)
    if not target or len(target) > 512 or any(ch in target for ch in "\x00\r\n"):
        return _error("SDK source target is invalid", 400)
    if repo_subdir is not None and not isinstance(repo_subdir, str):
        return _error("SDK subdirectory is invalid", 400)
    if vendor != "auto" and not protocol.valid_vendor(vendor):
        return _error("invalid parser vendor", 400)

    from bridge.sbc_relay import SbcRelay, SbcRelayConfig, SbcRelayError

    try:
        relay = SbcRelay(SbcRelayConfig.from_env(_root()))
        result = relay.fetch(
            session=session, source_type=source_type, target=target,
            repo_subdir=repo_subdir, vendor=vendor,
        )
    except SbcRelayError as exc:
        message = str(exc)
        status = 503 if "disabled" in message or "configured" in message else 502
        return _error(message, status)
    return jsonify(result), 200


@sbc_bp.post("/api/sbc/ingest")
@expensive_guard
def sbc_ingest():
    module = _module()
    data = _json_body()
    if data is None:
        return _error("JSON request body required", 400)
    device_id = _authorized_device(str(data.get("device_id") or ""))
    if not device_id:
        return _error("an authorized SBC device is required", 401)

    bundle = data.get("bundle")
    file_id = str(data.get("file_id") or "").strip()
    if not isinstance(bundle, dict) or not file_id:
        return _error("bundle and file_id are required", 400)

    try:
        public_key = protocol.get_device_public_key(_root(), device_id)
        normalized = protocol.validate_bundle(bundle, None, public_key)
    except (protocol.SbcProtocolError, ValueError):
        return _error("bundled evidence was rejected", 400)

    bundle_id = normalized["bundle_id"]
    session = normalized["session"]
    if not _session_exists(_root(), session):
        return _error("session not found", 404)
    row = next((item for item in normalized["rows"] if item["file_id"] == file_id), None)
    if row is None:
        return _error("selected file is not in the bundle", 400)

    operation_id = module.activity_operation()
    if operation_id:
        module.record_activity(
            session, operation_id, "validate",
            f"bridge sbc-policy-verify --device {device_id}",
            "Verified the signed SBC consent, replay status and manifest policy; configuration text remains outside the activity trace.",
        )

    try:
        raw = protocol.read_staged_file(_root(), device_id, bundle_id, row["sha256"])
    except protocol.SbcProtocolError:
        return _error("staged evidence is unavailable", 400)
    if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
        return _error("staged evidence hash mismatch", 400)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _error("bundled evidence is not UTF-8 text", 422)
    if module.is_web_document(text) or module.looks_like_html(text):
        return _error(module.HTML_ERROR, 422)

    try:
        protocol.check_and_mark_bundle(_root(), bundle_id, device_id, session, provenance=normalized)
    except protocol.SbcProtocolError:
        return _error("bundle has already been ingested", 409)

    vendor = row["vendor"] if str(row["vendor"]).lower() != "auto" else "auto"
    serial_arg = str(row.get("serial_number") or "").strip() or "_"
    hardware_arg = str(row.get("hardware_model") or "").strip() or "_"
    os_arg = str(row.get("os_version") or "").strip() or "_"
    args = [
        "ingest-config", session, row["device_id"], vendor,
        str(protocol.inbox_root(_root()) / device_id / bundle_id / f"{row['sha256']}.txt"),
        serial_arg, hardware_arg, os_arg, "sbc_device",
    ]

    if operation_id:
        module.record_activity(
            session, operation_id, "fingerprint",
            f"cortex sbc-vendor resolve --hint {vendor}",
            "Prepared authoritative vendor resolution and normalized SBC metadata for ingestion.",
        )
        module.record_activity(
            session, operation_id, "stage",
            "bridge sbc-stage-evidence --source [device-inbox] --destination [temporary]",
            "Reused the hash-verified device inbox copy for the authoritative engine.",
        )
        module.record_activity(
            session, operation_id, "evaluate",
            f"java TrinetraBridgeHelper ingest-config {session} {row['device_id']} {vendor} [staged-evidence] [metadata] sbc_device",
            "Running the unchanged authoritative checks; SBC preflight flags remain advisory.",
        )

    rc, out, err = module.run_java_helper("TrinetraBridgeHelper", args, timeout=120)
    if rc != 0:
        if operation_id:
            module.record_activity(
                session, operation_id, "error",
                "java TrinetraBridgeHelper ingest-config [sanitized arguments]",
                "The authoritative engine returned an error. Retry with a new signed bundle.",
                level="error", status="error",
            )
        return _error("configuration ingestion failed", 500)
    try:
        result = json.loads(out.strip()) if isinstance(out, str) else out
        if not isinstance(result, dict) or result.get("ingestion_method") != "sbc_device":
            raise ValueError("unexpected ingestion contract")
    except (ValueError, TypeError, json.JSONDecodeError):
        if operation_id:
            module.record_activity(
                session, operation_id, "error",
                "bridge decode-assessment-result",
                "The authoritative engine returned an unstructured response.",
                level="error", status="error",
            )
        return _error("configuration ingestion returned an invalid response", 500)

    result["config_filename"] = row["relative_path"]
    result["sbc_device"] = {
        "device_id": device_id,
        "bundle_id": bundle_id,
        "scan_id": normalized["scan_id"],
        "file_id": file_id,
        "pf_flags": row.get("pf_flags", []),
        "selection_reason": row.get("selection_reason"),
    }
    if operation_id:
        module.record_activity(
            session, operation_id, "persist",
            f"cortex evidence commit --session {session} --device {row['device_id']}",
            f"Committed {result.get('total_checks', 0)} authoritative checks from SBC evidence.",
            level="success",
        )
    return jsonify(result), 200
