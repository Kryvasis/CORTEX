"""Shared fixtures for SBC relay/API regression tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sbc_agent.bundle import build_bundle
from sbc_agent.candidates import build_candidate_manifest
from sbc_agent.consent import create_consent
from sbc_agent.keys import generate_private_key, public_key_b64
from sbc_agent.util import sha256_bytes

SECRET = "SbcOnlyCleartextSecret-1234"


def make_sbc_material(tmp_path: Path, *, device_id: str = "sbc-edge-01", session: str = "sbc-demo") -> dict:
    """Return a signed consent, candidate manifest, bundle and selected bytes."""
    scan_root = tmp_path / "authorized-configs"
    scan_root.mkdir(parents=True, exist_ok=True)
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [str(scan_root)]}), encoding="utf-8")
    key_path = tmp_path / "device.key"
    key = generate_private_key(key_path)
    public_key = public_key_b64(key)

    consent = create_consent(
        source_type="local",
        local_root=scan_root,
        private_key=key_path,
        roots_file=roots,
        device_id=device_id,
    )
    raw = (
        "hostname edge-01\n"
        "enable secret strong-value\n"
        f"username admin password 0 {SECRET}\n"
    ).encode("utf-8")
    digest = sha256_bytes(raw)
    file_id = "f_" + hashlib.sha256(b"router.cfg").hexdigest()[:12]
    record = {
        "file_id": file_id,
        "relative_path": "router.cfg",
        "sha256": digest,
        "bytes": len(raw),
        "vendor_hint": "cisco",
        "classification": "flagged",
        "flags": [{
            "rule_id": "PF-003", "severity": "high", "confidence": "heuristic",
            "line_hint": 3, "token_class": "PASSWORD_VALUE", "v_code_hint": ["V-012"],
        }],
        "default_selected": True,
        "content": raw,
    }
    candidates = build_candidate_manifest(consent, [record], scan_id="scan_test1234567890")
    built = build_bundle(
        consent=consent,
        candidate_manifest=candidates,
        selected_file_ids=[file_id],
        records=[record],
        session_name=session,
        session_target=f"{device_id} authorized-configs",
        private_key=key_path,
    )
    return {
        "root": scan_root,
        "roots": roots,
        "key_path": key_path,
        "public_key": public_key,
        "consent": consent,
        "candidates": candidates,
        "bundle": built["manifest"],
        "files": built["files"],
        "file_id": file_id,
        "raw": raw,
        "device_id": device_id,
        "session": session,
    }


def make_session(root: Path, name: str) -> Path:
    folder = root / "sessions" / name
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{name}.json"
    target.write_text(json.dumps({
        "session": name,
        "target": "127.0.0.1",
        "devices": {},
        "findings": {},
    }), encoding="utf-8")
    return target
