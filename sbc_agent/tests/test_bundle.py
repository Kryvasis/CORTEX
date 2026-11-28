"""Bundle signatures, explicit selection and transfer-boundary tests."""

from __future__ import annotations

import json

import pytest

from sbc_agent.bundle import build_bundle, verify_bundle_signature
from sbc_agent.candidates import build_candidate_manifest
from sbc_agent.consent import create_consent
from sbc_agent.errors import BundleError
from sbc_agent.keys import generate_private_key, public_key_b64
from sbc_agent.local_adapter import scan_local_root

_SECRET = "BundleSecret-9f3b"


def _setup(tmp_path):
    root = tmp_path / "authorized-configs"
    root.mkdir()
    (root / "selected.cfg").write_text(
        f"hostname selected\nenable secret strong-value\npassword 0 {_SECRET}\n", encoding="utf-8"
    )
    (root / "blocked.cfg").write_text("<!doctype html><html><body>x</body></html>", encoding="utf-8")
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [str(root)]}), encoding="utf-8")
    key_path = tmp_path / "device.key"
    generate_private_key(key_path)
    consent = create_consent(
        source_type="local", local_root=root, private_key=key_path, roots_file=roots,
    )
    records = scan_local_root(root, roots_file=roots, consent=consent)
    manifest = build_candidate_manifest(consent, records, scan_id="scan_bundle123456")
    return key_path, consent, records, manifest


def _public_key(key_path):
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    return public_key_b64(key)


def test_bundle_contains_only_selected_files_and_verifies(tmp_path):
    key_path, consent, records, manifest = _setup(tmp_path)
    selected = next(row["file_id"] for row in manifest["files"] if row["relative_path"] == "selected.cfg")
    result = build_bundle(
        consent=consent, candidate_manifest=manifest, selected_file_ids=[selected],
        records=records, session_name="cortex-sbc-demo", session_target="sbc-edge-01 authorized-configs",
        private_key=key_path,
    )
    bundle = result["manifest"]
    assert bundle["schema"] == "cortex.device-bundle.v1"
    assert bundle["signature"]
    assert bundle["consent"] == consent
    assert [row["file_id"] for row in bundle["files"]] == [selected]
    assert bundle["files"][0]["ingestion_method"] == "sbc_device"
    assert set(result["files"]) == {selected}
    assert verify_bundle_signature(bundle, _public_key(key_path))
    assert _SECRET not in json.dumps(bundle)


def test_blocked_file_cannot_be_selected(tmp_path):
    key_path, consent, records, manifest = _setup(tmp_path)
    blocked = next(row["file_id"] for row in manifest["files"] if row["relative_path"] == "blocked.cfg")
    with pytest.raises(BundleError, match="blocked"):
        build_bundle(
            consent=consent, candidate_manifest=manifest, selected_file_ids=[blocked],
            records=records, session_name="cortex-sbc-demo", session_target="sbc-edge-01 authorized-configs",
            private_key=key_path,
        )


def test_injection_metadata_is_rejected_before_signing(tmp_path):
    key_path, consent, records, manifest = _setup(tmp_path)
    selected = next(row["file_id"] for row in manifest["files"] if row["relative_path"] == "selected.cfg")
    with pytest.raises(BundleError, match="metadata"):
        build_bundle(
            consent=consent, candidate_manifest=manifest, selected_file_ids=[selected],
            records=records, session_name="cortex-sbc-demo", session_target="sbc-edge-01 authorized-configs",
            private_key=key_path,
            metadata={selected: {"serial_number": "bad;rm -rf /"}},
        )
