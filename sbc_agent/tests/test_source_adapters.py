"""Local adapter caps, allowlist, symlink guard and redacted candidate output."""

from __future__ import annotations

import json

from sbc_agent.candidates import build_candidate_manifest
from sbc_agent.consent import create_consent
from sbc_agent.keys import generate_private_key
from sbc_agent.local_adapter import scan_local_root

_SECRET = "SHOULD-NOT-LEAVE-SBC"


def _setup(tmp_path):
    root = tmp_path / "authorized-configs"
    root.mkdir()
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [str(root)]}), encoding="utf-8")
    key = tmp_path / "device.key"
    generate_private_key(key)
    consent = create_consent(
        source_type="local", local_root=root, private_key=key, roots_file=roots,
    )
    return root, roots, key, consent


def test_local_walk_enforces_allowlist_caps_and_symlink_boundary(tmp_path):
    root, roots, _, consent = _setup(tmp_path)
    (root / "sw-core.cfg").write_text(
        f"hostname sw-core\nenable secret strong-value\naaa new-model\nusername admin password 0 {_SECRET}\n",
        encoding="utf-8",
    )
    (root / "notes.md").write_text("ignored extension", encoding="utf-8")
    (root / "server.pem").write_text("ignored secret", encoding="utf-8")
    (root / ".env.local").write_text("ignored secret", encoding="utf-8")
    (root / "huge.cfg").write_bytes(b"x" * (1024 * 1024 + 10))
    (root / "page.cfg").write_text("<!doctype html><html><body>x</body></html>", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.cfg").write_text("hostname outside\n", encoding="utf-8")
    (root / "escape.cfg").symlink_to(outside / "outside.cfg")

    records = scan_local_root(root, roots_file=roots, consent=consent)
    by_path = {row["relative_path"]: row for row in records}

    assert set(by_path) == {"sw-core.cfg", "huge.cfg", "page.cfg", "escape.cfg"}
    assert by_path["sw-core.cfg"]["classification"] == "flagged"
    assert by_path["sw-core.cfg"]["default_selected"] is True
    assert by_path["huge.cfg"]["classification"] == "blocked"
    assert by_path["page.cfg"]["classification"] == "blocked"
    assert by_path["escape.cfg"]["classification"] == "blocked"
    assert by_path["escape.cfg"]["flags"][0]["token_class"] == "SYMLINK_ESCAPE"
    assert "notes.md" not in by_path and "server.pem" not in by_path and ".env.local" not in by_path


def test_candidate_manifest_is_redacted_and_uniquely_named(tmp_path):
    root, roots, _, consent = _setup(tmp_path)
    (root / "router.cfg").write_text(f"hostname router\nenable secret strong-value\npassword 0 {_SECRET}\n", encoding="utf-8")
    (root / "router.conf").write_text("hostname router\nenable secret strong-value\n", encoding="utf-8")

    records = scan_local_root(root, roots_file=roots, consent=consent)
    manifest = build_candidate_manifest(consent, records, scan_id="scan_test1234567890")

    assert manifest["schema"] == "cortex.sbc-candidates.v1"
    assert manifest["consent_id"] == consent["consent_id"]
    assert manifest["counts"]["total"] == 2
    assert len({row["suggested_device_id"] for row in manifest["files"]}) == 2
    assert all("content" not in row for row in manifest["files"])
    assert _SECRET not in json.dumps(manifest)
    assert all(row["classification"] != "blocked" for row in manifest["files"])


def test_declined_consent_cannot_publish_candidates(tmp_path):
    root, roots, _, _ = _setup(tmp_path)
    (root / "router.cfg").write_text("hostname router\n", encoding="utf-8")
    records = scan_local_root(root, roots_file=roots)
    empty_consent = {"consent_id": "con_test", "expires_at": "2020-01-01T00:00:00Z", "scope": {}}
    from sbc_agent.errors import ConsentError
    import pytest
    with pytest.raises(ConsentError):
        build_candidate_manifest(empty_consent, records)
