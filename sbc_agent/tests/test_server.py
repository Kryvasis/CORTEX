"""SBC-local service endpoints: pairing token file, redacted state and bundle bytes."""

from __future__ import annotations

import json
import stat

import pytest

from sbc_agent.errors import SbcAgentError
from sbc_agent.keys import generate_private_key, load_private_key, public_key_b64
from sbc_agent.server import SbcAgentService

SECRET = "ServerOnlySecret-7788"


def _service(tmp_path):
    root = tmp_path / "authorized-configs"
    root.mkdir()
    (root / "edge-router.cfg").write_text(
        f"hostname edge-router\nenable secret strong-value\npassword 0 {SECRET}\n",
        encoding="utf-8",
    )
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [str(root)]}), encoding="utf-8")
    key_path = tmp_path / "device.key"
    generate_private_key(key_path)
    token_file = tmp_path / "device.token"
    service = SbcAgentService(
        private_key_path=key_path,
        roots_file=roots,
        token_file=token_file,
        device_id="sbc-edge-01",
        session_name="sbc-server-demo",
        session_target="sbc-edge-01 authorized-configs",
    )
    return service, root, key_path, token_file


def test_select_can_target_the_workspace_session(tmp_path):
    service, root, _, _ = _service(tmp_path)
    service.create_consent(source_type="local", local_root=root)
    candidates = service.scan_local(str(root))
    file_id = candidates["files"][0]["file_id"]

    service.select(
        [file_id],
        session_name="workspace-session",
        session_target=str(root),
    )

    manifest = service.bundle_manifest()
    assert manifest["session"] == {"name": "workspace-session", "target": str(root)}
    with pytest.raises(SbcAgentError, match="session name"):
        service.select([file_id], session_name="bad;name")


def test_pairing_challenge_is_six_digits_and_token_file_is_0600(tmp_path):
    service, _, key_path, token_file = _service(tmp_path)
    challenge = service.pairing_challenge()
    assert challenge["device_id"] == "sbc-edge-01"
    assert len(challenge["code"]) == 6 and challenge["code"].isdigit()
    assert challenge["public_key"] == public_key_b64(load_private_key(key_path))

    with pytest.raises(SbcAgentError):
        service.store_token("short")
    service.store_token("a" * 43)
    assert token_file.read_text(encoding="utf-8") == "a" * 43
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert service.current_token() == "a" * 43


def test_scan_select_and_bundle_are_redacted_except_raw_file_endpoint(tmp_path):
    service, root, _, _ = _service(tmp_path)
    service.create_consent(source_type="local", local_root=root)
    candidates = service.scan_local(str(root))
    assert SECRET not in json.dumps(candidates)

    status = service.status()
    assert status["device_id"] == "sbc-edge-01"
    assert status["state"] == "CANDIDATES_READY"
    assert SECRET not in json.dumps(status)

    file_id = candidates["files"][0]["file_id"]
    digest = candidates["files"][0]["sha256"]
    selected = service.select([file_id])
    manifest = service.bundle_manifest()
    assert selected["manifest"]["signature"] == manifest["signature"]
    assert SECRET not in json.dumps(manifest)
    assert service.bundle_file(digest) == (root / "edge-router.cfg").read_bytes()

    with pytest.raises(SbcAgentError):
        service.bundle_file("0" * 64)
