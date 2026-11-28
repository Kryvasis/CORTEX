"""Host relay: no public listener, pinned config, mTLS-only SBC calls, loopback Flask."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from bridge import sbc_protocol as protocol
from bridge.sbc_relay import SbcRelay, SbcRelayConfig, SbcRelayError
from bridge.tests.sbc_helpers import make_sbc_material


def _config(tmp_path: Path, enabled: bool = True) -> SbcRelayConfig:
    return SbcRelayConfig(
        enabled=enabled,
        device_id="sbc-edge-01",
        host="sbc.local",
        port=8788,
        ca_file=tmp_path / "ca.crt",
        client_cert=tmp_path / "relay.crt",
        client_key=tmp_path / "relay.key",
        cert_sha256="a" * 64,
        bridge_base_url="http://127.0.0.1:5000",
        root=tmp_path,
        timeout=1.0,
    )


def make_relay(tmp_path: Path):
    material = make_sbc_material(tmp_path / "sbc")
    config = _config(tmp_path)
    holder: dict[str, str] = {}
    sbc_calls: list[tuple[str, str]] = []
    flask_calls: list[tuple[str, str]] = []

    def fake_sbc(method, path, payload, raw):
        sbc_calls.append((method, path))
        if method == "GET" and path == "/pair/code":
            return 200, {
                "device_id": material["device_id"],
                "code": "123456",
                "public_key": material["public_key"],
            }
        if method == "POST" and path == "/pair/token":
            holder["token"] = str(payload["token"])
            return 200, {"stored": True}
        if method == "GET" and path == "/pair/token":
            if "token" not in holder:
                return 404, {"error": "not paired"}
            return 200, {"token": holder["token"]}
        if method == "GET" and path == "/scan/status":
            return 200, {
                "schema": "cortex.sbc-scan-state.v1",
                "state": "SCANNING",
                "device_id": material["device_id"],
            }
        if method == "POST" and path == "/consent":
            return 201, {"consent_id": "con_test1234567890"}
        if method == "POST" and path == "/scan":
            return 200, material["candidates"]
        if method == "GET" and path == "/candidates":
            return 200, material["candidates"]
        if method == "GET" and path == "/bundle/manifest":
            return 200, material["bundle"]
        if method == "GET" and path.startswith("/bundle/file/"):
            digest = path.removeprefix("/bundle/file/")
            return 200, _raw_for(material, digest)
        raise AssertionError(f"unexpected SBC call {method} {path}")

    def fake_flask(method, path, payload, token, device_id):
        flask_calls.append((method, path))
        if method == "POST" and path == "/api/sbc/pair":
            challenge = protocol.consume_pairing_challenge(
                tmp_path, payload["device_id"], payload["code"], payload["public_key"]
            )
            issued = protocol.issue_device_token(tmp_path, challenge["device_id"], challenge["public_key"])
            holder["token"] = issued["token"]
            return 201, issued

        assert device_id == "sbc-edge-01"
        assert token == holder.get("token")
        assert protocol.authenticate_device(tmp_path, device_id, "Bearer " + token)
        if method == "POST" and path == "/api/sbc/state":
            record = protocol.publish_scan_state(tmp_path, device_id, payload["state"])
            return 202, {"state": record["state"]}
        if method == "POST" and path == "/api/sbc/candidates":
            record = protocol.publish_candidates(tmp_path, device_id, payload["manifest"])
            return 202, {"state": record["state"]}
        if method == "POST" and path == "/api/sbc/select":
            holder["selection"] = payload["selection"]
            record = protocol.publish_selection(tmp_path, device_id, payload["selection"])
            return 202, {"state": record["state"]}
        if method == "POST" and path == "/api/sbc/ingest":
            normalized = protocol.validate_bundle(payload["bundle"], None, material["public_key"])
            row = next(row for row in normalized["rows"] if row["file_id"] == payload["file_id"])
            staged = protocol.read_staged_file(tmp_path, device_id, normalized["bundle_id"], row["sha256"])
            assert staged == material["raw"]
            protocol.check_and_mark_bundle(
                tmp_path, normalized["bundle_id"], device_id, normalized["session"]
            )
            return 200, {"assessment_id": "assessment_relay_001", "ingestion_method": "sbc_device"}
        if method == "DELETE" and path.startswith("/api/sbc/devices/"):
            return 200, {"revoked": protocol.revoke_device(tmp_path, device_id)}
        raise AssertionError(f"unexpected Flask call {method} {path}")

    relay = SbcRelay(config, sbc_transport=fake_sbc, flask_transport=fake_flask)
    return relay, material, holder, sbc_calls, flask_calls


def _raw_for(material: dict, digest: str) -> bytes:
    for raw in material["files"].values():
        import hashlib
        if hashlib.sha256(raw).hexdigest() == digest:
            return raw
    raise AssertionError("digest not found")


def test_relay_pairs_over_mtls_and_flask_stores_only_token_hash(tmp_path):
    relay, material, holder, sbc_calls, flask_calls = make_relay(tmp_path)
    result = relay.pair()
    assert result["device_id"] == "sbc-edge-01"
    assert result["public_key_id"] == protocol._public_key_id(material["public_key"])
    stored = protocol.device_store_path(tmp_path).read_text(encoding="utf-8")
    assert holder["token"] not in stored
    assert ("POST", "/pair/token") in sbc_calls
    assert ("POST", "/api/sbc/pair") in flask_calls
    assert stat.S_IMODE(protocol.device_store_path(tmp_path).stat().st_mode) == 0o600


def test_relay_publishes_state_and_candidates_only_through_loopback(tmp_path):
    relay, _, _, sbc_calls, flask_calls = make_relay(tmp_path)
    relay.pair()
    relay.publish_state()
    relay.publish_candidates()
    assert ("GET", "/scan/status") in sbc_calls
    assert ("GET", "/candidates") in sbc_calls
    assert ("POST", "/api/sbc/state") in flask_calls
    assert ("POST", "/api/sbc/candidates") in flask_calls
    assert all(path.startswith("/api/sbc/") for _, path in flask_calls)


def test_relay_verifies_bundle_stages_privately_and_cleans_up(tmp_path):
    relay, material, _, _, flask_calls = make_relay(tmp_path)
    relay.pair()
    result = relay.transfer_bundle()

    assert result["terminal_state"] == "COMPLETE"
    assert result["results"] == [{
        "file_id": material["file_id"],
        "status": "ingested",
        "assessment_id": "assessment_relay_001",
    }]
    assert flask_calls.count(("POST", "/api/sbc/ingest")) == 1
    assert ("POST", "/api/sbc/select") in flask_calls
    assert not (protocol.inbox_root(tmp_path) / "sbc-edge-01" / material["bundle"]["bundle_id"]).exists()
    replayed = json.loads(protocol.replay_store_path(tmp_path).read_text(encoding="utf-8"))
    assert material["bundle"]["bundle_id"] in replayed["used"]
    with pytest.raises(protocol.SbcProtocolError, match="already"):
        protocol.check_and_mark_bundle(tmp_path, material["bundle"]["bundle_id"], "sbc-edge-01", "sbc-demo")


def test_relay_fetch_sends_only_source_coordinates_and_uses_requested_session(tmp_path):
    relay, material, holder, sbc_calls, flask_calls = make_relay(tmp_path)

    result = relay.fetch(
        session="workspace-session", source_type="local",
        target=str(material["root"]),
    )

    assert ("POST", "/consent") in sbc_calls
    assert ("POST", "/scan") in sbc_calls
    assert ("POST", "/api/sbc/candidates") in flask_calls
    assert ("POST", "/api/sbc/ingest") in flask_calls
    assert holder["selection"]["session_name"] == "workspace-session"
    assert holder["selection"]["session_target"] == str(material["root"])
    assert holder["selection"]["selected_file_ids"] == [material["file_id"]]
    assert result["selected_count"] == 1
    assert result["results"][0]["status"] == "ingested"


def test_relay_revoke_drops_authorization(tmp_path):
    relay, _, holder, _, _ = make_relay(tmp_path)
    relay.pair()
    assert relay.revoke()["revoked"] is True
    assert not protocol.authenticate_device(tmp_path, "sbc-edge-01", "Bearer " + holder["token"])


def test_relay_config_requires_pinned_tls_and_loopback_bridge(tmp_path, monkeypatch):
    for name in ("ca.crt", "relay.crt", "relay.key"):
        (tmp_path / name).write_text("dummy", encoding="utf-8")
    monkeypatch.setenv("TRINETRA_SBC_ENABLED", "true")
    monkeypatch.setenv("SBC_DEVICE_HOST", "sbc.local")
    monkeypatch.setenv("SBC_DEVICE_CA_FILE", str(tmp_path / "ca.crt"))
    monkeypatch.setenv("SBC_DEVICE_CLIENT_CERT", str(tmp_path / "relay.crt"))
    monkeypatch.setenv("SBC_DEVICE_CLIENT_KEY", str(tmp_path / "relay.key"))
    monkeypatch.setenv("SBC_DEVICE_CERT_SHA256", "zz" * 32)
    with pytest.raises(SbcRelayError, match="fingerprint"):
        SbcRelayConfig.from_env(tmp_path)

    monkeypatch.setenv("SBC_DEVICE_CERT_SHA256", "ab" * 32)
    monkeypatch.setenv("TRINETRA_BRIDGE_BASE_URL", "http://relay-host.example:5000")
    with pytest.raises(SbcRelayError, match="loopback"):
        SbcRelayConfig.from_env(tmp_path)


def test_disabled_relay_refuses_every_operation(tmp_path):
    relay, _, _, _, _ = make_relay(tmp_path)
    relay.config = _config(tmp_path, enabled=False)
    with pytest.raises(SbcRelayError, match="disabled"):
        relay.pair()
