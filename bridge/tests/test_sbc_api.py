"""Loopback SBC API: pairing, redaction, guard, replay and Java hand-off."""

from __future__ import annotations

import json
import stat
from types import SimpleNamespace

import pytest

from bridge import app as app_module
from bridge import sbc_protocol as protocol
from bridge.tests.sbc_helpers import SECRET, make_sbc_material, make_session


@pytest.fixture
def sbc_client(tmp_path, monkeypatch):
    monkeypatch.setenv("TRINETRA_SBC_ENABLED", "true")
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(tmp_path))
    return app_module.app.test_client(), tmp_path


def _headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "X-Cortex-Sbc-Device": "sbc-edge-01",
    }


def _pair(client, root, public_key: str) -> str:
    protocol.stage_pairing_challenge(root, "sbc-edge-01", "123456", public_key)
    response = client.post("/api/sbc/pair", json={
        "device_id": "sbc-edge-01", "code": "123456", "public_key": public_key,
    })
    assert response.status_code == 201, response.get_data(as_text=True)
    return response.get_json()["token"]


def _java_result(session: str):
    return {
        "session": session,
        "assessment_id": "assessment_sbc_001",
        "device_id": "router",
        "vendor": "auto",
        "ingestion_method": "sbc_device",
        "total_checks": 1,
        "passed": 0,
        "failed": 1,
        "unrecognized_lines": [],
        "unrecognized_count": 0,
        "status": "ok",
    }


def test_sbc_routes_are_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("TRINETRA_SBC_ENABLED", raising=False)
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(tmp_path))
    client = app_module.app.test_client()
    assert client.get("/api/sbc/status").status_code == 404
    assert client.post("/api/sbc/pair", json={}).status_code == 404


def test_sdk_fetch_takes_only_session_and_source_coordinates(sbc_client, monkeypatch):
    client, root = sbc_client
    make_session(root, "sdk-session")
    calls: dict = {}

    class FakeRelay:
        def __init__(self, config):
            calls["config"] = config

        def fetch(self, **kwargs):
            calls["fetch"] = kwargs
            return {"bundle_id": "bun_fake0001", "session": kwargs["session"], "results": []}

    monkeypatch.setattr("bridge.sbc_relay.SbcRelayConfig", SimpleNamespace(from_env=lambda _: object()))
    monkeypatch.setattr("bridge.sbc_relay.SbcRelay", FakeRelay)

    response = client.post("/api/sbc/fetch", json={
        "session": "sdk-session",
        "source_type": "local",
        "target": "/srv/authorized-configs",
        "vendor": "auto",
    })
    assert response.status_code == 200, response.get_data(as_text=True)
    assert calls["fetch"] == {
        "session": "sdk-session",
        "source_type": "local",
        "target": "/srv/authorized-configs",
        "repo_subdir": None,
        "vendor": "auto",
    }
    assert response.get_json()["session"] == "sdk-session"

    missing = client.post("/api/sbc/fetch", json={
        "session": "unknown-session", "source_type": "local", "target": "/srv/configs",
    })
    assert missing.status_code == 404


def test_existing_loopback_and_origin_boundary_still_applies(sbc_client):
    client, _ = sbc_client
    assert client.get("/api/sbc/status", headers={"Host": "evil.example:5000"}).status_code == 403
    assert client.get("/api/sbc/status", environ_overrides={"REMOTE_ADDR": "10.0.0.4"}).status_code == 403
    assert client.get("/api/sbc/status", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.get("/api/sbc/status", headers={"Origin": "http://localhost:5173"}).status_code == 200


def test_pairing_returns_token_once_and_stores_only_hash(sbc_client):
    client, root = sbc_client
    material = make_sbc_material(root / "sbc")
    token = _pair(client, root, material["public_key"])
    stored = protocol.device_store_path(root).read_text(encoding="utf-8")
    assert token not in stored
    assert stat.S_IMODE(protocol.device_store_path(root).stat().st_mode) == 0o600
    assert protocol.authenticate_device(root, "sbc-edge-01", "Bearer " + token)


def test_candidates_are_published_without_raw_config(sbc_client):
    client, root = sbc_client
    material = make_sbc_material(root / "sbc")
    token = _pair(client, root, material["public_key"])

    published = client.post(
        "/api/sbc/candidates",
        json={"device_id": "sbc-edge-01", "manifest": material["candidates"]},
        headers=_headers(token),
    )
    assert published.status_code == 202, published.get_data(as_text=True)
    status = client.get("/api/sbc/status", query_string={"device_id": "sbc-edge-01"})
    assert status.status_code == 200
    body = status.get_data(as_text=True)
    assert "CANDIDATES_READY" in body
    assert SECRET not in body


def test_ingest_uses_authoritative_helper_with_sbc_device_and_blocks_replay(sbc_client, monkeypatch):
    client, root = sbc_client
    material = make_sbc_material(root / "sbc")
    token = _pair(client, root, material["public_key"])
    make_session(root, material["session"])
    staged = protocol.stage_bundle_files(
        root, "sbc-edge-01", material["bundle"]["bundle_id"], material["files"]
    )
    calls = []
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (
        calls.append((args, kwargs)) or (0, json.dumps(_java_result(material["session"])), "")
    ))

    response = client.post(
        "/api/sbc/ingest",
        json={"device_id": "sbc-edge-01", "bundle": material["bundle"], "file_id": material["file_id"]},
        headers={**_headers(token), "X-Cortex-Operation": "op_sbc_ingest_01"},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["ingestion_method"] == "sbc_device"
    assert response.get_json()["sbc_device"]["bundle_id"] == material["bundle"]["bundle_id"]
    assert calls and calls[0][0][0] == "TrinetraBridgeHelper"
    assert calls[0][0][1][-1] == "sbc_device"

    replay = client.post(
        "/api/sbc/ingest",
        json={"device_id": "sbc-edge-01", "bundle": material["bundle"], "file_id": material["file_id"]},
        headers=_headers(token),
    )
    assert replay.status_code == 409

    activity = (root / "sessions" / material["session"] / f"activity_{material['session']}.json").read_text(encoding="utf-8")
    assert SECRET not in activity
    assert "sbc_device" in activity
    protocol.cleanup_staged_files(staged)


def test_missing_session_is_404_and_does_not_burn_the_bundle(sbc_client, monkeypatch):
    client, root = sbc_client
    material = make_sbc_material(root / "sbc")
    token = _pair(client, root, material["public_key"])
    staged = protocol.stage_bundle_files(
        root, "sbc-edge-01", material["bundle"]["bundle_id"], material["files"]
    )
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (
        0, json.dumps(_java_result(material["session"])), ""
    ))
    payload = {"device_id": "sbc-edge-01", "bundle": material["bundle"], "file_id": material["file_id"]}

    missing = client.post("/api/sbc/ingest", json=payload, headers=_headers(token))
    assert missing.status_code == 404
    make_session(root, material["session"])
    retry = client.post("/api/sbc/ingest", json=payload, headers=_headers(token))
    assert retry.status_code == 200
    protocol.cleanup_staged_files(staged)


def test_java_error_is_opaque_and_tampered_bundle_is_rejected(sbc_client, monkeypatch):
    client, root = sbc_client
    material = make_sbc_material(root / "sbc")
    token = _pair(client, root, material["public_key"])
    make_session(root, material["session"])
    staged = protocol.stage_bundle_files(
        root, "sbc-edge-01", material["bundle"]["bundle_id"], material["files"]
    )
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (
        1, "", "/home/mystic/CORTEX/internal/helper/path leaked"
    ))
    payload = {"device_id": "sbc-edge-01", "bundle": material["bundle"], "file_id": material["file_id"]}
    failed = client.post("/api/sbc/ingest", json=payload, headers=_headers(token))
    assert failed.status_code == 500
    assert "internal/helper/path" not in failed.get_data(as_text=True)

    material2 = make_sbc_material(root / "sbc2", session="sbc-demo-2")
    make_session(root, material2["session"])
    staged2 = protocol.stage_bundle_files(
        root, "sbc-edge-01", material2["bundle"]["bundle_id"], material2["files"]
    )
    tampered = json.loads(json.dumps(material2["bundle"]))
    tampered["files"][0]["device_id"] = "evil;device"
    rejected = client.post("/api/sbc/ingest", json={
        "device_id": "sbc-edge-01", "bundle": tampered, "file_id": material2["file_id"],
    }, headers=_headers(token))
    assert rejected.status_code == 400
    protocol.cleanup_staged_files(staged)
    protocol.cleanup_staged_files(staged2)


def test_expensive_operation_guard_covers_sbc_ingest(sbc_client):
    client, root = sbc_client
    assert app_module.EXPENSIVE_OP_SLOTS.acquire(blocking=False)
    try:
        response = client.post("/api/sbc/ingest", json={}, headers=_headers("not-checked"))
        assert response.status_code == 429
        assert response.headers["Retry-After"]
    finally:
        app_module.EXPENSIVE_OP_SLOTS.release()


def test_unpaired_device_cannot_publish_state(sbc_client):
    client, _ = sbc_client
    response = client.post(
        "/api/sbc/state",
        json={"device_id": "sbc-edge-01", "schema": "cortex.sbc-scan-state.v1", "state": "SCANNING"},
        headers={"Authorization": "Bearer wrong", "X-Cortex-Sbc-Device": "sbc-edge-01"},
    )
    assert response.status_code == 401
