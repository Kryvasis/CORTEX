"""SBC transfer protocol: pairing, replay, caps, signatures and private staging."""

from __future__ import annotations

import json
import stat
from datetime import datetime, timedelta, timezone

import pytest

from bridge import sbc_protocol as protocol
from bridge.tests.sbc_helpers import SECRET, make_sbc_material


def _fixed_now():
    return datetime(2026, 11, 28, 10, 15, 0, tzinfo=timezone.utc)


def test_pairing_is_one_time_and_burns_wrong_material(tmp_path):
    material = make_sbc_material(tmp_path)
    protocol.stage_pairing_challenge(tmp_path, "sbc-edge-01", "123456", material["public_key"], now=_fixed_now())

    with pytest.raises(protocol.SbcProtocolError):
        protocol.consume_pairing_challenge(tmp_path, "sbc-edge-01", "000000", material["public_key"], now=_fixed_now())
    consumed = protocol.consume_pairing_challenge(
        tmp_path, "sbc-edge-01", "123456", material["public_key"], now=_fixed_now()
    )
    assert consumed["public_key"] == material["public_key"]
    with pytest.raises(protocol.SbcProtocolError):
        protocol.consume_pairing_challenge(tmp_path, "sbc-edge-01", "123456", material["public_key"], now=_fixed_now())


def test_pairing_expires_and_rejects_wrong_public_key(tmp_path):
    material = make_sbc_material(tmp_path)
    protocol.stage_pairing_challenge(tmp_path, "sbc-edge-01", "654321", material["public_key"], now=_fixed_now())
    with pytest.raises(protocol.SbcProtocolError, match="expired"):
        protocol.consume_pairing_challenge(
            tmp_path, "sbc-edge-01", "654321", material["public_key"],
            now=_fixed_now() + timedelta(seconds=301),
        )

    protocol.stage_pairing_challenge(tmp_path, "sbc-edge-01", "111111", material["public_key"], now=_fixed_now())
    other = make_sbc_material(tmp_path / "other", device_id="sbc-edge-02")
    with pytest.raises(protocol.SbcProtocolError):
        protocol.consume_pairing_challenge(tmp_path, "sbc-edge-01", "111111", other["public_key"], now=_fixed_now())


def test_token_is_stored_only_as_hash_and_revoke_is_immediate(tmp_path):
    material = make_sbc_material(tmp_path)
    issued = protocol.issue_device_token(tmp_path, "sbc-edge-01", material["public_key"])
    stored = protocol.device_store_path(tmp_path).read_text(encoding="utf-8")
    assert issued["token"] not in stored
    assert stat.S_IMODE(protocol.device_store_path(tmp_path).stat().st_mode) == 0o600
    assert protocol.authenticate_device(tmp_path, "sbc-edge-01", "Bearer " + issued["token"])
    assert not protocol.authenticate_device(tmp_path, "sbc-edge-01", "Bearer wrong-token")
    assert protocol.revoke_device(tmp_path, "sbc-edge-01") is True
    assert not protocol.authenticate_device(tmp_path, "sbc-edge-01", "Bearer " + issued["token"])


def test_candidate_manifest_rejects_raw_material_and_path_escape(tmp_path):
    material = make_sbc_material(tmp_path)
    assert protocol.validate_candidate_manifest(material["candidates"])["schema"] == "cortex.sbc-candidates.v1"

    escaped = json.loads(json.dumps(material["candidates"]))
    escaped["files"][0]["relative_path"] = "../outside.cfg"
    with pytest.raises(protocol.SbcProtocolError):
        protocol.validate_candidate_manifest(escaped)

    leaked = json.loads(json.dumps(material["candidates"]))
    leaked["files"][0]["content"] = SECRET
    with pytest.raises(protocol.SbcProtocolError):
        protocol.validate_candidate_manifest(leaked)


def test_github_candidate_source_must_be_canonical_https_and_commit_pinned(tmp_path):
    material = make_sbc_material(tmp_path)
    github = json.loads(json.dumps(material["candidates"]))
    github["source"] = {
        "source_type": "github",
        "local_root": None,
        "repo_url": "https://github.com/acme/net-configs.git",
        "repo_subdir": "configs",
        "resolved_commit": "a" * 40,
    }
    assert protocol.validate_candidate_manifest(github)["source"]["source_type"] == "github"

    invalid_sources = [
        ("repo_url", "https://github.com/acme/net-configs"),
        ("repo_url", "http://github.com/acme/net-configs.git"),
        ("repo_url", "https://gitlab.com/acme/net-configs.git"),
        ("repo_subdir", "../outside"),
        ("repo_subdir", "/etc"),
        ("resolved_commit", "not-a-sha"),
    ]
    for field, value in invalid_sources:
        candidate = json.loads(json.dumps(github))
        candidate["source"][field] = value
        with pytest.raises(protocol.SbcProtocolError):
            protocol.validate_candidate_manifest(candidate)


def test_bundle_signature_consent_hash_and_caps_are_enforced(tmp_path):
    material = make_sbc_material(tmp_path)
    normalized = protocol.validate_bundle(
        material["bundle"], material["files"], material["public_key"], now=_fixed_now()
    )
    assert normalized["device_id"] == "sbc-edge-01"
    assert normalized["session"] == "sbc-demo"
    assert SECRET not in json.dumps(material["bundle"])

    tampered_file = dict(material["files"])
    tampered_file[material["file_id"]] = b"hostname changed\n"
    with pytest.raises(protocol.SbcProtocolError, match="hash"):
        protocol.validate_bundle(material["bundle"], tampered_file, material["public_key"], now=_fixed_now())

    tampered_bundle = json.loads(json.dumps(material["bundle"]))
    tampered_bundle["files"][0]["device_id"] = "evil;device"
    with pytest.raises(protocol.SbcProtocolError):
        protocol.validate_bundle(tampered_bundle, material["files"], material["public_key"], now=_fixed_now())

    expired_consent = json.loads(json.dumps(material["bundle"]))
    expired_consent["consent"]["expires_at"] = "2020-01-01T00:00:00Z"
    with pytest.raises(protocol.SbcProtocolError):
        protocol.validate_bundle(expired_consent, material["files"], material["public_key"], now=_fixed_now())


def test_replay_cache_allows_one_ingest_per_bundle(tmp_path):
    material = make_sbc_material(tmp_path)
    bundle_id = material["bundle"]["bundle_id"]
    protocol.check_and_mark_bundle(tmp_path, bundle_id, "sbc-edge-01", "sbc-demo")
    with pytest.raises(protocol.SbcProtocolError, match="already"):
        protocol.check_and_mark_bundle(tmp_path, bundle_id, "sbc-edge-01", "sbc-demo")
    assert stat.S_IMODE(protocol.replay_store_path(tmp_path).stat().st_mode) == 0o600


def test_staged_files_are_private_and_cleanup_removes_them(tmp_path):
    material = make_sbc_material(tmp_path)
    bundle_id = material["bundle"]["bundle_id"]
    staged = protocol.stage_bundle_files(
        tmp_path, "sbc-edge-01", bundle_id, material["files"]
    )
    path = staged[material["file_id"]]
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == material["raw"]
    protocol.cleanup_staged_files(staged)
    assert not path.exists()
