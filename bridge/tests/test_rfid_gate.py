"""UID-first RFID gate: nullable hash bind/verify, auth 0/1 and test/ ingestion."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bridge import app as app_module  # noqa: E402
from bridge import rfid_pipeline, rfid_store  # noqa: E402

FIRST_UID = "1122334455667788"


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    input_dir = tmp_path / "test"
    input_dir.mkdir()
    monkeypatch.setattr(rfid_store, "UID1", FIRST_UID)
    monkeypatch.setattr(rfid_store, "RFID_DB_PATH", tmp_path / "rfid_auth.db")
    monkeypatch.setattr(rfid_store, "FLAG_PATH", tmp_path / ".cortex" / "rfid-auth-flag.json")
    monkeypatch.setattr(rfid_store, "TEST_INPUT_DIR", input_dir)
    previous = app_module.app.config.get("TESTING")
    app_module.app.config["TESTING"] = True
    yield tmp_path
    app_module.app.config["TESTING"] = bool(previous)


def write_fixtures(input_dir):
    (input_dir / "r1-cisco.txt").write_text("hostname r1\nusername admin privilege 15\n", encoding="utf-8")
    (input_dir / "fw1-forti.cfg").write_text("config system global\nset hostname fw1\nend\n", encoding="utf-8")
    (input_dir / "README.md").write_text("# not a config\n", encoding="utf-8")
    (input_dir / "notes.bin").write_bytes(b"\x00\x01\x02")
    (input_dir / "empty.txt").write_text("", encoding="utf-8")
    (input_dir / ".hidden.txt").write_text("hostname hidden\n", encoding="utf-8")


def first_hash():
    return rfid_store.hash_uid(FIRST_UID)


class FakeRunners:
    """Records injected subprocess calls without starting Java."""

    def __init__(self, root):
        self.root = Path(root)
        self.trinetra = []
        self.java = []
        self.java_error_for = None

    def run_trinetra(self, args, timeout=None):
        self.trinetra.append(list(args))
        if len(args) >= 3 and args[0] == "-new":
            (self.root / "sessions" / args[1]).mkdir(parents=True, exist_ok=True)
        return 0, "ok", ""

    def run_java_helper(self, class_name, args, timeout=None):
        self.java.append((class_name, list(args)))
        if self.java_error_for and self.java_error_for in args:
            return 1, "", "simulated ingest failure"
        payload = {
            "session": args[1], "device_id": args[2], "vendor": "cisco",
            "assessment_id": "asm-fake", "total_checks": 7, "passed": 3,
            "failed": 1, "unrecognized_count": 0, "status": "ok",
        }
        return 0, json.dumps(payload), ""


def client():
    return app_module.app.test_client()


def tap(**overrides):
    payload = {"uid": FIRST_UID, "hash": first_hash(), "session": "rfid-demo"}
    payload.update(overrides)
    return client().post("/api/rfid/scan", json=payload)


def test_uid_and_hash_normalization():
    assert rfid_store.normalize_uid(FIRST_UID.lower()) == FIRST_UID
    assert rfid_store.normalize_uid("11:22:33:44:55:66:77:88") == FIRST_UID
    assert rfid_store.normalize_uid("zzzz") == ""
    assert rfid_store.normalize_uid(None) == ""

    digest = rfid_store.hash_uid(FIRST_UID)
    assert len(digest) == 64
    assert digest == rfid_store.hash_uid(FIRST_UID.lower())
    assert rfid_store.normalize_hash(f"sha256:{digest.upper()}") == digest
    assert rfid_store.normalize_hash("not-a-hash") == ""
    assert rfid_store.normalize_hash(None) == ""
    with pytest.raises(ValueError):
        rfid_store.hash_uid("bad uid")


def test_uid1_starts_unbound_and_first_tap_binds(isolated):
    cards = rfid_store.list_cards(mask=False)
    first = next(card for card in cards if card["uid"] == FIRST_UID)
    assert first["bound"] is False and first["hash"] is None

    first = rfid_store.evaluate_tap(FIRST_UID, first_hash(), session="bind")
    assert first["auth"] == 1 and first["reason"] == "first_bind"
    assert rfid_store.hash_uid(FIRST_UID) == first_hash()

    bound = next(card for card in rfid_store.list_cards(mask=False)
                 if card["uid"] == FIRST_UID)
    assert bound["bound"] is True and bound["hash"] == first_hash()
    assert bound["bound_at"]


def test_wrong_first_hash_is_denied_and_does_not_bind(isolated):
    denied = rfid_store.evaluate_tap(FIRST_UID, "f" * 64)
    assert denied["auth"] == 0 and denied["reason"] == "hash_mismatch"
    card = next(card for card in rfid_store.list_cards(mask=False)
                if card["uid"] == FIRST_UID)
    assert card["bound"] is False and card["hash"] is None
    assert rfid_store.evaluate_tap(FIRST_UID, first_hash())["reason"] == "first_bind"


def test_match_mismatch_unknown_and_revoked_decisions(isolated):
    digest = first_hash()
    assert rfid_store.evaluate_tap(FIRST_UID, digest)["reason"] == "first_bind"
    assert rfid_store.evaluate_tap(FIRST_UID, digest)["reason"] == "hash_match"

    wrong = rfid_store.evaluate_tap(FIRST_UID, "f" * 64)
    assert wrong["auth"] == 0 and wrong["reason"] == "hash_mismatch"
    unknown = rfid_store.evaluate_tap("FFFFFFFFFFFF", "a" * 64)
    assert unknown["auth"] == 0 and unknown["reason"] == "unknown_uid"
    malformed = rfid_store.evaluate_tap("not uid", "a" * 64)
    assert malformed["auth"] == 0 and malformed["reason"] == "invalid_uid"

    assert rfid_store.revoke_card(FIRST_UID)
    revoked = rfid_store.evaluate_tap(FIRST_UID, digest)
    assert revoked["auth"] == 0 and revoked["reason"] == "revoked_uid"

    decisions = [event["decision"] for event in rfid_store.recent_events(20)]
    assert decisions.count(1) == 2
    assert decisions.count(0) == 4
    assert all("decision" in event for event in rfid_store.recent_events())


def test_provision_unbind_and_rebind(isolated):
    uid = "04AA11BB22CC33"
    card = rfid_store.provision_card(uid, label="Lab reader")
    assert card["uid"] == uid and card["bound"] is False
    digest = rfid_store.hash_uid(uid)
    assert rfid_store.evaluate_tap(uid, digest)["auth"] == 1
    assert rfid_store.unbind_card(uid)
    assert next(card for card in rfid_store.list_cards(mask=False)
                if card["uid"] == uid)["bound"] is False
    assert rfid_store.evaluate_tap(uid, digest)["reason"] == "first_bind"
    assert not rfid_store.unbind_card("ABCDEF12")


def test_discovery_skips_readme_binary_hidden_and_empty(isolated):
    write_fixtures(isolated / "test")
    discovered = rfid_store.discover_input_files()
    assert [item["filename"] for item in discovered] == ["fw1-forti.cfg", "r1-cisco.txt"]
    assert [item["vendor"] for item in discovered] == ["FortiOS", "Cisco"]
    assert all(item["sha256"] and item["device_id"] for item in discovered)


def test_unknown_uid_returns_auth_zero_without_trigger(isolated, monkeypatch):
    write_fixtures(isolated / "test")
    runners = FakeRunners(isolated)
    monkeypatch.setattr(app_module, "run_trinetra", runners.run_trinetra)
    monkeypatch.setattr(app_module, "run_java_helper", runners.run_java_helper)

    response = tap(uid="FFFFFFFFFFFF", hash=rfid_store.hash_uid("FFFFFFFFFFFF"))
    assert response.status_code == 200
    body = response.get_json()
    assert body["auth"] == 0 and body["authorized"] is False
    assert body["reason"] == "unknown_uid" and body["uid"] == "FFFFFFFFFFFF"
    assert not Path(rfid_store.FLAG_PATH).exists()
    assert runners.trinetra == [] and runners.java == []
    event = rfid_store.recent_events(1)[0]
    assert event["decision"] == 0 and event["reason"] == "unknown_uid"


def test_invalid_hash_and_session_return_auth_zero(isolated):
    bad_hash = tap(hash="abc")
    assert bad_hash.status_code == 200
    assert bad_hash.get_json()["auth"] == 0
    assert bad_hash.get_json()["reason"] == "invalid_hash"
    assert rfid_store.recent_events(1)[0]["reason"] == "invalid_hash"

    bad_session = tap(session="../escape")
    assert bad_session.status_code == 400
    assert bad_session.get_json()["auth"] == 0

    invalid_run_tests = tap(run_tests="yes")
    assert invalid_run_tests.status_code == 400
    assert invalid_run_tests.get_json()["auth"] == 0
    assert not Path(rfid_store.FLAG_PATH).exists()


def test_first_tap_binds_and_triggers_flag_ingest_and_tests(isolated, monkeypatch):
    write_fixtures(isolated / "test")
    runners = FakeRunners(isolated)
    monkeypatch.setattr(app_module, "run_trinetra", runners.run_trinetra)
    monkeypatch.setattr(app_module, "run_java_helper", runners.run_java_helper)

    response = tap(run_tests=True)
    assert response.status_code == 200
    body = response.get_json()
    assert body["auth"] == 1 and body["authorized"] is True
    assert body["reason"] == "first_bind"
    assert body["uid"] == FIRST_UID
    assert body["status"] == "completed"
    assert body["flag"].startswith("CORTEX-RFID-")
    assert body["files_discovered"] == 2 and body["files_ingested"] == 2
    assert body["files_failed"] == 0 and body["tests_executed"] == 2
    assert [device["device_id"] for device in body["devices"]] == [
        "fw1-forti", "r1-cisco",
    ]
    assert [device["vendor"] for device in body["devices"]] == ["cisco", "cisco"]

    assert runners.trinetra[0] == [
        "-new", "rfid-demo", "RFID-triggered assessment of " + str(rfid_store.TEST_INPUT_DIR),
    ]
    assert [call[1][0] for call in runners.java] == ["ingest-config"] * 2
    assert [call[1][3] for call in runners.java] == ["FortiOS", "Cisco"]
    assert all(call[1][8] == "config_upload" for call in runners.java)
    stat_calls = [args for args in runners.trinetra if args[0] == "-stat"]
    assert len(stat_calls) == 2
    assert stat_calls[0][:3] == ["-stat", "run-all", "rfid-demo"]

    flag_file = Path(rfid_store.FLAG_PATH)
    assert oct(flag_file.stat().st_mode & 0o777) == "0o600"
    flag = json.loads(flag_file.read_text(encoding="utf-8"))
    assert flag["flag"] == body["flag"]
    assert flag["uid"] == FIRST_UID
    assert flag["status"] == "active"
    assert rfid_store.get_flag("rfid-demo")["status"] == "completed"
    reasons = [event["reason"] for event in rfid_store.recent_events(10)]
    assert "first_bind" in reasons


def test_later_matching_tap_authorized_and_mismatch_denied(isolated, monkeypatch):
    write_fixtures(isolated / "test")
    runners = FakeRunners(isolated)
    monkeypatch.setattr(app_module, "run_trinetra", runners.run_trinetra)
    monkeypatch.setattr(app_module, "run_java_helper", runners.run_java_helper)

    assert tap(session="first").get_json()["auth"] == 1
    matching = tap(session="second")
    assert matching.get_json()["reason"] == "hash_match"
    assert matching.get_json()["auth"] == 1

    java_calls = len(runners.java)
    flag_path = Path(rfid_store.FLAG_PATH)
    before = flag_path.read_text(encoding="utf-8")
    mismatch = tap(hash="0" * 64, session="third")
    assert mismatch.status_code == 200
    assert mismatch.get_json()["auth"] == 0
    assert mismatch.get_json()["reason"] == "hash_mismatch"
    assert len(runners.java) == java_calls
    assert flag_path.read_text(encoding="utf-8") == before
    assert rfid_store.recent_events(1)[0]["reason"] == "hash_mismatch"


def test_default_scan_runs_config_checks_without_live_scripts(isolated, monkeypatch):
    write_fixtures(isolated / "test")
    runners = FakeRunners(isolated)
    monkeypatch.setattr(app_module, "run_trinetra", runners.run_trinetra)
    monkeypatch.setattr(app_module, "run_java_helper", runners.run_java_helper)

    body = tap(session="default-scan").get_json()
    assert body["files_ingested"] == 2
    assert body["tests_executed"] == 0 and body["tests_skipped"] == 2
    assert len([args for args in runners.trinetra if args[0] == "-stat"]) == 0
    assert all(call[1][3] in {"Cisco", "FortiOS"} for call in runners.java)


def test_partial_ingest_keeps_processing_other_files(isolated, monkeypatch):
    write_fixtures(isolated / "test")
    runners = FakeRunners(isolated)
    runners.java_error_for = "fw1-forti"
    monkeypatch.setattr(app_module, "run_trinetra", runners.run_trinetra)
    monkeypatch.setattr(app_module, "run_java_helper", runners.run_java_helper)

    body = tap(session="partial-scan").get_json()
    assert body["status"] == "partial"
    assert body["files_ingested"] == 1 and body["files_failed"] == 1
    assert body["devices"][0]["status"] == "failed"
    assert body["devices"][1]["status"] == "ingested"
    assert rfid_store.get_flag("partial-scan")["status"] == "partial"


def test_status_exposes_hardcoded_directory_and_masks_cards(isolated):
    write_fixtures(isolated / "test")
    response = client().get("/api/rfid/status")
    assert response.status_code == 200
    body = response.get_json()
    assert body["input_dir"] == str(isolated / "test")
    assert [item["filename"] for item in body["input_files"]] == [
        "fw1-forti.cfg", "r1-cisco.txt",
    ]
    assert body["uid1"] == FIRST_UID
    assert body["uid1_hash"] == first_hash()
    assert all(card["hash"] == "unbound" or "..." in card["hash"]
               for card in body["cards"])
    assert body["flag"]["status"] == "locked"


def test_pipeline_reports_failure_without_input_files(isolated):
    runners = FakeRunners(isolated)
    summary = rfid_pipeline.run_rfid_scan(
        FIRST_UID, first_hash(), "empty-scan", runners.run_trinetra,
        runners.run_java_helper, isolated,
    )
    assert summary["uid"] == FIRST_UID
    assert summary["status"] == "failed"
    assert summary["files_discovered"] == 0
    assert runners.trinetra == [] and runners.java == []


def test_empty_uid1_seeds_no_card(isolated, monkeypatch):
    monkeypatch.setattr(rfid_store, "UID1", "")
    assert rfid_store.uid1() == ""
    assert rfid_store.uid1_hash() == ""
    assert rfid_store.list_cards() == []
    body = client().get("/api/rfid/status").get_json()
    assert body["uid1"] == "" and body["uid1_hash"] == ""


def test_sbc_client_derives_matching_hash_and_posts_uid_tap(monkeypatch):
    import importlib.util

    path = ROOT / "tools" / "sbc_rfid_tap.py"
    spec = importlib.util.spec_from_file_location("sbc_rfid_tap", path)
    client_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client_module)

    assert client_module.canonical_uid("11:22:33:44:55:66:77:88") == FIRST_UID
    assert client_module.derive_hash(FIRST_UID) == first_hash()

    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"auth": 1, "reason": "first_bind", "message": "ok"}).encode("utf-8")

    def fake_urlopen(request, timeout=None, context=None):
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return FakeResponse()

    monkeypatch.setattr(client_module.urllib.request, "urlopen", fake_urlopen)
    result = client_module.tap("https://laptop.local:5000", FIRST_UID.lower())

    assert result["auth"] == 1
    assert captured["url"] == "https://laptop.local:5000/api/rfid/scan"
    assert captured["method"] == "POST"
    assert captured["body"]["uid"] == FIRST_UID
    assert captured["body"]["hash"] == first_hash()
    assert captured["body"]["source"] == "sbc-https"


def test_lan_peer_can_reach_rfid_endpoints_with_lan_host(isolated):
    response = client().get(
        "/api/rfid/status",
        base_url="http://172.20.56.165:5000",
        environ_base={"REMOTE_ADDR": "172.20.56.166"},
    )
    assert response.status_code == 200
    assert response.get_json()["uid1"] == FIRST_UID


def test_lan_peer_stays_blocked_from_non_rfid_api(isolated):
    response = client().get(
        "/api/health",
        base_url="http://172.20.56.165:5000",
        environ_base={"REMOTE_ADDR": "172.20.56.166"},
    )
    assert response.status_code == 403


def test_public_peer_stays_blocked_from_rfid_api(isolated):
    response = client().get(
        "/api/rfid/status",
        base_url="http://172.20.56.165:5000",
        environ_base={"REMOTE_ADDR": "8.8.8.8"},
    )
    assert response.status_code == 403
