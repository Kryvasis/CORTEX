"""Advisory assistant: sanitized digest, loopback OpenCode calls, safe replies."""

from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest

from bridge import app as app_module
from bridge import assistant_api

SESSION = "chat-demo"
DIGEST = "b" * 64
RAW_LINE = "enable secret SUPERSECRET-config-line"
TEMP_PATH = "/tmp/private-staging/router.cfg"
TOKEN = "opencode-browser-must-never-see-this"


@pytest.fixture(autouse=True)
def _use_opencode(monkeypatch):
    """These tests cover the OpenCode provider and must never call out."""
    monkeypatch.setenv("CORTEX_GUIDE_PROVIDER", "opencode")


def _write_json(path: Path, payload, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    if private:
        path.chmod(0o600)


def _make_root(tmp_path: Path) -> Path:
    root = tmp_path
    (root / "config").mkdir(exist_ok=True)
    (root / "stat_scripts").mkdir(exist_ok=True)
    (root / "stat_scripts" / "V-001.sh").write_text("#!/bin/bash\necho fail\n", encoding="utf-8")
    (root / "1_classification.csv").write_text(
        "code,test_name,category,tool_or_method\n"
        "V-001,Weak TLS/SSL version,tool_parsing,testssl.sh\n"
        "V-002,Audit logging disabled,custom_script,local\n",
        encoding="utf-8",
    )
    _write_json(root / "2_static_map.json", {
        "V-001": {"name": "Weak TLS/SSL version", "category": "tool_parsing", "script": "V-001.sh",
                  "decision_rule": {"method": "grep_absent"}, "default_severity": "High"},
        "V-002": {"name": "Audit logging disabled", "category": "custom_script", "script": "V-002.sh",
                  "decision_rule": {"method": "grep_present"}, "default_severity": "Low"},
    })
    (root / "3_decision_engine.csv").write_text(
        "code,test_name,category,tool,script,eval_method,pass_criteria,fail_criteria,default_severity,fallback_method,requires_external_tool\n"
        "V-001,Weak TLS/SSL version,tool_parsing,testssl.sh,V-001.sh,grep_absent,TLS1.2+,old TLS,High,manual_review_required,true\n"
        "V-002,Audit logging disabled,custom_script,V-002.sh,grep_present,logs present,logs absent,Low,manual_review_required,false\n",
        encoding="utf-8",
    )
    _write_json(root / "config" / "compliance_manifest.json", {
        "V-001": {"description": "Weak TLS/SSL version", "frameworks": {"NIST_800-53": ["SC-8"]}},
        "V-002": {"description": "Audit logging disabled", "frameworks": {"CIS": ["CIS-v8-3.10"]}},
    })

    session_dir = root / "sessions" / SESSION
    assessments = session_dir / "artifacts" / "assessments"
    assessments.mkdir(parents=True)
    _write_json(session_dir / f"{SESSION}.json", {
        "session_name": SESSION,
        "api_token": TOKEN,
        "raw_config": RAW_LINE,
        "findings": [{
            "v_code": "V-001", "test_code": "V-001", "test_name": "Weak TLS/SSL version",
            "device_id": "edge-01", "assessment_id": "asm-demo",
            "evidence_reason": "insecure_tls_directive", "finding_class": "verified fail",
            "default_severity": "High", "verdict": "fail",
        }],
        "device_vendors": {"edge-01": "Cisco"},
        "device_ingestion": {"edge-01": {"method": "sbc_device", "filename": "router.cfg"}},
        "device_details": {"edge-01": {"serial_number": "FTX123"}},
        "removed_devices": {},
        "device_scope_history": [],
    })
    _write_json(session_dir / f"brain_state_{SESSION}.json", {
        "normalized_results": [{
            "device_id": "edge-01", "vendor": "Cisco", "test_id": "V-001",
            "normalized_result": "fail", "assessment_id": "asm-demo",
            "config_sha256": DIGEST, "chain_hash": "c" * 64,
            "evidence_lines": [RAW_LINE],
            "finding_class": "verified fail", "ingestion_method": "sbc_device",
        }],
        "chain_hash": "c" * 64,
        "subprocess_stdout": RAW_LINE,
    })
    _write_json(assessments / "asm-demo.json", {
        "assessment_id": "asm-demo", "session": SESSION, "device_id": "edge-01",
        "vendor": "Cisco", "config_sha256": DIGEST, "ingestion_method": "sbc_device",
        "source_filename": TEMP_PATH, "started_at": "2026-11-28T10:30:00Z",
    })
    return root


def _client(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(root))
    assistant_api._URL_CACHE.clear()
    for name in ("CORTEX_OPENCODE_URL", "CORTEX_OPENCODE_TOKEN",
                 "CORTEX_OPENCODE_PASSWORD", "OPENCODE_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    return root, app_module.app.test_client()


def _stub(monkeypatch, calls, *, agent=True, messages=None, failure=None):
    def opencode(method, path, payload=None, params=None):
        calls.append((method, path, payload, params))
        if failure is not None and (path, method) in failure:
            raise failure[(path, method)]
        if path == "/api/info":
            return {"version": "2.4.2"}
        if path == "/api/agent":
            return {"data": [{"name": "cortex-guide", "mode": "all"}] if agent else []}
        if path == "/api/session" and method == "POST":
            return {"data": {"id": "ses_chat1"}}
        if path.endswith("/message") and method == "GET":
            return {"data": messages or [], "cursor": {"next": None}}
        return {"data": {"id": "msg_queued"}}
    monkeypatch.setattr(assistant_api, "_opencode_request", opencode)


def test_agent_definition_is_read_only_and_chat_selectable():
    root = Path(__file__).resolve().parents[2]
    text = (root / ".opencode" / "agents" / "cortex-guide.md").read_text(encoding="utf-8")

    assert "description: Explains recorded Cortex assessment evidence from the evidence graph" in text
    assert "mode: all" in text
    assert "steps: 8" in text
    assert '- action: "*"' in text
    assert 'resource: "*"' in text
    assert "effect: deny" in text
    assert 'resource: "docs/**"' in text
    assert 'resource: ".cortex/assistant-digests/**"' in text
    assert "never call\nnot_tested a Java verdict" in text
    assert "Never invent a verdict" in text
    assert "not a compliance certification" in text


def test_digest_is_sanitized_and_grounded_in_recorded_artifacts(tmp_path, monkeypatch):
    root, _ = _client(tmp_path, monkeypatch)
    digest = assistant_api.build_digest(root, SESSION)

    assert "# Cortex advisory digest — chat-demo" in digest
    assert assistant_api.evidence_graph.CLAIM_BOUNDARY in digest
    assert "not_tested is not a Java verdict" in digest
    assert "Catalog checks: 2" in digest
    assert "Recorded verdicts: 1" in digest
    assert "Graph-derived not_tested: 1" in digest
    assert "fail=1" in digest
    assert "insecure_tls_directive" in digest
    assert "CHK:V-001" in digest
    assert "VER:catalog:V-002" in digest
    assert "CTL:NIST_800-53:SC-8" in digest

    for secret in (RAW_LINE, TEMP_PATH, TOKEN, "FTX123", "subprocess_stdout", "api_token", "raw_config"):
        assert secret not in digest


def test_digest_file_is_atomic_private_and_replaced(tmp_path, monkeypatch):
    root, _ = _client(tmp_path, monkeypatch)
    path = assistant_api.write_digest(root, SESSION)
    first = path.read_text(encoding="utf-8")

    assert path == root / ".cortex" / "assistant-digests" / f"{SESSION}.md"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    assistant_api.write_digest(root, SESSION)
    assert path.read_text(encoding="utf-8") == first
    assert not list(path.parent.glob("*.tmp"))


def test_health_checks_info_and_named_agent(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    calls = []
    _stub(monkeypatch, calls)

    response = client.get("/api/assistant/health")
    assert response.status_code == 200
    assert response.get_json() == {"opencode": True, "agent": "cortex-guide"}
    assert [call[1] for call in calls[:2]] == ["/api/info", "/api/agent"]


@pytest.mark.parametrize("agent,failure", [
    (False, None),
    (True, {("/api/info", "GET"): assistant_api.AssistantError()}),
    (True, {("/api/agent", "GET"): assistant_api.AssistantError()}),
])
def test_health_fails_closed_without_named_agent(tmp_path, monkeypatch, agent, failure):
    _, client = _client(tmp_path, monkeypatch)
    _stub(monkeypatch, [], agent=agent, failure=failure)

    response = client.get("/api/assistant/health")
    assert response.status_code == 503
    assert set(response.get_json()) == {"error"}
    assert TOKEN not in response.get_data(as_text=True)


def test_session_creation_stores_private_mapping_and_digest(tmp_path, monkeypatch):
    root, client = _client(tmp_path, monkeypatch)
    calls = []
    _stub(monkeypatch, calls)

    response = client.post("/api/assistant/session", json={"session": SESSION})
    assert response.status_code == 200
    assert response.get_json() == {"assistant_session_id": "ses_chat1", "agent": "cortex-guide"}

    creation = next(call for call in calls if call[1] == "/api/session")
    assert creation[2] == {
        "title": "Cortex chat-demo",
        "agent": "cortex-guide",
        "location": {"directory": str(root)},
        "metadata": {"cortex_session": SESSION},
    }
    state = assistant_api.state_path(root)
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert json.loads(state.read_text(encoding="utf-8"))["sessions"][SESSION]["id"] == "ses_chat1"
    assert stat.S_IMODE(assistant_api.digest_path(root, SESSION).stat().st_mode) == 0o600

    calls.clear()
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200
    assert not any(call[1] == "/api/session" for call in calls)


def test_session_creation_rejects_invalid_and_unknown_sessions(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    _stub(monkeypatch, [])

    assert client.post("/api/assistant/session", json={"session": "bad;name"}).status_code == 400
    assert client.post("/api/assistant/session", json={}).status_code == 400
    assert client.post("/api/assistant/session", json={"session": "missing"}).status_code == 404


def test_message_queue_attaches_sanitized_digest_only(tmp_path, monkeypatch):
    root, client = _client(tmp_path, monkeypatch)
    calls = []
    _stub(monkeypatch, calls)
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200
    calls.clear()

    response = client.post("/api/assistant/message", json={
        "session": SESSION,
        "text": "What did V-001 show?\x00",
        "message_id": "msg_1",
    })
    assert response.status_code == 202
    assert response.get_json() == {"message_id": "msg_1", "status": "queued"}

    prompt = next(call for call in calls if call[1].endswith("/prompt"))
    assert prompt[2]["id"] == "msg_1"
    assert prompt[2]["text"] == "What did V-001 show?"
    assert prompt[2]["files"] == [{
        "uri": f"file:{(root / '.cortex' / 'assistant-digests' / f'{SESSION}.md').resolve().as_posix()}",
        "name": "cortex-digest.md",
    }]


def test_message_queue_validates_session_text_and_identifier(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    _stub(monkeypatch, [])

    assert client.post("/api/assistant/message", json={"session": SESSION, "text": "hi"}).status_code == 409
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200
    assert client.post("/api/assistant/message", json={"session": SESSION, "text": " "}).status_code == 400
    assert client.post("/api/assistant/message", json={
        "session": SESSION, "text": "x" * 5000,
    }).status_code == 400
    assert client.post("/api/assistant/message", json={
        "session": SESSION, "text": "hi", "message_id": "bad|id",
    }).status_code == 400


def test_message_read_returns_only_assistant_text_after_cursor(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    messages = [
        {"id": "msg_u", "type": "user", "text": "raw question"},
        {"id": "msg_a1", "type": "assistant", "content": [
            {"type": "text", "text": "V-001 failed."},
            {"type": "tool", "text": "hidden tool trace"},
        ]},
        {"id": "msg_a2", "type": "assistant", "content": [
            {"type": "text", "text": "not_tested is graph-derived."},
        ]},
        {"id": "msg_u2", "type": "user", "text": "another raw question"},
        {"id": "msg_a3", "type": "assistant", "content": [
            {"type": "text", "text": "Graph is a derived view."},
        ]},
    ]
    calls = []
    _stub(monkeypatch, calls, messages=messages)
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200

    response = client.get(f"/api/assistant/message?session={SESSION}")
    assert response.status_code == 200
    body = response.get_json()
    assert [item["id"] for item in body["messages"]] == ["msg_a1", "msg_a2", "msg_a3"]
    assert all(item["role"] == "assistant" for item in body["messages"])
    assert "hidden tool trace" not in response.get_data(as_text=True)
    assert "raw question" not in response.get_data(as_text=True)

    calls.clear()
    after = client.get(f"/api/assistant/message?session={SESSION}&after=msg_a1")
    assert [item["id"] for item in after.get_json()["messages"]] == ["msg_a2", "msg_a3"]
    assert ("POST", "/api/experimental/session/ses_chat1/wait", None, None) in calls


def test_expired_session_is_cleared_and_network_errors_are_generic(tmp_path, monkeypatch):
    root, client = _client(tmp_path, monkeypatch)
    _stub(monkeypatch, [])
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200

    def expired(method, path, payload=None, params=None):
        if path.endswith("/prompt"):
            raise assistant_api.AssistantError(status=404)
        return {"data": {"id": "msg_queued"}}
    monkeypatch.setattr(assistant_api, "_opencode_request", expired)
    response = client.post("/api/assistant/message", json={"session": SESSION, "text": "hello"})
    assert response.status_code == 409
    assert assistant_api._assistant_id(root, SESSION) is None

    _stub(monkeypatch, [])
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200

    def offline(method, path, payload=None, params=None):
        raise assistant_api.AssistantError("host /secret/path and token " + TOKEN)
    monkeypatch.setattr(assistant_api, "_opencode_request", offline)
    response = client.get(f"/api/assistant/message?session={SESSION}")
    assert response.status_code == 503
    assert set(response.get_json()) == {"error"}
    assert TOKEN not in response.get_data(as_text=True)


def test_opencode_base_url_is_loopback_only_and_token_stays_server_side(monkeypatch):
    monkeypatch.setenv("CORTEX_OPENCODE_TOKEN", TOKEN)
    monkeypatch.setenv("CORTEX_OPENCODE_URL", "http://127.0.0.1:4096")
    captured = {}

    class FakeResponse:
        status_code = 200
        content = b"{}"
        def json(self):
            return {}

    def fake_request(method, url, **kwargs):
        captured.update(url=url, headers=kwargs["headers"], timeout=kwargs["timeout"])
        return FakeResponse()

    monkeypatch.setattr(assistant_api._HTTP, "request", fake_request)
    assistant_api._opencode_request("GET", "/api/info")
    assert captured["url"] == "http://127.0.0.1:4096/api/info"
    assert captured["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert captured["timeout"] == 30

    for url in ("http://example.test", "http://127.0.0.1.evil.test", "https://127.0.0.1",
                "http://user:pass@127.0.0.1", "http://127.0.0.1:4096/path"):
        monkeypatch.setenv("CORTEX_OPENCODE_URL", url)
        with pytest.raises(assistant_api.AssistantError):
            assistant_api._opencode_base_url()


def test_service_url_is_discovered_from_cli_status_and_cached(tmp_path, monkeypatch):
    assistant_api._URL_CACHE.clear()
    monkeypatch.delenv("CORTEX_OPENCODE_URL", raising=False)

    class Completed:
        stdout = "background service not running\nhttp://127.0.0.1:49374\n"

    runs = []
    monkeypatch.setattr(assistant_api.shutil, "which", lambda _: "/usr/bin/opencode")
    monkeypatch.setattr(assistant_api.subprocess, "run",
                        lambda *args, **kwargs: runs.append(args) or Completed())

    assert assistant_api._opencode_base_url() == "http://127.0.0.1:49374"
    assert assistant_api._opencode_base_url() == "http://127.0.0.1:49374"
    assert len(runs) == 1


def test_local_service_password_is_used_as_basic_auth(tmp_path, monkeypatch):
    config = tmp_path / "xdg" / "opencode"
    config.mkdir(parents=True)
    (config / "service.json").write_text(json.dumps({"password": "local-only-secret"}), encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("CORTEX_OPENCODE_URL", "http://127.0.0.1:4096")
    for name in ("CORTEX_OPENCODE_TOKEN", "CORTEX_OPENCODE_PASSWORD", "OPENCODE_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    captured = {}

    class FakeResponse:
        status_code = 200
        content = b"{}"
        def json(self):
            return {}

    def fake_request(method, url, **kwargs):
        captured.update(url=url, headers=kwargs["headers"])
        return FakeResponse()

    monkeypatch.setattr(assistant_api._HTTP, "request", fake_request)
    assistant_api._opencode_request("GET", "/api/info")

    expected = "Basic " + base64.b64encode(b"opencode:local-only-secret").decode("ascii")
    assert captured["headers"]["Authorization"] == expected
    assert "local-only-secret" not in captured["url"]


def test_health_lists_agents_in_the_project_directory(tmp_path, monkeypatch):
    root, client = _client(tmp_path, monkeypatch)
    calls = []
    _stub(monkeypatch, calls)

    assert client.get("/api/assistant/health").status_code == 200
    agent_call = next(call for call in calls if call[1] == "/api/agent")
    assert agent_call[3] == {"location[directory]": str(root)}


def test_message_read_follows_ascending_cursor_before_the_reply(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    pages = [
        {"data": [
            {"id": "msg_old", "type": "assistant", "content": [
                {"type": "text", "text": "Older reply."},
            ]},
        ], "cursor": {"next": "page-two"}},
        {"data": [
            {"id": "msg_u1", "type": "user", "text": "raw question"},
            {"id": "msg_new", "type": "assistant", "content": [
                {"type": "text", "text": "Current reply."},
            ]},
        ], "cursor": {"next": None}},
    ]
    calls = []

    def opencode(method, path, payload=None, params=None):
        calls.append((method, path, payload, params))
        if path == "/api/info":
            return {"version": "2.4.2"}
        if path == "/api/agent":
            return {"data": [{"name": "cortex-guide"}]}
        if path == "/api/session" and method == "POST":
            return {"data": {"id": "ses_chat1"}}
        if path.endswith("/wait"):
            return {}
        if path.endswith("/message") and method == "GET":
            return pages[0] if not params.get("cursor") else pages[1]
        return {"data": {"id": "msg_queued"}}

    monkeypatch.setattr(assistant_api, "_opencode_request", opencode)
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200
    calls.clear()

    response = client.get(f"/api/assistant/message?session={SESSION}&after=msg_u1")
    assert response.status_code == 200
    assert [item["id"] for item in response.get_json()["messages"]] == ["msg_new"]

    reads = [call for call in calls if call[1].endswith("/message")]
    assert reads[0][3] == {"order": "asc", "limit": "100"}
    assert reads[1][3]["cursor"] == "page-two"


def test_failed_generation_returns_generic_error(tmp_path, monkeypatch):
    _, client = _client(tmp_path, monkeypatch)
    messages = [
        {"id": "msg_u1", "type": "user", "text": "question"},
        {"id": "msg_err", "type": "assistant", "content": [], "finish": "error",
         "error": {"type": "provider.free-limit", "message": "secret provider detail"}},
        {"id": "msg_idle", "type": "idle", "error": {"type": "provider.free-limit"}},
    ]
    _stub(monkeypatch, [], messages=messages)
    assert client.post("/api/assistant/session", json={"session": SESSION}).status_code == 200

    response = client.get(f"/api/assistant/message?session={SESSION}&after=msg_u1")
    assert response.status_code == 502
    assert set(response.get_json()) == {"error"}
    assert "provider" not in response.get_data(as_text=True)
