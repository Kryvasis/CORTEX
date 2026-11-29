"""Cortex Guide on Gemini: grounded, redacted, tool-free and fail-closed."""

import json

import pytest
import requests

from bridge import app as app_module
from bridge import gemini_guide
from bridge.tests.test_assistant_api import RAW_LINE, SESSION, TOKEN, _make_root

KEY = "test-gemini-key"


class Reply:
    def __init__(self, status=200, text="V-001 on edge-01 is recorded as fail."):
        self.status_code = status
        self._text = text

    def json(self):
        return {"candidates": [{"content": {"parts": [
            {"text": "hidden", "thought": True}, {"text": self._text}]}}]}


@pytest.fixture()
def guide(tmp_path, monkeypatch):
    monkeypatch.setenv("CORTEX_GUIDE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.delenv("TRINETRA_LLM", raising=False)
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(_make_root(tmp_path)))
    calls = []

    def post(url, **kwargs):
        calls.append((url, kwargs))
        return Reply()

    monkeypatch.setattr(gemini_guide.requests, "post", post)
    client = app_module.app.test_client()
    created = client.post("/api/assistant/session", json={"session": SESSION})
    assert created.status_code == 200 and created.get_json()["provider"] == "gemini"
    return client, calls, monkeypatch


def ask(client, text, message_id="msg_question1"):
    return client.post("/api/assistant/message",
                       json={"session": SESSION, "text": text, "message_id": message_id})


def test_question_is_answered_from_recorded_verdicts(guide):
    client, calls, _ = guide
    assert ask(client, "What failed?").status_code == 202
    data = client.get(f"/api/assistant/message?session={SESSION}&after=msg_question1").get_json()
    assert [m["text"] for m in data["messages"]] == ["V-001 on edge-01 is recorded as fail."]
    url, kwargs = calls[0]
    assert KEY not in url and kwargs["headers"]["x-goog-api-key"] == KEY
    body = kwargs["json"]
    assert "tools" not in body and kwargs["allow_redirects"] is False
    evidence = body["systemInstruction"]["parts"][0]["text"]
    assert "V-001 Weak TLS/SSL version: fail" in evidence


def test_no_secret_or_raw_configuration_is_sent(guide):
    client, calls, _ = guide
    assert ask(client, "why is enable password hunter2 bad?").status_code == 202
    sent = json.dumps(calls[0][1]["json"])
    for secret in ("hunter2", "SUPERSECRET", RAW_LINE, TOKEN, KEY):
        assert secret not in sent


def test_follow_up_keeps_conversation(guide):
    client, calls, _ = guide
    ask(client, "What failed?")
    ask(client, "Why?", "msg_question2")
    assert [turn["role"] for turn in calls[1][1]["json"]["contents"]] == ["user", "model", "user"]
    data = client.get(f"/api/assistant/message?session={SESSION}&after=msg_question2").get_json()
    assert len(data["messages"]) == 1


@pytest.mark.parametrize("failure", [lambda *a, **k: Reply(status=429),
                                     lambda *a, **k: Reply(text=""),
                                     lambda *a, **k: (_ for _ in ()).throw(requests.Timeout(KEY))])
def test_provider_failure_is_generic(guide, failure):
    client, _, monkeypatch = guide
    monkeypatch.setattr(gemini_guide.requests, "post", failure)
    response = ask(client, "What failed?")
    assert response.status_code == 503 and KEY not in response.get_data(as_text=True)


def test_llm_off_stops_outbound_calls(guide):
    client, calls, monkeypatch = guide
    monkeypatch.setenv("TRINETRA_LLM", "off")
    assert ask(client, "What failed?").status_code == 503
    assert calls == []
