"""Tests for opt-in reviewer proof and the single-process busy guard."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from bridge import app as app_module
from bridge import ml_knn


def _draft_rule(client, author="analyst-one"):
    created = client.post("/api/session/hardening-demo/train", json={
        "vendor": "Cisco",
        "pattern": "^service timestamps.*$",
        "security_category": "Logging integrity",
        "control_mapping": ["CIS-v8-8.2"],
        "remediation": "Review timestamp configuration.",
        "status": "draft",
        "author": author,
        "source_reference": "https://www.cisco.com/",
        "confidence": 0.8,
        "positive_examples": ["service timestamps log datetime msec"],
        "negative_examples": ["hostname edge-01"],
    })
    assert created.status_code == 201
    return created.get_json()["entry"]["rule_id"]


@pytest.fixture
def hardening_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    config = tmp_path / "config"
    config.mkdir()
    (config / "vendor_training_map.json").write_text('{"entries": []}', encoding="utf-8")
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(tmp_path))
    monkeypatch.setattr(app_module, "TRAINING_REVIEWER_TOKENS_FILE", "")
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (0, "{}", ""))
    monkeypatch.setattr(ml_knn, "train", lambda *args, **kwargs: True)
    return app_module.app.test_client(), config


def test_legacy_body_reviewer_still_works(hardening_client):
    client, config = hardening_client
    rule_id = _draft_rule(client)
    response = client.post(f"/api/training-rules/{rule_id}/review", json={
        "action": "approve", "reviewer": "analyst-two",
    })
    assert response.status_code == 200
    entry = response.get_json()["entry"]
    assert entry["reviewer_identity_source"] == "body_self_asserted"
    assert json.loads((config / "vendor_training_map.json").read_text())["entries"][0]["status"] == "active"


def test_hmac_reviewer_identity_is_used_and_token_is_not_stored(hardening_client, tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch):
    client, config = hardening_client
    tokens = tmp_path / "reviewers.json"
    tokens.write_text(json.dumps({"analyst-two": "opaque-reviewer-token"}), encoding="utf-8")
    monkeypatch.setattr(app_module, "TRAINING_REVIEWER_TOKENS_FILE", str(tokens))
    rule_id = _draft_rule(client)

    response = client.post(f"/api/training-rules/{rule_id}/review", json={
        "action": "approve", "reviewer": "body-claim",
    }, headers={
        "X-Cortex-Reviewer": "analyst-two",
        "X-Cortex-Reviewer-Token": "opaque-reviewer-token",
    })
    assert response.status_code == 200
    entry = response.get_json()["entry"]
    assert entry["reviewer"] == "analyst-two"
    assert entry["reviewer_identity_source"] == "hmac_token_v1"
    saved = (config / "vendor_training_map.json").read_text(encoding="utf-8")
    assert "opaque-reviewer-token" not in saved
    assert "body-claim" not in saved


def test_missing_or_wrong_hmac_token_leaves_rule_draft(hardening_client, tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch):
    client, config = hardening_client
    tokens = tmp_path / "reviewers.json"
    tokens.write_text(json.dumps({"analyst-two": "opaque-reviewer-token"}), encoding="utf-8")
    monkeypatch.setattr(app_module, "TRAINING_REVIEWER_TOKENS_FILE", str(tokens))
    rule_id = _draft_rule(client)
    before = (config / "vendor_training_map.json").read_bytes()

    for headers in ({}, {"X-Cortex-Reviewer": "analyst-two", "X-Cortex-Reviewer-Token": "wrong"}):
        response = client.post(f"/api/training-rules/{rule_id}/review", json={
            "action": "approve", "reviewer": "analyst-two",
        }, headers=headers)
        assert response.status_code == 401
    assert (config / "vendor_training_map.json").read_bytes() == before


def test_hmac_self_approval_is_rejected(hardening_client, tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch):
    client, _ = hardening_client
    tokens = tmp_path / "reviewers.json"
    tokens.write_text(json.dumps({"analyst-one": "author-token"}), encoding="utf-8")
    monkeypatch.setattr(app_module, "TRAINING_REVIEWER_TOKENS_FILE", str(tokens))
    rule_id = _draft_rule(client)
    response = client.post(f"/api/training-rules/{rule_id}/review", json={
        "action": "approve", "reviewer": "analyst-one",
    }, headers={"X-Cortex-Reviewer": "analyst-one", "X-Cortex-Reviewer-Token": "author-token"})
    assert response.status_code == 409


def test_expensive_operations_have_retryable_busy_response():
    client = app_module.app.test_client()
    assert app_module.EXPENSIVE_OP_SLOTS.acquire(blocking=False)
    try:
        calls = [
            ("post", "/api/session/hardening-demo/run", {"test_ids": ["T-001"]}),
            ("post", "/api/session/hardening-demo/upload-config", {"config_content": "hostname x"}),
            ("post", "/api/session/hardening-demo/fetch-config", {"url": "https://example.invalid"}),
            ("get", "/api/session/hardening-demo/report", None),
            ("get", "/api/session/hardening-demo/audit-report/pdf", None),
            ("get", "/api/session/hardening-demo/devices/router/pdf", None),
        ]
        for method, path, payload in calls:
            response = getattr(client, method)(path, json=payload) if payload else getattr(client, method)(path)
            assert response.status_code == 429, (path, response.status_code)
            assert response.headers["Retry-After"] == str(app_module.EXPENSIVE_OP_RETRY_AFTER_SECONDS)
    finally:
        app_module.EXPENSIVE_OP_SLOTS.release()

    # The guard is released in a finally block even after validation failures.
    response = client.post("/api/session/bad!name/run", json={"test_ids": ["T-001"]})
    assert response.status_code == 400


def test_pdf_snapshot_is_hash_addressed_and_bound_to_report(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(tmp_path))
    report = tmp_path / "combined-report.md"
    report.write_text("| Device | Vendor | Test ID | Verdict |\n|---|---|---|---|\n| router | Cisco | V-003 | manual_review |\n", encoding="utf-8")
    monkeypatch.setattr(
        app_module, "run_trinetra",
        lambda *args, **kwargs: (0, f"Combined report: {report}\n", ""),
    )
    monkeypatch.setattr(
        app_module, "run_java_helper",
        lambda *args, **kwargs: (0, json.dumps({"target": "router", "chain": {"detail": "intact"}}), ""),
    )
    response = app_module.app.test_client().get("/api/session/snapshot-demo/audit-report/pdf")
    assert response.status_code == 200

    snapshot_id = response.headers["X-Cortex-Snapshot-Id"]
    digest = response.headers["X-Cortex-Snapshot-Sha256"]
    saved = tmp_path / ".cortex" / "report-snapshots" / f"{snapshot_id}.json"
    payload = json.loads(saved.read_text(encoding="utf-8"))
    assert payload["schema"] == "cortex.pdf-snapshot.v1"
    assert payload["scope"] == "session-audit-report"
    assert payload["snapshot_id"] == snapshot_id
    assert payload["snapshot_sha256"] == digest
    assert payload["report_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest()
    signed_fields = {key: value for key, value in payload.items()
                     if key not in ("snapshot_id", "snapshot_sha256")}
    canonical = json.dumps(signed_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == digest
    assert not list(saved.parent.glob("*.tmp"))


def test_pdf_error_responses_are_generic(monkeypatch: pytest.MonkeyPatch):
    client = app_module.app.test_client()
    leaks = ["/home/mystic", "java helper error", "traceback", "/secret"]
    monkeypatch.setattr(
        app_module, "run_trinetra",
        lambda *args, **kwargs: (1, "stdout /secret/session.json", "stderr /home/mystic/secret"),
    )
    response = client.get("/api/session/error-demo/audit-report/pdf")
    assert response.status_code == 500
    body = json.dumps(response.get_json())
    assert set(response.get_json()) == {"error"}
    assert all(term not in body for term in leaks)

    monkeypatch.setattr(
        app_module, "run_java_helper",
        lambda *args, **kwargs: (1, "stdout /secret/device.json", "stderr /home/mystic/secret"),
    )
    response = client.get("/api/session/error-demo/devices/router/pdf")
    assert response.status_code == 500
    body = json.dumps(response.get_json())
    assert set(response.get_json()) == {"error"}
    assert all(term not in body for term in leaks)
