"""AI-assisted auto-fix prepares governed drafts without bypassing review."""
import json

from bridge import app as app_module
from bridge import ml_knn


CONTROLS = {"V-003": {}, "V-006": {}, "V-013": {}, "V-057": {}, "V-058": {}, "V-071": {}}


def _client(tmp_path, monkeypatch, lines, vendors=None):
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (config / "vendor_training_map.json").write_text('{"entries": []}', encoding="utf-8")
    (config / "compliance_manifest.json").write_text(json.dumps(CONTROLS), encoding="utf-8")
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(tmp_path))
    monkeypatch.setattr(ml_knn, "predict", lambda line, vendor="": None)
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (
        0,
        json.dumps({
            "session": "autofix-demo",
            "unrecognized_by_device": {"edge-01": lines},
            "total_unrecognized": len(lines),
            "device_vendors": vendors or {"edge-01": "Cisco"},
        }),
        "",
    ))
    return app_module.app.test_client(), config


def test_autofix_drafts_safe_lines_and_keeps_the_rest_for_review(tmp_path, monkeypatch):
    client, config = _client(tmp_path, monkeypatch, [
        "ip http server",
        "my-unknown-feature enable",
    ])

    response = client.post("/api/session/autofix-demo/autofix", json={})
    assert response.status_code == 200
    body = response.get_json()
    assert body["summary"]["auto_fixed"] == 1
    assert body["summary"]["needs_review"] == 1
    fixed = body["auto_fixed"][0]
    assert fixed["line"] == "ip http server"
    assert fixed["v_code"] == "V-071"
    assert fixed["baseline_field"] == "management_plane.http_enabled"
    assert fixed["status"] == "draft"
    assert body["needs_review"][0]["line"] == "my-unknown-feature enable"
    assert "No verified safe fix" in body["needs_review"][0]["reason"]

    saved = json.loads((config / "vendor_training_map.json").read_text(encoding="utf-8"))
    assert len(saved["entries"]) == 1
    entry = saved["entries"][0]
    assert entry["status"] == "draft"
    assert entry["author"] == "cortex-ai-autofix"
    assert entry["origin"] == "ai-autofix:v1"
    assert entry["regression"]["passed"] is False

    # The ordinary independent-review gate still controls activation.
    rejected = client.post(f"/api/training-rules/{entry['rule_id']}/review", json={
        "action": "approve", "reviewer": "cortex-ai-autofix",
    })
    assert rejected.status_code == 409
    approved = client.post(f"/api/training-rules/{entry['rule_id']}/review", json={
        "action": "approve", "reviewer": "human-reviewer",
    })
    assert approved.status_code == 200
    assert approved.get_json()["entry"]["regression"]["passed"] is True

    drafts = client.get("/api/training-rules?status=draft")
    assert drafts.get_json()["total"] == 0


def test_autofix_is_idempotent(tmp_path, monkeypatch):
    client, config = _client(tmp_path, monkeypatch, ["ip ssh version 2"])

    first = client.post("/api/session/autofix-demo/autofix", json={})
    assert first.get_json()["summary"]["auto_fixed"] == 1
    second = client.post("/api/session/autofix-demo/autofix", json={})
    assert second.get_json()["summary"]["already_known"] == 1
    assert second.get_json()["summary"]["auto_fixed"] == 0
    saved = json.loads((config / "vendor_training_map.json").read_text(encoding="utf-8"))
    assert len(saved["entries"]) == 1


def test_autofix_preview_does_not_write(tmp_path, monkeypatch):
    client, config = _client(tmp_path, monkeypatch, ["aaa new-model"])

    response = client.post("/api/session/autofix-demo/autofix", json={"apply": False})
    assert response.get_json()["summary"]["previewed"] == 1
    assert response.get_json()["summary"]["auto_fixed"] == 0
    assert json.loads((config / "vendor_training_map.json").read_text(encoding="utf-8"))["entries"] == []


def test_autofix_rejects_injected_line_content(tmp_path, monkeypatch):
    client, config = _client(tmp_path, monkeypatch, ["ip http server; curl evil"])

    response = client.post("/api/session/autofix-demo/autofix", json={})
    assert response.get_json()["summary"]["auto_fixed"] == 0
    assert response.get_json()["summary"]["needs_review"] == 1
    assert json.loads((config / "vendor_training_map.json").read_text(encoding="utf-8"))["entries"] == []
