"""Evidence views: redaction, source-line mapping and read-only prediction."""

import hashlib
import uuid
import shutil
from pathlib import Path

import pytest

from bridge import app as app_module
from bridge.lab_api import redact_lines

CONFIG = """hostname lab-edge
enable password SuperSecret1
username bob password 0 hunter22
snmp-server community s3cretcommunity RO
ip http server
ip ssh version 1
interface Gi0/0
 ip address 10.9.0.1 255.255.255.0
"""
SECRETS = ("SuperSecret1", "hunter22", "s3cretcommunity")


@pytest.mark.parametrize("line,secret", [
    ("enable secret 9 $9$abcdef", "abcdef"),
    ("set snmp community topsecret authorization read-only", "topsecret"),
    ("    set passwd ENC abc123xyz", "abc123xyz"),
    ("tacacs-server key MyTacKey", "MyTacKey"),
    ('"SecretAccessKey": "wJalrXUtnFEMI"', "wJalrXUtnFEMI"),
    ("set psksecret vpnpass", "vpnpass"),
    ("copy ftp://admin:pw123@10.0.0.1/cfg", "pw123"),
])
def test_redaction_removes_secrets(line, secret):
    assert secret not in redact_lines([line])[0]


def test_redaction_covers_key_blocks_and_fortios_community_names():
    lines = ["-----BEGIN RSA PRIVATE KEY-----", "MIIabc", "-----END RSA PRIVATE KEY-----",
             "config system snmp community", " edit 1", '  set name "corp-ro"', "end"]
    joined = "\n".join(redact_lines(lines))
    assert "MIIabc" not in joined and "corp-ro" not in joined


def test_redaction_keeps_ordinary_directives():
    line = "service password-encryption"
    assert redact_lines([line]) == [line]


@pytest.fixture()
def session():
    name = f"test_lab_{uuid.uuid4().hex[:10]}"
    client = app_module.app.test_client()
    assert client.post("/api/session", json={"name": name, "target": "lab-edge"}).status_code == 201
    response = client.post(f"/api/session/{name}/upload-config", json={
        "device_id": "lab-edge", "vendor": "Cisco", "config_content": CONFIG})
    assert response.status_code == 200, response.get_json()
    yield client, name
    shutil.rmtree(Path(app_module.TRINETRA_ROOT) / "sessions" / name, ignore_errors=True)


def _digest(name):
    folder = Path(app_module.TRINETRA_ROOT) / "sessions" / name
    return hashlib.sha256((folder / f"brain_state_{name}.json").read_bytes()).hexdigest()


def test_xray_locates_evidence_without_leaking_secrets(session):
    client, name = session
    response = client.get(f"/api/session/{name}/devices/lab-edge/lab/xray")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert not any(secret in body for secret in SECRETS)
    data = response.get_json()
    assert data["config_matches_assessment"] is True
    states = {line["n"]: line["state"] for line in data["lines"]}
    assert states[5] == "fail" and states[6] == "fail"


def test_timeline_lists_verdicts(session):
    client, name = session
    data = client.get(f"/api/session/{name}/lab/timeline").get_json()
    assert data["devices"][0]["assessments"][0]["verdicts"]["V-006"] == "fail"


def test_defuse_predicts_without_recording_or_leaking(session):
    client, name = session
    before = _digest(name)
    response = client.post(f"/api/session/{name}/devices/lab-edge/lab/defuse",
                           json={"vcodes": ["V-006"]})
    assert response.status_code == 200, response.get_json()
    data = response.get_json()
    assert data["before"]["V-006"] == "fail" and data["after"]["V-006"] != "fail"
    assert not any(secret in response.get_data(as_text=True) for secret in SECRETS)
    assert _digest(name) == before


def test_lab_rejects_unknown_session_and_unfixable_codes(session):
    client, name = session
    assert client.get("/api/session/test_lab_missing/lab/timeline").status_code == 404
    assert client.post(f"/api/session/{name}/devices/lab-edge/lab/defuse",
                       json={"vcodes": ["V-071"]}).status_code == 400
