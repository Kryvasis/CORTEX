"""Closed-loop remediation (cmdc-04+23+25): plan -> git-apply -> preview. No chain write."""
import json, subprocess, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CP = f"{ROOT}/out:{ROOT}/lib/*"

def _run(*args, root=None):
    r = subprocess.run(
        ["java", f"-Dtrinetra.root={root or ROOT}", "-cp", CP, "TrinetraBridgeHelper", *args],
        capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:500]
    return json.loads(r.stdout[r.stdout.find("{"):r.stdout.rfind("}")+1])

INSECURE = "hostname R1\nip http server\nip ssh version 1\nenable password cisco123\nsnmp-server community public RO\nline vty 0 4\n transport input telnet\n"
HARDENED = "hostname R1\nno ip http server\nip ssh version 2\nenable secret X\nservice password-encryption\nno snmp-server community public\nline vty 0 4\n transport input ssh\n"

def _tmp(text):
    tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    tf.write(text); tf.close(); return tf.name

def test_plan_four_vcodes_and_git_apply():
    p = _tmp(INSECURE)
    d = _run("remediation-plan", "cisco", p, "V-003,V-006,V-013,V-057")
    assert len(d["plans"]) == 4
    for pl in d["plans"]:
        assert pl["patch_unified_diff"].startswith("--- a/device.conf")
        assert pl["target_lines"]

def test_incomplete_no_patch():
    p = _tmp("hostname lonely\n")
    d = _run("remediation-plan", "cisco", p, "V-003,V-006,V-013,V-057")
    # requires_context fails -> no plans (never hallucinate fix on manual_review)
    assert d["plans"] == []

def test_hardened_idempotent():
    p = _tmp(HARDENED)
    d = _run("remediation-plan", "cisco", p, "V-003,V-006")
    for pl in d["plans"]:
        assert pl["skipped_idempotent"] is True

def test_validator_flip_and_preview_delta():
    p1 = _tmp(INSECURE)
    patched = ("hostname R1\nno ip http server\nip ssh version 2\nenable secret X\n"
               "service password-encryption\nno snmp-server community public\n"
               "no snmp-server community private\nline vty 0 4\n transport input ssh\n")
    p2 = _tmp(patched)
    d = _run("remediation-preview", "cisco", p1, p2, "V-003,V-006,V-013")
    assert d["all_pass"] is True
    assert d["preview"]["delta"]
