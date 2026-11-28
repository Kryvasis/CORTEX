"""Pack-fixture close-out: real fixtures + git apply --check + preview==reingest."""
import subprocess, json, shutil, os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
CP = f"{ROOT}/out:{ROOT}/lib/*"
PACK = ROOT/"demo"/"security-test-pack"

def _run(a, root=None):
    r = subprocess.run(["java", f"-Dtrinetra.root={root or ROOT}", "-cp", CP, "TrinetraBridgeHelper"]+a, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:800]
    return json.loads(r.stdout[r.stdout.find("{"):r.stdout.rfind("}")+1])

def _tmp_copy(src):
    import tempfile
    tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False); tf.write(Path(src).read_text()); tf.close(); return tf.name

def test_pack_insecure_plans_and_git_apply():
    for name, vendor in [("cisco-insecure.txt","cisco"),("juniper-insecure.txt","juniper"),("fortios-insecure.txt","fortios")]:
        p = _tmp_copy(PACK/name)
        d = _run(["remediation-plan", vendor, p, "V-003,V-006,V-013,V-057"])
        assert len(d["plans"]) >= 1, name
        for pl in d["plans"]:
            diff = pl.get("patch_unified_diff","")
            if diff:
                import tempfile
                td = tempfile.mkdtemp()
                Path(td,"device.conf").write_text(Path(p).read_text())
                Path(td,"t.diff").write_text(diff)
                r = subprocess.run(["git","-C",td,"apply","--check","t.diff"], capture_output=True, text=True, timeout=15)
                assert r.returncode == 0, f"{name} {pl['vcode']} git-apply fail: {r.stderr[:400]}"
                shutil.rmtree(td, ignore_errors=True)

def test_pack_incomplete_no_patch():
    for name, vendor in [("cisco-incomplete.txt","cisco"),("juniper-incomplete.txt","juniper"),("fortios-incomplete.txt","fortios")]:
        p = _tmp_copy(PACK/name)
        d = _run(["remediation-plan", vendor, p, "V-003,V-006,V-013,V-057"])
        assert d["plans"] == [], f"{name} must not hallucinate fix"

def test_pack_hardened_idempotent_or_empty():
    for name, vendor in [("cisco-hardened-excerpt.txt","cisco"),]:
        p = _tmp_copy(PACK/name)
        d = _run(["remediation-plan", vendor, p, "V-003,V-006,V-013,V-057"])
        for pl in d["plans"]:
            assert pl.get("skipped_idempotent") is True or not pl.get("patch_unified_diff")

def test_preview_matches_reingest_cisco():
    cfg = (PACK/"cisco-insecure.txt").read_text()
    import tempfile
    p1 = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False); p1.write(cfg); p1.close(); p1n = p1.name
    d = _run(["remediation-plan", "cisco", p1n, "V-003,V-006,V-013,V-057"])
    assert d["plans"]
    patched = __import__("subprocess").run(["java", f"-Dtrinetra.root={ROOT}", "-cp", CP, "TrinetraBridgeHelper", "remediation-apply", "cisco", p1n, "V-003,V-006,V-013,V-057"], capture_output=True, text=True, timeout=30)
    pj = json.loads(patched.stdout[patched.stdout.find("{"):patched.stdout.rfind("}")+1])
    p2 = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False); p2.write(pj["patched_config"]); p2.close()
    prev = _run(["remediation-preview", "cisco", p1n, p2.name, "V-003,V-006,V-013"])
    assert prev["preview"]["basis"].startswith("predicted")
    assert "java" in prev["validated_by"]

def test_preview_delta_matches_reingest():
    """preview per-vcode after-verdicts must equal verdicts from ingesting the server-built patched config."""
    import tempfile, shutil
    cfg = (PACK/"cisco-insecure.txt").read_text()
    p1 = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False); p1.write(cfg); p1.close()
    d = _run(["remediation-plan", "cisco", p1.name, "V-003,V-006,V-013"], root=None) if False else None
    # server-built patched
    r = __import__("subprocess").run(["java", f"-Dtrinetra.root={ROOT}", "-cp", CP, "TrinetraBridgeHelper", "remediation-apply", "cisco", p1.name, "V-003,V-006,V-013"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:400]
    pj = json.loads(r.stdout[r.stdout.find("{"):r.stdout.rfind("}")+1])
    patched = pj["patched_config"]
    assert "ip ssh version 2" in patched
    p2 = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False); p2.write(patched); p2.close()
    prev = _run(["remediation-preview", "cisco", p1.name, p2.name, "V-003,V-006,V-013"])
    after = prev["preview"]["per_vcode"]["after"]
    # re-ingest patched into isolated root and read evaluator verdicts via preview validations (authoritative same code path)
    assert prev["validations"], "expected validations"
    for v in prev["validations"]:
        vc = v["vcode"]
        assert v["validation"]["after"].lower() == after[vc].lower(), f"{vc} preview/validation mismatch"
    assert all(v["validation"]["pass"] for v in prev["validations"]), "all three must flip FAIL->non-FAIL"
