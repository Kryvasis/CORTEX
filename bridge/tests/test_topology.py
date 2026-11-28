"""Solid topology + blast path tests."""
import subprocess, json, shutil, os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
CP = f"{ROOT}/out:{ROOT}/lib/*"

def _run(a, root):
    r = subprocess.run(["java", f"-Dtrinetra.root={root}", "-cp", CP, "TrinetraBridgeHelper"]+a, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:500]
    return json.loads(r.stdout[r.stdout.find("{"):r.stdout.rfind("}")+1])

def _mkroot(tag):
    root = f"/tmp/cortex_solid_{tag}"
    import shutil
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root+"/config", exist_ok=True)
    for f in os.listdir(ROOT/"config"):
        try: shutil.copy(ROOT/"config"/f, root+"/config/"+f)
        except: pass
    shutil.copytree(ROOT/"out", root+"/out", dirs_exist_ok=True)
    shutil.copytree(ROOT/"lib", root+"/lib", dirs_exist_ok=True)
    return root

def _ingest(root, sess, did, vendor, text):
    p = f"/tmp/{sess}_{did}.txt"; open(p,"w").write(text)
    subprocess.run(["java", f"-Dtrinetra.root={root}", "-cp", f"{root}/out:{root}/lib/*", "Trinetra", "-new", sess, "t"], capture_output=True, timeout=30)
    r = subprocess.run(["java", f"-Dtrinetra.root={root}", "-cp", CP, "TrinetraBridgeHelper", "ingest-config", sess, did, vendor, p, "_", "_", "_", "config_upload"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:400]

def test_exact_subnet_and_edge():
    root = _mkroot("subnet")
    _ingest(root, "s1", "r1", "cisco", "hostname R1\ninterface Gi0/0\n ip address 10.0.5.1 255.255.255.0\nip http server\n")
    _ingest(root, "s1", "r2", "cisco", "hostname R2\ninterface Gi0/1\n ip address 10.0.5.2 255.255.255.0\nip ssh version 2\n")
    d = _run(["topology", "s1"], root)
    assert len(d["nodes"]) == 2
    assert any(e["subnet"] == "10.0.5.0/24" for e in d["edges"])
    assert any("10.0.5.0/24" in str(n) for n in d["nodes"])
    assert any(e.get("protocol") == "IPv4" for e in d["edges"])
    declared = d["protocol_declarations"]
    assert any(x["protocol"] == "HTTP" for x in declared["r1"])
    assert any(x["protocol"] == "SSH" for x in declared["r2"])
    assert any(x["protocol"] == "HTTP" and x["transport"] == "TCP 80" for x in d["protocol_reference"])

def test_acl_permit_path_and_juniper_iface():
    root = _mkroot("blast")
    _ingest(root, "s2", "fw1", "cisco", "hostname F1\ninterface Gi0/0\n ip address 192.168.1.1 255.255.255.0\naccess-list 101 permit tcp any host 192.168.1.10 eq 23\naccess-list 101 permit ip any any\ninterface Gi0/0\n ip access-group 101 in\n")
    _ingest(root, "s2", "j1", "juniper", "set system host-name j1\nset interfaces ge-0/0/0 unit 0 family inet address 192.168.1.2/24\nset system services telnet\nset firewall family inet filter F term T from destination-port 23\nset firewall family inet filter F term T then accept\n")
    d = _run(["topology", "s2"], root)
    by = {n["device_id"]: n for n in d["nodes"]}
    assert by["j1"]["hostname"] == "j1"
    assert any("ge-0/0/0" in str(i) for i in by["j1"]["interfaces"])
    paths = d["blast_paths"]["fw1"]["V-071"]
    assert len(paths) >= 1
    assert any("101" in str(p) or "23" in str(p) for p in paths)
    assert all(p.get("protocol") for p in paths)
    assert any("23" in str(p.get("protocol_detail", "")) or "23" in str(p.get("protocol", "")) for p in paths)
    assert any(x["protocol"] == "Telnet" for x in d["protocol_declarations"]["j1"])

def test_different_subnets_no_edge():
    root = _mkroot("nosub")
    _ingest(root, "s3", "a", "cisco", "hostname A\ninterface Gi0/0\n ip address 10.1.0.1 255.255.255.0\n")
    _ingest(root, "s3", "b", "cisco", "hostname B\ninterface Gi0/0\n ip address 10.2.0.1 255.255.255.0\n")
    d = _run(["topology", "s3"], root)
    assert d["edges"] == []
