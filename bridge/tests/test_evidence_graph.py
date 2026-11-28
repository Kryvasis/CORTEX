"""Derived evidence graph: catalog completeness, provenance and safe exports."""

from __future__ import annotations

import json
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bridge import app as app_module
from bridge import evidence_graph
from bridge.assurance import build_receipt

SESSION = "graph-demo"
DIGEST = "a" * 64
CHAIN_TIP = "c" * 64


def _fixed_now():
    return datetime(2026, 11, 28, 10, 31, 0, tzinfo=timezone.utc)


def _write_json(path: Path, payload, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    if private:
        path.chmod(0o600)


def _make_root(tmp_path: Path) -> Path:
    root = tmp_path
    (root / "config").mkdir(exist_ok=True)
    (root / "stat_scripts").mkdir(exist_ok=True)
    (root / "stat_scripts" / "V-001.sh").write_text("#!/bin/bash\necho 'VERDICT: fail'\n", encoding="utf-8")

    (root / "1_classification.csv").write_text(
        "code,test_name,category,tool_or_method\n"
        "V-001,Weak TLS/SSL version,tool_parsing,testssl.sh\n"
        "V-002,Expired certificate,tool_parsing,openssl\n"
        "V-003,Open port detection,custom_script,rustscan\n",
        encoding="utf-8",
    )
    _write_json(root / "2_static_map.json", {
        "V-001": {
            "name": "Weak TLS/SSL version", "category": "tool_parsing", "tool": "testssl.sh",
            "script": "V-001.sh", "decision_rule": {"method": "grep_absent"},
            "default_severity": "High",
        },
        "V-002": {
            "name": "Expired certificate", "category": "tool_parsing", "tool": "openssl",
            "script": "V-002.sh", "decision_rule": {"method": "grep_absent"},
            "default_severity": "Medium",
        },
    })
    (root / "3_decision_engine.csv").write_text(
        "code,test_name,category,tool,script,eval_method,pass_criteria,fail_criteria,default_severity,fallback_method,requires_external_tool\n"
        "V-001,Weak TLS/SSL version,tool_parsing,testssl.sh,V-001.sh,grep_absent,TLS1.2+,old TLS,High,manual_review_required,true\n"
        "V-002,Expired certificate,tool_parsing,openssl,V-002.sh,grep_absent,valid cert,expired cert,Medium,manual_review_required,true\n"
        "V-004,Missing audit logging,custom_script,V-004.sh,grep_present,logs present,logs absent,Low,manual_review_required,false\n",
        encoding="utf-8",
    )
    _write_json(root / "config" / "compliance_manifest.json", {
        "_STIG_source_note": "V-002 has no documented STIG mapping; do not invent one.",
        "V-001": {"description": "Weak TLS/SSL version", "frameworks": {
            "NIST_800-53": ["SC-8"], "STIG": ["CISC-ND-000130"],
        }},
        "V-002": {"description": "Expired certificate", "frameworks": {"ISO27001": ["A.10.1.1"]}},
        "V-003": {"description": "Open port detection", "frameworks": {"CIS": ["CIS-v8-3.10"]}},
    })

    session_dir = root / "sessions" / SESSION
    assessments = session_dir / "artifacts" / "assessments"
    assessments.mkdir(parents=True)
    _write_json(session_dir / f"{SESSION}.json", {
        "session_name": SESSION,
        "target": "offline",
        "findings": [{
            "v_code": "V-001", "test_code": "V-001", "test_name": "Weak TLS/SSL version",
            "device_id": "edge-01", "assessment_id": "asm-demo",
            "evidence_reason": "insecure_tls_directive", "finding_class": "verified fail",
            "default_severity": "High", "verdict": "fail",
        }],
        "device_vendors": {"edge-01": "Cisco"},
        "device_ingestion": {"edge-01": {"method": "sbc_device", "filename": "router.cfg"}},
        "device_details": {"edge-01": {"serial_number": "FTX123", "hardware_model": "C9300", "os_version": "15.2"}},
        "removed_devices": {},
        "device_scope_history": [{"device_id": "edge-01", "action": "add", "timestamp": "2026-11-28T10:00:00Z"}],
    })
    brain = {
        "normalized_results": [
            {
                "device_id": "edge-01", "vendor": "Cisco", "test_id": "V-001",
                "normalized_result": "fail", "assessment_id": "asm-demo",
                "config_sha256": DIGEST, "chain_hash": CHAIN_TIP,
                "evidence_lines": ["Sensitive raw config line must not be exported"],
                "finding_class": "verified fail", "ingestion_method": "sbc_device",
                "timestamp": "2026-11-28T10:30:00Z",
            },
            {
                "device_id": "edge-01", "vendor": "Cisco", "test_id": "V-002",
                "normalized_result": "pass", "assessment_id": "asm-demo",
                "config_sha256": DIGEST, "chain_hash": CHAIN_TIP,
                "finding_class": "verified pass", "ingestion_method": "sbc_device",
                "timestamp": "2026-11-28T10:30:01Z",
            },
        ],
        "chain_hash": CHAIN_TIP,
    }
    _write_json(session_dir / f"brain_state_{SESSION}.json", brain)
    _write_json(assessments / "asm-demo.json", {
        "assessment_id": "asm-demo", "session": SESSION, "device_id": "edge-01",
        "vendor": "Cisco", "config_sha256": DIGEST, "ingestion_method": "sbc_device",
        "source_filename": "router.cfg", "started_at": "2026-11-28T10:30:00Z",
    })

    _write_json(root / ".cortex" / "sbc-devices.json", {"devices": {
        "sbc-edge-01": {"public_key_id": "a1b2c3d4e5f60718", "paired_at": "2026-11-28T09:00:00Z"},
    }}, private=True)
    _write_json(root / ".cortex" / "sbc-replay.json", {"used": {
        "bundle_demo": {
            "device_id": "sbc-edge-01", "session": SESSION, "used_at": "2026-11-28T10:29:00Z",
            "provenance": {
                "scan_id": "scan_demo", "bundle_id": "bundle_demo",
                "device_agent": {"device_id": "sbc-edge-01", "agent_version": "1.2.0", "public_key_id": "a1b2c3d4e5f60718"},
                "consent": {"consent_id": "con_demo", "method": "physical_button",
                            "created_at": "2026-11-28T10:00:00Z", "expires_at": "2026-11-28T10:05:00Z"},
                "source": {"source_type": "local", "local_root": "/authorized/configs"},
                "files": [{"sha256": DIGEST, "relative_path": "router.cfg", "bytes": 2048,
                           "classification": "flagged", "selection_reason": "operator_selected",
                           "pf_flags": [{"rule_id": "PF-003"}]}],
            },
        },
    }}, private=True)
    _write_json(root / ".cortex" / "sbc-state.json", {"states": {}}, private=True)

    receipt = build_receipt(str(root), SESSION, brain, chain_verified=True)
    evidence_graph.persist_receipt(root, SESSION, receipt)
    return root


def _status() -> dict:
    return {
        "chain": {"intact": True, "linkCount": 2, "latestHash": CHAIN_TIP},
        "global_chain": {"intact": True},
        "validation": {"valid": True},
    }


def _graph(root: Path) -> dict:
    return evidence_graph.build_graph(root, SESSION, now=_fixed_now(), status=_status())


def test_build_graph_covers_full_catalog_and_marks_unrecorded_checks(tmp_path):
    root = _make_root(tmp_path)
    graph = _graph(root)
    nodes = {node["id"]: node for node in graph["nodes"]}
    edges = {(edge["from"], edge["to"], edge["type"]) for edge in graph["edges"]}

    assert graph["schema"] == "cortex.evidence-graph.v1"
    assert graph["claim_boundary"] == evidence_graph.CLAIM_BOUNDARY
    assert graph["catalog"]["total_checks"] == 4
    assert graph["catalog"]["recorded_verdicts"] == 2
    assert graph["catalog"]["not_tested"] == 2
    assert graph["catalog"]["probe_scripts"] == 1
    assert graph["catalog"]["manifest_controls"] == 3

    for code in ("V-001", "V-002", "V-003", "V-004"):
        assert f"CHK:{code}" in nodes
    assert nodes["CHK:V-001"]["attributes"]["executable"] is True
    assert nodes["CHK:V-002"]["attributes"]["executable"] is False
    assert nodes["CHK:V-003"]["attributes"]["executable"] is False
    assert nodes["VER:catalog:V-003"]["attributes"]["origin"] == "derived_catalog"
    assert nodes["VER:catalog:V-003"]["attributes"]["recorded_verdict"] is None
    assert nodes["VER:catalog:V-003"]["attributes"]["derived_status"] == "not_tested"
    assert nodes["VER:catalog:V-003"]["attributes"]["evidence_ref"] is None

    recorded = nodes[f"VER:asm-demo:V-001"]
    assert recorded["attributes"]["origin"] == "java_ingest"
    assert recorded["attributes"]["recorded_verdict"] == "fail"
    assert recorded["attributes"]["derived_status"] == "tested"
    assert (f"CHK:V-001", f"VER:asm-demo:V-001", "EVALUATED_BY") in edges
    assert (f"VER:asm-demo:V-001", "CTL:NIST_800-53:SC-8", "MAPS_TO") in edges
    assert ("FRM:NIST_800-53", "CHK:V-001") not in edges
    assert not any(
        edge[2] == "MAPS_TO" and edge[0].startswith("CHK:V-002") and "STIG" in edge[1]
        for edge in edges
    )
    assert not any("not_tested" in edge[0] and edge[2] == "MAPS_TO" for edge in edges)

    assert nodes["DEV:edge-01"]["attributes"]["ingestion_method"] == "sbc_device"
    assert nodes["ASM:asm-demo"]["attributes"]["config_sha256"] == DIGEST
    assert (f"ASM:asm-demo", "DEV:edge-01", "INGESTED_AS") in edges
    assert (f"OBS:asm-demo:V-001:1", "VER:asm-demo:V-001", "EVALUATED_BY") in edges


def test_graph_includes_redacted_sbc_provenance_and_chain_verified_receipt(tmp_path):
    root = _make_root(tmp_path)
    graph = _graph(root)
    nodes = {node["id"]: node for node in graph["nodes"]}
    edges = {(edge["from"], edge["to"], edge["type"]) for edge in graph["edges"]}

    assert nodes["SBC:sbc-edge-01"]["attributes"]["agent_version"] == "1.2.0"
    assert nodes["CON:" + evidence_graph._fingerprint("con_demo")]["attributes"]["method"] == "physical_button"
    assert nodes[f"FILE:{DIGEST}"]["attributes"]["pf_flags"] == ["PF-003"]
    assert nodes["PF:PF-003"]["attributes"]["advisory_only"] is True
    assert (f"FILE:{DIGEST}", f"ASM:asm-demo", "SELECTED_FOR") in edges
    assert (f"SBC:sbc-edge-01", "CON:" + evidence_graph._fingerprint("con_demo"), "GRANTED_BY") in edges

    assert f"CHAIN:{SESSION}:{CHAIN_TIP}" in nodes
    assert f"RCP:{CHAIN_TIP}" in nodes
    assert (f"CHAIN:{SESSION}:{CHAIN_TIP}", f"RCP:{CHAIN_TIP}", "SIGNED_BY") in edges
    assert nodes[f"RCP:{CHAIN_TIP}"]["attributes"]["external_anchor"] is None

    serialized = json.dumps(graph, sort_keys=True)
    assert "Sensitive raw config line" not in serialized
    assert "FTX123" in serialized  # device metadata recorded by Java is allowed
    assert '"public_key":' not in serialized
    assert '"signature":' not in serialized


def test_graph_build_does_not_mutate_recorded_chain_or_receipt(tmp_path):
    root = _make_root(tmp_path)
    brain_path = root / "sessions" / SESSION / f"brain_state_{SESSION}.json"
    session_path = root / "sessions" / SESSION / f"{SESSION}.json"
    receipt_path = evidence_graph.receipt_path(root, SESSION)
    before = [path.read_bytes() for path in (brain_path, session_path, receipt_path)]

    _graph(root)

    assert [path.read_bytes() for path in (brain_path, session_path, receipt_path)] == before
    assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600


def test_api_exports_graph_with_digest_header_and_persists_artifact(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(app_module, "TRINETRA_ROOT", str(root))
    monkeypatch.setattr(app_module, "run_java_helper", lambda *args, **kwargs: (0, json.dumps(_status()), ""))
    monkeypatch.setattr(
        app_module, "build_evidence_graph",
        lambda build_root, name, *, status: evidence_graph.build_graph(
            build_root, name, now=_fixed_now(), status=status
        ),
    )
    client = app_module.app.test_client()

    response = client.get(f"/api/session/{SESSION}/evidence-graph?format=json")
    assert response.status_code == 200
    body = response.get_json()
    assert body["schema"] == "cortex.evidence-graph.v1"
    assert response.headers["X-Cortex-Graph-Sha256"] == body["graph_sha256"]

    artifact = evidence_graph.artifact_path(root, SESSION)
    assert artifact.is_file()
    assert json.loads(artifact.read_text(encoding="utf-8"))["graph_sha256"] == body["graph_sha256"]
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600

    mermaid = client.get(f"/api/session/{SESSION}/evidence-graph?format=mermaid")
    assert mermaid.status_code == 200
    assert mermaid.data.decode("utf-8").startswith("flowchart TD\n")
    assert mermaid.headers["X-Cortex-Graph-Sha256"] == body["graph_sha256"]

    dot = client.get(f"/api/session/{SESSION}/evidence-graph?format=dot")
    assert dot.status_code == 200
    assert dot.data.decode("utf-8").startswith("digraph cortex_evidence_graph {")

    bad = client.get(f"/api/session/{SESSION}/evidence-graph?format=svg")
    assert bad.status_code == 400
    missing = client.get("/api/session/no-such-session/evidence-graph")
    assert missing.status_code == 404


def _graph_fixture() -> dict:
    return {
        "schema": evidence_graph.SCHEMA,
        "session": SESSION,
        "generated_at": "2026-11-28T10:31:00Z",
        "graph_sha256": "0" * 64,
        "claim_boundary": evidence_graph.CLAIM_BOUNDARY,
        "nodes": [
            {
                "id": "CHK:V-006",
                "type": "check",
                "label": 'Weak TLS/SSL "version"',
                "attributes": {"executable": True},
            },
            {"id": "VER:asm-1:V-006", "type": "verdict", "label": "fail", "attributes": {}},
        ],
        "edges": [{"id": "e1", "from": "CHK:V-006", "to": "VER:asm-1:V-006", "type": "EVALUATED_BY"}],
    }


def test_graph_hash_is_canonical_and_excludes_itself():
    graph = _graph_fixture()
    first = evidence_graph.graph_sha256(graph)
    assert len(first) == 64 and int(first, 16) >= 0

    reordered = dict(reversed(list(graph.items())))
    reordered["graph_sha256"] = "f" * 64
    assert evidence_graph.graph_sha256(reordered) == first

    changed = _graph_fixture()
    changed["claim_boundary"] = "certified"
    assert evidence_graph.graph_sha256(changed) != first


def test_mermaid_export_uses_all_nodes_edges_and_safe_labels():
    rendered = evidence_graph.render_mermaid(_graph_fixture())
    assert rendered.startswith("flowchart TD\n")
    assert '"CHK:V-006"["Weak TLS/SSL #quot;version#quot;"]' in rendered
    assert '"VER:asm-1:V-006"["fail"]' in rendered
    assert '"CHK:V-006" -->|EVALUATED_BY| "VER:asm-1:V-006"' in rendered


def test_dot_export_uses_all_nodes_edges_and_safe_labels():
    rendered = evidence_graph.render_dot(_graph_fixture())
    assert rendered.startswith("digraph cortex_evidence_graph {")
    assert '"CHK:V-006" [label="Weak TLS/SSL \\"version\\"", type="check"];' in rendered
    assert '"CHK:V-006" -> "VER:asm-1:V-006" [label="EVALUATED_BY"];' in rendered


def test_export_rejects_unknown_format():
    with pytest.raises(ValueError, match="format must be"):
        evidence_graph.export_graph(_graph_fixture(), "svg")
