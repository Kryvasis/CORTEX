"""Derived, read-only evidence graph exports for a recorded Cortex session.

The graph is a presentation view over recorded artifacts. It is deliberately
outside the Java hash chain and outside the Ed25519 receipt: adding a graph
must never change a verdict, a score, a receipt or a chained artifact.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "cortex.evidence-graph.v1"
CLAIM_BOUNDARY = "derived view; not hash-chained; not a compliance certification"

_EXPORT_FORMATS = {"json", "mermaid", "dot"}
_SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_V_CODE_RE = re.compile(r"^V-\d{3}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERDICTS = {"pass", "fail", "manual_review", "error"}
_SEVERITIES = {"critical", "high", "medium", "low", "none", ""}
_MAX_INPUT_BYTES = 8 * 1024 * 1024
_RECEIPT_SCHEMA = "cortex.integrity-receipt.v1"


def _iso_z(value: datetime | None = None) -> str:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _fingerprint(value: Any, length: int = 12) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:length]


def _short_text(value: Any, limit: int = 160) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.replace("\r", " ").replace("\n", " ").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    return candidate if candidate in _SEVERITIES else None


def _v_code(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if _V_CODE_RE.fullmatch(candidate):
        return candidate
    # ML advisories are not Java results and never create recorded verdicts.
    return None


def _safe_file(path: Path, *, private: bool = False) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        info = path.stat()
        if info.st_size > _MAX_INPUT_BYTES:
            return False
        if private and stat.S_IMODE(info.st_mode) != 0o600:
            return False
        return True
    except OSError:
        return False


def _read_json(path: Path, *, private: bool = False) -> Any:
    if not _safe_file(path, private=private):
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None


def _read_text(path: Path) -> str:
    if not _safe_file(path):
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _read_json_dir(path: Path) -> list[dict]:
    if not path.is_dir() or path.is_symlink():
        return []
    records: list[dict] = []
    for child in sorted(path.iterdir(), key=lambda item: item.name):
        data = _read_json(child)
        if isinstance(data, dict):
            records.append(data)
    return records


def _atomic_write_json(path: Path, payload: dict) -> None:
    parent = path.parent
    if parent.exists() and parent.is_symlink():
        raise OSError("unsafe artifact directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def canonical_payload(graph: dict) -> dict:
    """Return a stable, key-sorted copy without the self-referential digest."""
    payload = {key: value for key, value in graph.items() if key != "graph_sha256"}
    return json.loads(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )


def graph_sha256(graph: dict) -> str:
    """Hash the canonical graph body; the digest itself is never hashed."""
    encoded = json.dumps(
        canonical_payload(graph), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _mermaid_text(value: Any) -> str:
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "#quot;")


def _dot_text(value: Any) -> str:
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", "\\n")
    return text.replace("\\", "\\\\").replace('"', '\\"')


def render_mermaid(graph: dict) -> str:
    """Render the graph with Mermaid-safe labels and quoted node IDs."""
    lines = ["flowchart TD"]
    for node in graph.get("nodes", []):
        node_id = _mermaid_text(node.get("id", ""))
        label = _mermaid_text(node.get("label", node.get("id", "")))
        lines.append(f'  "{node_id}"["{label}"]')
    for edge in graph.get("edges", []):
        source = _mermaid_text(edge.get("from", ""))
        target = _mermaid_text(edge.get("to", ""))
        kind = _mermaid_text(edge.get("type", ""))
        lines.append(f'  "{source}" -->|{kind}| "{target}"')
    return "\n".join(lines) + "\n"


def render_dot(graph: dict) -> str:
    """Render Graphviz-compatible DOT without executing graph content."""
    lines = ["digraph cortex_evidence_graph {", "  rankdir=TD;", "  node [shape=box];"]
    for node in graph.get("nodes", []):
        node_id = _dot_text(node.get("id", ""))
        label = _dot_text(node.get("label", node.get("id", "")))
        node_type = _dot_text(node.get("type", ""))
        lines.append(f'  "{node_id}" [label="{label}", type="{node_type}"];')
    for edge in graph.get("edges", []):
        source = _dot_text(edge.get("from", ""))
        target = _dot_text(edge.get("to", ""))
        kind = _dot_text(edge.get("type", ""))
        lines.append(f'  "{source}" -> "{target}" [label="{kind}"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def export_graph(graph: dict, format: str = "json") -> str | dict:
    """Return the full JSON graph or a Mermaid/DOT rendering."""
    if format not in _EXPORT_FORMATS:
        raise ValueError("format must be json, mermaid or dot")
    if format == "json":
        return graph
    if format == "mermaid":
        return render_mermaid(graph)
    return render_dot(graph)


def artifact_path(root: Path | str, session: str) -> Path:
    return Path(root) / "sessions" / session / "artifacts" / f"evidence_graph_{session}.json"


def receipt_path(root: Path | str, session: str) -> Path:
    return Path(root) / ".cortex" / "assurance-receipts" / f"{session}.json"


def write_graph(root: Path | str, session: str, graph: dict) -> Path:
    """Persist a derived view artifact without touching Java chain state."""
    if not _SESSION_RE.fullmatch(session):
        raise ValueError("invalid session name")
    path = artifact_path(root, session)
    _atomic_write_json(path, graph)
    return path


def persist_receipt(root: Path | str, session: str, receipt: dict) -> Path:
    """Cache a chain-verified receipt so the graph can show it without resigning."""
    if not _SESSION_RE.fullmatch(session):
        raise ValueError("invalid session name")
    if not isinstance(receipt, dict) or receipt.get("schema") != _RECEIPT_SCHEMA:
        raise ValueError("unsupported receipt schema")
    path = receipt_path(root, session)
    _atomic_write_json(path, receipt)
    return path


class _GraphBuilder:
    def __init__(
        self,
        root: Path,
        session: str,
        session_data: dict,
        brain: dict,
        status: dict,
    ) -> None:
        self.root = root
        self.session = session
        self.session_data = session_data
        self.brain = brain
        self.status = status
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple[str, str, str], dict] = {}

    def node(self, node_id: str, node_type: str, label: str, attributes: dict | None = None) -> None:
        clean_id = _short_text(node_id, 240)
        clean_label = _short_text(label or node_id, 160)
        attrs = _json_safe(attributes or {})
        current = self.nodes.get(clean_id)
        if current is None:
            self.nodes[clean_id] = {
                "id": clean_id,
                "type": node_type,
                "label": clean_label,
                "attributes": attrs,
            }
            return
        merged = dict(current.get("attributes") or {})
        merged.update(attrs)
        current["attributes"] = merged

    def edge(self, source: str, target: str, edge_type: str) -> None:
        source = _short_text(source, 240)
        target = _short_text(target, 240)
        key = (source, target, edge_type)
        if key in self.edges:
            return
        self.edges[key] = {
            "id": "e" + _fingerprint(key),
            "from": source,
            "to": target,
            "type": edge_type,
        }

    def finalize(self, catalog: dict, inputs: list[str], generated_at: str) -> dict:
        nodes = sorted(self.nodes.values(), key=lambda item: (item["type"], item["id"]))
        edges = sorted(
            self.edges.values(),
            key=lambda item: (item["from"], item["type"], item["to"], item["id"]),
        )
        graph = {
            "schema": SCHEMA,
            "session": self.session,
            "generated_at": generated_at,
            "claim_boundary": CLAIM_BOUNDARY,
            "inputs": sorted(set(inputs)),
            "catalog": catalog,
            "nodes": nodes,
            "edges": edges,
        }
        graph["graph_sha256"] = graph_sha256(graph)
        return graph


def _json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return _short_text(value, 240)
    if isinstance(value, (list, tuple)):
        return [_json_safe(item, depth + 1) for item in value[:64]]
    if isinstance(value, dict):
        return {
            _short_text(str(key), 80): _json_safe(item, depth + 1)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))[:64]
        }
    return None


def _read_catalog(root: Path) -> tuple[dict[str, dict], dict[str, dict], dict, list[str]]:
    classification_path = root / "1_classification.csv"
    static_path = root / "2_static_map.json"
    decision_path = root / "3_decision_engine.csv"
    manifest_path = root / "config" / "compliance_manifest.json"
    inputs = [
        "1_classification.csv",
        "2_static_map.json",
        "3_decision_engine.csv",
        "config/compliance_manifest.json",
    ]

    checks: dict[str, dict] = {}
    classification: dict[str, dict] = {}
    classification_text = _read_text(classification_path)
    for row in csv.DictReader(classification_text.splitlines()):
        code = _v_code(row.get("code"))
        if not code:
            continue
        record = {
            "name": _short_text(row.get("test_name")),
            "category": _short_text(row.get("category")),
            "tool": _short_text(row.get("tool_or_method")),
        }
        classification[code] = record
        checks.setdefault(code, dict(record))

    static_raw = _read_json(static_path)
    static = static_raw if isinstance(static_raw, dict) else {}
    for code, row in static.items():
        if not _v_code(code) or not isinstance(row, dict):
            continue
        update = {
            "name": _short_text(row.get("name")) or checks.get(code, {}).get("name", ""),
            "category": _short_text(row.get("category")) or checks.get(code, {}).get("category", ""),
            "tool": _short_text(row.get("tool")) or checks.get(code, {}).get("tool", ""),
            "script": _short_text(row.get("script")) or f"{code}.sh",
            "eval_method": _short_text((row.get("decision_rule") or {}).get("method")),
            "severity": _severity(row.get("default_severity")),
        }
        checks.setdefault(code, {}).update({key: value for key, value in update.items() if value})

    decision: dict[str, dict] = {}
    decision_text = _read_text(decision_path)
    fields = [
        "code", "test_name", "category", "tool", "script", "eval_method",
        "pass_criteria", "fail_criteria", "default_severity", "fallback_method",
        "requires_external_tool",
    ]
    for row in csv.DictReader(decision_text.splitlines()):
        code = _v_code(row.get("code"))
        if not code:
            continue
        tail = row.get(None) or []
        severity = _severity(static.get(code, {}).get("default_severity")) or _severity(row.get("default_severity"))
        if severity is None:
            for part in [*tail, row.get("fallback_method"), row.get("requires_external_tool")]:
                if _severity(part):
                    severity = _severity(part)
                    break
        record = {
            "name": _short_text(row.get("test_name")),
            "category": _short_text(row.get("category")),
            "tool": _short_text(row.get("tool")),
            "script": _short_text(row.get("script")),
            "eval_method": _short_text(row.get("eval_method")),
            "severity": severity,
            "decision_engine": True,
        }
        decision[code] = record
        merged = checks.setdefault(code, {})
        for key, value in record.items():
            if value not in (None, "", False):
                merged[key] = value

    scripts = {
        path.stem: path
        for path in (root / "stat_scripts").glob("V-*.sh")
        if path.is_file() and not path.is_symlink()
    }
    for code in scripts:
        checks.setdefault(code, {}).setdefault("script", f"{code}.sh")
    for code, record in checks.items():
        record["executable"] = code in scripts
        record.setdefault("script", None)
        record.setdefault("severity", None)

    manifest_raw = _read_json(manifest_path)
    manifest = manifest_raw if isinstance(manifest_raw, dict) else {}
    for code in sorted(key for key in manifest if _v_code(key)):
        record = checks.setdefault(code, {})
        record["framework_control"] = True
        record.setdefault("name", _short_text(manifest[code].get("description")))
    count_summary = {
        "classification_codes": len(classification),
        "decision_engine_codes": len(decision),
        "static_map_scripts": len(static),
        "probe_scripts": len(scripts),
        "manifest_controls": len([key for key in manifest if _v_code(key)]),
        "total_checks": len(checks),
    }
    return checks, {code: row for code, row in manifest.items() if _v_code(code)}, manifest, inputs, count_summary


def _add_checks(builder: _GraphBuilder, checks: dict[str, dict]) -> None:
    for code, record in checks.items():
        builder.node(
            f"CHK:{code}",
            "check",
            record.get("name") or code,
            {
                "name": record.get("name") or code,
                "category": record.get("category") or "unclassified",
                "tool": record.get("tool") or "unknown",
                "script": record.get("script"),
                "eval_method": record.get("eval_method") or "not_recorded",
                "severity": record.get("severity"),
                "executable": bool(record.get("executable")),
                "framework_control": bool(record.get("framework_control")),
            },
        )


def _add_controls(
    builder: _GraphBuilder,
    checks: dict[str, dict],
    manifest: dict[str, dict],
) -> None:
    for code in sorted(manifest):
        frameworks = manifest[code].get("frameworks")
        if not isinstance(frameworks, dict):
            continue
        for framework in sorted(frameworks):
            if not isinstance(framework, str):
                continue
            builder.node(f"FRM:{framework}", "framework", framework, {"framework": framework})
            controls = frameworks[framework]
            if not isinstance(controls, list):
                continue
            for control_id in sorted(str(item) for item in controls if isinstance(item, str)):
                control_node = f"CTL:{framework}:{control_id}"
                builder.node(
                    control_node, "control", control_id,
                    {"framework": framework, "control_id": control_id},
                )
                builder.edge(f"CHK:{code}", control_node, "MAPS_TO")
                builder.edge(control_node, f"FRM:{framework}", "MAPS_TO")
                for node_id, node in sorted(builder.nodes.items()):
                    if node.get("type") != "verdict" or not node_id.startswith("VER:"):
                        continue
                    attributes = node.get("attributes") or {}
                    if attributes.get("v_code") == code and attributes.get("origin") != "derived_catalog":
                        builder.edge(node_id, control_node, "MAPS_TO")


def _add_devices(builder: _GraphBuilder) -> None:
    session = builder.session_data
    brain = builder.brain
    vendors = session.get("device_vendors") if isinstance(session.get("device_vendors"), dict) else {}
    ingestion = session.get("device_ingestion") if isinstance(session.get("device_ingestion"), dict) else {}
    details = session.get("device_details") if isinstance(session.get("device_details"), dict) else {}
    removed = session.get("removed_devices") if isinstance(session.get("removed_devices"), dict) else {}
    history = session.get("device_scope_history") if isinstance(session.get("device_scope_history"), list) else []
    device_ids: set[str] = set()
    for source in (vendors, ingestion, details, removed):
        device_ids.update(str(key) for key in source if isinstance(key, str))
    for row in brain.get("normalized_results", []) if isinstance(brain.get("normalized_results"), list) else []:
        if isinstance(row, dict) and isinstance(row.get("device_id"), str):
            device_ids.add(row["device_id"])
    findings = session.get("findings") if isinstance(session.get("findings"), list) else []
    for row in findings:
        if isinstance(row, dict) and isinstance(row.get("device_id"), str):
            device_ids.add(row["device_id"])

    for device_id in sorted(device_ids):
        vendor = vendors.get(device_id)
        ingest = ingestion.get(device_id)
        method = ingest.get("method") if isinstance(ingest, dict) else ingest if isinstance(ingest, str) else None
        detail = details.get(device_id) if isinstance(details.get(device_id), dict) else {}
        scope_events = [
            {"action": event.get("action"), "timestamp": event.get("timestamp")}
            for event in history
            if isinstance(event, dict) and event.get("device_id") == device_id
        ]
        builder.node(
            f"DEV:{device_id}",
            "device",
            device_id,
            {
                "device_id": device_id,
                "vendor": _short_text(vendor),
                "ingestion_method": _short_text(method),
                "serial_number": _short_text(detail.get("serial_number")),
                "hardware_model": _short_text(detail.get("hardware_model")),
                "os_version": _short_text(detail.get("os_version")),
                "in_scope": device_id not in removed,
                "removed_at": _short_text(removed.get(device_id)),
                "scope_history": scope_events,
            },
        )


def _assessment_ref(session: str, assessment_id: str, brain_path: str) -> str:
    if isinstance(assessment_id, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", assessment_id):
        return f"sessions/{session}/artifacts/assessments/{assessment_id}.json"
    return brain_path


def _add_assessments(builder: _GraphBuilder, snapshots: list[dict]) -> dict[str, dict]:
    by_id: dict[str, dict] = {}
    brain_ref = f"sessions/{builder.session}/brain_state_{builder.session}.json"
    for snapshot in snapshots:
        assessment_id = _short_text(snapshot.get("assessment_id"), 128)
        if not assessment_id:
            continue
        by_id[assessment_id] = snapshot
        device_id = _short_text(snapshot.get("device_id"), 128)
        builder.node(
            f"ASM:{assessment_id}",
            "assessment",
            assessment_id,
            {
                "assessment_id": assessment_id,
                "started_at": _short_text(snapshot.get("started_at")),
                "config_sha256": _short_text(snapshot.get("config_sha256"), 64),
                "ingestion_method": _short_text(snapshot.get("ingestion_method")),
                "source_filename": _short_text(snapshot.get("source_filename")),
                "vendor": _short_text(snapshot.get("vendor")),
                "evidence_ref": _assessment_ref(builder.session, assessment_id, brain_ref),
            },
        )
        if device_id:
            builder.edge(f"ASM:{assessment_id}", f"DEV:{device_id}", "INGESTED_AS")
    return by_id


def _add_sbc_provenance(
    builder: _GraphBuilder,
    snapshots: dict[str, dict],
) -> list[str]:
    """Attach redacted SBC consent/source/file provenance when it was recorded."""
    inputs = [".cortex/sbc-devices.json", ".cortex/sbc-replay.json", ".cortex/sbc-state.json"]
    replay = _read_json(builder.root / ".cortex" / "sbc-replay.json", private=True)
    devices = _read_json(builder.root / ".cortex" / "sbc-devices.json", private=True)
    states = _read_json(builder.root / ".cortex" / "sbc-state.json", private=True)

    paired = devices.get("devices") if isinstance(devices, dict) else {}
    if isinstance(paired, dict):
        for device_id, record in paired.items():
            if not isinstance(device_id, str) or not isinstance(record, dict):
                continue
            builder.node(
                f"SBC:{device_id}", "device_agent", device_id,
                {
                    "device_id": device_id,
                    "public_key_id": _short_text(record.get("public_key_id"), 32),
                    "paired_at": _short_text(record.get("paired_at")),
                },
            )

    sources: list[dict] = []
    used = replay.get("used") if isinstance(replay, dict) else {}
    if isinstance(used, dict):
        for entry in used.values():
            if not isinstance(entry, dict) or entry.get("session") != builder.session:
                continue
            provenance = entry.get("provenance")
            if isinstance(provenance, dict):
                sources.append(provenance)

    state_records = states.get("states") if isinstance(states, dict) else {}
    if isinstance(state_records, dict):
        for device_id, record in state_records.items():
            if not isinstance(record, dict):
                continue
            candidates = record.get("candidates")
            if not isinstance(candidates, dict):
                continue
            scope = candidates.get("source") if isinstance(candidates.get("source"), dict) else {}
            sources.append({
                "device_agent": {"device_id": device_id},
                "consent": {
                    "consent_id": candidates.get("consent_id"),
                    "expires_at": candidates.get("expires_at"),
                },
                "source": scope,
                "files": candidates.get("files") if isinstance(candidates.get("files"), list) else [],
            })

    for provenance in sources:
        agent = provenance.get("device_agent") if isinstance(provenance.get("device_agent"), dict) else {}
        device_id = _short_text(agent.get("device_id"), 128)
        if device_id:
            builder.node(
                f"SBC:{device_id}", "device_agent", device_id,
                {
                    "device_id": device_id,
                    "agent_version": _short_text(agent.get("agent_version")),
                    "public_key_id": _short_text(agent.get("public_key_id"), 32),
                },
            )

        consent = provenance.get("consent") if isinstance(provenance.get("consent"), dict) else {}
        consent_id = _short_text(consent.get("consent_id"), 128)
        if consent_id:
            consent_node = f"CON:{_fingerprint(consent_id)}"
            scope = provenance.get("source") if isinstance(provenance.get("source"), dict) else {}
            builder.node(
                consent_node, "consent", consent_id,
                {
                    "consent_id": consent_id,
                    "scope": {
                        "source_type": _short_text(scope.get("source_type")),
                        "local_root": _short_text(scope.get("local_root")),
                        "repo_url": _short_text(scope.get("repo_url")),
                        "repo_subdir": _short_text(scope.get("repo_subdir")),
                        "resolved_commit": _short_text(scope.get("resolved_commit"), 64),
                    },
                    "created_at": _short_text(consent.get("created_at")),
                    "expires_at": _short_text(consent.get("expires_at")),
                    "method": _short_text(consent.get("method")),
                },
            )
            if device_id:
                builder.edge(f"SBC:{device_id}", consent_node, "GRANTED_BY")

        source = provenance.get("source") if isinstance(provenance.get("source"), dict) else {}
        if source:
            source_node = f"SRC:{_fingerprint(source)}"
            builder.node(
                source_node, "source_root", source_node.split(":", 1)[1],
                {
                    "source_type": _short_text(source.get("source_type")),
                    "local_root": _short_text(source.get("local_root")),
                    "repo_url": _short_text(source.get("repo_url")),
                    "repo_subdir": _short_text(source.get("repo_subdir")),
                    "resolved_commit": _short_text(source.get("resolved_commit"), 64),
                },
            )
        else:
            source_node = None

        for row in provenance.get("files", []) if isinstance(provenance.get("files"), list) else []:
            if not isinstance(row, dict) or not isinstance(row.get("sha256"), str):
                continue
            digest = row["sha256"]
            if not _SHA256_RE.fullmatch(digest):
                continue
            file_node = f"FILE:{digest}"
            flags = row.get("pf_flags") if isinstance(row.get("pf_flags"), list) else []
            builder.node(
                file_node, "source_file", _short_text(row.get("relative_path")) or digest[:12],
                {
                    "relative_path": _short_text(row.get("relative_path")),
                    "bytes": row.get("bytes") if isinstance(row.get("bytes"), int) else None,
                    "classification": _short_text(row.get("classification")),
                    "selection_reason": _short_text(row.get("selection_reason")),
                    "pf_flags": [_short_text(flag.get("rule_id"), 32) for flag in flags if isinstance(flag, dict)],
                    "sha256": digest,
                },
            )
            if source_node:
                builder.edge(file_node, source_node, "DISCOVERED_IN")
            for flag in flags:
                if not isinstance(flag, dict):
                    continue
                rule_id = _short_text(flag.get("rule_id"), 32)
                if not rule_id:
                    continue
                builder.node(
                    f"PF:{rule_id}", "pf_rule", rule_id,
                    {
                        "rule_id": rule_id,
                        "severity": _short_text(flag.get("severity")),
                        "token_class": _short_text(flag.get("token_class")),
                        "v_code_hint": [_short_text(code, 16) for code in flag.get("v_code_hint", []) if isinstance(code, str)],
                        "advisory_only": True,
                    },
                )
                builder.edge(file_node, f"PF:{rule_id}", "FLAGGED_BY")
            for assessment_id, snapshot in snapshots.items():
                if snapshot.get("config_sha256") == digest:
                    builder.edge(file_node, f"ASM:{assessment_id}", "SELECTED_FOR")
    return inputs


def _add_verdicts(
    builder: _GraphBuilder,
    checks: dict[str, dict],
    snapshots: dict[str, dict],
) -> set[str]:
    brain_ref = f"sessions/{builder.session}/brain_state_{builder.session}.json"
    tested: set[str] = set()
    normalized = builder.brain.get("normalized_results")
    rows = normalized if isinstance(normalized, list) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        code = _v_code(row.get("test_id"))
        verdict = row.get("normalized_result")
        if not code or not isinstance(verdict, str) or verdict.strip().lower() not in _VERDICTS:
            continue
        verdict = verdict.strip().lower()
        tested.add(code)
        assessment_id = _short_text(row.get("assessment_id"), 128) or f"session-{builder.session}"
        verdict_node = f"VER:{assessment_id}:{code}"
        origin = (
            "java_stat"
            if row.get("assessment_kind") == "live_probe" or str(row.get("script") or "").startswith("stat_scripts/")
            else "java_ingest"
        )
        evidence_lines = row.get("evidence_lines")
        lines = evidence_lines if isinstance(evidence_lines, list) else []
        builder.node(
            verdict_node, "verdict", verdict,
            {
                "v_code": code,
                "assessment_id": _short_text(row.get("assessment_id"), 128),
                "device_id": _short_text(row.get("device_id"), 128),
                "origin": origin,
                "recorded_verdict": verdict,
                "derived_status": "tested",
                "evidence_ref": _assessment_ref(builder.session, row.get("assessment_id"), brain_ref),
                "chain_hash": _short_text(row.get("chain_hash"), 64),
            },
        )
        builder.edge(f"CHK:{code}", verdict_node, "EVALUATED_BY")
        if assessment_id in snapshots:
            builder.edge(verdict_node, f"ASM:{assessment_id}", "DERIVED_FROM")
        for index, _line in enumerate(lines[:64], start=1):
            observation = f"OBS:{assessment_id}:{code}:{index}"
            builder.node(
                observation, "observation", f"line {index}",
                {
                    "line_number": index,
                    "v_code": code,
                    "assessment_id": _short_text(row.get("assessment_id"), 128),
                    "finding_class": _short_text(row.get("finding_class")),
                    "evidence_ref": _assessment_ref(builder.session, row.get("assessment_id"), brain_ref),
                },
            )
            builder.edge(observation, f"CHK:{code}", "EVALUATED_BY")
            builder.edge(observation, verdict_node, "EVALUATED_BY")
            if assessment_id in snapshots:
                builder.edge(f"ASM:{assessment_id}", observation, "OBSERVED_AT")

    for code in sorted(set(checks) - tested):
        verdict_node = f"VER:catalog:{code}"
        builder.node(
            verdict_node, "verdict", "not_tested",
            {
                "v_code": code,
                "origin": "derived_catalog",
                "recorded_verdict": None,
                "derived_status": "not_tested",
                "evidence_ref": None,
                "notice": "graph completeness marker; never a Java result or a pass",
            },
        )
        builder.edge(f"CHK:{code}", verdict_node, "EVALUATED_BY")
    return tested


def _add_findings(builder: _GraphBuilder, tested: set[str]) -> None:
    findings = builder.session_data.get("findings")
    rows = findings if isinstance(findings, list) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        code = _v_code(row.get("v_code") or row.get("test_code"))
        if not code:
            continue
        reason = _short_text(row.get("evidence_reason")) or _short_text(row.get("finding_class")) or "recorded finding"
        severity = _severity(row.get("default_severity")) or "none"
        device_id = _short_text(row.get("device_id"), 128)
        assessment_id = _short_text(row.get("assessment_id"), 128)
        digest = _fingerprint([code, device_id, reason, severity], 16)
        finding_node = f"FND:{digest}"
        builder.node(
            finding_node, "finding", reason,
            {
                "reason": reason,
                "severity": severity,
                "remediation": "requires_human_review" if str(row.get("verdict")) == "manual_review" else None,
                "v_code": code,
                "device_id": device_id,
                "review_gated": str(row.get("verdict")) in {"manual_review", "error"},
            },
        )
        if assessment_id:
            builder.edge(f"VER:{assessment_id}:{code}", finding_node, "SUPPORTS")


def _add_chain_and_receipt(builder: _GraphBuilder) -> None:
    chain = builder.status.get("chain") if isinstance(builder.status.get("chain"), dict) else {}
    global_chain = builder.status.get("global_chain") if isinstance(builder.status.get("global_chain"), dict) else {}
    validation = builder.status.get("validation") if isinstance(builder.status.get("validation"), dict) else {}
    chain_tip = _short_text(chain.get("latestHash"), 64) or _short_text(builder.brain.get("chain_hash"), 64)
    if not chain_tip:
        return
    chain_node = f"CHAIN:{builder.session}:{chain_tip}"
    builder.node(
        chain_node, "chain_state", chain_tip[:12],
        {
            "session": builder.session,
            "chain_tip": chain_tip,
            "intact": bool(chain.get("intact")),
            "link_count": chain.get("linkCount") if isinstance(chain.get("linkCount"), int) else None,
            "global_chain_intact": bool(global_chain.get("intact")),
            "validation_valid": bool(validation.get("valid")),
            "external_anchor": None,
        },
    )

    receipt = _read_json(receipt_path(builder.root, builder.session), private=True)
    if not isinstance(receipt, dict) or receipt.get("schema") != _RECEIPT_SCHEMA:
        return
    if receipt.get("chain_tip") != chain_tip or not chain.get("intact"):
        return
    try:
        from bridge.assurance import verify_receipt
    except ImportError:  # pragma: no cover - bridge is imported as a package in production
        from assurance import verify_receipt
    valid, _detail = verify_receipt(receipt)
    if not valid:
        return
    receipt_node = f"RCP:{chain_tip}"
    builder.node(
        receipt_node, "receipt", chain_tip[:12],
        {
            "chain_tip": _short_text(receipt.get("chain_tip"), 64),
            "merkle_root": _short_text(receipt.get("merkle_root"), 64),
            "entry_count": receipt.get("entry_count") if isinstance(receipt.get("entry_count"), int) else None,
            "signature_algorithm": _short_text(receipt.get("signature_algorithm")),
            "external_anchor": None,
            "trust_scope": _short_text(receipt.get("trust_scope")),
        },
    )
    builder.edge(chain_node, receipt_node, "SIGNED_BY")


def build_graph(
    root: Path | str,
    session: str,
    *,
    now: datetime | None = None,
    status: dict | None = None,
) -> dict:
    """Build a derived evidence view from recorded session artifacts only."""
    if not _SESSION_RE.fullmatch(session):
        raise ValueError("invalid session name")
    base = Path(root)
    session_dir = base / "sessions" / session
    if session_dir.is_symlink() or not session_dir.is_dir():
        raise FileNotFoundError("session not found")
    session_file = session_dir / f"{session}.json"
    brain_file = session_dir / f"brain_state_{session}.json"
    session_data = _read_json(session_file)
    brain = _read_json(brain_file)
    if not isinstance(session_data, dict) or not isinstance(brain, dict):
        raise ValueError("session artifacts are unavailable")

    checks, manifest, _manifest_all, inputs, count_summary = _read_catalog(base)
    builder = _GraphBuilder(base, session, session_data, brain, status if isinstance(status, dict) else {})
    _add_checks(builder, checks)
    _add_devices(builder)
    snapshots = _add_assessments(builder, _read_json_dir(session_dir / "artifacts" / "assessments"))
    sbc_inputs = _add_sbc_provenance(builder, snapshots)
    inputs.extend(sbc_inputs)
    tested = _add_verdicts(builder, checks, snapshots)
    _add_findings(builder, tested)
    _add_controls(builder, checks, manifest)
    _add_chain_and_receipt(builder)
    inputs.extend([f"sessions/{session}/{session}.json", f"sessions/{session}/brain_state_{session}.json"])

    catalog = dict(count_summary)
    catalog.update({
        "recorded_verdicts": len(tested),
        "not_tested": len(checks) - len(tested),
        "framework_nodes": sum(1 for node in builder.nodes.values() if node["type"] == "framework"),
        "claim_boundary": "complete catalog with explicit not_tested; no invented evidence",
    })
    return builder.finalize(catalog, inputs, _iso_z(now))
