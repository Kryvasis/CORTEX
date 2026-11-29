"""Read-only evidence views used by the Training, Results and Topology pages.

Nothing here writes session state, evidence, the hash chain or a receipt, and
nothing here creates a verdict: recorded rows are re-shaped for display and
Defuse asks the Java planner for a prediction. Configuration text is redacted before it reaches a browser.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import tempfile
from pathlib import Path

from flask import Blueprint, jsonify, request

lab_bp = Blueprint("lab", __name__)

SEMANTIC_CODES = ["V-003", "V-006", "V-013", "V-057", "V-058", "V-071", "V-104", "V-107", "V-108"]
FIXABLE_CODES = ["V-003", "V-006", "V-013", "V-057"]
MAX_LINES = 5000
_LINE_REF_RE = re.compile(r"^L(\d+):")

# Redaction is deliberately greedy: everything after a secret-bearing keyword is
# dropped. Losing some context is acceptable; leaking a credential is not.
_SECRET_RE = re.compile(
    r"(?i)((?<![A-Za-z])(?:password|passwd|secret|psksecret|phash|community|passphrase|"
    r"pre-shared-key|preshared-key|key-string|auth-password|auth-pwd|priv-pwd|pwd|priv-password|private-key|"
    r"secretaccesskey|secret[_-]access[_-]key|access[_-]?key(?:[_-]?id)?|api[_-]?key|"
    r"token|key|md5|sha)(?![A-Za-z-])\"?(?:\s*[:=]\s*|\s+))(\S.*)$"
)
_HASH_RE = re.compile(r"\$(?:1|5|6|8|9|y|2[aby])\$\S+")
_AKIA_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_URL_CREDENTIAL_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")


def redact_lines(lines: list[str]) -> list[str]:
    result: list[str] = []
    in_pem = False
    in_snmp_block = False
    for line in lines:
        stripped = line.strip().lower()
        if in_pem:
            if "-----end" in stripped:
                in_pem = False
            result.append("[REDACTED KEY MATERIAL]")
            continue
        if "-----begin" in stripped and "key" in stripped:
            in_pem = "-----end" not in stripped
            result.append("[REDACTED KEY MATERIAL]")
            continue
        if stripped.startswith("config "):
            in_snmp_block = "snmp community" in stripped
        elif stripped == "end":
            in_snmp_block = False
        safe = line
        if in_snmp_block:
            safe = re.sub(r"(?i)^(\s*set\s+name\s+)\S.*$", r"\1[REDACTED]", safe)
        safe = _SECRET_RE.sub(r"\1[REDACTED]", safe)
        safe = _HASH_RE.sub("[REDACTED]", safe)
        safe = _AKIA_RE.sub("[REDACTED]", safe)
        safe = _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", safe)
        result.append(safe)
    return result


def _host():
    """Import the host app lazily to avoid a blueprint registration cycle."""
    from bridge import app as app_module
    return app_module


def _error(message: str, status: int = 400):
    return _host().error_response(message, status)


def _load(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(path.name)
    # strict=False: older evidence may carry raw control characters in strings.
    data = json.loads(path.read_text(encoding="utf-8"), strict=False)
    if not isinstance(data, dict):
        raise ValueError("unexpected evidence format")
    return data


def _session_files(name: str) -> tuple[Path, dict, dict]:
    folder = Path(_host().TRINETRA_ROOT) / "sessions" / name
    if folder.is_symlink():
        raise FileNotFoundError(name)
    return folder, _load(folder / f"{name}.json"), _load(folder / f"brain_state_{name}.json")


def _with_session(view):
    """Validate identifiers and translate unreadable evidence into safe errors."""
    def wrapped(name, **kwargs):
        host = _host()
        if not host.validate_session(name):
            return _error("invalid session name", 400)
        device_id = kwargs.get("device_id")
        if device_id is not None and not host.validate_device(device_id):
            return _error("invalid device_id", 400)
        try:
            return view(name, *_session_files(name), **kwargs)
        except FileNotFoundError:
            return _error("session or stored evidence not found", 404)
        except (OSError, ValueError):
            return _error("assessment evidence could not be read", 500)
    wrapped.__name__ = view.__name__
    return wrapped


def _rows(brain: dict) -> list[dict]:
    return [row for row in brain.get("normalized_results") or [] if isinstance(row, dict)]


def assessments_by_device(session: dict, brain: dict) -> dict[str, list[dict]]:
    """Group recorded rows into per-device assessment snapshots, oldest first."""
    removed = session.get("removed_devices") or {}
    grouped: dict[str, dict[str, dict]] = {}
    for index, row in enumerate(_rows(brain)):
        device = str(row.get("device_id") or "")
        code = str(row.get("test_id") or "")
        if not device or not code or device in removed:
            continue
        assessment = str(row.get("assessment_id") or "unversioned")
        snapshot = grouped.setdefault(device, {}).setdefault(assessment, {
            "assessment_id": assessment, "timestamp": "", "order": index,
            "config_sha256": row.get("config_sha256"), "vendor": row.get("vendor"),
            "verdicts": {}, "rows": [],
        })
        snapshot["order"] = index
        snapshot["timestamp"] = max(snapshot["timestamp"], str(row.get("timestamp") or ""))
        snapshot["verdicts"][code] = str(row.get("normalized_result") or "manual_review").lower()
        snapshot["rows"].append(row)
    return {device: sorted(items.values(), key=lambda item: item["order"])
            for device, items in sorted(grouped.items())}


@lab_bp.get("/api/session/<name>/lab/timeline")
@_with_session
def timeline(name, folder, session, brain):
    manifest = _load(Path(_host().TRINETRA_ROOT) / "config" / "compliance_manifest.json")
    controls = [{
        "id": code,
        "description": str(manifest[code].get("description") or ""),
        "config_checkable": code in SEMANTIC_CODES,
        "fixable": code in FIXABLE_CODES,
    } for code in sorted(manifest) if code.startswith("V-")]
    vendors = session.get("device_vendors") or {}
    devices = []
    for device, snapshots in assessments_by_device(session, brain).items():
        devices.append({
            "device_id": device,
            "vendor": vendors.get(device, "unknown"),
            "assessments": [{key: snap[key] for key in
                             ("assessment_id", "timestamp", "order", "config_sha256", "verdicts")}
                            for snap in snapshots],
        })
    return jsonify(session=name, controls=controls, devices=devices)


def _stored_config(folder: Path, device_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_\-]", "_", device_id)
    path = folder / "artifacts" / f"{safe}_uploaded_config.txt"
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise FileNotFoundError("stored configuration")
    return path.read_bytes().decode("utf-8", errors="replace")


@lab_bp.get("/api/session/<name>/devices/<device_id>/lab/xray")
@_with_session
def xray(name, folder, session, brain, device_id):
    snapshots = assessments_by_device(session, brain).get(device_id)
    if not snapshots:
        return _error("no recorded assessment for this device", 404)
    latest = snapshots[-1]
    config = _stored_config(folder, device_id)
    raw_lines = re.split(r"\r?\n", config)
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    marks: list[list[dict]] = [[] for _ in raw_lines]

    findings = []
    for row in latest["rows"]:
        code = row.get("test_id")
        verdict = str(row.get("normalized_result") or "").lower()
        located = []
        for evidence in row.get("evidence_lines") or []:
            match = _LINE_REF_RE.match(str(evidence))
            number = int(match.group(1)) if match else 0
            if 1 <= number <= len(raw_lines) and number not in located:
                located.append(number)
                marks[number - 1].append({"code": code, "verdict": verdict})
        findings.append({
            "code": code, "verdict": verdict, "lines": located,
            "unlocated": len(row.get("evidence_lines") or []) - len(located),
            "reason": row.get("evidence_reason"),
        })
    for row in latest["rows"]:
        review = row.get("configuration_review")
        if not isinstance(review, dict):
            continue
        for item in review.get("observations") or []:
            for number in item.get("line_numbers") or []:
                if isinstance(number, int) and 1 <= number <= len(raw_lines):
                    marks[number - 1].append({"code": item.get("id"), "verdict": "observed_risk"})

    stored_unknown = (session.get("unrecognized_config_lines") or {}).get(device_id) or []
    unknown = {str(line).strip() for line in stored_unknown}
    safe_lines = redact_lines(raw_lines)
    lines = []
    for index, text in enumerate(safe_lines[:MAX_LINES]):
        found = {mark["verdict"] for mark in marks[index]}
        if found & {"fail", "observed_risk"}:
            state = "fail"
        elif "pass" in found:
            state = "pass"
        elif found:
            state = "review"
        elif raw_lines[index].strip() in unknown:
            state = "unrecognized"
        else:
            state = "quiet"
        lines.append({"n": index + 1, "text": text[:500], "state": state, "marks": marks[index]})

    digest = hashlib.sha256(config.encode("utf-8")).hexdigest()
    return jsonify(
        session=name, device_id=device_id, vendor=latest.get("vendor"),
        assessment_id=latest["assessment_id"], lines=lines, findings=findings,
        truncated=len(raw_lines) > MAX_LINES,
        config_matches_assessment=digest == latest.get("config_sha256"),
        redaction_notice="Credential-like values are removed before display.",
    )


def _helper_json(args: list[str]) -> dict:
    code, out, _err = _host().run_java_helper("TrinetraBridgeHelper", args, timeout=60)
    start, end = out.find("{"), out.rfind("}")
    if code != 0 or start < 0:
        raise ValueError("planner failed")
    return json.loads(out[start:end + 1], strict=False)


@lab_bp.post("/api/session/<name>/devices/<device_id>/lab/defuse")
@_with_session
def defuse(name, folder, session, brain, device_id):
    host = _host()
    if not host.EXPENSIVE_OP_SLOTS.acquire(blocking=False):
        return _error("Cortex is busy with another assessment or export. Retry shortly.", 429)
    try:
        data = request.get_json(silent=True)
        requested = data.get("vcodes") if isinstance(data, dict) else None
        if not isinstance(requested, list):
            return _error("vcodes[] required", 400)
        codes = [code for code in FIXABLE_CODES if code in requested]
        if not codes:
            return _error("only V-003, V-006, V-013 and V-057 have patch templates", 400)
        snapshots = assessments_by_device(session, brain).get(device_id)
        if not snapshots:
            return _error("no recorded assessment for this device", 404)
        vendor = str((session.get("device_vendors") or {}).get(device_id) or "")
        if not host.validate_vendor(vendor):
            return _error("this device has no vendor with patch templates", 422)
        original = _stored_config(folder, device_id)
        with tempfile.TemporaryDirectory() as scratch:
            before_path = Path(scratch) / "before.txt"
            after_path = Path(scratch) / "after.txt"
            before_path.write_text(original, encoding="utf-8")
            patched = _helper_json(
                ["remediation-apply", vendor, str(before_path), ",".join(codes)]
            ).get("patched_config", "")
            if not patched.strip() or patched.strip() == original.strip():
                return _error("the planner produced no patch for the selected controls", 422)
            after_path.write_text(patched, encoding="utf-8")
            result = _helper_json([
                "remediation-preview", vendor, str(before_path), str(after_path),
                ",".join(SEMANTIC_CODES),
            ])
        preview = result.get("preview") or {}
        per_code = preview.get("per_vcode") or {}
        if not per_code:
            return _error("the prediction could not be computed", 422)
        diff = difflib.unified_diff(
            redact_lines(original.splitlines()), redact_lines(patched.splitlines()),
            "a/device.conf", "b/device.conf", lineterm="", n=2,
        )
        return jsonify(
            session=name, device_id=device_id, vendor=vendor, applied=codes,
            before=per_code.get("before") or {}, after=per_code.get("after") or {},
            framework_delta=preview.get("delta") or {},
            diff="\n".join(diff),
            basis="Predicted from a server-built patch evaluated in memory. Nothing is applied or recorded.",
        )
    except ValueError:
        return _error("the prediction could not be computed", 422)
    finally:
        host.EXPENSIVE_OP_SLOTS.release()
