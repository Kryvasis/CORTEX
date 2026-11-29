import re
import subprocess
import json
import os
import hashlib
import hmac
import shlex
import threading
import ipaddress
from functools import wraps
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, request, jsonify, send_from_directory, Response

try:
    from bridge import live_fetcher
    from bridge.assurance import build_receipt, capability_report, verify_receipt
    from bridge.request_boundary import install_request_boundary
    from bridge.website import bp as website_bp
    from bridge.sbc_api import sbc_bp
    from bridge.assistant_api import assistant_bp
    from bridge.lab_api import lab_bp
    from bridge.evidence_graph import (
        build_graph as build_evidence_graph,
        export_graph as export_evidence_graph,
        persist_receipt,
        write_graph as write_evidence_graph,
    )
    from bridge.config_validation import is_web_document, HTML_ERROR, CONFIG_SANITY_ERROR, is_plausible_config, looks_like_html
    from bridge import rfid_store, rfid_pipeline
except ImportError:
    import live_fetcher
    from assurance import build_receipt, capability_report, verify_receipt
    from request_boundary import install_request_boundary
    from website import bp as website_bp
    from sbc_api import sbc_bp
    from assistant_api import assistant_bp
    from lab_api import lab_bp
    from evidence_graph import (
        build_graph as build_evidence_graph,
        export_graph as export_evidence_graph,
        persist_receipt,
        write_graph as write_evidence_graph,
    )
    from config_validation import is_web_document, HTML_ERROR, CONFIG_SANITY_ERROR, is_plausible_config, looks_like_html
    import rfid_store, rfid_pipeline

try:
    from bridge.config import (
        TRINETRA_BIN,
        TRINETRA_ROOT,
        JAVA_OUT,
        JAVA_LIB,
        SUBPROCESS_TIMEOUT,
        FLASK_SECRET,
        MAX_REQUEST_BYTES,
        TRAINING_REVIEWER_TOKENS_FILE,
        MAX_CONCURRENT_EXPENSIVE_OPS,
        EXPENSIVE_OP_RETRY_AFTER_SECONDS,
    )
except ImportError:
    from config import (
        TRINETRA_BIN,
        TRINETRA_ROOT,
        JAVA_OUT,
        JAVA_LIB,
        SUBPROCESS_TIMEOUT,
        FLASK_SECRET,
        MAX_REQUEST_BYTES,
        TRAINING_REVIEWER_TOKENS_FILE,
        MAX_CONCURRENT_EXPENSIVE_OPS,
        EXPENSIVE_OP_RETRY_AFTER_SECONDS,
    )

app = Flask(__name__)
app.secret_key = FLASK_SECRET
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
app.register_blueprint(website_bp)
# Optional SBC routes stay registered but return 404 until TRINETRA_SBC_ENABLED is
# true, so make start is unchanged for every existing workflow.
app.register_blueprint(sbc_bp)
# Advisory chat routes are always registered; they fail closed (503) when the
# local OpenCode service or the named cortex-guide agent is unavailable.
app.register_blueprint(assistant_bp)
# Read-only visual views over recorded evidence (Lab workspace).
app.register_blueprint(lab_bp)
install_request_boundary(app)

# Atomic replace protects readers from partial JSON, while this lock also
# prevents concurrent requests in one bridge process from losing an entry.
TRAINING_MAP_LOCK = threading.Lock()
ACTIVITY_LOCK = threading.Lock()
EXPENSIVE_OP_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_EXPENSIVE_OPS)

TRAINABLE_BASELINE_FIELDS = {
    "management_plane.ssh_enabled",
    "management_plane.ssh_version",
    "management_plane.telnet_enabled",
    "management_plane.http_enabled",
    "management_plane.http_secure_only",
    "management_plane.exec_timeout",
    "management_plane.source_route_enabled",
    "authentication.aaa_enabled",
    "authentication.has_enable_secret",
    "authentication.has_enable_password",
    "authentication.password_encryption_enabled",
    "logging.enabled",
    "cryptography.strong_crypto_enabled",
    "cryptography.tls12_or_higher",
    "acl.has_granular_acls",
    "network_segmentation.dynamic_trunking_enabled",
    "network_segmentation.public_sensitive_ingress",
}
BOOLEAN_BASELINE_FIELDS = TRAINABLE_BASELINE_FIELDS - {
    "management_plane.ssh_version", "management_plane.exec_timeout"
}


def _compile_training_regex(value, field_name, *, required=False):
    value = str(value or "").strip()
    if required and not value:
        raise ValueError(f"{field_name} is required")
    if not value:
        return None
    if len(value) > 500 or "\n" in value or "\r" in value:
        raise ValueError(f"{field_name} must be one line up to 500 characters")
    # Block common nested-quantifier forms that can create catastrophic
    # backtracking in both the Python approval gate and Java runtime.
    if re.search(r"\([^)]*[+*][^)]*\)[+*{]", value) or re.search(r"(\.\*){2,}|(\.\+){2,}", value):
        raise ValueError(f"{field_name} contains an unsafe nested quantifier")
    try:
        return re.compile(value, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"{field_name} is not a valid regular expression: {exc}") from exc


def _training_examples(value, field_name):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 10:
        raise ValueError(f"{field_name} must be a list of at most 10 examples")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 500 or "\n" in item or "\r" in item:
            raise ValueError(f"{field_name} contains an invalid example")
        result.append(item.strip())
    return result


def _validate_rule_regression(entry):
    pattern = _compile_training_regex(entry.get("pattern"), "pattern", required=True)
    negated = _compile_training_regex(entry.get("negated_pattern"), "negated_pattern")
    _compile_training_regex(entry.get("context_pattern"), "context_pattern")
    _compile_training_regex(entry.get("os_version_pattern"), "os_version_pattern")
    positives = _training_examples(entry.get("positive_examples"), "positive_examples")
    negatives = _training_examples(entry.get("negative_examples"), "negative_examples")
    if not positives or not negatives:
        raise ValueError("activation requires at least one matching and one non-matching regression example")
    failed_positive = [sample for sample in positives if not (pattern.search(sample) or (negated and negated.search(sample)))]
    failed_negative = [sample for sample in negatives if pattern.search(sample) or (negated and negated.search(sample))]
    if failed_positive:
        raise ValueError("a matching regression example is not recognized by the rule")
    if failed_negative:
        raise ValueError("a non-matching regression example is incorrectly recognized by the rule")
    return {"passed": True, "matching": len(positives), "non_matching": len(negatives)}

# ── Validation regexes (reject before subprocess) ──
SESSION_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
TEST_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")  # e.g. V-003, T-SHARED, T_CISCO
# device_id: allow IP, hostname, simple identifiers; reject shell metachars
DEVICE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
VENDOR_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._\-]{0,254}[A-Za-z0-9])?$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,127}$")
ACTIVITY_OPERATION_RE = re.compile(r"^[A-Za-z0-9_-]{8,80}$")

ACTIVITY_STAGES = {
    "intake", "validate", "collect", "fingerprint", "stage", "evaluate",
    "persist", "complete", "error",
}


def activity_operation():
    operation_id = (request.headers.get("X-Cortex-Operation") or "").strip()
    return operation_id if ACTIVITY_OPERATION_RE.fullmatch(operation_id) else None


def activity_path(name):
    return Path(TRINETRA_ROOT) / "sessions" / name / f"activity_{name}.json"


def read_activity(name):
    path = activity_path(name)
    if not path.is_file() or path.is_symlink():
        return {"session": name, "operation_id": None, "status": "idle", "events": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("events"), list):
            raise ValueError("invalid activity trace")
        return data
    except (OSError, ValueError, json.JSONDecodeError):
        return {"session": name, "operation_id": None, "status": "unavailable", "events": []}


def record_activity(name, operation_id, stage, command, message, *, level="info", status="running", reset=False, summary=None):
    """Persist a bounded, sanitized operational trace. Callers supply only allowlisted metadata."""
    if not validate_session(name) or not ACTIVITY_OPERATION_RE.fullmatch(operation_id or ""):
        return
    if stage not in ACTIVITY_STAGES or level not in ("info", "success", "warning", "error"):
        return
    path = activity_path(name)
    if not path.parent.is_dir() or path.parent.is_symlink():
        return
    with ACTIVITY_LOCK:
        data = read_activity(name)
        if reset or data.get("operation_id") != operation_id:
            data = {
                "session": name,
                "operation_id": operation_id,
                "status": "running",
                "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "events": [],
                "next_event_id": 1,
            }
        events = data["events"]
        event_id = max(int(data.get("next_event_id", 1)), 1)
        events.append({
            "id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "stage": stage,
            "level": level,
            "command": str(command)[:240],
            "message": str(message)[:320],
        })
        data["events"] = events[-120:]
        data["next_event_id"] = event_id + 1
        data["status"] = status
        if summary is not None:
            data["summary"] = summary
        data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        import tempfile
        temp_name = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", delete=False, dir=path.parent, encoding="utf-8") as temp_file:
                json.dump(data, temp_file, indent=2)
                temp_name = temp_file.name
            os.replace(temp_name, path)
            temp_name = None
        finally:
            if temp_name:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

# Strict hostname validation per RFC 1123 — used for fetch targets (ip/hostname and URL host)
# Hostname must be 3-253 chars, labels 1-63, alphanum/hyphen, not start/end hyphen.
# Single-label hostnames must be >=3 chars; multi-label TLD must be >=2 letters.
def is_valid_hostname(hostname: str) -> bool:
    if not isinstance(hostname, str):
        return False
    if len(hostname) < 3 or len(hostname) > 253:
        return False
    if hostname[0] == "." or hostname[-1] == "." or ".." in hostname:
        return False
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-" for c in hostname):
        return False
    labels = hostname.split(".")
    for label in labels:
        if not 1 <= len(label) <= 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not label[0].isalnum() or not label[-1].isalnum():
            return False
        if not all(c.isalnum() or c == "-" for c in label):
            return False
    if len(labels) > 1:
        tld = labels[-1]
        if len(tld) < 2 or not tld.isalpha():
            return False
    # Single-label hostnames must not be purely numeric (would be ambiguous with IP)
    if len(labels) == 1 and hostname.isdigit():
        return False
    return True


def is_valid_ip_or_hostname(target: str) -> bool:
    if not isinstance(target, str) or not target.strip():
        return False
    t = target.strip()
    # Try IP first (covers IPv4 and IPv6)
    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        pass
    return is_valid_hostname(t)


# Block obvious injection characters even if regex would allow (defense in depth)
INJECTION_CHARS = set(';|&$`><\\\'"*\n\r')

def contains_injection(s: str) -> bool:
    if not isinstance(s, str):
        return True
    return any(c in s for c in INJECTION_CHARS)

def validate_session(name: str):
    if not isinstance(name, str) or not SESSION_RE.match(name) or contains_injection(name):
        return False
    return True


def saved_session_names(root, require_receipt=False):
    """List active saved session folders without following symlinks."""
    sessions_root = Path(root) / "sessions"
    names = []
    if not sessions_root.is_dir():
        return names
    for folder in sessions_root.iterdir():
        if (not folder.is_dir() or folder.is_symlink()
                or not validate_session(folder.name)
                or (folder / ".cortex-archived").is_file()):
            continue
        if not (folder / f"{folder.name}.json").is_file():
            continue
        if require_receipt and not (folder / f"brain_state_{folder.name}.json").is_file():
            continue
        names.append(folder.name)
    return sorted(names)


def validate_test_id(tid: str):
    if not isinstance(tid, str) or not TEST_ID_RE.match(tid) or contains_injection(tid):
        return False
    # Enforce typical test_id shape: at least one hyphen or at least 2 chars
    return True

def validate_device(did: str):
    if not isinstance(did, str) or not DEVICE_RE.match(did) or contains_injection(did):
        return False
    return True

def validate_vendor(v: str):
    if not isinstance(v, str) or not VENDOR_RE.match(v) or contains_injection(v):
        return False
    return True

def get_framework_filter():
    """Parse ?frameworks=CIS,STIG,NIST_800-53 etc. Returns list or None."""
    raw = request.args.get("frameworks") or request.args.get("framework") or request.args.get("benchmarks")
    if not raw:
        # Also accept JSON body for POST fallback (not used by GET but harmless)
        try:
            body = request.get_json(silent=True) or {}
            raw = body.get("frameworks") or body.get("framework") or body.get("benchmarks")
            if isinstance(raw, list):
                raw = ",".join(raw)
        except:
            pass
    if not raw or not isinstance(raw, str):
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    valid = []
    for p in parts:
        if not re.match(r"^[A-Za-z0-9_\-\.]+$", p):
            continue
        if contains_injection(p):
            continue
        valid.append(p)
    return valid if valid else None

# ── Subprocess helpers ──
def run_trinetra(args, timeout=SUBPROCESS_TIMEOUT):
    """
    Run trinetra CLI via subprocess without shell.
    args: list of CLI args, e.g. ["-new", "sess", "target"]
    Returns (returncode, stdout, stderr)
    """
    cmd = [TRINETRA_BIN] + args
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as e:
        return 124, "", f"trinetra timed out after {timeout}s: {e}"
    except FileNotFoundError as e:
        return 127, "", f"trinetra binary not found at {TRINETRA_BIN}: {e}"
    except Exception as e:
        return 1, "", f"subprocess error: {e}"

def run_java_helper(class_name, args, timeout=SUBPROCESS_TIMEOUT):
    """
    Run a Java helper class via java -Dtrinetra.root -cp out:lib/* <class> <args>
    """
    java_bin = "java"
    cp = f"{JAVA_OUT}:{JAVA_LIB}"
    cmd = [java_bin, f"-Dtrinetra.root={TRINETRA_ROOT}", "-cp", cp, class_name] + args
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as e:
        return 124, "", f"java helper timed out after {timeout}s: {e}"
    except Exception as e:
        return 1, "", f"java helper error: {e}"

def error_response(message, status=400, details=None):
    body = {"error": message}
    if details:
        body["details"] = details
    return jsonify(body), status


def opaque_pdf_error(status=500):
    """Return a generic PDF failure; helper output may contain host paths."""
    return error_response("PDF export is unavailable. Check the session status and retry.", status)


def freeze_pdf_snapshot(session, scope, framework_filter, status_data, report_markdown,
                        generated_at, subject=None):
    """Persist a canonical, hash-addressed snapshot of the exported assessment."""
    payload = {
        "schema": "cortex.pdf-snapshot.v1",
        "session": session,
        "scope": scope,
        "subject": subject or {"kind": "session"},
        "framework_filter": sorted(str(value) for value in (framework_filter or [])),
        "generated_at": generated_at,
        "status": status_data if isinstance(status_data, dict) else {},
        "report_sha256": hashlib.sha256(report_markdown.encode("utf-8")).hexdigest(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    payload["snapshot_id"] = digest[:20]
    payload["snapshot_sha256"] = digest
    directory = Path(TRINETRA_ROOT) / ".cortex" / "report-snapshots"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{digest[:20]}.json"
    temporary = directory / f"{digest[:20]}.json.tmp"
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, target)
    return payload


def guard_expensive_operation(view):
    """Single-process, non-blocking guard for Java/network-heavy requests."""
    @wraps(view)
    def guarded(*args, **kwargs):
        if not EXPENSIVE_OP_SLOTS.acquire(blocking=False):
            response, status = error_response(
                "Cortex is busy with another assessment or export. Retry shortly.", 429
            )
            response.headers["Retry-After"] = str(EXPENSIVE_OP_RETRY_AFTER_SECONDS)
            return response, status
        try:
            return view(*args, **kwargs)
        finally:
            EXPENSIVE_OP_SLOTS.release()
    return guarded


def authenticated_reviewer():
    """Return (reviewer, error). Body-only mode remains when no token file is set."""
    token_file = str(TRAINING_REVIEWER_TOKENS_FILE or "").strip()
    if not token_file:
        body = request.get_json(silent=True)
        return str(body.get("reviewer") if isinstance(body, dict) else "").strip(), None
    claimed = str(request.headers.get("X-Cortex-Reviewer") or "").strip()
    token = str(request.headers.get("X-Cortex-Reviewer-Token") or "")
    try:
        tokens = json.loads(Path(token_file).read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None, error_response("reviewer token store is unavailable", 503)
    if not isinstance(tokens, dict) or not claimed or claimed not in tokens:
        return None, error_response("an authenticated reviewer is required", 401)
    expected = str(tokens[claimed])
    if (not expected or not token or len(claimed) > 80 or contains_injection(claimed)
            or not hmac.compare_digest(token, expected)):
        return None, error_response("an authenticated reviewer is required", 401)
    return claimed, None


def markdown_cells(line):
    """Preserve empty metadata columns and escaped pipes in evidence tables."""
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line.strip().removeprefix("|").removesuffix("|"))]

DETAILED_START = "<!-- detailed-report:start -->"
DETAILED_END = "<!-- detailed-report:end -->"


def split_detailed_report(markdown):
    """Separate the Java-written detailed findings section from the report body."""
    start = markdown.rfind(DETAILED_START)
    end = markdown.rfind(DETAILED_END)
    if start < 0 or end <= start:
        return markdown, ""
    return (markdown[:start] + markdown[end + len(DETAILED_END):],
            markdown[start + len(DETAILED_START):end])


def detailed_report_flowables(section, styles):
    """Render the detailed section's small Markdown subset as escaped PDF text."""
    if not section.strip():
        return []
    from xml.sax.saxutils import escape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import PageBreak, Paragraph

    body = ParagraphStyle("detailBody", parent=styles["Normal"], fontSize=9, leading=13, spaceAfter=3)
    bullet = ParagraphStyle("detailBullet", parent=body, leftIndent=14, bulletIndent=4)
    source = ParagraphStyle("detailSource", parent=bullet, fontName="Courier", fontSize=8, leading=11)
    headings = {"## ": styles["Heading1"], "### ": styles["Heading2"], "#### ": styles["Heading3"]}

    def inline(text):
        return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escape(text))

    flowables = [PageBreak()]
    for raw in section.splitlines():
        line = raw.strip()
        if not line:
            continue
        marker = next((key for key in headings if line.startswith(key)), None)
        if marker:
            flowables.append(Paragraph(escape(line[len(marker):]), headings[marker]))
        elif line.startswith("- Source: `"):
            flowables.append(Paragraph(escape(line[len("- Source: `"):].rstrip("`")), source, bulletText=">"))
        elif line.startswith("- "):
            flowables.append(Paragraph(inline(line[2:]), bullet, bulletText="-"))
        else:
            flowables.append(Paragraph(inline(line), body))
    return flowables


# ── Health ──
@app.route("/api/health", methods=["GET"])
def health():
    # Do not expose host filesystem paths or executable locations to callers.
    return jsonify({"status": "ok", "service": "cortex-bridge"})


@app.route("/api/assurance/capabilities", methods=["GET"])
def assurance_capabilities():
    """Publish implementation coverage without converting tests into accuracy claims."""
    try:
        return jsonify(capability_report(TRINETRA_ROOT)), 200
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response(f"capability registry unavailable: {exc}", 500)


@app.route("/api/sessions", methods=["GET"])
def list_saved_sessions():
    """List saved assessments so stale links can be cleared without 404 requests."""
    try:
        return jsonify({"sessions": saved_session_names(TRINETRA_ROOT)}), 200
    except OSError:
        return error_response("saved assessment list unavailable", 500)


@app.route("/api/assurance/sessions", methods=["GET"])
def assurance_sessions():
    """List only saved sessions that can currently produce an integrity receipt."""
    try:
        return jsonify({"sessions": saved_session_names(TRINETRA_ROOT, require_receipt=True)}), 200
    except OSError:
        return error_response("saved assessment list unavailable", 500)


@app.route("/api/session/<name>/integrity-receipt", methods=["GET"])
def integrity_receipt(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    brain_path = os.path.join(TRINETRA_ROOT, "sessions", name, f"brain_state_{name}.json")
    if not os.path.isfile(brain_path):
        return error_response(f"session not found: {name}", 404)
    try:
        rc, status_output, status_error = run_java_helper("TrinetraBridgeHelper", ["status", name])
        if rc != 0:
            return error_response("assessment chain could not be verified before signing", 409, {"stderr": status_error})
        status = json.loads(status_output)
        if not (status.get("chain") or {}).get("intact", False):
            return error_response("assessment chain is not intact; receipt was not generated", 409, {"chain": status.get("chain")})
        with open(brain_path, "r", encoding="utf-8") as handle:
            brain = json.load(handle)
        receipt = build_receipt(TRINETRA_ROOT, name, brain, chain_verified=True)
        persist_receipt(TRINETRA_ROOT, name, receipt)
        return jsonify({"receipt": receipt}), 200
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response(f"assessment evidence could not be signed: {exc}", 500)


@app.route("/api/session/<name>/evidence-graph", methods=["GET"])
@guard_expensive_operation
def session_evidence_graph(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    session_file = Path(TRINETRA_ROOT) / "sessions" / name / f"{name}.json"
    if session_file.is_symlink() or not session_file.is_file():
        return error_response(f"session not found: {name}", 404)
    export_format = (request.args.get("format") or "json").strip().lower()
    if export_format not in {"json", "mermaid", "dot"}:
        return error_response("format must be json, mermaid or dot", 400)

    try:
        rc, status_output, _status_error = run_java_helper("TrinetraBridgeHelper", ["status", name])
        if rc != 0:
            return error_response("evidence graph is unavailable", 500)
        status = json.loads(status_output)
        if not isinstance(status, dict):
            raise ValueError("invalid session status")
        graph = build_evidence_graph(TRINETRA_ROOT, name, status=status)
        write_evidence_graph(TRINETRA_ROOT, name, graph)
        body = export_evidence_graph(graph, export_format)
    except (OSError, ValueError, json.JSONDecodeError):
        return error_response("evidence graph is unavailable", 500)

    if isinstance(body, str):
        response = Response(body, mimetype="text/plain; charset=utf-8")
    else:
        response = jsonify(body)
    response.headers["X-Cortex-Graph-Sha256"] = graph["graph_sha256"]
    return response, 200


@app.route("/api/assurance/verify-receipt", methods=["POST"])
def verify_integrity_receipt():
    payload = request.get_json(silent=True) or {}
    receipt = payload.get("receipt", payload)
    valid, detail = verify_receipt(receipt)
    response = {
        "valid": valid,
        "detail": detail,
        "trust_scope": receipt.get("trust_scope") if isinstance(receipt, dict) else None,
        "external_anchor": receipt.get("external_anchor") if isinstance(receipt, dict) else None,
        "current_evidence_matches": None,
    }
    if valid:
        session = receipt.get("session", "")
        if validate_session(session):
            brain_path = os.path.join(TRINETRA_ROOT, "sessions", session, f"brain_state_{session}.json")
            if os.path.isfile(brain_path):
                try:
                    with open(brain_path, "r", encoding="utf-8") as handle:
                        current = build_receipt(TRINETRA_ROOT, session, json.load(handle), chain_verified=True)
                    response["current_evidence_matches"] = (
                        current["merkle_root"] == receipt.get("merkle_root")
                        and current["chain_tip"] == receipt.get("chain_tip")
                        and current["entry_count"] == receipt.get("entry_count")
                    )
                except (OSError, ValueError, json.JSONDecodeError):
                    response["current_evidence_matches"] = False
    return jsonify(response), 200 if valid else 422


# ── Sanitized runtime activity trace ──
@app.route("/api/session/<name>/activity", methods=["GET"])
def get_activity(name):
    if not validate_session(name):
        return error_response("invalid session name", 400)
    session_path = Path(TRINETRA_ROOT) / "sessions" / name / f"{name}.json"
    if not session_path.is_file():
        return error_response(f"session not found: {name}", 404)
    response = jsonify(read_activity(name))
    response.headers["Cache-Control"] = "no-store"
    return response, 200


@app.route("/api/session/<name>/activity/start", methods=["POST"])
def start_activity(name):
    if not validate_session(name):
        return error_response("invalid session name", 400)
    session_path = Path(TRINETRA_ROOT) / "sessions" / name / f"{name}.json"
    if not session_path.is_file():
        return error_response(f"session not found: {name}", 404)
    data = request.get_json(silent=True) or {}
    operation_id = str(data.get("operation_id") or "").strip()
    mode = str(data.get("mode") or "file").strip().lower()
    if not ACTIVITY_OPERATION_RE.fullmatch(operation_id):
        return error_response("invalid operation_id", 400)
    if mode not in ("file", "paste", "ssh", "url"):
        return error_response("invalid activity mode", 400)
    try:
        item_count = int(data.get("item_count", 1))
    except (TypeError, ValueError):
        return error_response("item_count must be an integer", 400)
    if not 1 <= item_count <= 50:
        return error_response("item_count must be between 1 and 50", 400)
    record_activity(
        name, operation_id, "intake",
        f"POST /api/session/{name}/activity/start",
        f"Accepted {mode} assessment request for {item_count} item{'s' if item_count != 1 else ''}.",
        reset=True,
    )
    return jsonify({"session": name, "operation_id": operation_id, "status": "running"}), 202


@app.route("/api/session/<name>/activity/<operation_id>/complete", methods=["POST"])
def complete_activity(name, operation_id):
    if not validate_session(name) or not ACTIVITY_OPERATION_RE.fullmatch(operation_id):
        return error_response("invalid session or operation identifier", 400)
    current = read_activity(name)
    if current.get("operation_id") != operation_id:
        return error_response("activity operation not found", 404)
    data = request.get_json(silent=True) or {}
    status = str(data.get("status") or "success").strip().lower()
    if status not in ("success", "partial", "error", "cancelled"):
        return error_response("invalid completion status", 400)
    try:
        succeeded = max(0, min(50, int(data.get("succeeded", 0))))
        failed = max(0, min(50, int(data.get("failed", 0))))
    except (TypeError, ValueError):
        return error_response("completion counts must be integers", 400)
    level = "success" if status == "success" else "warning" if status in ("partial", "cancelled") else "error"
    record_activity(
        name, operation_id, "complete",
        f"cortex assessment finalize --status {status}",
        f"Assessment finished: {succeeded} succeeded, {failed} failed.",
        level=level, status=status,
        summary={"succeeded": succeeded, "failed": failed},
    )
    return jsonify({"session": name, "operation_id": operation_id, "status": status}), 200

# ── POST /api/session — create new session ──
@app.route("/api/session", methods=["POST"])
def create_session():
    data = request.get_json(silent=True) or {}
    # Support both "name" and "session_name"
    name = data.get("name") or data.get("session_name") or data.get("session")
    target = data.get("target") or data.get("device_id") or data.get("address")

    if not name or not target:
        return error_response("missing required fields: name and target", 400)
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r} (allowed: {SESSION_RE.pattern})", 400)
    if not isinstance(target, str) or contains_injection(target) or len(target) > 256 or len(target) < 1:
        return error_response(f"invalid target: {target!r}", 400)
    # Sanitize target for subprocess: we pass as single arg, but validate no injection
    if any(c in target for c in [';', '&', '|', '$', '`', '>', '<', '\n', '\r']):
        return error_response("target contains illegal characters", 400)

    rc, out, err = run_trinetra(["-new", name, target])
    if rc != 0:
        # Distinguish 4xx vs 5xx: if session already exists or invalid, 400; else 500
        msg = (err.strip() or out.strip()) or "failed to create session"
        # Check if session already exists (common case)
        if "already exists" in msg.lower() or "failed to create" in msg.lower():
            return error_response(msg, 409)
        return error_response(msg, 500, {"stdout": out, "stderr": err, "returncode": rc})
    return jsonify({"message": out.strip(), "session": name, "target": target, "stderr": err.strip()}), 201

# ── RFID gate — UID-first hash binding over HTTPS from the SBC ──
# The SBC derives SHA-256(UID) on each tap and sends {uid, hash}. A provisioned
# UID starts with a NULL hash; the first tap binds it, later taps must match.
# The 1/0 result is a local flow-control decision, not user identity.
@app.route("/api/rfid/status", methods=["GET"])
def rfid_status():
    return jsonify({
        "input_dir": str(rfid_store.TEST_INPUT_DIR),
        "input_files": [
            {"filename": item["filename"], "device_id": item["device_id"], "size_bytes": item["size_bytes"]}
            for item in rfid_store.discover_input_files()
        ],
        "cards": rfid_store.list_cards(mask=True),
        "uid1": rfid_store.uid1(),
        "uid1_hash": rfid_store.uid1_hash(),
        "flag": rfid_store.get_flag(),
        "events": rfid_store.recent_events(10),
    }), 200


@app.route("/api/rfid/scan", methods=["POST"])
@guard_expensive_operation
def rfid_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    uid = data.get("uid") or data.get("card_uid") or data.get("tag_uid") or data.get("card_id")
    raw_hash = (data.get("hash") or data.get("card_hash") or data.get("tag_hash")
                or data.get("rfid_hash"))
    session = data.get("session") or data.get("session_name") or "rfid-scan"

    def decision(auth, reason, message, *, status=200, uid_value=None, extra=None):
        digest = rfid_store.normalize_hash(raw_hash)
        body = {
            "auth": int(auth), "authorized": bool(auth), "reason": reason,
            "message": message,
            "uid": uid_value if uid_value is not None else (rfid_store.normalize_uid(uid) or None),
            "hash": rfid_store.mask_hash(digest) if digest else None,
        }
        if extra:
            body.update(extra)
        return jsonify(body), status

    def reject_request(reason, message):
        # Malformed request envelopes are still recorded as denied taps so
        # every HTTPS attempt from the SBC has a durable audit row.
        rfid_store.record_event(uid, 0, reason, rfid_store.normalize_hash(raw_hash),
                                source=str(data.get("source") or "https")[:32],
                                session=str(session)[:64], detail=message)
        return decision(0, reason, message, status=400)

    if not isinstance(session, str) or not validate_session(session):
        return reject_request("invalid_session", f"invalid session name: {session!r}")

    # Config ingestion always runs the mapped checks. Live stat scripts are
    # opt-in: they contact each target over SSH and take minutes per device.
    run_tests = data.get("run_tests", False)
    if not isinstance(run_tests, bool):
        return reject_request("invalid_request", "run_tests must be a boolean")
    test_ids = data.get("test_ids") or []
    if isinstance(test_ids, str):
        test_ids = [test_ids]
    if not isinstance(test_ids, list) or not all(validate_test_id(tid) for tid in test_ids):
        return reject_request("invalid_request", "invalid test_ids")

    # Bind (first tap) or verify (later taps) before any expensive work. The
    # auth value is always in the response body so the SBC can act on 0/1
    # without depending on HTTP status codes.
    verdict = rfid_store.evaluate_tap(
        uid, raw_hash, session=session, source=str(data.get("source") or "https")[:32]
    )
    if not verdict["auth"]:
        return decision(0, verdict["reason"], verdict["message"],
                        uid_value=verdict.get("uid"))

    try:
        summary = rfid_pipeline.run_rfid_scan(
            verdict["uid"], rfid_store.normalize_hash(raw_hash), session,
            run_trinetra, run_java_helper, TRINETRA_ROOT,
            test_ids=test_ids, run_tests=run_tests,
        )
    except Exception as exc:
        return decision(1, "scan_error", "RFID-triggered assessment failed",
                        status=500, uid_value=verdict["uid"],
                        extra={"error_detail": str(exc)[:500]})
    body = {
        "auth": 1, "authorized": True,
        "reason": verdict["reason"], "message": verdict["message"],
        **summary,
    }
    if summary["status"] == "failed":
        return jsonify(body), 500
    return jsonify(body), 200

# ── POST /api/session/<name>/run — run tests ──
@app.route("/api/session/<name>/run", methods=["POST"])
@guard_expensive_operation
def run_tests(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)

    data = request.get_json(silent=True) or {}
    # Support multiple input shapes
    # - single device: { "device_id": "...", "vendor": "...", "test_ids": [...] }
    # - multi-device: { "devices": [{"device_id": "...", "vendor": "..."} ], "test_ids": [...] }
    # - legacy: { "target": "...", "test_ids": [...] }
    test_ids = data.get("test_ids") or data.get("tests") or data.get("test_id") or []
    if isinstance(test_ids, str):
        test_ids = [test_ids]
    if not isinstance(test_ids, list) or not test_ids:
        return error_response("missing or empty test_ids (list of test ids required)", 400)
    # Validate each test_id
    for tid in test_ids:
        if not validate_test_id(tid):
            return error_response(f"invalid test_id: {tid!r}", 400)

    # Workers (optional)
    workers = data.get("workers", 1)
    try:
        workers = int(workers)
        if workers < 1 or workers > 32:
            raise ValueError
    except:
        return error_response("workers must be integer 1..32", 400)

    # Device handling
    devices = []
    # Case 1: explicit devices array
    if "devices" in data and isinstance(data["devices"], list):
        for entry in data["devices"]:
            if not isinstance(entry, dict):
                return error_response("each device entry must be an object with device_id", 400)
            did = entry.get("device_id") or entry.get("target") or entry.get("id")
            ven = entry.get("vendor") or entry.get("vendor_hint")
            if not did:
                return error_response("device entry missing device_id", 400)
            if not validate_device(did):
                return error_response(f"invalid device_id: {did!r}", 400)
            if ven and not validate_vendor(ven):
                return error_response(f"invalid vendor: {ven!r}", 400)
            devices.append((did, ven))
    else:
        # Single device case
        did = data.get("device_id") or data.get("target") or data.get("address")
        ven = data.get("vendor") or data.get("vendor_hint")
        # If no device_id provided, fallback to session's target (use name as device?)
        # Require at least device_id for clarity
        if not did:
            return error_response("missing device_id (or target) for run", 400)
        if not validate_device(did):
            return error_response(f"invalid device_id: {did!r}", 400)
        if ven and not validate_vendor(ven):
            return error_response(f"invalid vendor: {ven!r}", 400)
        devices.append((did, ven))

    # For each device, if vendor hint provided, set device vendor via Java helper
    # This must happen before stat run, and we must propagate failures as 4xx/5xx
    for did, ven in devices:
        if ven:
            rc, out, err = run_java_helper("TrinetraBridgeHelper", ["set-vendor", name, did, ven])
            if rc != 0:
                msg = (err.strip() or out.strip()) or f"failed to set vendor for device {did}"
                return error_response(msg, 500, {"stdout": out, "stderr": err, "device_id": did, "vendor": ven})

    # Now run tests per device
    # Use --tests comma-separated via run-all for each device
    # For single device with single test_id, we could use -stat run, but run-all with --tests is more uniform
    all_results = []
    overall_stdout = []
    overall_stderr = []
    last_rc = 0
    for did, ven in devices:
        # Build args: trinetra -stat run-all <session> <target> --tests a,b --workers N
        tests_arg = ",".join([t.upper() for t in test_ids])
        args = ["-stat", "run-all", name, did, "--tests", tests_arg, "--workers", str(workers)]
        rc, out, err = run_trinetra(args, timeout=300)
        # Note: trinetra may exit 0 even if tests fail (compliance result) — that's not an error
        # Only treat non-zero as backend error; but also capture stdout
        overall_stdout.append(out)
        overall_stderr.append(err)
        if rc != 0:
            last_rc = rc
            # Don't break immediately; collect but return error
            return error_response(f"stat run failed for device {did}", 500, {"stdout": out, "stderr": err, "returncode": rc, "device_id": did})
        # Try to collect per-device results (if any)
        all_results.append({"device_id": did, "vendor": ven, "stdout": out, "stderr": err})

    return jsonify({
        "message": "tests executed",
        "session": name,
        "devices": [{"device_id": d, "vendor": v} for d, v in devices],
        "test_ids": test_ids,
        "results": all_results,
        "combined_stdout": "\n".join(overall_stdout),
        "combined_stderr": "\n".join(overall_stderr),
    }), 200

# ── GET /api/session/<name>/status — chain verification + metadata ──
@app.route("/api/session/<name>/status", methods=["GET"])
def session_status(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)

    rc, out, err = run_java_helper("TrinetraBridgeHelper", ["status", name])
    if rc != 0:
        msg = (err.strip() or out.strip()) or "failed to get session status"
        # If session not found, return 404
        if "not found" in msg.lower() or "no such" in msg.lower():
            return error_response(msg, 404, {"stdout": out, "stderr": err})
        return error_response(msg, 500, {"stdout": out, "stderr": err})
    # Helper outputs JSON
    try:
        data = json.loads(out.strip())
        return jsonify(data), 200
    except Exception as e:
        return error_response(f"failed to parse status output: {e}", 500, {"raw_stdout": out, "raw_stderr": err})

# ── GET /api/session/<name>/score — compliance-score ──
@app.route("/api/session/<name>/score", methods=["GET"])
def compliance_score(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    if not os.path.isfile(os.path.join(TRINETRA_ROOT, "sessions", name, f"{name}.json")):
        return error_response(f"session not found: {name}", 404)
    fw_filter = get_framework_filter()
    tr_args = ["-compliance-score", name]
    if fw_filter:
        tr_args += ["--frameworks", ",".join(fw_filter)]
    rc, out, err = run_trinetra(tr_args)
    if rc != 0:
        msg = (err.strip() or out.strip()) or "compliance-score failed"
        if "not found" in msg.lower() or "no such" in msg.lower() or "session" in msg.lower() and "not" in msg.lower():
            return error_response(msg, 404, {"stdout": out, "stderr": err})
        return error_response(msg, 500, {"stdout": out, "stderr": err})
    # The CLI prints prettyJson + extra line "Compliance score written to: ..."
    # We need to extract the JSON part (first JSON object)
    # Try to find the first { ... } that is valid JSON
    # The output starts with {, so we can try to parse the whole stdout up to the extra line
    # Approach: extract JSON object by finding the last } that closes the first object before the extra line
    # CLI output contains "[audit] user: ..." on first line, then pretty JSON, then footer line.
    # Extract JSON by finding first '{' and matching last '}' before footer.
    json_part = out
    if "Compliance score written to:" in json_part:
        json_part = json_part.split("Compliance score written to:")[0]
    # Find first '{' and last '}' to isolate JSON object
    first_brace = json_part.find("{")
    last_brace = json_part.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        json_part = json_part[first_brace:last_brace+1]
    else:
        json_part = json_part.strip()
    try:
        data = json.loads(json_part)
        # Also include the file path if available
        score_path = None
        for line in (out + "\n" + err).splitlines():
            if "Compliance score written to:" in line:
                score_path = line.split("Compliance score written to:")[-1].strip()
                break
        resp = {"score": data}
        if score_path:
            resp["score_file"] = score_path
        # Include raw for debugging
        resp["_raw_stderr"] = err.strip()
        return jsonify(resp), 200
    except Exception as e:
        return error_response(f"failed to parse compliance-score output: {e}", 500, {"raw_stdout": out, "raw_stderr": err})

# ── GET /api/session/<name>/report — compliance-report ──
@app.route("/api/session/<name>/report", methods=["GET"])
@guard_expensive_operation
def compliance_report(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    if not os.path.isfile(os.path.join(TRINETRA_ROOT, "sessions", name, f"{name}.json")):
        return error_response(f"session not found: {name}", 404)
    fw_filter = get_framework_filter()
    tr_args = ["-compliance-report", name]
    if fw_filter:
        tr_args += ["--frameworks", ",".join(fw_filter)]
    rc, out, err = run_trinetra(tr_args, timeout=120)
    if rc != 0:
        msg = (err.strip() or out.strip()) or "compliance-report failed"
        if "not found" in msg.lower():
            return error_response(msg, 404, {"stdout": out, "stderr": err})
        return error_response(msg, 500, {"stdout": out, "stderr": err})
    # CLI prints [1/2] ... [2/2] ... === Compliance Narrative Report === ... + markdown
    # We should return the markdown content plus metadata
    # Try to extract the narrative file path and score path
    narrative_path = None
    score_path = None
    for line in (out + "\n" + err).splitlines():
        if "Narrative:" in line and "/" in line:
            narrative_path = line.split("Narrative:")[-1].strip()
        if "Score JSON:" in line and "/" in line:
            score_path = line.split("Score JSON:")[-1].strip()
    # The markdown is between "Compliance Narrative Report" and "--- Files saved ---"
    # For now, just return the full stdout as markdown
    return jsonify({
        "session": name,
        "stdout": out,
        "stderr": err,
        "narrative_path": narrative_path,
        "score_path": score_path,
    }), 200

# ── GET /api/session/<name>/audit-report — audit-report ──
@app.route("/api/session/<name>/audit-report", methods=["GET"])
def audit_report(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    fw_filter = get_framework_filter()
    tr_args = ["-audit-report", name]
    if fw_filter:
        tr_args += ["--frameworks", ",".join(fw_filter)]
    rc, out, err = run_trinetra(tr_args, timeout=180)
    if rc != 0:
        msg = (err.strip() or out.strip()) or "audit-report failed"
        if "not found" in msg.lower() or "no readable" in msg.lower():
            return error_response(msg, 404, {"stdout": out, "stderr": err})
        return error_response(msg, 500, {"stdout": out, "stderr": err})
    # Parse output for combined path, framework paths, aggregate, chain status
    combined_path = None
    framework_paths = []
    aggregate = None
    chain_status = None
    narrative_source = None
    in_frameworks = False
    for line in (out + "\n" + err).splitlines():
        line_stripped = line.strip()
        if line_stripped.startswith("Combined report:"):
            combined_path = line_stripped.split("Combined report:")[-1].strip()
        elif line_stripped.startswith("Per-framework reports:"):
            in_frameworks = True
            continue
        elif in_frameworks and line_stripped.startswith("- "):
            # Could be framework path
            path = line_stripped[2:].strip()
            if path.endswith(".md"):
                framework_paths.append(path)
        elif line_stripped.startswith("Derived aggregate:"):
            # e.g. Derived aggregate: 50.0% (report-builder computed)
            agg_part = line_stripped.split("Derived aggregate:")[-1].strip().split("%")[0].strip()
            try:
                aggregate = float(agg_part)
            except:
                aggregate = agg_part
            in_frameworks = False
        elif line_stripped.startswith("Chain status:"):
            chain_status = line_stripped.split("Chain status:")[-1].strip()
        elif line_stripped.startswith("Narrative source:"):
            narrative_source = line_stripped.split("Narrative source:")[-1].strip()

    # Try to read combined report content if file exists
    combined_content = None
    if combined_path and os.path.exists(combined_path):
        try:
            with open(combined_path, "r") as f:
                combined_content = f.read()
        except Exception as e:
            combined_content = f"failed to read combined report: {e}"

    return jsonify({
        "session": name,
        "combined_path": combined_path,
        "framework_paths": framework_paths,
        "derived_aggregate_pct": aggregate,
        "chain_status": chain_status,
        "narrative_source": narrative_source,
        "combined_content": combined_content,
        "stdout": out,
        "stderr": err,
    }), 200

# ── POST /api/session/<name>/upload-config — config-file ingestion (PS26155) ──
@app.route("/api/session/<name>/upload-config", methods=["POST"])
@guard_expensive_operation
def upload_config(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    operation_id = activity_operation()

    # Accept either multipart file upload or JSON with config_content
    device_id = None
    vendor = None
    config_content = None
    filename = None
    serial_number = None
    hardware_model = None
    os_version = None

    if request.content_type and "multipart/form-data" in request.content_type:
        device_id = request.form.get("device_id") or request.form.get("deviceId")
        vendor = request.form.get("vendor") or request.form.get("vendor_hint")
        serial_number = request.form.get("serial_number") or request.form.get("serialNumber") or request.form.get("serial")
        hardware_model = request.form.get("hardware_model") or request.form.get("hardwareModel") or request.form.get("model")
        os_version = request.form.get("os_version") or request.form.get("osVersion") or request.form.get("os")
        # File field can be named "config" or "file" or "config_file"
        file = request.files.get("config") or request.files.get("file") or request.files.get("config_file")
        if file and file.filename:
            filename = file.filename
            try:
                config_content = file.read().decode("utf-8", errors="replace")
            except Exception as e:
                return error_response(f"failed to read uploaded file: {e}", 400)
        else:
            # Fallback to config_content field in form
            config_content = request.form.get("config_content") or request.form.get("content")
            filename = request.form.get("filename") or (device_id + "_config.txt" if device_id else "config.txt")
        if not config_content:
            # Check if vendor provided via form and device_id
            pass
    else:
        data = request.get_json(silent=True) or {}
        device_id = data.get("device_id") or data.get("deviceId") or data.get("target")
        vendor = data.get("vendor") or data.get("vendor_hint")
        serial_number = data.get("serial_number") or data.get("serialNumber") or data.get("serial")
        hardware_model = data.get("hardware_model") or data.get("hardwareModel") or data.get("model")
        os_version = data.get("os_version") or data.get("osVersion") or data.get("os")
        config_content = data.get("config_content") or data.get("config") or data.get("content") or data.get("file_content")
        filename = data.get("filename") or data.get("file_name") or (f"{device_id}_config.txt" if device_id else None)

    if not device_id:
        return error_response("missing device_id", 400)
    if not validate_device(device_id):
        return error_response(f"invalid device_id: {device_id!r}", 400)
    if vendor and not validate_vendor(vendor):
        return error_response(f"invalid vendor: {vendor!r}", 400)
    # Validate optional hardware metadata (free-text, injection-safe, max lengths)
    for field_name, field_val in [("serial_number", serial_number), ("hardware_model", hardware_model), ("os_version", os_version)]:
        if field_val is not None and field_val != "":
            if not isinstance(field_val, str) or len(field_val) > 128 or contains_injection(field_val):
                return error_response(f"invalid {field_name}: {field_val!r}", 400)
    if not config_content or not isinstance(config_content, str) or len(config_content.strip()) == 0:
        return error_response("missing or empty config file content", 400)
    if len(config_content.encode("utf-8")) > 1024 * 1024:  # 1 MiB, not characters
        return error_response("config file too large (max 1MB)", 413)
    if is_web_document(config_content) or looks_like_html(config_content):
        return error_response(HTML_ERROR, 422)
    if contains_injection(device_id) or (vendor and contains_injection(vendor)):
        return error_response("injection characters detected", 400)

    if operation_id:
        record_activity(
            name, operation_id, "validate",
            f"bridge validate-config --device {device_id}",
            f"Validated a {len(config_content.encode('utf-8'))}-byte configuration payload; content remains outside the activity trace.",
        )

    # Auto-detect vendor if not provided or "auto"
    if not vendor or vendor.lower() == "auto":
        vendor = None  # let Java auto-detect
    if operation_id:
        record_activity(
            name, operation_id, "fingerprint",
            f"cortex vendor resolve --hint {vendor or 'auto'}",
            "Prepared vendor resolution and normalized metadata for ingestion.",
        )

    # Save config to temp file and call Java helper
    import tempfile
    tmp_path = None
    try:
        # Create temp file with config content
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tf:
            tf.write(config_content)
            tmp_path = tf.name
        if operation_id:
            record_activity(
                name, operation_id, "stage",
                "bridge stage-evidence --source [request] --destination [temporary]",
                "Created an isolated working copy for the Java assessment engine.",
            )

        # Call Java helper ingest-config — include hardware metadata (use "_" placeholder for blank to preserve positional args)
        serial_arg = serial_number.strip() if serial_number and serial_number.strip() else "_"
        hardware_arg = hardware_model.strip() if hardware_model and hardware_model.strip() else "_"
        os_arg = os_version.strip() if os_version and os_version.strip() else "_"
        args = ["ingest-config", name, device_id, vendor or "auto", tmp_path, serial_arg, hardware_arg, os_arg]
        if operation_id:
            record_activity(
                name, operation_id, "evaluate",
                f"java TrinetraBridgeHelper ingest-config {name} {device_id} {vendor or 'auto'} [staged-evidence] [metadata]",
                "Running normalization, mapped checks, evidence classification and hash-chain persistence.",
            )
        rc, out, err = run_java_helper("TrinetraBridgeHelper", args, timeout=120)
        if rc != 0:
            msg = (err.strip() or out.strip()) or "config ingestion failed"
            if operation_id:
                record_activity(
                    name, operation_id, "error",
                    "java TrinetraBridgeHelper ingest-config [sanitized arguments]",
                    "The assessment engine returned an error. Inspect the visible request error for recovery guidance.",
                    level="error", status="error",
                )
            if "not found" in msg.lower():
                return error_response(msg, 404, {"stdout": out, "stderr": err})
            return error_response(msg, 500, {"stdout": out, "stderr": err})
        try:
            data = json.loads(out.strip())
            # Include raw config save path for reference
            data["config_filename"] = filename
            if operation_id:
                record_activity(
                    name, operation_id, "persist",
                    f"cortex evidence commit --session {name} --device {device_id}",
                    f"Committed {data.get('total_checks', 0)} checks: {data.get('passed', 0)} passed, {data.get('failed', 0)} failed, {data.get('unrecognized_count', 0)} unrecognized.",
                    level="success",
                )
            return jsonify(data), 200
        except Exception as e:
            if operation_id:
                record_activity(
                    name, operation_id, "error",
                    "bridge decode-assessment-result",
                    "The assessment completed but its structured response could not be decoded.",
                    level="error", status="error",
                )
            return error_response(f"failed to parse ingest output: {e}", 500, {"raw_stdout": out, "raw_stderr": err})
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except:
                pass

# ── POST /api/session/<name>/fetch-config — transient network collection ──
@app.route("/api/session/<name>/fetch-config", methods=["POST"])
@guard_expensive_operation
def fetch_config(name):
    if not validate_session(name):
        return error_response("invalid session name", 400)
    operation_id = activity_operation()
    session_path = os.path.join(TRINETRA_ROOT, "sessions", name, f"{name}.json")
    if not os.path.exists(session_path):
        return error_response("session not found", 404)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("JSON request body required", 400)

    source_type = data.get("source_type")
    target = data.get("target")
    device_id = data.get("device_id") or data.get("deviceId")
    vendor = data.get("vendor") or data.get("vendor_hint") or "auto"
    if source_type not in ("ip", "url"):
        return error_response("source_type must be 'ip' or 'url'", 400)
    if not isinstance(target, str) or not target.strip() or len(target) > 2048:
        return error_response("invalid collection target", 400)
    target = target.strip()
    if not validate_device(device_id):
        return error_response("invalid or missing device_id", 400)
    if not validate_vendor(vendor):
        return error_response("invalid vendor", 400)

    serial_number = data.get("serial_number") or data.get("serialNumber") or ""
    hardware_model = data.get("hardware_model") or data.get("hardwareModel") or ""
    os_version = data.get("os_version") or data.get("osVersion") or ""
    for field_name, field_value in (
        ("serial_number", serial_number),
        ("hardware_model", hardware_model),
        ("os_version", os_version),
    ):
        if not isinstance(field_value, str) or len(field_value) > 128 or contains_injection(field_value):
            return error_response(f"invalid {field_name}", 400)

    fetch_args = {"source_type": source_type, "target": target, "vendor": vendor}
    if source_type == "ip":
        if not is_valid_ip_or_hostname(target):
            return error_response("invalid IP address or hostname — must be a valid IPv4/IPv6 address or RFC 1123 hostname (3-253 chars, valid labels; e.g. 10.0.0.1 or edge-router.local)", 400)
        username = data.get("username")
        password = data.get("password")
        ssh_key = data.get("ssh_key")
        port = data.get("port", 22)
        if not isinstance(username, str) or not username.strip() or len(username) > 128 or any(ord(c) < 32 for c in username):
            return error_response("invalid or missing SSH username", 400)
        if not password and not ssh_key:
            return error_response("SSH password or private key is required", 400)
        if password is not None and (not isinstance(password, str) or len(password) > 1024):
            return error_response("invalid SSH password", 400)
        if ssh_key is not None and (not isinstance(ssh_key, str) or len(ssh_key) > 8192):
            return error_response("invalid SSH private key", 400)
        if isinstance(port, bool):
            return error_response("invalid SSH port", 400)
        try:
            port = int(port)
        except (TypeError, ValueError):
            return error_response("invalid SSH port", 400)
        if not 1 <= port <= 65535:
            return error_response("SSH port must be between 1 and 65535", 400)
        fetch_args.update(
            username=username.strip(), password=password, ssh_key=ssh_key, port=port,
        )
    else:
        # Strict URL validation — must start with http:// or https:// and have valid hostname
        if not re.match(r"^https?://", target, re.I):
            return error_response("URL must start with http:// or https://", 400)
        try:
            parsed = urlsplit(target)
            _ = parsed.port  # Validate malformed/out-of-range ports before collection.
        except ValueError:
            return error_response("invalid configuration URL — malformed port or URL structure", 400)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return error_response("URL must include a valid hostname (e.g. https://example.com/config)", 400)
        if not is_valid_ip_or_hostname(parsed.hostname):
            return error_response("URL must include a valid hostname (e.g. https://example.com/config)", 400)
        if parsed.username or parsed.password:
            return error_response("credentials must not be embedded in the URL", 400)
        auth_token = data.get("auth_token")
        auth_header = data.get("auth_header") or "Authorization"
        if auth_token is not None and (not isinstance(auth_token, str) or len(auth_token) > 2048):
            return error_response("invalid authentication token", 400)
        if not isinstance(auth_header, str) or not HEADER_NAME_RE.fullmatch(auth_header):
            return error_response("invalid authentication header", 400)
        if auth_header.lower() != "authorization" and not auth_header.lower().startswith("x-"):
            return error_response("authentication headers must be Authorization or an X- prefixed header", 400)
        if auth_token and parsed.scheme.lower() != "https":
            return error_response("authentication tokens require HTTPS", 400)
        fetch_args.update(auth_token=auth_token, auth_header=auth_header)

    if operation_id:
        transport = "ssh" if source_type == "ip" else "https"
        record_activity(
            name, operation_id, "validate",
            f"bridge authorize-collection --transport {transport} --target [request-scoped]",
            f"Validated {transport.upper()} collection policy and request-scoped credentials; secret values are never logged.",
        )
        record_activity(
            name, operation_id, "collect",
            f"live_fetcher.fetch_config --transport {transport} --target [redacted]",
            f"Collecting authorized configuration evidence for device {device_id}.",
        )

    try:
        config_content = live_fetcher.fetch_config(**fetch_args)
    except ValueError:
        if operation_id:
            record_activity(name, operation_id, "error", "live_fetcher.fetch_config [sanitized arguments]", "Collection target was rejected by the security policy.", level="error", status="error")
        return error_response("collection target rejected by security policy", 400)
    except Exception:
        if operation_id:
            record_activity(name, operation_id, "error", "live_fetcher.fetch_config [sanitized arguments]", "Configuration collection failed. Verify reachability, credentials and host trust.", level="error", status="error")
        return error_response(
            "Unable to collect configuration. Verify reachability, credentials, and trust settings.",
            502,
        )

    if not isinstance(config_content, str) or not config_content.strip():
        return error_response("the target returned no configuration data", 502)
    if len(config_content.encode("utf-8")) > 1024 * 1024:
        return error_response("collected configuration exceeds the 1 MB limit", 413)
    if is_web_document(config_content):
        return error_response(HTML_ERROR, 422)
    # Defense in depth: content sanity check (catches HTML/JS/error pages not at start)
    if looks_like_html(config_content):
        return error_response(CONFIG_SANITY_ERROR, 422)
    plausible, reason = is_plausible_config(config_content)
    if not plausible:
        return error_response(f"{CONFIG_SANITY_ERROR} ({reason})", 422)
    if operation_id:
        record_activity(
            name, operation_id, "stage",
            "bridge validate-collected-evidence --content [redacted]",
            f"Received and validated {len(config_content.encode('utf-8'))} bytes of plausible configuration evidence.",
        )

    tmp_path = None
    try:
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as temp_file:
            temp_file.write(config_content)
            tmp_path = temp_file.name

        serial_arg = serial_number.strip() or "_"
        hardware_arg = hardware_model.strip() or "_"
        os_arg = os_version.strip() or "_"
        args = [
            "ingest-config", name, device_id, vendor, tmp_path,
            serial_arg, hardware_arg, os_arg, "live_fetch",
        ]
        if operation_id:
            record_activity(
                name, operation_id, "evaluate",
                f"java TrinetraBridgeHelper ingest-config {name} {device_id} {vendor} [staged-evidence] [metadata] live_fetch",
                "Running normalization, mapped checks, evidence classification and hash-chain persistence.",
            )
        rc, out, _ = run_java_helper("TrinetraBridgeHelper", args, timeout=120)
        if rc != 0:
            if operation_id:
                record_activity(name, operation_id, "error", "java TrinetraBridgeHelper ingest-config [sanitized arguments]", "Collected evidence could not be ingested by the assessment engine.", level="error", status="error")
            return error_response("collected configuration could not be ingested", 500)
        try:
            result = json.loads(out.strip())
        except (TypeError, json.JSONDecodeError):
            if operation_id:
                record_activity(name, operation_id, "error", "bridge decode-assessment-result", "The assessment completed but its structured response could not be decoded.", level="error", status="error")
            return error_response("configuration ingestion returned an invalid response", 500)
        result.update({
            "source_type": source_type,
            "target": target,
            "config_filename": f"{device_id}_live_fetch.txt",
        })
        if operation_id:
            record_activity(
                name, operation_id, "persist",
                f"cortex evidence commit --session {name} --device {device_id}",
                f"Committed {result.get('total_checks', 0)} checks: {result.get('passed', 0)} passed, {result.get('failed', 0)} failed, {result.get('unrecognized_count', 0)} unrecognized.",
                level="success",
            )
        return jsonify(result), 200
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

# ── GET /api/session/<name>/unrecognized — list unrecognized config lines ──
@app.route("/api/session/<name>/unrecognized", methods=["GET"])
def get_unrecognized(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    device_id = request.args.get("device_id") or request.args.get("deviceId")
    if device_id and not validate_device(device_id):
        return error_response(f"invalid device_id: {device_id!r}", 400)

    args = ["get-unrecognized", name]
    if device_id:
        args.append(device_id)
    rc, out, err = run_java_helper("TrinetraBridgeHelper", args)
    if rc != 0:
        msg = (err.strip() or out.strip()) or "failed to get unrecognized lines"
        if "not found" in msg.lower():
            return error_response(msg, 404, {"stdout": out, "stderr": err})
        return error_response(msg, 500, {"stdout": out, "stderr": err})
    try:
        data = json.loads(out.strip())
        return jsonify(data), 200
    except Exception as e:
        return error_response(f"failed to parse unrecognized output: {e}", 500, {"raw_stdout": out, "raw_stderr": err})

# ── GET /api/session/<name>/devices — per-device summary for multi-device dashboard ──
@app.route("/api/session/<name>/devices", methods=["GET"])
def session_devices(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)

    # Read session JSON for device metadata
    session_path = os.path.join(TRINETRA_ROOT, "sessions", name, f"{name}.json")
    if not os.path.exists(session_path):
        return error_response(f"session not found: {name}", 404)

    try:
        with open(session_path, "r") as f:
            session_data = json.load(f)
    except Exception as e:
        return error_response(f"failed to read session: {e}", 500)

    # Read brain state for normalized_results (pass/fail counts)
    brain_path = os.path.join(TRINETRA_ROOT, "sessions", name, f"brain_state_{name}.json")
    brain_data = {}
    if os.path.exists(brain_path):
        try:
            with open(brain_path, "r") as f:
                brain_data = json.load(f)
        except (OSError, ValueError):
            return error_response('Assessment evidence could not be read. Restore a valid backup before trusting results.', 500)

    device_vendors = session_data.get("device_vendors") or {}
    device_ingestion = session_data.get("device_ingestion") or {}
    device_details = session_data.get("device_details") or {}
    findings = session_data.get("findings") or []
    normalized_results = brain_data.get("normalized_results") or []

    # Build device set from findings + device_vendors
    device_ids = set(device_vendors.keys())
    for f in findings:
        did = f.get("device_id")
        if did:
            device_ids.add(did)
    for nr in normalized_results:
        did = nr.get("device_id")
        if did:
            device_ids.add(did)

    removed = session_data.get("removed_devices") or {}
    device_ids.difference_update(removed)

    # Build per-device summaries
    devices = []
    for did in sorted(device_ids):
        vendor = device_vendors.get(did, "unknown")
        ingestion = device_ingestion.get(did)
        ingestion_method = ingestion.get("method", "unknown") if ingestion else "unknown"
        ingestion_filename = ingestion.get("filename") if ingestion else None

        # Count pass/fail/manual_review from findings
        pass_count = 0
        fail_count = 0
        total = 0
        for f in findings:
            if f.get("device_id") == did:
                total += 1
                verdict = (f.get("verdict") or "").lower()
                if verdict == "pass":
                    pass_count += 1
                elif verdict == "fail":
                    fail_count += 1

        # Also count from normalized_results (more authoritative)
        nr_pass = 0
        nr_fail = 0
        nr_total = 0
        for nr in normalized_results:
            if nr.get("device_id") == did:
                nr_total += 1
                result = (nr.get("normalized_result") or "").lower()
                if result == "pass":
                    nr_pass += 1
                elif result == "fail":
                    nr_fail += 1

        # Use normalized_results counts if available, else findings
        if nr_total > 0:
            pass_count, fail_count, total = nr_pass, nr_fail, nr_total

        details = device_details.get(did) or {}
        serial_number = details.get("serial_number", "")
        hardware_model = details.get("hardware_model", "")
        os_version = details.get("os_version", "")

        devices.append({
            "device_id": did,
            "vendor": vendor,
            "ingestion_method": ingestion_method,
            "filename": ingestion_filename,
            "serial_number": serial_number,
            "hardware_model": hardware_model,
            "os_version": os_version,
            "pass_count": pass_count,
            "fail_count": fail_count,
            "total_checks": total,
        })

    return jsonify({
        "session": name,
        "device_count": len(devices),
        "devices": devices,
        "removed_devices": sorted(removed),
    }), 200


@app.route("/api/session/<name>/devices/<device_id>", methods=["DELETE"])
@app.route("/api/session/<name>/devices/<device_id>/restore", methods=["POST"])
def device_scope(name, device_id):
    if not validate_session(name) or not validate_device(device_id):
        return error_response("invalid session or device identifier", 400)
    if not os.path.isfile(os.path.join(TRINETRA_ROOT, "sessions", name, f"{name}.json")):
        return error_response(f"session not found: {name}", 404)
    command = "remove-device" if request.method == "DELETE" else "restore-device"
    rc, out, err = run_java_helper("TrinetraBridgeHelper", [command, name, device_id])
    if rc != 0:
        return error_response("Device not found" if rc == 2 else "Could not update device scope", 404 if rc == 2 else 500)
    return jsonify({"session": name, "device_id": device_id, "removed": request.method == "DELETE", "evidence_retained": True})


# ── GET /api/session/<name>/compare — assessment comparison (review item 2) ──
# Compares complete assessment snapshots, rather than independently selecting
# the latest two rows for each control (which could mix different uploads).
_COMPARE_CAT1 = {"V-003", "V-006", "V-013", "V-057", "V-058", "V-071", "V-104", "V-107", "V-108"}
_COMPARE_CAT2 = {"V-004", "V-005", "V-007", "V-008", "V-010", "V-056", "V-059", "V-070", "V-073", "V-074", "V-087", "V-088", "V-105", "V-106", "V-110", "V-113", "V-118", "V-144", "V-145"}

def _compare_class(test_id, verdict, assessment_kind=""):
    tid = (test_id or "").strip().upper()
    v = (verdict or "").strip().lower()
    kind = (assessment_kind or "").strip().lower()
    if tid == "UNRECOGNIZED":
        return "unsupported check"
    if v in ("error", "not_tested"):
        return "unsupported check"
    is_live = kind in ("live_probe", "stat_script")
    if tid in _COMPARE_CAT2 and not is_live:
        return "unsupported check"
    if v == "fail":
        return "confirmed risk"
    if v in ("pass", "success"):
        return "verified pass"
    return "insufficient evidence"


def _compare_transition(before_cls, after_cls):
    if before_cls == "confirmed risk" and after_cls == "verified pass":
        return "resolved"
    if before_cls == "verified pass" and after_cls == "confirmed risk":
        return "newly failing"
    if before_cls in ("insufficient evidence", "unsupported check") and after_cls in ("insufficient evidence", "unsupported check"):
        return "still unresolved"
    if before_cls == after_cls:
        return "unchanged"
    return "unchanged"


@app.route("/api/session/<name>/compare", methods=["GET"])
def compare_assessments(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    device_id = request.args.get("device_id") or request.args.get("deviceId")
    if not device_id or not validate_device(device_id):
        return error_response("device_id query parameter is required", 400)
    brain_path = os.path.join(TRINETRA_ROOT, "sessions", name, f"brain_state_{name}.json")
    if not os.path.exists(brain_path):
        return error_response(f"session not found: {name}", 404)
    try:
        with open(brain_path, "r") as f:
            brain_data = json.load(f)
    except (OSError, ValueError):
        return error_response("Assessment evidence could not be read. Restore a valid backup before trusting results.", 500)
    entries = [e for e in (brain_data.get("normalized_results") or [])
               if isinstance(e, dict) and e.get("device_id") == device_id]
    if not entries:
        return error_response(f"no assessments recorded for device {device_id!r}", 404)
    grouped = {}
    for e in entries:
        assessment_id = str(e.get("assessment_id") or "").strip()
        if assessment_id:
            grouped.setdefault(assessment_id, []).append(e)
    requested_before = str(request.args.get("before") or "").strip()
    requested_after = str(request.args.get("after") or "").strip()
    if grouped:
        ordered_ids = sorted(
            grouped,
            key=lambda aid: max(str(row.get("timestamp") or "") for row in grouped[aid]),
        )
        after_id = requested_after or ordered_ids[-1]
        if after_id not in grouped:
            return error_response(f"unknown after assessment_id: {after_id}", 404)
        if requested_before:
            before_id = requested_before
        else:
            after_index = ordered_ids.index(after_id)
            before_id = ordered_ids[after_index - 1] if after_index > 0 else after_id
        if before_id not in grouped:
            return error_response(f"unknown before assessment_id: {before_id}", 404)
        before_by_test = {row.get("test_id") or "?": row for row in grouped[before_id]}
        after_by_test = {row.get("test_id") or "?": row for row in grouped[after_id]}
        test_ids = sorted(set(before_by_test) | set(after_by_test))
        basis = "Complete hash-chained assessment snapshots for one device."
    else:
        # Backward-compatible fallback for sessions created before assessment IDs.
        by_test = {}
        for e in entries:
            by_test.setdefault(e.get("test_id") or "?", []).append(e)
        before_id = after_id = "legacy-unversioned"
        before_by_test, after_by_test = {}, {}
        for tid, rows in by_test.items():
            ordered = sorted(rows, key=lambda x: str(x.get("timestamp") or ""))
            after_by_test[tid] = ordered[-1]
            before_by_test[tid] = ordered[-2] if len(ordered) >= 2 else ordered[-1]
        test_ids = sorted(by_test)
        basis = "Legacy fallback: latest two hash-chained rows per control; new uploads use complete assessment snapshots."
    comparisons = []
    for tid in test_ids:
        before = before_by_test.get(tid)
        after = after_by_test.get(tid)
        if before is None or after is None:
            comparisons.append({
                "test_id": tid,
                "before": None if before is None else {"verdict": before.get("normalized_result"), "finding_class": before.get("finding_class"), "timestamp": before.get("timestamp")},
                "after": None if after is None else {"verdict": after.get("normalized_result"), "finding_class": after.get("finding_class"), "timestamp": after.get("timestamp")},
                "transition": "not comparable",
            })
            continue
        after_v = (after.get("normalized_result") or "").lower()
        before_v = (before.get("normalized_result") or "").lower()
        after_cls = after.get("finding_class") or _compare_class(tid, after_v, after.get("assessment_kind") or "")
        before_cls = before.get("finding_class") or _compare_class(tid, before_v, before.get("assessment_kind") or "")
        comparisons.append({
            "test_id": tid,
            "before": {"verdict": before_v, "finding_class": before_cls,
                       "timestamp": before.get("timestamp")},
            "after": {"verdict": after_v, "finding_class": after_cls,
                      "timestamp": after.get("timestamp")},
            "transition": _compare_transition(before_cls, after_cls),
        })
    summary = {"resolved": 0, "newly failing": 0, "unchanged": 0, "still unresolved": 0, "not comparable": 0}
    for c in comparisons:
        summary[c["transition"]] = summary.get(c["transition"], 0) + 1
    return jsonify({
        "session": name,
        "device_id": device_id,
        "before_assessment_id": before_id,
        "after_assessment_id": after_id,
        "available_assessment_ids": list(reversed(ordered_ids)) if grouped else [],
        "basis": basis,
        "comparisons": comparisons,
        "summary": summary,
    }), 200

def _persist_training_entry(name, fields):
    """Atomically append one governed draft to the vendor training map.

    Shared by the manual Training form and the AI-assisted auto-fix endpoint so
    both paths produce the same record shape and share duplicate detection.
    Callers are responsible for validating fields before calling this helper.
    """
    from pathlib import Path as _P
    import json as _json
    import tempfile as _tf

    map_path = _P(TRINETRA_ROOT) / "config" / "vendor_training_map.json"
    with TRAINING_MAP_LOCK:
        content = map_path.read_text(encoding="utf-8") if map_path.exists() else "{}"
        data_json = _json.loads(content) if content.strip() else {}
        if "entries" not in data_json or not isinstance(data_json["entries"], list):
            data_json["entries"] = []
        vendor = fields["vendor"]
        pattern = fields["pattern"]
        for e in data_json["entries"]:
            if e.get("vendor", "").lower() == vendor.lower() and e.get("pattern", "") == pattern:
                return None, error_response("training entry already exists for this vendor+pattern", 409)
        added_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        new_entry = {
            "vendor": vendor,
            "pattern": pattern,
            "security_category": fields.get("security_category", ""),
            "control_mapping": fields.get("control_mapping", []),
            "remediation": fields.get("remediation", ""),
            "added_at": added_at,
            "added_via": f"session:{name}",
        }
        new_entry["rule_id"] = hashlib.sha256(f"{vendor.lower()}\0{pattern}".encode("utf-8")).hexdigest()[:20]
        new_entry["status"] = "draft"
        new_entry["author"] = fields.get("author") or "local-operator"
        new_entry["reviewer"] = None
        new_entry["reviewed_at"] = None
        new_entry["source_reference"] = fields.get("source_reference") or None
        new_entry["confidence"] = fields.get("confidence")
        new_entry["version"] = 1
        new_entry["history"] = [{"status": "draft", "actor": new_entry["author"], "at": added_at}]
        for optional in ("os_version", "v_code", "baseline_field", "value",
                         "negated_pattern", "negated_value", "context_pattern",
                         "os_version_pattern"):
            if fields.get(optional):
                new_entry[optional] = fields[optional]
        for provenance in ("origin", "reason"):
            if fields.get(provenance):
                new_entry[provenance] = fields[provenance]
        new_entry["priority"] = fields.get("priority", 0)
        new_entry["positive_examples"] = fields.get("positive_examples", [])
        new_entry["negative_examples"] = fields.get("negative_examples", [])
        new_entry["regression"] = {"passed": False, "reason": "pending independent activation review"}
        data_json["entries"].append(new_entry)
        map_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = None
        try:
            with _tf.NamedTemporaryFile(mode="w", delete=False, dir=str(map_path.parent), encoding="utf-8") as tf:
                _json.dump(data_json, tf, indent=2)
                tmp = tf.name
            os.replace(tmp, str(map_path))
            tmp = None
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    return new_entry, None


# ── POST /api/session/<name>/train — add training entry (no code change) ──
@app.route("/api/session/<name>/train", methods=["POST"])
def train_vendor(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    data = request.get_json(silent=True) or {}
    vendor = data.get("vendor")
    pattern = data.get("pattern") or data.get("config_line_pattern") or data.get("config_pattern")
    category = data.get("security_category") or data.get("category") or ""
    controls = data.get("control_mapping") or data.get("controls") or []
    remediation = data.get("remediation") or ""
    os_version_train = data.get("os_version") or data.get("osVersion") or data.get("os") or ""
    requested_status = str(data.get("status") or "draft").strip().lower()
    author = str(data.get("author") or "local-operator").strip()
    source_reference = str(data.get("source_reference") or "").strip()
    confidence = data.get("confidence")
    v_code = str(data.get("v_code") or "").strip().upper()
    baseline_field = str(data.get("baseline_field") or "").strip()
    baseline_value = str(data.get("value") or "").strip()
    negated_pattern = str(data.get("negated_pattern") or "").strip()
    negated_value = str(data.get("negated_value") or "").strip()
    context_pattern = str(data.get("context_pattern") or "").strip()
    os_version_pattern = str(data.get("os_version_pattern") or "").strip()
    positive_examples = data.get("positive_examples")
    negative_examples = data.get("negative_examples")
    priority = data.get("priority", 0)

    if not vendor or not pattern:
        return error_response("missing required fields: vendor and pattern", 400)
    if not validate_vendor(vendor):
        return error_response(f"invalid vendor: {vendor!r}", 400)
    try:
        _compile_training_regex(pattern, "pattern", required=True)
        _compile_training_regex(negated_pattern, "negated_pattern")
        _compile_training_regex(context_pattern, "context_pattern")
        _compile_training_regex(os_version_pattern, "os_version_pattern")
        positive_examples = _training_examples(positive_examples, "positive_examples")
        negative_examples = _training_examples(negative_examples, "negative_examples")
    except ValueError as exc:
        return error_response(str(exc), 400)
    if contains_injection(vendor):
        return error_response("injection characters detected in vendor", 400)
    # Validate controls
    if isinstance(controls, str):
        controls = [controls]
    if not isinstance(controls, list):
        return error_response("control_mapping must be a list", 400)
    for c in controls:
        if not isinstance(c, str) or contains_injection(c):
            return error_response(f"invalid control: {c!r}", 400)
    if category and (not isinstance(category, str) or contains_injection(category)):
        return error_response(f"invalid security_category: {category!r}", 400)
    if remediation and (not isinstance(remediation, str) or len(remediation) > 1000):
        return error_response("invalid remediation", 400)
    if os_version_train and (not isinstance(os_version_train, str) or len(os_version_train) > 128 or contains_injection(os_version_train)):
        return error_response(f"invalid os_version: {os_version_train!r}", 400)
    if requested_status != "draft":
        return error_response("new training rules must be saved as draft and independently approved", 400)
    if not author or len(author) > 80 or contains_injection(author):
        return error_response("author must be 1–80 safe characters", 400)
    if len(source_reference) > 500 or any(c in source_reference for c in ("\n", "\r")):
        return error_response("source_reference must be one line up to 500 characters", 400)
    if source_reference:
        parsed_reference = urlsplit(source_reference)
        if parsed_reference.scheme not in ("http", "https") or not parsed_reference.hostname:
            return error_response("source_reference must be an HTTP(S) URL", 400)
    if confidence is not None:
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            return error_response("confidence must be a number between 0 and 1", 400)
        if confidence < 0 or confidence > 1:
            return error_response("confidence must be a number between 0 and 1", 400)
    if v_code:
        manifest_path = Path(TRINETRA_ROOT) / "config" / "compliance_manifest.json"
        try:
            manifest_controls = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            return error_response("compliance manifest is unavailable", 500)
        if v_code not in manifest_controls:
            return error_response("v_code must identify a control in the compliance manifest", 400)
    if baseline_field:
        if baseline_field not in TRAINABLE_BASELINE_FIELDS:
            return error_response("baseline_field is not in the governed normalization allowlist", 400)
        if not v_code:
            return error_response("v_code is required when a rule updates the normalized baseline", 400)
        if not baseline_value:
            return error_response("value is required when baseline_field is set", 400)
        if baseline_field in BOOLEAN_BASELINE_FIELDS and baseline_value.lower() not in {"true", "false", "enabled", "disabled", "yes", "no", "1", "0"}:
            return error_response("boolean baseline fields require true or false", 400)
        if negated_pattern and not negated_value:
            return error_response("negated_value is required when negated_pattern is set", 400)
    if not positive_examples:
        positive_examples = [str(data.get("source_line") or "").strip()] if str(data.get("source_line") or "").strip() else []
    try:
        priority = int(priority)
    except (TypeError, ValueError):
        return error_response("priority must be an integer between -100 and 100", 400)
    if priority < -100 or priority > 100:
        return error_response("priority must be an integer between -100 and 100", 400)

    try:
        new_entry, write_error = _persist_training_entry(name, {
            "vendor": vendor,
            "pattern": pattern,
            "security_category": category,
            "control_mapping": controls,
            "remediation": remediation,
            "source_reference": source_reference,
            "confidence": confidence,
            "os_version": os_version_train.strip() if os_version_train else "",
            "v_code": v_code,
            "baseline_field": baseline_field,
            "value": baseline_value,
            "negated_pattern": negated_pattern,
            "negated_value": negated_value,
            "context_pattern": context_pattern,
            "os_version_pattern": os_version_pattern,
            "priority": priority,
            "positive_examples": positive_examples,
            "negative_examples": negative_examples,
            "author": author,
        })
    except Exception as exc:
        return error_response(f"failed to add training entry: {exc}", 500)
    if write_error:
        return write_error
    map_path = Path(TRINETRA_ROOT) / "config" / "vendor_training_map.json"
    try:
        total_entries = len(json.loads(map_path.read_text(encoding="utf-8")).get("entries", []))
    except (OSError, ValueError, json.JSONDecodeError):
        total_entries = 1
    return jsonify({"message": "training entry added", "entry": new_entry, "total_entries": total_entries}), 201


@app.route("/api/training-rules", methods=["GET"])
def training_rules():
    status_filter = str(request.args.get("status") or "").strip().lower()
    if status_filter and status_filter not in ("draft", "active", "deprecated"):
        return error_response("invalid training-rule status", 400)
    map_path = Path(TRINETRA_ROOT) / "config" / "vendor_training_map.json"
    try:
        data = json.loads(map_path.read_text(encoding="utf-8")) if map_path.exists() else {"entries": []}
        entries = [entry for entry in data.get("entries", []) if isinstance(entry, dict)]
        for entry in entries:
            entry.setdefault("status", "active")
            entry.setdefault("rule_id", hashlib.sha256(
                f"{str(entry.get('vendor', '')).lower()}\0{entry.get('pattern', '')}".encode("utf-8")
            ).hexdigest()[:20])
        if status_filter:
            entries = [entry for entry in entries if entry.get("status") == status_filter]
        return jsonify({"entries": entries, "total": len(entries)}), 200
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response(f"training rules unavailable: {exc}", 500)


@app.route("/api/training-rules/<rule_id>/review", methods=["POST"])
def review_training_rule(rule_id):
    if not re.fullmatch(r"[a-f0-9]{20}", rule_id):
        return error_response("invalid rule identifier", 400)
    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "").strip().lower()
    if action not in ("approve", "deprecate"):
        return error_response("action must be approve or deprecate", 400)
    reviewer, reviewer_error = authenticated_reviewer()
    if reviewer_error:
        return reviewer_error
    if not reviewer or len(reviewer) > 80 or contains_injection(reviewer):
        return error_response("reviewer must be 1–80 safe characters", 400)
    map_path = Path(TRINETRA_ROOT) / "config" / "vendor_training_map.json"
    try:
        with TRAINING_MAP_LOCK:
            data_json = json.loads(map_path.read_text(encoding="utf-8"))
            target = None
            for entry in data_json.get("entries", []):
                candidate = entry.get("rule_id") or hashlib.sha256(
                    f"{str(entry.get('vendor', '')).lower()}\0{entry.get('pattern', '')}".encode("utf-8")
                ).hexdigest()[:20]
                if candidate == rule_id:
                    target = entry
                    target["rule_id"] = candidate
                    break
            if target is None:
                return error_response("training rule not found", 404)
            if action == "approve" and reviewer.casefold() == str(target.get("author") or "").casefold():
                return error_response("reviewer must be different from the rule author", 409)
            if action == "approve":
                try:
                    regression = _validate_rule_regression(target)
                except ValueError as exc:
                    target["regression"] = {"passed": False, "reason": str(exc)}
                    return error_response(f"activation regression gate failed: {exc}", 422)
                target["regression"] = regression
            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            target["status"] = "active" if action == "approve" else "deprecated"
            target["reviewer"] = reviewer
            target["reviewer_identity_source"] = (
                "hmac_token_v1" if str(TRAINING_REVIEWER_TOKENS_FILE or "").strip() else "body_self_asserted"
            )
            target["reviewed_at"] = now
            target["version"] = int(target.get("version") or 1) + 1
            history = target.get("history") if isinstance(target.get("history"), list) else []
            history.append({"status": target["status"], "actor": reviewer, "at": now})
            target["history"] = history
            import tempfile as _tf
            temp_path = None
            try:
                with _tf.NamedTemporaryFile(mode="w", delete=False, dir=str(map_path.parent), encoding="utf-8") as handle:
                    json.dump(data_json, handle, indent=2)
                    temp_path = handle.name
                os.replace(temp_path, map_path)
                temp_path = None
            finally:
                if temp_path:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
        if target["status"] == "active":
            try:
                from bridge.ml_knn import train as _retrain
                _retrain()
            except Exception:
                pass
        return jsonify({"message": f"training rule {target['status']}", "entry": target}), 200
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response(f"training rule review failed: {exc}", 500)

# ── AI-assisted auto-fix: prepare governed drafts for lines with a verified fix ──
@app.route("/api/session/<name>/autofix", methods=["POST"])
def autofix_unrecognized(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    data = request.get_json(silent=True) or {}
    device_id = data.get("device_id") or data.get("deviceId") or request.args.get("device_id")
    if device_id and not validate_device(device_id):
        return error_response(f"invalid device_id: {device_id!r}", 400)
    apply = data.get("apply", True) is not False
    advisories = data.get("advisories") if isinstance(data.get("advisories"), dict) else {}

    args = ["get-unrecognized", name]
    if device_id:
        args.append(str(device_id))
    try:
        rc, out, err = run_java_helper("TrinetraBridgeHelper", args, timeout=60)
    except Exception as exc:
        return error_response(f"unrecognized lines unavailable: {exc}", 500)
    if rc != 0:
        msg = (err.strip() or out.strip()) or "failed to get unrecognized lines"
        return error_response(msg, 404 if "not found" in msg.lower() else 500)
    try:
        payload = json.loads(out.strip())
    except (ValueError, json.JSONDecodeError):
        return error_response("failed to parse unrecognized output", 500)

    by_device = payload.get("unrecognized_by_device") or {}
    if device_id:
        by_device = {str(device_id): payload.get("unrecognized_lines") or []}
    vendors = payload.get("device_vendors") or {}
    body_vendor = str(data.get("vendor") or "").strip()
    if not vendors and body_vendor:
        vendors = {dev: body_vendor for dev in by_device}
    if not vendors:
        session_path = Path(TRINETRA_ROOT) / "sessions" / name / f"{name}.json"
        try:
            session_data = json.loads(session_path.read_text(encoding="utf-8"))
            vendors = session_data.get("device_vendors") or {}
        except (OSError, ValueError, json.JSONDecodeError):
            vendors = {}

    try:
        from bridge import autofix
    except ImportError:
        import autofix
    try:
        from bridge.ml_knn import predict as _predict
    except ImportError:
        try:
            from ml_knn import predict as _predict
        except ImportError:
            _predict = None

    manifest_path = Path(TRINETRA_ROOT) / "config" / "compliance_manifest.json"
    try:
        manifest_controls = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        manifest_controls = {}

    resolved, pending, already_known, failures, seen = [], [], [], [], []
    max_lines = 100
    for dev, lines in by_device.items():
        if not isinstance(lines, list):
            continue
        for raw_line in lines:
            if len(seen) >= max_lines:
                break
            line = str(raw_line).strip()
            if not line:
                continue
            seen.append(line)
            vendor = autofix.canonical_vendor(vendors.get(dev) or body_vendor or "Generic")
            fix = autofix.match_fix(line, vendor)
            if not fix:
                pending.append({
                    "device_id": dev,
                    "vendor": vendor,
                    "line": line,
                    "reason": "No verified safe fix is available; keep for human review.",
                    "advisory": autofix.advisory_hint(line, vendor, advisories, _predict),
                })
                continue
            try:
                _compile_training_regex(fix["pattern"], "pattern", required=True)
                _compile_training_regex(fix["negated_pattern"], "negated_pattern")
                positives = _training_examples(fix["positive_examples"], "positive_examples")
                negatives = _training_examples(fix["negative_examples"], "negative_examples")
            except ValueError as exc:
                pending.append({"device_id": dev, "vendor": vendor, "line": line,
                                "reason": f"Verified fix rejected by the safety gate: {exc}",
                                "advisory": {}})
                continue
            if fix["v_code"] and fix["v_code"] not in manifest_controls:
                pending.append({"device_id": dev, "vendor": vendor, "line": line,
                                "reason": "Mapped control is not in the compliance manifest.",
                                "advisory": {}})
                continue
            if fix["baseline_field"] and fix["baseline_field"] not in TRAINABLE_BASELINE_FIELDS:
                pending.append({"device_id": dev, "vendor": vendor, "line": line,
                                "reason": "Normalized field is not on the governed allowlist.",
                                "advisory": {}})
                continue
            proposed = autofix.proposed_rule(fix, line, name)
            proposed["positive_examples"] = positives
            proposed["negative_examples"] = negatives
            record = {
                "device_id": dev,
                "line": line,
                "vendor": vendor,
                "rule_id": hashlib.sha256(
                    f"{vendor.lower()}\0{fix['pattern']}".encode("utf-8")).hexdigest()[:20],
                "v_code": fix["v_code"],
                "baseline_field": fix["baseline_field"],
                "value": fix["value"],
                "security_category": fix["security_category"],
                "confidence": fix["confidence"],
                "reason": fix["reason"],
                "status": "draft",
            }
            if not apply:
                resolved.append({**record, "applied": False})
                continue
            try:
                entry, write_error = _persist_training_entry(name, proposed)
            except Exception as exc:
                failures.append({**record, "error": str(exc)[:200]})
                continue
            if write_error:
                if write_error[1] == 409:
                    already_known.append(record)
                else:
                    failures.append({**record, "error": write_error[0].get("error", "save failed")})
                continue
            record["applied"] = True
            record["rule_id"] = entry["rule_id"]
            resolved.append(record)

    return jsonify({
        "session": name,
        "basis": "Verified vendor directives are drafted automatically; all other lines remain in human review. No rule is activated here.",
        "summary": {
            "total": len(seen),
            "not_scanned": max(0, sum(len(v) for v in by_device.values() if isinstance(v, list)) - len(seen)),
            "auto_fixed": sum(1 for r in resolved if r.get("applied")),
            "previewed": sum(1 for r in resolved if not r.get("applied")),
            "needs_review": len(pending),
            "already_known": len(already_known),
            "failed": len(failures),
        },
        "auto_fixed": resolved,
        "needs_review": pending,
        "already_known": already_known,
        "failed": failures,
        "notice": "Auto-fix saves governed drafts. A different named reviewer must approve them before parsing changes. At most 100 lines are scanned per request.",
    }), 200


# ── Lightweight ML advisory endpoints (KNN TF-IDF, parallel to regex) ──
@app.route("/api/ml/suggest", methods=["POST"])
def ml_suggest():
    data = request.get_json(silent=True) or {}
    line = data.get("line") or data.get("text") or ""
    if not isinstance(line, str) or not line.strip():
        return error_response("line is required", 400)
    # vendor hint optional — currently unused but kept for future per-vendor models
    vendor = data.get("vendor") or data.get("vendor_hint") or ""
    try:
        try:
            from bridge.ml_knn import predict
        except ImportError:
            from ml_knn import predict
        pred = predict(line, vendor if isinstance(vendor, str) else None)
        return jsonify({"line": line.strip(), "ml": pred, "model": "tfidf_char3-5_knn_k3_cosine", "deterministic_fallback": "regex DecisionEngine remains authoritative"}), 200
    except Exception as e:
        return jsonify({"line": line.strip(), "ml": None, "error": str(e)[:200]}), 200

@app.route("/api/ml/train", methods=["POST"])
def ml_train():
    try:
        try:
            from bridge.ml_knn import train
        except ImportError:
            from ml_knn import train
        ok = train(force=True)
        # report corpus size
        from pathlib import Path as _P2
        import json as _j2
        corp = _P2(TRINETRA_ROOT) / "config" / "ml_corpus.json"
        n = len(_j2.loads(corp.read_text())) if corp.exists() else 0
        return jsonify({"retrained": bool(ok), "corpus_size": n, "model": "tfidf_char3-5_knn_k3_cosine"}), 200
    except Exception as e:
        return error_response(f"ml train failed: {e}", 500)

@app.route("/api/ml/status", methods=["GET"])
def ml_status():
    try:
        from pathlib import Path as _P3
        import json as _j3
        has_sklearn = True
        try:
            import sklearn
        except ImportError:
            has_sklearn = False
        corp = _P3(TRINETRA_ROOT) / "config" / "ml_corpus.json"
        model = _P3(TRINETRA_ROOT) / "config" / "ml_model.pkl"
        vec = _P3(TRINETRA_ROOT) / "config" / "ml_vectorizer.pkl"
        n = len(_j3.loads(corp.read_text())) if corp.exists() else 0
        return jsonify({
            "has_sklearn": has_sklearn,
            "corpus_size": n,
            "model_exists": model.exists(),
            "vectorizer_exists": vec.exists(),
            "model_path": str(model),
            "threshold": 0.55,
            "k": 3,
            "analyzer": "char_wb 3-5 cosine",
            "fallback": "regex DecisionEngine authoritative, ML advisory only"
        }), 200
    except Exception as e:
        return error_response(f"ml status failed: {e}", 500)

# ── NLP Pattern Recognition (Gemini) — true semantic interpretation ──
@app.route("/api/nlp/suggest", methods=["POST"])
def nlp_suggest():
    data = request.get_json(silent=True) or {}
    line = data.get("line") or data.get("text") or ""
    if not isinstance(line, str) or not line.strip():
        return error_response("line is required", 400)
    vendor = data.get("vendor") or data.get("vendor_hint") or ""
    if len(line) > 500:
        return error_response("line too long (max 500)", 400)
    if any(c in line for c in [';', '&', '|', '`', '\n', '\r']):
        return error_response("injection characters detected", 400)
    try:
        rc, out, err = run_java_helper("TrinetraBridgeHelper", ["nlp-suggest", line.strip(), vendor if isinstance(vendor, str) else ""], timeout=100)
        # The helper pretty-prints one JSON object, possibly after log lines.
        start, end = out.find("{"), out.rfind("}")
        if start >= 0 and end > start:
            try:
                return jsonify(json.loads(out[start:end + 1], strict=False)), 200
            except ValueError:
                pass
        return jsonify({"line": line.strip(), "nlp": None, "note": "NLP unavailable"}), 200
    except Exception as e:
        return jsonify({"line": line.strip(), "nlp": None, "error": str(e)[:200]}), 200

# ── Closed-loop remediation (cmdc-04+23+25): request-scoped, no persistence ──
@app.route("/api/session/<name>/devices/<device_id>/remediation-plan", methods=["POST"])
def remediation_plan(name, device_id):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    if not validate_device(device_id):
        return error_response(f"invalid device_id: {device_id!r}", 400)
    data = request.get_json(silent=True) or {}
    config_content = data.get("config_content") or data.get("config") or ""
    vendor = data.get("vendor") or data.get("vendor_hint") or "auto"
    vcodes = data.get("vcodes") or data.get("failing") or []
    use_stored = not isinstance(config_content, str) or not config_content.strip()
    if not use_stored and len(config_content.encode("utf-8")) > 1024 * 1024:
        return error_response("config too large (max 1MB)", 413)
    if not isinstance(vcodes, list) or not vcodes:
        return error_response("vcodes[] required", 400)
    vcodes = [str(v).upper() for v in vcodes[:8] if isinstance(v, str) and re.match(r"(?i)^V-\d+$", str(v).strip())]
    if not vcodes:
        return error_response("no valid vcodes", 400)
    if vendor and not validate_vendor(vendor):
        return error_response(f"invalid vendor: {vendor!r}", 400)
    import tempfile
    tmp = None
    try:
        if use_stored:
            rc, out, err = run_java_helper("TrinetraBridgeHelper", ["remediation-plan-stored", name, device_id, ",".join(vcodes), vendor or "auto"], timeout=60)
        else:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tf:
                tf.write(config_content); tmp = tf.name
            rc, out, err = run_java_helper("TrinetraBridgeHelper", ["remediation-plan", vendor, tmp, ",".join(vcodes)], timeout=60)
        j_start, j_end = out.find("{"), out.rfind("}")
        if rc != 0 or j_start < 0:
            return error_response((err.strip() or out.strip() or "plan failed")[:500], 422)
        return jsonify(json.loads(out[j_start:j_end+1])), 200
    finally:
        try:
            if tmp: Path(tmp).unlink(missing_ok=True)
        except: pass

@app.route("/api/session/<name>/devices/<device_id>/remediation-preview", methods=["POST"])
def remediation_preview(name, device_id):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    if not validate_device(device_id):
        return error_response(f"invalid device_id: {device_id!r}", 400)
    data = request.get_json(silent=True) or {}
    orig = data.get("config_content") or data.get("original") or ""
    patched = data.get("patched_config") or data.get("patched") or ""
    vendor = data.get("vendor") or "cisco"
    vcodes = data.get("vcodes") or []
    if not isinstance(orig, str) or not orig.strip():
        return error_response("config_content required", 400)
    if len(orig.encode()) > 1024*1024 or len(patched.encode()) > 1024*1024:
        return error_response("config too large (max 1MB)", 413)
    if not isinstance(vcodes, list) or not vcodes:
        return error_response("vcodes[] required", 400)
    vcodes = [str(v).upper() for v in vcodes[:8] if isinstance(v, str) and re.match(r"(?i)^V-\d+$", str(v).strip())]
    import tempfile
    # solid: server-built patched when client omits it (no naive client apply)
    if not isinstance(patched, str) or not patched.strip():
        tmp0 = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tf: tf.write(orig); tmp0 = tf.name
            rc0, out0, err0 = run_java_helper("TrinetraBridgeHelper", ["remediation-apply", vendor, tmp0, ",".join(vcodes)], timeout=60)
            js, je = out0.find("{"), out0.rfind("}")
            if rc0 != 0 or js < 0:
                return error_response((err0.strip() or out0.strip() or "apply failed")[:500], 422)
            patched = json.loads(out0[js:je+1]).get("patched_config", "")
            if not patched.strip():
                return error_response("planner produced no patch (already hardened or manual_review)", 422)
        finally:
            try:
                if tmp0: Path(tmp0).unlink(missing_ok=True)
            except: pass
    t1 = t2 = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tf: tf.write(orig); t1 = tf.name
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False, encoding="utf-8") as tf: tf.write(patched); t2 = tf.name
        rc, out, err = run_java_helper("TrinetraBridgeHelper", ["remediation-preview", vendor, t1, t2, ",".join(vcodes)], timeout=60)
        j_start, j_end = out.find("{"), out.rfind("}")
        if rc != 0 or j_start < 0:
            return error_response((err.strip() or out.strip() or "preview failed")[:500], 422)
        return jsonify(json.loads(out[j_start:j_end+1])), 200
    finally:
        for pp in (t1, t2):
            try:
                if pp: Path(pp).unlink(missing_ok=True)
            except: pass

@app.route("/api/session/<name>/topology", methods=["GET"])
def session_topology(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    rc, out, err = run_java_helper("TrinetraBridgeHelper", ["topology", name], timeout=60)
    j_start, j_end = out.find("{"), out.rfind("}")
    if rc != 0 or j_start < 0:
        return error_response((err.strip() or out.strip() or "topology failed")[:500], 500)
    return jsonify(json.loads(out[j_start:j_end+1])), 200

# ── Vendor Auto-Discovery (Iskabon + Trinetra) — zero-code new vendor learning ──
@app.route("/api/vendor/discovery", methods=["GET"])
def vendor_discovery():
    try:
        p = Path(TRINETRA_ROOT) / "config" / "vendor_discovery_map.json"
        if not p.exists():
            return jsonify({"oids": {}, "os_families": {}, "pending_oids": {}, "banner_learned": {}}), 200
        data = json.loads(p.read_text(encoding="utf-8"))
        return jsonify(data), 200
    except Exception as e:
        return error_response(f"discovery map read failed: {e}", 500)

@app.route("/api/vendor/discovery/report", methods=["POST"])
def vendor_discovery_report():
    """Report an unknown vendor/OID/banner — auto-promotes after 3 sightings (clustering)."""
    data = request.get_json(silent=True) or {}
    oid = (data.get("oid") or data.get("sysObjectID") or "").strip()
    banner = (data.get("banner") or data.get("raw_banner") or "").strip()
    vendor_guess = (data.get("vendor_guess") or data.get("vendor") or "").strip()
    if not oid and not banner and not vendor_guess:
        return error_response("oid or banner or vendor_guess required", 400)
    if oid and not re.match(r"^1\.3\.6\.1\.4\.1\.\d+(\.\d+)*$", oid):
        return error_response("invalid OID format", 400)
    if vendor_guess and (len(vendor_guess) > 32 or contains_injection(vendor_guess)):
        return error_response("invalid vendor_guess", 400)
    try:
        p = Path(TRINETRA_ROOT) / "config" / "vendor_discovery_map.json"
        raw = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"oids": {}, "os_families": {}, "pending_oids": {}, "banner_learned": {}}
        # Banner learning: if banner contains SSH vendor, auto-extract
        if banner and not vendor_guess:
            m = re.search(r"SSH-\d+\.\d+-([A-Za-z0-9-]+)[_\- ]", banner)
            if m:
                vendor_guess = m.group(1).strip()
        if oid and vendor_guess:
            # Direct promotion if vendor_guess provided
            enterprise = ".".join(oid.split(".")[:7])  # 1.3.6.1.4.1.<num>
            if enterprise not in raw.get("oids", {}):
                raw.setdefault("oids", {})[enterprise] = vendor_guess
                # Also ensure OS family table has it
                raw.setdefault("os_families", {})[vendor_guess.lower()] = vendor_guess
                p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
                return jsonify({"learned": True, "enterprise": enterprise, "vendor": vendor_guess, "method": "direct"}), 200
        if oid:
            enterprise = ".".join(oid.split(".")[:7])
            pending = raw.setdefault("pending_oids", {})
            entry = pending.get(enterprise, {"count": 0, "raw_oids": [], "banner_samples": []})
            entry["count"] = int(entry.get("count", 0)) + 1
            if oid not in entry.get("raw_oids", []):
                entry.setdefault("raw_oids", []).append(oid)
            if banner and banner not in entry.get("banner_samples", []):
                entry.setdefault("banner_samples", []).append(banner[:200])
            if vendor_guess and "vendor_guess" not in entry:
                entry["vendor_guess"] = vendor_guess
            pending[enterprise] = entry
            # Auto-promote after 3 sightings with consistent banner vendor
            if entry["count"] >= 3 and entry.get("vendor_guess"):
                raw.setdefault("oids", {})[enterprise] = entry["vendor_guess"]
                raw.setdefault("os_families", {})[entry["vendor_guess"].lower()] = entry["vendor_guess"]
                # Move to learned
                raw.setdefault("banner_learned", {})[entry["vendor_guess"]] = f"auto-learned from {enterprise} after 3 sightings"
                del pending[enterprise]
                p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
                return jsonify({"learned": True, "enterprise": enterprise, "vendor": entry["vendor_guess"], "method": "auto-promote-3x"}), 200
            p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
            return jsonify({"learned": False, "pending": entry, "need": 3 - entry["count"]}), 200
        if vendor_guess and banner:
            raw.setdefault("banner_learned", {})[vendor_guess] = banner[:200]
            raw.setdefault("os_families", {})[vendor_guess.lower()] = vendor_guess
            p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
            return jsonify({"learned": True, "vendor": vendor_guess, "method": "banner"}), 200
        return jsonify({"learned": False}), 200
    except Exception as e:
        return error_response(f"discovery report failed: {e}", 500)

@app.route("/api/vendor/discovery/learn", methods=["POST"])
def vendor_discovery_learn():
    """Manual teaching: directly add OID or vendor mapping (low-code, no redeploy)."""
    data = request.get_json(silent=True) or {}
    oid = (data.get("oid") or "").strip()
    vendor = (data.get("vendor") or "").strip()
    os_family = (data.get("os_family") or "").strip()
    if not vendor or not validate_vendor(vendor):
        return error_response("valid vendor required", 400)
    if oid and not re.match(r"^1\.3\.6\.1\.4\.1\.\d+(\.\d+)*$", oid):
        return error_response("invalid OID", 400)
    if os_family and (len(os_family) > 32 or contains_injection(os_family)):
        return error_response("invalid os_family", 400)
    try:
        p = Path(TRINETRA_ROOT) / "config" / "vendor_discovery_map.json"
        raw = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"oids": {}, "os_families": {}, "pending_oids": {}, "banner_learned": {}}
        if oid:
            enterprise = ".".join(oid.split(".")[:7])
            raw.setdefault("oids", {})[enterprise] = vendor
        if os_family:
            raw.setdefault("os_families", {})[os_family.lower()] = vendor
        else:
            raw.setdefault("os_families", {})[vendor.lower()] = vendor
        raw.setdefault("banner_learned", {})[vendor] = f"manual learn {oid or vendor}"
        p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        return jsonify({"learned": True, "vendor": vendor, "oid": oid, "os_family": os_family or vendor.lower()}), 200
    except Exception as e:
        return error_response(f"learn failed: {e}", 500)

# ── GET /api/session/<name>/audit-report/pdf — PDF export ──
@app.route("/api/session/<name>/audit-report/pdf", methods=["GET"])
@guard_expensive_operation
def audit_report_pdf(name):
    if not validate_session(name):
        return error_response(f"invalid session name: {name!r}", 400)
    # First ensure audit report exists (generate if needed) — honor framework filter
    fw_filter = get_framework_filter()
    tr_args = ["-audit-report", name]
    if fw_filter:
        tr_args += ["--frameworks", ",".join(fw_filter)]
    rc, out, err = run_trinetra(tr_args, timeout=180)
    if rc != 0:
        status = 404 if any(term in (err.strip() or out.strip()).lower() for term in ("not found", "no readable")) else 500
        return opaque_pdf_error(status)
    # Parse combined_path from output
    combined_path = None
    for line in (out + "\n" + err).splitlines():
        if line.strip().startswith("Combined report:"):
            combined_path = line.strip().split("Combined report:")[-1].strip()
            break
    if not combined_path or not os.path.exists(combined_path):
        return opaque_pdf_error(500)

    # Generate PDF via ReportLab (Python) — chosen over Java PDF lib to keep Java core unchanged
    # and to keep PDF export as a bridge-layer concern (no new Java deps). ReportLab is lightweight,
    # pure Python, and already available via pip.
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.lib import colors
        from xml.sax.saxutils import escape as xml_escape
        import io

        # Read session and brain state for device_id and remediation
        # Use Java helper to get status for device info
        rc2, out2, err2 = run_java_helper("TrinetraBridgeHelper", ["status", name])
        status_data = {}
        if rc2 == 0:
            try:
                status_data = json.loads(out2.strip())
            except:
                pass

        # Read combined markdown and freeze exactly what this export represents.
        with open(combined_path, "r") as f:
            md_content = f.read()
        generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        snapshot = freeze_pdf_snapshot(
            name, "session-audit-report", fw_filter, status_data, md_content, generated_at
        )
        md_content, detailed_section = split_detailed_report(md_content)

        # Build PDF in memory — landscape for 9-col evidence table (Device+Serial+Hardware+OS+Test+Verdict+Severity+Timestamp)
        buffer = io.BytesIO()
        from reportlab.lib.pagesizes import landscape
        doc = SimpleDocTemplate(buffer, pagesize=landscape(letter), rightMargin=24, leftMargin=24, topMargin=24, bottomMargin=16)
        styles = getSampleStyleSheet()
        title_style = styles["Heading1"]
        heading_style = styles["Heading2"]
        normal_style = styles["Normal"]
        small_style = ParagraphStyle('small', parent=normal_style, fontSize=7, leading=9)
        header_cell_style = ParagraphStyle('headerCell', parent=normal_style, fontSize=6, leading=7, textColor=colors.whitesmoke, alignment=1)
        # Custom style for evidence rows
        story = []

        # Title
        story.append(Paragraph(f"Cortex Audit Report — {name}", title_style))
        story.append(Paragraph("Configuration evidence assessment, not a compliance certification. Manual review, errors, and untested checks are unresolved evidence, not confirmed failures. Review scope and applicability before acting.", normal_style))
        story.append(Spacer(1, 12))

        # Session metadata table
        sess_target = status_data.get("target", "unknown")
        chain_info = status_data.get("chain", {})
        meta_data = [
            ["Session", name],
            ["Target", sess_target],
            ["Generated", generated_at],
            ["Snapshot ID", snapshot["snapshot_id"]],
            ["Snapshot SHA-256", snapshot["snapshot_sha256"]],
            ["Chain Status", chain_info.get("detail", "unknown") if isinstance(chain_info, dict) else str(chain_info)],
            ["Ingestion", "Config-file upload (primary) — see device table for per-device method"],
        ]
        # Add device ingestion info if available
        device_ingestion = status_data.get("device_ingestion", {})
        if device_ingestion:
            for dev, info in device_ingestion.items():
                method = info.get("method", "unknown") if isinstance(info, dict) else str(info)
                meta_data.append([f"Device {dev} ingestion", method])
        # Add device vendors
        device_vendors = status_data.get("device_vendors", {})
        if device_vendors:
            for dev, ven in device_vendors.items():
                meta_data.append([f"Device {dev} vendor", ven])
        # Add distinct hardware metadata (PS Deliverable 4) + OS version (item 8 metadata-level)
        device_details = status_data.get("device_details", {})
        if device_details:
            for dev, det in device_details.items():
                if not isinstance(det, dict):
                    continue
                sn = det.get("serial_number", "")
                hw = det.get("hardware_model", "")
                osv = det.get("os_version", "")
                if sn:
                    meta_data.append([f"Device {dev} serial", sn])
                if hw:
                    meta_data.append([f"Device {dev} hardware", hw])
                if osv:
                    meta_data.append([f"Device {dev} OS version", osv])
                if not sn and not hw and not osv:
                    meta_data.append([f"Device {dev} details", "no serial/hardware/OS provided (optional)"])

        t = Table(meta_data, colWidths=[2.5*inch, 8*inch])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.lightgrey),
            ('TEXTCOLOR', (0,0), (-1,0), colors.black),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(t)
        story.append(Spacer(1, 12))

        # Evidence rows — parse markdown's evidence tables dynamically (supports old 5-col + new 9-col with Serial/Hardware/OS/Severity)
        import re as _re
        header_row = None
        evidence_rows = []
        # Include each selected framework's score summary in the export.
        story.append(Paragraph("Mapped-check outcomes", heading_style))
        current_framework = ""
        for line in md_content.splitlines():
            if line.startswith("### "):
                current_framework = line[4:].strip()
            elif line.startswith("- Mapped-check pass rate:"):
                story.append(Paragraph(xml_escape(current_framework + ": " + line[2:].replace("**", "")), normal_style))
            elif line.startswith(("- Passed/failed/total mapped:", "- Manual review/errors/not tested:")):
                story.append(Paragraph(xml_escape(line[2:]), normal_style))
        story.append(Spacer(1, 12))
        in_evidence = False
        seen_evidence = set()
        col_index = {}
        for line in md_content.splitlines():
            if "| Device" in line and "Vendor" in line:
                # Header line — capture column names for dynamic indexing
                header_cells = markdown_cells(line)
                header_row = header_cells
                # Build case-insensitive index map
                col_index = {c.lower(): i for i, c in enumerate(header_cells)}
                in_evidence = True
                continue
            if in_evidence and line.strip().startswith("|"):
                # Skip separator line like |--------| etc
                stripped = line.strip()
                if set(stripped.replace("|","").replace("-","").replace(":","").strip()) == set() or stripped.replace("|","").replace("-","").strip() == "":
                    continue
                if stripped.startswith("|--------") or stripped.startswith("|---"):
                    continue
                parts = markdown_cells(line)
                # Ignore header repeated
                if parts and parts[0].lower() == "device" and "vendor" in " ".join(parts).lower():
                    continue
                if len(parts) >= 2 and tuple(parts) not in seen_evidence:
                    evidence_rows.append(parts)
                    seen_evidence.add(tuple(parts))
            elif in_evidence and not line.strip().startswith("|"):
                in_evidence = False

        if evidence_rows and header_row:
            story.append(Paragraph("Evidence — Per-Device Test Results", heading_style))
            # Use header from markdown directly for PDF header; fallback to old 5-col if header missing new fields
            # Build PDF header cells as Paragraphs for wrapping
            pdf_header = [Paragraph(f"<b>{xml_escape(h)}</b>", header_cell_style) for h in header_row[:10]]
            table_data = [pdf_header]
            # Determine indices for verdict/severity/device for remediation extraction
            verdict_idx = col_index.get("verdict", 3)
            # Severity may be present at different index
            for row in evidence_rows[:60]:  # limit
                # Ensure row length matches header
                while len(row) < len(header_row):
                    row.append("")
                # Truncate to header length
                pdf_row = [Paragraph(xml_escape(p.replace("_", " ") if i == verdict_idx else p), small_style) for i, p in enumerate(row[:len(header_row)])]
                table_data.append(pdf_row)
            # Column widths: distribute landscape width (~10.5 inch usable) across columns
            ncols = len(header_row)
            # Heuristic widths: Device 1.1, Vendor 0.9, Serial 0.9, Hardware 1.0, OS 1.0, Test 0.8, Verdict 0.7, Severity 0.8, Timestamp 1.2, Controls 1.3
            width_map = {"device":1.0, "vendor":0.9, "serial":0.9, "hardware":1.0, "os version":1.0, "os":1.0, "test id":0.8, "verdict":1.1, "severity":0.8, "timestamp":1.4, "controls":1.4}
            col_widths = []
            for h in header_row:
                w = width_map.get(h.lower(), 0.9) * inch
                col_widths.append(w)
            # Normalize to fit ~10.5 inch
            total_w = sum(col_widths)
            if total_w > 10.5*inch:
                scale = (10.5*inch)/total_w
                col_widths = [w*scale for w in col_widths]
            et = Table(table_data, repeatRows=1, colWidths=col_widths)
            et.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#4472C4")),
                ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('FONTSIZE', (0,0), (-1,-1), 6),
                ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#F2F2F2")]),
                ('LEFTPADDING', (0,0), (-1,-1), 3),
                ('RIGHTPADDING', (0,0), (-1,-1), 3),
            ]))
            story.append(et)
            if len(evidence_rows) > 60:
                story.append(Paragraph(f"Showing 60 of {len(evidence_rows)} evidence rows. The generated Markdown audit report contains the complete table.", normal_style))
            story.append(Spacer(1, 12))
        elif evidence_rows:
            # Fallback old 5-col
            story.append(Paragraph("Evidence — Per-Device Test Results", heading_style))
            table_data = [["Device ID", "Vendor", "Test ID", "Verdict", "Timestamp"]]
            for row in evidence_rows[:50]:
                while len(row) < 5:
                    row.append("")
                table_data.append(row[:5])
            et = Table(table_data, repeatRows=1, colWidths=[1.2*inch, 1.0*inch, 1.0*inch, 1.0*inch, 1.8*inch])
            et.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#4472C4")),
                ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('FONTSIZE', (0,0), (-1,-1), 7),
                ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#F2F2F2")]),
            ]))
            story.append(et)
            story.append(Spacer(1, 12))

        # Advice must not invent platform-specific commands or claim AI provenance.
        # Finding classes use the same four terms as UI + markdown: confirmed risk /
        # verified pass / insufficient evidence / unsupported check.
        fc_idx = col_index.get("finding class", -1)
        v_idx = col_index.get("verdict", -1)
        def _row_class(r):
            if 0 <= fc_idx < len(r) and r[fc_idx].strip().lower() in (
                    "confirmed risk", "verified pass", "insufficient evidence", "unsupported check"):
                return r[fc_idx].strip().lower()
            if 0 <= v_idx < len(r):
                vv = r[v_idx].strip().lower()
                if vv == "fail":
                    return "confirmed risk"
                if vv == "pass":
                    return "verified pass"
                if vv == "manual_review":
                    return "insufficient evidence"
            return "unsupported check"
        failed_rows = [r for r in evidence_rows if _row_class(r) == "confirmed risk"]
        if failed_rows:
            story.append(Paragraph("Review plan for confirmed risks", heading_style))
            story.append(Paragraph("Each item below cites its triggering source lines from the session evidence bundle. Review-required guidance is shown only for confirmed configuration risks; operators must confirm model, release, scope, backup, rollback and post-change verification. Cortex does not validate or execute remediation commands.", normal_style))
            for row in failed_rows[:60]:
                tid = row[col_index.get("test id", 2)] if col_index.get("test id", 2) < len(row) else "?"
                device = row[col_index.get("device", 0)] if col_index.get("device", 0) < len(row) else "?"
                story.append(Paragraph(xml_escape(f"{tid} on {device}: confirmed risk — operator review required."), normal_style))
        # Traceable remediation lines from the markdown (curated steps for confirmed risks only).
        remediation_lines = [line for line in md_content.splitlines()
                             if line.startswith("Remediation:")]
        if remediation_lines:
            story.append(Paragraph("Traceable remediation (confirmed risks only)", heading_style))
            for line in remediation_lines[:60]:
                story.append(Paragraph(xml_escape(line), normal_style))
            story.append(Spacer(1, 6))
            curated = [line for line in md_content.splitlines()
                       if line.startswith("Curated Cisco IOS steps")]
            for line in curated[:60]:
                story.append(Paragraph(xml_escape(line), small_style))
            story.append(Spacer(1, 12))

        config_lines = [line for line in md_content.splitlines()
                        if line.startswith(("Config review:", "Config observation:", "Config limitation:"))]
        if config_lines:
            story.append(Paragraph("Configuration observations — separate from benchmark scores", heading_style))
            for line in config_lines:
                story.append(Paragraph(xml_escape(line), normal_style))
            story.append(Spacer(1, 12))

        # Script-output evidence bundle (per-session JSON + MD, cited by the report)
        script_lines = [line for line in md_content.splitlines()
                        if line.startswith("Script evidence:")]
        evidence_count = status_data.get("evidence_count", 0)
        if script_lines or evidence_count:
            story.append(Paragraph("Script output evidence", heading_style))
            story.append(Paragraph(xml_escape(
                f"{evidence_count or len(script_lines)} script execution(s) recorded in "
                f"evidence_{name}.json / evidence_{name}.md (sessions/{name}/). "
                "Each verdict in this PDF traces to one raw stdout/stderr entry in that bundle."
            ), normal_style))
            for line in script_lines[:60]:
                story.append(Paragraph(xml_escape(line), normal_style))
            if len(script_lines) > 60:
                story.append(Paragraph(xml_escape(
                    f"Showing 60 of {len(script_lines)} script-evidence lines. See evidence_{name}.json for the full bundle."
                ), normal_style))
            story.append(Spacer(1, 12))

        # Unrecognized lines section if any
        unrec = status_data.get("unrecognized_by_device", {})
        if unrec:
            story.append(Spacer(1, 12))
            story.append(Paragraph("Unrecognized Config Lines (Training Needed)", heading_style))
            for dev, lines in unrec.items():
                if lines:
                    story.append(Paragraph(f"Device {xml_escape(str(dev))}: {len(lines)} unrecognized line(s)", normal_style))
                    story.append(Paragraph('Raw configuration lines are omitted from this export because they may contain credentials. Review them locally in Training.', normal_style))

        # Footer — note bonus frameworks (now includes STIG as PS-required)
        story.append(Spacer(1, 12))
        story.append(Paragraph("Note: PCI-DSS and SOC2 are shown as <b>bonus/additional coverage</b> only. PS-required frameworks are CIS, NIST 800-53, ISO 27001, and STIG (STIG controls: CISC-ND/JUSX-ND via DISA STIG Viewer).", normal_style))
        story.append(Spacer(1, 6))
        story.append(Paragraph("Generated by Cortex — configuration evidence assessment (live SSH optional). Collection method is recorded per device. Review findings before remediation.", normal_style))
        story.extend(detailed_report_flowables(detailed_section, styles))

        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()

        from flask import Response
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=audit_report_{name}.pdf",
                "Content-Length": str(len(pdf_bytes)),
                "X-Cortex-Snapshot-Id": snapshot["snapshot_id"],
                "X-Cortex-Snapshot-Sha256": snapshot["snapshot_sha256"],
            }
        )
    except Exception:
        app.logger.exception("Session PDF generation failed for %s", name)
        return opaque_pdf_error(500)

# ── GET /api/session/<name>/devices/<device_id>/pdf — Per-device PDF (PS single PDF per device) ──
@app.route("/api/session/<name>/devices/<device_id>/pdf", methods=["GET"])
@app.route("/api/session/<name>/devices/<device_id>/audit-report/pdf", methods=["GET"])
@app.route("/api/session/<name>/audit-report/device/<device_id>/pdf", methods=["GET"])
@guard_expensive_operation
def device_audit_pdf(name, device_id):
    if not validate_session(name) or not validate_device(device_id):
        return error_response("invalid session or device identifier", 400)
    fw_filter = get_framework_filter()
    fw_arg = ",".join(fw_filter) if fw_filter else "_"
    rc, out, err = run_java_helper("TrinetraBridgeHelper", ["device-audit-report", name, device_id, fw_arg], timeout=180)
    if rc != 0:
        status = 404 if "not found" in (err.strip() or out.strip()).lower() else 500
        return opaque_pdf_error(status)
    try:
        data = json.loads(out.strip())
        device_path = data.get("device_path") or data.get("combined_path")
        if not device_path or not os.path.exists(device_path):
            return opaque_pdf_error(500)
        with open(device_path, "r") as f:
            md_content = f.read()
        rc2, out2, _ = run_java_helper("TrinetraBridgeHelper", ["status", name])
        status_data = {}
        if rc2 == 0:
            try: status_data = json.loads(out2.strip())
            except: pass
        generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        snapshot = freeze_pdf_snapshot(
            name, "device-audit-report", fw_filter, status_data, md_content, generated_at,
            {"kind": "device", "device_id": device_id},
        )
        md_content, detailed_section = split_detailed_report(md_content)
        # Reuse PDF logic but title is device-specific
        from reportlab.lib.pagesizes import letter, landscape
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from xml.sax.saxutils import escape as xml_escape
        import io
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=landscape(letter), rightMargin=24, leftMargin=24, topMargin=24, bottomMargin=16)
        styles = getSampleStyleSheet()
        title_style = styles["Heading1"]; heading_style = styles["Heading2"]; normal_style = styles["Normal"]
        small_style = ParagraphStyle('small', parent=normal_style, fontSize=7, leading=9)
        header_cell_style = ParagraphStyle('headerCell', parent=normal_style, fontSize=6, leading=7, textColor=colors.whitesmoke, alignment=1)
        story = []
        det = status_data.get("device_details", {}).get(device_id, {}) if isinstance(status_data.get("device_details"), dict) else {}
        vendor = status_data.get("device_vendors", {}).get(device_id, det.get("vendor", "unknown")) if isinstance(status_data.get("device_vendors"), dict) else det.get("vendor", "unknown")
        story.append(Paragraph(f"Device Audit Report — {xml_escape(device_id)} ({xml_escape(str(vendor))})", title_style))
        story.append(Paragraph(f"Session {xml_escape(name)} — single device report. Configuration evidence assessment, not a compliance certification.", normal_style))
        story.append(Spacer(1, 12))
        meta = [
            ["Session", name],
            ["Device ID", device_id],
            ["Vendor", str(vendor)],
            ["Serial", str(det.get("serial_number", ""))],
            ["Hardware", str(det.get("hardware_model", ""))],
            ["OS Version", str(det.get("os_version", ""))],
            ["Generated", generated_at],
            ["Snapshot ID", snapshot["snapshot_id"]],
            ["Snapshot SHA-256", snapshot["snapshot_sha256"]],
            ["Chain", (status_data.get("chain", {}).get("detail", "unknown") if isinstance(status_data.get("chain"), dict) else "unknown")],
        ]
        t = Table(meta, colWidths=[2*__import__("reportlab.lib.units").lib.units.inch, 8*__import__("reportlab.lib.units").lib.units.inch])
        t.setStyle(TableStyle([('GRID',(0,0),(-1,-1),0.5,colors.grey),('FONTSIZE',(0,0),(-1,-1),8),('VALIGN',(0,0),(-1,-1),'MIDDLE')]))
        story.append(t); story.append(Spacer(1,12))
        # Evidence table from device markdown
        import re as _re
        header_row = None; evidence_rows = []; col_index = {}; in_evidence=False; seen=set()
        for line in md_content.splitlines():
            if "| Test ID" in line or ("| Device" in line and "Vendor" in line):
                header_row = markdown_cells(line); col_index={c.lower():i for i,c in enumerate(header_row)}; in_evidence=True; continue
            if in_evidence and line.strip().startswith("|"):
                if set(line.strip().replace("|","").replace("-","").replace(":","").strip())==set() or line.strip().startswith("|---") or line.strip().startswith("|--------"):
                    continue
                parts = markdown_cells(line)
                if parts and parts[0].lower()=="device" and "vendor" in " ".join(parts).lower():
                    continue
                if len(parts)>=2 and tuple(parts) not in seen:
                    evidence_rows.append(parts); seen.add(tuple(parts))
            elif in_evidence and not line.strip().startswith("|"):
                in_evidence=False
        if evidence_rows and header_row:
            story.append(Paragraph("Evidence — This Device Only", heading_style))
            pdf_header=[Paragraph(f"<b>{xml_escape(h)}</b>", header_cell_style) for h in header_row[:10]]
            table_data=[pdf_header]
            for row in evidence_rows[:80]:
                while len(row)<len(header_row): row.append("")
                pdf_row=[Paragraph(xml_escape(p), small_style) for p in row[:len(header_row)]]
                table_data.append(pdf_row)
            ncols=len(header_row); width_map={"device":1.0,"vendor":0.9,"serial":0.9,"hardware":1.0,"os version":1.0,"test id":0.8,"verdict":0.9,"finding class":1.1,"severity":0.8,"controls":1.4}
            col_widths=[width_map.get(h.lower(),0.9)*__import__("reportlab.lib.units").lib.units.inch for h in header_row]
            total_w=sum(col_widths)
            if total_w>10.5*__import__("reportlab.lib.units").lib.units.inch:
                scale=(10.5*__import__("reportlab.lib.units").lib.units.inch)/total_w
                col_widths=[w*scale for w in col_widths]
            et=Table(table_data, repeatRows=1, colWidths=col_widths)
            et.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor("#4472C4")),('TEXTCOLOR',(0,0),(-1,0),colors.whitesmoke),('ALIGN',(0,0),(-1,-1),'CENTER'),('FONTSIZE',(0,0),(-1,-1),6),('GRID',(0,0),(-1,-1),0.5,colors.grey),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor("#F2F2F2")])]))
            story.append(et); story.append(Spacer(1,12))
        # Remediation
        rem_lines=[l for l in md_content.splitlines() if l.startswith("Remediation:") or l.startswith("Curated Cisco")]
        if rem_lines:
            story.append(Paragraph("Traceable remediation (confirmed risks only)", heading_style))
            for l in rem_lines[:60]:
                story.append(Paragraph(xml_escape(l), small_style))
        # Baseline section
        if "## Baseline" in md_content:
            story.append(Spacer(1,12)); story.append(Paragraph("Baseline (vendor-neutral)", heading_style))
            in_baseline=False; baseline_text=[]
            for l in md_content.splitlines():
                if l.startswith("## Baseline"): in_baseline=True; continue
                if in_baseline:
                    if l.startswith("```"): continue
                    if l.startswith("#"): break
                    if l.strip(): baseline_text.append(l)
                    if len(baseline_text)>40: break
            for l in baseline_text[:40]:
                story.append(Paragraph(xml_escape(l[:200]), small_style))
        story.extend(detailed_report_flowables(detailed_section, styles))
        doc.build(story)
        pdf_bytes=buffer.getvalue(); buffer.close()
        from flask import Response
        return Response(pdf_bytes, mimetype="application/pdf", headers={
            "Content-Disposition": f"attachment; filename=audit_report_{device_id}_{name}.pdf",
            "Content-Length": str(len(pdf_bytes)),
            "X-Cortex-Snapshot-Id": snapshot["snapshot_id"],
            "X-Cortex-Snapshot-Sha256": snapshot["snapshot_sha256"],
        })
    except Exception:
        app.logger.exception("Device PDF generation failed for %s/%s", name, device_id)
        return opaque_pdf_error(500)

# ── React workspace with a sanitized plain-HTML recovery path ──
@app.route("/", methods=["GET"])
@app.route("/upload", methods=["GET"])
def upload_gui():
    frontend_dist = Path(TRINETRA_ROOT) / "frontend" / "dist"
    if (frontend_dist / "index.html").is_file():
        return send_from_directory(frontend_dist, "index.html")
    return fallback_ui()


@app.route("/ui", methods=["GET"])
def fallback_ui():
    """Always serve the minimal UI so a failed SPA load still has a recovery path."""
    html = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Trinetra — Config Upload & Training</title>
<style>
body{font-family:system-ui,Arial,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;background:#f9fafb;color:#111}
h1{color:#1f4a7a} h2{color:#2a5a8a;border-bottom:2px solid #e5e7eb;padding-bottom:.3rem}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:1rem;margin:1rem 0;box-shadow:0 1px 3px rgba(0,0,0,.05)}
label{display:block;margin:.5rem 0 .2rem;font-weight:600}
input,select,textarea,button{width:100%;padding:.6rem;border:1px solid #d1d5db;border-radius:6px;font-size:.95rem}
button{background:#2563eb;color:#fff;border:none;cursor:pointer;margin-top:.7rem}
button:hover{background:#1d4ed8}
button.secondary{background:#6b7280}
button.secondary:hover{background:#4b5563}
pre{background:#111;color:#0f0;padding:.8rem;overflow:auto;border-radius:6px;max-height:300px}
table{width:100%;border-collapse:collapse;margin:.5rem 0}
th,td{border:1px solid #e5e7eb;padding:.4rem;text-align:left;font-size:.85rem}
th{background:#f3f4f6}
.badge{padding:.2rem .5rem;border-radius:99px;font-size:.75rem;font-weight:600}
.pass{background:#dcfce7;color:#166534} .fail{background:#fee2e2;color:#991b1b} .review{background:#fef3c7;color:#92400e}
.small{font-size:.8rem;color:#6b7280}
</style>
</head>
<body>
<h1>Trinetra — Static Config Auditor</h1>
<p class="small">Upload a device config file → parse → score → report. No live SSH required. Live mode is secondary.</p>

<div class="card">
<h2>1. Upload Config</h2>
<form id="uploadForm" enctype="multipart/form-data">
<label>Session name (new or existing)</label>
<input type="text" id="session" placeholder="demo" required>
<label>Target (for session creation if new)</label>
<input type="text" id="target" placeholder="cisco-lab-01" value="cisco-lab-01">
<label>Device ID (hardware label/serial)</label>
<input type="text" id="device_id" placeholder="cisco-01" required>
<label>Vendor (or auto-detect)</label>
<select id="vendor"><option value="auto">Auto-detect</option><option>Cisco</option><option>Juniper</option><option>Generic</option></select>
<label>Config file (text)</label>
<input type="file" id="configFile" accept=".txt,.cfg,.conf,.config">
<label>Or paste config content</label>
<textarea id="configContent" rows="8" placeholder="hostname R1
enable secret 5 $1$...
ip ssh time-out 60
snmp-server community public RO
..."></textarea>
<button type="submit">Upload &amp; Parse</button>
</form>
<pre id="uploadResult"></pre>
</div>

<div class="card">
<h2>2. Run Checks &amp; Score</h2>
<button onclick="runChecks()">Run Compliance Checks (on uploaded config)</button>
<button class="secondary" onclick="getScore()">View Score</button>
<button class="secondary" onclick="getReport()">View Narrative Report</button>
<pre id="runResult"></pre>
<div id="scoreView"></div>
</div>

<div class="card">
<h2>3. Unrecognized Lines → Training</h2>
<p class="small">Lines the parser didn't recognize are flagged here. Label them to teach the system without code change.</p>
<button onclick="loadUnrecognized()">Load Unrecognized Lines</button>
<div id="unrecView"></div>
<pre id="trainResult"></pre>
</div>

<div class="card">
<h2>4. Audit Report &amp; PDF</h2>
<button onclick="getAuditReport()">Generate Audit Report</button>
<a id="pdfLink" href="#" style="display:none" target="_blank"><button>Download PDF Report</button></a>
<pre id="auditResult"></pre>
</div>

<script>
const $ = id => document.getElementById(id);
function getSession(){ return $('session').value.trim() || 'demo'; }
function escapeHtml(value){
  return String(value).replace(/[&<>"']/g, ch => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  })[ch]);
}
let currentUnrecognizedLines = [];

$('uploadForm').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const session = getSession();
  const device_id = $('device_id').value.trim();
  const vendor = $('vendor').value;
  const target = $('target').value.trim() || device_id;
  const file = $('configFile').files[0];
  let config_content = $('configContent').value;

  // Try to create session first (ignore 409)
  await fetch('/api/session', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name:session, target})});

  let res;
  if(file){
    const fd = new FormData();
    fd.append('device_id', device_id);
    fd.append('vendor', vendor);
    fd.append('config', file);
    res = await fetch(`/api/session/${encodeURIComponent(session)}/upload-config`, {method:'POST', body:fd});
  } else {
    if(!config_content){ $('uploadResult').textContent='Provide a file or paste content'; return; }
    res = await fetch(`/api/session/${encodeURIComponent(session)}/upload-config`, {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({device_id, vendor, config_content, filename: device_id+'_config.txt'})
    });
  }
  const j = await res.json().catch(()=>({}));
  $('uploadResult').textContent = JSON.stringify(j,null,2);
  if(res.ok) loadUnrecognized();
});

async function runChecks(){
  const session = getSession();
  // For config-file flow, checks already run on upload; this button re-triggers via run endpoint for demo
  // We use V-003 as example; but for config flow, upload already did checks. So we just show score.
  getScore();
}

async function getScore(){
  const session = getSession();
  const res = await fetch(`/api/session/${encodeURIComponent(session)}/score`);
  const j = await res.json();
  $('runResult').textContent = JSON.stringify(j,null,2);
  if(j.score && j.score.frameworks){
    let html='<table><tr><th>Framework</th><th>%</th><th>Passed/Total</th></tr>';
    for(const [fw, v] of Object.entries(j.score.frameworks)){
      const bonus = (fw==='PCI-DSS'||fw==='SOC2') ? ' <span class="small">(bonus)</span>' : '';
      html+=`<tr><td>${escapeHtml(fw)}${bonus}</td><td>${escapeHtml(v.compliance_percentage)}%</td><td>${escapeHtml(v.tests_passed)}/${escapeHtml(v.total_tests_mapped)}</td></tr>`;
    }
    html+='</table><p class="small">PCI-DSS/SOC2 are bonus/additional coverage — PS requires CIS/NIST/ISO.</p>';
    $('scoreView').innerHTML=html;
  }
}

async function getReport(){
  const session = getSession();
  const res = await fetch(`/api/session/${encodeURIComponent(session)}/report`);
  const j = await res.json();
  $('runResult').textContent = (j.stdout||'').slice(0,4000);
}

async function getAuditReport(){
  const session = getSession();
  const res = await fetch(`/api/session/${encodeURIComponent(session)}/audit-report`);
  const j = await res.json();
  $('auditResult').textContent = JSON.stringify(j,null,2);
  if(j.combined_path){
    $('pdfLink').href = `/api/session/${encodeURIComponent(session)}/audit-report/pdf`;
    $('pdfLink').style.display='inline';
  }
}

async function loadUnrecognized(){
  const session = getSession();
  const res = await fetch(`/api/session/${encodeURIComponent(session)}/unrecognized`);
  const j = await res.json();
  $('unrecView').innerHTML='';
  let lines = [];
  if(j.unrecognized_by_device){
    for(const [dev, arr] of Object.entries(j.unrecognized_by_device)){
      if(arr && arr.length) lines.push(...arr.map(l=>({device:dev, line:l})));
    }
  } else if(j.unrecognized_lines){
    lines = j.unrecognized_lines.map(l=>({device:j.device_id||'unknown', line:l}));
  }
  currentUnrecognizedLines = lines;
  if(!lines.length){ $('unrecView').innerHTML='<p class="small">No unrecognized lines — all parsed via known or trained patterns.</p>'; return; }
  let html='<table><tr><th>Device</th><th>Line</th><th>Category</th><th>Controls</th><th>Action</th></tr>';
  for(let index=0; index<lines.length; index++){
    const {device, line} = lines[index];
    html+=`<tr><td>${escapeHtml(device)}</td><td><code>${escapeHtml(line.slice(0,60))}</code></td>
      <td><input id="cat_${index}" placeholder="e.g. SSH Hardening"></td>
      <td><input id="ctrl_${index}" placeholder="e.g. CIS-IOS-XE-2.1.1.1.4"></td>
      <td><button onclick="trainLine(${index})">Label</button></td></tr>`;
  }
  html+='</table>';
  $('unrecView').innerHTML=html;
  $('trainResult').textContent = JSON.stringify(j,null,2);
}

async function trainLine(index){
  const item = currentUnrecognizedLines[index];
  if(!item) return;
  const {device, line} = item;
  const session = getSession();
  const cat = document.getElementById('cat_'+index).value || 'Custom Hardening';
  const ctrl = document.getElementById('ctrl_'+index).value || 'CIS-v8-4.6';
  const vendor = document.getElementById('vendor').value || 'Cisco';
  const res = await fetch(`/api/session/${encodeURIComponent(session)}/train`, {
    method:'POST', headers:{'Content-Type':'application/json'},
    body:JSON.stringify({device_id: device, vendor, pattern: line, security_category: cat, control_mapping: [ctrl], remediation: 'no '+line})
  });
  const j = await res.json();
  document.getElementById('trainResult').textContent = JSON.stringify(j,null,2);
  if(res.ok){ loadUnrecognized(); }
}
</script>
</body>
</html>
    """
    return html, 200, {"Content-Type": "text/html"}

# ── GET /api/doctor — structured doctor output ──
@app.route("/api/doctor", methods=["GET"])
def doctor():
    rc, out, err = run_trinetra(["-doctor"])
    # Doctor always exits 0, but we should still handle failures
    if rc != 0 and not out:
        return error_response(f"doctor failed: {err}", 500, {"stdout": out, "stderr": err})
    # Parse the doctor output into structured JSON
    # Sections: [1] Project Structure, [2] Compilation, [3] Test Definitions, [4] Session Validation, [5] AI Integration
    structured = {
        "raw_stdout": out,
        "raw_stderr": err,
        "sections": {},
        "project_structure": {},
        "compilation": {},
        "test_definitions": {},
        "session_validation": {},
        "ai_integration": {},
    }
    current_section = None
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("[1]"):
            current_section = "project_structure"
            structured["sections"][current_section] = []
        elif stripped.startswith("[2]"):
            current_section = "compilation"
            structured["sections"][current_section] = []
        elif stripped.startswith("[3]"):
            current_section = "test_definitions"
            structured["sections"][current_section] = []
        elif stripped.startswith("[4]"):
            current_section = "session_validation"
            structured["sections"][current_section] = []
        elif stripped.startswith("[5]"):
            current_section = "ai_integration"
            structured["sections"][current_section] = []
        elif current_section:
            structured["sections"].setdefault(current_section, []).append(line)
        # Also parse specific fields
    # More structured parsing
    for line in out.splitlines():
        if "Root:" in line and "—" in line:
            structured["project_structure"]["root"] = line.strip()
        if "src/:" in line:
            structured["project_structure"]["src"] = "OK" if "OK" in line else line.strip()
        if "stat_scripts/:" in line:
            structured["project_structure"]["stat_scripts"] = "OK" if "OK" in line else line.strip()
        if "Compiled classes:" in line:
            structured["compilation"]["status"] = line.strip()
        if "Stat scripts:" in line and "definitions" in line:
            # e.g. "  Stat scripts: 124 definitions"
            m = re.search(r"Stat scripts:\s*(\d+)", line)
            if m:
                structured["test_definitions"]["count"] = int(m.group(1))
            structured["test_definitions"]["raw"] = line.strip()
        if "All sessions valid" in line:
            structured["session_validation"]["status"] = "valid"
            structured["session_validation"]["errors"] = []
        if "errors" in line and "Missing required field" in line:
            # Will be parsed below
            pass
        if "Gemini CLI:" in line:
            structured["ai_integration"]["gemini_cli"] = line.strip()
        if "GEMINI_API_KEY:" in line:
            structured["ai_integration"]["gemini_key"] = line.strip()
        if "OpenRouter" in line:
            structured["ai_integration"]["openrouter"] = line.strip()
        if "Project config.json:" in line:
            structured["ai_integration"]["config_json"] = line.strip()

    # Parse session validation errors more thoroughly
    # After [4] Session Validation, lines like "  demo: 1 errors" and "    - Missing ..."
    session_errors = {}
    in_session_validation = False
    current_sess = None
    for line in out.splitlines():
        if "[4] Session Validation" in line:
            in_session_validation = True
            continue
        if in_session_validation:
            if line.startswith("[5]"):
                break
            m = re.match(r"\s+(\S+):\s+(\d+)\s+errors", line)
            if m:
                current_sess = m.group(1)
                session_errors[current_sess] = []
            elif current_sess and line.strip().startswith("-"):
                session_errors[current_sess].append(line.strip())
    structured["session_validation"]["session_errors"] = session_errors
    # Session inventory is not the diagnostic error list.
    sessions_root = Path(TRINETRA_ROOT) / "sessions"
    all_sessions = sorted(
        folder.name for folder in sessions_root.iterdir()
        if folder.is_dir() and not folder.is_symlink() and validate_session(folder.name) and (folder / f"{folder.name}.json").is_file()
    ) if sessions_root.is_dir() else []
    structured["archived_sessions"] = [name for name in all_sessions if (sessions_root / name / '.cortex-archived').is_file()]
    structured["sessions"] = [name for name in all_sessions if name not in structured["archived_sessions"]]
    if not session_errors and "All sessions valid" in out:
        structured["session_validation"]["status"] = "valid"
    else:
        structured["session_validation"]["status"] = "warnings" if session_errors else "unknown"

    return jsonify(structured), 200

@app.route('/api/session/<name>/archive', methods=['POST', 'DELETE'])
def archive_session(name):
    """Recoverable list removal only; never rewrite or delete assessment evidence."""
    if not validate_session(name):
        return error_response('invalid session name', 400)
    root = Path(TRINETRA_ROOT) / 'sessions'
    folder = root / name
    if folder.is_symlink() or folder.resolve().parent != root.resolve():
        return error_response('invalid session path', 400)
    if not (folder / f'{name}.json').is_file():
        return error_response('session not found', 404)
    marker = folder / '.cortex-archived'
    if marker.is_symlink():
        return error_response('invalid archive marker', 400)
    archived = request.method == 'POST'
    try:
        if archived:
            # Exclusive create is atomic and leaves an existing marker untouched.
            try:
                fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if not marker.is_file():
                    return error_response('invalid archive marker', 409)
            else:
                os.close(fd)
        else:
            marker.unlink(missing_ok=True)
    except OSError:
        app.logger.exception('Could not update session archive marker')
        return error_response('Could not update session. Refresh the list and retry.', 500)
    return jsonify(session=name, archived=archived, evidence_retained=True)


@app.route("/<path:frontend_path>", methods=["GET"])
def frontend_spa(frontend_path):
    """Serve the built React workspace while preserving JSON errors for API paths."""
    if frontend_path == "api" or frontend_path.startswith("api/"):
        return error_response("not found", 404)
    frontend_dist = Path(TRINETRA_ROOT) / "frontend" / "dist"
    if not (frontend_dist / "index.html").is_file():
        return error_response("Cortex workspace is not built. Run make start.", 404)
    candidate = (frontend_dist / frontend_path).resolve()
    try:
        candidate.relative_to(frontend_dist.resolve())
    except ValueError:
        return error_response("not found", 404)
    if candidate.is_file():
        return send_from_directory(frontend_dist, frontend_path)
    return send_from_directory(frontend_dist, "index.html")


# ── Error handlers ──
@app.errorhandler(404)
def not_found(e):
    return error_response("not found", 404)

@app.errorhandler(405)
def method_not_allowed(e):
    return error_response("method not allowed", 405)

@app.errorhandler(413)
def request_too_large(e):
    return error_response(f"request too large (max {MAX_REQUEST_BYTES} bytes)", 413)

@app.errorhandler(500)
def internal_error(e):
    return error_response("internal server error", 500)

if __name__ == "__main__":
    try:
        from bridge.config import BRIDGE_HOST, BRIDGE_PORT
    except ImportError:
        from config import BRIDGE_HOST, BRIDGE_PORT
    tls_cert = os.getenv("TRINETRA_TLS_CERT", "").strip()
    tls_key = os.getenv("TRINETRA_TLS_KEY", "").strip()
    if bool(tls_cert) != bool(tls_key):
        raise SystemExit("TRINETRA_TLS_CERT and TRINETRA_TLS_KEY must be set together")
    # Optional HTTPS for the SBC -> laptop tap socket; plain HTTP remains the
    # default for the existing single-user workflow.
    ssl_context = (tls_cert, tls_key) if tls_cert else None
    app.run(host=BRIDGE_HOST, port=BRIDGE_PORT, debug=False, ssl_context=ssl_context)
