"""Advisory-only Cortex Guide, answered by Gemini or a local OpenCode session.

The guide explains recorded evidence; it never creates verdicts, scores,
selections, consent or device scope. ``CORTEX_GUIDE_PROVIDER`` selects
``gemini`` or ``opencode``; by default Gemini is used when a key is configured
and LLM use is not off. OpenCode calls stay on loopback. Both use short
timeouts and return only generic errors to the browser.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from flask import Blueprint, jsonify, request

try:
    from bridge import evidence_graph, gemini_guide
except ImportError:
    import evidence_graph
    import gemini_guide

assistant_bp = Blueprint("assistant", __name__)

AGENT_NAME = "cortex-guide"
DEFAULT_OPENCODE_URL = "http://127.0.0.1:4096"
TIMEOUT_SECONDS = 30
DISCOVERY_TIMEOUT_SECONDS = 2
DISCOVERY_CACHE_SECONDS = 30
MAX_TEXT_CHARS = 4000
MAX_REPLY_CHARS = 8000
MAX_MESSAGES = 40
MAX_MESSAGE_PAGE = 100
MAX_MESSAGE_PAGES = 8
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_VERDICTS = {"pass", "fail", "manual_review", "error"}
_MESSAGE_ID_RE = re.compile(r"^msg_[A-Za-z0-9_.:-]{1,123}$")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,128}$")
_NODE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,240}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{2,96}$")
_SENSITIVE_REASON_TERMS = (
    "password", "secret", "token", "credential", "private key", "api key",
    "pre-shared", "community string", "enable secret",
)

_STATE_LOCK = threading.Lock()
_DISCOVERY_LOCK = threading.Lock()
_URL_CACHE: dict[str, Any] = {}
_HTTP = requests.Session()
_HTTP.trust_env = False  # Loopback calls must never inherit a proxy from the environment.


class AssistantError(Exception):
    """A generic, non-browser-safe failure from the local assistant service."""

    def __init__(self, message: str = "assistant service is unavailable", *, status: int = 503) -> None:
        super().__init__(message)
        self.status = status


def _module():
    """Import the host app lazily to avoid a blueprint registration cycle."""
    from bridge import app as app_module
    return app_module


def _root() -> Path:
    return Path(_module().TRINETRA_ROOT).resolve()


def _error(message: str, status: int = 400):
    return _module().error_response(message, status)


def expensive_guard(view):
    """Apply the existing single-process guard to assistant network I/O."""
    @wraps(view)
    def guarded(*args, **kwargs):
        return _module().guard_expensive_operation(view)(*args, **kwargs)
    return guarded


def _record(session: str, message: str) -> None:
    module = _module()
    operation = module.activity_operation()
    if operation:
        module.record_activity(session, operation, "collect", "assistant", message)


def _loopback_url(raw: str) -> str | None:
    """Return a normalized loopback URL, or ``None`` for anything unsafe."""
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    if (parsed.scheme != "http" or parsed.hostname not in LOOPBACK_HOSTS
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ("", "/") or (port is not None and not 1 <= port <= 65535)):
        return None
    return raw.rstrip("/")


def _discover_opencode_url() -> str | None:
    """Read the CLI's background-service URL without invoking a shell."""
    executable = shutil.which("opencode")
    if not executable:
        return None
    try:
        completed = subprocess.run(
            [executable, "service", "status"],
            capture_output=True,
            text=True,
            timeout=DISCOVERY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    for line in (completed.stdout or "").splitlines():
        candidate = _loopback_url(line.strip())
        if candidate:
            return candidate
    return None


def _opencode_base_url() -> str:
    explicit = _loopback_url(os.getenv("CORTEX_OPENCODE_URL", "").strip())
    if explicit:
        return explicit
    if os.getenv("CORTEX_OPENCODE_URL", "").strip():
        raise AssistantError()

    now = time.monotonic()
    with _DISCOVERY_LOCK:
        cached = _URL_CACHE.get("url")
        if isinstance(cached, str) and now - float(_URL_CACHE.get("at", 0)) < DISCOVERY_CACHE_SECONDS:
            return cached

    discovered = _discover_opencode_url()
    if discovered:
        with _DISCOVERY_LOCK:
            _URL_CACHE["url"] = discovered
            _URL_CACHE["at"] = time.monotonic()
        return discovered
    return DEFAULT_OPENCODE_URL


def _opencode_password() -> str | None:
    """Read the local service password from env or the CLI's private config."""
    for name in ("CORTEX_OPENCODE_PASSWORD", "OPENCODE_PASSWORD"):
        value = os.getenv(name, "").strip()
        if value:
            return value
    config_home = os.getenv("XDG_CONFIG_HOME", "").strip()
    root = Path(config_home) if config_home else Path.home() / ".config"
    path = root / "opencode" / "service.json"
    try:
        if path.is_symlink() or not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = data.get("password") if isinstance(data, dict) else None
    return value.strip() if isinstance(value, str) and value.strip() else None


def _opencode_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    token = os.getenv("CORTEX_OPENCODE_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
        return headers
    password = _opencode_password()
    if password:
        credentials = f"opencode:{password}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")
    return headers


def _opencode_request(
    method: str,
    path: str,
    payload: dict | None = None,
    params: dict[str, str] | None = None,
) -> dict:
    """Call the local OpenCode HTTP API. Never expose its errors or credentials."""
    headers = _opencode_headers()
    if payload is not None:
        headers["Content-Type"] = "application/json"
    kwargs: dict[str, Any] = {"json": payload, "headers": headers, "timeout": TIMEOUT_SECONDS}
    if params:
        kwargs["params"] = params
    for attempt in range(2):
        try:
            response = _HTTP.request(method, _opencode_base_url() + path, **kwargs)
            break
        except requests.RequestException as exc:
            # A cached service URL may be stale after an OpenCode restart.
            if attempt == 0 and not os.getenv("CORTEX_OPENCODE_URL", "").strip():
                with _DISCOVERY_LOCK:
                    _URL_CACHE.clear()
                continue
            raise AssistantError() from exc
    if response.status_code >= 400:
        status = response.status_code if 400 <= response.status_code < 500 else 503
        raise AssistantError(status=status)
    if not response.content:
        return {}
    try:
        data = response.json()
    except ValueError as exc:
        raise AssistantError() from exc
    if not isinstance(data, dict):
        raise AssistantError()
    return data


def _check_service(root: Path | None = None) -> None:
    info = _opencode_request("GET", "/api/info")
    payload = info.get("data") if isinstance(info.get("data"), dict) else info
    if not isinstance(payload, dict) or "version" not in payload:
        raise AssistantError()
    directory = str(root or _root())
    agents = _opencode_request("GET", "/api/agent", params={"location[directory]": directory})
    listings = agents.get("data") if isinstance(agents.get("data"), list) else agents.get("agents")
    if not isinstance(listings, list):
        raise AssistantError()
    if not any(
        isinstance(item, dict) and AGENT_NAME in (item.get("name"), item.get("id"))
        for item in listings
    ):
        raise AssistantError()


def _atomic_write(path: Path, text: str) -> None:
    parent = path.parent
    if parent.exists() and parent.is_symlink():
        raise OSError("unsafe assistant directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def digest_path(root: Path | str, session: str) -> Path:
    return Path(root) / ".cortex" / "assistant-digests" / f"{session}.md"


def state_path(root: Path | str) -> Path:
    return Path(root) / ".cortex" / "assistant-sessions.json"


def _safe_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    text = str(value if value is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(char if char in "\n\t" or ord(char) >= 32 else " " for char in text)
    return text.strip()[:limit]


def _safe_reason(value: Any) -> str | None:
    text = " ".join(str(value if value is not None else "").split())
    lowered = text.lower()
    if not _REASON_RE.fullmatch(text) or any(term in lowered for term in _SENSITIVE_REASON_TERMS):
        return None
    return text


def build_digest(root: Path | str, session: str) -> str:
    """Create a sanitized Markdown digest from the derived graph only."""
    graph = evidence_graph.build_graph(Path(root), session, status={})
    catalog = graph.get("catalog") if isinstance(graph.get("catalog"), dict) else {}
    counts = {verdict: 0 for verdict in sorted(_VERDICTS)}
    assessments: list[str] = []
    devices: list[str] = []
    controls: list[str] = []
    reasons: list[str] = []
    node_ids: list[str] = []

    for node in graph.get("nodes", []):
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        if not _NODE_ID_RE.fullmatch(node_id):
            continue
        node_ids.append(node_id)
        attributes = node.get("attributes") if isinstance(node.get("attributes"), dict) else {}
        kind = node.get("type")
        if kind == "verdict":
            verdict = attributes.get("recorded_verdict")
            if verdict in counts:
                counts[verdict] += 1
        elif kind == "assessment" and node_id.startswith("ASM:"):
            assessments.append(node_id[4:])
        elif kind == "device" and node_id.startswith("DEV:"):
            devices.append(node_id[4:])
        elif kind == "control" and node_id.startswith("CTL:"):
            controls.append(node_id)
        elif kind == "finding":
            reason = _safe_reason(attributes.get("reason"))
            if reason and reason not in reasons:
                reasons.append(reason)

    def listing(values: list[str]) -> str:
        return ", ".join(sorted(set(values))) if values else "none recorded"

    lines = [
        f"# Cortex advisory digest — {session}",
        "",
        "Source: cortex.evidence-graph.v1 over recorded session artifacts only.",
        f"Boundary: {evidence_graph.CLAIM_BOUNDARY}. Java decides verdicts; this agent is advisory.",
        "graph-derived not_tested is not a Java verdict. A mapped-check pass rate is not a compliance certification.",
        "",
        f"Catalog checks: {int(catalog.get('total_checks', 0))}",
        f"Recorded verdicts: {int(catalog.get('recorded_verdicts', 0))}",
        f"Graph-derived not_tested: {int(catalog.get('not_tested', 0))}",
        "Recorded verdict counts: " + ", ".join(f"{key}={counts[key]}" for key in sorted(counts)),
        "",
        f"Assessments: {listing(assessments)}",
        f"Devices: {listing(devices)}",
        f"Mapped controls: {listing(controls)}",
        f"Finding reasons: {listing(reasons)}",
        "",
        "Graph node IDs:",
    ]
    lines.extend(f"- {node_id}" for node_id in sorted(set(node_ids)))
    return "\n".join(lines) + "\n"


def write_digest(root: Path | str, session: str) -> Path:
    path = digest_path(root, session)
    _atomic_write(path, build_digest(root, session))
    return path


def _load_sessions(root: Path) -> dict[str, Any]:
    path = state_path(root)
    try:
        if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    sessions = data.get("sessions") if isinstance(data, dict) else None
    return sessions if isinstance(sessions, dict) else {}


def _save_session(root: Path, session: str, assistant_id: str) -> None:
    with _STATE_LOCK:
        sessions = _load_sessions(root)
        sessions[session] = {"id": assistant_id, "agent": AGENT_NAME}
        _atomic_write(state_path(root), json.dumps({"sessions": sessions}, sort_keys=True) + "\n")


def _clear_session(root: Path, session: str) -> None:
    with _STATE_LOCK:
        sessions = _load_sessions(root)
        if session in sessions:
            sessions.pop(session, None)
            _atomic_write(state_path(root), json.dumps({"sessions": sessions}, sort_keys=True) + "\n")


def _assistant_id(root: Path, session: str) -> str | None:
    record = _load_sessions(root).get(session)
    candidate = str(record.get("id") or "") if isinstance(record, dict) else ""
    return candidate if _SESSION_ID_RE.fullmatch(candidate) else None


def _session_exists(root: Path, name: str) -> bool:
    module = _module()
    if not module.validate_session(name):
        return False
    folder = root / "sessions" / name
    target = folder / f"{name}.json"
    try:
        resolved_folder = folder.resolve(strict=True)
        resolved_file = target.resolve(strict=True)
    except OSError:
        return False
    return resolved_file.parent == resolved_folder and not target.is_symlink()


def _message_id(session: str, text: str) -> str:
    digest = hashlib.sha256(f"{session}:{text}".encode("utf-8")).hexdigest()[:24]
    return f"msg_{digest}"


def _message_id_value(value: Any) -> str | None:
    candidate = str(value or "")
    return candidate if _MESSAGE_ID_RE.fullmatch(candidate) else None


def _collect_messages(assistant_id: str, after: str) -> tuple[list[dict], bool]:
    """Read message pages in ascending order until the cursor is found."""
    collected: list[dict] = []
    seen_cursors: set[str] = set()
    cursor: str | None = None
    found = not after

    for _ in range(MAX_MESSAGE_PAGES):
        params = {"order": "asc", "limit": str(MAX_MESSAGE_PAGE)}
        if cursor:
            params["cursor"] = cursor
        data = _opencode_request("GET", f"/api/session/{assistant_id}/message", params=params)
        raw = data.get("data") if isinstance(data.get("data"), list) else []
        page_ids: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                continue
            message_id = _message_id_value(item.get("id"))
            if message_id and message_id not in page_ids:
                page_ids.add(message_id)
                collected.append(item)
        if after and after in page_ids:
            found = True
            break
        next_data = data.get("cursor") if isinstance(data.get("cursor"), dict) else {}
        next_cursor = next_data.get("next")
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen_cursors:
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    return collected, found


def _assistant_reply_state(raw: list[dict], after: str) -> tuple[list[dict], bool, bool]:
    """Return sanitized replies, whether generation failed, and cursor state."""
    items = [item for item in raw if isinstance(item, dict) and _message_id_value(item.get("id"))]
    if after:
        index = next((i for i, item in enumerate(items) if item.get("id") == after), None)
        if index is None:
            return [], False, False
        items = items[index + 1:]

    result: list[dict] = []
    failed = False
    seen: set[str] = set()
    for item in items:
        kind = item.get("type")
        if kind in ("assistant", "idle") and item.get("error"):
            failed = True
        if kind == "assistant" and item.get("finish") == "error":
            failed = True
        if kind != "assistant":
            continue
        message_id = _message_id_value(item.get("id"))
        if not message_id or message_id in seen:
            continue
        content = item.get("content") if isinstance(item.get("content"), list) else []
        parts = [
            part.get("text") for part in content
            if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)
        ]
        text = _safe_text("\n".join(parts), MAX_REPLY_CHARS)
        if text:
            seen.add(message_id)
            result.append({"id": message_id, "role": "assistant", "text": text})
    return result[-MAX_MESSAGES:], failed, True


def _provider(root: Path) -> str:
    chosen = os.getenv("CORTEX_GUIDE_PROVIDER", "auto").strip().lower()
    if chosen in ("gemini", "opencode"):
        return chosen
    return "gemini" if gemini_guide.available(root) else "opencode"


@assistant_bp.get("/api/assistant/health")
@expensive_guard
def assistant_health():
    root = _root()
    if _provider(root) == "gemini":
        if not gemini_guide.available(root):
            return _error("advisory assistant is unavailable", 503)
        return jsonify({"provider": "gemini", "model": gemini_guide.MODEL, "agent": AGENT_NAME}), 200
    try:
        _check_service()
    except AssistantError:
        return _error("advisory assistant is unavailable", 503)
    return jsonify({"opencode": True, "agent": AGENT_NAME}), 200


@assistant_bp.post("/api/assistant/session")
@expensive_guard
def create_assistant_session():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error("JSON request body required", 400)
    session = str(data.get("session") or "").strip()
    if not _module().validate_session(session):
        return _error("invalid session name", 400)
    root = _root()
    if not _session_exists(root, session):
        return _error("session not found", 404)

    try:
        write_digest(root, session)
    except (OSError, ValueError, FileNotFoundError):
        return _error("assistant digest is unavailable", 500)

    if _provider(root) == "gemini":
        if not gemini_guide.available(root):
            return _error("advisory assistant session is unavailable", 503)
        assistant_id = _assistant_id(root, session)
        if not assistant_id or not assistant_id.startswith(gemini_guide.ID_PREFIX):
            assistant_id = gemini_guide.new_conversation()
            try:
                _save_session(root, session, assistant_id)
            except OSError:
                return _error("assistant session could not be recorded", 500)
        _record(session, "assistant session ready")
        return jsonify({"assistant_session_id": assistant_id, "agent": AGENT_NAME,
                        "provider": "gemini", "model": gemini_guide.MODEL}), 200

    try:
        _check_service(root)
        assistant_id = _assistant_id(root, session)
        # A conversation created by the other provider cannot be reused.
        if not assistant_id or assistant_id.startswith(gemini_guide.ID_PREFIX):
            created = _opencode_request("POST", "/api/session", {
                "title": f"Cortex {session}",
                "agent": AGENT_NAME,
                "location": {"directory": str(root)},
                "metadata": {"cortex_session": session},
            })
            payload = created.get("data") if isinstance(created.get("data"), dict) else created
            assistant_id = str(payload.get("id") or "")
            if not _SESSION_ID_RE.fullmatch(assistant_id):
                raise AssistantError()
            _save_session(root, session, assistant_id)
    except AssistantError:
        return _error("advisory assistant session is unavailable", 503)
    except OSError:
        return _error("assistant session could not be recorded", 500)

    _record(session, "assistant session ready")
    return jsonify({"assistant_session_id": assistant_id, "agent": AGENT_NAME}), 200


@assistant_bp.post("/api/assistant/message")
@expensive_guard
def queue_assistant_message():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error("JSON request body required", 400)
    session = str(data.get("session") or "").strip()
    if not _module().validate_session(session):
        return _error("invalid session name", 400)
    root = _root()
    if not _session_exists(root, session):
        return _error("session not found", 404)
    assistant_id = _assistant_id(root, session)
    if not assistant_id:
        return _error("advisory assistant session is not initialized", 409)

    raw_text = data.get("text")
    if not isinstance(raw_text, str) or len(raw_text) > MAX_TEXT_CHARS:
        return _error("message text is required and must be at most 4000 characters", 400)
    text = _safe_text(raw_text)
    if not text:
        return _error("message text is required", 400)
    message_id = str(data.get("message_id") or "").strip() or _message_id(session, text)
    if not _MESSAGE_ID_RE.fullmatch(message_id):
        return _error("invalid message_id", 400)

    gemini = _provider(root) == "gemini"
    if gemini != assistant_id.startswith(gemini_guide.ID_PREFIX):
        return _error("advisory assistant session expired; recreate it", 409)
    if gemini:
        if not gemini_guide.available(root):
            return _error("assistant message could not be queued", 503)
        try:
            digest_text = write_digest(root, session).read_text(encoding="utf-8")
            gemini_guide.ask(root, assistant_id, message_id, text, digest_text, session)
        except gemini_guide.GeminiError:
            return _error("assistant message could not be queued", 503)
        except (OSError, ValueError):
            return _error("assistant digest is unavailable", 500)
        _record(session, "assistant message queued")
        return jsonify({"message_id": message_id, "status": "queued"}), 202

    try:
        digest = write_digest(root, session)
        _opencode_request("POST", f"/api/session/{assistant_id}/prompt", {
            "id": message_id,
            "text": text,
            "files": [{
                "uri": f"file:{digest.resolve().as_posix()}",
                "name": "cortex-digest.md",
            }],
        })
    except AssistantError as exc:
        if exc.status == 404:
            _clear_session(root, session)
            return _error("advisory assistant session expired; recreate it", 409)
        return _error("assistant message could not be queued", 503)
    except (OSError, ValueError, FileNotFoundError):
        return _error("assistant digest is unavailable", 500)
    _record(session, "assistant message queued")
    return jsonify({"message_id": message_id, "status": "queued"}), 202


@assistant_bp.get("/api/assistant/message")
@expensive_guard
def read_assistant_messages():
    session = str(request.args.get("session") or "").strip()
    if not _module().validate_session(session):
        return _error("invalid session name", 400)
    root = _root()
    if not _session_exists(root, session):
        return _error("session not found", 404)
    assistant_id = _assistant_id(root, session)
    if not assistant_id:
        return _error("advisory assistant session is not initialized", 409)
    after = str(request.args.get("after") or "").strip()
    if after and not _MESSAGE_ID_RE.fullmatch(after):
        return _error("invalid after message id", 400)
    if assistant_id.startswith(gemini_guide.ID_PREFIX):
        return jsonify({"messages": gemini_guide.replies(assistant_id, after)[-MAX_MESSAGES:]}), 200
    if after:
        # Best-effort bounded wait so a follow-up poll usually sees the reply.
        try:
            _opencode_request("POST", f"/api/experimental/session/{assistant_id}/wait")
        except AssistantError:
            pass
    try:
        raw, found = _collect_messages(assistant_id, after)
    except AssistantError as exc:
        if exc.status == 404:
            _clear_session(root, session)
            return _error("advisory assistant session expired; recreate it", 409)
        return _error("assistant messages are unavailable", 503)

    messages, failed, cursor_found = _assistant_reply_state(raw, after)
    if after and cursor_found and failed and not messages:
        return _error("Cortex Guide could not reply. Try again.", 502)
    return jsonify({"messages": messages}), 200
