"""Optional SBC-local mTLS status API used by the host relay.

The server binds only the SBC LAN interface and accepts a client certificate
issued by the host relay CA. It exposes consent/scan state, redacted candidates
and selected bundle bytes. It never calls Cortex Flask directly.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import ssl
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import config
from .errors import SbcAgentError
from .github_adapter import GitTransport, resolve_github_head
from .keys import load_private_key, public_key_b64
from .scanner import ScanSession
from .util import iso_z, sha256_bytes, utc_now, valid_device_id, valid_metadata, valid_session_name

_PAIR_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class SbcAgentService:
    """Volatile scan state plus the 0600 pairing-token file."""

    def __init__(
        self,
        *,
        private_key_path: Path | str,
        roots_file: Path | str | None = None,
        token_file: Path | str | None = None,
        device_id: str | None = None,
        session_name: str = "cortex-sbc-demo",
        session_target: str = "sbc-edge-01 authorized-configs",
        git_transport: GitTransport | None = None,
    ):
        self.private_key_path = Path(private_key_path)
        self.roots_file = roots_file
        self.token_file = Path(token_file or "/etc/cortex-sbc/token")
        self.device_id = str(device_id or "sbc-edge-01")
        if not valid_device_id(self.device_id):
            raise SbcAgentError("invalid SBC device_id")
        self.session_name = session_name
        self.session_target = session_target
        self.scan = ScanSession(
            self.private_key_path, self.roots_file, git_transport=git_transport
        )
        self._pairing: dict | None = None
        self._bundle: dict | None = None

    def pairing_challenge(self) -> dict:
        now = utc_now()
        if isinstance(self._pairing, dict):
            try:
                expires = datetime.strptime(self._pairing["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if now < expires and self._pairing.get("device_id") == self.device_id:
                    return dict(self._pairing)
            except (KeyError, TypeError, ValueError):
                pass
        key = load_private_key(self.private_key_path)
        self._pairing = {
            "device_id": self.device_id,
            "code": f"{secrets.randbelow(1_000_000):06d}",
            "public_key": public_key_b64(key),
            "created_at": iso_z(now),
            "expires_at": iso_z(now + timedelta(seconds=config.CONSENT_TTL_SECONDS)),
        }
        return dict(self._pairing)

    def store_token(self, token: Any) -> dict:
        if not isinstance(token, str) or not _PAIR_TOKEN_RE.fullmatch(token):
            raise SbcAgentError("pairing token is invalid")
        self.token_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self.token_file.name}.", dir=str(self.token_file.parent)
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(token)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.token_file)
            os.chmod(self.token_file, 0o600)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        return {"stored": True}

    def current_token(self) -> str:
        try:
            mode = stat.S_IMODE(self.token_file.stat().st_mode)
            token = self.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SbcAgentError("SBC pairing token is unavailable") from exc
        if mode & 0o077 or not _PAIR_TOKEN_RE.fullmatch(token):
            raise SbcAgentError("SBC pairing token is invalid or not private")
        return token

    def create_consent(self, **kwargs: Any) -> dict:
        kwargs.setdefault("device_id", self.device_id)
        return self.scan.create_consent(**kwargs)

    def scan_local(self, root: str, known_hashes: set[str] | None = None) -> dict:
        return self.scan.scan_local(root, known_hashes=known_hashes)

    def scan_github(
        self,
        repo_url: str,
        repo_subdir: str | None = None,
        known_hashes: set[str] | None = None,
    ) -> dict:
        """Read Git credentials from the SBC environment, never from the request."""
        credential = os.getenv("CORTEX_SBC_GITHUB_TOKEN") or os.getenv("SBC_GITHUB_TOKEN")
        return self.scan.scan_github(
            repo_url,
            repo_subdir,
            known_hashes=known_hashes,
            credential=credential,
        )

    def status(self) -> dict:
        status = self.scan.status()
        status["device_id"] = self.device_id
        return status

    def candidates(self) -> dict:
        if not self.scan.candidate_manifest:
            raise SbcAgentError("no candidate manifest is available")
        return self.scan.candidate_manifest

    def resolve_github_head(self, repo_url: Any) -> dict:
        """Pin a consent to the repository's current default-branch commit."""
        credential = os.getenv("CORTEX_SBC_GITHUB_TOKEN") or os.getenv("SBC_GITHUB_TOKEN")
        return resolve_github_head(repo_url, credential=credential)

    def select(
        self,
        selected_file_ids: list[str],
        metadata: dict | None = None,
        session_name: str | None = None,
        session_target: str | None = None,
    ) -> dict:
        name = self.session_name if session_name is None else session_name
        target = self.session_target if session_target is None else session_target
        if not valid_session_name(name):
            raise SbcAgentError("invalid Cortex session name")
        if not isinstance(target, str) or not valid_metadata(target) or not target.strip():
            raise SbcAgentError("invalid session target")
        selection = self.scan.select(selected_file_ids)
        self._bundle = self.scan.build_bundle(
            session_name=name,
            session_target=target,
            metadata=metadata,
        )
        return {"manifest": self._bundle["manifest"], "selected_file_ids": selection["selected_file_ids"]}

    def bundle_manifest(self) -> dict:
        if not self._bundle:
            raise SbcAgentError("no signed bundle is available")
        return self._bundle["manifest"]

    def bundle_file(self, digest: str) -> bytes:
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise SbcAgentError("invalid bundle file digest")
        if not self._bundle:
            raise SbcAgentError("no signed bundle is available")
        for raw in self._bundle["files"].values():
            if hashlib.sha256(raw).hexdigest() == digest:
                return raw
        raise SbcAgentError("bundle file digest was not found")


class SbcHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, service: SbcAgentService, relay_cert_sha256: str | None = None):
        self.service = service
        self.relay_cert_sha256 = (relay_cert_sha256 or "").strip().lower().replace(":", "").replace(" ", "")
        super().__init__(address, handler)


class _SbcHandler(http.server.BaseHTTPRequestHandler):
    server_version = "CortexSbcAgent/0.1"
    protocol_version = "HTTP/1.1"
    _MAX_JSON_BYTES = 64 * 1024

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _authorized(self) -> bool:
        expected = getattr(self.server, "relay_cert_sha256", "")
        if not expected:
            return True
        peer = self.connection.getpeercert(binary_form=True)
        if not peer:
            return False
        return hashlib.sha256(peer).hexdigest() == expected

    def _send_json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _send_bytes(self, data: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError as exc:
            raise SbcAgentError("invalid content length") from exc
        if length <= 0 or length > self._MAX_JSON_BYTES:
            raise SbcAgentError("request body is outside the size cap")
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise SbcAgentError("request body is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise SbcAgentError("request body must be an object")
        return payload

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health" and method == "GET":
            self._send_json(200, {"status": "ok", "service": "cortex-sbc-agent"})
            return
        if not self._authorized():
            self._send_json(403, {"error": "relay certificate is not authorized"})
            return
        service: SbcAgentService = self.server.service
        try:
            if path == "/pair/code" and method == "GET":
                self._send_json(200, service.pairing_challenge())
            elif path == "/pair/token" and method == "GET":
                self._send_json(200, {"token": service.current_token()})
            elif path == "/pair/token" and method == "POST":
                self._send_json(200, service.store_token(self._read_json().get("token")))
            elif path == "/scan/status" and method == "GET":
                self._send_json(200, service.status())
            elif path == "/candidates" and method == "GET":
                self._send_json(200, service.candidates())
            elif path == "/bundle/manifest" and method == "GET":
                self._send_json(200, service.bundle_manifest())
            elif path.startswith("/bundle/file/") and method == "GET":
                self._send_bytes(service.bundle_file(path.removeprefix("/bundle/file/")))
            elif path == "/consent" and method == "POST":
                self._send_json(201, service.create_consent(**self._read_json()))
            elif path == "/scan" and method == "POST":
                body = self._read_json()
                known = set(body.get("known_hashes") or [])
                self._send_json(200, service.scan_local(str(body.get("root") or ""), known))
            elif path == "/scan/github" and method == "POST":
                body = self._read_json()
                if any(key in body for key in ("token", "credential", "password", "secret")):
                    raise SbcAgentError("Git credentials must be set only in the SBC environment")
                known = set(body.get("known_hashes") or [])
                self._send_json(200, service.scan_github(
                    str(body.get("repo_url") or ""),
                    body.get("repo_subdir"),
                    known,
                ))
            elif path == "/resolve/github" and method == "POST":
                self._send_json(200, service.resolve_github_head(self._read_json().get("repo_url")))
            elif path == "/select" and method == "POST":
                body = self._read_json()
                self._send_json(200, service.select(
                    list(body.get("selected_file_ids") or []),
                    body.get("metadata"),
                    body.get("session_name"),
                    body.get("session_target"),
                ))
            else:
                self._send_json(404, {"error": "not found"})
        except SbcAgentError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception:
            self._send_json(500, {"error": "SBC agent operation failed"})

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")


def serve(
    service: SbcAgentService,
    *,
    host: str,
    port: int,
    server_cert: Path | str,
    server_key: Path | str,
    client_ca: Path | str,
    relay_cert_sha256: str | None = None,
) -> None:
    """Blocking mTLS server entrypoint for the SBC device."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
    context.load_verify_locations(cafile=str(client_ca))
    context.verify_mode = ssl.CERT_REQUIRED
    server = SbcHTTPServer(
        (host, port), _SbcHandler, service=service, relay_cert_sha256=relay_cert_sha256
    )
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
    finally:
        server.server_close()


def public_key_fingerprint(private_key_path: Path | str) -> str:
    """Hex SHA-256 of the DER public key, useful for pin setup output."""
    key = load_private_key(Path(private_key_path))
    raw = base64.b64decode(public_key_b64(key), validate=True)
    return sha256_bytes(raw)
