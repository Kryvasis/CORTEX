"""Host-side relay for the optional Cortex SBC device.

This process binds no listener. It dials the SBC over pinned, client-certificate
mTLS, verifies the signed transfer, stages files under a 0600 inbox and calls
Flask only as a loopback HTTP client. SBC code never reaches /api/* directly.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from bridge import sbc_protocol as protocol
from sbc_agent import config as sbc_config
from sbc_agent.consent import validate_github_repo_url, validate_repo_subdir

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


class SbcRelayError(Exception):
    """A relay policy, transport or pairing failure."""


@dataclass(frozen=True)
class SbcRelayConfig:
    enabled: bool
    device_id: str
    host: str
    port: int
    ca_file: Path
    client_cert: Path
    client_key: Path
    cert_sha256: str
    bridge_base_url: str
    root: Path
    timeout: float

    @classmethod
    def from_env(cls, root: Path | str | None = None) -> "SbcRelayConfig":
        enabled = str(os.getenv("TRINETRA_SBC_ENABLED", "false")).strip().lower() in {"1", "true", "yes", "on"}
        device_id = str(os.getenv("SBC_DEVICE_ID", "sbc-edge-01")).strip()
        host = str(os.getenv("SBC_DEVICE_HOST", "")).strip()
        port_raw = str(os.getenv("SBC_DEVICE_PORT", "8788")).strip()
        fingerprint = str(os.getenv("SBC_DEVICE_CERT_SHA256", "")).strip().lower().replace(":", "").replace(" ", "")
        base_url = str(os.getenv("TRINETRA_BRIDGE_BASE_URL", "http://127.0.0.1:5000")).strip()
        timeout_raw = str(os.getenv("SBC_RELAY_TIMEOUT", "10")).strip()

        if enabled:
            if not protocol.valid_device_id(device_id) and not _safe_device_id(device_id):
                raise SbcRelayError("SBC_DEVICE_ID is invalid")
            if not host:
                raise SbcRelayError("SBC_DEVICE_HOST is required when SBC integration is enabled")
            try:
                port = int(port_raw)
            except ValueError as exc:
                raise SbcRelayError("SBC_DEVICE_PORT must be an integer") from exc
            if not (1 <= port <= 65535):
                raise SbcRelayError("SBC_DEVICE_PORT is outside the valid range")
            if len(fingerprint) != 64 or any(ch not in "0123456789abcdef" for ch in fingerprint):
                raise SbcRelayError("SBC_DEVICE_CERT_SHA256 must be a 64-character SHA-256 fingerprint")
            for variable, value in (
                ("SBC_DEVICE_CA_FILE", os.getenv("SBC_DEVICE_CA_FILE", "")),
                ("SBC_DEVICE_CLIENT_CERT", os.getenv("SBC_DEVICE_CLIENT_CERT", "")),
                ("SBC_DEVICE_CLIENT_KEY", os.getenv("SBC_DEVICE_CLIENT_KEY", "")),
            ):
                if not value or not Path(value).is_file():
                    raise SbcRelayError(f"{variable} must point to an existing file")
        else:
            try:
                port = int(port_raw)
            except ValueError:
                port = 8788

        _validate_loopback_url(base_url)
        try:
            timeout = float(timeout_raw)
        except ValueError as exc:
            raise SbcRelayError("SBC_RELAY_TIMEOUT must be numeric") from exc
        if not (1.0 <= timeout <= 120.0):
            raise SbcRelayError("SBC_RELAY_TIMEOUT is outside the valid range")

        return cls(
            enabled=enabled,
            device_id=device_id,
            host=host,
            port=port,
            ca_file=Path(os.getenv("SBC_DEVICE_CA_FILE", "") or "/etc/cortex-sbc/ca.crt"),
            client_cert=Path(os.getenv("SBC_DEVICE_CLIENT_CERT", "") or "/etc/cortex-sbc/relay.crt"),
            client_key=Path(os.getenv("SBC_DEVICE_CLIENT_KEY", "") or "/etc/cortex-sbc/relay.key"),
            cert_sha256=fingerprint,
            bridge_base_url=base_url.rstrip("/"),
            root=Path(root or os.getenv("TRINETRA_ROOT", Path(__file__).resolve().parent.parent)),
            timeout=timeout,
        )


def _safe_device_id(value: str) -> bool:
    return bool(value) and len(value) <= 128 and all(ch.isalnum() or ch in "._-" for ch in value)


def _validate_loopback_url(url: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise SbcRelayError("bridge base URL is invalid") from exc
    if parsed.scheme != "http" or parsed.hostname not in LOOPBACK_NAMES:
        raise SbcRelayError("bridge base URL must use a loopback HTTP host")
    if parsed.username or parsed.password:
        raise SbcRelayError("bridge base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise SbcRelayError("bridge base URL must not contain a query or fragment")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class SbcRelay:
    """Pinned mTLS SBC client and loopback Flask client."""

    def __init__(
        self,
        config: SbcRelayConfig | None = None,
        *,
        sbc_transport: Callable[[str, str, dict | None, bool], tuple[int, Any]] | None = None,
        flask_transport: Callable[[str, str, dict | None, str | None, str | None], tuple[int, Any]] | None = None,
    ):
        self.config = config or SbcRelayConfig.from_env()
        self._sbc_transport = sbc_transport
        self._flask_transport = flask_transport

    def _require_enabled(self) -> None:
        if not self.config.enabled:
            raise SbcRelayError("SBC integration is disabled")

    def _sbc_request(self, method: str, path: str, payload: dict | None = None, *, raw: bool = False) -> Any:
        self._require_enabled()
        if not isinstance(path, str) or not path.startswith("/") or "//" in path or "?" in path:
            raise SbcRelayError("invalid SBC request path")
        if self._sbc_transport is not None:
            status, body = self._sbc_transport(method, path, payload, raw)
            return _checked_body(status, body, raw)
        return self._default_sbc_request(method, path, payload, raw=raw)

    def _default_sbc_request(self, method: str, path: str, payload: dict | None, *, raw: bool) -> Any:
        if not self.config.cert_sha256:
            raise SbcRelayError("SBC certificate fingerprint is not configured")
        context = ssl.create_default_context(cafile=str(self.config.ca_file))
        context.load_cert_chain(certfile=str(self.config.client_cert), keyfile=str(self.config.client_key))
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        connection = http.client.HTTPSConnection(
            self.config.host, self.config.port, context=context, timeout=self.config.timeout
        )
        try:
            connection.connect()
            peer_der = connection.sock.getpeercert(binary_form=True) if connection.sock else None
            if not peer_der or hashlib.sha256(peer_der).hexdigest() != self.config.cert_sha256:
                raise SbcRelayError("SBC certificate fingerprint did not match the pin")
            body = json.dumps(payload, sort_keys=True).encode("utf-8") if payload is not None else None
            headers = {"Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            return _checked_body(response.status, data, raw)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise SbcRelayError("SBC transport failed") from exc
        finally:
            connection.close()

    def _flask_request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        token: str | None = None,
        device_id: str | None = None,
    ) -> dict:
        self._require_enabled()
        if not isinstance(path, str) or not path.startswith("/api/sbc/"):
            raise SbcRelayError("invalid Flask SBC path")
        if self._flask_transport is not None:
            status, body = self._flask_transport(method, path, payload, token, device_id)
            parsed = _checked_body(status, body, False)
            return parsed if isinstance(parsed, dict) else {}
        return self._default_flask_request(method, path, payload, token=token, device_id=device_id)

    def _default_flask_request(
        self,
        method: str,
        path: str,
        payload: dict | None,
        *,
        token: str | None,
        device_id: str | None,
    ) -> dict:
        url = self.config.bridge_base_url + path
        _validate_loopback_url(url)
        headers = {"Accept": "application/json"}
        if token:
            if not device_id or not _safe_device_id(device_id):
                raise SbcRelayError("device token requires a device_id header")
            headers["Authorization"] = "Bearer " + token
            headers["X-Cortex-Sbc-Device"] = device_id
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.config.timeout) as response:
                raw = response.read()
                status = response.status
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            status = exc.code
        except (OSError, urllib.error.URLError) as exc:
            raise SbcRelayError("loopback bridge transport failed") from exc
        parsed = _checked_body(status, raw, False)
        return parsed if isinstance(parsed, dict) else {}

    def _device_token(self) -> str:
        response = self._sbc_request("GET", "/pair/token")
        token = str(response.get("token") or "") if isinstance(response, dict) else ""
        if not token or len(token) > 128 or "\r" in token or "\n" in token:
            raise SbcRelayError("SBC returned an invalid pairing token")
        return token

    def pair(self) -> dict:
        self._require_enabled()
        challenge = self._sbc_request("GET", "/pair/code")
        if not isinstance(challenge, dict):
            raise SbcRelayError("SBC pairing challenge is invalid")
        device_id = str(challenge.get("device_id") or "")
        code = str(challenge.get("code") or "")
        public_key = challenge.get("public_key")
        if device_id != self.config.device_id:
            raise SbcRelayError("SBC device identity does not match the relay configuration")
        protocol.stage_pairing_challenge(self.config.root, device_id, code, public_key)

        issued = self._flask_request("POST", "/api/sbc/pair", {
            "device_id": device_id, "code": code, "public_key": public_key,
        })
        token = str(issued.get("token") or "")
        if not token:
            raise SbcRelayError("pairing did not return a device token")
        try:
            self._sbc_request("POST", "/pair/token", {"token": token})
        except Exception:
            quoted = urllib.parse.quote(device_id, safe="")
            self._flask_request("DELETE", f"/api/sbc/devices/{quoted}", token=token, device_id=device_id)
            raise
        return {"device_id": device_id, "public_key_id": issued.get("public_key_id")}

    def publish_state(self, state: dict | None = None) -> dict:
        self._require_enabled()
        payload = state if isinstance(state, dict) else self._sbc_request("GET", "/scan/status")
        token = self._device_token()
        return self._flask_request(
            "POST", "/api/sbc/state",
            {"device_id": self.config.device_id, "state": payload},
            token=token, device_id=self.config.device_id,
        )

    def publish_candidates(self) -> dict:
        self._require_enabled()
        manifest = self._sbc_request("GET", "/candidates")
        token = self._device_token()
        return self._flask_request(
            "POST", "/api/sbc/candidates",
            {"device_id": self.config.device_id, "manifest": manifest},
            token=token, device_id=self.config.device_id,
        )

    def fetch(
        self,
        *,
        session: str,
        source_type: str,
        target: str,
        repo_subdir: str | None = None,
        vendor: str = "auto",
    ) -> dict:
        """One-click SDK collection: consent, scan, select and ingest.

        The browser supplies only a session name and an authorized source path.
        Configuration bytes never pass through the browser or the bridge
        request body; they travel only over the pinned SDK-to-relay mTLS link.
        """
        self._require_enabled()
        if not protocol.valid_session_name(session):
            raise SbcRelayError("invalid Cortex session name")
        if source_type not in {"local", "github"}:
            raise SbcRelayError("SDK source_type must be local or github")
        target = str(target or "").strip()
        if not target or len(target) > 512 or any(ch in target for ch in "\x00\r\n"):
            raise SbcRelayError("SDK source target is invalid")
        vendor = str(vendor or "auto").strip()
        if vendor != "auto" and not protocol.valid_vendor(vendor):
            raise SbcRelayError("invalid parser vendor")
        subdir = validate_repo_subdir(repo_subdir) if source_type == "github" else None
        session_target = "".join(
            "-" if ch in sbc_config.INJECTION_CHARS else ch for ch in target
        )[:128].strip() or "sdk-source"

        try:
            self._device_token()
        except SbcRelayError:
            self.pair()

        consent: dict = {
            "source_type": source_type,
            "method": "ui_confirmation",
            "approved_by": "workspace-operator",
        }
        if source_type == "local":
            consent["local_root"] = target
        else:
            pinned = self.resolve_github_commit(target)
            consent.update({
                "repo_url": pinned["repo_url"],
                "repo_subdir": subdir,
                "resolved_commit": pinned["commit"],
            })

        self._sbc_request("POST", "/consent", consent)
        if source_type == "local":
            manifest = self._sbc_request("POST", "/scan", {"root": target})
        else:
            manifest = self._sbc_request("POST", "/scan/github", {
                "repo_url": consent["repo_url"], "repo_subdir": subdir,
            })
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
            raise SbcRelayError("SDK candidate manifest is invalid")

        selected = [
            str(row["file_id"]) for row in manifest["files"]
            if isinstance(row, dict) and row.get("classification") != "blocked"
            and protocol.FILE_ID_RE.fullmatch(str(row.get("file_id") or ""))
        ]
        if not selected or len(selected) > protocol.MAX_BUNDLE_FILES:
            raise SbcRelayError("no eligible configurations were found in the SDK source")

        token = self._device_token()
        self._flask_request(
            "POST", "/api/sbc/candidates",
            {"device_id": self.config.device_id, "manifest": manifest},
            token=token, device_id=self.config.device_id,
        )
        metadata = {file_id: {"vendor": vendor} for file_id in selected} if vendor != "auto" else None
        result = self.transfer_bundle(
            session_name=session, session_target=session_target, metadata=metadata
        )
        result["scan_id"] = manifest.get("scan_id")
        result["candidate_count"] = len(manifest["files"])
        result["selected_count"] = len(selected)
        return result

    def resolve_github_commit(self, repo_url: str) -> dict:
        """Ask the SDK to pin the current GitHub HEAD without sending credentials."""
        self._require_enabled()
        response = self._sbc_request("POST", "/resolve/github", {"repo_url": repo_url})
        if not isinstance(response, dict) or not sbc_config.COMMIT_RE.fullmatch(str(response.get("commit") or "")):
            raise SbcRelayError("SDK returned an invalid GitHub commit")
        return response

    def transfer_bundle(
        self,
        *,
        session_name: str | None = None,
        session_target: str | None = None,
        metadata: dict | None = None,
    ) -> dict:
        """Pull a signed bundle, verify it, then hand each file to Flask once."""
        self._require_enabled()
        manifest = self._sbc_request("GET", "/bundle/manifest")
        rows = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(rows, list) or not rows:
            raise SbcRelayError("SBC bundle manifest is invalid")

        files: dict[str, bytes] = {}
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("sha256"), str):
                raise SbcRelayError("SBC bundle file row is invalid")
            file_id = str(row.get("file_id") or "")
            digest = row["sha256"].lower()
            if not protocol.FILE_ID_RE.fullmatch(file_id) or not protocol.HEX64_RE.fullmatch(digest):
                raise SbcRelayError("SBC bundle file identifier is invalid")
            raw = self._sbc_request("GET", f"/bundle/file/{digest}", raw=True)
            files[file_id] = raw

        public_key = protocol.get_device_public_key(self.config.root, self.config.device_id)
        normalized = protocol.validate_bundle(manifest, files, public_key)

        token = self._device_token()
        selection = {
            "scan_id": normalized["scan_id"],
            "bundle_id": normalized["bundle_id"],
            "selected_file_ids": list(files),
        }
        if session_name is not None:
            selection["session_name"] = session_name
        if session_target is not None:
            selection["session_target"] = session_target
        if metadata is not None:
            selection["metadata"] = metadata
        self._flask_request(
            "POST", "/api/sbc/select",
            {"device_id": self.config.device_id, "selection": selection},
            token=token, device_id=self.config.device_id,
        )

        staged = protocol.stage_bundle_files(
            self.config.root, self.config.device_id, normalized["bundle_id"], files
        )
        results: list[dict] = []
        terminal = "COMPLETE"
        try:
            for row in normalized["rows"]:
                file_id = row["file_id"]
                try:
                    response = self._flask_request(
                        "POST", "/api/sbc/ingest",
                        {
                            "device_id": self.config.device_id,
                            "bundle": manifest,
                            "file_id": file_id,
                        },
                        token=token, device_id=self.config.device_id,
                    )
                    entry = {
                        "file_id": file_id,
                        "status": "ingested",
                        "assessment_id": response.get("assessment_id"),
                    }
                    for key in ("passed", "failed", "total_checks", "unrecognized_count"):
                        if key in response:
                            entry[key] = response[key]
                    results.append(entry)
                except SbcRelayError as exc:
                    terminal = "PARTIAL"
                    results.append({"file_id": file_id, "status": "failed", "error": str(exc)})
        finally:
            protocol.cleanup_staged_files(staged)
            try:
                self._flask_request(
                    "POST", "/api/sbc/state",
                    {
                        "device_id": self.config.device_id,
                        "state": {
                            "schema": "cortex.sbc-scan-state.v1",
                            "state": terminal,
                            "scan_id": normalized["scan_id"],
                            "consent_id": normalized["consent"].get("consent_id"),
                        },
                    },
                    token=token, device_id=self.config.device_id,
                )
            except SbcRelayError:
                pass

        return {
            "bundle_id": normalized["bundle_id"],
            "session": normalized["session"],
            "terminal_state": terminal,
            "results": results,
        }

    def revoke(self) -> dict:
        self._require_enabled()
        token = self._device_token()
        quoted = urllib.parse.quote(self.config.device_id, safe="")
        return self._flask_request(
            "DELETE", f"/api/sbc/devices/{quoted}",
            token=token, device_id=self.config.device_id,
        )


def _checked_body(status: int, body: Any, raw: bool) -> Any:
    if raw:
        if not isinstance(body, (bytes, bytearray)):
            raise SbcRelayError("expected a binary SBC response")
        data = bytes(body)
        if status < 200 or status >= 300:
            raise SbcRelayError("SBC returned an unsuccessful response")
        return data

    if isinstance(body, (bytes, bytearray)):
        try:
            payload = json.loads(bytes(body).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise SbcRelayError("endpoint returned invalid JSON") from exc
    elif isinstance(body, dict):
        payload = body
    else:
        payload = None
    if status < 200 or status >= 300:
        message = payload.get("error") if isinstance(payload, dict) else None
        raise SbcRelayError(str(message or f"endpoint returned HTTP {status}"))
    if not isinstance(payload, dict):
        raise SbcRelayError("endpoint returned an invalid response object")
    return payload
