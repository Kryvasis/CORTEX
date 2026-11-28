"""Small deterministic helpers shared by SBC-agent modules."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import INJECTION_CHARS, SESSION_RE, DEVICE_ID_RE, VENDOR_RE


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso_z(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_z(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def canonical_json(obj: Any) -> bytes:
    """Stable JSON used for signatures and graph/digest hashes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, read_limit: int | None = None) -> str | None:
    """Hash a file by streaming; returns None when read_limit is exceeded.

    Oversize files are blocked and never selected, so refusing to claim a full
    hash is safer than hashing only a truncated prefix.
    """
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if read_limit is not None and total > read_limit:
                return None
            digest.update(chunk)
    return digest.hexdigest()


def contains_injection(value: str) -> bool:
    return not isinstance(value, str) or any(ch in value for ch in INJECTION_CHARS)


def valid_device_id(value: Any) -> bool:
    return isinstance(value, str) and bool(DEVICE_ID_RE.match(value)) and not contains_injection(value)


def valid_session_name(value: Any) -> bool:
    return isinstance(value, str) and bool(SESSION_RE.match(value)) and not contains_injection(value)


def valid_vendor(value: Any) -> bool:
    return isinstance(value, str) and bool(VENDOR_RE.match(value)) and not contains_injection(value)


def valid_metadata(value: Any) -> bool:
    return value is None or (isinstance(value, str) and len(value) <= 128 and not contains_injection(value))


def safe_text_line(value: str) -> bool:
    """Reject control characters before a value enters an artifact or digest."""
    return isinstance(value, str) and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value)
