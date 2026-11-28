"""Deterministic, redacted PF-001..PF-010 first-pass screening.

The classifier emits heuristic flags only. It never creates a verdict, score,
compliance decision, or any field containing raw matching text.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from . import config
from .util import canonical_json, sha256_bytes

_BLOCKED_RULES = {"PF-001", "PF-002"}
_REVIEW_RULES = {"PF-006", "PF-008", "PF-009", "PF-010"}

_HTML_RE = re.compile(rb"(?is)^\s*(?:<\?xml|<!--|<!doctype\s+html|<html\b)")
_BOM = b"\xef\xbb\xbf"


def _flag(rule_id: str, severity: str, token_class: str, line_hint: int | None = None,
          vcodes: Iterable[str] | None = None) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "confidence": "heuristic",
        "line_hint": line_hint,
        "token_class": token_class,
        "v_code_hint": list(vcodes or []),
    }


def detect_vendor_hint(text: str) -> str:
    head = text[:8192].lower()
    if "set deviceconfig" in head or "panos" in head or "paloalto" in head:
        return "panos"
    if "fortigate" in head or "fortios" in head or ("config system" in head and "allowaccess" in head):
        return "fortios"
    if "set system" in head or "junos" in head or "juniper" in head:
        return "juniper"
    if "\"securitygroups\"" in head or "networkacls" in head or "\"groupid\"" in head:
        return "aws"
    if "sonic" in head or "device_metadata" in head or "config_db" in head:
        return "sonic"
    if ("hostname" in head or "interface " in head or "enable secret" in head
            or "line vty" in head or "ip ssh" in head):
        return "cisco"
    return "unknown"


def classify(flags: list[dict]) -> str:
    rule_ids = {flag["rule_id"] for flag in flags}
    if rule_ids & _BLOCKED_RULES:
        return "blocked"
    if any(flag.get("severity") == "high" for flag in flags):
        return "flagged"
    if rule_ids & _REVIEW_RULES:
        return "review"
    return "clean"


def _content_flags(text: str, vendor: str, filename: str, known_hashes: set[str]) -> list[dict]:
    flags: list[dict] = []
    lines = text.splitlines()

    credential_patterns = [
        (re.compile(r"\bpassword\s+0\b", re.I), "PASSWORD_VALUE", ("V-012", "V-056", "V-057")),
        (re.compile(r"\benable\s+password\b", re.I), "ENABLE_PASSWORD", ("V-012", "V-056", "V-057")),
        (re.compile(r"\busername\s+\S+.*\bpassword\b", re.I), "USERNAME_PASSWORD", ("V-012", "V-056", "V-057")),
        (re.compile(r"\bprivate[_-]?key\b|\.pem\b", re.I), "PRIVATE_KEY_PATH", ("V-012", "V-056")),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CLOUD_ACCESS_KEY", ("V-012", "V-056")),
        (re.compile(r"\.env\b", re.I), "ENV_FILE_REFERENCE", ("V-012", "V-056")),
    ]
    weak_patterns = [
        re.compile(r"\bsslv3\b", re.I), re.compile(r"\btls\s*1\.0\b", re.I),
        re.compile(r"\btls\s*1\.1\b", re.I), re.compile(r"\brc4\b", re.I),
        re.compile(r"\bdes\b", re.I), re.compile(r"\bmd5\b", re.I),
        re.compile(r"\bnull\b", re.I),
    ]
    exposure_patterns = [
        re.compile(r"\bip\s+http\s+server\b", re.I),
        re.compile(r"\bsnmp-server\s+community\s+public\s+rw\b", re.I),
        re.compile(r"\bpermit\s+ip\s+any\s+any\b", re.I),
        re.compile(r"0\.0\.0\.0/0"),
        re.compile(r"\bssh\s+version\s+1\b", re.I),
    ]
    reversible_secret = re.compile(r"\bpassword\s+7\b", re.I)

    for number, line in enumerate(lines, 1):
        for pattern, token_class, vcodes in credential_patterns:
            if pattern.search(line):
                flags.append(_flag("PF-003", "high", token_class, number, vcodes))
        if any(pattern.search(line) for pattern in weak_patterns):
            flags.append(_flag("PF-004", "high", "WEAK_PROTOCOL_OR_CIPHER", number,
                               ("V-006", "V-007")))
        if any(pattern.search(line) for pattern in exposure_patterns):
            flags.append(_flag("PF-005", "high", "MANAGEMENT_EXPOSURE", number,
                               ("V-003", "V-010", "V-047")))
        if reversible_secret.search(line):
            flags.append(_flag("PF-007", "high", "REVERSIBLE_ENABLE_PASSWORD", number,
                               ("V-012", "V-019")))

    lower = text.lower()
    if vendor != "unknown":
        governance = {
            "cisco": ("aaa", "logging", "ntp", "timestamps"),
            "juniper": ("authentication", "syslog", "ntp", "timestamp"),
            "fortios": ("authentication", "log", "ntp", "timestamp"),
            "panos": ("authentication", "log", "ntp", "timestamp"),
            "sonic": ("aaa", "logging", "ntp", "timestamp"),
            "aws": ("logging", "cloudtrail", "flow"),
        }.get(vendor, ())
        if governance and not all(token in lower for token in governance):
            flags.append(_flag("PF-006", "medium", "MISSING_GOVERNANCE_MARKERS", None,
                               ("V-013", "V-014", "V-058")))
    if vendor == "cisco" and "enable secret" not in lower:
        flags.append(_flag("PF-007", "high", "MISSING_ENABLE_SECRET", None, ("V-012", "V-019")))

    config_starts = len(re.findall(r"(?im)^\s*config\s+(?:terminal|system)\b", text))
    config_ends = len(re.findall(r"(?im)^\s*end\s*$", text))
    if config_starts > config_ends:
        flags.append(_flag("PF-008", "medium", "UNBALANCED_CONFIG_BLOCK", None))
    vendor_markers = {
        "cisco": bool(re.search(r"(?i)\b(?:hostname|ip ssh|line vty)\b", text)),
        "juniper": bool(re.search(r"(?i)\bset system\b|\bjunos\b", text)),
        "fortios": bool(re.search(r"(?i)\bconfig system\b|\bfortigate\b", text)),
        "panos": bool(re.search(r"(?i)\bset deviceconfig\b|\bpanos\b", text)),
    }
    if sum(vendor_markers.values()) > 1:
        flags.append(_flag("PF-008", "medium", "MIXED_VENDOR_MARKERS", None))

    name_hint = Path(filename).stem.lower()
    filename_vendor = None
    for token, hint in (
        ("cisco", "cisco"), ("ios", "cisco"), ("juniper", "juniper"),
        ("junos", "juniper"), ("jnx", "juniper"), ("forti", "fortios"),
        ("panos", "panos"), ("sonic", "sonic"), ("aws", "aws"),
    ):
        if token in name_hint:
            filename_vendor = hint
            break
    if filename_vendor and vendor != "unknown" and filename_vendor != vendor:
        flags.append(_flag("PF-009", "low", "FILENAME_VENDOR_MISMATCH", None))

    return flags


def analyze_bytes(
    relative_path: str,
    data: bytes,
    *,
    size_bytes: int | None = None,
    known_hashes: set[str] | None = None,
    scan_total_files: int | None = None,
    scan_total_bytes: int | None = None,
) -> dict:
    """Screen one file's bytes and return redacted metadata only."""
    data = data or b""
    total = len(data) if size_bytes is None else int(size_bytes)
    flags: list[dict] = []
    digest = sha256_bytes(data) if data else None
    text = ""
    blocked_content = False

    if digest is not None and digest in (known_hashes or set()):
        flags.append(_flag("PF-010", "info", "DUPLICATE_CONFIG_HASH", None))

    head = data[:8192]
    bom_only = not data.replace(_BOM, b"").strip()
    looks_html = bool(_HTML_RE.match(data[:4096].lstrip(_BOM)))
    try:
        text = data.decode("utf-8")
        controls = sum(
            1 for ch in text
            if ord(ch) < 32 and ch not in "\n\r\t"
        )
        binary = b"\x00" in head or (len(text) > 0 and controls / len(text) > 0.10)
    except UnicodeDecodeError:
        text = ""
        binary = True

    if bom_only or looks_html or binary:
        token_class = "HTML_DOCUMENT" if looks_html else "BOM_ONLY" if bom_only else "BINARY_CONTENT"
        flags.append(_flag("PF-001", "info", token_class, None))
        blocked_content = True

    oversized = total > config.MAX_FILE_BYTES
    scan_overflow = (
        (scan_total_files is not None and scan_total_files > config.MAX_FILES)
        or (scan_total_bytes is not None and scan_total_bytes > config.MAX_SCAN_BYTES)
    )
    if oversized or scan_overflow:
        token_class = "FILE_SIZE_CAP" if oversized else "SCAN_SIZE_CAP"
        flags.append(_flag("PF-002", "info", token_class, None))
        blocked_content = True

    vendor = detect_vendor_hint(text) if text else "unknown"
    if not blocked_content:
        flags.extend(_content_flags(text, vendor, relative_path, known_hashes or set()))

    return {
        "sha256": digest,
        "bytes": total,
        "vendor_hint": vendor,
        "classification": classify(flags),
        "flags": flags,
        "fingerprint": sha256_bytes(canonical_json({"sha256": digest, "flags": flags})),
    }


def is_selectable(record: dict) -> bool:
    return record.get("classification") in {"flagged", "review", "clean"} and bool(record.get("sha256"))
