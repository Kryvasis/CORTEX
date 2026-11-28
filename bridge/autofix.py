"""AI-assisted auto-fix for unrecognized configuration lines.

The catalog below is deliberately conservative: every entry is a
vendor-scoped directive with an exact, anchored pattern, a pinned compliance
control, an allow-listed normalized baseline field and positive/negative
regression examples. A line is only auto-fixed when it matches one of these
verified rules. Everything else is returned as ``needs_review`` together with
the advisory signal (KNN / NLP) so a human can finish the mapping.

Auto-fix never activates a rule. Every generated fix is a ``draft`` in the
governed training map; the existing independent-review gate remains the only
path to parser changes. This keeps the published boundary intact: advisory
automation prepares evidence, deterministic rules and a named reviewer decide.
"""
from __future__ import annotations

import re
from typing import Any, Callable

AUTO_FIX_AUTHOR = "cortex-ai-autofix"
AUTO_FIX_ORIGIN = "ai-autofix:v1"
MAX_ADVISORY_LENGTH = 300


def _fix(vendor, pattern, category, control, v_code, field, value, negated,
         negated_value, reason, positive, negative, *, confidence=0.95,
         remediation=""):
    return {
        "vendor": vendor,
        "pattern": pattern,
        "security_category": category,
        "control_mapping": [control],
        "v_code": v_code,
        "baseline_field": field,
        "value": value,
        "negated_pattern": negated,
        "negated_value": negated_value,
        "reason": reason,
        "positive_examples": [positive],
        "negative_examples": [negative],
        "confidence": confidence,
        "remediation": remediation,
    }


# One entry per unambiguous directive family. Patterns are anchored so a
# negation is never mistaken for the insecure form, and every positive example
# satisfies the activation regression gate in app.py::_validate_rule_regression.
SAFE_FIXES = (
    _fix("Cisco", r"(?i)^\s*ip\s+http\s+server\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.http_enabled", "true",
         r"(?i)^\s*no\s+ip\s+http\s+server\s*$", "false",
         "Plain-text HTTP management is enabled on the device.",
         "ip http server", "hostname edge-01",
         remediation="Disable plain HTTP management and use ip http secure-server."),
    _fix("Cisco", r"(?i)^\s*ip\s+http\s+secure-server\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.http_secure_only", "true",
         r"(?i)^\s*no\s+ip\s+http\s+secure-server\s*$", "false",
         "HTTPS-only management is enabled on the device.",
         "ip http secure-server", "ip http server",
         remediation="Keep HTTPS-only management and restrict source addresses."),
    _fix("Cisco", r"(?i)^\s*ip\s+ssh\s+version\s+1\s*$", "Cryptography",
         "CIS-v8-3.10", "V-006", "management_plane.ssh_version", "1", "", "",
         "SSH version 1 is explicitly selected.",
         "ip ssh version 1", "ip ssh version 2",
         remediation="Move management to SSH version 2 only."),
    _fix("Cisco", r"(?i)^\s*ip\s+ssh\s+version\s+2\s*$", "Cryptography",
         "CIS-v8-3.10", "V-006", "management_plane.ssh_version", "2", "", "",
         "SSH version 2 is explicitly selected.",
         "ip ssh version 2", "ip ssh version 1",
         remediation="Keep SSH version 2 and verify key-based authentication."),
    _fix("Cisco", r"(?i)^\s*transport\s+input\s+telnet\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.telnet_enabled", "true",
         r"(?i)^\s*transport\s+input\s+ssh\s*$", "false",
         "VTY lines accept Telnet.",
         "transport input telnet", "transport input ssh",
         remediation="Restrict VTY transport to SSH."),
    _fix("Cisco", r"(?i)^\s*exec-timeout\s+0\s+0\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.exec_timeout", "0 0", "", "",
         "Exec idle timeout is disabled.",
         "exec-timeout 0 0", "exec-timeout 5 0",
         remediation="Set a non-zero idle timeout on management lines."),
    _fix("Cisco", r"(?i)^\s*aaa\s+new-model\s*$", "Authentication",
         "CIS-v8-1.1.1", "V-013", "authentication.aaa_enabled", "true",
         r"(?i)^\s*no\s+aaa\s+new-model\s*$", "false",
         "AAA authentication model is enabled.",
         "aaa new-model", "hostname edge-01",
         remediation="Keep AAA enabled and verify the default login list."),
    _fix("Cisco", r"(?i)^\s*enable\s+secret\s+\S+\s+\S+", "Authentication",
         "CIS-v8-1.1.1", "V-013", "authentication.has_enable_secret", "true", "", "",
         "An enable secret is configured.",
         "enable secret 5 $1$abc$def", "enable password cisco",
         remediation="Keep the enable secret and remove weak enable passwords."),
    _fix("Cisco", r"(?i)^\s*service\s+password-encryption\s*$", "Authentication",
         "CIS-v8-1.1.1", "V-013", "authentication.password_encryption_enabled", "true",
         r"(?i)^\s*no\s+service\s+password-encryption\s*$", "false",
         "Password encryption service is enabled.",
         "service password-encryption", "hostname edge-01",
         remediation="Keep the service and prefer type-9 or stronger hashing."),
    _fix("Cisco", r"(?i)^\s*ip\s+source-route\s*$", "Management Plane",
         "CIS-v8-4.7", "V-003", "management_plane.source_route_enabled", "true",
         r"(?i)^\s*no\s+ip\s+source-route\s*$", "false",
         "IP source routing is enabled.",
         "ip source-route", "no ip source-route",
         remediation="Disable IP source routing."),
    _fix("Cisco", r"(?i)^\s*logging\s+host\s+\S+", "Logging",
         "CIS-v8-1.5", "V-058", "logging.enabled", "true", "", "",
         "A remote logging host is configured.",
         "logging host 10.10.1.100", "hostname edge-01",
         remediation="Keep remote logging and verify the collector is reachable."),
    _fix("Cisco", r"(?i)^\s*snmp-server\s+community\s+(public|private)\b", "SNMP",
         "CIS-v8-1.4.6", "V-057", "", "", "", "",
         "A default SNMP community string is configured; recognition only.",
         "snmp-server community public RO", "hostname edge-01",
         remediation="Replace default communities and restrict SNMP sources."),

    _fix("Juniper", r"(?i)^\s*set\s+system\s+services\s+telnet\b", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.telnet_enabled", "true",
         r"(?i)^\s*delete\s+system\s+services\s+telnet\b", "false",
         "JunOS Telnet service is enabled.",
         "set system services telnet", "set system services ssh",
         remediation="Deactivate JunOS Telnet and keep SSH."),
    _fix("Juniper", r"(?i)^\s*set\s+system\s+services\s+ssh\s+protocol-version\s+v1\b",
         "Cryptography", "CIS-v8-3.10", "V-006", "management_plane.ssh_version", "1",
         r"(?i)^\s*set\s+system\s+services\s+ssh\s+protocol-version\s+v2\b", "2",
         "JunOS SSH version 1 is explicitly selected.",
         "set system services ssh protocol-version v1",
         "set system services ssh protocol-version v2",
         remediation="Use SSH protocol version 2 only."),
    _fix("Juniper", r"(?i)^\s*set\s+system\s+login\s+idle-timeout\s+0\s*$",
         "Management Plane", "CIS-v8-4.6", "V-071", "management_plane.exec_timeout", "0", "", "",
         "JunOS login idle timeout is disabled.",
         "set system login idle-timeout 0", "set system login idle-timeout 10",
         remediation="Set a non-zero login idle timeout."),
    _fix("Juniper", r"(?i)^\s*set\s+system\s+syslog\s+host\s+\S+", "Logging",
         "CIS-v8-1.5", "V-058", "logging.enabled", "true", "", "",
         "A remote syslog host is configured.",
         "set system syslog host 10.10.1.100", "set system host-name edge-01",
         remediation="Keep remote syslog and verify the collector is reachable."),
    _fix("Juniper", r"(?i)^\s*set\s+snmp\s+community\s+(public|private)\b", "SNMP",
         "CIS-v8-1.4.6", "V-057", "", "", "", "",
         "A default SNMP community is configured; recognition only.",
         "set snmp community public authorization read-only",
         "set system host-name edge-01",
         remediation="Replace default communities and restrict SNMP sources."),

    _fix("FortiOS", r"(?i)^\s*set\s+allowaccess\b[^\n]*\btelnet\b",
         "Management Plane", "CIS-v8-4.6", "V-071", "management_plane.telnet_enabled", "true",
         r"(?i)^\s*unset\s+allowaccess\b", "false",
         "FortiOS interface allows Telnet management.",
         "set allowaccess ping telnet ssh", "set allowaccess ping https ssh",
         remediation="Remove telnet from interface allowaccess."),
    _fix("FortiOS", r"(?i)^\s*set\s+allowaccess\b[^\n]*\bhttp\b",
         "Management Plane", "CIS-v8-4.6", "V-071", "management_plane.http_enabled", "true",
         r"(?i)^\s*unset\s+allowaccess\b", "false",
         "FortiOS interface allows plain HTTP management.",
         "set allowaccess ping http", "set allowaccess ping https ssh",
         remediation="Remove plain http from interface allowaccess; keep https."),
    _fix("FortiOS", r"(?i)^\s*set\s+admintimeout\s+0\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.exec_timeout", "0", "", "",
         "FortiOS admin idle timeout is disabled.",
         "set admintimeout 0", "set admintimeout 5",
         remediation="Set a non-zero administrative idle timeout."),
    _fix("FortiOS", r"(?i)^\s*config\s+system\s+snmp\s+community\b", "SNMP",
         "CIS-v8-1.4.6", "V-057", "", "", "", "",
         "FortiOS SNMP community block is configured; recognition only.",
         "config system snmp community", "config system interface",
         remediation="Review SNMP communities and restrict management sources."),

    _fix("PAN-OS", r"(?i)^\s*disable-telnet\s+no\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.telnet_enabled", "true",
         r"(?i)^\s*disable-telnet\s+yes\s*$", "false",
         "PAN-OS Telnet management is not disabled.",
         "disable-telnet no", "disable-telnet yes",
         remediation="Set disable-telnet to yes."),
    _fix("PAN-OS", r"(?i)^\s*disable-http\s+no\s*$", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.http_enabled", "true",
         r"(?i)^\s*disable-http\s+yes\s*$", "false",
         "PAN-OS plain HTTP management is not disabled.",
         "disable-http no", "disable-http yes",
         remediation="Set disable-http to yes and keep HTTPS."),

    _fix("Generic", r"(?i)^\s*(?:telnet|transport\s+input\s+telnet)\b", "Management Plane",
         "CIS-v8-4.6", "V-071", "management_plane.telnet_enabled", "true", "", "",
         "Telnet management is explicitly enabled.",
         "transport input telnet", "hostname edge-01",
         remediation="Disable Telnet and use an encrypted management protocol."),
    _fix("Generic", r"(?i)^\s*logging\s+(?:host|server)\s+\S+", "Logging",
         "CIS-v8-1.5", "V-058", "logging.enabled", "true", "", "",
         "A remote logging destination is configured.",
         "logging host 10.10.1.100", "hostname edge-01",
         remediation="Keep remote logging and verify the collector is reachable."),
)

VENDOR_ALIASES = {
    "cisco": "Cisco", "ios": "Cisco", "ios-xe": "Cisco", "nx-os": "Cisco",
    "juniper": "Juniper", "junos": "Juniper",
    "fortios": "FortiOS", "fortigate": "FortiOS",
    "pan-os": "PAN-OS", "panos": "PAN-OS", "palo alto": "PAN-OS",
    "sonic": "SONiC", "aws": "AWS", "generic": "Generic",
}


def canonical_vendor(vendor: Any) -> str:
    name = str(vendor or "").strip()
    return VENDOR_ALIASES.get(name.lower(), name or "Generic")


def _compiled_catalog():
    compiled = []
    for entry in SAFE_FIXES:
        try:
            compiled.append((entry, re.compile(entry["pattern"], re.IGNORECASE)))
        except re.error:
            continue
    return compiled


COMPILED_FIXES = _compiled_catalog()


def match_fix(line: str, vendor: Any) -> dict | None:
    """Return the first verified fix for a line, or None when no safe fix exists."""
    if not isinstance(line, str) or not line.strip() or len(line) > 500:
        return None
    if any(c in line for c in ("\n", "\r", "\x00")):
        return None
    text = line.strip()
    name = canonical_vendor(vendor)
    candidates = [e for e in COMPILED_FIXES if e[0]["vendor"] == name]
    if name != "Generic":
        candidates += [e for e in COMPILED_FIXES if e[0]["vendor"] == "Generic"]
    for entry, regex in candidates:
        if regex.search(text):
            return entry
    return None


def proposed_rule(fix: dict, line: str, session: str) -> dict:
    """Build a governed draft payload from a verified fix."""
    payload = {
        "vendor": fix["vendor"],
        "pattern": fix["pattern"],
        "security_category": fix["security_category"],
        "control_mapping": list(fix["control_mapping"]),
        "remediation": fix["remediation"],
        "v_code": fix["v_code"],
        "baseline_field": fix["baseline_field"],
        "value": fix["value"],
        "negated_pattern": fix["negated_pattern"],
        "negated_value": fix["negated_value"],
        "author": AUTO_FIX_AUTHOR,
        "confidence": fix["confidence"],
        "status": "draft",
        "source_line": line,
        "positive_examples": list(fix["positive_examples"]),
        "negative_examples": list(fix["negative_examples"]),
        "priority": 0,
        "origin": AUTO_FIX_ORIGIN,
        "reason": fix["reason"],
        "session": session,
    }
    return payload


def advisory_hint(line: str, vendor: Any, advisories: dict | None,
                  predictor: Callable | None = None) -> dict:
    """Collect advisory-only context for a line that still needs a human.

    Advisory values are never promoted into a rule by this module; they are
    returned so the reviewer starts with the AI signal instead of a blank form.
    """
    hint = {}
    supplied = advisories.get(line) if isinstance(advisories, dict) else None
    if isinstance(supplied, dict):
        for key in ("ml", "nlp"):
            value = supplied.get(key)
            if isinstance(value, dict):
                hint[key] = {
                    k: str(value[k])[:MAX_ADVISORY_LENGTH]
                    for k in ("label", "category", "control", "reasoning", "source")
                    if isinstance(value.get(k), str)
                }
                confidence = value.get("confidence")
                if isinstance(confidence, (int, float)):
                    hint[key]["confidence"] = round(float(confidence), 3)
    if "ml" not in hint and predictor is not None:
        try:
            prediction = predictor(line, str(vendor or ""))
            if isinstance(prediction, dict):
                hint["ml"] = {
                    "label": str(prediction.get("label", ""))[:MAX_ADVISORY_LENGTH],
                    "confidence": round(float(prediction.get("confidence", 0)), 3),
                    "source": str(prediction.get("source", ""))[:MAX_ADVISORY_LENGTH],
                }
        except Exception:
            pass
    return hint
