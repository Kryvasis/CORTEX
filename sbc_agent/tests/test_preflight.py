"""One fixture per PF rule; all output must be redacted and advisory."""

from __future__ import annotations

import json

from sbc_agent.preflight import analyze_bytes, classify
from sbc_agent.util import sha256_bytes

_SECRET = "MyCleartextSecret-1234"


def _rules(analysis):
    return {flag["rule_id"] for flag in analysis["flags"]}


def _assert_redacted(analysis, *secrets):
    payload = json.dumps(analysis)
    for secret in secrets:
        assert secret not in payload
    assert "verdict" not in analysis
    assert "score" not in analysis
    assert all(set(flag) == {"rule_id", "severity", "confidence", "line_hint", "token_class", "v_code_hint"}
               for flag in analysis["flags"])


def test_pf001_binary_html_and_undecodable_are_blocked():
    html = analyze_bytes("page.cfg", b"<!doctype html><html><body>x</body></html>")
    binary = analyze_bytes("blob.cfg", b"\x00\x01\x02\x03binary")
    undecodable = analyze_bytes("bad.cfg", b"\xff\xfe\x80")
    for analysis in (html, binary, undecodable):
        assert "PF-001" in _rules(analysis)
        assert analysis["classification"] == "blocked"
        _assert_redacted(analysis)


def test_pf002_file_and_scan_caps_are_blocked():
    oversize = analyze_bytes("large.cfg", b"hostname router\n" + b"x" * 20, size_bytes=1024 * 1024 + 1)
    scan_cap = analyze_bytes("router.cfg", b"hostname router\n", scan_total_files=51)
    assert "PF-002" in _rules(oversize)
    assert "PF-002" in _rules(scan_cap)
    assert oversize["classification"] == "blocked"
    assert scan_cap["classification"] == "blocked"
    _assert_redacted(oversize)
    _assert_redacted(scan_cap)


def test_pf003_cleartext_credential_is_flagged_and_redacted():
    config = f"hostname router\nenable secret strong-value\naaa new-model\nusername admin password 0 {_SECRET}\n".encode()
    analysis = analyze_bytes("router.cfg", config)
    assert "PF-003" in _rules(analysis)
    assert analysis["classification"] == "flagged"
    assert any(flag["token_class"] in {"PASSWORD_VALUE", "USERNAME_PASSWORD"} for flag in analysis["flags"])
    assert any(flag["line_hint"] == 4 for flag in analysis["flags"])
    _assert_redacted(analysis, _SECRET)


def test_pf004_weak_protocol_is_flagged():
    config = b"hostname router\nenable secret strong-value\nip ssh version 1\nsslv3\n"
    analysis = analyze_bytes("router.cfg", config)
    assert "PF-004" in _rules(analysis)
    assert "PF-005" in _rules(analysis)
    assert analysis["classification"] == "flagged"
    _assert_redacted(analysis)


def test_pf005_management_exposure_is_flagged():
    config = b"hostname router\nenable secret strong-value\nip http server\n"
    analysis = analyze_bytes("router.cfg", config)
    assert "PF-005" in _rules(analysis)
    assert analysis["classification"] == "flagged"
    _assert_redacted(analysis)


def test_pf006_missing_governance_is_review():
    config = b"hostname router\nenable secret strong-value\ninterface Gi0/0\n"
    analysis = analyze_bytes("router.cfg", config)
    assert "PF-006" in _rules(analysis)
    assert "PF-007" not in _rules(analysis)
    assert analysis["classification"] == "review"
    _assert_redacted(analysis)


def test_pf007_reversible_or_absent_enable_secret_is_flagged():
    reversible = analyze_bytes("router.cfg", b"hostname router\nenable password 7 05080F1C2243\n")
    absent = analyze_bytes("router.cfg", b"hostname router\ninterface Gi0/0\n")
    assert "PF-007" in _rules(reversible)
    assert "PF-007" in _rules(absent)
    assert reversible["classification"] == "flagged"
    _assert_redacted(reversible)
    _assert_redacted(absent)


def test_pf008_structural_anomaly_is_review():
    config = (b"hostname router\nenable secret strong-value\naaa new-model\nlogging 10.0.0.1\n"
              b"ntp server 10.0.0.1\nservice timestamps log datetime\nconfig terminal\ninterface Gi0/0\n")
    analysis = analyze_bytes("router.cfg", config)
    assert "PF-008" in _rules(analysis)
    assert analysis["classification"] == "review"
    _assert_redacted(analysis)


def test_pf009_filename_vendor_mismatch_is_review():
    config = (b"hostname router\nenable secret strong-value\naaa new-model\nlogging 10.0.0.1\n"
              b"ntp server 10.0.0.1\nservice timestamps log datetime\n")
    analysis = analyze_bytes("juniper-router.cfg", config)
    assert analysis["vendor_hint"] == "cisco"
    assert "PF-009" in _rules(analysis)
    assert analysis["classification"] == "review"
    _assert_redacted(analysis)


def test_pf010_duplicate_hash_is_review_and_never_a_verdict():
    config = (b"hostname router\nenable secret strong-value\naaa new-model\nlogging 10.0.0.1\n"
              b"ntp server 10.0.0.1\nservice timestamps log datetime\n")
    analysis = analyze_bytes("router.cfg", config, known_hashes={sha256_bytes(config)})
    assert "PF-010" in _rules(analysis)
    assert analysis["classification"] == "review"
    _assert_redacted(analysis)


def test_classification_priority_is_blocked_then_flagged_then_review():
    assert classify([{"rule_id": "PF-001", "severity": "info"}]) == "blocked"
    assert classify([{"rule_id": "PF-003", "severity": "high"}]) == "flagged"
    assert classify([{"rule_id": "PF-006", "severity": "medium"}]) == "review"
    assert classify([]) == "clean"
