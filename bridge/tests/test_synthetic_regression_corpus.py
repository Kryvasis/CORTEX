"""Tests for the explicitly synthetic regression benchmark."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "check_synthetic_regression", ROOT / "tools" / "check_synthetic_regression.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

CORPUS = ROOT / "validation" / "synthetic-regression-observations.jsonl"
NOTICE = ROOT / "validation" / "SYNTHETIC-REGRESSION-NOTICE.md"

# Mirrors tests/MultiVendorSemanticFixtureTest.java exactly.
EXPECTED = {
    ("cisco-hardened-excerpt.txt", "Cisco", "V-006"): "pass",
    ("cisco-hardened-excerpt.txt", "Cisco", "V-071"): "pass",
    ("cisco-insecure.txt", "Cisco", "V-006"): "fail",
    ("cisco-insecure.txt", "Cisco", "V-057"): "fail",
    ("cisco-incomplete.txt", "Cisco", "V-058"): "manual_review",
    ("cisco-ambiguous-last-wins.txt", "Cisco", "V-006"): "pass",
    ("cisco-ambiguous-last-wins.txt", "Cisco", "V-104"): "pass",
    ("juniper-hardened-excerpt.txt", "Juniper", "V-003"): "pass",
    ("juniper-hardened-excerpt.txt", "Juniper", "V-071"): "pass",
    ("juniper-insecure.txt", "Juniper", "V-006"): "fail",
    ("juniper-insecure.txt", "Juniper", "V-057"): "fail",
    ("juniper-incomplete.txt", "Juniper", "V-058"): "manual_review",
    ("juniper-ambiguous-last-wins.txt", "Juniper", "V-003"): "pass",
    ("juniper-ambiguous-last-wins.txt", "Juniper", "V-006"): "pass",
    ("fortios-hardened-excerpt.txt", "FortiOS", "V-003"): "pass",
    ("fortios-hardened-excerpt.txt", "FortiOS", "V-071"): "pass",
    ("fortios-insecure.txt", "FortiOS", "V-003"): "fail",
    ("fortios-insecure.txt", "FortiOS", "V-057"): "fail",
    ("fortios-incomplete.txt", "FortiOS", "V-058"): "manual_review",
    ("fortios-ambiguous-last-wins.txt", "FortiOS", "V-003"): "pass",
    ("fortios-ambiguous-last-wins.txt", "FortiOS", "V-071"): "pass",
}


def test_synthetic_corpus_is_bounded_and_pinned():
    records, _ = checker.check_corpus(CORPUS)
    assert len(records) == 21
    assert sorted({record["vendor"] for record in records}) == ["Cisco", "FortiOS", "Juniper"]
    assert len({record["case_id"] for record in records}) == 21
    assert len({record["control_id"] for record in records}) == 6
    assert all(record["label_source"] == checker.EXPECTED_LABEL_SOURCE for record in records)
    assert all(record["reviewer"] == checker.EXPECTED_REVIEWER for record in records)
    actual = {
        (record["fixture"], record["vendor"], record["control_id"]): record["expected"]
        for record in records
    }
    assert actual == EXPECTED
    assert all(record["expected"] == record["actual"] for record in records)


def test_synthetic_corpus_records_exact_fixture_bytes():
    records, _ = checker.check_corpus(CORPUS)
    for record in records:
        fixture = ROOT / "demo" / "security-test-pack" / record["fixture"]
        assert record["config_sha256"] == hashlib.sha256(fixture.read_bytes()).hexdigest()


def test_synthetic_checker_never_publishes_expert_accuracy(tmp_path: Path):
    output = tmp_path / "synthetic-metrics.json"
    result_path = tmp_path / "results.json"

    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_synthetic_regression.py"),
         str(CORPUS), "--output", str(output)],
        capture_output=True, text=True, check=True,
    )
    assert completed.returncode == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["schema"] == "cortex.synthetic-regression-result.v1"
    assert payload["claim_scope"] == "synthetic_regression_consistency_not_accuracy"
    assert payload["expert_reviewed"] is False
    assert payload["exact_verdict_agreement"] == 1.0
    assert "accuracy" not in payload
    assert "precision" not in payload["fail_detection"]
    assert "synthetic_precision_agreement" in payload["fail_detection"]
    assert "not product accuracy" in payload["notice"]
    assert not result_path.exists()

    from bridge import assurance
    report = assurance.capability_report(str(ROOT))
    assert report["accuracy"]["status"] == "not_independently_measured"
    assert report["accuracy"]["precision"] is None


def test_synthetic_notice_states_the_honesty_boundary():
    notice = NOTICE.read_text(encoding="utf-8").lower()
    for phrase in ("an expert-labelled", "a golden benchmark", "tautological",
                   "do not say", "independent expert accuracy remains unmeasured"):
        assert phrase in notice
