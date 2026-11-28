#!/usr/bin/env python3
"""Check synthetic regression consistency without publishing product accuracy.

The corpus records rule-contract expectations, not expert labels. This tool
never writes validation/results.json, which is reserved for an independently
reviewed corpus measured by tools/measure_accuracy.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import importlib.util  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("measure_accuracy", ROOT / "tools" / "measure_accuracy.py")
measure_accuracy = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(measure_accuracy)

EXPECTED_LABEL_SOURCE = "rule_regression_fixture_not_expert_review"
EXPECTED_REVIEWER = "synthetic-regression-contract"


def check_corpus(corpus: Path) -> tuple[list[dict], str]:
    payload = corpus.read_bytes()
    records = measure_accuracy.load_records(corpus)
    seen: set[str] = set()
    for record in records:
        case_id = str(record["case_id"])
        if case_id in seen:
            raise ValueError(f"duplicate case_id: {case_id}")
        seen.add(case_id)
        if record.get("label_source") != EXPECTED_LABEL_SOURCE:
            raise ValueError(f"{case_id}: label_source must be {EXPECTED_LABEL_SOURCE}")
        if record.get("reviewer") != EXPECTED_REVIEWER:
            raise ValueError(f"{case_id}: reviewer must be {EXPECTED_REVIEWER}")
        fixture_name = str(record.get("fixture") or "")
        if not fixture_name or Path(fixture_name).name != fixture_name:
            raise ValueError(f"{case_id}: fixture must be a file name in demo/security-test-pack")
        fixture = ROOT / "demo" / "security-test-pack" / fixture_name
        digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
        if record.get("config_sha256") != digest:
            raise ValueError(f"{case_id}: config_sha256 does not match {fixture_name}")
    return records, hashlib.sha256(payload).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("corpus", type=Path, nargs="?",
                        default=ROOT / "validation" / "synthetic-regression-observations.jsonl")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "validation" / "synthetic-regression-metrics.json")
    args = parser.parse_args()

    records, corpus_sha256 = check_corpus(args.corpus)
    result = measure_accuracy.measure(records, corpus_sha256)
    # Rename generic metric fields so a synthetic consistency report cannot be
    # mistaken for the expert-corpus accuracy report produced elsewhere.
    result["exact_verdict_agreement"] = result.pop("exact_verdict_accuracy")
    detection = result.get("fail_detection") or {}
    for old, new in (
        ("precision", "synthetic_precision_agreement"),
        ("recall", "synthetic_recall_agreement"),
        ("false_positive_rate", "synthetic_false_positive_rate"),
        ("false_negative_rate", "synthetic_false_negative_rate"),
    ):
        if old in detection:
            detection[new] = detection.pop(old)
    result["schema"] = "cortex.synthetic-regression-result.v1"
    result["claim_scope"] = "synthetic_regression_consistency_not_accuracy"
    result["label_source"] = EXPECTED_LABEL_SOURCE
    result["expert_reviewed"] = False
    result["notice"] = (
        "These metrics compare the evaluator with its own synthetic rule-contract labels. "
        "They are regression agreement, not product accuracy, precision, recall, certification, "
        "or expert validation. validation/results.json is reserved for an independent corpus."
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
