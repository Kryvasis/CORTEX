# Synthetic regression corpus — read before using the numbers

`validation/synthetic-regression-observations.jsonl` contains **21 synthetic
regression expectations** derived from `demo/security-test-pack/` and
`tests/MultiVendorSemanticFixtureTest.java`.

This is **not**:

- an expert-labelled or independently reviewed corpus;
- a golden benchmark or ground truth;
- a product accuracy, precision, recall or false-positive-rate measurement;
- certification of any kind.

`expected` is the deterministic rule-contract expectation already pinned by the
Java regression suite. `actual` is the matching evaluator outcome for the exact
fixture bytes identified by `config_sha256`. Because the labels and evaluator
contract come from the same source, any 100% result is **tautological**. It
shows regression consistency only.

`reviewer` is the literal marker `synthetic-regression-contract`, not a person.
`label_source` is `rule_regression_fixture_not_expert_review` on every record.

## Correct use

Run the scoped checker:

```bash
.venv/bin/python tools/check_synthetic_regression.py
```

It writes `validation/synthetic-regression-metrics.json` with schema
`cortex.synthetic-regression-result.v1`, `claim_scope`
`synthetic_regression_consistency_not_accuracy`, and `synthetic_`-prefixed
agreement fields. It never writes `validation/results.json`; that path belongs
to an independently reviewed expert corpus described in `validation/README.md`.

## Wrong use

Do not say:

- “Cortex is 100% accurate.”
- “We measured precision and recall on three vendors.”
- “An expert reviewed these findings.”

Say instead:

- “We ship a 21-case synthetic regression corpus across three vendors.”
- “The checker confirms the evaluator still matches its own pinned contract.”
- “Independent expert accuracy remains unmeasured.”
