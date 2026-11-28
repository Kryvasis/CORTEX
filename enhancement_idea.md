# Enhancement Ideas

## oc-01: Externally-anchored transparency log
**Problem:** `bridge/assurance.py` signs Merkle root with local Ed25519 in `.cortex/` — host-admin can forge (`SECURITY-CLAIMS.md:14`).
**Change:** Add Sigstore/Rekor-style append-only anchor; receipt gets `external_anchor:{ledger,tx,proof}`. Anchor only `merkle_root+chain_tip`, never raw configs.
**Touches:** `bridge/assurance.py`, `POST /api/assurance/verify-receipt`, `frontend/src/AssuranceView`.
**Win:** Independently verifiable receipts; fixes local-only trust boundary.

## oc-02: Grammar parsers + contradiction resolver
**Problem:** `src/*BaselineAdapter.java` are regex-based; `SemanticControlEvaluator.java` covers 9 semantic controls, rest `requires_live_evidence`. Last-wins/negation fragile (`demo/security-test-pack/*ambiguous-last-wins.txt`).
**Change:** Tree-sitter/ANTLR grammars for IOS/Junos/FortiOS + explicit `override/negation` graph (`no ...`, `delete`, `set ... disable`). Emit `source_lines:[n], precedence` in `SecurityBaseline.java`.
**Touches:** `src/CiscoBaselineAdapter.java`, `src/JuniperBaselineAdapter.java`, `src/FortiGateBaselineAdapter.java`, `src/SecurityBaseline.java`, `src/SemanticControlEvaluator.java`.
**Win:** Fewer `UNRECOGNIZED`/`manual_review`; higher exact-verdict accuracy in `tools/measure_accuracy.py`.

## oc-03: Config + live evidence fusion scorer
**Problem:** Config path and `Iskabon/` probes + `stat_scripts/V-*.sh` run in parallel with no fusion; config-only forced to `manual_review` (`bridge/tests/test_evidence_accuracy.py`).
**Change:** `TrinetraComplianceScorer.java` v2: `verdict = f(config_fact, live_observation, freshness)` with confidence `0-1` + `fusion_rule`. E.g. V-058 SNMP passes only if config ACL + UDP/161 probe agree.
**Touches:** `src/TrinetraComplianceScorer.java`, `src/TrinetraSession.java`, `Iskabon/src/`, `stat_scripts/`.
**Win:** Kills false-confidence gap; unified verdicts.

## oc-04: Remediation simulation / dry-run diffs
**Problem:** Remediation is static text in `config/compliance_manifest.json`.
**Change:** Vendor-correct fix generator (inverse of `*BaselineAdapter.java`) → unified diff → validate with Batfish/parser sandbox → show `before/after score delta`. No auto-push; human approves.
**Touches:** `src/*BaselineAdapter.java`, `config/compliance_manifest.json`, `frontend/src/ResultsView`, `GET /api/session/<name>/compare`.
**Win:** Reporter → fix-loop; 60s demo: insecure → diff → re-upload → green.

## oc-05: Fleet drift + posture query engine
**Problem:** `GET /api/session/<name>/compare` is per-device before/after only; sessions are flat files.
**Change:** DuckDB/Postgres time-series of `normalized_results` + query `vendor:cisco AND control:V-071=fail AND drift>7d`. Fleet view in Overview; makes `tools/benchmark_bulk_ingest.py` a real capacity claim.
**Touches:** `bridge/app.py`, `src/TrinetraSession.java`, `frontend/src/OverviewView`.
**Win:** Large-fleet readiness; SIH extension story.

## oc-06: Continuous drift detection — uploaded vs live
**Problem:** Uploads are one-shot; no scheduled fingerprinting against live devices to catch posture drift.
**Change:** Schedule live fingerprint (SSH/URL thin fetch) per device, diff against last uploaded snapshot, auto-ingest deltas with new `finding_class=drift`. New `GET /api/session/<name>/drift` stream.
**Touches:** `bridge/live_fetcher.py`, `src/TrinetraConfigIngestor.java`, `bridge/app.py`, `frontend/src/SessionDevicesView.jsx`.
**Win:** Turns one-shot audit into living posture monitor; strongest operational story.

## oc-07: Configuration blast-radius graph
**Problem:** Findings are isolated per V-code/line; no view of how one risky line exposes sensitive subnets.
**Change:** Build dependency graph from ACLs + interfaces + routing inside configs; each finding gets `exposed_via:[path]` to sensitive segments. Render in Results as expandable path.
**Touches:** `src/SecurityBaseline.java`, `src/SemanticControlEvaluator.java`, `bridge/app.py`, `frontend/src/ResultsView.jsx`.
**Win:** Judges see impact, not just checklist items.

## oc-08: Differential compliance engine (incremental assessment)
**Problem:** Every upload re-scores the full file; no fast semantic delta or "what introduced this failure" view.
**Change:** Compute semantic diff between two versions of same device file; score only changed subtrees. Add `GET /api/session/<name>/diff/<device_id>?before=<id>&after=<id>` with per-line delta.
**Touches:** `src/TrinetraConfigIngestor.java`, `src/TrinetraConfigObservations.java`, `bridge/app.py`, `frontend/src/ResultsView.jsx`.
**Win:** CI on network-as-code repos; minute-scale review with provenance.

## oc-09: Vendor-aware semantic verifier (beyond regex)
**Problem:** Baseline adapters are regex-fragile on vendor-specific hierarchy/negation; other vendors unsupported by observation layer (`ENGINEERING-AUDIT-2026-09-04.md:86`).
**Change:** Extend `oc-02` with per-vendor section-aware parser (Cisco IOS/JUNOS/FortiOS) handling `no ...`, `delete`, and context scoping; emit structured `source_lines` with precedence.
**Touches:** `src/*BaselineAdapter.java`, `src/SecurityBaseline.java`, `src/SemanticControlEvaluator.java`.
**Win:** Fewer false positives; defensible accuracy claim across 3+ vendors.

## oc-10: Device-identity attestation (hardware binding)
**Problem:** Reports prove which file was uploaded, not which physical hardware produced the config.
**Change:** At live collection, bind `config_sha256` to `SSH host-key fingerprint + optional TPM quote`; persist in `device_ingestion` and include in PDF + receipt. Verify via `GET /api/session/<name>/attestation/<device_id>`.
**Touches:** `bridge/live_fetcher.py`, `src/TrinetraSession.java`, `bridge/assurance.py`, `src/TrinetraAuditReportBuilder.java`.
**Win:** End-to-end provenance: file → device → hardware identity.

## oc-11: Redaction & DLP gate for secrets
**Problem:** Uploaded configs may contain `enable secret`, SNMP communities, API keys that leak into exports/PDFs/receipts.
**Change:** Operator-tagged secret fields stay visible in private view but are replaced with `[REDACTED:<type>]` in exports/PDFs/receipts; watermark `contains redacted fields`. Add `redaction_policy` to session.
**Touches:** `bridge/app.py` (export paths), `src/TrinetraAuditReportBuilder.java` (PDF), `bridge/assurance.py`, `frontend/src/ResultsView.jsx`.
**Win:** Solves secret-leak risk flagged in security review; enterprise prerequisite.

## oc-12: Natural-language auditor (query over baseline)
**Problem:** Operators must browse tables/filters; no expressive "show me X" over posture.
**Change:** LLM writes structured query over `SecurityBaseline` (not freeform answer); deterministic engine executes and returns rows. New `POST /api/session/<name>/query { "q": "..." }`.
**Touches:** `bridge/app.py`, `src/SecurityBaseline.java`, `src/NlpBridge.java` or new `src/QueryEngine.java`, `frontend/src/ResultsView.jsx`.
**Win:** Usability unlock; LLM cannot hallucinate verdicts (engine-gated).

## oc-13: Live topology map from configs
**Problem:** No visual of switches/routers/firewalls + links; findings lack spatial context.
**Change:** Infer topology from hostnames, CDP/LLDP, and IP subnets across all uploaded configs in a session; render interactive graph (D3/Canvas) with nodes colored by posture score.
**Touches:** `src/TrinetraConfigIngestor.java` (topology inference), `bridge/app.py` (`GET /api/session/<name>/topology`), `frontend/src/pages/OverviewView.jsx` or new `TopologyView.jsx`.
**Win:** Strongest demo visual; fleet story in one screen.

## oc-14: Fleet rollup & SLA hierarchy (org → site → rack → device)
**Problem:** Sessions are flat; no org/site/rack rollup, decay, or "stale" warnings for large fleets.
**Change:** Optional hierarchy metadata on session/device; rollup posture %, `time_since_last_scan` decay, staleness badges. Bulk 50-config upload becomes fleet management story.
**Touches:** `src/TrinetraSession.java`, `bridge/app.py`, `frontend/src/OverviewView.jsx`, `frontend/src/DashboardView.jsx`.
**Win:** Enterprise fleet readiness; scales narrative beyond single-device demo.

## oc-15: Config-as-code CI gate
**Problem:** Tool is post-hoc assessment only; no prevention in network-as-code workflows.
**Change:** `cortex scan --fail-on V-003,V-013` CLI/CI check (GitHub Actions / GitLab CI) that blocks PR when diff introduces `confirmed risk`. Reuses `oc-08` diff engine.
**Touches:** `trinetra` wrapper, `tools/cortex-scan.js` or `tools/cortex-ci.py`, `.github/workflows/`, `src/TrinetraConfigIngestor.java`.
**Win:** Shifts from auditor → prevention; highly demonstrable.

## oc-16: Role-aware workspaces (least privilege)
**Problem:** Local single-user mode; no uploader/reviewer/auditor separation, no signed approvals beyond training rule two-person check.
**Change:** Roles with capability scoping + signed approval trail for rule activation and report anchoring. Extend existing two-person training flow to cover anchoring/export.
**Touches:** `bridge/app.py` (auth/route guards), `src/TrinetraSession.java`, `config/vendor_training_map.json`, `frontend/src/TrainingView.jsx`, `frontend/src/AssuranceView.jsx`.
**Win:** Enterprise governance; prebuilds multi-user story.

## oc-17: Vendor pack marketplace (versioned signed bundles)
**Problem:** Vendor breadth requires code change; no distributable pack model.
**Change:** Versioned signed `vendor_training_map` + probe bundles (e.g. "Cisco IOS-XE 17.x Pack v3") installable from local registry. `POST /api/vendor/packs/install`.
**Touches:** `config/vendor_training_map.json`, `stat_scripts/`, `src/VendorConnectorRegistry.java`, `bridge/app.py`, `frontend/src/TrainingView.jsx`.
**Win:** Vendor coverage becomes distribution, not code.

## oc-18: Evidence retention & lifecycle policy
**Problem:** No retention/purge/legal-hold; `Device remove` hides but never destroys; secrets linger (`ENGINEERING-AUDIT:102`).
**Change:** Policy engine (auto-archive cold sessions, scheduled purge with signed destruction receipt, legal-hold flag). `POST /api/session/<name>/retention`.
**Touches:** `src/TrinetraSession.java`, `bridge/app.py`, `bridge/assurance.py`, `frontend/src/DashboardView.jsx`.
**Win:** Prerequisite for any enterprise/public-sector deployment.

## oc-19: Offline air-gapped bundle (export & verify)
**Problem:** Auditor verification requires live server; no offline/air-gapped story for classified environments.
**Change:** `cortex export --bundle session.tar.cortex` (configs + findings + receipts + verification key); `cortex verify bundle.tar.cortex` works with zero network.
**Touches:** `trinetra` wrapper, `src/TrinetraAuditReportBuilder.java`, `bridge/assurance.py`, `src/TrinetraSession.java`.
**Win:** Answers "how does auditor verify without your server?" — strong SIH differentiator.

## oc-20: Cross-session intelligence — portfolio anti-patterns
**Problem:** Sessions are siloed; no view of org-wide recurring failures (e.g. 3 sites share same SNMP `public`).
**Change:** Correlate `unrecognized_lines` and recurring `failed` V-codes across sessions; surface portfolio-level anti-patterns as first-class findings.
**Touches:** `src/TrinetraSession.java`, `bridge/app.py` (`GET /api/portfolio/insights`), `frontend/src/OverviewView.jsx` or new `PortfolioView.jsx`.
**Win:** Turns audit tool into organizational learning system.

## oc-21: Measured accuracy leaderboard (auditable scoreboard)
**Problem:** No published accuracy; `validation/` harness exists but `tools/measure_accuracy.py` has no golden corpus.
**Change:** Curate multi-vendor golden corpus (incl. adversarial/contradictory cases) → run harness → publish per-vendor precision/recall inside Assurance. No invented numbers.
**Touches:** `tools/measure_accuracy.py`, `validation/`, `bridge/assurance.py` (capabilities endpoint), `frontend/src/AssuranceView.jsx`.
**Win:** Converts "we claim X%" liability into credible auditable scoreboard.

## oc-22: Autonomous hardening loop (safe-by-default)
**Problem:** Remediation is static text; no way to preview fix impact without touching a device.
**Change:** `oc-04` diff → vendor grammar validate → in-memory re-score → predicted posture delta. No device touch until operator applies.
**Touches:** `src/*BaselineAdapter.java`, `src/TrinetraComplianceScorer.java`, `src/TrinetraConfigIngestor.java`, `frontend/src/ResultsView.jsx`.
**Win:** Earns defensible "time saved" claim; reporter → fix-loop.

## oc-23: Change-request diff (minimal patch against original file)
**Problem:** `remediation_steps[]` are generic CLI snippets, not file-relative diffs; operator must manually locate edit site.
**Change:** For each finding, generate minimal unified diff / `git apply` patch against the original uploaded file using section-aware placement.
**Touches:** `config/compliance_manifest.json`, `src/*BaselineAdapter.java`, `src/TrinetraSession.java`, `bridge/app.py`, `frontend/src/ResultsView.jsx`.
**Win:** Review a diff, not instructions — operator-grade workflow.

## oc-24: External anchoring — public L2 transaction (demoable TX hash)
**Problem:** Receipt is local Ed25519 only; "why blockchain?" has no verifiable answer (`ENGINEERING-AUDIT:108`).
**Change:** On explicit `Export & Anchor`, anchor `merkle_root+chain_tip+timestamp` (never content) to public L2 (Polygon/Arbitrum) and return `tx_hash`. Verifier link outs to explorer.
**Touches:** `bridge/assurance.py`, `bridge/app.py` (`POST /api/assurance/anchor`), `frontend/src/AssuranceView.jsx`.
**Win:** Independently verifiable TX hash; satisfies blockchain prompt honestly.

## oc-25: Remediation simulation — predicted score preview (in-memory)
**Problem:** No way to see "if I fix X, score becomes Y" without re-uploading.
**Change:** Simulate applying `oc-04`/`oc-23` patches in-memory, re-evaluate affected V-codes via `SemanticControlEvaluator`, show predicted per-framework score delta.
**Touches:** `src/SemanticControlEvaluator.java`, `src/TrinetraComplianceScorer.java`, `bridge/app.py`, `frontend/src/ResultsView.jsx`.
**Win:** Interactive fix planning; no re-upload loop needed for triage.
