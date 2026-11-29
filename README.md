# Cortex

Cortex is a human-governed, multi-vendor network configuration assurance prototype built for SIH problem statement 26155. It collects configuration evidence, preserves vendor and device context, runs deterministic mapped checks, explains findings, and exports assessment reports without converting missing evidence into false confidence.

For a judge in one sentence:

> Cortex turns authorized network configuration evidence into explainable, reviewable findings and locally signed, tamper-evident assessment receipts—with every validation and trust boundary visible.

## Quick start

Prerequisites on Ubuntu or WSL:

- Python 3.10 or newer, including venv support
- JDK 17 or newer
- Node.js 20 or newer with npm installed inside WSL (Windows npm inherited through `/mnt/c` is not compatible with this launcher)
- A C++20 compiler for the optional native probe suite

Start the complete application with one command:

```bash
cd /path/to/Cortex
make start
```

The launcher creates the Python virtual environment when needed, installs changed dependencies, compiles the Java engine, builds the React application, and binds the workspace and API on all interfaces so a LAN RFID device can reach it. Open it locally at [http://127.0.0.1:5000](http://127.0.0.1:5000) or from a device at `http://<laptop-ip>:5000`. `make start` forces plain HTTP for the lab firmware; use `make start-https` for TLS. Only `/api/rfid/scan` and `/api/rfid/status` accept LAN API calls. Press Ctrl+C to stop it.

If port 5000 is already occupied:

```bash
TRINETRA_BRIDGE_PORT=5001 make start
```

`TRINETRA_*` and Java classes beginning with `Trinetra` are legacy internal compatibility identifiers. The product and user interface are Cortex.

## Product workflow

1. Create or reuse an assessment session.
2. Upload one or many sanitized configuration files, or collect from an explicitly authorized target.
3. Detect vendor and OS metadata, normalize supported evidence, and preserve source provenance.
4. Evaluate deterministic checks and keep `pass`, `fail`, `manual_review`, `not_tested`, and `error` distinct.
5. Review explainable findings, framework mappings, evidence gaps, severity, remediation guidance, and per-finding blast paths (`exposed_via`).
6. Generate file-relative remediation diffs and predicted score previews from stored evidence — review a patch, never auto-apply — then re-upload the corrected file to record a new assessment.
7. Propose recognition rules for unknown syntax. Drafts remain inert until a different reviewer approves them.
8. Compare successive device observations, inspect subnet topology, export reports, and generate a signed integrity receipt after chain verification.
9. Open Assurance to inspect executable coverage, vendor depth, accuracy status, and trust boundaries.

## Evidence views

**Training** shows Config X-ray and Fog of war below the unrecognized lines, **Results** shows the Time machine below its findings, and **Topology** shows Defuse (predicted fixes), Attack replay and Network city below the network graph. **Systems** combines session devices with local diagnostics. None of the views writes evidence or creates a verdict. Defuse is a Java prediction and exposure paths are config-inferred. X-ray and Defuse redact credential-like values by pattern before display; unusual secret syntax may not match, so use sanitized inputs for presentations.

`Ctrl+K` opens the command palette, configuration files can be dropped anywhere in the workspace (nothing is scanned until you confirm), and **Judge autopilot** on Overview walks the demo in seven steps.

## Advisory LLM and detailed reports

Audit PDFs end with a **Detailed Findings Report**: per-device results, each confirmed risk with its source lines, mapped controls, remediation and verification steps, and the unresolved checks. Java renders every fact; the LLM only writes explanation, impact, remediation and verification prose, labelled AI-written and unverified. Without a reachable LLM the same report uses built-in guidance.

LLM requests go over HTTPS directly to Gemini (`gemini-3.1-flash-lite`), then OpenRouter, with no CLI or tool access. Configuration text is redacted by pattern before sending; device IDs, IP addresses and other configuration detail can still be sent, and unusual secret syntax may not match. Set `TRINETRA_LLM=off` to disable all LLM requests.

The **Cortex Guide** drawer is currently hidden in the UI (`SHOW_GUIDE` in `frontend/src/App.jsx`). When shown, it answers with the same Gemini model when a key is configured: it sends the redacted question, the sanitized digest, device names and latest recorded verdicts, gives the model no tools, and keeps the conversation in memory only. Set `CORTEX_GUIDE_PROVIDER=opencode` to use the local OpenCode agent instead (also used when no Gemini key is available or `TRINETRA_LLM=off`).

### RFID-triggered hardcoded input

The **RFID gate** accepts a UID and its device-derived SHA-256 hash over HTTP or HTTPS. The SQLite database stores the fixed UID with a `NULL` hash; the first tap binds the hash, later taps must match, and every attempt returns `auth=1` or `auth=0`. On `auth=1` CORTEX writes a trigger flag and assesses every eligible file in the hardcoded `<root>/test` directory into the `rfid-scan` session. A hardcoded `UID1` in `bridge/rfid_store.py` seeds the first card with a NULL hash; add more UIDs step by step with `python -m bridge.rfid provision <uid>`. This is a local flow control for a single-user tool, not user identity or multi-user authentication. Full schema, HTTP/HTTPS setup, API, CLI and device client details: [docs/RFID-GATE.md](docs/RFID-GATE.md). For a bare microcontroller, use the [ESP32-S3 sketch](firmware/esp32_s3_rfid_tap/README.md) — it sends the same JSON without SSH or Python on the device. If the bridge runs in WSL2, use the Windows Wi‑Fi IP and the port-forwarding steps in that firmware README.

## Optional Debian SDK workflow

Set `TRINETRA_SBC_ENABLED=true` only for a loopback deployment with an enrolled Debian SDK device and host relay. With the flag unset or false, `make start` and every existing route behave exactly as before.

The SDK is an input method inside **Upload & collect**, not a separate page. Choose **Debian SDK**, enter an allowlisted local source path (or a GitHub repository URL and optional subdirectory) with a session name, then press **Fetch & scan**. That click grants one expiring consent; the SDK walks only the authorized scope, emits a redacted candidate manifest with `PF-001`–`PF-010` hints, and transfers only non-blocked configurations. No configuration file is uploaded or pasted in the browser: the host relay dials the SDK over pinned client-certificate mTLS, stages the selected bytes in a `0600` inbox, and calls Flask `/api/sbc/*` from `127.0.0.1`. SDK code never calls `/api/*` directly.

Every selected file enters the unchanged `TrinetraBridgeHelper ingest-config` path with provenance `sbc_device`. Java remains authoritative for verdicts and scores. The derived evidence graph is a read-only view with `X-Cortex-Graph-Sha256`, and the receipt still commits only to recorded Java chain hashes. Cortex Guide is a deny-all, read-only OpenCode agent that explains a sanitized digest and cannot change evidence, consent, selection or scores.

There is no separate SBC device route. The browser sends only a session name and source coordinates; it never receives, holds or uploads SDK configuration bytes, and it cannot pair, revoke or change a verdict.

Optional private GitHub access uses `CORTEX_SBC_GITHUB_TOKEN` or `SBC_GITHUB_TOKEN` in the relay/SBC environment only. Request fields named `token`, `credential`, `password` or `secret` are rejected. Clones are shallow and commit-pinned with hooks, submodules, redirects, extra protocols and credential helpers disabled.

Cortex Guide auto-discovers the loopback OpenCode background service from `opencode service status`, or uses an explicit loopback-only `CORTEX_OPENCODE_URL` override (default fallback `http://127.0.0.1:4096`). It authenticates with a server-side `CORTEX_OPENCODE_TOKEN` (Bearer) or, by default, the local service password from `CORTEX_OPENCODE_PASSWORD`, `OPENCODE_PASSWORD` or `~/.config/opencode/service.json` (respecting `XDG_CONFIG_HOME`). Every call has a 30-second timeout and stays on loopback; no token or password is sent to the browser. If OpenCode is unavailable, chat fails closed with `503` while assessment, graph and receipt functions remain available. See [docs/SBC-DEVICE-INTEGRATION.md](docs/SBC-DEVICE-INTEGRATION.md) for the full contract.

## Architecture

```text
React/Vite workspace
        │ HTTPS/JSON in production
        ▼
Flask validation and orchestration bridge
        │ bounded subprocess calls
        ▼
Java evidence, session, parser, scoring and report engine
        │
        ├── vendor adapters and governed rule map
        ├── remediation planner (file-relative diffs, in-memory predicted rescore)
        ├── topology builder (exact subnets, CDP/LLDP edges, blast paths)
        ├── append-linked assessment evidence
        └── optional native network probes
```

The repository intentionally preserves one authoritative ingestion and scoring path. File upload and authorized collection converge before evaluation. The LLM narrative and lightweight TF-IDF/KNN suggestion path are advisory; neither can create deterministic compliance scores.

Key locations:

| Area | Location |
| --- | --- |
| React workspace | `frontend/src/` |
| Flask API | `bridge/app.py` |
| Fetch security boundary | `bridge/live_fetcher.py` |
| Java engine | `src/` |
| Vendor adapters | `src/*BaselineAdapter.java` and `src/VendorConnectorRegistry.java` |
| Compliance mappings | `config/compliance_manifest.json` |
| Governed recognition rules | `config/vendor_training_map.json` |
| Live probe scripts | `stat_scripts/` |
| Optional Debian SDK agent | `sbc_agent/` |
| SBC relay, protocol and loopback API | `bridge/sbc_relay.py`, `bridge/sbc_protocol.py`, `bridge/sbc_api.py` |
| Derived evidence graph | `bridge/evidence_graph.py` |
| Advisory chat proxy and agent | `bridge/assistant_api.py`, `.opencode/agents/cortex-guide.md` |
| Debian SDK source in Upload & collect | `frontend/src/pages/UploadView.jsx` |
| Guide drawer | `frontend/src/components/GuideChat.jsx` |
| Accuracy contract | `validation/README.md` |
| Trust model | `SECURITY-CLAIMS.md` |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete component, data-flow,
governance, integrity and CI diagram.

For presentations, use the simplified one-page
[Cortex architecture PDF](docs/cortex-simple-architecture.pdf).

## Security and trust boundaries

Cortex uses a per-session hash chain to detect changed recorded evidence. After the Java verifier confirms that chain is intact, Cortex can create an Ed25519-signed receipt containing a Merkle root, assessment identifier, count, chain tip, public key, and timestamp.

This proves integrity only inside the stated local assessor trust boundary. It is not an independently operated blockchain transaction. A privileged host administrator can control local files and keys. Cortex therefore does not use the words “immutable,” “blockchain verified,” or “tamper-proof” for the current implementation.

`tools/verify_receipt.py` is a detached CLI verifier: it checks schema, Ed25519 signature, strict base64 key encoding, an optional pinned public key, and — when given the brain-state file — Merkle root, entry count, chain tip and Java-style hash-chain parity. It emits machine-readable JSON and distinct exit codes. Optional pinning improves trust in the assessor key; it is still not a ledger anchor.

The application also:

- rejects unsafe session/device identifiers and common command-injection characters;
- bounds request bodies and fetched configuration sizes;
- rejects unknown SSH host keys;
- blocks private-address URL collection by default and validates redirects;
- keeps request-scoped credentials out of stored sessions and reports;
- redacts credential-like evidence before serialization;
- omits filesystem paths and executable locations from the health response;
- stores signing material under `.cortex/`, outside version control;
- persists a canonical hash-addressed snapshot for each PDF export, exposes its ID and SHA-256 in the PDF and response headers, and keeps helper errors out of API responses;
- returns a retryable `429` when a Java/network-heavy bridge operation is already running in the same process.

Before shared or public deployment, add full authenticated identity, RBAC, tenant isolation, encrypted evidence storage, managed signing keys, distributed rate limiting, hard job isolation, retention/erasure controls, backups, and an independently operated anchor if the use case requires one. See [SECURITY-CLAIMS.md](SECURITY-CLAIMS.md).

## Capability and accuracy disclosure

The Assurance page derives separate counts for manifest controls, probe scripts, executable verdict implementations, manual-only scripts, and unsupported controls. Vendor detection is never presented as equivalent security depth, and all current vendor rows remain “not production validated.”

Repository regression tests prove repeatable software behavior. They do not prove cybersecurity accuracy. Cortex ships no invented precision or recall percentage.

For an expert-reviewed corpus, follow [validation/README.md](validation/README.md) and run:

```bash
python3 tools/measure_accuracy.py /path/to/reviewed-observations.jsonl
```

The tool refuses fewer than 20 observations and single-vendor datasets. Its output is scoped to the corpus SHA-256 and reports exact-verdict accuracy, precision, recall, false-positive rate, and false-negative rate. A judging claim should use a much larger independently labelled corpus covering at least three vendors, multiple OS versions, contradictory and negated commands, partial evidence, unsupported syntax, and secret-bearing lines.

A separate 21-case synthetic regression corpus is included at `validation/synthetic-regression-observations.jsonl`. Run `python3 tools/check_synthetic_regression.py` for a fixture-hash-checked consistency report. It writes `cortex.synthetic-regression-result.v1`, never `validation/results.json`, and is explicitly described in [SYNTHETIC-REGRESSION-NOTICE.md](validation/SYNTHETIC-REGRESSION-NOTICE.md). It does not measure security accuracy.

## Governed training lifecycle

The Training page creates `draft` rules (it does not activate them; activation uses `POST /api/training-rules/<rule_id>/review`) with an author, source reference, confidence, normalized baseline field, control ID, context/OS constraints, positive and negative regression examples, priority, timestamp, version, and history. Drafts are ignored by the Java parser and ML retraining. Activation requires a different reviewer and passing regression examples; self-approval is rejected. Review updates are written atomically and active rules remain backward-compatible with legacy entries.

A deployment may set `TRINETRA_REVIEWER_TOKENS_FILE` to a 0600 JSON file mapping reviewer names to opaque tokens and send `X-Cortex-Reviewer` / `X-Cortex-Reviewer-Token` on activation. The bridge verifies the token with `hmac.compare_digest`, uses the authenticated name for self-approval checks and history, and never stores the token. Without that file the documented local body-only flow remains unchanged. This is proof-of-possession for one workflow, not a user directory, SSO or RBAC.

This is a governance baseline, not a complete production control plane. Production activation should additionally sign approved rule packs, reject semantic pattern conflicts and use full authenticated identities.

## Assessment history and reports

Sessions retain per-device evidence and expose before/after comparison of complete assessment snapshots. Every upload receives an assessment ID and config SHA-256; explicit evidence reasons are included in hash-chained normalized records and a versioned JSON snapshot under session artifacts. Reports are generated from recorded evidence, not from a fresh target scan. Per-device and session PDFs include device metadata, finding class, mapped controls, provenance, and review-required remediation guidance.

Synthetic hardened, insecure, and incomplete fixtures for Cisco, Juniper, and FortiOS live in `demo/security-test-pack/`. Run `make test-java` for their semantic regression checks. To measure a running local service under a repeatable 25-upload workload, run `python3 tools/benchmark_bulk_ingest.py`; its output is a local engineering measurement, not a production capacity claim.

The current signed receipt covers recorded chain hashes. PDF-byte signing, QR verification and external ledger anchoring remain future work and are not claimed.

## Verification

Run the full local suites:

```bash
make test
python3 -m pytest bridge/tests -q

# Optional SBC and advisory-assistant suites
python3 -m pytest sbc_agent/tests bridge/tests/test_sbc_api.py \
  bridge/tests/test_sbc_protocol.py bridge/tests/test_sbc_relay.py \
  bridge/tests/test_evidence_graph.py bridge/tests/test_assistant_api.py -q

cd frontend
npm ci
npm run lint
npm run build
node --test tests/*.mjs
```

CI repeats Java, native, Python and frontend checks, compiles the accuracy tooling, generates Python/npm dependency inventories, uploads a CycloneDX frontend SBOM, and runs CodeQL for Java, JavaScript/TypeScript and Python.

Useful diagnostics:

```bash
curl http://127.0.0.1:5000/api/health
curl http://127.0.0.1:5000/api/assurance/capabilities
make doctor
```

## Primary API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/session` | Create a session |
| POST | `/api/session/<name>/upload-config` | Ingest uploaded configuration |
| POST | `/api/session/<name>/fetch-config` | Authorized thin collection into the same ingestion path |
| GET | `/api/session/<name>/devices` | List session devices |
| GET | `/api/session/<name>/score` | Deterministic framework score (details carry `exposed_paths`) |
| GET | `/api/session/<name>/compare` | Compare recent device observations |
| POST | `/api/session/<name>/devices/<device_id>/remediation-plan` | File-relative unified diff from stored or supplied config (no persistence, no chain write) |
| POST | `/api/session/<name>/devices/<device_id>/remediation-preview` | In-memory predicted before/after/delta; server-builds patched when omitted |
| GET | `/api/session/<name>/topology` | Subnet graph, CDP/LLDP edges, per-device blast paths |
| GET | `/api/session/<name>/lab/timeline` | Per-device assessment history for Lab views |
| GET | `/api/session/<name>/devices/<device_id>/lab/xray` | Redacted stored config annotated with recorded evidence lines |
| POST | `/api/session/<name>/devices/<device_id>/lab/defuse` | Predicted verdicts for a server-built patch (no persistence) |
| GET | `/api/session/<name>/audit-report/pdf` | Export session PDF |
| GET | `/api/session/<name>/devices/<device_id>/pdf` | Export per-device PDF |
| POST | `/api/session/<name>/train` | Propose a governed training rule |
| GET | `/api/training-rules?status=draft` | List review queue |
| POST | `/api/training-rules/<rule_id>/review` | Approve or deprecate a rule |
| GET | `/api/session/<name>/integrity-receipt` | Generate locally signed receipt after chain verification |
| POST | `/api/assurance/verify-receipt` | Verify receipt signature and available local evidence |
| GET | `/api/assurance/capabilities` | Publish implementation/validation boundaries |
| GET | `/api/sbc/status` | Published Debian SDK scan state (no browser uploads) |
| POST | `/api/sbc/fetch` | Start an SDK-only collection from Upload & collect; no config bytes in the request |
| POST | `/api/sbc/pair` | Relay-only pairing; use only from the host relay |
| POST | `/api/sbc/candidates`, `/api/sbc/select`, `/api/sbc/ingest` | Relay-only candidate, selection and per-file ingest hand-off |
| GET | `/api/session/<name>/evidence-graph?format=json\|mermaid\|dot` | Derived read-only graph view with `X-Cortex-Graph-Sha256` |
| GET | `/api/assistant/health` | Check loopback OpenCode service and named agent |
| POST | `/api/assistant/session` | Create an advisory chat session for one assessment |
| POST, GET | `/api/assistant/message` | Queue a question and read sanitized assistant text |

## Demonstration

Use [DEMO_SCRIPT.md](DEMO_SCRIPT.md) for the judge-facing flow. The strongest four-minute sequence is:

1. Upload a mixed-vendor batch.
2. Open one explainable confirmed risk and its source evidence.
3. Show View diff on the failing row, Preview score, then re-upload the corrected file and show posture comparison.
4. Open Topology for subnet links and blast paths.
5. Save an unknown command as a draft, show self-approval rejection, then activate it with a second reviewer.
6. Generate and verify an integrity receipt in the UI, then run `tools/verify_receipt.py` outside the app.
7. Modify the receipt and show both UI and CLI verification fail.
8. Close on Assurance, clearly separating implemented coverage, synthetic regression consistency, unmeasured accuracy and external anchoring.

## Current limitations

- No independently labelled production accuracy result is included.
- Vendor semantic depth is uneven and production validation remains outstanding. Remediation planning covers V-003/V-006/V-013/V-057 across Cisco/Juniper/FortiOS/PAN-OS/SONiC/AWS (20 templates); other controls remain guidance text.
- Batfish validation is additive and fail-open: it executes only when `BATFISH_URL` or a `batfish` binary is present, otherwise the Java re-parse gate is authoritative.
- Topology and blast paths are inferred from uploaded configs (interface IP/mask, CDP/LLDP signals, ACL permits), not live discovery or reachability proofs.
- No external ledger anchor is configured; the detached verifier is not an anchor.
- Local mode has no multi-user authentication, RBAC or tenant isolation. Optional HMAC reviewer tokens protect only training-rule activation.
- Evidence encryption at rest and managed key storage are not implemented.
- The in-process busy guard is not a distributed rate limiter; hard job isolation is future work.
- Rule activation does not yet execute a signed fixture gate.
- PDF-byte signatures and QR verification are not implemented.
- Hardware-lab and large-fleet performance results are not included; the Debian SBC workflow is verified with fixtures and a loopback browser check, not on physical hardware here.

These are submission boundaries, not hidden claims. The next credibility milestone is an independently reviewed multi-vendor corpus plus an external verifier operated outside the Cortex host.
