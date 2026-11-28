# Cortex Debian-based SBC device integration — design specification

**Status:** design only. No runtime code was added by this document.
**Date:** 2026-11-28.
**Companion diagram:** [SBC-DEVICE-ARCHITECTURE.mmd](SBC-DEVICE-ARCHITECTURE.mmd).
**Baseline documents:** [ARCHITECTURE.md](../ARCHITECTURE.md), [UX-CONTRACT.md](../UX-CONTRACT.md), [DESIGN.md](../DESIGN.md), [SECURITY-CLAIMS.md](../SECURITY-CLAIMS.md).

---

## 1. What changes and what does not

Today an operator selects files by hand in `frontend/src/pages/UploadView.jsx`; Flask validates them in `POST /api/session/<name>/upload-config` (`bridge/app.py:934`) and the Java engine ingests them through `TrinetraBridgeHelper ingest-config`. The SBC device automates only the **evidence discovery, first-pass screening and selection hand-off**. It does not replace the authoritative engine.

| Stage | Current implementation | With SBC device |
| --- | --- | --- |
| Permission | Implicit in the user choosing a file | Explicit, expiring, signed consent token from the SBC |
| Discovery | Human picks files | SBC walks one authorized local root or one commit-pinned GitHub repository subdirectory |
| First check | None | SBC runs deterministic `PF-*` heuristics; no verdicts, no scores |
| Selection | Human picks files in the browser | Human clicks **Fetch & scan** in Upload & collect; the SDK sends non-blocked candidates only |
| Transfer | Browser multipart upload | Debian SDK → host `sbc-relay` (mTLS) → loopback-only Flask `/api/sbc/*`; the browser sends no configuration bytes |
| Deep scan | `TrinetraBridgeHelper ingest-config` | **Unchanged** helper and Java checks; new provenance tag `sbc_device` |
| Results | Findings, score, PDFs, receipt | Unchanged, plus derived evidence graph and chat |
| Assistant | Optional Gemini narrative (advisory) | Named OpenCode agent `cortex-guide` (advisory only) |

**Non-goals:** no claim of guaranteed competition success, no claim that a heuristic flag is a compliance failure, no automatic upload without an explicit confirm, no repo code execution, no external ledger, no multi-user authentication, no change to the hash chain or receipt schema, no claim of expert-labelled accuracy.

---

## 2. Components to add

| Component | Proposed location | Responsibility |
| --- | --- | --- |
| Debian-based SBC edge agent | new top-level `sbc_agent/` (Python 3.10+, systemd unit) | consent gate, two source adapters, bounded walk, preflight classifier, candidate list, selection, signed bundle, local status API |
| SBC relay | new `bridge/sbc_relay.py` (same interpreter/venv as Flask) | **host-initiated mTLS dial to the SBC** with pinned certificates; writes 0600 inbox; calls Flask on `127.0.0.1` |
| SBC API blueprint | new `bridge/sbc_api.py`, registered in `bridge/app.py` | pairing, scan state, candidate/selection queries, per-file ingest; reuses existing validators, activity recorder and `guard_expensive_operation` |
| Graph builder | new `bridge/evidence_graph.py` | builds `cortex.evidence-graph.v1` from recorded session artifacts and check catalogs; exports JSON/Mermaid/DOT |
| Named agent | new `.opencode/agents/cortex-guide.md` | read-only, evidence-grounded chat assistant; usable as primary chat session and as a named subagent |
| Chat proxy | new `bridge/assistant_api.py` | creates/continues an OpenCode session and serves sanitized text to React |
| Workspace source | `frontend/src/pages/UploadView.jsx`, `frontend/src/components/GuideChat.jsx` | **Debian SDK** input method inside Upload & collect (no separate SBC page) and a non-modal chat drawer; must keep the 74px sticky nav with amber underline, `.workspace-shell`-scoped ink/amber tokens, 11px minimum metadata, reduced-motion support and no invented telemetry |
| Java provenance tweak | `src/TrinetraConfigIngestor.java:254` | add `sbc_device` to the allowed method tags (see §9) |

The SBC agent is optional. `make start` must behave exactly as today when `TRINETRA_SBC_ENABLED` is unset or `false`.

---

## 3. Trust boundaries and the loopback rule

`bridge/request_boundary.py:15-27` rejects every `/api/*` request whose `remote_addr` is not loopback and whose `Host` is not `localhost`, `127.0.0.1` or `::1`. **Do not loosen this rule.** The SBC is a different machine, so it never calls Flask directly.

```text
SBC (LAN address)  --mTLS, pinned certs-->  sbc-relay (process on Cortex host)
                                              |
                                              +-- writes .cortex/device-inbox/<device_id>/...
                                              +-- HTTP 127.0.0.1:5000 /api/sbc/... with Host: 127.0.0.1:5000
                                                   (passes the existing boundary unchanged)
```

* `sbc-relay` binds no public listener. It dials the SBC at `SBC_DEVICE_HOST:SBC_DEVICE_PORT` (default `8788/tcp`), verifies the SBC server certificate against a pinned fingerprint and presents its own client certificate. Firewall the SBC port to the relay host only.
* Pairing is initiated by the host relay when a fetch starts. The SDK shows a six-digit code; `POST /api/sbc/pair` exchanges it for a random 32-byte token. Flask stores only SHA-256 of that token in `.cortex/sbc-devices.json` (0600, atomic); the SBC stores the raw token in `/etc/cortex-sbc/token` (0600). Compare with `hmac.compare_digest`.
* Device keys are Ed25519. A bundle signature covers the canonical manifest only; file integrity is covered by per-file SHA-256 listed in that manifest.
* Revoke is immediate: delete the device record; the relay drops the connection and the next ingest returns `403`.

---

## 4. End-to-end sequence

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant P as SBC agent
    participant R as sbc-relay (host, loopback client)
    participant F as Flask /api/sbc/* + /api/session/*
    participant J as Java helper / engine
    participant G as Graph builder
    participant OC as OpenCode service

    O->>F: POST /api/sbc/fetch (session + source coordinates, no config bytes)
    F->>R: start SDK collection
    R->>P: pair if needed + request one expiring consent
    P->>P: sign consent(scope, expiry, device key)
    P->>P: resolve commit and canonical source root, bounded walk, PF-* triage
    P->>R: candidates (manifest + redacted reasons)
    R->>F: publish candidates on loopback
    F-->>O: Upload & collect shows per-file ingest results
    R->>P: confirm non-blocked file IDs
    P->>P: build + sign bundle (selected bytes only)
    P->>R: mTLS transfer
    R->>R: verify device signature, per-file SHA-256, size caps
    R->>F: POST /api/sbc/ingest per file (loopback + device token)
    F->>J: TrinetraBridgeHelper ingest-config ... sbc_device
    J-->>F: assessment_id, counts, unrecognized_lines
    F-->>G: recorded artifacts + check catalogs
    G-->>O: directed graph in JSON / Mermaid / DOT
    F->>OC: create cortex-guide session with sanitized digest
    OC-->>O: grounded explanations in chat drawer
    F-->>O: findings, score, PDF, signed receipt (unchanged paths)
```

### State machine

`IDLE → CONSENT_PENDING → SCANNING → CANDIDATES_READY → AWAITING_SELECTION → TRANSFERRING → INGESTING → GRAPH_BUILDING → COMPLETE`

Terminal side states: `PARTIAL` (some files failed), `CANCELLED` (operator withdrew), `ERROR` (policy/transport/engine failure), `EXPIRED` (consent TTL elapsed before selection). Any state before `TRANSFERRING` reverts to `IDLE` on `revoke`; `revoke` never deletes already recorded evidence.

---

## 5. Consent contract

```json
{
  "schema": "cortex.sbc-consent.v1",
  "consent_id": "con_<32 hex>",
  "device_id": "sbc-edge-01",
  "created_at": "2026-11-28T10:15:00Z",
  "expires_at": "2026-11-28T10:20:00Z",
  "method": "physical_button|ui_confirmation",
  "approved_by": "local-operator",
  "scope": {
    "source_type": "local|github",
    "local_root": "/srv/authorized-configs or null",
    "repo_url": "https://github.com/owner/repo.git or null",
    "repo_subdir": "configs/prod or null",
    "resolved_commit": "<40 hex for github; null for local>",
    "max_files": 50,
    "max_bytes": 52428800
  },
  "public_key_id": "<sha256 of device public key, 16 hex>",
  "signature": "<base64 Ed25519 over canonical JSON without signature>"
}
```

Rules: TTL is 300 seconds, non-renewable; `local_root` must be canonical (symlinks resolved) and inside a SBC-side allowlist from `/etc/cortex-sbc/roots.json`; `repo_url` must match `https://github.com/<owner>/<repo>(.git)?`; `repo_subdir` must be a relative path that resolves inside the clone; a GitHub consent is bound to one resolved commit SHA, not to a moving branch; each new scan requires a new consent. Consent is stored only in the SBC's volatile scan record and in the bundle manifest — never as a global permission.

---

## 6. Source adapters

| Adapter | Behavior | Rejection |
| --- | --- | --- |
| Local | Walk exactly one canonical root; files only; no symlinks leaving the root; allowlist `.txt .cfg .conf .log .json .xml .yaml .yml .cli .sh`; skip `.git/`, `node_modules/`, `venv/`, `*.pem`, `id_rsa*`, `.env*`; per-file ≤ 1 MiB; total ≤ 50 files / 50 MiB | path escape, symlink escape, oversize, non-regular file, unknown encoding → `blocked` |
| GitHub | Operator supplies `https://github.com/<owner>/<repo>` and an optional repository subdirectory such as `configs/prod`; public repositories are read without credentials, private repositories require a fine-grained credential limited to `Contents: read` and `Metadata: read`. SBC resolves the default branch **name** and its commit SHA, then performs `git clone --depth 1 --branch <default_branch> <url> <tmpfs dir>` with no hooks (`-c core.hooksPath=/dev/null`), no submodules and no credential persistence; it verifies `HEAD == resolved_commit`, canonicalizes `clone/tmpdir/<subdir>` inside the clone, and only then walks | commit mismatch, path escape from clone, auth failure, redirect to another host, >50 MiB working tree → `ERROR`; no `git pull`, no write, no workflow execution |

Git credentials are used only inside the clone subprocess and are never placed in a manifest, activity trace or report. If a repository contains code, only allowlisted text files are candidates; the SBC never builds, installs or executes repository content.

---

## 7. First check — PF rule catalog (SBC-local, advisory)

Each rule emits `{rule_id, severity, confidence:"heuristic", line_hint, token_class, v_code_hint[]}`. `line_hint` is a line number; `token_class` is a redacted label such as `PASSWORD_VALUE` or `SNMP_COMMUNITY`. **Raw matching text never leaves the SBC in the candidate list, chat or graph.**

| ID | Detector | Class | Severity | `v_code_hint` (hint only) |
| --- | --- | --- | --- | --- |
| PF-001 | binary, HTML, BOM-only or undecodable content | `blocked` | info | — |
| PF-002 | file > 1 MiB or scan > 50 files / 50 MiB | `blocked` | info | — |
| PF-003 | cleartext credential forms: `password 0`, `enable password`, `username … password`, `.env`/key paths, `AKIA…`, `private_key` | `flagged` | high | V-012, V-056, V-057 |
| PF-004 | weak protocol/cipher tokens: `sslv3`, `tls 1.0`, `tls 1.1`, `rc4`, `des`, `md5`, `null` | `flagged` | high | V-006, V-007 |
| PF-005 | management exposure: `ip http server`, `snmp-server community public rw`, `permit ip any any`, `0.0.0.0/0`, `ssh version 1` | `flagged` | high | V-003, V-010, V-047 |
| PF-006 | missing governance markers for the detected vendor (AAA, logging, NTP, timestamps) | `review` | medium | V-013, V-014, V-058 |
| PF-007 | reversible or absent enable secret (`password 7`, no `enable secret`) | `flagged` | high | V-012, V-019 |
| PF-008 | structural anomaly: unbalanced `config … end`, truncated header, mixed vendor markers | `review` | medium | — |
| PF-009 | filename extension disagrees with content vendor hint | `review` | low | — |
| PF-010 | duplicate SHA-256 already assessed in the selected Cortex session | `review` | info | — |

Classification per file: `blocked` > `flagged` > `review` > `clean`. A file is an "initial bad file" when it is `flagged` or `blocked`; `review` and `clean` files are still offered for selection. PF rules are deterministic string checks on the SBC; they do **not** call the Java engine, ML, Gemini or OpenCode, and they never create a `pass`/`fail` verdict.

---

## 8. Candidate and bundle contracts

### 8.1 Candidate manifest (SBC → UI via relay, small JSON)

```json
{
  "schema": "cortex.sbc-candidates.v1",
  "scan_id": "scan_<16 hex>",
  "consent_id": "con_<32 hex>",
  "source": {"source_type": "local|github", "local_root": null, "repo_url": "https://github.com/owner/repo.git", "repo_subdir": "configs/prod", "resolved_commit": "<40 hex>"},
  "counts": {"total": 12, "blocked": 1, "flagged": 4, "review": 3, "clean": 4},
  "files": [{
    "file_id": "f_<12 hex>",
    "relative_path": "branch01/sw-core.cfg",
    "sha256": "<64 hex>",
    "bytes": 2048,
    "vendor_hint": "cisco|juniper|fortios|panos|aws|sonic|unknown",
    "classification": "flagged",
    "flags": [{"rule_id": "PF-003", "severity": "high", "line_hint": 17, "token_class": "PASSWORD_VALUE", "v_code_hint": ["V-012"]}],
    "suggested_device_id": "sbc-sw-core-cfg",
    "default_selected": true
  }],
  "expires_at": "2026-11-28T10:20:00Z"
}
```

`suggested_device_id` is derived from the relative path with the same `DEVICE_RE` (`^[A-Za-z0-9._-]{1,128}$`) and must be unique within the scan; collisions get a numeric suffix. Default selection is `flagged` + `review`; `blocked` is never selectable; `clean` is opt-in. The operator's confirmation replaces defaults with an explicit `selected_file_ids` list — there is no upload on `CANDIDATES_READY`.

### 8.2 Signed bundle (SBC → relay → Flask)

```json
{
  "schema": "cortex.device-bundle.v1",
  "bundle_id": "bun_<16 hex>",
  "scan_id": "scan_<16 hex>",
  "device": {"device_id": "sbc-edge-01", "agent_version": "0.1.0", "public_key_id": "<16 hex>"},
  "consent": {
    "schema": "cortex.sbc-consent.v1",
    "consent_id": "con_<32 hex>"
  },
  "session": {"name": "cortex-sbc-demo", "target": "sbc-edge-01 /srv/authorized-configs"},
  "files": [{
    "file_id": "f_<12 hex>",
    "relative_path": "branch01/sw-core.cfg",
    "sha256": "<64 hex>",
    "bytes": 2048,
    "device_id": "sbc-sw-core-cfg",
    "vendor": "auto",
    "serial_number": "FTX12345678",
    "hardware_model": "C9300-48P",
    "os_version": "15.2(7)E",
    "ingestion_method": "sbc_device",
    "selection_reason": "operator_selected|default_flag",
    "pf_flags": ["PF-003"]
  }],
  "signature": "<base64 Ed25519 over canonical manifest WITHOUT signature>"
}
```

The abbreviated `consent` object above is a placeholder; the transmitted bundle carries the complete `cortex.sbc-consent.v1` object verbatim. Transfer framing: one `manifest.json` part plus one part per selected file named by its SHA-256. Optional metadata must satisfy the same 128-character, injection-safe rules as `upload-config` (`app.py:1005-1020`). The relay verifies device signature, consent not expired, `bundle_id` not already used (replay cache), every file hash, byte count and the 50-file/50-MiB caps before staging anything under `.cortex/device-inbox/<device_id>/` with mode 0600. Staged files are deleted in a `finally` block.

---

## 9. Deep scan reuse (no parallel engine)

For each selected file the relay calls `POST /api/sbc/ingest` on loopback with the device bearer token. That endpoint applies the same validators as `upload-config` (UTF-8, ≤ 1 MiB, not HTML, valid `device_id`/`vendor`/metadata), records the same sanitized activity trace and invokes:

```text
java -Dtrinetra.root=<root> -cp out:lib/* TrinetraBridgeHelper \
     ingest-config <session> <device_id> <vendor|auto> <staged_tmp_file> \
     <serial|_-> <hardware_model|_-> <os_version|_-> sbc_device
```

The helper returns the existing contract (`session, assessment_id, device_id, vendor, ingestion_method, total_checks, passed, failed, unrecognized_lines, unrecognized_count, status:"ok"`; `TrinetraBridgeHelper.java:200-212`). Downstream scoring, framework mapping, compare, PDFs and receipts stay byte-for-byte the same paths.

**Required Java change:** `TrinetraConfigIngestor.java:254` currently collapses every method except `live_fetch` to `config_upload`. Change the `methodTag` expression so `sbc_device` is preserved, e.g.:

```java
String methodTag = "sbc_device".equals(ingestionMethod) ? "sbc_device"
                 : "live_fetch".equals(ingestionMethod) ? "live_fetch" : "config_upload";
```

Without this one-line change the assessment snapshot records `sbc_device` but `/api/session/<name>/devices` would mislabel the source as `config_upload`. No other Java change is required; the vendor parser, `SecurityBaseline`, `SemanticControlEvaluator` and `TrinetraComplianceScorer` are untouched.

---

## 10. Directed evidence graph

### 10.1 Provenance

The graph is a **derived read-only view**. It is built after ingestion from:

* `sessions/<name>/<name>.json` — devices, vendors, details, findings, removed devices, scope history;
* `sessions/<name>/brain_state_<name>.json` — `normalized_results`, assessment IDs, chain metadata;
* `sessions/<name>/artifacts/assessments/<assessment_id>.json` — per-ingest snapshots;
* `config/compliance_manifest.json` — 28 V-control framework mappings; its `_STIG_source_note` documents the four honest STIG gaps (`V-010`, `V-088`, `V-106`, `V-108`) — there is no `coverage_gaps` JSON key, so the graph builder must not invent one;
* `1_classification.csv`, `2_static_map.json`, `3_decision_engine.csv`, all 36 `stat_scripts/V-*.sh` — the complete check catalog;
* `capability_report()` in `bridge/assurance.py` (the same data published at `GET /api/assurance/capabilities`) — executable / manual-only / unsupported status;
* `TrinetraBridgeHelper status <session>` JSON — `chain.intact`, `global_chain.intact`, `validation` for `chain_state` and `receipt` nodes (a receipt node exists only after the existing chain-verified signing endpoint succeeds);
* SBC bundle manifest — consent, source root, relative path and SHA-256.

It is written to `sessions/<name>/artifacts/evidence_graph_<name>.json` with a SHA-256 recorded in the response. It is **not** appended to the hash chain and is **not** covered by the Ed25519 receipt; the receipt continues to commit to Java chain hashes only.

### 10.2 Node and edge vocabulary

| Node type | ID pattern | Key attributes |
| --- | --- | --- |
| `device_agent` | `SBC:<device_id>` | agent_version, public_key_id |
| `consent` | `CON:<sha12>` | scope, created_at, expires_at, method |
| `source_root` | `SRC:<sha12>` | source_type, local_root or repo_url, repo_subdir, resolved_commit |
| `source_file` | `FILE:<sha256>` | relative_path, bytes, classification, pf_flags |
| `device` | `DEV:<device_id>` | vendor, ingestion_method, serial/hardware/os |
| `assessment` | `ASM:<assessment_id>` | started_at, config_sha256, ingestion_method |
| `observation` | `OBS:<assessment_id>:<V-code>:<line>` | evidence line reference, finding class |
| `check` | `CHK:<V-code>` | name, category, tool, script, eval_method, severity, executable |
| `verdict` | `VER:<assessment_id>:<V-code>` | `origin` (`java_ingest`, `java_stat`, or `derived_catalog`), `recorded_verdict` (`pass|fail|manual_review|error`), `derived_status` (`tested|not_tested`), `evidence_ref` |
| `control` | `CTL:<framework>:<control_id>` | framework, control_id |
| `framework` | `FRM:<framework>` | ISO27001 / NIST_800-53 / PCI-DSS / SOC2 / CIS / STIG |
| `pf_rule` | `PF:<rule_id>` | advisory SBC heuristic; severity, token_class (never raw text) |
| `finding` | `FND:<sha16>` | reason, severity, remediation (review-gated where required) |
| `chain_state` | `CHAIN:<session>:<chain_tip>` | session hash-chain state used for receipt verification |
| `receipt` | `RCP:<chain_tip>` | merkle_root, chain_tip, entry_count |

| Edge type | Meaning |
| --- | --- |
| `GRANTED_BY` | consent ← device_agent |
| `DISCOVERED_IN` | source_file ← source_root |
| `FLAGGED_BY` | source_file ← pf_rule (advisory, never a verdict) |
| `SELECTED_FOR` | source_file → assessment (operator choice) |
| `INGESTED_AS` | assessment → device |
| `OBSERVED_AT` | observation ← source_file + assessment |
| `EVALUATED_BY` | observation → check → verdict |
| `MAPS_TO` | check/verdict → control → framework |
| `SUPPORTS` | verdict → finding |
| `DERIVED_FROM` | graph → all contributing nodes |
| `SIGNED_BY` | receipt ← chain_state (only after Java chain verification) |

### 10.3 Completeness rule

Every code in `1_classification.csv` and `3_decision_engine.csv` becomes a `CHK` node even when it has no recorded result; its graph-only `VER` node has `origin:"derived_catalog"`, `recorded_verdict:null`, `derived_status:"not_tested"` and `evidence_ref:null`. Java itself emits only `pass|fail|manual_review|error`; `not_tested` is a graph completeness marker, never a Java evaluation result and never a pass. All 36 scripts in `stat_scripts/` are attached to their `V-xxx` check (24 also have a same-named manifest control; 12 do not and get no framework edge). Every manifest framework mapping becomes `CTL` nodes. The four documented STIG gaps (`V-010`, `V-088`, `V-106`, `V-108`) remain `CHK` nodes with no fabricated STIG `CTL` edge. The four manifest controls without a script (`V-073`, `V-074`, `V-104`, `V-108`) are recorded as `executable: false`. This is how "all test checks including everything" is represented honestly: **full catalog, explicit `not_tested`, no invented evidence.**

```json
{
  "schema": "cortex.evidence-graph.v1",
  "session": "cortex-sbc-demo",
  "generated_at": "2026-11-28T10:31:00Z",
  "graph_sha256": "<64 hex>",
  "claim_boundary": "derived view; not hash-chained; not a compliance certification",
  "nodes": [
    {"id": "CHK:V-006", "type": "check", "label": "Weak TLS/SSL version", "attributes": {"category": "tool_parsing", "script": "V-006.sh", "executable": true, "default_severity": "High"}},
    {"id": "VER:asm-…:V-006", "type": "verdict", "label": "fail", "attributes": {"origin": "java_ingest", "recorded_verdict": "fail", "derived_status": "tested", "evidence_ref": "sessions/cortex-sbc-demo/artifacts/assessments/asm-….json"}}
  ],
  "edges": [
    {"id": "e1", "from": "OBS:asm-…:V-006:42", "to": "VER:asm-…:V-006", "type": "EVALUATED_BY"},
    {"id": "e2", "from": "VER:asm-…:V-006", "to": "CTL:NIST_800-53:SC-8", "type": "MAPS_TO"}
  ]
}
```

Exports: `GET /api/session/<name>/evidence-graph?format=json|mermaid|dot`. Mermaid output uses the same node IDs with safe labels; DOT output is Graphviz-compatible. Rendering is a presentation concern; the JSON is canonical.

---

## 11. Named OpenCode agent (chat bot)

### 11.1 Agent definition — `.opencode/agents/cortex-guide.md`

```md
---
description: Explains recorded Cortex assessment evidence from the evidence graph
mode: all
steps: 8
permissions:
  - action: "*"
    resource: "*"
    effect: deny
  - action: read
    resource: "docs/**"
    effect: allow
  - action: read
    resource: ".cortex/assistant-digests/**"
    effect: allow
---
You are Cortex Guide. Explain only evidence present in the attached sanitized
assessment digest. Cite node IDs from cortex.evidence-graph.v1. Keep pass, fail,
manual_review, error and graph-derived not_tested distinct; never call
not_tested a Java verdict. State that the graph is a derived
view and that a mapped-check pass rate is not a compliance certification.
Never invent a verdict, change a file, run a command, approve a training rule,
authorize a device, or claim external anchoring. If the digest lacks the answer,
say so and point to the recorded artifact. Use short, plain-language answers.
```

`mode: all` is deliberate: OpenCode V2 `subagent`-only agents cannot be selected as the agent of a normal chat session. With `all`, the same named agent is the chat bot **and** can be launched as a named subagent by a primary orchestrator (or via a child session with `parentID`). Model is omitted so it inherits the configured session model. Permissions deny every action first and then allow only reads of `docs/**` and `.cortex/assistant-digests/**`; OpenCode applies the last matching rule, so the digest attachment is readable while edits, shell, web and subagent actions stay denied. `steps: 8` bounds one reply. Config is discovered from the project root; no global OpenCode settings are required.

### 11.2 Bridge ↔ OpenCode calls

Verified against the locally installed `opencode v2.4.2`, the V2 agents documentation and `/docs/openapi.json`:

1. The bridge discovers the loopback service URL from `opencode service status` (cached for 30 seconds), unless the loopback-only `CORTEX_OPENCODE_URL` override is set. It authenticates with a server-side `CORTEX_OPENCODE_TOKEN` Bearer token, or HTTP Basic using `CORTEX_OPENCODE_PASSWORD`, `OPENCODE_PASSWORD` or the `password` in `~/.config/opencode/service.json` (`XDG_CONFIG_HOME` is honored). No credential is returned to the browser.
2. `GET /api/info` and `GET /api/agent?location[directory]=<project root>` — startup check; confirm `cortex-guide` is listed for the project, not only the service's default directory.
3. `POST /api/session` with
   `{"title":"Cortex <session>","agent":"cortex-guide","location":{"directory":"<project root>"},"metadata":{"cortex_session":"<session>"}}`
   → `{"data":{"id":"ses_..."}}`. Store the mapping in `.cortex/assistant-sessions.json` (0600).
4. `POST /api/session/<ses_id>/prompt` with
   `{"id":"<stable msg_ id>","text":"<user text>","files":[{"uri":"file:<absolute digest path>","name":"cortex-digest.md"}]}`.
   The call returns once the message is queued, not when generation finishes; reusing the same ID is idempotent.
5. Poll `POST /api/experimental/session/<ses_id>/wait`, then read `GET /api/session/<ses_id>/message?order=asc&limit=100` (following `cursor.next` until the `after` message ID is found). Forward only assistant `text` parts. Assistant or idle messages with `error`/`finish:"error"` fail closed with a generic `502`; they are never forwarded with provider details.

Bridge endpoints: `GET /api/assistant/health`, `POST /api/assistant/session`, `POST /api/assistant/message`, `GET /api/assistant/message?session=<name>&after=<message_id>`. Bodies use the existing `{"error": ..., "details"?: ...}` error shape; all use the loopback boundary and a 30-second timeout. No OpenCode token or password is sent to the browser.

### 11.3 Digest boundary

The bridge writes the digest to `.cortex/assistant-digests/<session>.md` with mode 0600 and replaces it per assessment. It is generated only from recorded artifacts: assessment IDs, device IDs, recorded verdict counts, finding reasons that already passed existing review rules, mapped controls, graph node IDs and graph-derived `not_tested` totals. It excludes raw configuration lines, secrets, credentials, temporary paths, tokens and subprocess stdout. The agent is advisory; it cannot change scores, selection, consent or device scope.

---

## 12. API surface to add

All paths live under the existing `/api/*` boundary and reuse `error_response`, validators, `activity_<name>.json` and `@guard_expensive_operation` where a Java call or network I/O occurs.

| Method | Path | Request | Response |
| --- | --- | --- | --- |
| POST | `/api/sbc/fetch` | `{"session":"<name>","source_type":"local\|github","target":"<allowlisted path or repo URL>","repo_subdir":"<optional>","vendor":"auto"}`; no configuration bytes in the request | `200 {"bundle_id","session","terminal_state","results":[...]}`; `400` bad input, `404` missing session or disabled feature, `502/503` SDK/relay failure |
| POST | `/api/sbc/pair` | `{"device_id":"sbc-edge-01","code":"123456","public_key":"<base64 Ed25519>"}`; relay verifies the code with the SBC over mTLS and delivers the token only to the SBC | `201 {"device_id","paired_at","status":"paired"}` (no token in the browser response); `400/409` on bad/used code |
| GET | `/api/sbc/devices` | — | `200 {"devices":[{device_id,paired_at,last_seen,status}]}` |
| DELETE | `/api/sbc/devices/<device_id>` | — | `200 {"revoked":true}` |
| GET | `/api/sbc/scan/<scan_id>/candidates` | none; loopback UI only, manifest published by relay into `.cortex/SBC-scans/<scan_id>.json` (0600) | `200` candidate manifest (§8.1); `404` unknown, `410` expired consent |
| POST | `/api/sbc/ingest` | relay bearer token + `{bundle, file:{sha256,base64}}` — **exactly one file per request** so the body stays under `TRINETRA_MAX_REQUEST_BYTES` (2 MiB default) | `200 {"bundle_id","results":[{device_id,assessment_id,total_checks,passed,failed}]}`; multi-file partial reported across calls with overall `status:"partial"` in the final response; `400/403/409/429/500` as applicable |
| GET | `/api/session/<name>/evidence-graph` | `format=json|mermaid|dot` | `200` graph with `X-Cortex-Graph-Sha256`; `404` missing session |
| GET | `/api/assistant/health` | — | `200 {"opencode":true,"agent":"cortex-guide"}` or `503` |
| POST | `/api/assistant/session` | `{"session":"<name>"}` | `200 {"assistant_session_id","agent"}` |
| POST | `/api/assistant/message` | `{"session":"<name>","text":"...","message_id":"..."}` | `202 {"message_id","status":"queued"}` |
| GET | `/api/assistant/message` | `session`, `after` | `200 {"messages":[{id,role,text}]}` |

Session names still follow `^[A-Za-z0-9_-]{1,64}$`; device IDs `^[A-Za-z0-9._-]{1,128}$`; injection characters remain rejected. `/api/sbc/ingest` must reject a bundle whose `session.name` does not already exist; SBC never creates sessions by itself. Pairing, revoke and ingest are recorded in the sanitized activity trace with device IDs only.

---

## 13. Security and privacy controls

* **Least authority:** SBC reads only allowlisted text inside one consented root. No shell commands from repository content, no submodule hooks, no `npm`/`pip` execution.
* **Consent freshness:** 300-second TTL; expired consent invalidates the candidate list and bundle; replay cache keyed by `bundle_id`.
* **Limited transfer:** only `selected_file_ids` are sent. Unselected, blocked and skipped files never leave the SBC.
* **Redaction:** candidate reasons use line numbers and token classes only. Chat digest excludes raw lines. PDF exports keep their existing "raw config lines omitted" warning.
* **No new secrets at rest:** relay inbox files and digest files are 0600 and deleted or overwritten per scan; device tokens are stored hashed; signing keys remain under `.cortex/`.
* **No boundary widening:** the loopback-only request boundary, pinned SSH host policy, SSRF checks and 429 guard are unchanged.
* **No authority drift:** PF flags, ML suggestions, Gemini narratives and `cortex-guide` output are advisory. Only the Java evaluator creates verdicts.
* **Revocation:** deleting a device stops new ingest; previously recorded evidence remains intact and its chain is unchanged.
* **Honest claims:** the graph is a view; the receipt signs recorded chain hashes; no external anchor; no authentication/RBAC is introduced.

---

## 14. Failure modes

| Failure | Behavior |
| --- | --- |
| Consent expires before selection | `EXPIRED`; candidate list discarded; operator must consent again |
| GitHub commit mismatch or clone failure | `ERROR` with generic message; no files staged |
| Symlink/path escape or oversize file | File marked `blocked`; scan continues for other files |
| Device certificate or token invalid | Relay drops connection; `403` at `/api/sbc/*`; no inbox write |
| Bundle signature/hash mismatch | Whole bundle rejected before any ingest; audit event recorded |
| Duplicate `bundle_id` | `409`; no second ingest |
| One file fails Java ingest | Overall `status:"partial"`; successful assessments retained; failed file listed by `file_id` only |
| 429 busy | Retry after `TRINETRA_EXPENSIVE_OP_RETRY_AFTER` seconds; no dropped evidence |
| OpenCode unavailable | Chat returns `503`; all other SBC and assessment functions still work |
| Graph build error | Findings and PDFs still available; graph endpoint returns `500` with generic message |

---

## 15. Verification plan

Add tests following existing conventions; do not weaken current suites.

1. `sbc_agent/tests/test_consent.py` — TTL, scope canonicalization, symlink escape, revoke.
2. `sbc_agent/tests/test_preflight.py` — one fixture per PF rule; assert redacted output contains no raw secret; assert no verdict field exists.
3. `sbc_agent/tests/test_source_adapters.py` — local allowlist/caps; GitHub commit pinning with a local fixture remote; no hook execution.
4. `bridge/tests/test_sbc_api.py` — pairing replay, bad signature, hash mismatch, oversize, duplicate bundle, valid multi-file partial ingest.
5. `bridge/tests/test_evidence_graph.py` — all catalog codes present; `not_tested` for unmapped; receipt/chain not modified; JSON canonical hash stable.
6. `bridge/tests/test_assistant_api.py` — digest redaction, agent name assertion, queue/message flow with a stubbed OpenCode service.
7. `tests/SbcDeviceE2ETest.java` or Python E2E — SBC bundle → helper `sbc_device` → `/devices` shows `sbc_device` → score → graph → receipt verification with `tools/verify_receipt.py`.
8. Existing commands remain green: `make test`, `python3 -m pytest bridge/tests -q`, frontend lint/build/tests.

---

## 16. Implementation order

1. `src/TrinetraConfigIngestor.java` provenance tag + Java test for `sbc_device`.
2. `sbc_agent/` consent, local adapter, PF rules, candidate manifest, unit tests.
3. `bridge/sbc_relay.py`, `bridge/sbc_api.py`, pairing/inbox/ingest, security tests.
4. GitHub adapter with commit pinning; E2E fixtures.
5. `bridge/evidence_graph.py` + graph endpoint + catalog completeness tests.
6. `.opencode/agents/cortex-guide.md` + `bridge/assistant_api.py` + digest tests.
7. `frontend/src/pages/UploadView.jsx` Debian SDK input method and chat drawer honoring `DESIGN.md` and `UX-CONTRACT.md` (ink-blue panels, amber focus, no invented telemetry, reduced motion, no local-storage drafts or hidden background scans). No separate SBC device page or route.
8. Documentation updates to `README.md`, `ARCHITECTURE.md`, `SECURITY-CLAIMS.md` **only after** implementation exists; no claim of expert accuracy or guaranteed judging outcome.

---

## 17. Claim boundary for the demo

Safe to say: "With operator consent, a Debian-based SBC discovers authorized configuration files, runs a clearly-labelled first-pass screen, presents the operator a redacted choice, transfers only selected files, and the existing deterministic engine produces explainable findings, a derived evidence graph and a locally signed receipt."

Not safe to say: "automatically proves compliance", "100% accurate", "blockchain verified", "the graph is tamper-proof evidence", "the SBC approves its own uploads", or "the assistant can change a verdict".
