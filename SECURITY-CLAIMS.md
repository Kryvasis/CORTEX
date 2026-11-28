# Cortex security and trust claims

## What Cortex proves

- Recorded evidence is linked by the existing per-session hash chain.
- A generated integrity receipt commits to the recorded chain hashes with a Merkle root.
- The receipt is signed with an Ed25519 assessor key stored outside version control.
- The verification endpoint detects a changed receipt and can compare it with the currently stored session evidence.
- `tools/verify_receipt.py` can verify the signature, Merkle root, Java-style chain and evidence commitment outside the Flask process; an optional pinned public key detects an unexpected assessor key.
- The synthetic 21-case corpus is hash-pinned to fixture bytes and labelled as rule-contract consistency, not expert review.
- With `TRINETRA_SBC_ENABLED` off, optional SBC routes return `404` and the existing workflow is unchanged. With it on, the relay dials the SBC over pinned client-certificate mTLS and reaches Flask only from `127.0.0.1`; SBC code never calls `/api/*` directly.
- SBC pairing uses a six-digit challenge and Ed25519 device keys; Flask stores only a SHA-256 token digest, consent has a non-renewable 300-second TTL, and completed `bundle_id` values are replay-blocked.
- Candidate manifests expose only relative paths, hashes, sizes, vendor hints, redacted rule IDs, line numbers and token classes. Unselected, blocked and skipped file contents stay on the SBC.
- The evidence graph is reproducible from recorded artifacts and publishes `X-Cortex-Graph-Sha256`, but it is a derived view outside the hash chain and outside the receipt.

## What Cortex does not prove

- A local signature is not an independently anchored blockchain transaction. A detached verifier is not an anchor.
- A mapped-check pass rate is not a compliance certification.
- Repository regression tests and the synthetic corpus are not an expert-labelled accuracy study.
- Recognizing vendor syntax does not prove a configuration is safe or effective.
- Optional HMAC reviewer tokens prove possession of one configured token; they are not SSO, RBAC or multi-user identity.
- The in-process `429` busy guard is not a distributed rate limiter or hard job sandbox.
- An operator with control of the application host remains inside the local trust boundary.
- An SBC `PF-*` flag, ML suggestion or Cortex Guide explanation is not a Java verdict. `not_tested` is a graph-derived completeness marker, never a Java `pass`.
- The SBC cannot approve its own upload, choose its own scope or change a score; Cortex Guide cannot change consent, selection, verdicts, evidence or the chain.
- Optional GitHub credentials are read only from `CORTEX_SBC_GITHUB_TOKEN` or `SBC_GITHUB_TOKEN`; request-supplied credential fields are rejected and clone output is not stored. This is not multi-user authentication.
- The Debian SBC path has fixture, protocol and loopback-browser verification only. Physical hardware, fleet-scale behavior and adversarial device testing are not claimed here.

The Assurance page exposes these boundaries directly. An external ledger integration may populate `external_anchor` only when a receipt is actually committed to an independently operated system. Configuration contents, credentials and raw evidence must never be placed on a ledger.

## Threat model

| Actor | Trust assumption | Current protection |
| --- | --- | --- |
| Network operator | Authorized to submit sanitized configuration evidence | Explicit collection controls and request-scoped credentials |
| Rule author | May propose parsing knowledge but cannot self-approve a governed draft | Draft → independent approval lifecycle |
| Rule reviewer | Accountable for activating a rule | Reviewer identity, timestamp, version and history in the rule record; optional HMAC proof-of-possession, not a user account |
| Local host administrator | Controls local files and execution | Trusted in the current local deployment; no claim of resistance |
| External auditor | Receives reports and receipts | Can run the detached verifier against a receipt and supplied evidence; independent ledger trust is not yet configured |
| Optional Debian SDK source | Authorized only through a fresh consented scan | Ed25519 device key, six-digit pairing, hashed relay token, bounded walk and redacted candidate manifest; no `/api/*` network path |
| Host SBC relay | Initiates the only mTLS connection to the device | Pinned CA/certificate, `0600` inbox, per-file hash checks, replay cache and relay-only loopback calls |
| Cortex Guide agent | Advisory reader of one sanitized digest | Deny-all permissions except `docs/**` and `.cortex/assistant-digests/**`; no browser-side OpenCode token |

## Production prerequisites

PDF exports now persist canonical, hash-addressed report snapshots and return generic failure messages; this is export-level freezing, not a transactional job boundary. Before shared or public deployment, add full authenticated identities, RBAC, tenant isolation, encrypted evidence storage, managed signing keys, distributed rate limiting, hard bounded job execution, retention/erasure policy and an independently operated anchor where required.
