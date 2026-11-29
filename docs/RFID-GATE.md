# RFID-triggered hardcoded input

An RFID reader on an SBC taps a card and sends **UID + hash** to this laptop over
an HTTPS socket. The local SQLite database is **UID-first**: the fixed UID is
provisioned with a `NULL` hash. The first valid tap initialises (binds) that
hash; later taps must present the identical hash. The server always returns an
explicit **`auth` value: `1` authorized, `0` denied**. On `auth=1` CORTEX writes
a trigger flag and assesses every eligible file in the hardcoded input folder,
`<CORTEX root>/test`.

**Scope:** this is a *local flow control* for a single-user tool. The hash is
`SHA-256(UID)`, so it proves the reader knows the card UID — it is not user
identity, SSO, RBAC or multi-user authentication. Any operator with host access
remains inside the existing local trust boundary. The Java engine stays
authoritative for verdicts. See [SECURITY-REVIEW.md](../SECURITY-REVIEW.md) and
[PRODUCT.md](../PRODUCT.md).

## Flow

```text
SBC: read UID -> hash = SHA-256(canonical UID)
     |
     | HTTPS POST /api/rfid/scan  { uid, hash, session }
     v
Laptop: format + session validation
     |
     v
SQLite rfid_auth.db
  - UID unknown / revoked            -> auth=0, event logged, nothing ingested
  - hash != SHA-256(UID)             -> auth=0, event "hash_mismatch"
  - hash NULL                        -> bind hash, auth=1, event "first_bind"
  - hash matches stored binding      -> auth=1, event "hash_match"
  - hash differs                     -> auth=0, event "hash_mismatch"
     |
     | response always carries auth: 0|1 (and reason/message)
     v
auth=1 -> flag file + auth_flags row (written before any file is read)
     |
     v
read all eligible files in <root>/test
     |
     v
TrinetraBridgeHelper ingest-config per device (28 mapped checks)
     |
     v
optional -stat run-all (opt-in, live targets)
     |
     v
/api/session/<name>/status|score
```

For a denied tap the HTTP status is `200` with `auth: 0`, so the SBC reads a
decision from the body rather than treating an HTTP error as a transport
failure. Malformed request envelopes (bad session, bad `run_tests`/`test_ids`)
return `400` with `auth: 0`. An authenticated scan that fails during execution
returns `auth: 1` with HTTP `500` and a `scan_error` reason.

## Fastest path

Set `UID1` in `bridge/rfid_store.py` to your first card UID, then run
`python rfid_quickstart.py` on the laptop. It asks only for the card UID
(prefilled from `UID1`) and the laptop URL, stores the UID with a `NULL` hash if
it is new, writes the JSON payload to `config/rfid_tap.json`, sends the tap, and
prints `auth=1/0`. On the UNO Q, run `python tools/sbc_rfid_tap.py` instead
(same two questions; it does not provision the server-side UID).

## Input directory

`test/` is the fixed input location. Discovery is deterministic (sorted by
name) and accepts only `.txt`, `.cfg`, `.conf`, `.log`, `.xml`, `.json` and
`.csv`. Hidden files, symlinks, README files, empty files and files larger than
1 MiB are skipped. Device IDs come from filenames, and vendor hints come from
filename tokens (`cisco`, `forti`, `juniper`, `pan`, `aws`, `sonic`); content
auto-detection is used only when no token matches. This prevents fixture
comments mentioning a peer vendor from being mistaken for vendor evidence.

`TRINETRA_TEST_INPUT_DIR`, `TRINETRA_RFID_DB` and `TRINETRA_RFID_FLAG_FILE`
override the defaults **for isolated tests only**; shipped defaults are fixed
paths under the CORTEX root.

## Database schema

Storage is a dedicated `rfid_auth.db` SQLite file at the project root; the
append-only Java audit database is never touched.

| Table | Purpose |
| --- | --- |
| `rfid_meta` | one-time `UID1` seed marker |
| `cards` | `uid` (canonical hex), nullable `card_hash`, label, active flag, timestamps |
| `card_events` | every tap: `decision` (0/1), reason, masked received hash, source, session, detail |
| `auth_flags` | persistent trigger flag per session |

UIDs are canonicalised to uppercase hex (4–32 characters; spaces, colons,
hyphens and underscores are stripped). Hashes must be 64-character hex SHA-256
digests (an optional `sha256:` prefix is accepted). Because the derivation is
`SHA-256(UID)`, the laptop recomputes the expected digest and denies any other
value — including on the very first tap — so a wrong hash cannot be bound.
Comparison is constant-time. Raw hash material is not stored in the event log;
invalid UIDs are stored only as a short digest.

There is no demo card. Edit `bridge/rfid_store.py` and set the hardcoded first
UID before the first run:

```python
UID1 = "<your first card UID>"   # 4-32 hex characters, colons accepted
UID1_LABEL = "UID1 - first provisioned card"
```

If `UID1` is left empty, no card is seeded; add the first one manually with
`provision`. The first UID is stored with a `NULL` hash until it is tapped.

```bash
python -m bridge.rfid uid1                        # print hardcoded UID1
python -m bridge.rfid hash <UID1>                 # hash the SBC must derive
python -m bridge.rfid provision <UID2> --label "Reader A"   # add the rest step by step
python -m bridge.rfid list                        # UID, bind state, full hash
python -m bridge.rfid unbind <uid>                # reset to NULL; next tap rebinds
python -m bridge.rfid revoke <uid>                # deny future taps
python -m bridge.rfid events                      # recent auth decisions
```

## HTTPS transport

`make start` binds all interfaces and clears stale TLS variables, so the
HTTP-lab ESP32/SBC can reach `/api/rfid/scan` on the laptop LAN IP. To accept
HTTPS taps instead, use the dedicated target with a certificate and key:

```bash
export TRINETRA_TLS_CERT=/path/to/cortex.crt
export TRINETRA_TLS_KEY=/path/to/cortex.key
make start-https
```

`TRINETRA_TLS_CERT` and `TRINETRA_TLS_KEY` must be set together; otherwise the
server keeps its current HTTP behaviour and no new dependency is required
(Flask uses Python's built-in `ssl`). Set `TRINETRA_BRIDGE_HOST=127.0.0.1` with
`make start-https` if you want loopback-only HTTPS. In production, terminate
TLS at the existing reverse proxy instead and keep the bridge on loopback.

## LAN device access (ESP32/SBC)

Only `/api/rfid/scan` and `/api/rfid/status` accept non-loopback requests, and
only from private/local addresses. Every other `/api/*` endpoint remains
loopback-only. This is flow control for a lab device, not user authentication.

If the backend runs inside **WSL2**, its `eth0` address (for example
`172.20.56.165`) is a virtual NAT address and is **not** reachable from another
laptop or from the ESP32. Use the Windows Wi‑Fi address instead and forward the
ports from an elevated PowerShell:

```powershell
netsh interface portproxy reset
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=5000 connectaddress=172.20.56.165 connectport=5000
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=8443 connectaddress=172.20.56.165 connectport=8443
netsh advfirewall firewall add rule name="Cortex RFID HTTP 5000" dir=in action=allow protocol=TCP localport=5000
netsh advfirewall firewall add rule name="Cortex RFID share 8443" dir=in action=allow protocol=TCP localport=8443
```

Then the device URL is `http://<windows-wifi-ip>:5000/api/rfid/scan`, not the
WSL address and not `127.0.0.1`. See
`firmware/esp32_s3_rfid_tap/README.md` for the complete two-laptop walkthrough.

The SBC client `tools/sbc_rfid_tap.py` asks only two questions — the laptop URL
and the card UID — derives `SHA-256(UID)` locally, and prints the decision:

```bash
python tools/sbc_rfid_tap.py
# Laptop URL [https://127.0.0.1:5000]: https://laptop.local:5000
# Card UID: <your UID1>
# -> auth=1 — first_bind: First tap: hash initialised for this UID
```

Everything else has a safe default (session `rfid-scan`, TLS verification on).
For a self-signed certificate set `CORTEX_CA=/path/to/cortex.crt` on the SBC;
`CORTEX_INSECURE=1` is lab-only. The reader only needs the printed `auth` value.

## API

`GET /api/rfid/status` returns the hardcoded input directory and discovered
files, provisioned UIDs with masked hashes, the current flag, and recent tap
decisions.

`POST /api/rfid/scan` accepts:

```json
{
  "uid": "<your UID1>",
  "hash": "<sha256 of UID1>",
  "session": "rfid-scan",
  "run_tests": false
}
```

`rfid_quickstart.py` writes the exact message to `config/rfid_tap.json`; the
UNO Q can send that file with `curl --data @config/rfid_tap.json`.
Aliases: `card_uid` / `tag_uid` / `card_id` for `uid`; `card_hash` / `tag_hash`
/ `rfid_hash` for `hash`; `session_name` for `session`. Default session is
`rfid-scan`. Successful responses look like:

```json
{
  "auth": 1, "authorized": true, "reason": "hash_match", "uid": "<your UID1>",
  "flag": "CORTEX-RFID-<first 12 hash chars>", "session": "rfid-scan",
  "files_discovered": 11, "files_ingested": 11, "files_failed": 0,
  "devices": [ ... ], "status": "completed"
}
```

The flag value is `CORTEX-RFID-<first 12 hash hex chars>`. A `0600` JSON flag
file is written at `.cortex/rfid-auth-flag.json` with a matching `auth_flags`
row **before** any file is read. Summary `status` is `completed` only when every
file was ingested; `partial` means some files failed while the rest were still
attempted; `failed` means no eligible input or session creation failed.

`run_tests` defaults to `false` because ingestion already executes the 28
mapped configuration checks per device. Setting it to `true` additionally runs
`-stat run-all` per device; those scripts contact live targets and can take
tens of seconds each. The browser raises its request timeout accordingly.

## UI and results

Open **RFID gate** in the workspace. It shows the hardcoded input folder and
files, provisioned UIDs with bind state, the current flag, UID/hash entry with a
UID1 prefill button, the `auth=0|1` result with reason, a per-device table with a
link to **Results**, and the recent tap decisions.

## Verification

```bash
.venv/bin/python -m pytest bridge/tests/test_rfid_gate.py -q
.venv/bin/python -m pytest bridge/tests -q
cd frontend && npm run lint && npm run build
```

`bridge/tests/test_rfid_gate.py` uses a temporary database, flag file and input
directory with fake subprocess runners, so no live session or audit state is
modified.
