# Hardcore upload verification pack (synthetic — never deploy)

For the AI-assisted auto-fix flow, use the separate five-file pack in [`ai-autofix/`](ai-autofix/README.md). This folder covers general ingestion, scoring, topology and remediation.

Five fixtures that exercise the newly wired ingestion paths (`.txt`, `.cfg`, `.json`), vendor auto-detection, Amazon/SONiC JSON adapters, last-command-wins parsing, text-observation precedence, ACL/interface blast paths, topology edges and file-relative remediation. Every value is synthetic; none of these files should be applied to a real device or cloud account.

## Run it

1. `make start`, open the workspace, go to **Upload & collect**.
2. Session name: `hardcore-demo` (any valid name works).
3. Select **all five config fixtures at once** and upload (not this `README.md`; the picker filters it out). Bulk upload derives device IDs from filenames, so do not rename them.
4. Check **Results**, **Topology**, **Assurance** and the integrity receipt flow.

Vendor hints can be left on `auto` — each file carries distinctive markers for Cisco, FortiOS, Juniper, AWS and SONiC.

## Files and expected results

Verified against the Java ingestion engine (28 manifest checks per device):

| File | Vendor / device ID | Subnets | Expected highlights |
| --- | --- | --- | --- |
| `cisco-edge-01.txt` | Cisco / `cisco-edge-01` | `10.20.10.0/24`, `10.20.20.0/24` | PASS `V-058`, `V-104`; FAIL `V-003`, `V-006`, `V-013`, `V-057`, `V-071`, `V-107`. Banner trap, dynamic-trunk → access last-wins, ACL 101 telnet blast, CDP to Forti and SONiC. 2 pass / 6 fail / 20 manual review. |
| `forti-dmz-02.cfg` | FortiOS / `forti-dmz-02` | `10.20.10.0/24`, `10.20.40.0/24`, `172.16.99.0/24` | PASS `V-006`, `V-013`, `V-058`, `V-107`; FAIL `V-003`, `V-057`, `V-071`. `.cfg` upload, repeated `allowaccess` (last wins), `http` must not fire from `https`, `admintimeout 0`, SNMP public, syslog. 4 pass / 3 fail / 21 manual review. |
| `juniper-core-03.txt` | Juniper / `juniper-core-03` | `10.20.30.0/24` | All six semantic controls PASS (`V-003`, `V-006`, `V-013`, `V-058`, `V-071`, `V-107`), no fails. `delete` statements and later `v2`/`secret` lines supersede earlier weak lines; LLDP neighbor resolves to the Cisco node. 6 pass / 22 manual review. |
| `aws-vpc-04.json` | AWS / `aws-vpc-04` | ENI `10.20.10.9` | PASS `V-058`; FAIL `V-003`, `V-071`, `V-108`. `SecurityGroups` + `NetworkAcls` + `FlowLogs` JSON, `0.0.0.0/0` on 23/80/3389/all, restricted 22, joins the DMZ subnet. 1 pass / 3 fail / 24 manual review. |
| `sonic-leaf-05.json` | SONiC / `sonic-leaf-05` | `10.20.20.0/24` | PASS `V-006`, `V-058`; FAIL `V-003`, `V-057`, `V-071`. `config_db.json`-style `DEVICE_METADATA`, `INTERFACE`, `FEATURE`, `ACL_TABLE`, `SYSLOG_SERVER` parsing. 2 pass / 3 fail / 23 manual review. |

`manual_review` on the remaining controls is expected: those checks require live, host, inventory or external-service evidence and must not be turned into passes by a config upload.

## Verification checklist

- **Upload/ingest:** five devices appear with the vendors above; per-session hash chain reports intact; validation reports no session or brain-state errors.
- **Topology:** triangle on `10.20.10.0/24` (Cisco ↔ FortiOS ↔ AWS), edge on `10.20.20.0/24` (Cisco ↔ SONiC), CDP edges Cisco → FortiOS and Cisco → SONiC, LLDP edge Juniper → Cisco. Juniper has no subnet peer.
- **Blast paths:** Cisco `V-003`/`V-071` via ACL 101 → `10.20.10.0/24`; FortiOS `V-003`/`V-071` via `port1` `allowaccess ... http telnet`; AWS four `V-108` SG-ingress paths; SONiC per-interface paths on `Ethernet0`/`Ethernet4`; Juniper none.
- **Remediation:** stored-artifact plans for Cisco `V-003`, `V-013`, `V-057` produce reviewable unified diffs; AIC preview for `aws-vpc-04` rewrites `0.0.0.0/0` to a least-privilege CIDR. Nothing is auto-applied — re-upload a reviewed file to record a new assessment.
- **Evidence honesty:** pasted `Device ID:` lines and JSON metadata lines appear as unrecognized/topology context and are never scored. Banner contents are excluded from the semantic baseline.

### Deliberate stress case: `V-006` on Cisco

The Cisco file contains both `ip ssh version 1` and a later `ip ssh version 2` outside the banner. The baseline adapter resolves last-command-wins to SSHv2, but the newer text-observations layer records any non-banner SSHv1 directive as explicit risk, so the final `V-006` verdict is **FAIL** while the finding detail still cites the SSHv2 baseline evidence. The Juniper file contains the equivalent v1 → v2 sequence, and its observation rules correctly clear the risk, so `V-006` is **PASS** there. Keep both files: they make this precedence difference visible in a single session.
