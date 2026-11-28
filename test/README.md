# Topology + remediation demo inputs (synthetic — never deploy)

Five fixtures, one session, full visualization story:

| File | Vendor | Subnet | Expected |
| --- | --- | --- | --- |
| `r1-cisco-vuln.txt` | Cisco | `10.0.5.0/24` + `192.168.20.0/24` | FAIL V-003/V-006/V-013/V-057/V-071; ACL-101 telnet blast path; CDP edge to R2 |
| `r2-cisco-hardened.txt` | Cisco | `10.0.5.0/24` | Mostly PASS (SSHv2, SSH-only VTY, secrets); CDP edge to R1 |
| `r3-fortigate-vuln.txt` | FortiOS | `10.0.5.0/24` (port2) + `192.168.10.0/24` (port1) | FAIL V-071 (port1 `allowaccess telnet`) with per-interface blast; FAIL V-057 |
| `r4-juniper-vuln.txt` | Juniper | `10.9.0.0/24` (isolated) | FAIL V-071/V-057; no subnet edge; global-VTY blast on `ge-0/0/0` |
| `r5-aws-vuln.json` | AWS | ENI `10.0.5.9` | FAIL V-108 (0.0.0.0/0 on 23/80); joins the `10.0.5.0/24` edge |
| `b1-cisco-vuln.cfg` | Cisco | `10.0.6.0/24` (SITE-B) | FAIL V-003/V-006/V-013/V-057/V-071; ACL-102 blast; `.cfg` upload test |
| `b2-fortigate-vuln.cfg` | FortiOS | `10.0.6.0/24` (SITE-B) | FAIL V-071/V-057; shares SITE-B edge with B1 |

## Hardened contrast set (h-series) -- elaborate, near-zero noise

Built almost entirely from recognized, verdict-safe directives. Remaining
unrecognized lines are structural only (hostnames, interface/IP stanzas,
FortiOS config/edit scaffolding, PAN-OS interface stanzas). Verified 2026-11-28:

| File | Vendor | Subnet | Pass | Fail | Unrecognized (all structural) |
| --- | --- | --- | --- | --- | --- |
| h1-cisco-core-hardened.txt | Cisco | 10.0.5.0/24 (joins the vuln mesh) | 5 | 0 | 6: banner, hostname, interface, ip, line vty, transport input ssh |
| h2-juniper-edge-hardened.txt | Juniper | 10.0.12.0/24 + 192.168.30.0/24 | 6 | 0 | 2: the two set interfaces lines |
| h3-fortigate-dmz-hardened.txt | FortiOS | 10.0.13.0/24 | 6 | 0 | 5: config/edit/set ip scaffolding + set server |
| h4-panos-perim-hardened.txt | PAN-OS | 10.0.14.0/24 | 5 | 0 | 2: the two set network interface lines |

Notes: multi-line banners are avoided (ingestor flags banner body lines), so h1
uses a single-line banner motd. h1 reuses 10.0.5.0/24 so one session with r1
shows vulnerable-vs-hardened neighbors on the same edge, blast only on r1.

`.cfg` uploads work the same as `.txt` — the picker accepts `.txt,.cfg,.conf,.log,.xml,.json,.csv`
and the backend validates content, not the extension. Upload the `.cfg` pair into the same
session as the rest to demo a second subnet edge (`10.0.6.0/24` alongside `10.0.5.0/24`).

## Run it

1. `make start` → open workspace → Upload & collect.
2. Session name e.g. `viz-demo`; upload **all five files at once** (bulk upload keeps one session).
3. **Topology** page → load `viz-demo`:
   - Nodes R1/R2/FW1/aws share edge `10.0.5.0/24` (`via: same-subnet …`); J1 has none.
   - Neighbor edges `R1 ↔ R2` (`via: cdp/lldp …`). The pasted `Device ID:` lines show as
     unrecognized — they are topology-only signals, never scored.
   - Node circles colored by pass rate (red R1/FW1/J1/aws, green R2).
4. **Results** page → load `viz-demo` → expand a `fail` row:
   - **Blast path** (`interface → ACL permit → subnet`, `via`, `effect`).
   - **View diff** builds a `git apply`-clean patch from the stored artifact — no paste needed.
5. **Remediation panel** → pick a device, **Preview score** (server-built patched text,
   in-memory, labeled *predicted, not recorded*), then re-upload the fixed file and
   watch **Compare** go green.

## Notes

- R1's `access-list 101 permit tcp any any eq telnet` bound via `ip access-group 101 in`
  is what produces the ACL-permit blast path (`reachable via 101`).
- FW1 `admintimeout 0` + `allowaccess … telnet` on port1 is the FortiOS per-interface blast.
- R2 is the control: hardened Cisco, same subnet, expected PASSes, no blast rows.
