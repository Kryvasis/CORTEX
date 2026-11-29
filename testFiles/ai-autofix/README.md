# AI auto-fix verification pack (synthetic — never deploy)

Five upload fixtures for the **Training → AI auto-fix** flow. They are deliberately hardcore: known insecure directives, banner traps, last-wins sequences, repeated directives, injection-looking suffixes, custom vendor knobs and cloud JSON — but they also include the narrow set of lines the verified auto-fix catalog is allowed to draft.

Nothing here changes a device. Auto-fix only saves governed `draft` rules; a **different named reviewer** must approve them before parsing changes.

## Run it

1. `make start`, open the workspace, go to **Upload & collect**.
2. Session name: `autofix-demo` (any valid name works).
3. Upload all five config files in this folder at once (not this `README.md`; the picker filters it out). Leave vendor on `auto` — the files detect as Cisco, FortiOS and AWS.
4. Open **Training → AI auto-fix**. Use **Preview** first, then **Run** if you want drafts written.

Verified in a throwaway session root with the Java ingestor and the Flask endpoint:

| Mode | Expected summary |
| --- | --- |
| Preview (`apply: false`) | `total: 87`, `previewed: 9`, `needs_review: 78`, `already_known: 0`, `failed: 0` |
| Apply, current repo map (has the seeded `ip ssh version 2` draft) | `total: 87`, `auto_fixed: 2`, `already_known: 7`, `needs_review: 78`, `failed: 0` |
| Apply, empty training map | `total: 87`, `auto_fixed: 3`, `already_known: 6`, `needs_review: 78`, `failed: 0` |

The `already_known` count is expected: auto-fix drafts are deduplicated by **vendor + pattern**, and the three Cisco safe patterns repeat across the three Cisco files.

## Files

| File | Vendor / device ID | Auto-fix contribution |
| --- | --- | --- |
| `autofix-cisco-core-01.txt` | Cisco / `autofix-cisco-core-01` | Primary positive case: `ip http secure-server`, `ip source-route`, `ip ssh version 2`; banner trap and three custom negative controls. |
| `autofix-cisco-agg-02.txt` | Cisco / `autofix-cisco-agg-02` | Same safe patterns again (dedupe check), plus negations, trailing text and a custom policy line that must stay in review. |
| `autofix-cisco-dmz-03.cfg` | Cisco / `autofix-cisco-dmz-03` | `.cfg` upload carrying the safe patterns and close-looking traps. |
| `autofix-fortios-04.cfg` | FortiOS / `autofix-fortios-04` | Negative control: `allowaccess`, `admintimeout`, SNMP and syslog are already known; custom knobs stay in human review. |
| `autofix-aws-05.json` | AWS / `autofix-aws-05` | Negative control: cloud JSON keys are unrecognized but have no verified safe fix, so AI must not draft them. |

## Drafts you should see

| Source line | Control | Governed baseline field |
| --- | --- | --- |
| `ip http secure-server` | `V-071` | `management_plane.http_secure_only` |
| `ip source-route` | `V-003` | `management_plane.source_route_enabled` |
| `ip ssh version 2` | `V-006` | `management_plane.ssh_version` |

`ip ssh version 2` already exists as a draft in `config/vendor_training_map.json`, so in the normal repo it reports as **already queued** rather than a new draft. The other two are normally drafted once each.

## Lines that must stay in manual review

- `no ip source-route`, `transport input ssh` — negations/remediations are not positive insecure directives.
- `ip source-route; curl http://example.invalid`, `ip http secure-server; curl http://example.invalid`, `ip http secure-server extra` — appended text fails the anchored catalog pattern.
- `platform hardware qfp active feature firewall datapath`, `cortex-ai ...`, `set custom-hardening-profile strict` — no verified safe fix exists.
- FortiOS `set hostname`, `set admin-sport`, `set status`, `set server`, `set name public` — unrecognized but outside the safe catalog.
- AWS JSON keys such as `Owner`, `ChangeTicket`, `Notes`, `IpProtocol`, `ToPort` — unrecognized but outside the safe catalog.

## Why only Cisco lines are drafted

The Java ingestor marks a line as unrecognized only when neither the active training map nor the per-vendor known-pattern set matches it. Most catalog rules (`allowaccess`, `admintimeout`, `disable-http`, JunOS `set system ...`, `logging host`, plain `ip http server`, `transport input telnet`, `exec-timeout`) are already known, so they never reach auto-fix. The FortiOS and JSON fixtures prove that boundary: they generate plenty of `needs_review` lines and zero drafts.
