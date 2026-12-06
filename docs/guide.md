# Ark guide

For technicians. Ark runs on this PC only (127.0.0.1); files stay in memory and are never saved or sent.

## 1. What Ark does

Reads a firewall configuration, builds a vendor-neutral model, and writes the same policy for another box. Any of six vendors to any other: FortiGate, Sophos Firewall, Cisco ASA, Palo Alto PAN-OS, Huawei USG, SonicWall. FortiGate to FortiGate keeps a dedicated engine (full restorable config, hardware-aware). Every other pair goes reader, model, writer.

Ark never drops a config item silently: each source item gets a ledger row. Where a target would reject something, Ark leaves it out and says so, rather than writing a line the device refuses.

## 2. The 5 steps

1. **Source.** Drop the old box's export (see section 3). The Summary opens.
2. **Target.** Pick the target vendor. Optional: drop a backup of the new box so Ark knows its real port names (needed for a full FortiGate to FortiGate config).
3. **Map.** Old port to new port (and zone / nameif). Set options: sections to carry, discard unreferenced objects, interfaces imported off, NAT mode, first policy id.
4. **Review.** Resolve every action-required item (table in section 5). Type VPN pre-shared keys. Check the ledger.
5. **Export.** Download the files (or all.zip with report and ledger), load them on the device (section 4), then paste the device's errors into **Device errors** on the Export page and fix what it lists.

**Hit counts** (ASA, FortiGate, PAN-OS source; section 3 says what to paste): Summary > Hit counts. A Hits column appears and never-hit rules show in the rule analysis. FortiGate: paste the counts of the VDOM you are converting; a paste that mixes VDOMs is refused.

**Rule analysis** (Review): besides shadowed / redundant rules, **Merge suggestions** lists rules that could be one (information only; nothing is merged), and the ⇄ button (or right-click a rule) shows a rule before and after conversion.

**Batch** (Home > Batch): many configs to one target vendor in one zip: a folder per file with the outputs, report.html and report.json, plus summary.csv. Interfaces get Ark's suggested ports, or the ports of an ark-ifmap.txt you add. Read the **notes** column: VDOMs or contexts not read, interfaces with no port (rules on them are written disabled), other items left to do. Map lines that matched no interface in any file are listed (map-unused.txt in the zip).

## 3. Export the config from the old device

| Vendor | How | File Ark reads |
|---|---|---|
| FortiGate | GUI: admin menu top right > Configuration > Backup (older 6.x/7.0: System > Configuration > Backup). Choose a local PC, **no encryption password**. CLI: `execute backup config tftp <file> <server>` (also ftp, sftp, usb). Multi-VDOM: pick the VDOM on Home (default: the first VDOM with policies); the others are noted. Hit counts: `diagnose firewall iprope show 100004 <policy ids>` in that VDOM, the REST monitor JSON (`/api/v2/monitor/firewall/policy`) or the policy list CSV export. | `.conf` (6.x and 7.x) |
| Sophos Firewall | Backup & firmware > Import export > Export full configuration > Export. Tick sensitive data only if you need it; Ark never reads keys. SFOS v18+. | `.tar` (holds `Entities.xml`) or `Entities.xml` |
| Cisco ASA | `show running-config` in privileged EXEC (terminal logging to a file, or `copy running-config tftp:`). ASA 8.3+ / 9.x. For hit counts also save `show access-list` (Ark merges them). Multi-context: the system config only lists the contexts; load each context's own config (`changeto context <name>`, then `show running-config`). FTD LINA output is tolerated. | `.txt` / `.cfg` |
| Palo Alto | Device > Setup > Operations > Export named configuration snapshot. Or CLI: `set cli config-output-format set` then `show` (set format), or `show config running` (brace format). PAN-OS 10.x-11.x, one vsys. Hit counts: `show rule-hit-count vsys vsys-name vsys1 rule-base security rules all` (or its XML API answer). | XML, set text or brace text |
| Huawei USG | CLI: `display current-configuration`, save the terminal output. Or the saved `vrpcfg.cfg` / `vrpcfg.zip` from the CF card (FTP/SFTP) or Web UI System > Configuration File Management > Export (Current Configuration). USG6000 / 6000E / 6000F, V500/V600. | `.cfg`, `.txt`, `vrpcfg.zip` |
| SonicWall | UI: Device > Settings > Firmware & Settings > Export Settings (`.exp`). Or CLI `show current-config` (first `cli screen length session 1600`) / `export current-config cli ...`. SonicOS 6.5 / 7.x. Encrypted 8.x exports cannot be read: export unencrypted. | `.exp`, E-CLI text |

Backups hold secrets. Run **Sanitize** (section 6) before sending a file to anyone.

## 4. Load Ark's output on the new device

Always take a fresh backup of the target first. Load into a lab or maintenance window; interfaces and VPNs arrive off or with RANDOM keys by default.

| Vendor | Load | Commit / save | Read the errors |
|---|---|---|---|
| FortiGate (from another vendor) | Console/SSH: paste the numbered section files in order (README-load-order.txt). `#` lines are comments. | Takes effect as pasted; no reboot needed. | `diagnose debug config-error-log read` **before any reboot**. Paste its output into Ark's error import. |
| FortiGate (FGT to FGT) | Restore file A: admin menu > Configuration > Restore (reboots), or `execute restore config tftp <file> <server>`. Or paste the CLI sections. | Restore reboots the unit. | Same command, before rebooting after a paste. |
| Sophos Firewall | Backup & firmware > Import export > Import: choose Ark's `.tar` > Import. Target firmware and patterns same or newer; at least as many ports as the file names. Needs the master key prompt only for sensitive-data exports. | Applied on import. Imported objects are matched by name: existing ones are overwritten, missing created, nothing deleted. | Log viewer, Admin log. Copy the failed-object lines into Ark's error import. |
| Cisco ASA | Console/SSH: `conf t`, then paste the numbered files in order (README-load-order.txt). Paste a few sections at a time. `!` lines are comments. | Nothing is permanent until `write memory`. | ASA prints `ERROR:` / `% Invalid input` straight after the offending line: copy the whole session output. Then `show running-config`, `packet-tracer`. |
| Palo Alto | Operational mode: `set cli scripting-mode on` (without it the paste buffer is about 20 lines), `configure`, paste the numbered files in order. They hold commands only: the CLI rejects `#` lines. | `validate full`, then `commit`. | `validate full` / commit job output and the CLI's `Invalid syntax` / `Validation Error` lines. Paste into Ark's error import. |
| Huawei USG | `system-view`, paste the numbered files in order (README-load-order.txt); leave with `return`. | `save` (Y). Nothing survives a reboot before that. | Lines starting `Error:` after each pasted command (`display current-configuration` to confirm). Paste the console log. |
| SonicWall | SSH or console: `configure`, paste the numbered files in order, without the `#` lines. Or put the combined script on an FTP server: `import cli ftp://user:pass@host/file.txt merge best-effort` from config mode. | Each part ends with `commit`; answer yes when asked. Reboot only if the device asks. | Errors print in the command output (a conflict with an existing object stops that line). Edit the file, remove the offending line, rerun. Paste the output into Ark's error import. |

How to use the error import: on the Export page open **Device errors**, pick the vendor and paste the device's output as is. Ark matches each error line to the ledger row of the object it concerns and flags it. Fix on the device or change the choice in Review, then export again. Unmatched lines are kept in the list so nothing is lost.

## 5. Review gate and ledger statuses

Export unlocks when every action-required item is marked **fixed** or **accepted**. You can export anyway; the report then records "unresolved at export".

| Status | Meaning | Needs you? |
|---|---|---|
| converted | Written as read | No |
| changed | Written, but renamed, flattened, or reshaped (e.g. nested group flattened, name shortened) | Check, auto-resolved |
| partial | Written with part of its content (e.g. one NAT entry, ports only) | Yes: check what is missing |
| disabled | Written switched off (user rules, schedules, interfaces off by default, negated rules) | Yes: enable after check |
| manual | Not written; noted. Build it by hand | Yes |
| unsupported | The target cannot hold it | Yes: decide a substitute |
| ignored | Deliberately left out (option, built-in default, unreferenced object) | No |
| skipped | Not carried by a chosen option (section skipped) | No |

`# Error:` / `# Warning:` marks sit next to the lines they concern in the combined review file (PAN-OS: only in that file). Rows are also in ledger.csv, not-converted.csv and report.json.

**Equivalence tab.** Each difference has a cause, and the chips count them. **Unexplained** rows come first: nothing in the ledger explains them, so check those rules by hand. **Shared zone**: the map puts two source interfaces into one target zone or port, so a rule written for one now also matches the other; give them separate zones in the map. **In the ledger**: the rule is already a ledger row (disabled, partial, manual, unsupported, skipped), so the difference is expected until you fix that row. A partial row never explains traffic the output allows and the source denied.

## 6. Sanitize

Makes a copy of any config Ark reads safe to share: removes passwords, keys, certificates and serials; scrambles IP addresses with a prefix-preserving keyed mapping (same subnet stays same subnet; private stays private; masks, 0.0.0.0, loopback, multicast left alone); replaces names, comments and e-mail addresses. The key is random per run, so nothing can be mapped back. The sanitized file still converts the same way. Works for all six vendors; a SonicWall `.exp` is decoded, cleaned and re-encoded. Check the result by eye before sending.

## 7. Known limits per vendor

Ark's support matrix (Home, once source and target are chosen) shows the exact rows and counts for your pair and file. In general:

- **FortiGate.** Source: policies, VIPs, pools, central SNAT read. Not read cross-vendor: DNS, NTP, admin, certificates, HA, SNMP, logging, LDAP/RADIUS, DHCP servers, SD-WAN rules. Policy routes, SSL VPN, dial-up VPN, security profiles are noted only. As a target: IPsec keys are never carried (RANDOM or typed on Review); FortiGate to FortiGate carries all of it, tunnel-mode SSL VPN removed on 7.6.3+; ENC secrets load only with private-data-encryption off.
- **Sophos Firewall.** Groups are flat (nesting flattened). Site-to-site IPsec: written policy-based and imported inactive, key typed on Review (else a placeholder); route-based (any/any) and dial-up tunnels by hand. Schedules, users, security profiles, SSL VPN, DHCP, routing protocols: noted, build on the box. Interfaces and zones imported off / ping+DNS access only. Rules that use users or schedules arrive disabled. DNAT = NAT rule plus public host; check rule and NAT order.
- **Cisco ASA.** No zones (zones expand to member interfaces), no per-rule destination interface (derived from routes; out ACLs partly disabled). Written ACLs bind per source interface. NAT: dynamic/static/twice NAT after-auto; one port per static PAT rule. Time ranges, users, inspection policies, AnyConnect, dynamic crypto maps, DHCP, failover: not carried. The implicit higher-to-lower permit is not synthesised unless you choose it.
- **Palo Alto.** One vsys, virtual router `default`. Rules are port-based (application any); App-ID / URL category / HIP rules read from PAN-OS arrive disabled elsewhere. ICMP rules split off; ICMP and IP protocols as App-ID. NAT per egress zone; port-changing DNAT warns (check original vs translated port). No CLI comments. DH 15/16/21 need 10.2+ and IKEv2.
- **Huawei USG.** Security-policy generation only (V500/V600); older `policy interzone` (V300) is not converted. Root system only. Interfaces shut down by default. Address and service sets: check names. Custom FQDN (domain-set), schedules, users: by hand. Negated rules written disabled. Route-based IPsec (any/any) by hand; Eth-Trunk members by hand.
- **SonicWall.** `.exp` route keys are undocumented: routes are read from observed keys and each must be checked. One zone pair per rule; both-side NAT, built-in default rules not carried. As a target Ark writes SonicOS 7 E-CLI only (never `.exp`). Site-to-site VPN policies are written (one proposal per phase, bound to the WAN port's zone; key typed on Review, else RANDOM and disabled); route-based (tunnel-interface) VPNs, zones with custom settings and security services by hand. Encrypted 8.x exports not readable.
- **All.** IPsec pre-shared keys are never read; certificates, admin accounts, SNMP, logging, HA and dynamic routing are mostly not carried. App control, IPS, AV, web filter profiles are listed per rule, not rebuilt. IPv6 is mostly noted, not written.

## 8. Pre-cutover checklist

- [ ] Fresh backup of the new box saved off-box; console access and a rollback path ready.
- [ ] Review gate clear; ledger rows with status manual / unsupported / partial / disabled read and planned.
- [ ] Interface map checked, management port and your own access path verified (no lock-out).
- [ ] VPN keys typed from the peers or the old box (they were never copied); peer-side settings match.
- [ ] Output loaded in a lab or maintenance window; device error output pasted into Ark's error import and cleared.
- [ ] Disabled rules and interfaces reviewed and enabled one by one; security profiles, users, schedules rebuilt.
- [ ] Rule order and NAT order compared with the old box; rule analysis (shadowed, redundant) run.
- [ ] DHCP, DNS, NTP, SNMP, logging, admin accounts, certificates, HA set by hand.
- [ ] Test traffic per zone pair, VPN up, routes and default gateway; compare hit counters.
- [ ] Save/commit on the device (ASA `write memory`, Huawei `save`, PAN-OS `commit`, SonicWall `commit`); take a post-change backup.
- [ ] Keep the migration report and all.zip with the change record.
