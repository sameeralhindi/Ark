# Hit counts, multi-VDOM FortiGate, multi-context ASA - research notes (Dec 2026)

Formats behind `fortigate_ir.parse_hitcounts`, `paloalto.parse_hitcounts`, `fortigate_ir.vdoms`/`read(opts["vdom"])`
and `asa.contexts`. Test samples in test_fortigate_ir.py / test_paloalto.py / test_asa.py are written from these.

## FortiGate policy hit counts (FortiOS 6.x-7.x)
| Source | Shape | Ark |
|---|---|---|
| CLI `diagnose firewall iprope show 100004 <id> [<id> ...]` (`00100004` also works; inside `config vdom` / `edit X` on multi-VDOM) | 6.x: one line `idx=2 pkts/bytes=144967/135758174 asic_pkts/asic_bytes=0/0 flag=0x0 hit count:663` [3]. 7.x: one field per line, `idx:2`, `pkts:22540 (8 per-day values)`, ... `hit count:822 (...)`, `first hit:... last hit:...`, `established session count:N` [1][2][4]. The first number is the total; the bracket is the 7-day rolling counter [5]. | read; idx = policy id (GUI "ID", not "Seq.#") [4] |
| same, policy with no hits | 7.x prints the block without a `hit count` line (counters cleared, or "stuck packets" with 0 hits) [2] | a block with counters and no hit count line = 0 |
| other groups | `00100001` = local-in policies [4] | skipped when the echoed command names another group |
| `diagnose firewall iprope list 100004` | no hit counts (reported on 7.4.3) [6] | not a source |
| `get firewall policy statistics` | does not exist in the sources found; there is no one CLI command for all policies, it takes a list of ids [4][6] | - |
| REST `GET /api/v2/monitor/firewall/policy/?vdom=X` | JSON `results: [{policyid, active_sessions, bytes, packets, last_used, first_used, hit_count, session_count, ...}]`, times in epoch seconds [7][8] | read (any dict with `policyid` + integer `hit_count`) |
| GUI Policy & Objects > Firewall Policy > Export > CSV / JSON (7.0.2+) | the visible columns; add Hit Count via Configure Table [9][10]. Exact header row not published; users report an empty Hit Count column on 7.2.7 [11] | CSV: header row with `ID` (or Policy ID / policyid) and `Hit Count` (or Hits / hit_count); "1,234" accepted; empty cells left out, never read as 0 |
Caveats [5][12]: counters reset on reboot on diskless units; hit count moves per new session, not per packet; Last Used
/ Hit Count can lag behind long sessions.

## PAN-OS rule hit counts (Policy Rule Hit Count; the pan.dev sample dates from 2019, still the 10.x/11.x command)
`show rule-hit-count vsys vsys-name vsys1 rule-base security rules all` [13][14]: fixed-width table, header
`Rule Name` (64 wide: names may hold spaces, max 63 characters) `Hit Count` `Last Hit Timestamp` `Last Reset Timestamp`
`First Hit Timestamp` `Rule Create Timestamp` `Rule Modify Timestamp`, a dashed line, then one row per rule; unset times
show `-`. XML API (`type=op`, cmd `<show><rule-hit-count><vsys><vsys-name><entry name='vsys1'><rule-base><entry
name='security'><rules><all/></rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>`) answers
`response/result/rule-hit-count/vsys/entry[@name]/rule-base/entry[@name='security']/rules/entry[@name]` with
`latest`, `hit-count`, `last-hit-timestamp` (epoch, 0 = never), `last-reset-timestamp`, `first-hit-timestamp`,
`rule-creation-timestamp`, `rule-modification-timestamp` [13]. Ark keys counts by rule name (paloalto.py rule ids
are positions).

## FortiGate multi-VDOM backups
`config vdom` (names) / `config global` (system global, system interface for every VDOM, HA, admins...) / `config
vdom` with `edit <name>` blocks holding that VDOM's firewall, router and VPN tables. Every interface in the global
table carries `set vdom "<name>"` (also single-VDOM backups print `set vdom "root"`). Inter-VDOM links are
`type vdom-link` interfaces `<link>0`/`<link>1`, one end in each VDOM (fixtures/fortigate/fgt72-hq-vdom.conf).
Ark reads the global tables plus one VDOM; interfaces only when `set vdom` names that VDOM.

## ASA multiple-context mode
The system execution space config (`ASA Version x <system>`) has `admin-context <name>` and per context
`context <name>` / ` allocate-interface <phys> [<mapped name>]` / ` config-url disk0:/<name>.cfg` (allocate-interface
before config-url), optional `description`, `member <class>`, `join-failover-group n` [15][16][17]. Rules, objects and
NAT live only in each context's own config (`changeto context <name>`, `show running-config`; header
`ASA Version x <context>`), which reads like a single-mode config. Ark cannot fetch a context config from a device.

## Sources
1. Fortinet KB 271288 "How to check which firewall policy was last used" - community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-check-which-firewall-policy-was-last-used/ta-p/271288
2. Fortinet KB 423811 "Rectify issues where the hit count ... shows zero but has a non zero byte count" - community.fortinet.com/t5/FortiGate/Technical-Tip-Rectify-issues-where-the-hit-count-in-a-Firewall/ta-p/423811
3. Fortinet KB 190285 "How to reset the firewall policy counter field" (FortiOS 6.0) - community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-reset-the-firewall-policy-counter-field/ta-p/190285
4. Fortinet KB 111903 "How to check the Hit Count, First hit, Last hit ... through CLI and GUI" - community.fortinet.com/fortigate-3/technical-tip-how-to-check-the-hit-count-first-hit-last-hit-and-established-session-count-for-single-or-multiple-firewall-policies-through-cli-and-gui-111903
5. FortiOS 7.0.4 Administration Guide, "Seven-day rolling counter for policy hit counters" - docs.fortinet.com/document/fortigate/7.0.4/administration-guide/290923
6. Fortinet forum "FortiOS CLI for Firewall Policy Usage & Hit Counts" (7.4.3) - community.fortinet.com/support-forum-92/fortios-cli-for-firewall-policy-usage-hit-counts-187918
7. Fortinet KB 187547 "How to find unused (no hit count) policy in FortiGate via API" - community.fortinet.com/fortigate-3/technical-tip-how-to-find-unused-no-hit-count-policy-in-fortigate-via-api-187547
8. Fortinet forum "Command to output traffic statistics for each policy" (sample monitor JSON) - community.fortinet.com/support-forum-92/command-to-output-traffic-statistics-for-each-policy-57011
9. Fortinet KB 94100 "How to export IPv4 policies from FortiGate to Excel" - community.fortinet.com/fortigate-3/technical-tip-how-to-export-ipv4-policies-from-fortigate-to-excel-94100
10. Fortinet forum "Possibility of extracting the firewall policies with complete details" (7.0.6) - community.fortinet.com/support-forum-92/possibility-of-extracting-the-firewall-policies-with-complete-details-111943
11. Fortinet forum "After exporting firewall rules in excel hit count column is ..." (7.2.7) - community.fortinet.com/t5/Support-Forum/After-exporting-firewall-rules-in-excel-hit-count-column-is/m-p/301354
12. Fortinet KB 392430 "Last Used and Hit Count do not increase while sessions are still being handled" - community.fortinet.com/t5/FortiGate/Technical-Tip-Last-Used-and-Hit-Count-do-not-increase-while/ta-p/392430
13. pan.dev tutorial "Rule hit counts" (CLI table, XML API request and answer) - pan.dev/panos/docs/tutorials/rule-hit-counts/
14. PAN-OS Device Telemetry metrics reference, "Security Policy Usage and Hit Count" - docs.paloaltonetworks.com/pan-os/u-v/pan-os-device-telemetry-metrics-reference/device-health-and-performance/metric-dt-dhp-159
15. Cisco ASA 7.2 configuration guide, "Adding and Managing Security Contexts" - cisco.com/en/US/docs/security/asa/asa72/configuration/guide/mngcntxt.html
16. Cisco ASA 8.3 configuration guide, "Configuring Multiple Context Mode" - cisco.com/en/US/docs/security/asa/asa83/configuration/guide/contexts.html
17. Cisco TechNote 200353 "ASA Multi-Context Mode Remote Access" - cisco.com/c/en/us/support/docs/security/asa-5500-x-series-firewalls/200353-ASA-Multi-Context-Mode-Remote-Access-A.html

## VDOMs (2026-12-05)
Policy ids repeat across VDOMs. A REST answer for `vdom=*` is a list of per-VDOM answers, each with a `vdom` key; Ark
keeps only the objects of the VDOM the model reads (`m["vdom"]`, else `root`), refuses a paste that holds only other
VDOMs, and refuses any paste (CLI, JSON or CSV) where one policy id has two different counts, since the CLI and the
GUI export do not say which VDOM a block came from. Before this, the last entry won, so another VDOM's 0 could mark a
live rule as never hit.
