# 17 - Palo Alto Expedition, Check Point SmartMove and other migration/cleanup tools

Research date 2026-12-03. Evidence key: [V] = read on a fetched page this session (URL cited). [S] = seen only in a search-result snippet. [U] = unverified: from general knowledge or the owner's feature list, NOT confirmed by a page I could open. Most live.paloaltonetworks.com and community.checkpoint.com pages return HTTP 403 to automated fetch, so the Expedition user guide v1.2 and the SmartMove release-note threads could not be read directly. Treat [U] items as leads to confirm, not as documented behaviour.

## 1. Palo Alto Networks Expedition

### Status
- End of life: no support from January 2025 for both Expedition 1.x and 2.x branches; core functions move to Strata Cloud Manager (cleanup/optimisation for SCM-managed configs) and to PA Professional Services "Migration Factory". [V] https://pan.dev/expedition/docs/
- TAC never supported it; community best-effort only. [S] https://live.paloaltonetworks.com/t5/expedition-articles/what-is-expedition/tac-p/221965
- Lesson: the market leader's free tool is abandoned. A maintained, offline, free tool has a real gap to fill.

### Lineage and architecture [V] https://pan.dev/expedition/docs/
- 5th generation of the PA migration tool. Migration Tool 3 added App-ID/User-ID policy; Expedition 1.x added an ML module that generates security policy from traffic logs and a Best Practices Assessment; 2.0 focused on performance and automation.
- 2.0 is containerised: expedition-api (Laravel/Apache, web UI, PHP agents), RabbitMQ (long jobs: pull configs from devices, reverse DNS, CSV traffic-log processing), MariaDB (one database per project `exp_XX`, plus RBAC db), parsers container (no persistence, wiped after each migration).
- Needs Docker/VM. Heavy install is a known complaint; Ark's single exe is a strength.

### Supported sources (beta matrix) [V] https://pan.dev/expedition/docs/
- Check Point R75/R77/R80+; Cisco ASA 8.2, 8.4, 9.0, 9.1, 9.2, 9.6 (only vendor with VPN listed); FirePower (ASA syntax only); FortiGate 4.0/5.0/6.0; Juniper ScreenOS and Junos 11.4/12.1/12.3.
- Converted object types: address objects, address groups, service objects, service groups, security policy, NAT policy, L3 interfaces, static routes. Not VPN (except ASA), not VDOM-aware in practice. Vendor matrix page: https://live.paloaltonetworks.com/t5/expedition-articles/expedition-supported-3rd-party-vendor-matrix/m-p/336922 [S]
- User guide warns results must always be reviewed by someone who knows both vendors. [S]

### Workflow (official PA best-practice doc) [V]
https://docs.paloaltonetworks.com/best-practices/10-1/best-practices-for-migrating-to-application-based-policy/best-practices-for-migrating-to-application-based-policy/migrate-a-port-based-policy-to-pan-os-using-expedition
1. Review legacy config first: disabled interfaces, same-security-level traffic, IPsec tunnel state, pre-shared keys.
2. Create a Project (each project = its own database).
3. Import the source config; inspect Expedition logs/events; fix and re-import until clean.
4. Import a PAN-OS Base configuration (factory default or from the target device; match target PAN-OS version; update content first). The first PAN-OS config imported becomes Base by default. [S] user guide
5. Clean up the migrated config: remove/replace invalid service objects (ICMP/ping to App-ID); remove invalid and unused objects; merge duplicates; remove disabled rules; rename interfaces to PAN-OS names; rename zones to purposeful names and confirm zone-to-interface mapping; migrate static routes in bulk.
6. Merge the cleaned config into the Base config by drag-and-drop of objects.
7. Re-check for duplicates created by the merge.
8. Clear ARP caches on neighbours and the firewall (`clear arp all`) before cutover.
9. Output: "Generate XML & Set Output"; load via XML import, `load config partial`, or push via API when the device is connected to Expedition.
10. Post-migration: Policy Optimizer converts port-based to App-ID rules.

### Interface / zone mapping [S] user guide v1.2 https://live.paloaltonetworks.com/t5/expedition-articles/expedition-user-guide-v1-2/ta-p/285157
- Imported interface names rarely fit PAN-OS naming; a "Remap" button renames an interface everywhere in the config, including references and subinterfaces.
- Zones are auto-named on import; users can create zones manually and assign interfaces. Release notes mention bulk interface changes and zone-assignment fixes (MT-2605, MT-2665).

### Cleanup features
Verified in snippets [S] (forum answers, https://live.paloaltonetworks.com/t5/expedition-discussions/merging-duplicate-objects/m-p/480034 and https://live.paloaltonetworks.com/t5/Expedition-Discussions/Shadowed-Rule-clean-up-Expedition/m-p/295457):
- Dashboard shows duplicate-object counts; open it, select address objects, right-click, Merge, choose "by name and value" or "by value".
- Unused-object detection is a status indicator (green dot) that must be re-clicked to recalculate after each cleanup action.
- Rule merge with filters; hint: start from rules with same From/Source/To/Destination.
- A 2019 PA answer: merge analysis partly helps with shadowing, but no complete shadowing analysis. Best Practice Assessment does not find mergeable rules or unused objects.
- Use case pages exist for: removing unused objects, bulk-applying Security Profile Groups, listing rules containing a specific subnet. [V] pan.dev/expedition/docs

Named by the owner but NOT confirmed on any page I could open [U]: Rule Enrichment (App-ID via logs, ML-based), Remove unused rules (via hit data), Fix invalid IPs, Rename, Tags, Mark as migrated, Search & Replace, Bulk change, Global search, diff view, Generate set commands, rule hit count. Plausible, but confirm in the user guide PDF before copying exact behaviour.

### Known complaints [S]
- FortiGate imports: VPN tunnels imported as a stray extra interface; NAT/rules/VDOMs/interfaces not always converted (https://live.paloaltonetworks.com/t5/Expedition-Discussions/Migrate-FortiGate-to-Palo-Alto-NGFW-2019/m-p/293142).
- Large configs hang (65k rules stuck at "Reading config files").
- Non-TCP/UDP services become "invalid services"; naming must be fixed by hand.
- Heavy container stack; EOL.

## 2. Check Point SmartMove

### Facts [V] https://github.com/CheckPointSW/SmartMove
- Converts objects, NAT and firewall policy from third-party configs to a Check Point database; generates a Python package that uses the Management API CLI to load policy onto an R80.40+ Management or Multi-Domain server.
- Sources: Cisco ASA, FirePower (ASA syntax), Juniper JunosOS and ScreenOS, FortiOS, PAN-OS, Panorama. Panorama and "Smart Connector" need an extra download from Check Point Support (sk115416) copied into the compressors folder.
- Originally C# WPF; since v9.1 Python 3.7. Best-effort maintenance. Release notes: sk115416.
- One-page guide [S] https://community.checkpoint.com:443/fyrhh23835/attachments/fyrhh23835/taiwan/447/1/SmartMoveOnePage.pdf: export source config, run SmartMove, review converted output, run output shell scripts on the new management, Install Policy. Minimum versions: ASA 8.3+, SRX Junos 12.1+, SSG ScreenOS 6.3+, FortiOS 5.x+.

### CLI [S] https://community.checkpoint.com/t5/SmartMove/SmartMove-new-version-June-2021-update-2/td-p/122010
- `SmartMove.exe -s config -v vendor -t target_folder [-d domain] [-n true|false] [-k true|false] [-l LDAP_account_unit] -f json|text`
- Vendors: CiscoASA, JuniperSRX, JuniperSSG, FortiNet, PaloAlto, Panorama.
- `-n` convert NAT (default true). `-k` skip importing unused objects (default on for Fortinet, Palo Alto, Panorama). `-f` output format JSON (default) or TEXT. `-d` domain (ASA/Juniper only). `-l` LDAP account unit.
- Nov 2021 update [S]: option to generate policy without unused objects; "optimized policy" and SmartAnalyze added (disabled by default). https://community.checkpoint.com/t5/SmartMove/SmartMove-Nov-2021-update/m-p/135669

### Gaps and complaints [S]
- Dynamic routing not handled; bidirectional NAT not always equivalent to the source; no interface-mapping UI (Check Point topology handled afterwards); no real report beyond conversion error/warning output.

## 3. Adjacent tools (analysis and cleanup)

### Cisco Secure Firewall Policy Analyzer and Optimizer [V] https://secure.cisco.com/secure-firewall/docs/policy-analyzer-and-optimizer
- Finds: fully shadowed rules; fully redundant rules; overlapping objects in one rule (host inside its own network); expired rules (time-range ended); mergeable rules (same action, differing source/destination; merge keeps first rule, removes the rest, consecutive rules only); hit-count based dead rules ("Never Hit" = candidate only; check observation period, cleared counters).
- Summary tab: counts per anomaly type, ruleset health charts, hit summary. Remediation staged and undoable before apply; downloadable Optimization Report. "Optimizable %" is an estimate.

### Palo Alto rule usage / Policy Optimizer [S] https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/view-policy-rule-usage.html
- Per-rule hit count, first hit, last hit; unused apps within a rule; counters reset on clear; app-level data needs enhanced application logging.

### Batfish [S] https://batfish.readthedocs.io/en/stable/notebooks/linked/analyzing-acls-and-firewall-rules.html
- `filterLineReachability`: unreachable (dead) lines, with the blocking lines and whether their action differs.
- `searchFilters`: given a flow space and permit/deny, returns flows that match, symbolically (not one flow at a time).
- `compareFilters`: reports line pairs that treat the same flows differently; empty output proves two filters equivalent. Used to verify a refactor/migration did not change behaviour. This is the model for a "source vs converted policy equivalence check".

### Tufin / AlgoSec / FireMon [S]
- AlgoSec classes cleanup candidates as unused, low-use, expired, shadowed, redundant, overly broad, uncertain; one rule can be in several classes; audit first, then act; simulate changes before applying. https://www.algosec.com/resources/unused-firewall-rules
- Tufin: Rule and Object Usage report (unused, fully shadowed), Expired Rules report; duplicate objects common across multi-vendor estates. https://tufin.com/?p=14899 , https://www.tufin.com/?p=33426
- FireMon: recertification workflow where rule owners approve removals. https://www.firemon.com/solutions/firewall-rule-optimization/
- No source found on their vendor-conversion features.

## 4. Features worth copying into Ark (ranked by value to a field engineer)

1. Duplicate-object detection and merge (by value, or name+value), with rewrite of every reference in rules/groups. Expedition's most-used cleanup; preview the count first.
2. Unused-object finder (address, service, groups, not referenced by any rule/NAT/group), with an "exclude from output" switch (SmartMove `-k` default on) and a recalculate step after each cleanup.
3. Interface and zone mapping screen before conversion: source interface to target port, auto-suggested zone names, one-click rename that updates all references (Expedition "Remap").
4. Per-run conversion report: counts converted/skipped/changed, plus an itemised list of unsupported or lossy items (VPN, dynamic routing, VDOM, non-TCP/UDP services, bidirectional NAT) with severity. Neither Expedition nor SmartMove gives a clean one; this is a differentiator.
5. Shadowed / redundant / disabled rule analysis (Cisco optimizer definitions): fully shadowed, fully redundant, overlapping objects in a rule, expired schedule. Report only; flag, never auto-delete.
6. Source-vs-converted equivalence check in the Batfish compareFilters spirit: for sampled/symbolic flows, show lines that now permit/deny differently.
7. Staged-changes review (diff of before/after cleanup) with undo, and a downloadable report (Cisco optimizer).
8. Convert-options panel with safe defaults: convert NAT on, skip unused on, output format (CLI set commands vs JSON/XML), target-version selector.
9. Invalid-service handling: map non-TCP/UDP protocols to a named custom service instead of dropping, and list them (Expedition "invalid services" complaint).
10. Merge-into-base concept: import the target device's current config as a base and add only converted objects/policy, instead of replacing it; second duplicate check after merge.
11. Rule merge suggestions (same action, same source/destination, differing service/dest) on consecutive rules, as suggestions only.
12. Rule hit-count import (optional CSV/log) to mark never-hit rules as review candidates, with the Cisco caveat text about counter resets.
13. Bulk operations: search and replace in names/comments, bulk rename with prefix/suffix, bulk tag, bulk apply security-profile group. [U] confirm Expedition behaviour.
14. Pre/post-cutover checklist output (review disabled interfaces, tunnels up, PSKs, clear ARP) from the PA best-practice doc.
15. Scale test: Expedition hangs at ~65k rules; Ark should handle large configs and show progress.

## 5. Gaps in this note (to close next)
- Expedition user guide v1.2 and release notes: need a browser session or PDF to verify Rule Enrichment, Mark as migrated, Fix invalid IPs, Search and Replace, Bulk change, diff view, set-command output.
- SmartMove sk115416 release notes and exact current option list.
- Official Sophos/Fortinet/Cisco converters are covered by other files in this folder.
