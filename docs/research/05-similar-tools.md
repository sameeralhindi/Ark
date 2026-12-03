# 05 - Similar tools: what to learn from

Scope: FortiConverter, Sophos migration tools, Palo Alto Expedition, Check Point SmartMove, Cisco FMT, open-source FortiGate parsers. Findings come from web searches and page fetches on 2026-12-03. Items marked UNCONFIRMED could not be verified.

## 1. Fortinet FortiConverter (the tool we are replacing)

### Licensing: the engineer's premise may be partly wrong
- A Fortinet community tip says the FortiConverter free license covers FortiGate-to-FortiGate conversion only (Support > Services > FortiConverter > "Get Free License"). Third-party-to-FortiGate conversion needs a paid license. https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-use-FortiConverter/ta-p/342005
- The manual-conversion tip also says "For FortiGate-to-FortiGate conversions, Fortinet offers a free license." https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247
- FortiOS 7.4.0+ can run the migration from the FortiGate GUI. It needs both units under the same FortiCare account, internet access to the FortiConverter server, and a valid FortiConverter Service license on the target. https://docs.fortinet.com/index.php/document/fortigate/7.4.0/administration-guide/819483/migrating-a-configuration-with-forticonverter-new (title and the community summary only; the page body was not readable)
- Action: ask the engineer whether the free FortiGate-to-FortiGate license was checked. Our tool is still valuable (offline, no ticket, no upload of customer configs to Fortinet, summary and clean-CLI outputs). The tool must not promise "replaces FortiConverter" without that check.

### Workflow (Fortinet Conversion Wizard)
Documented steps for third-party sources: create ticket, enter target serial, select vendor, upload source config, choose target FortiOS version, map interfaces, optionally pick a management interface, add comments. https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-use-FortiConverter/ta-p/342005
- Interface mapping is step 3 of the wizard, after Config Information. Table columns: VDOM, Source Interface, FortiGate Interface (editable dropdown or free text), Members, IP-Netmask, Type, Access. Controls: show/hide columns, Import and Export of mappings as a file, "Delete Selected" (documented use: target has fewer interfaces than source). https://docs.fortinet.com/document/forticonverter/7.0.3/online-help/830155
- With several VDOMs, each gets its own mapping table, and one mapping can be applied to all. (From search summary of the 7.x help; not fully confirmed.)
- Conversion Summary page: VDOM mapping, interface mapping, device summary; then "Download Configurations". A separate report feature makes a PDF listing converted and unconverted objects. https://docs.fortinet.com/document/forticonverter/7.0.3/online-help/698494
- Output has two parts: the target model's default config, then a section starting at the line `#migrated config starts`. Manual edits should only touch the second part. https://docs.fortinet.com/document/forticonverter/7.0.4/online-help/288319/requirements
- Source support for FortiGate: FortiOS 5.2+. "Older features might be deprecated and may not be fully converted." https://docs.fortinet.com/document/forticonverter/6.0.1/online-help/220358/supported-vendors-configuration-objects

### Behaviors and gotchas worth copying or avoiding
- It removes or alters settings that can lock you out: `admin-sport`, `admin-port`, `admin-server-cert`, `admin-maintainer`, `manageip`, `config system admin`, `replacemsg`, and the connection interface. These get warning labels. https://docs.fortinet.com/document/forticonverter/6.0.1/online-help/895826/caveats
  Copy: our tool should flag lockout-risk items explicitly and let the user choose keep or drop.
- It does not carry certificates, FortiTokens, or encrypted passwords. Encrypted passwords are overwritten with a placeholder (docs say "12345678" in one page, "123456" for VPN pre-shared keys in another summary; the exact value varies by page and version). Same caveats page; PSK note from https://docs.fortinet.com/document/forticonverter/6.0.0/online-help/110267
  Copy: list every secret that must be re-entered, as a checklist.
- Option "Preserve default admin user password and trusthost settings" exists on the start page. 7.0.4 requirements page, linked above.
- Transparent mode: header `opmode=0` does not change mode; `config system settings` with `opmode transparent` and `manageip` must be present. Same page.
- VDOM source: enable VDOM mode on the target and create VDOMs with identical names first. Same page.
- Import review: warnings and errors per category, a "CLI Comparison" view, error -3 (entry not found, usually interfaces) and -651 (invalid input, command removed by upgrade). Fix interfaces first because one failure cascades. Device command: `diagnose debug config-error-log`. https://docs.fortinet.com/document/forticonverter/6.0.0/online-help/110267
  Copy: make our report cascade-aware (group errors by root cause, interface first).
- Known false success: REST-API import can report success but leave `webfilter profile`, `voip profile`, `firewall profile-protocol-options` incomplete. Caveats page. Lesson: our tool should produce a file/CLI and a verification checklist, not claim success.
- Community complaints: I found no independent user reviews or Reddit threads (UNCONFIRMED). Pain points are inferred from Fortinet's own caveats, the per-ticket process, and the engineer's cost complaint.

### Fortinet's official stance on hand-editing a backup (important for our approach)
- Fortinet officially supports restore only between the same model and firmware. TAC does not support hand-modified files. https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247 and https://community.fortinet.com/support-forum-92/restoration-of-config-files-from-different-hardware-platform-will-work-without-forticonverter-tool-198758
- Manual method: back up the new unit, replace the `#config-version=` header with the new unit's, rename interfaces, then restore. "Changing the configuration file header alone does not convert the complete configuration." Interface references must be updated in: policies, static and policy routes, SD-WAN, IPsec, zones, DHCP servers, VIPs, local-in policies, dynamic routing. Hardware switch / internal switch setup differs per model and must be reviewed. Same tip.
- Implication: our Option 1 output is a "best-effort converted backup". It must warn that a full restore across models can fail with "Invalid configuration file or password required" and that TAC will not support it. Safer default output is a CLI script (Option 2 style) that is pasted into a freshly configured 121G.

## 2. Sophos tools (for the later FortiGate -> Sophos phase)

- Fortinet to Sophos Firewall Migration Assistant: supports Fortinet 6.x/7.x backups with a single VDOM, target Sophos Firewall 21.0+. Migrates interfaces, address objects, service objects, static routes, firewall rules. Not migrated: users, groups, authentication, VPN, dynamic routing, admin settings, Wi-Fi, app rules, syslog, alerts, certificates, passwords. No IPv6. https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant
- Delivered in Sophos Firewall Config Studio (previously partner-portal only). Flow: convert, review Unsupported / Partial / Manual items, then export `Export.tar`; `Entities.xml` inside can be extracted to review; import via Backup & firmware > Import export. Preview and download are blocked until blocking issues are resolved. https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html and https://www.sophos.com/de-de/partner-news/save-time-on-firewall-reviews-and-migrations-with-sophos-firewall-config-studio
- Config Studio auto-maps FortiGate interfaces to Sophos zones by role; rules must be re-checked because Sophos rules are zone-based, not interface-based. Same docs.
- A Sophos community reply says import uses Name as identity, so same-named objects overwrite existing ones. Forum-sourced, UNCONFIRMED. https://community.sophos.com/utm-firewall/lifecycle-and-migration/f/discussions-forums/139664/utm-to-sfos-migration-utility/520470
- Lessons: a three-bucket status (Supported / Partial / Manual / Unsupported) per item, a gate before export, and a plain "what is NOT migrated" list. Sophos's own tool does not do VPN, so a tool that reads and summarizes VPN is already ahead.

## 3. Cisco Secure Firewall Migration Tool (FMT)

- Generates a pre-migration report and a post-migration report (HTML), plus log and "unparsed" file, all in the tool's `resources` folder. https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/b_secure-firewall-migration-tool-best-practices-guide.html and release notes https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/b_cisco-secure-firewall-migration-tool-release-notes-10-0-2.html
- Known weakness: for some sources the pre-migration report omits unsupported objects or objects dropped from ACLs (release-note bug items). Lesson: never silently drop; list everything unparsed.
- Flow: extract, select features to migrate, map interfaces (source -> target physical interfaces), map or auto-create security zones and interface groups, "Optimize, Review and Validate" page with "Optimize Objects and Groups", then push. https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-asa/222707-migrate-asa-to-firepower-threat-defense.html
- Users can untick interface-group auto-creation and keep only zones (community answer). https://community.cisco.com/t5/network-security/firewall-migration-tool-how-to-avoid-interface-group-creation/m-p/5371176
- Best practice guide: dry run first, freeze source changes, back up source, post-migration checks for connectivity, VPN, rules, NAT, logging, SNMP, syslog, NTP, DNS. Best-practices URL above.
- Cisco CDO documents "unused objects" (objects not referenced by another object, ACL or NAT) as part of cleanup. That is CDO, not FMT. https://edge.us.cdo.cisco.com/content/docs/r_optimize_asa_policy.html
- Interface mapping UI details (exact screen) not confirmed; Cisco release notes list a bug showing wrong port-channel details on that page.

## 4. Palo Alto Expedition and Check Point SmartMove

- Expedition: Palo Alto's pan.dev says support ended January 2025 (both branches). Community pages still discuss it, and one mentions a replacement tool; UNCONFIRMED which. https://pan.dev/expedition/docs/
  Concepts reported by community: import config, export unused-objects report, remove unused, clean invalid objects, a Remap function that renames interfaces across the whole config including references and subinterfaces. https://live.paloaltonetworks.com/t5/expedition-migration-tool/ct-p/migration_tool and https://live.paloaltonetworks.com/t5/Expedition-Articles/Expedition-User-Guide-v1-2/ta-p/285157 (page returned 403 on fetch; details come from search summary)
- Check Point SmartMove (open source, includes FortiOS as a source): converts policy and NAT, outputs a Check Point CLI/API script, plus an HTML report listing warnings and errors that must be addressed before the final step. Users report toggling "Convert NAT" off to get past failures. https://github.com/CheckPointSW/SmartMove and https://community.checkpoint.com/t5/SmartMove/SmartMove-First-impressions/td-p/15239
- Lessons: "remap everywhere" as the core interface feature, unused-object report, HTML report with severity, and script output instead of live push.

## 5. Open-source FortiGate parsers and report tools

| Project | Lang | What it does | Notes |
|---|---|---|---|
| fgpoliciestocsv (maaaaz) https://github.com/maaaaz/fgpoliciestocsv | Python/Perl | Policies, groups, addresses, services to CSV | Policy columns: id;srcintf;dstintf;srcaddr;dstaddr;action;schedule;service;logtraffic-app;webcache;nat. Empty `action` means deny (implicit). Address script IPv4 unicast only. Output `utf-8-sig` for Excel. No VDOM mention. |
| Fatal-Halt/FortiGate-Config-Parser https://github.com/Fatal-Halt/FortiGate-Config-Parser | Python | TSV per category | Author says needs rewrite; no interfaces, routes, VIPs, pools, users. GPL-2.0. |
| pyfgtconflib https://pypi.org/project/pyfgtconflib/ | Python | Parses to a defaultdict; round-trip print for diffing; strips passwords/keys/certs | 0.0.2, 2022, parser under 100 lines, GPLv3. Round-trip diff idea is good for our tests. |
| Fortigate2Excel (skippernl) https://github.com/skippernl/Fortigate2Excel | PowerShell | One Excel tab per config section, VDOM-aware | Flags to skip ISDB and timezone conversion. |
| PSFortigateParser (ornulfn) https://github.com/ornulfn/PSFortigateParser | PowerShell | CSV reports | Not inspected. |
| Batfish | Java | Added FortiGate support April 2021 https://www.github.com/batfish/batfish/releases/tag/v2021.04.12 | Supported FortiOS versions not found. Too heavy to embed. |
| ciscoconfparse2, ccat, fortiparse, confparse | - | - | I did not find or verify Fortinet-relevant support for these. Treat as unknown. |

Parsing gotchas documented or implied (https://dev.to/simpleipam/parsing-fortigate-configs-what-we-extract-and-why-29i4 and the repos above):
- `config / edit / next / end` nesting, deeper with VDOMs (`config vdom` / `edit root`). Each object needs a VDOM tag.
- Address types vary (subnet, iprange, fqdn, geography, wildcard, mac, dynamic); groups nest; VIP port mapping only when `portforward enable`.
- Zones list member interfaces including VLAN sub-interfaces.
- Mixed quoted and unquoted values; empty `action` = deny.
- Fields from my own FortiOS knowledge, not from a source found here (UNCONFIRMED, test with the sample files): multi-value `set` lines with several quoted tokens, quoted strings containing spaces or `#`, `unset` lines, `append`/`select` forms, `ENC` encrypted strings, multi-line `set comments`, a line beginning `#config-version=...` header, and defaults that are omitted from the backup (so a missing `set action` means deny, a missing `set status` means enable).

## 6. Columns engineers want in a policy table
Synthesized from fgpoliciestocsv, the Fortinet community export tip https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-export-IPv4-Policies-from-FortiGate-to/ta-p/191623 (not read in full) and general practice (UNCONFIRMED as "what engineers want"):
ID, Name, Status (enabled/disabled), From (srcintf), To (dstintf), Source, Destination, Service, Schedule, Action, NAT (+ ippool), Security profiles (AV / webfilter / IPS / appctrl / SSL inspection / profile-group), Logging, Users/Groups, Internet-service, Comments, UUID (hidden by default), Hit count (not in backup, so omit). Add "Issues" (e.g. references a missing object, references an interface not mapped, disabled-and-unused).

## 7. Top 15 feature / UX ideas, ranked

1. **Interface mapping table with "remap everywhere"**: source interface, type, IP, role, usage count (policies, routes, VPN, DHCP...) on the left, target dropdown on the right (121G ports from a model profile). Every reference updates on conversion. Seen in FortiConverter, Cisco FMT, Expedition Remap.
2. **Reference-aware rewrite across ALL sections**: policies, static/policy routes, SD-WAN, IPsec phase1 `set interface`, zones, DHCP servers, VIPs, local-in, central SNAT, dynamic routing, VLAN `set interface`, admin trust/access, DNS/NTP source-interface. This is the exact checklist in Fortinet's own manual tip.
3. **Conversion report with severity (Info / Warning / Needs-manual / Dropped)**, every dropped or changed line listed with line number and reason, plus a hard gate before export when blocking errors exist (Sophos Config Studio, SmartMove). Never drop silently (Cisco's gap).
4. **Lockout-safety check**: warn on management access, admin-sport, trusthosts, manageip, the interface the engineer will use to reach the new box; offer "keep management access on port X". Mirrors FortiConverter's removal of these settings.
5. **Secrets and re-entry checklist**: certificates, FortiTokens, local user passwords, IPsec PSKs, LDAP/RADIUS secrets, SNMP communities, as a to-do list in the report with the exact CLI path for each.
6. **Clean CLI generator split by section, ordered by dependency** (interfaces, addresses, services, groups, profiles, VIPs, pools, policies), uuid stripped, each block copy-button, one "copy all" and a download as .txt. This is Option 2 and the engineer's exact example.
7. **Two output modes, with the safe one as default**: (a) paste-ready CLI script for a configured 121G, (b) full restorable conf with new header. Mode (b) carries a visible warning about same-model restore rules and TAC support.
8. **Readable summary with tabs per area** (Interfaces, Routes, Policies, VPN, Objects, Profiles, VIPs/Pools), searchable, sortable, filterable, with CSV/Excel export. Policy table columns as in section 6.
9. **Unused and duplicate object report** (not referenced by any policy, group, VIP; duplicates with same value), with an optional "exclude unused from output" checkbox. Expedition and CDO both do this.
10. **Dependency graph / "where used"** per object on right-click: shows which policies use an address, which groups contain it. Prevents broken references when the user removes something.
11. **Model profiles** (100E, 121G, plus a custom editor) containing port names, port count, switch/hardware-switch layout, and default config quirks; the 121G baseline file the engineer supplied becomes the profile source. Reads the target backup to learn the available ports and the new header automatically.
12. **Pre-flight validation of the output**: re-parse the generated config and run checks (every referenced object exists, every interface exists on target, no duplicate names, name length limits, VDOM refs). Round-trip parse/print diff is the same idea as pyfgtconflib's demo.
13. **Side-by-side diff view** (source vs converted, changes highlighted, filter by changed only). Fits Fortinet's "CLI comparison" and helps the engineer trust the output.
14. **Save and load mapping (JSON) per customer, plus session autosave**, so a second run or a corrected run does not redo the mapping. FortiConverter has mapping import/export.
15. **Sensitive-data redaction toggle** when exporting summary or sharing (strip ENC passwords, PSKs, certificates, as pyfgtconflib's `remove_password.py` does) and an explicit "all processing is local, nothing leaves this PC" line, which is the main selling point versus FortiConverter's uploads.

Cross-vendor (phase 2) ideas to keep in the data model now: normalize to a vendor-neutral model (interfaces, zones, address, service, policy, NAT), keep a Supported / Partial / Manual / Unsupported status per object, and expect zone-based rules on the Sophos side (derive zones from FortiGate interface roles or zones). Sophos's own assistant covers only interfaces, hosts, services, static routes and rules from single-VDOM backups.

## 8. Not confirmed / follow-ups
- Whether FortiConverter free license really covers the engineer's 100E to 121G case (two Fortinet community pages say so for FortiGate-to-FortiGate).
- Real-user complaints about FortiConverter (none found in searches).
- Exact FMT interface-mapping screen layout and pre-migration report contents.
- Which Palo Alto tool replaced Expedition.
- Batfish FortiOS coverage; ciscoconfparse2/ccat/fortiparse Fortinet support.
- FortiOS-specific parse edge cases in section 5 marked UNCONFIRMED must be tested against the real 100E and 121G samples.
