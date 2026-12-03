# Sophos official migration tooling: deep notes

Sources read: cloned repo (commit at tag v1.4, shallow) at C:/Users/samee/AppData/Local/Temp/ark-sophos-deep/repo (README.md, migrate.pl, tmpl/*), plus the Sophos pages cited per section.

## 0. Correction to the brief: what the tools actually cover

| Tool | Sources | Target | Form |
|---|---|---|---|
| Sophos-Migration-Utility-CLI (github.com/sophos/Sophos-Migration-Utility-CLI, GPLv2+) | **Sophos UTM / ASG only** (snapshot file). NOT Fortinet/ASA/SonicWall/WatchGuard. | SFOS APIVersion 2105.1 | Perl script, run on the UTM box over SSH. Output `Export.tar` + `<out>.report.json` |
| Sophos Firewall Config Studio (v2.x, 2.5, 2.6) | Sophos UTM (via the CLI's output), **FortiGate, SonicWall, Palo Alto**. No Cisco ASA or WatchGuard found in any Sophos doc. | Sophos Firewall (XGS/virtual) | Free, browser-based, processes data locally (nothing uploaded). https://docs.sophos.com/nsg/sophos-firewall/config-studio/index.html |
| Fortinet to Sophos Firewall Migration Assistant (older, Partner Portal "Tech > Tech Tools > Migrating a Firewall to Sophos") | FortiGate 6.x / 7.x, single VDOM only | XGS/software/virtual, SFOS 21.0+ | Partner-only; Sophos says 2.6 Config Studio "now includes the migration assistants previously gated behind the Partner Portal". https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant ; https://www.avanet.com/en/blog/sophos-firewall-config-studio-2-6/ |
| Sophos Migration Desk | UTM -> SFOS, XG -> XGS | | Human service, free to Partners; email UTMtoSFOSMigrations@Sophos.com (2 business day reply). https://docs.sophos.com/support/migration/en-us/firewall/MigrationSupport/index.html |

Limits of this research: the Sophos docs pages are thin. The Config Studio docs site and the KB "Using Sophos Firewall Config Studio" returned no body text via fetch; the Fortinet assistant page does not describe screens or the report. No Sophos source found describing duplicate/shadow/unused-object detection inside Config Studio, except that the official best-practice text tells the engineer to "remove duplicate and shadow configurations" (so it is a manual/ideal step, not a documented feature). Demo video (SonicWall example) exists at https://techvids.sophos.com/watch/ewgeocxYwuGiUhijSgxnFK but transcript not read.

## 1. Config Studio migration workflow (official)
Source: https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html

Pre-step: review the **support status panel** per vendor. Status vocabulary:
- **Supported**: migrated automatically unchanged.
- **Partial**: migrated with gaps (e.g. certificates, passwords must be recreated).
- **Manual**: not migrated, configure by hand.
- **Not supported**: not migrated.
- Each item has a tooltip saying exactly what is migrated.

Upload per vendor (all backups must be unencrypted):
- UTM: run the CLI, copy `Export.tar`, extract `Entities.xml`, Continue, upload `.xml`, choose **Keep all configurations**, **Import to Editor**.
- SonicWall: upload unencrypted `.exp`, click **Import converted entities**.
- FortiGate: upload unencrypted `.conf`, **Import converted entities**. Then "Interfaces map to zones by role, and Sophos rules are zone-based, not interface-based": review zones and rules; update individually or use **Bulk update**.
- Palo Alto: upload `running-config.xml`, **Import converted entities**.

Review steps:
1. **Port Mapping Wizard** appears. Select the target **XGS model**.
2. **Auto-assign** or map each source interface to a target port manually. Unneeded source interfaces can be deleted (deleting does not delete config that uses them).
3. **Apply mapping** opens the **Configuration Editor**.
4. Open the **Migration report**: shows **Auto-resolved** items and **Action required** items; open each Action-required item to edit it.
5. Find **Unsupported** items by filtering the **Config analysis** column in the editor. Deleting them may change traffic flow.
6. When all required actions are resolved a **Ready to export** banner appears; **Download** gives the `.tar`. Preview and download stay disabled until every issue is resolved (hard gate).

Import on target: Backup & firmware > Import export > Import (.tar). Verify connectivity, recreate certificates/passwords, test rules, VPN tunnels, auth servers.

Other Config Studio capabilities (https://www.sophos.com/en-us/partner-news/save-time-on-firewall-reviews-and-migrations-with-sophos-firewall-config-studio, avanet 2.6 blog): Configuration **Report** (readable review/audit doc), Configuration **Compare** (2.6: multi-file, several snapshots over time), Configuration **Editor** (visual build/modify before deploy), template merging (baseline + Education/Retail/Manufacturing), global search that jumps to the object in the rule, report shows referenced object values inline in firewall/NAT/TLS rules, backup-restore checks for hardware compatibility and port assignments when restoring to different hardware, dark mode.

## 2. Fortinet assistant scope (official summary)
Migrated: interfaces, address objects (hosts), service objects, static routes, firewall rules. Config Studio 2.6 adds NAT rules. Not migrated: users, groups, authentication, VPN, dynamic routing, admin settings, Wi-Fi, app rules, syslog, alerts, certificates, passwords. IPv6 unsupported. Single VDOM. Selective export supported. Interface to zone mapping is by FortiGate interface **role** (lan/wan/dmz/undefined).

## 3. Sophos-Migration-Utility-CLI (UTM -> SFOS), read from code

### Flags (README usage + migrate.pl)
| Flag | Meaning | Default |
|---|---|---|
| -i path | UTM snapshot (usually /var/confd/var/storage/snapshots/); if omitted takes a snapshot of current config | live snapshot |
| -o path | output tar | ./Export.tar |
| -d / -dd | debug; -dd shows validation failure reasons | off |
| -s name | emit one template only to STDOUT (dev) | off |
| -p iface | SFOS interface for VPN local-interface defaults | Port1 |
| -D iface | DHCP fallback interface when source label not SFOS-compatible | Port1 |
| -l | force logtraffic=Enable on all migrated rules | follow source |
| -F | skip firewall rules | off |
| -E | export DoS/flood protection (DoSSettings + DoSBypassRules); opt-in because it can break SFOS import | off |
| -A | export physical Interface, VLAN, additional-address Alias | off |
| -I iface | fallback interface for static/interface routes, NAT outbound, PIM | Port1 |
| -N safe\|compat | NAT strategy; compat also auto-generates linked firewall rules | compat |
| -R path | report JSON path | `<output>.report.json` |
| -h | help | |
Helper: util/convert_snapshot.pl and backup2json.pl convert a UTM snapshot (.abf / Storable) to nstore so it can run off-box (then -i is required).

### Interface/zone handling (this is the "port mapping" of the CLI, no wizard)
- Convention `ethN` -> `Port(N+1)`; VLAN `PortN.V`.
- Anything unmappable falls back to a single CLI-supplied default (-I, -D, -p), default Port1. No interactive mapping; fix later in Config Studio's Port Mapping Wizard.
- With -A: interfaces/VLANs imported **administratively disabled**, zone defaulted to `LAN`, MAC carried over (else "Default"), static stays static, DHCP stays DHCP without freezing leases; warns on PPPoE, IPv6, disabled, incomplete address data. UTM display name kept in `<Name>`, binding in `<Hardware>`. SFOS 60-char unique name limit: over-length/duplicate names exported verbatim and warned. Names with `' " < > # % / \ ,` fail SFOS import.

### Object conversion (template list = TEMPLATE_METADATA in migrate.pl, 37 .tmpl files)
Hosts (IP/FQDN/MAC/MAC list, IPv4+IPv6), networks, ranges, DNS group -> FQDNHost, host static DNS -> DNSHostEntry, groups (IP/FQDN/Service), services (TCP/UDP/TCPUDP/ICMP/ICMPv6/IP incl ESP/AH), gateways, static routes -> UnicastRoute (blackhole Distance=0), policy routes -> SDWANPolicyRoute, PIM-SM -> PIMDynamicRouting, schedules (overnight recurring split into per-day rows), firewall rules (+DSCP from mangle), GeoIP -> CountryGroup + synthetic rules (exceptions first), App Control -> ApplicationFilterPolicy, ATP, Time/NTP, web filter exceptions, URL groups from web-filter allow/block lists and website tags, NAT (masq, 1:1, SLB, DNAT; NATMethod/HealthCheck explicit), DHCP v4/v6 servers+static leases, certificates, VPN profile/IPsec site-to-site/SSL VPN site-to-site and remote access/PPTP, DoS (opt-in).

### Conversion rules and quirks worth copying
- Names truncated to SFOS limits (`escape_trunc`); group names prefixed (`Net Group: ...`).
- URL groups: regexes, CIDR URLs, URLs with paths dropped; "include subdomains" ignored; **split into multiple groups at 128 URLs**.
- Nested network/service groups **not imported** (warn, skipped); groups with no IP-compatible members skipped with warning.
- "Any" represented by omitting tags (schema requirement).
- IPv4 rule drops IPv6-only candidates with warning (family validation).
- Users/groups not imported; VPN refs to them manual.
- DHCPv4 servers always exported **disabled** (Status=0); subnet mismatches kept as warnings; lease seconds->minutes; hostnames normalised and de-collided deterministically; warns on non-transferable fields (wins_node_type, deny_unknown, proxy_autoconfig).
- VPN pre-checks: PSK >= 5 chars, networks cannot be Any, ID type normalisation; invalid rows skipped.
- Known-dead hostname `all.broker.sophos.com` blacklisted.
- Deterministic fallbacks (default interface, default gateway) always logged as warnings, never silent.
- Template-driven emission (`%TEMPLATE_METADATA`: template -> handler -> UTM class/types), easy to extend.

### Output / report
- `Export.tar` containing `Entities.xml` (+ Files/CertificateFile/, Files/ServerConfigurationFile/ for certs and SSL client configs).
- Report JSON: `{ warnings: [ {feature, message, context{...}} ], stats: { counter-key: n } }`. Each warning also printed to STDERR as `[feature] message {k=v,...}`. Per-feature counters via increment_stat.
- Progress output: "Using confd snapshot / Exporting objects / Exporting to Entities.xml / Creating output file archive / Export complete".

### Import on SFOS
System > Backup & firmware > Import export > choose tar > Import. Runs in background; monitor via Log Viewer > Admin (objects and format errors appear). Import is by object name: same name overwrites, new name creates, Import/Export never deletes (community-reported: https://community.sophos.com/sophos-xg-firewall/f/recommended-reads/122450/creating-xml-objects-with-notepad-for-mass-import). Entities.xml may be hand-edited; format errors surface in the admin log; edited tars sometimes fail to import (https://community.sophos.com/sophos-xg-firewall/f/discussions/138277/tar-import-fails). Partial import is simply a tar with fewer entities. Config Studio's "Keep all configurations" option is the selective-import hook for the UTM path.

### Known complaints/limits
Strict SFOS validation silently rejects some imports; PIM disabled import drops lists on SFOS 2105.1; interface names with special chars; nothing for users/groups; no CLI wizard (single global fallback port); partner-gated Fortinet assistant (now folded into Config Studio); third-party path is "typically not covered by standard break-fix support" (Migration Support page).

## 4. Features worth copying into Ark (ranked by field-engineer value)

1. **Four-state support status per feature/object type** (Supported / Partial / Manual / Not supported) shown before conversion, with tooltip of exactly what is carried. Behaviour: pre-flight panel per source/target pair.
2. **Port Mapping Wizard**: pick target model, Auto-assign by order/role, manual override per source interface, allow deleting unneeded source interfaces without deleting objects that reference them, Apply before editor. Ark: interface/zone map table with auto-fill and "unmapped" blocker.
3. **Hard "Ready to export" gate**: output disabled until all Action-required items resolved; Auto-resolved list shown separately for audit.
4. **Migration report with two buckets** (Auto-resolved vs Action required) plus a "Config analysis" column/filter marking Unsupported items in the editor; every warning has feature + message + context (object name/ref). Also emit machine-readable `report.json` with warnings[] and stats{} counters beside the output.
5. **Role-based zone assignment** (FortiGate lan/wan/dmz roles -> zones) with Bulk update of rules' zones after import, since target rules are zone-based.
6. **Selective export / keep-all toggle**: choose object classes (e.g. -F skip rules, per-section checkboxes); opt-in for risky classes (DoS, interfaces) defaulting off, interfaces imported disabled.
7. **Name sanitising to target limits** with deterministic truncation, collision suffixing, and warnings listing every rename; flag special characters that the target rejects before export.
8. **Splitting to target limits** (URL group >128 -> multiple groups; overnight schedules split per day).
9. **Fallback-with-warning policy**: unmappable interface/gateway falls to a configurable default and is logged, never silent. Expose defaults as options (-I/-D/-p equivalents).
10. **Post-import checklist** generated from the report: certificates/passwords/users to recreate, test rules/VPN/auth, plus how to monitor target import log.
11. **Pre-validation of known target rejects** (PSK length, "Any" networks in VPN, IPv6-only candidates in IPv4 rules, nested groups) so failure is seen in Ark not on the device.
12. **NAT strategy switch** (safe vs compat: whether to auto-create linked firewall rules for NAT).
13. **Compare (multi-snapshot diff) and readable Config Report** with referenced object values inline in rules; global search jumping to the object. Ark already has summary/report; add inline-resolved values and diff.
14. **Optimisation hints** (duplicate/shadow rules, unused/duplicate objects): Sophos documents only as a manual best practice, so this is a differentiator rather than a copy; treat as Ark-original.
15. **Local-only processing statement** (no upload) and "unencrypted backup required" prompt with clear error if encrypted.
16. Template-driven emitter table (class -> handler) for maintainability.

Not worth copying: partner-gating, Migration Desk email workflow.
