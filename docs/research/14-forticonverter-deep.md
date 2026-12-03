# FortiConverter (Fortinet) - deep research notes for Ark

Researched 2026-12-03. Primary source: FortiConverter Tool 7.2.0 Online Help, base `https://docs.fortinet.com/document/forticonverter/7.2.0/online-help/` (abbreviated OH/ below, followed by page id). Newer 7.4/7.6 help pages were not retrievable; 7.2.0 is the latest version I could read fully. Items marked (unverified) were not readable in the docs.

## 1. Product shape

Three delivery forms (https://www.fortinet.com/products/next-generation-firewall/forticonverter.html):
- **FortiConverter Service**: one-time cloud portal (service.forticonverter.com). Upload config, create a ticket, download result. Delivered in "a few business days" per community tip (https://community.fortinet.com/fortigate-3/technical-tip-how-to-load-convert-a-fortigate-configuration-file-from-one-unit-to-another-file-conversion-for-a-different-model-98833). FortiGate-to-FortiGate gets a free license for the target unit. Third-party to FortiGate needs paid license.
- **FortiConverter Tool**: Windows desktop app (local web UI at http://127.0.0.1:8000, PostgreSQL backend, history of conversions, backup/restore of history). 1-year subscription, unlimited conversions, trial available. Trial does the whole conversion and shows the Tuning page but **CLI output is disabled** (OH/908467 licensing). Needs internet to validate license, works 30 days offline.
- **Professional Services**: consulting, quoted.
- **In-GUI migration (FortiOS 7.4.0+)**: target FortiGate GUI first-boot "Migrate Config with FortiConverter". Prereqs: same FortiCare account, internet on both, FortiConverter Service entitlement on target (Convert button greyed out otherwise) (https://community.fortinet.com/fortigate-3/technical-tip-migrating-from-an-older-fortigate-to-a-new-fortigate-directly-from-the-fortigate-gui-without-having-to-access-the-forticonverter-portal-141880). Source side: System > Settings > "Allow FortiConverter to obtain config file once", auto-disables after upload. Target picks "Import from source FortiGate", Save and continue; config goes to cloud, is converted, and result applied (https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/819483). CLI helpers: `diagnose sys forticonverter eligibility-status`, `update-eligibility`, `result-availability`. Disable polling with `set forticonverter-config-upload disable`.

Stated limits (OH/192224): tool not a managed service; targets FortiOS 6.4, 7.0, 7.2, 7.4, 7.6 only; output must be reviewed; tuning "isn't designed to perform significant reconfiguration"; if source lacks routing info, policy interface = `any`; IPsec becomes route-based or policy-based depending on what source resembles (route-based selectable for ASA, PIX, FWSM, Juniper, Check Point). IPv4 unicast policy only, except Check Point IPv4 multicast, and Check Point/Cisco/Junos IPv6 unicast. Not covered by TAC; feedback mailbox fconvert_feedback@fortinet.com.

Known complaints (https://community.fortinet.com forum threads, via search): output incomplete, must finish by hand; ASA 5525 NAT-merge failures ("Generate NAT policy failed"); Cisco Security Manager policies not converted; 15-char interface name limit; many-to-one conversions may need extra licences; FortiTokens, certificates not carried; encrypted secrets become placeholders ("12345678" in older docs; BGP/OSPF/VPN PSKs must be reset); manual editing of model-specific .conf files unsupported; uploading config from a different model (100F to 101F) not supported by plain restore.

## 2. Supported sources (OH/220359)

Check Point (SmartCenter NGX R65+, VSX, Provider-1; R80.10+ via CSV; JSON export), Cisco (ASA 7.x+, FWSM 3.x+, IOS, PIX 5.x+, FTD LINA only, IOS XR, Nexus, Meraki), Palo Alto (PAN-OS + Panorama; GlobalProtect not supported), Juniper (ScreenOS SSG/ISG, SRX Junos, MX), Sophos (SFOS 17.0-17.5 MR3 [encrypted backups from 17.5 MR4 problematic], Cyberoam, SG/UTM 6.6+), SonicWall, WatchGuard, Forcepoint (Stonesoft, Sidewinder), Huawei USG, Alcatel-Lucent, Bluecoat, pfSense, Vyatta, Tipping Point, Snort/IBM IPS signatures, Beta: F5, Radware, Ivanti, Open Systems, Zscaler. FortiGate (FOS 5.2+) to FortiGate. Later versions added Barracuda, Ivanti, Untangle and automatic vendor detection in the cloud portal (FortiGate Cloud release notes 25.4/26.2, via search).

Applies to Ark: Sophos SFOS, Cisco ASA, FortiGate are all supported sources. Palo Alto and Check Point are also supported (future Ark targets).

## 3. FortiGate-to-FortiGate wizard (model/version change)

URL base OH/907875 (wizard), 288319 (requirements), 542767 (start options), 839162 (config info), 830155 (interface mapping), 146509 (result).

### Requirements (OH/288319)
- Source config file (any model, any FortiOS >= 5.2).
- **Target default configuration**: a backup of the target FortiGate in factory-default state with the same VDOMs as the source. If source has VDOMs: enable VDOM mode on target and create all user VDOMs with identical names, then back it up; use that backup as "target default config".
- Converter does not change opmode: transparent stays transparent; to flip, add `opmode`/`manageip` under `config system settings`.
- Default admin password, mgmt IP, accprofile and trusthosts may be removed. Option below preserves them. If source disabled default admin, temporarily enable via `admin-maintainer` in `config system global`.
- FortiTokens not converted.

### Screen flow
1. Home: **New Conversion**, enter name, click the **Fortinet** tile, OK.
2. **Start page** (options table below).
3. **Config Information**: table of device model and firmware build for source and target; source/target config file names are links that display file content (large files may not render); **Detect Messages** table with parser warnings/errors (an error blocks the wizard: fix manually and restart); **Managed Device Name** (FortiManager output only); **Source Configuration Preview** = counts per object type.
4. **VDOM Mapping** (OH/654718): choose which source VDOMs convert (unselected = no output), rename each to the target VDOM, toggle target VDOM mode. Cases: VDOM source -> non-VDOM target (rename the one VDOM to `root`, disable VDOM mode); non-VDOM source -> VDOM target (rename, enable VDOM mode). Cannot add an empty VDOM here (3rd-party tuning page can). Warnings: when target has VDOM mode the global scope is ignored to avoid overwriting global settings; `config system interface` in global scope is not imported with VDOM mode, so configure interfaces first.
5. **Interface Mapping** (OH/830155). Columns: VDOM (default root), Source Interface, FortiGate Interface (editable, drop-down of target ports prepopulated from target default config, or type custom name; only for FortiGate output), Members, IP-Netmask, Type, Access (allowaccess protocols). Double-click a cell to edit; toolbar icon hides/shows columns. **Import** / **Export** mapping to text file. **Delete Selected** (right-click) when target has fewer interfaces. In FOS GUI/portal path: connected management interface locked/highlighted; interfaces still in a virtual switch must be detached first (irreversible, converter can do it before this page); "Apply mapping to all" for bulk sub-conversions (https://docs.fortinet.com/document/forticonverter/6.0.1/online-help/314206). Mappings can also be created on the Tuning page after conversion.
6. **Conversion Result** (OH/146509): Conversion Summary + Device Summary (object counts). **Download Configurations** gives one file with two parts: (a) the target default config, (b) after the comment line `#migrated config starts`, the migrated config. Edit only part (b) because part (a) is overridden by later definitions.
7. Optional: **Migrate SSL VPN to IPsec VPN** (OH/109952).

### Start options (OH/542767, defaults mostly not documented)
Profile description. Input: Source Configuration; Target Device Default Configuration; "Config mode change" (no target needed: Policy mode to Profile mode, or Interface Split); "Migrate SSL VPN to IPsec VPN". Conversion options:
- Append new object to avoid overwriting existing one (adds interfaces, routes, Central-NAT entries, DHCP servers to what is already on device rather than replacing).
- Migrate device Hostname and Alias (skipped if hostname equals serial number).
- Discard interfaces with neither references nor IP.
- Policy mode to Profile mode conversion (NGFW policy-mode to profile-based).
- Interface Split conversion: split policies with multiple src/dst interfaces into one-to-one pairs so GUI "Interface Pair View" works.
- Preserve default admin user password and trusthost settings (default off: stripped to avoid lockout).

### Restoring the output (OH/292223)
Admin > Configuration > Restore on target GUI, upload file, device reboots. Afterwards on the console: `diagnose debug config-error-log read` shows each failed command, line number, config path (e.g. `firewall.policy.101000`) and reason. Re-run the failing line manually for a clearer error. Example failure given: `set dlp-sensor` referencing a profile that no longer exists in newer FortiOS.

Manual alternative documented by Fortinet (community 98833): same-model restore only; encrypted backup needs same model, FortiOS and password; edit header to match target; replace every interface reference (policies, routes, SD-WAN, IPsec, zones, DHCP, VIP, local-in, routing protocols). Unsupported by TAC.

### SSL VPN to IPsec migration (OH/109952)
SSL VPN web portals become IPsec phase1 interfaces with a default phase2; policies using `ssl.<vdom>` are repointed to the new phase1. Page "SSL VPN Information": editable IP Pools (start/end or start/mask), Mapped User/Group (authusrgrp), Mapped Phase1 Name (1-15 chars), per-portal "Migrate to IPsec" tick. Then "SSL to IPSec Mapping" review page. (Relevant: FortiOS 7.6 removed tunnel-mode SSL VPN.)

### Obfuscator (OH/170792)
Separate sidebar tool: tick categories, upload FortiGate config, "Obfuscate Config". Replaces IPv4 (unicast, multicast, private, ranges), IPv6, FQDN/wildcard, MAC, passwords/PSK (`ENC` values to fixed string), SSID, removes `set comment(s)`. Renames objects to INDEX style: INTERFACE_n (default names wan1/port2/dmz kept), ZONE_n, ADDR_n (all/any kept), ADDRGrp_n, IPPool_n, VIP_n, VIPGrp_n, SERV_n, SERVGrp_n, VPN_n / VPN_INTF_n, policy `set name` to POLICY_n. Order: IPs first, then SSIDs, then names (so a name containing an IP keeps the redacted IP). Direct match for Ark Sanitize.

## 4. Third-party to FortiGate wizard (common structure)

Every vendor wizard: Start options -> (Source preview / device or context selection) -> Interface mapping -> Route information -> Conversion result -> **Tuning page** (opens automatically; only for 3rd-party conversions) -> Download / Install.

### Source files per vendor (saving pages)
- **Cisco** (OH/841136): `terminal length 0` then `show running-config` pasted to a plain text file. FTD: `system support diagnostic-cli`, `enable`, `show running-config` (LINA only; Snort IPS rules not converted) (OH/92705). Multi-context (OH/346604): `changeto system`, save system config; `changeto context <name>` and save each; rename each file to the name in the `config-url disk0:/...` path; zip all context files; wizard takes system config + zip. Optional **Route File** so destination interfaces can be found (Cisco ACLs bind to source interface only).
- **Check Point** (OH/800698): SmartCenter `objects_5_0.C` (from `$FWDIR/conf`), policy rulebases `rulebases_5_0.fws` / `<package>.W` for pre-R80.10, or CSV exports of policy and NAT from SmartConsole for R80.10+, or JSON from the ShowPolicyPackage tool (not R80-R80.30). Optional: `fwauth.NDB`, `identity_roles.C`, `netstat -nr` (routes), `ifconfig -a` (VLAN ids), `show configuration bootp` (DHCP relay), Excel mapping of rule UUIDs. Provider-1 takes MDS files, global policy files, customer.C.
- **Palo Alto** (OH/919880): standalone: Device > Setup > Operations > Export named configuration snapshot > `running-config.xml`. Panorama-managed: tech support file, extract `merged-running-config.xml` from `/opt/pancfg/mgmt/saved-configs/`. Optional Panorama config and an "application default services" CSV (app name to ports to FortiGate service name).
- **Sophos SFOS** (OH/180318): Backup & Firmware > Import Export > Export full configuration. Note backups are encrypted from v17.5 MR4 so XML is not available.
- **Juniper, SonicWall, WatchGuard, etc.**: config text/XML export, not read in detail.

### Cisco start options (OH/814834) - most relevant to Ark ASA
Output: Output Format (FortiGate/FortiManager), FOS Version 6.4-7.6 (syntax differs). Input: Security Context Conversion, Source Configuration, System Configuration + Context ZIP, **Bulk Conversion** (zip of many same-model devices sharing one interface mapping), Route File (optional), Target device (model or connected device; drives table sizes).
Conversion options (none have documented defaults):
- Discard unreferenced firewall objects (addresses, schedules, services; removed ones remain visible in Tuning).
- Increase Address and Service Table Sizes for High-End Models (see 6).
- Automatically generate policy interfaces (needs route file; else `any`).
- Route-based IPsec.
- Suppress auto grouped items from Cisco ASDM/CSM (expand ASDM/CSM auto-groups).
- Combine expanded multi-object policies (re-merge ACLs CSM expanded).
- Combine policies generated by NAT merge.
- Split Address group from VPN Phase2 selector (non-Fortinet peers).
- Add default "accept all" rules from high to low security-level interfaces when no ACL.
- Policy index start from 1 instead of 10000.
- NGFW policy-based mode (`firewall security-policy`, `set application 00000` for manual completion).
- Collect unreferenced access lists (ACLs not applied anywhere, e.g. used by auth server, listed on Context/VDOM page for selecting).
- Enable send-deny-packet for `service resetoutside`.
- Generate SNAT when mapped IP linked to multiple external IPs in VIP rules.
- Set extintf to `any` under `config firewall vip` (central NAT mode only).
Comment options: Address, Interface, Service comment copy; Policy comment add package name + rule number (puts source lines in comment); Policy comment preserve original.
NAT merge options: ignore policies with all/any addresses (recommended), Enable central NAT merge (default on for Cisco), Convert static NATs into VIP/central SNAT pairs (else bidirectional VIP), `set nat disable` for destination NAT rules, NAT Merge Depth (ASA), NAT types individually switchable (Dynamic, Static, Dynamic ACL, Static ACL, Object Dynamic, Object Static, Twice Dynamic, Twice Static) each Off / Object Name Match / Object Content Overlap.

### Palo Alto start options (OH/314360)
Same base, plus: Panorama config, application default services CSV, "Converted source vendor's application ID as-is", NGFW policy-based mode, convert log-start/log-end to `logtraffic-start`, convert URL filters into FQDNs and external resources (you must host lists), URL category to webfilter profile, policy tag to global-label, expand profile group into individual profiles, Virtual Router options (merge into default VRF, or convert to FOS VRFs), comment options, NAT merge (central NAT).
**Application mapping** (OH/110357): extract FortiOS app IDs via `config firewall security-policy` / `edit 1` / `set application ?` (or CSV), import definitions on Tuning page, per PAN application search and map to one or more FortiGate apps, or "No Mapping" (omitted). Unmapped apps keep PAN name and raise a warning. Export/Import mapping as CSV; can be saved as default per FortiOS version.

### Sophos start options (OH/16626)
Output Format, FOS version, Source Configuration, Bulk Conversion, Target device; discard unreferenced objects, table sizes, policy index start from 1, NGFW policy-based mode, automatically generate policy interfaces; Service Group comment; central NAT merge (NAT only for SG model; XG/SFOS NAT uses traditional NAT merge). Interface mapping page (OH/986338) same layout as Cisco, plus Trim Interface Name.

### Check Point start options (OH/165795)
Input type selector (before R80.10 / R80.10+ / JSON), file slots listed above, discard unreferenced, auto policy interfaces (route file), route-based IPsec, global objects in a separate file, remove self-traffic addresses/policies, year-long schedules from day-in-month schedules, split address group in Phase2, get routing from source file, add "v-" prefix to addresses used by VIPs, merge parent inner-layer policy into child, generate all-VDOMs-merged output, FQDN instead of URI, preserve UUID in comments, separate comments by line, arp-reply disable, IP pool named after translated source, identity NAT conversion, NAT Merge Depth per NAT type (Off/Names/Values).

### Interface mapping (3rd party, e.g. Cisco OH/125548)
Columns: VDOM, Source Interface, FortiGate Interface (FortiGate output), Normalized interface and Device interface (FortiManager output only), Members, IP-Netmask, Type, Access. Double-click to edit, Import/Export text, Delete Selected, **Trim Interface Name** (right-click: cut names to 15 chars). Auto-mapping behaviour and VLAN/aggregate handling are not described in the docs. Type changes (e.g. physical -> aggregate) cannot be done on this page; do it on Tuning page (OH/48417): map to the new name, continue, then in Interfaces table create missing member ports with "New interface", set type = aggregate and add members.

### Route information (OH/862360)
Static routes come from source plus user entries. Table with **New Route**, **Delete Selected**, double-click to edit. Used to compute policy interfaces.

### Context / VDOM selection (OH/479344)
Each ASA context maps to same-named VDOM by default. Controls: VDOM Select, VDOM Rename, VDOM Mode, source file links, Unreferenced Access List selection, Managed Device Name (FMG), Manage IP for transparent contexts, Target Device Switch Interface (detach port from virtual switch with X, irreversible), Source Configuration Preview with counts (click for detail, **Export CSV**).

### Conversion result tabs (Cisco, OH/648366)
Five tabs: Conversion Summary, **Reports** (PDF), VDOM Mapping, Interface Mapping, Device Summary; columns selectable/sortable/filterable. **Download Configurations** gives a zip. Review `config-all.txt` after every run because errors and warnings are written there as `#` comment lines; uncorrected ones make import fail.

## 5. Tuning page (OH/36387 and children) - the core of "review"

Opens automatically after conversion; third-party conversions only. Left menu "FortiGate Configuration" with a category tab per object type (interfaces, zones, addresses, groups, services, schedules, VIPs, IP pools, central NAT, policies, routes, VPN ...).
- **Edit / add / delete objects** (OH/511206): double-click a row to edit in a dialog; "New <type>" button under each table; right-click **Delete Selected** shows what references the object. Rows highlighted **yellow** = objects the converter generated itself (not defined in source).
- **Table Types**: Converted, Unreferenced (not used by any policy/central NAT/other object), Unconverted (unsupported by FortiOS or the tool); a Deleted/excluded table exists for duplicate handling. Right-click **Move to Converted** to force an unreferenced object into the output (OH/230549). Allowed for address, addrgrp, service, service group.
- **Find undefined references** (OH/323194): category with issues is highlighted on the summary page, offending fields are highlighted, and the downloaded CLI contains `# Error: Undefined srcaddr object "name"` next to the policy.
- **Find Duplicate / Merge** (OH/413958): for address, addrgrp, service, svcgrp. Modes: Name on the device, Content on the device, Content in the current list. Merge dialog lists all referencing policies/groups/NAT across VDOMs, you pick a surviving name from a drop-down or type a new one, all references rewritten, merge history recorded at bottom of table. Merge vs a connected device is permanent. Objects with same name but different content on the device can be excluded from import so existing device objects are not overwritten; restore with Table Type deleted > Move to Converted.
- **Rename** (OH/835749, 860045): rename one object; right-click multi-select **Add Prefix/Suffix** and **Replace By** (find/replace in names) for address(group) and service(group) tables.
- **Zones** (OH/978821): deleting a zone replaces references in policies by member interfaces (not allowed while policies reference an empty zone); creating a zone replaces member interface references by the zone name. Lets you switch between interface-based and zone-based policy without re-converting.
- **Interface Pair View** (OH/590358): "Interface Pair View Check" lists policies with multiple src/dst interfaces; "Interface Pair View Split" splits them into single-pair policies. Options: Discard hairpin policies (same in/out interface, default on), Split interface "any" into chosen interfaces (default off, can explode policy count).
- **Copy to VDOM** (OH/613126), **Copy an object's CLI configuration**, add an empty VDOM, VDOM wrapper switch.
- **Change interface type** (above), **Application mapping** (PAN).
- **Compare Two Conversions** (OH/442373): select two conversions of same vendor/model, **Diff Conversions**, base vs updated (swap button); items marked Added / Deleted / Changed (same name different content; for policies, NAT, routes "changed" = same relative position, different content). Tick objects and **Generate Config** to download CLI zip of just the delta (all if none ticked). Good for re-running after the customer changes the source config.
- **Reports** (OH/385736), for Alcatel, Check Point, Cisco, Forcepoint, Huawei, Juniper, McAfee, Palo Alto, SonicWall, Sophos, Tipping Point, Vyatta, WatchGuard: **All in One** = two PDFs (Converted report, Unconverted report); **Split Category** = converted report split per object category. Converted = objects in resulting config; Unconverted = objects removed by "Discard unreferenced" (no policy/NAT references them). PDFs have bookmarks; slow above ~1000 objects per category. Internal column layout not documented.
- **Install Config** (top right) and sidebar **Import Configuration**.

## 6. Conversion General features

- **Table sizes** (OH/747223): defaults: 2,500 address groups, 300 addresses per group, 1,024 custom services; with "Increase table sizes": 20,000 / 1,500 / 4,096. Without it, large groups are split into several groups. Check target with `print tablesize`. Error `service custom is N, exceed N limitation` raised when exceeding the chosen model.
- **Central NAT vs policy NAT** (OH/599732): policy NAT recommended for Juniper SSG, Sidewinder, WatchGuard; central NAT default and recommended for Cisco, Check Point, Juniper SRX, Palo Alto, SonicWall, Sophos, Huawei, Stonesoft. Reason: separate-NAT vendors in policy mode produce 2-3x the policies via NAT merge. Limit: central NAT cannot give one internal host different external IPs per service. Objects: policy mode uses `firewall ippool` + `firewall policy` (+ VIP); central mode uses `firewall ippool` + `firewall central-snat-map` + VIP.
- **NAT merge** (OH/621697, 115689): for each policy, NAT rules whose address overlaps are merged to generate extra policies. Depth Off / Object Names / Object Values (names: only where the same object name appears; values: any overlap, more accurate, more policies). Fortinet advises turning NAT merge off for first pass (can take hours). ASA specifics: dynamic NAT becomes one-to-one IP pool referenced by NAT-enabled policy (NAT to `interface` creates no pool); static NAT becomes VIP; ACL-based NAT handled by ACL addresses; partial overlaps use intersection; NAT exemption (ID 0) generates a no-NAT policy ordered before the dynamic NAT policy; identity NAT is ignored; PIX nat-control creates no-NAT policy for high-to-low traffic.
- **Error/warning catalogue** (OH/267101), all written as `# Error:` / `# Warning:` comments in `config-all.txt`: undefined interface/address/service/ippool; "Please input vlan interface" (VLAN missing parent); interface in more than one zone; custom service count exceeds model; unconverted members in service group; RADIUS group unsupported / server missing / reset shared secret; public IP conflict among VIPs; VPN phase1/2 names over 35 chars, `remote-gw` as object not IP, encrypted PSK set to default; application-list only one item; self-traffic objects/policies removed; default drop-all policy commented out; static route missing device; SNMP community host limit; "truncate <object> name <name> to N characters"; BGP/OSPF encrypted secrets must be reset.
- **Logs** (OH/452804): `%APPDATA%\Fortinet\FortiConverter\syslog.txt`.
- **Create new conversion folder**, **Backup/Restore history**, **Run on different Windows users**.

## 7. Output files and loading (OH/230995 and children)

- Output: zip with FGT/ (and FMGR/ for FortiManager) folders. `config-all.txt` plus numbered per-section files, e.g. `02-config-system-interface.txt`, `04-config-firewall-address.txt`.
- **Import to FortiGate**:
  1. *REST API one-click* (OH/842253): Tuning page > Install Config > pick connected device (API token or credentials, OH/866905/816563) > Connect > **One-Click Install**. VDOM options: all VDOMs (creates them), single VDOM (+ "Import To Root"), root only. Live install log, **Stop Importing**, failed objects can be edited (Edit icon) and re-imported (Import icon), **Download Logs** (includes CLI of each failed object), summary table has "Import Failed" counts with drill-down; right-click **REST API Import** on selected objects (import dependencies first). Same for FortiManager and FortiProxy.
  2. *Script upload* (OH/916689): admin menu > Configuration > Scripts > Run Script; do not import `config-all.txt` in one go, run numbered files in order so referenced objects exist; raise debug to 8 (`diagnose debug cli 8`) first, reset after; check Script Execution History after each; return code -3 means missing referenced object, other objects still created. Search for `#` lines first.
  3. *Restore full file* (FGT to FGT only, section 3).
  4. *FortiManager CLI scripts* (OH/949029): ADOM per source domain, same FOS in all ADOMs incl. global; output folders FWObject (indexed section files, import in filename order), Policy (one folder per policy package, indexed `config-firewall-policy-N`), DeviceList (interfaces, zones, routes, `config-dynamic-interface` maps device ports to normalized interfaces). Global header/footer policy files. Failed FMG script creates nothing (atomic), unlike FortiGate partial apply. Comment lines out with `#`, split with Clone to isolate failures.
- **Manual migration prerequisites** page (OH/674668) not read.

## 8. Features worth copying into Ark (ranked by value to a field engineer)

1. **Mapping-first, review-after loop with a Tuning table per object type.** Behaviour: after conversion open a tabbed view of every converted object (interfaces, zones, addresses, groups, services, policies, NAT, routes) where each row is editable, deletable (showing referencing objects) and tagged generated-vs-from-source; edits regenerate output.
2. **Unconverted / unreferenced / converted buckets with Move-to-Converted.** Behaviour: nothing is silently dropped; every discarded or unsupported item sits in a visible table with the reason and one click to force it into output.
3. **Inline error and warning comments in the output CLI plus a message catalogue.** Behaviour: emit `# Error: Undefined srcaddr object "x"` / `# Warning:` next to the offending line, highlight the category in the summary, and block "Finish" until the engineer acknowledges errors.
4. **Interface mapping page with the full FortiConverter columns.** Behaviour: source name, target name (dropdown of target model ports + free text), members, IP/mask, type, allowaccess; Import/Export mapping file; Delete when target has fewer ports; Trim to 15 chars; mapping re-usable across several devices ("apply to all"); lock the management port.
5. **Target-default-config / target model awareness.** Behaviour: read target model port list, VDOM list and table-size limits (address, addrgrp members, services), warn when source exceeds them, and split groups automatically otherwise.
6. **Route-aware policy interface assignment.** Behaviour: build the ASA/Sophos policy src/dst zone or interface from the route table (optional route file or routes in config); fall back to `any` with a warning; show the Route Information table where the engineer can add routes.
7. **Central NAT vs policy NAT choice, with vendor-appropriate default, plus NAT merge depth (Off / by name / by overlap).** Behaviour: ASA twice-NAT, object NAT and NAT exemption converted to VIP/IP pool/central-snat-map (or policy NAT), static to VIP, "interface" NAT with no pool, identity NAT dropped with a warning; default NAT merge off for first pass.
8. **Discard unreferenced objects (option) plus Find/Merge duplicate objects.** Behaviour: duplicate by content or by name, show all references, pick surviving name, rewrite references, keep merge history. Also rename helpers: add prefix/suffix and find/replace on selected objects.
9. **Converted vs Unconverted PDF report (All in One / Split by category) and a per-conversion summary.** Behaviour: Conversion Summary, Device Summary (counts per object type), VDOM Mapping, Interface Mapping, Reports tab; bookmarks in PDF.
10. **Compare two conversions (Added / Deleted / Changed) with CLI delta export.** Behaviour: re-run after the source changes, list differences, export only changed objects as a script.
11. **Output split for loading.** Behaviour: `config-all` plus numbered per-section files in dependency order (system interface, zone, address, addrgrp, service, schedule, vip, ippool, policy, central-snat); FortiGate full-restore file for FGT to FGT (default config part plus `#migrated config starts` marker); FortiManager folder layout; instructions to load and to read `diagnose debug config-error-log read` after restore.
12. **Zone toggle on Tuning page.** Behaviour: create/delete zones and rewrite policy interface references both ways (zone-based vs interface-based policy).
13. **Interface Pair View split of multi-interface policies**, discard hairpin, optional split of `any`.
14. **Policy comment options**: carry source rule number/name, original comment, source lines (ASA ACL text) into each output policy comment; address/service/interface comment copy; Check Point UUID preservation. Cheap and very useful for audit.
15. **ASA specific toggles**: ASDM auto-group suppression, re-combine CSM-expanded rules, default allow high-to-low security-level rule, `resetoutside` to send-deny-packet, collect unreferenced ACLs (e.g. VPN filter ACLs), multi-context to VDOM mapping with rename and transparent-mode manage IP, combine NAT-merge-generated policies, policy index start at 1 vs 10000, split Phase 2 address groups for non-Fortinet peers, route-based vs policy-based IPsec.
16. **FGT to FGT niceties**: preserve default admin password/trusthost toggle, append-rather-than-overwrite for interfaces/routes/central NAT/DHCP, migrate hostname/alias toggle, discard interfaces with no IP and no references, VDOM mapping and VDOM-mode switch, SSL VPN to IPsec migration (with editable pool, user group, 1-15 char phase1 name).
17. **Config obfuscator** with the fixed category list and INDEX naming (INTERFACE_n, ADDR_n, ...), ordered substitution (IP first), keep built-ins (all, any, wan1, port2), remove comments and `ENC` secrets. Ark's Sanitize should match this list and add a reversible map.
18. **Push to target**: REST API install with per-VDOM choice, live log, stop button, edit-and-retry failed objects, download of failed-object CLI. FortiManager script output.
19. **Palo Alto application mapping table** (app name to FortiOS app IDs, "No Mapping", export/import CSV, default per FOS version) - only when Ark adds PAN.
20. **Bulk conversion** (zip of many same-model configs sharing one mapping).
21. **Interface name hygiene**: auto-truncate to 15 chars, objects to 79 / VPN to 35 chars, with a warning line each time ("truncate X name to N characters").

Do not copy: licensing/trial gating (CLI disabled in trial), portal ticket flow, 30-day license check.

## 9. Gaps in this research
- Auto-mapping algorithm, VLAN and aggregate handling on the mapping page: docs do not describe it; only the Tuning-page workaround is documented.
- Exact PDF report sections/columns: not documented in text.
- The in-GUI FOS 7.4/7.6 migration screens (admin guide page 819483) exceeded the fetch window; flow taken from the community tip and search summary.
- FortiConverter 7.4 / 7.6 "What's new" not retrievable; only 7.2.0 (React front end, Open Systems beta) read.
- Defaults for most checkboxes are not stated in the help.
