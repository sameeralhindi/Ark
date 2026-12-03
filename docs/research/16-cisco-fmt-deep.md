# Cisco Secure Firewall Migration Tool (FMT) - deep research notes

Researched 2026-12-03. Primary sources are the full official PDFs, read end to end:

- [FG] Migrating Fortinet Firewall to Threat Defense with the Migration Tool, last modified 2026-07-10: https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/migration-guide-fortinet/fortinet-to-threat-defense-with-migration-tool.pdf (HTML TOC: .../fortinet-to-threat-defense-with-migration-tool.html)
- [ASA] Migrating Secure Firewall ASA to Threat Defense with the Migration Tool: https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/migration-guide/ASA2FTD-with-FP-Migration-Tool.pdf
- [CLOUD] Fortinet workflow inside Security Cloud Control: https://docs.manage.security.cisco.com/c-migrating-fortinet-firewall-with-the-firewall-migration-tool-in-cisco-defense-orchestrator.html
- [BP] Best practices guide: https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/b_secure-firewall-migration-tool-best-practices-guide.html
- [RN] Release notes index (10.0.x, 7.7.x): https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/fp-migtool-release-notes-10-0.html
- Product page: https://www.cisco.com/site/us/en/products/security/firewalls/secure-firewall-migration-tool/index.html

Not verified: user complaints. Community pages returned 403 and no first-hand field reports turned up. The "known complaints" section is limited to what the docs themselves admit.

---

## 1. What FMT is

- Free desktop app (no licence). Runs on Windows 10 64-bit or macOS 10.13+, needs Chrome as default browser, and the PC must not sleep during the push. Also offered as a cloud-hosted instance inside Security Cloud Control (Administration > Migration > Firewall Migration Tool, "blue plus" to provision, then Launch). [FG p17, p27]
- It is a local web app. Launching the exe opens a console window (progress, must stay open) plus a Chrome tab. Default port 8888, telemetry ports 8321-8331 and 8888; configurable in `app_config.txt`. Bulk-push batch sizes are also tunable there (objects max 500, ACL/routes/NAT max 1000; invalid value resets to 50 or 1000). [FG p2, ASA p21]
- Sources supported: Cisco ASA (8.4+, single or multi-context), ASA with FirePOWER, FDM-managed FTD, Check Point (R80+, plus SMB devices), Palo Alto, Fortinet (FortiOS 5.0+), Azure Native Firewall. Targets: FTD via on-prem FMC or cloud-delivered FMC (cdFMC), and Multicloud Defense (ASA, Palo Alto, Check Point, Fortinet sources). [RN, FG p3-9]
- The model is: parse a source config into an in-memory model, show it in review tables, then push it to the **FMC via REST API**. It never produces an offline importable file. It does not deploy to the FTD; the engineer clicks Deploy in FMC afterwards. [FG p43]
- The FMC must have REST API enabled (System > Configuration > REST API Preferences) and a dedicated admin-role account for the tool. [FG p23, ASA p51]

Cisco's own wording of the pipeline: "gathers [source] information, parses it, and pushes it to the Secure Firewall Management Center."

## 2. Source input

### FortiGate [FG p27-28, p17]
- Manual upload only (no live connect for Fortinet). The docs do not describe any API/SSH pull for FortiGate.
- Export: FortiGate GUI > Admin > Configuration > Backup, to local PC or USB. If VDOMs are enabled, choose scope Global (whole box) or VDOM (pick one). Backup must be unencrypted. Result is a `.conf` file.
- File requirements: valid FortiGate CLI only, no syntax errors, extension `.cfg` or `.txt` (guide also says `.conf`), UTF-8, not hand-edited ("text editors add blank lines and other issues"). Both Global and per-VDOM backups are supported.
- After upload a "Context Selection" section detects multi-VDOM files and asks which VDOM to migrate. Each VDOM migrates as a separate FTD. The user clicks **Start Parsing**, then a **Parsed Summary** shows detected element counts.
- Fortinet versions: 5.0 and later. Transparent-mode FortiGate or transparent VDOM cannot be migrated.

### ASA [ASA p42-50]
- Two methods:
  1. **Manual upload**: `show running-config` of the device or context, or ASDM File > Show Running Configuration in New Window. For multi-context, `show tech-support` gives all contexts in one file. Must be `.cfg` or `.txt`. Must not contain the `--More--` string.
  2. **Live connect** over SSH: enter admin-context IP/hostname, username, password and enable password (blank allowed). Multi-context ASA lists contexts in a dropdown. Option **Collect Hitcounts**: computes per-rule hit counts and last-hit time since ASA uptime/restart, shown on the Review page and in the pre-migration report, to judge whether a rule is still relevant.
  - Live connect also auto-retrieves VPN pre-shared keys and AAA keys (since FMT 3.0). With manual upload you must run `more system:running-config` on the ASA to get clear-text keys, then type them in. `ssh scopy enable` is needed on the ASA to pull AnyConnect profiles.
- Pre-migration manual steps for certificate VPN/RA VPN: export trustpoints with `crypto ca export <name> pkcs12 <pass>` and import as PKI objects in FMC; copy AnyConnect packages, hostscan, external-browser package, dap.xml, data.xml and profiles off the ASA via tftp/ftp and upload to FMC (Object Management > VPN > AnyConnect File). dap.xml/data.xml can be uploaded from FMT itself.
- Multi-context handling: either "Context Migration (one at a time)" or "Merge Multi-Context to Single Instance". Merge creates one VRF per context; there are tick-boxes "Select All Context - Routed" and "Select All Context - Transparent" (routed and transparent merged separately). If several merged contexts have VPN, FMT asks which one keeps VPN (that VRF goes to the global router; VPN of the others is ignored, everything else still migrates). Same-named interfaces/zones in different contexts get `_<context>` appended. Duplicate VLAN+subinterface IDs get auto-renumbered and listed in the report. Cannot go back and pick another context after Start Parsing; must restart from upload. [ASA p49-50, p28-29]
- ASDM/CSM-managed configs: **Inline Grouping** checkbox (default ON). When on, rules referencing `DM_INLINE_*` / `CSM_INLINE_*` groups are expanded into the actual members so the rule looks like it does in ASDM/CSM; when off, the `DM_INLINE` group names are kept. [ASA p57-58]

## 3. End-to-end workflow, screen by screen

Order on both FortiGate and ASA flows (FG p25-26, ASA analogous):

1. **Launch** (EULA, "I agree to share data with Cisco Success Network" or "I'll do later", login with CCO SSO or local credentials, forced password reset >=8 chars mixed class; air-gapped users must ask TAC for an admin-credential build). Pre-migration checklist screen, then **New Migration** (or Resume Migration), then a **Software Update Check** screen (reminds you to check Cisco.com for the newest version).
2. **Select Source Configuration**: pick source vendor (dropdown) and Start Migration, or enter **Demo Mode**.
3. **Upload / Extract** (see section 2). Parsed Summary screen with counts. (Since 10.0 the pre-parse screen no longer shows attribute counts.)
4. **Select Target** (destination parameters):
   - Radio: On-Prem FMC (IP/FQDN, choose domain, Connect, login popup) or Cloud-delivered FMC (choose region eu/us/apj/au/in and paste the SCC API token from Preferences > General Preferences > My Tokens).
   - Retrieves FTD list in that domain: columns IP, Name, Model, Mode (routed/transparent). Select FTD device, or **Proceed without FTD** (shared objects/policies only), or for ASA HA sources **Proceed with FTD HA Pair Configuration** (FMT creates the HA pair on FMC: pair name, failover link interface, logical name, primary/secondary IP, mask, state link, optional IPsec encryption). FTD can be a standalone, HA pair or container instance; never a cluster.
   - Third-party sources can target an HA pair since 7.0.
   - Without FTD: interfaces, routes and site-to-site VPN are skipped (device-specific). NAT, ACLs, objects and RA VPN still go.
5. **Select Features** (tick boxes, pre-ticked from what was detected). Three groups: *Device Configuration* (Interfaces, Routes, site-to-site VPN: Policy Based (Crypto Map) vs Route Based (VTI)), *Shared Configuration* (Access Control, NAT, Remote Access VPN: SSL VPN or SSL+IPsec, SNMP, DHCP server vs relay+DDNS, WebVPN, Platform Settings, File and Malware policy for some sources), *Optimization* (only when target is FMC). Specific options:
   - **Populate Destination Security Zones**: route-lookup against static and connected routes to fill the destination zone on each ACL rule. Ignores PBR, dynamic routes and NAT. Warned to cause **rule explosion**. [FG p34, ASA p55]
   - **Migrate only referenced objects**: skip objects not referenced by any ACL or NAT. Speeds up migration and cleans junk.
   - **Object group search**: sets the FTD "object group search" for memory efficiency (FMC 6.6+).
   - **Migrate Tunneled rules as Prefilter** (ASA): maps GRE(47), IP-in-IP(4), IPv6-in-IP(41), Teredo(UDP 3544) rules to Prefilter tunnel rules; bidirectional or unidirectional choice. If off, those rules become unsupported (disabled).
   - **Inline Grouping** (ASA; default ON).
   - You cannot select IPsec RA VPN alone (PSK/cert not supported for RA VPN in FMC).
6. **Rule Conversion / Process Config**: **Start Conversion**, summary of converted elements, then **Download Report** (the pre-migration report).
7. **Review Pre-Migration Report** (below). Fix problems in source, re-export, re-upload if needed.
8. **Map FTD Interface** (device-specific only).
9. **Map Security Zones / Interface Groups / VRFs**.
10. **Optimize, Review and Validate Configuration** (the main screen).
11. **Validate**, resolve conflicts, then **Push Configuration**. 
12. **Complete Migration**: download post-migration report, Support bundle button. Then review in FMC and deploy.

Persistence: closing at the Optimize/Review/Validate screen saves progress and resume works; closing before that loses progress, except that after a parse failure relaunch resumes at Interface Mapping. A notifications centre (bell, top right) keeps all success/warning/error toasts with times. Search box above each table filters rows; each column has its own filter. [FG p2]

## 4. Pre-migration report [FG p35, ASA p58-59]

HTML file, saved to `<tool folder>\resources` and downloadable from `http://localhost:8888/api/downloads/pre_migration_summary_html_format` while the tool is running. Since 7.7 each section can also be downloaded as CSV for analysis. Sections:

- **Overall Summary**: how the config was obtained (upload vs live), detected firewall mode, context chosen, a table of supported element categories with counts that will migrate, and which features were selected. With live ASA: hit-count information.
- **Configuration Lines with Errors**: lines the parser could not parse. These **block** migration. Fix in source, re-export, re-upload.
- **Object and Object Groups Conflict Resolution** (ASA multi-context): conflicting names across contexts, with a link to the reasons and how FMT will handle each.
- **Ignored Configuration**: lines FMT does not parse because unsupported in FMC or the tool (e.g. outbound ACLs on ASA). User must configure manually. Also written to the **unparsed file** (`resources\unparsed...`), whose tail tells you the last line successfully parsed.
- Categories used in the narrative: fully migrated, partially migrated, unsupported, ignored.

## 5. Interface and zone mapping UI [FG p36-38, ASA p59-62]

**Map FTD Interface screen**
- One row per source interface that is used. Column "FTD Interface Name" is a dropdown of FTD interfaces. Default mapping is by interface identity/order (management-only maps to management-only and is locked).
- Already-assigned FTD interfaces are greyed out in other rows' dropdowns (no double assignment).
- Cross-type mapping allowed: e.g. aggregate/port-channel on source to physical on FTD.
- Subinterfaces are **not mapped by you**: on a native FTD the tool creates them from the parent mapping (subinterface ID = VLAN ID). On a container-instance FTD it cannot create them, you must pre-create and map.
- Rule: FTD must have >= the number of used physical/port-channel data interfaces as the source (excluding management and subinterfaces). Same firewall mode required. Names need not match.
- Pre-create port-channels on the FTD before the migration.

**Map Security Zones (and Interface Groups, VRFs for ASA)**
- FMC policy uses interface *objects*, not `nameif`/interface names. Zones: an interface belongs to one zone. Interface groups: an interface can be in several, but the tool enforces 1:1 in the UI. VRF: one per interface.
- Columns: Security Zones, Interface Groups, VRF (ASA only). Dropdowns list zones existing on FMC plus zone objects in the config.
- **Add SZ / Add SZ, IG & VRF** button: dialog to hand-create names (max 48 chars for zone name).
- **Auto-Create** button: checkboxes (Interface Groups, Zone Mapping). Creates a zone named like the source interface and marks it `(A)`; interface groups get `_ig` suffix; zone/group inherit L3/L2 mode. If a same-named zone already exists on FMC it is **re-used** and still shown `(A)`.
- For HA pair targets, secondary gets the same zones/groups as primary.
- Skippable if neither ACLs nor NAT are being migrated.

## 6. Optimize, Review and Validate page (the core of FMT) [FG p38-43, ASA p62-76]

Layout: horizontal tabs with a **flashing tab** meaning "action needed here". Tabs: Access Control, Objects (sub-tabs: Network Objects, Port Objects, VPN Objects, URL Objects; for ASA also Access List Objects, Security Group Tag Objects, Dynamic-Route Objects), NAT, Interfaces, Routes, DHCP, SNMP, Site-to-Site VPN Tunnels, Remote Access VPN, WebVPN. Per-tab **Download** (Excel/CSV; download only, CSV cannot be re-imported). Per-tab search; per-column filter. Table actions use a row checkbox + **Actions** menu + Save.

### 6.1 Access Control tab
- Rule naming: `<ACLname>_#<n>` (FortiGate: policy ID; ASA: ACE number). Rules expanded into several (TCP+UDP mix, extended service objects, etc.) are `_#1-1`, `_#1-2`. Rules that contain an unsupported object get `_UNSUPPORTED` suffix and migrate **disabled**.
- Actions menu:
  - **Do not migrate** (greys the row out; it is listed in the post report).
  - **Edit**: Edit Rule dialog with object picker on the left (check object, "Add Source" / "Add Destination") and delete icons on selected lists. (since 7.7: add/remove/modify objects or groups in rules.)
  - **File Policy**: choose an FMC file policy (fetched live from FMC) for selected rows.
  - **IPS Policy**: choose an FMC intrusion policy plus variable set. Warning: create the policy on FMC *first*, and reuse one policy; creating many new policies "may degrade performance and may also result in a push failure."
  - **Log**: begin/end/both, send to Event Viewer and/or Syslog (pick FMC syslog policy). Default logic: deny rules log at connection start, permit at connection end; logging on/off follows source.
  - **Rule Action**: ACP tab (Allow, Trust, Monitor, Block, Block with reset) or Prefilter tab (Fastpath, Block). Changing to anything but Allow strips attached IPS and file policy.
- ACE count column with filter (asc/desc/=/>/<); sorting is view only, push order is chronological.
- **Policy capacity warning**: sums migrated ACE count versus the platform's supported limit, shows a visual indicator and message when near/over threshold. Never blocks. [ASA p66]
- **ACL Rule Category**: CSM rule sections preserved as FMC categories (ASA).
- **Optimize ACL** button (ACP only):
  - Types found: **Redundant** (identical to an earlier rule, safe to remove), **Shadow** (earlier rule fully covers later; later never hits; if actions differ, move or edit), **Disabled** (explicitly disabled in source; list added in 7.7.10.2).
  - Comparison: ACLs are expanded to inline ACEs and compared on source+destination zones, networks and ports. (Applications are listed in the report but the parameter list does not include them.)
  - Click Optimize ACL, then Proceed; a banner estimates the analysis time (scales with config size). Result tabs Redundant ACLs / Shadow ACLs / Disable ACLs appear only if data exists; each offending rule is shown under its **base rule**. A rule listed as redundant/shadow is by definition not the base.
  - Actions on those rows: Migrate, Do not migrate, **Migrate as disabled**, Migrate as enabled. Bulk selection supported.
  - **Download Report**: Excel with a Summary sheet and a "Detailed ACL Information" sheet (base ACL, type tag Shadow/Redundant, applications column).
  - Optimization on Fortinet/ASA is limited to ACP rule actions.
- Actions in FMT 7.7.10.1+ also include editing NAT source/destination zones (ASA): NAT tab > Actions > Edit > "Security Zone Update" dialog, bulk capable.

### 6.2 Object tabs
- **Rename** (Actions > Rename) for network objects, port objects, VPN objects, SGT objects; references in ACL and NAT update automatically; bulk edit supported.
- **Optimize Objects and Groups** (ASA since 6.0.1; Network and Port tabs): finds objects/groups with identical value, shows two columns "Conflict Detected" and "Objects/Groups Retained", arrows to move between them, most-referenced shown bold, **Auto Select** picks the most referenced, manual choice beats auto. Click Optimize, then summary of retained vs duplicates (full detail in post-migration report), then **Proceed and Validate**. Unselected duplicates are **not migrated** and every ACL/NAT reference is rewritten to the retained one. The Fortinet guide does not list this button explicitly, though the same page and Validate "Optimize Your Configuration" dialog apply.
- **Optimize Your Configuration dialog** (7.7.10.2+): on Validate, FMT checks every attribute is optimised; unoptimised ones are listed with a tick/cross, Proceed starts optimisation; can skip (not recommended).
- Name handling rules: illegal characters replaced by `_`; names differing only by case are renamed (FMC names are case-insensitive); same name + same config as FMC object = reuse; same name + different config = conflict.
- Special object limits: wildcard FQDN, wildcard mask (FMC 7.1+ supports discontiguous masks for ASA), Fortinet dynamic objects and exclusion groups are unsupported. Nested service groups are flattened. Extended service objects with source and destination ports are split.

### 6.3 Routes, interfaces, NAT
- Rows can be set **Do not migrate** (routes, interfaces, NAT rules) and are greyed.
- Routes sub-sections for ASA: Static (IPv4+IPv6), BGP, EIGRP (auth key editable if encrypted), ECMP (rename zones only), PBR. Dynamic-Route Objects: policy-list, prefix-list, route-map, community-list, AS-path, access-list (FMC 7.1+ for BGP). PBR needs FMC/FTD 7.3+, existing FlexConfig must be removed first; route-maps with several sequences migrate only the first.
- FortiGate: static routes yes; ECMP routes listed as "not migrated".

### 6.4 VPN tabs
- **Site-to-Site VPN Tunnels**: one row per tunnel with source interface, VPN type (crypto-map/policy based vs route-based VTI), IKEv1/IKEv2 values. A **pre-shared key must be supplied for every row** or validation stays blocked (flashing field, Validate button disabled until mandatory fields are filled). Bulk method: select rows, Download to Excel, fill key columns (comma-separate IKEv1,IKEv2 values), Upload back. Single method: Actions > Update Pre-Shared Key. If the target FTD already has a site-to-site topology, FMT detects it and offers to delete it. ASA: **Add Hub & Spoke Topology** (FTD as hub, pick spokes of same IKE version, full IKE/IPsec parameter form) and **Add to existing Hub & Spoke** (since 7.0.1).
- **Remote Access VPN**: sub-tabs Policy Assignment (connection profiles, rename), IKEv2, AnyConnect Packages (pick pre-uploaded FMC packages; at least one required; hostscan/dap.xml/data.xml/external browser if present), AAA (RADIUS/LDAP/AD/SAML/local realms, keys must be entered, AD primary domain derived from LDAP base-DN `dc=` parts and must be unique), Address Pool (IPv4 and IPv6), Group-Policy (attach user/management/client-module profiles), Connection Profile, Trustpoints (map PKI objects for Global SSL, IKEv2, interfaces, SAML IdP/SP), Certificate Maps, VPN Load Balancing, AnyConnect custom attributes.
- **WebVPN** tab (ASA 6.0): converts clientless/SAML WebVPN into Zero Trust Access policy on FMC/FTD 7.4+ with Snort3. Fields: policy name, domain name, identity cert, security zones, global port pool, application groups, SAML IdP metadata, applications.

### 6.5 Validate
- **Validate** is greyed until all mandatory fields are filled. It connects to FMC, lists existing objects and compares by **name and configuration**:
  - same name and same config: reuse existing, create nothing.
  - same name, different config: **object conflict**.
- Validation Status dialog shows conflicts. **Resolve Conflicts** puts a warning icon on the Network Objects and/or Port Objects tab. Select conflicting rows > Actions > Resolve Conflicts > dialog suggests adding a suffix to the name (default suffix editable) > Resolve > Save > Validate again. Success message "Successfully Validated" enables Push.
- 7.7.10.2+: duplicates by name *or value* are also caught at push time and the user must rename duplicate attributes to proceed.

## 7. Push, outputs and rollback [FG p43-47, ASA p77+]

- **Push Configuration** sends everything via FMC REST using bulk calls. Console shows line-by-line progress. **Existing device-specific config on the target FTD (routes, interfaces) is erased** during push; Cisco recommends cleaning the device manually first and says push fails if interfaces you reset are referenced by policies. Do not change FMC or deploy while pushing.
- Error handling (since 7.0.1): if some objects fail in a bulk push, FMT warns and offers **Continue with migration** (leaves the bad items out and marks the run a **partial success**) or **Abort** (fix manually, retry; download troubleshooting bundle for TAC). View the erroring configurations first. 7.7 made partial success production-ready (Beta tag removed per Cisco community post, not independently verified).
- Resume: an interrupted migration can be resumed (the "object with same name already exists" error is fixed by resume + validate + push).
- **No rollback feature.** There is no undo or restore point in the tool. The safety net is: the source config is untouched, the push does not deploy, and the FMC deploy is the commit point. BP advises full backups and a clean target.
- Outputs, all in `<tool folder>`: `logs\` (console-mirrored log), `resources\` (pre-migration report, post-migration report, the source config copies, unparsed file), DB file. **Support bundle** (Support button on Complete Migration page): zip of logs + DB (default ticked) + config files, with "Email us" and "Visit TAC page" buttons.
- Created FMC policies get a description that includes the source hostname, making them easy to find.

### Post-migration report [FG p45-47]
HTML; endpoint `http://localhost:8888/api/downloads/post_migration_summary_html_format`; CSV per section since 7.7. Sections:
- Migration Summary (source interface, FMC host and domain, target FTD, migrated element counts, and since 7.7 a **pre vs post comparison chart** per category).
- Selective Policy Migration (Device Configuration Features, Shared Configuration Features, Optimization).
- Source Interface to Threat Defense Interface mapping (table of your mappings).
- Source Interface Names to Threat Defense Security Zones.
- Object Conflict Handling (reused vs renamed).
- Access Control Rules, NAT, and Routes you chose not to migrate.
- Partially Migrated Configuration (advanced options dropped).
- Unsupported Configuration.
- Expanded Access Control Policy Rules (one source rule into many).
- Actions Taken on Access Control Rules: rules not migrated, rule action changes, rules with IPS policy and variable set applied, rules with file policy applied, rules with log setting changed (False/Event Viewer/Syslog).
- Errors/Failure on Migrated Configuration.
- ACL optimization counts: total ACL rules in source, rules considered redundant/shadow/disabled, counts before and after optimization.
- Cisco warns that an unsupported rule that was not migrated may let unwanted traffic through; add a deny in FMC.

Manual follow-ups Cisco lists: platform settings (SSH/HTTPS), syslog, dynamic routing, service policies (FlexConfig), VPN leftovers, connection logging, timezone. System configuration is never migrated.

## 8. How FortiGate concepts map to FTD (per the Fortinet guide) [FG p18-21]

Fully migrated: network objects/groups (not wildcard FQDN, wildcard mask, dynamic objects), service objects, service groups (nested ones flattened), URL objects (since 6.0.1), IPv4/IPv6 FQDN objects and groups, IPv6 for interface/static routes/objects/ACL/NAT, IPv6 SSL VPN, multi-interface and zone-based SSL VPN, **Central SNAT**, access rules, NAT rules, static routes, physical interfaces, subinterfaces (ID = VLAN ID), aggregate interfaces (port-channels), VDOMs (one VDOM = one FTD), time-based objects (schedules) linked to rules (FMC 6.6+; timezone manual).

Concept-by-concept:

| FortiGate | FMT behaviour |
|---|---|
| Firewall policy | Becomes ACP rule named `<policy>_#<id>`; expanded if services mix TCP/UDP or need splitting. Log option maps to begin/end of connection per action. |
| Zone | Source zone **names are mapped to FMC security zones** via the zone-mapping screen (Auto-Create reuses same-name zones). Zone-typed interface objects appear in the zone dropdown. |
| SD-WAN interface/zone | **Unsupported, not migrated.** Also virtual-wire, redundant, tunnel interface, vdom-link. |
| Hardware/software switch | The logical switch interface becomes an L3 interface; **member ports are not migrated**. |
| VIP / IP pool | Migrated as NAT-dependent objects feeding NAT rules; central SNAT supported (older guides said centralized NAT unsupported, current says supported). |
| Address group with unsupported member | Partial: unsupported member dropped. |
| Service group with SCTP | SCTP removed, group partial. |
| User/device/Internet-Service based policies | Unsupported; rule migrates disabled. |
| Tunnel-protocol policies | Unsupported (FortiGate side has no Prefilter option in the docs). |
| NAT with block-allocation, SCTP, host 0.0.0.0, FQDN in src/dst | Unsupported, rule not migrated. |
| FQDN starting with or containing special chars; wildcard FQDN | Unsupported. |
| Consolidated IPv4+IPv6 policy | Unsupported. |
| ACL applied to 50+ interfaces | Not supported; do manually. |
| ECMP routes | Not migrated (Fortinet side). |
| Site-to-site VPN | Policy-based (crypto map) or route-based (VTI) chosen at Select Features. |
| SSL VPN / IPsec RA | RA VPN via SSL VPN, or SSL+IPsec; not IPsec only. |
| Threat profiles (IPS, AV, web filter, app control) | Not translated; the tool lets you attach an FMC IPS policy or file policy per rule afterwards. 10.0 added an application mapping screen for some sources; 7.7.10 notes a known bug at the application-mapping stage for Fortinet. |
| System config (admin, DNS, NTP, HA) | Not migrated (10.0.1 adds DHCP and DNS for Check Point only per the notes; not confirmed for Fortinet). |

Unsupported rules migrate **disabled** (ACL) or are skipped (objects, NAT, routes, interfaces). General rule: one-to-one mapping of all supported objects regardless of use unless "Migrate only referenced objects" is ticked.

## 9. Limits, versions and licensing

- Tool is free. FMC needs smart licences for the FTD features you migrate (e.g. AnyConnect Plus/Apex/VPN Only for RA VPN with a target FTD).
- Fortinet source: FortiOS 5.0+. Target FMC for Fortinet: 6.2.3.3+ (6.7 FTD migration not supported when data-interface FMC access is used); FTD 6.5+ recommended. Feature gates (ASA table): crypto-map S2S FMC 6.6+; VTI 6.7+; BGP/dynamic-route objects 7.1+; RA VPN FMC 7.2+/FTD 7.0+; EIGRP FMC 7.2+/FTD 7.0+; PBR/ECMP 7.1-7.3+; SNMP/DHCP/WebVPN 7.4+. Time objects FMC 6.6+. Object group search 6.6+.
- Targets: Firepower 1000/2100, Secure Firewall 220/3100/3200/4100/4200/6100, 9300 SM modules, FTD virtual on VMware/Azure/AWS; cdFMC supported (FMC 7.2+ at introduction). 10.0 adds 6100 series and ASA5500-X with FTD source.
- Not stated by Cisco: any hard cap on rules or objects. Only the ACE-count capacity warning and bulk batch sizes exist.
- Hit-count collection and many ASA features have no Fortinet equivalent (no live connect on Fortinet).

## 10. Version history highlights (what was added, useful as a feature menu)

1.0 validation, object reuse and conflict resolution, interface mapping, auto-create zones; 1.1 bulk push, selective feature migration, IPS/file policy mapping, migrate-only-referenced, rule action mapping, logging edit, domains, bulk rename, telemetry, version check; 1.3 export tables to Excel/CSV, skip NAT/routes, IPv6, ASDM/CSM inline grouping, support bundle; 2.3-2.5 ACL optimisation (redundant/shadow), BGP, wildcard masks, time objects, VPN (crypto map, VTI, cert); 3.0 RA VPN, cdFMC, PSK automation; 4.0 PBR, ECMP, hit counts later; 5.0 multi-context merge with VRF, demo mode, Fortinet and PAN VPN; 6.0 Fortinet ACL optimisation, WebVPN to ZTA, SNMP/DHCP; 6.0.1 Fortinet URL objects, object optimisation; 7.0 HA pair for third-party targets, better demo mode, Fortinet IPv6 SSL VPN and central SNAT; 7.0.1 bulk PSK Excel, continue-on-error push, delete existing VPN prompt; 7.7 report CSVs plus before/after chart, editable rules in review, Multicloud Defense targets, Azure source; 7.7.10.2 duplicate-conflict detection, disabled-ACL list, ACL analysis time banner, "Optimize Your Configuration" check; 10.0 6100 series, enhanced application mapping, parsing speed, ASA-on-FTD source, DHCP/DNS migration.

## 11. Known complaints and weaknesses (from the docs' own limits; no field reports found)

- Fortinet is upload-only; no live connect, no FortiManager support.
- Does not translate FortiGate security profiles (IPS/AV/web filter/app control/SSL inspection); engineer assigns FMC policies by hand.
- SD-WAN, virtual wire, tunnel interfaces, switch members, VDOM links dropped; no transparent mode.
- Wipes target FTD device config on push; interfaces referenced in policies make push fail.
- "Populate destination zones" causes rule explosion.
- Config cannot be hand-edited; editor artefacts break parsing.
- Must stay online; Chrome required; no sleep; one admin session on FMC at a time.
- No rollback. Progress lost if closed before the review screen.
- Bulk push errors on special characters in object descriptions.

---

## 12. Features worth copying into Ark (ranked by value to a field engineer)

1. **Three-way pre-migration report: migrated / partial / unsupported / ignored, plus "lines with errors".** One-line behaviour: after parsing, produce an HTML (and per-section CSV) report with element counts per category, a list of every config line that could not be parsed, and every line ignored, each with a reason and the manual action needed. Also write an `unparsed` file.
2. **Post-migration report with before/after counts and action log.** Table per category (source count vs target count), then sections: not-migrated by user, rule action/log/profile changes, expanded rules (1 source rule -> N), partial, unsupported, object conflict decisions, errors.
3. **Unsupported rules migrate disabled, never silently dropped.** Rule keeps its name with an `_UNSUPPORTED` suffix, plus a warning that the missing rule may open traffic and a deny should be added.
4. **Deterministic, traceable rule naming.** `<policy>_#<id>` and `_#<id>-<n>` for expanded rules, and a description containing source hostname, so every target rule maps back to the source line.
5. **Interface mapping screen with sane defaults.** Source-interface to target-interface dropdowns, default by order/identity, already-used targets greyed out, management locked, cross-type mapping allowed (aggregate to physical), subinterfaces auto-derived from parent (ID = VLAN ID), and a hard check "target has >= used interfaces".
6. **Zone mapping with Auto-Create and reuse.** Per-interface zone dropdown, "Auto-Create" generating a zone per interface (mark auto ones "(A)"), re-use same-name existing zone, 48-char limit check, 1:1 enforcement. For Ark: map Fortigate zone -> Sophos zone / ASA nameif and warn on many-to-one.
7. **Interactive review table with row-level Do-not-migrate, Rename, Edit.** Per tab (rules, network objects, services, NAT, routes, interfaces, VPN) with filter, greyed-out skipped rows and renames that cascade into every rule and NAT reference.
8. **Optimise ACL: redundant / shadow / disabled detection with base-rule grouping and Excel export.** Expand rules to atomic source-zone, dest-zone, src, dst, service tuples, compare earlier-vs-later, list victims under the base rule, offer Migrate / Do not migrate / Migrate disabled in bulk, and download an Excel report (Summary sheet plus Detailed sheet).
9. **Object optimisation.** (a) "Migrate only referenced objects" checkbox; (b) duplicate-value object finder with "Conflict Detected" vs "Retained" columns, auto-select most referenced, rewrite all references to the retained object; (c) auto-handle illegal chars (`_`), case-insensitive name clashes, and flatten nested groups.
10. **Object conflict detection against target before push.** Compare by name and content: same-same = reuse, same-name-different = conflict list with a suffix-based "Resolve Conflicts" dialog. For Ark's FortiGate->FortiGate and Sophos targets this means checking against a supplied target config.
11. **Validate gate.** Push/export disabled until every mandatory field (e.g. VPN PSKs) is filled; mandatory fields flash; final "Successfully Validated" state.
12. **Selective feature migration checkboxes.** Device-specific (interfaces, routes, VPN) vs shared (ACL, NAT, objects) vs optimisation, pre-ticked from detected content; "proceed without target device" mode when only policy is wanted.
13. **VPN pre-shared key bulk fill via Excel round trip.** Export tunnel table, fill keys, upload back; flag missing keys; detect and offer to delete existing VPN on target. Useful because keys are never present in an exported FortiGate config.
14. **Multi-context/VDOM handling.** Detect VDOMs/contexts, migrate one at a time or merge to one box with VRF per context, renaming collisions with `_<context>` and listing renumbered VLANs.
15. **Rule edit and bulk actions on the review table.** Change action (allow/deny/monitor), logging (start/end/both, to local/syslog), and attach security profiles to many rules at once. For Ark: apply a UTM/security profile to selected FortiGate policies.
16. **Capacity warning.** Compare expanded rule/ACE count against a per-model limit (from a table of device limits) with a non-blocking indicator.
17. **Hit-count aware review (ASA live connect).** When hit counts are present, show them in the table and the report to prune dead rules. Ark could ingest `show access-list` hit counts or FortiGate policy-stats paste.
18. **Demo mode with sample data, and resume.** A "try the whole flow" mode with dummy config, and persisted state so an interrupted migration can resume at the review step.
19. **Notifications centre plus support bundle.** A bell icon holding all toasts by severity; one-click zip of logs, parsed model and inputs for troubleshooting (redact secrets first, which FMT does not).
20. **Pre-flight checklist and post-migration test plan.** Checklist screen before starting (backup taken, maintenance window, target clean) and a printable post-migration checklist (clear ARP, ping tests, VPN/NAT/logging tests, update routes if IP changed) as in the sample 2100 migration.
21. **Populate destination zones through route lookup (optional, off by default).** Derive the destination zone for each rule from static and connected routes, with an explicit warning about rule explosion.
22. **Prefilter/tunnel rule special case.** Detect GRE/IP-in-IP/Teredo rules and route them to a separate category rather than discarding (ASA to FTD only; low priority).

Ark gaps this exposes versus FMT: Ark would beat FMT by also offering offline file output (FMT only pushes by API), FortiGate-source SD-WAN/VIP/UTM handling that FMT drops, and a rollback-friendly CLI diff. FMT's weak spots (no UTM profile translation, SD-WAN dropped, wipes target) are the places to differentiate.
