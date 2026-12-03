# 18 - Feature gap plan: what Ark should take from the official migration tools

Written 2026-12-03 from research notes 05, 14 (FortiConverter 7.2), 15 (Sophos Config Studio / Migration CLI), 16 (Cisco FMT), 17 (Expedition, SmartMove, Batfish, Cisco/AlgoSec/Tufin optimisers) and from reading Ark's README, `index.html`, `convert.py`, `migrate.py`, `model.py` and the readers/writers.

## 0. Where Ark stands today (read from the code)

- **Engines.** FortiGate to FortiGate (new model/firmware) is the full-fidelity engine in `convert.py` (remap of about 150 interface-bearing fields, hardware swap, version rules, lock-out checks, CLI sections, report). Everything else goes `reader.read() -> Model (model.py) -> writer.write()` via `migrate.py`. Readers exist for FortiGate (`fortigate_ir.py`), Sophos (`sophos.py`, XML or tar) and Cisco ASA (`asa.py`). Writers exist for FortiGate and Sophos. ASA is read-only (the UI already carries ASA load instructions, but `migrate.run` raises "not supported yet" if ASA is the target).
- **UI flow** (`index.html`): Home (drop old and new file) -> Summary (searchable, sortable, Excel-exportable tables, right-click "where used") -> Map ports -> Review -> Export (file A, file B, CLI sections, HTML report, Excel summary) -> Sanitize (separate tool). Cross-vendor has its own map, review and export pages (`xreview`, `xexport`).
- **Review today** is a flat list of notes with three levels (error / warn / info), a counter row, a single "I have read the must-fix items" tick that unlocks Export, and a list of dangling references from `model.validate`. There is no per-item resolution, no bucket per object, no unconverted table.
- **Only one analysis exists**: `sophos.py shadow()` warns when merging interfaces into a zone makes an earlier rule hide a later one. It is not available to other targets and does not report redundancy, duplicates or unused objects as a feature.
- **Mapping today** (cross-vendor): `default_ifmap` guesses target port, Sophos zone, ASA nameif/level; the engineer edits each row. FortiGate to FortiGate has swap-safe remap and a port panel.
- **Principles to keep**: local only, never silently drop config, a note for anything not converted, one Windows exe, offline file output (our edge over Cisco FMT, which can only push by API, and over FortiConverter, which needs a licence).

Status words used below: yes = works as the official tool does; partial = some of it; no = absent.

---

## 1. Feature inventory

Tool keys: **FC** FortiConverter, **SO** Sophos (Config Studio + UTM CLI), **FMT** Cisco Secure Firewall Migration Tool, **EX** Palo Alto Expedition, **SM** Check Point SmartMove, **OPT** analysers (Cisco Policy Analyzer, AlgoSec, Tufin, Batfish).
Value = value to a field engineer moving FortiGate / Sophos / ASA boxes. Effort S (days), M (about a week), L (more than a week or a new subsystem).

### 1.1 Input and pre-flight

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 1 | Detect vendor/version from file, show detected model, build, hostname | FC, SO, FMT | yes (`migrate.detect`, summary header) | high | - |
| 2 | Parser messages before converting (lines the reader could not parse; error blocks wizard) | FC "Detect Messages", FMT "Configuration Lines with Errors" | partial (reader notes exist, not a dedicated pre-flight list or file) | high | S |
| 3 | Unparsed / ignored lines written to a file with the last good line | FMT "unparsed file" | no | high | S |
| 4 | Per-feature support status (Supported / Partial / Manual / Not supported) shown before converting, with tooltip of what is carried | SO Config Studio support panel | no | high | S |
| 5 | Source preview with object counts per type, clickable to detail, Export CSV | FC, FMT Parsed Summary | partial (Summary tables, Excel export; no pre-conversion count panel for cross-vendor) | med | S |
| 6 | Encrypted/hand-edited/unsupported-format file detection with a clear message | SO ("unencrypted backup required"), FMT ("must not be hand edited", no `--More--`) | partial (detect() only) | med | S |
| 7 | Pre-migration checklist (backup taken, maintenance window, target clean, firmware) | FMT, EX | no | med | S |
| 8 | Multi-VDOM / multi-context detection and selection (one at a time or merge) | FC VDOM mapping, FMT context select/merge | partial (FGT to FGT converts all VDOMs; no select/rename; no ASA contexts, no cross-vendor VDOM pick) | high | M |
| 9 | Demo mode with sample data | FMT | no | low | S |
| 10 | Live connect / pull config over SSH or API | FMT (ASA), FC (FortiGate GUI path), EX | no | low (see section 3) | L |
| 11 | Target default config / target model awareness (ports, VDOMs, table sizes) | FC | yes for FGT to FGT (new box backup); partial cross-vendor (port lists only) | high | M |
| 12 | Target model capacity table (address-group size, services count, ACE/rule limit) with warnings and auto-split | FC table sizes, FMT policy capacity warning | no | med | M |

### 1.2 Mapping

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 13 | Interface map table: source name, target port dropdown, members, IP, type, access | FC, FMT, SO | yes (FGT port panel; cross-vendor map table) | high | - |
| 14 | Default map by name/order, used targets greyed out in other rows, management port locked | FMT, SO Auto-assign | partial (same-name fill; no grey-out, no lock) | high | S |
| 15 | Export / import the mapping as a text file; reuse across devices ("apply to all") | FC | no | med | S |
| 16 | Delete unneeded source interface without deleting what references it (with warning of what loses its port) | FC Delete Selected, SO | partial (leave out is supported; reference impact is a note) | med | S |
| 17 | Hard check: target has at least as many ports as used sources | FMT, FC | partial | med | S |
| 18 | Subinterfaces/VLANs derived from parent mapping (ID = VLAN ID) | FMT | yes (`default_ifmap`) | med | - |
| 19 | Zone mapping with Auto-Create, reuse same-name zone, mark auto zones "(A)", name length check, 1:1 warning | FMT, SO role-based zones | partial (guess_zone fills Sophos zone; no (A) marker, no length check, no many-to-one warning) | high | S |
| 20 | Bulk update zone on many rules after conversion | SO "Bulk update" | no | med | M |
| 21 | Zone toggle (replace zone by member interfaces and back) in output | FC Tuning > Zones | no | low | M |
| 22 | Route-aware source/destination interface or zone for rules (ASA ACLs bind to one interface only), optional route file, `any` fallback with warning | FC "auto policy interfaces", FMT "Populate destination zones" | partial (rules carry `guessed` flag; not an option, no route editor, no rule-explosion warning) | high | M |
| 23 | Route information table (add/delete routes used for derivation) | FC | no | med | M |
| 24 | Interface name hygiene (trim to 15 chars on FortiGate, 60 on Sophos, special characters) | FC Trim, SO | no | med | S |
| 25 | Interface type change (physical to aggregate) | FC Tuning | no | low | M |

### 1.3 Conversion options

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 26 | Selective migration checkboxes (interfaces, routes, objects, rules, NAT, VPN) | FMT Select Features, SO CLI flags (-F, -A, -E), SM `-n` | no (everything converts) | high | S |
| 27 | Discard unreferenced objects (option) | FC, FMT "only referenced", SM `-k` (default on) | no | high | S |
| 28 | Risky classes opt-in, interfaces imported administratively disabled | SO (-A, -E) | partial (Sophos interfaces import switched off) | med | S |
| 29 | NAT strategy choice (safe vs compat; central vs policy NAT) | SO `-N`, FC | no (one fixed behaviour per writer) | med | M |
| 30 | NAT merge depth (off / by name / by overlap) and per-NAT-type switches | FC | no (not needed by Ark's current design, see section 3) | low | L |
| 31 | Policy index start (1 vs 10000), keep source rule numbers | FC | no | low | S |
| 32 | Fallback-with-warning defaults (unmappable interface or gateway goes to a configurable default and is logged) | SO -I/-D/-p | partial (notes, no configurable default) | med | S |
| 33 | Policy comment options: source rule number, original comment, source ACL text | FC, FMT naming `<ACL>_#n`, EX | partial (comment kept; no source ref) | high | S |
| 34 | ASA toggles: ASDM/CSM inline-group expand or collapse, combine CSM-expanded rules, default allow high-to-low, `resetoutside`, collect unreferenced ACLs, Tunneled-as-prefilter | FC Cisco options, FMT | partial (asa.py reads; none exposed as options) | med | M |
| 35 | Hairpin discard, interface-pair split of multi-interface policies | FC Tuning | no | low | M |
| 36 | Append (do not overwrite) mode for target that already has config | FC "Append new object", EX Base config merge | partial (FGT to FGT cli_sections omits what new box has; cross-vendor no) | med | M |
| 37 | Preserve admin password/trusthost toggle; lock-out warnings | FC | yes (`lock_out`) | high | - |
| 38 | SSL VPN to IPsec migration | FC | partial (SSL VPN tunnel removal noted for 7.6.3 only) | low | L |

### 1.4 Cleanup and review

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 39 | Review table per object type with row edit, rename, delete, "do not migrate" | FC Tuning, FMT Review | no (read-only summary; remap only) | high | L |
| 40 | Unconverted / unreferenced / converted buckets, move-to-converted | FC | no | high | M |
| 41 | Undefined-reference detection with inline `# Error:` next to the line | FC | partial (`model.validate` list; nothing inline in output) | high | S |
| 42 | Two-bucket report: Auto-resolved vs Action required, hard "ready to export" gate | SO | partial (one tick gate over error notes) | high | M |
| 43 | Duplicate object finder (by name, by content) and merge with reference rewrite and history | FC, FMT, EX | no | high | M |
| 44 | Bulk rename: add prefix/suffix, find and replace, cascade to references | FC, FMT, EX | no | med | M |
| 45 | Name sanitising to target limits, deterministic truncation, collision suffix, listing every rename | SO, FC, FMT | partial (`safe_name` helper; not reported as a list) | high | S |
| 46 | Splitting to target limits (URL groups at 128, groups over table size, overnight schedules) | SO, FC | partial (Sophos writer splits some; not systematic) | med | M |
| 47 | Unsupported rules emitted disabled, never dropped, with `_UNSUPPORTED` suffix and a deny warning | FMT | partial (notes; rules may be skipped) | high | S |
| 48 | Redundant / shadowed / disabled / expired rule analysis, base-rule grouping, bulk migrate-as-disabled | FMT Optimize ACL, OPT, EX | partial (only `sophos.shadow`) | high | M |
| 49 | Rule merge suggestions (same action and src/dst, different service) | EX, Cisco analyzer | no | low | M |
| 50 | Overlapping objects within a rule (host inside its own network) | Cisco analyzer | no | low | S |
| 51 | Hit-count import to mark never-hit rules | FMT (live ASA), EX, Cisco analyzer, PA rule usage | no | med | M |
| 52 | Capacity warning (expanded rule count against model limit) | FMT | no | med | M |
| 53 | Bulk apply security profile group | EX, FMT | no | low | M |
| 54 | Object conflict detection against the target's existing objects (same name, different content) | FMT Validate, FC Find Duplicate (device) | partial (FGT to FGT: skip what box already has by exact match) | med | M |

### 1.5 Output and reporting

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 55 | Output as a file Ark makes (no push) | FC, SO, EX, SM | yes | high | - |
| 56 | Numbered per-section output files in dependency order | FC | partial (CLI sections in paste order, one download each) | med | S |
| 57 | One zip with all files, report and checklists | FC, FMT | no (separate downloads) | med | S |
| 58 | Pre-migration report (counts, partial/unsupported/ignored, lines with errors) | FMT | no | high | M |
| 59 | Post-migration report: before/after counts per category, actions taken, expanded rules, conflicts, errors | FMT | partial (HTML report for FGT to FGT; no before/after counts, nothing for cross-vendor) | high | M |
| 60 | Converted vs Unconverted report, per category, printable/PDF with bookmarks | FC | partial (HTML printable report) | med | S |
| 61 | Machine-readable report (`report.json`: warnings[{feature,message,context}], stats{}) | SO CLI | no | med | S |
| 62 | Per-table Excel/CSV download | FMT, FC | partial (Summary tables to Excel; no CSV; none for review items) | med | S |
| 63 | Excel report of rule analysis (Summary + Detail sheets) | FMT, Cisco analyzer | no | med | S |
| 64 | Post-import checklist generated from the report (secrets to re-enter, tests to run) | SO, FMT sample, EX | partial (generic HOWTO list) | high | S |
| 65 | List of secrets to re-enter | FC caveats, SO | partial (Summary "Encrypted secrets" for FGT) | high | S |
| 66 | Load verification instructions (`diagnose debug config-error-log read`, SFOS Log Viewer > Admin) | FC, SO | yes (FGT), partial (Sophos/ASA text) | high | - |
| 67 | VPN pre-shared key worksheet (Excel round trip), block until filled | FMT | no | med | M |
| 68 | Compare two conversions (Added / Deleted / Changed) with delta CLI | FC, SO Compare | no | med | L |
| 69 | Source vs converted equivalence check (flow-based, Batfish `compareFilters` idea) | OPT Batfish | no | med | L |
| 70 | Notification centre, support bundle (redacted) | FMT | no | low | M |
| 71 | Resume interrupted migration (persisted state) | FMT | no (by design: nothing saved, see section 3) | low | L |
| 72 | Config obfuscator with fixed categories, INDEX naming, comment strip | FC Obfuscator | yes (Sanitize); partial on index names and reversible map | med | S |
| 73 | Local-only processing statement | SO, FMT | yes (README, localhost) | med | - |

### 1.6 Push, licensing, cloud (for completeness)

| # | Feature | Tools | Ark today | Value | Effort |
|---|---|---|---|---|---|
| 74 | One-click REST push to device with live log, retry failed objects | FC, FMT, SM | no | low (section 3) | L |
| 75 | FortiManager / FMC / Panorama output | FC, FMT | no | low | L |
| 76 | Licence, trial, ticket, partner portal | FC, SO | no (deliberately) | n/a | - |
| 77 | Cloud-hosted instance | FMT, FC service | no (deliberately) | n/a | - |
| 78 | ML/log-based policy enrichment (App-ID), policy optimizer | EX, PA | no | low | L |

---

## 2. The 15 features to build next, in build order

Order logic: first the foundation every later feature writes into (a ledger of every source item and what happened to it), then the gates and hygiene that protect against silent loss, then the cleanup features that make a converted config better than the source, then the reports that present all of it. Each feature is independent enough to ship alone once its predecessor is in.

Conventions for all specs:
- **Ledger** means the new per-run list described in feature 1. Every other feature reads or writes it.
- UI names follow the existing nav: Home, Summary, Map, Review, Export, Sanitize. New pages are added only where stated.
- "Report" means the HTML report (and its `report.json` twin) that feature 10 formalises. Until feature 10 ships, add the report rows to the existing HTML report and `xexport` page.
- All new options are stored in `S.opts` in the page (in memory), sent with the `/api/migrate` and `/api/convert` calls as `opts`, and never persisted.

### F1. Conversion ledger and five statuses (foundation)

- **Why.** Every official tool ends with "what was converted, what was not". Ark has notes, but no record per source object, so later features (buckets, before/after counts, gate) cannot be built.
- **Model change (`model.py`).** Add `m["ledger"]`: a list of `{kind, name, id, status, reason, target, line, action}`.
  - `kind`: `interface | zone | address | addr_group | service | svc_group | rule | nat | route | vpn | user | schedule | profile | other`.
  - `status`, exactly one of: `converted` (target object written 1:1), `changed` (written, but value or name altered: truncated, renamed, flattened, split; `reason` says how), `partial` (written, some fields dropped), `disabled` (written but switched off because something it needs is missing), `manual` (not written, engineer must create by hand), `unsupported` (target cannot express it), `ignored` (deliberately not read: system config, logging, etc.), `skipped` (engineer chose not to migrate, or discarded as unreferenced).
  - `reason`: one sentence; `action`: what the engineer should do (empty for `converted`).
  - `line`: source line number if the reader knows it; `target`: the target object name.
- **Rule for developers.** Writers and readers must call `ledger(m, kind, name, status, reason, action="", target="", line=None)` (new helper beside `note`). A reader that skips a line calls it with `status="ignored"` or `unsupported`. A writer that emits an object calls it with `converted` or `changed`. Add a closed-world test in `test_ark.py`: every source object in a sample file must appear in the ledger exactly once (the "never silently drop" invariant).
- **Notes stay.** Existing `note()` calls remain for severity; each error/warn note gets the same `kind/name` so the review can link note to ledger row.
- **Unparsed lines.** Readers also append `m["unparsed"] = [{line, text, why}]`. Export offers `unparsed-lines.txt` (one `line: text   # why` per row, and at the top "last line parsed successfully: N").
- **FGT to FGT engine.** `convert.py` keeps its own `Report`. Add the ledger only for what it drops: lines removed by the schema check, hardware sections replaced, ports left out. Do this by converting the existing `rep` change list into ledger rows with `status="changed"` or `skipped`.
- **UI.** No new page. The Review page (F4) and Export page (F10) read it. Counters on the Review page become: converted / changed / partial / disabled / manual / unsupported / ignored.
- **Report.** Sections "Not converted" (manual, unsupported, ignored) and "Converted with changes" (changed, partial, disabled), each a table with columns Kind, Name, Status, Reason, What to do, Source line.

### F2. Feature support matrix (pre-flight panel)

- **Why.** Sophos shows a four-state support panel before you upload; it sets expectations and prevents "why is my VPN missing". Cheap and high trust.
- **UI placement.** Home page, under the two drop zones. Appears as soon as the old file and the target vendor are known (target vendor can be chosen without a backup via the existing `/api/target-vendor`). A card "What Ark carries from FortiGate to Sophos" with a table: Feature | Status | What exactly.
- **Data.** A static table in a new `support.py`: `SUPPORT[(src_vendor, tgt_vendor)] = [(feature, status, detail), ...]`, status one of `Supported | Partial | Manual | Not supported`. One entry per row below minimum:
  - interfaces and VLANs, aggregates, zones, static routes, policy routes, SD-WAN, address objects, FQDN and geography objects, address groups, service objects, service groups (nested), schedules, firewall rules, source NAT, destination NAT / VIP, central NAT, IP pools, IPsec site-to-site, SSL VPN, dial-up VPN, users and groups, LDAP/RADIUS servers, security profiles (AV, web, IPS, app control, SSL inspection), DHCP servers, DNS, NTP, admin accounts, certificates, HA, SNMP, logging, dynamic routing (OSPF/BGP).
  - Fill from what the readers and writers actually do today (read `fortigate_ir.read`, `sophos.write` etc.), not from marketing wording. Where the writer only notes it, the status is `Manual`.
- **Behaviour.** Rows are filterable; a row with `Partial`/`Manual` shows its detail inline (no tooltip needed). If the old file contains zero items of a feature (from `counts(m)` or Summary), grey the row and label it "not in this file". Rows with items present and status Manual/Not supported get a red marker and are listed first.
- **Options and defaults.** None.
- **Report.** The same table is the first section of the report under "What Ark can carry", plus a line per feature "N items in this file".
- **Test.** A unit test iterates `SUPPORT` and asserts every `Supported` row has at least one reader/writer fixture covering it (keep the table honest).

### F3. Name and limit hygiene engine

- **Why.** Names are the most common silent corruption: FortiGate 15-char interface names (79 object names, 35 VPN phase names), Sophos 60 characters and forbidden characters, ASA 48-char zone and nameif, case-insensitive clashes. SO, FC and FMT all auto-fix and list every change.
- **Where.** New `names.py` with `fit(vendor, kind, name, taken) -> (new_name, reason|None)`; every writer routes every emitted name through it (replace ad-hoc `safe_name` use in `sophos.py` `name()` and the FortiGate writer).
- **Limits table (exact, make it data, `LIMITS[vendor][kind]`).**
  - FortiGate: interface 15, address/addrgrp/service/schedule/vip/ippool 79, policy name 35, zone 35, VPN phase1/2 35 (policy name 35 is the 7.x limit; keep one constant to change), forbidden characters none beyond quotes and control characters (quote the name).
  - Sophos: all objects 60 characters, reject `' " < > # % / \ ,` (replace with `_`).
  - ASA: nameif 48, object names 64, no spaces (replace with `_`).
- **Behaviour.** 1) replace forbidden characters with `_`; 2) truncate to limit keeping the last 4 characters when the name ends in a number or index so `Server-Group-12` and `Server-Group-13` stay distinct, else keep the head; 3) resolve collisions case-insensitively by appending `_2`, `_3`, ... within the limit; 4) deterministic (same input, same output; process in file order). Rename is recorded in the ledger as `changed` with reason "renamed X to Y: too long (81 > 79)" and a map `m["renames"] = {kind: {old: new}}` so references are rewritten consistently (reuse the closed-world reference rewrite already needed by `model.validate`).
- **Options.** `names.truncate_interfaces` default on. No option to disable the other fixes (they prevent import failure).
- **UI.** Review page row "Names changed (N)", expandable table Old | New | Why | Used by (count). Export includes `names-map.csv` (old,new,kind).
- **Report.** Section "Renamed objects" with the same table.
- **Test.** Over-limit names, forbidden characters, case clash, two names truncating to the same prefix, a name that is already within limits (unchanged).

### F4. Review page: Action required vs Auto-resolved, with a real gate

- **Why.** Sophos only enables Download when every Action-required item is resolved; FMT blocks Validate until mandatory fields are filled. Ark's single "I have read" tick is too weak for 200 notes.
- **Data.** Each error/warn note and each ledger row with status in (`manual`, `unsupported`, `disabled`, `partial`) is an **item**. Items are `action_required` (needs a human decision) or `auto_resolved` (Ark applied a documented fix, listed for audit). Rule of thumb for the developer: anything that the new box will reject, anything that changes who can reach what, and anything that needs a secret is `action_required`; renames, flattened groups, dropped duplicates, defaults applied are `auto_resolved`.
- **UI (replace `notesList` on both `review` and `xreview`).**
  - Top counters: Action required (N open / M resolved), Auto-resolved (K), Info.
  - Two tabs "Action required" and "Auto-resolved"; a column filter on Kind, Status, Severity; a search box; each table is the existing `table()` component.
  - Each action-required row has a Resolve control with exactly three choices: **Fixed outside Ark** (I will do this by hand; requires a free-text note, max 200 chars, included in the report), **Accept** (leave as converted), **Fix here** (only where Ark can: opens the relevant Map page row or the F7/F8 cleanup action, e.g. "move to converted", "merge into X"). Choosing one marks the row resolved; unresolved rows keep the page red.
  - Banner "Ready to export" appears when open count is 0. The Export button is disabled until then (replaces `S.migAck`). A secondary text link "Export anyway (N items unresolved)" stays available with a confirm dialog that states the count, so Ark never traps an experienced engineer; the report prints "exported with N unresolved items" and lists them.
- **Defaults.** Rows start unresolved. Info-level notes never gate.
- **Report.** Section "Decisions": every resolved row with choice and the engineer's note; section "Unresolved at export".
- **Notes.** Keep `/api/session` behaviour: resolutions live in page state only; refresh loses them (consistent with "nothing saved").

### F5. Unsupported items are emitted disabled and traceable

- **Why.** FMT keeps a rule it cannot fully express, renames it `_UNSUPPORTED` and migrates it disabled, and warns that the missing rule may open traffic. FC adds source rule number and original text to the policy comment. Both make audit possible.
- **Behaviour (writers).** 
  1. A rule that references something the writer cannot express (user/device/internet-service source, unsupported service, negated address the target lacks, profile with no equivalent, interface not mapped) is written **disabled** (`status disable` on FortiGate, `Status=Disable` on Sophos, `inactive` on ASA ACE) and its ledger row is `disabled`. If the writer cannot even write a disabled copy (missing mandatory field), it writes nothing and the ledger row is `unsupported`; Review shows it as action required.
  2. Rule name pattern for all writers: `<source rule name or ACL name>_#<source id>`; when one source rule becomes several (service split, TCP+UDP mix, multiple destination interfaces) the pieces are `_#<id>-1`, `_#<id>-2`. Truncation per F3 keeps the `_#id` suffix.
  3. Comment/description of every written rule: `Ark from <source hostname> <vendor> rule <id>[ line <n>]: <source comment>`, within the target's comment limit (FortiGate 255, Sophos 255; trim the original comment first, never the id). Source ACL text for ASA is included in the report (not the comment) when it would not fit.
  4. Warning note, once per run, if any rule was disabled: "N rules were written disabled because they use features this target cannot express. Until you handle them, traffic they would have allowed or blocked is not covered. Add an explicit deny where the source relied on one."
- **Options.** `opts.keep_names` (default off): keep the original rule name unchanged and put the id only in the comment, for engineers who want identical names.
- **UI.** Review row per disabled rule links to Summary's rule table filtered to that id.
- **Report.** "Rules written disabled" table: Source id, Name, Why, What to do.

### F6. Interface and zone mapping upgrades

- **Why.** Mapping is the step where FC, FMT, SO and EX all spend their UI; Ark's is good but misses small things that prevent mistakes.
- **Where.** Map page (`xmap` for cross-vendor, port panel for FGT to FGT).
- **Behaviour.**
  1. **Used targets greyed out** in every other row's dropdown; picking a target already used swaps nothing silently: show "port3 is used by wan1 - reassign?" confirm (FGT to FGT already swap-safe; keep that, add the same prompt there).
  2. **Management port lock.** If the target backup identifies a management interface (`mgmt`, `management only` flag, or the interface in `system global admin-port` context), mark it "management" and refuse to map a data interface onto it unless the engineer unlocks with a toggle; map the source management port to it by default.
  3. **Export mapping / Import mapping** buttons (text file `ark-ifmap.txt`: `source -> target [zone] [nameif] [level]` one per line; `#` comments allowed). Import fills what matches by source name, lists unmatched lines in a dialog. Lets the same mapping be reused for the second box of an HA pair or another site with the same hardware.
  4. **Trim names** right-click on a row or column header: apply F3 to the target names in the table and show the result before applying.
  5. **Auto-create zones.** Button "Auto-create zones": for each mapped interface with no zone, create a zone named after the source interface (or role: `wan`, `lan`, `dmz`) and tag it `(auto)` in the table and the report; reuse a same-named zone that already exists in the target backup. Warn when two source zones merge into one target zone (many-to-one, can reorder or hide rules; reuse the `shadow` logic of F9) and when a name exceeds the limit.
  6. **Hard checks** shown as a status line above the table, blocking "Next": target has fewer ports than used sources (suggest "Leave out" for unused ones), two sources to one port, a VLAN whose parent is unmapped, an aggregate whose members are unmapped.
  7. **Delete / Leave out** a source interface: confirm dialog lists the rules, routes, NAT and VPNs that will lose their only port (this list already exists as review items; show it before, not after).
- **Defaults.** Auto-create zones off; management lock on; same-name fill unchanged.
- **Report.** "Interface mapping" table (source, target, zone, status auto/manual/left out) and "Zones created".

### F7. Selective export and unreferenced-object handling

- **Why.** SM `-k` (default on), FC "Discard unreferenced", FMT "Migrate only referenced objects" and the Sophos CLI's per-class switches are used on almost every job: configs carry years of dead objects.
- **UI.** Map page (cross-vendor and FGT to FGT), right column card "What to carry over". Checkboxes with defaults:
  - Interfaces and zones [on], Static routes [on], Policy routes and SD-WAN [on], Address and service objects [on], Firewall rules [on], NAT [on], VPN [on], Users and groups [off, because they cannot carry secrets], DHCP [on], System settings [on for FGT to FGT only].
  - Separate checkbox **Discard unreferenced objects** [default off for FGT to FGT; on for cross-vendor], with the sentence "N objects are not used by any rule, NAT, group or VPN".
  - Checkbox **Import interfaces switched off** [default on for cross-vendor targets, off for FGT to FGT] (copies the Sophos CLI safety default).
- **Behaviour.** Unreferenced = not referenced from any rule, NAT entry, route, VPN selector, group that is itself referenced (compute transitively over `model.index(m)`; groups referenced only by unreferenced groups are unreferenced). Built-ins and objects named in `system` settings (DNS servers, syslog) count as referenced. Unticking a class: the class is not written, every ledger row in it becomes `skipped` with reason "not selected", and every other object that referenced it gets a dangling-reference check: the dependent rule is written disabled (F5) with reason "references X which was not carried".
- **Buckets.** Discarded unreferenced objects go to the ledger as `skipped` with reason "not referenced". Add a table "Not carried over" on the Review page with a per-row **Move to carried** button (FC "Move to Converted") that re-adds the object (and its dependencies) and removes the row. Allowed for address, group, service, service group, schedule, IP pool.
- **Report.** Section "Not carried over" (kind, name, reason) so nothing disappears.
- **FGT to FGT engine.** The class switches map to `opts.skip_sections` consumed by `cli_sections` and `convert`; unreferenced discard only applies to address, addrgrp, service, service group, schedule objects, and defaults off because the file is meant to be a faithful copy.

### F8. Duplicate object finder and merge

- **Why.** The most-used cleanup in Expedition, and offered by FC and FMT. A 5-year-old config has dozens of `10.1.1.5` host objects.
- **UI placement.** Summary page, new tab "Duplicates" (cross-vendor and FGT to FGT) with a count badge; also reachable from Review via a "Duplicates (N)" informational row.
- **Detection.**
  - **By content** (default): same type and same normalised value. Addresses: host/subnet/range/fqdn/geo compared after `model.to_cidr`/`classify` normalisation (a /32 host equals a host). Services: same protocol and same normalised port ranges and ICMP type/code. Groups: same member set (order ignored, nested groups flattened for the comparison only).
  - **By name** (option): names equal ignoring case.
  - Built-in objects and objects named like a vendor built-in are never merged away.
- **Table.** One row per duplicate set: Kept (dropdown of the set's names; default = most-referenced, ties broken by shortest name, then first alphabetically; shown bold), Duplicates, Value, References (total count). Checkbox per set; **Select all** and **Auto select** (re-applies the default).
- **Merge.** Button **Merge selected**: every reference (rule src/dst/service, NAT fields, group members, VPN selectors, routes where applicable) is rewritten to the kept name; the duplicate objects are marked `skipped` in the ledger with reason "merged into X". A merge history table at the bottom lists every merge (kept, removed, references rewritten). **Undo last merge** is available until Export.
- **Safety rules.** Never merge across different VDOMs or contexts; never merge an object whose comment differs only if `opts.dup_keep_comments` is on (default off: comments ignored). If merging would put a group inside itself, skip and note.
- **Option.** `opts.merge_duplicates` default **off** (nothing merges unless the engineer presses Merge). Pre-ticking is not done on purpose: auto-merging changes object names rules were audited under.
- **Report.** "Merged duplicates" table; stat "objects: before / after".

### F9. Rule analysis: shadowed, redundant, disabled, expired, overlapping

- **Why.** FMT Optimize ACL, the Cisco analyzer, AlgoSec and Expedition all report these; for a field engineer it is the "should we really carry all 1,400 rules" conversation. Ark already has the logic for one case in `sophos.shadow`.
- **Where.** New `analyze.py` working on the Model (so it serves FortiGate, Sophos and ASA sources). Move `sophos.py` `shadow`, `addr_cover`, `svc_cover` into it and have Sophos call it (keeping the "merging interfaces into zones caused this" message as the `caused_by_migration` flag). UI: Review page new tab "Rule analysis"; Summary rule table gets a "Finding" column.
- **Findings (exact definitions, report only, never delete).**
  1. **Shadowed**: a later enabled rule B is fully covered by an earlier enabled rule A with a different action (src zones/interfaces, dst, src addresses, dst addresses, services all subset of A's; negation makes the comparison "unknown", skip with info). Result: B never matches.
  2. **Redundant**: same containment, same action. B is unnecessary.
  3. **Disabled**: rule disabled in the source.
  4. **Expired**: schedule is one-time and its end date is in the past (use the date of the run).
  5. **Overlapping objects**: a rule lists a host and also a network that contains it, or two services where one contains the other.
  6. **Mergeable suggestion** (info only): consecutive rules, same action, same source and destination, services/destinations differ.
  7. **Unused target** (info): rule references an object that is empty (group with no members).
- **Comparison.** Expand groups to member lists (flatten with `model.flatten`), compare addresses with `model.addr_contains`, services by protocol and ranges. Time budget: O(n^2) over rules with an early exit on zone mismatch; show a progress line for n > 2,000 and stop at 20,000 rules with a note ("analysis limited to the first 20,000 rules"); never block the conversion.
- **UI.** Tab rows: Finding, Rule, Base rule (the covering rule, linked), Why. Row actions (bulk capable, only available on cross-vendor and FGT to FGT where the output allows): **Migrate as is** (default), **Migrate disabled**, **Do not migrate** (ledger `skipped`; listed in report). Defaults for all findings: Migrate as is, except Disabled-in-source rules which keep their disabled state.
- **Export.** "Download rule analysis (.xlsx)" with a Summary sheet (counts per finding) and a Detail sheet (rule id, name, finding, base rule id, action, source/destination/services expanded). Reuse the existing openpyxl path used by the Summary Excel export (`app.py`).
- **Caveat text in report.** "Findings come from the configuration alone. A rule can look redundant but match logging or accounting intent. Check hit counts (F16) before deleting."
- **Report.** Section "Rule analysis" with counts and the table.

### F10. Pre- and post-migration reports, checklist and secrets worksheet

- **Why.** The pre/post pair is the core deliverable in FMT; Ark's HTML report covers FGT to FGT only. Engineers hand this to customers.
- **Pre-migration report** (built from the ledger and parsed model, available from Home once both sides are loaded, before mapping): Source summary (hostname, vendor, version, model), counts per category, support matrix rows that matter (F2), **Lines with errors / ignored / unparsed** (F1), duplicates and unused counts (F7/F8), rule analysis counts (F9). Printable, plus CSV per section.
- **Post-migration report** (after export): Summary with **before / after counts per category** (from `model.counts` of source against what the writer emitted, plus a small bar per category), Selected options (F7), Interface mapping and zones (F6), Renamed objects (F3), Merged duplicates (F8), Not carried over (F7), Rules written disabled (F5), Rule actions chosen (F9), Decisions and unresolved items (F4), Not converted (F1), Errors.
- **Format.** One HTML file (same print stylesheet as now) plus `report.json`: `{"meta": {...}, "stats": {...}, "ledger": [...], "notes": [...], "decisions": [...]}` and one CSV per ledger status (`not-converted.csv`, `changed.csv`, `disabled.csv`, `renamed.csv`). Warnings carry `{feature, message, context}` like the Sophos CLI so they can be diffed between runs (F15).
- **Checklist (generated, printed at the end of the report and shown on Export).** Items are only added when relevant:
  1. Back up the new box; note firmware.
  2. Certificates present in the source (count) must be re-imported.
  3. Secrets to re-enter, as a table: VPN pre-shared keys (tunnel names), LDAP/RADIUS shared secrets, local user passwords, admin passwords, SNMP communities, dynamic-routing keys. Each row names the object so nothing is guessed.
  4. Interfaces imported switched off: list, enable one by one.
  5. Rules written disabled (F5): list.
  6. Vendor-specific load check (reuse `HOWTO`): `diagnose debug config-error-log read` before any reboot (FortiGate); Log Viewer > Admin (Sophos); `show running-config` + `packet-tracer` (ASA).
  7. Post-cutover tests: clear ARP on neighbours, ping each gateway, one flow per VPN tunnel, one flow per NAT/VIP, check logging reaches the collector, confirm admin access from the management network.
- **Secrets worksheet (feature 13) plugs in here.**
- **Zip.** Add "Download everything (.zip)" on Export containing all output files, the reports, `names-map.csv`, `unparsed-lines.txt`, `ark-ifmap.txt`. Built in memory in `app.py` with `zipfile`, no temp files.

### F11. Option panel with safe defaults, shown once, remembered per session

- **Why.** FC, FMT, SO and SM each expose 10-30 conversion options with documented defaults; Ark's few options are scattered. One panel makes the run reproducible and goes in the report.
- **UI.** Map page, collapsible card "Conversion options", summary line "Defaults" or "N changed". A **Reset to defaults** link. The chosen options are printed in the report (post-migration "Selected options").
- **Options (exact list, key, default, applies to).**
  | Key | Label | Default | Applies |
  |---|---|---|---|
  | `skip_sections` | What to carry over (F7) | all on except users | all |
  | `discard_unref` | Discard unreferenced objects | off FGT to FGT, on cross-vendor | all |
  | `iface_disabled` | Import interfaces switched off | on cross-vendor | cross-vendor |
  | `nat_mode` | NAT strategy: `safe` (write NAT entries only) or `linked` (also create the firewall rules that allow the NAT'd traffic) | `linked` for ASA/FortiGate to Sophos, `safe` for FortiGate to FortiGate | cross-vendor |
  | `central_nat` | Use central NAT instead of policy NAT (FortiGate target) | auto: central when the source is ASA or Sophos, policy when FortiGate | cross-vendor to FortiGate |
  | `keep_names` | Keep rule names; put id in comment only | off | all (F5) |
  | `policy_index_start` | First policy id | 1 | FortiGate target |
  | `fallback_iface` | Where an unmappable interface/route/gateway goes | none (item is left out and reported) | cross-vendor; values: a target port; if set, every use is logged as a warning |
  | `asa_inline_groups` | Expand ASDM/CSM auto groups (`DM_INLINE_*`, `CSM_INLINE_*`) | on | ASA source |
  | `asa_default_allow` | Add "allow high to low security level" rule when the ACL is absent | off | ASA source |
  | `asa_unref_acls` | Also convert ACLs that are not applied to any interface | off | ASA source |
  | `route_zones` | Derive rule interfaces from routes (F14) | off | ASA source |
  | `hairpin_discard` | Drop rules whose source and destination interface are the same | off | cross-vendor |
- **Behaviour.** An option that does not apply to the chosen pair is hidden, not disabled. Every option has a one-line "what changes" caption written in the actual terms of the target (copy the Sophos CLI help text style).
- **Report.** The table above with chosen values; keys present in `report.json["meta"]["options"]`.

### F12. Inline errors/warnings in the output and per-section files

- **Why.** FC writes `# Error:` and `# Warning:` next to the offending command and splits output into numbered files so a failed section can be re-run alone; a console paste of one huge file hides failures.
- **Behaviour.**
  1. In script outputs (FortiGate CLI, ASA script) each ledger row with status other than `converted` writes a comment line directly above the object it concerns: FortiGate `# Warning: ...` / `# Error: ...` (FortiGate treats `#` lines as comments in a script; in the paste console `#` is also ignored), ASA `! Warning: ...`. For Sophos XML, write an XML comment `<!-- Ark: ... -->` before the element (the importer ignores comments; keep the tests in `sophos.check` passing). Items that were not written at all get a comment where they would have been, e.g. `# Error: policy 12 'VPN to HQ' not written: user-based source not supported`.
  2. Undefined references that survive (`model.validate`) print `# Error: Undefined srcaddr object "name"` next to the policy, as FC does.
  3. **Numbered section files** in dependency order, one download each and one combined file: FortiGate target `01-system-interface`, `02-system-zone`, `03-firewall-address`, `04-firewall-addrgrp`, `05-firewall-service`, `06-firewall-schedule`, `07-firewall-vip`, `08-firewall-ippool`, `09-router-static`, `10-firewall-policy`, `11-firewall-central-snat`, `12-vpn`; ASA `01-interfaces`, `02-objects`, `03-object-groups`, `04-access-lists`, `05-nat`, `06-routes`, `07-vpn`; Sophos stays one tar plus the optional per-entity previews. The existing CLI sections already follow paste order; this adds numbering, a `README-load-order.txt` and the combined file.
  4. A header comment block at the top of each script: Ark version, source hostname and version, date, option summary, counts of warnings and errors, and the sentence "Search this file for lines starting with # Error: and # Warning: before loading."
- **UI.** Export page shows "N errors, M warnings are marked inside the files" with a button "Show marked lines" listing them with file and line.
- **Test.** Parse each output back (the readers already exist) and assert that every `# Error:` has a ledger row and the file still loads in the reader.

### F13. VPN pre-shared key worksheet

- **Why.** FMT blocks validation until every tunnel has a key and offers an Excel round trip; FortiGate configs only hold encrypted PSKs and ASA configs only show `*****` unless `more system:running-config` is used. Without this the engineer discovers dead tunnels after cutover.
- **UI.** Review page, new card "VPN keys" (appears when the source has IPsec tunnels). A table: Tunnel, Peer address, IKE version, Key status (`present in file` / `encrypted, cannot be carried` / `missing`), and a masked input per row.
- **Behaviour.**
  - Keys the reader can use in clear text (ASA when the file came from `more system:running-config`, Sophos UTM exports, FortiGate with private-data-encryption off and plain `set psksecret`) are shown as `present` (never displayed; only the length and "show" toggle on click).
  - Encrypted or absent keys are `needs key`. Buttons: **Download worksheet (.csv)** (Tunnel, Peer, IKE, Key empty) and **Upload worksheet** to fill in bulk; or type into the cell.
  - Keys live in page memory only, are sent with `/api/migrate`, are written into the output where the target syntax carries them, and are never written to the report. The report lists tunnel names and key status only.
  - Gate: an IPsec tunnel with no key is written **disabled** (F5) with `# Error: pre-shared key missing`, and listed in the checklist. The engineer can pass **Skip keys** and enter them on the box.
  - Validation: length at least 5 (SFOS rejects shorter), no leading or trailing space, warn on keys shorter than 12.
- **Options.** `vpn_keys` map `{tunnel: key}` in the request only.
- **Privacy.** A banner on the card: "Keys stay in this window and go into the output file. The output file is as sensitive as the old config." Sanitize is not applied to this path.

### F14. Route-aware rule interfaces and a route table

- **Why.** ASA ACLs bind to one interface and say nothing about the destination interface; FC "auto policy interfaces" and FMT "Populate destination zones" read the routing table. Ark's readers already set `rule["guessed"]`; this makes it a controlled feature with an editable route table instead of a hidden heuristic.
- **Behaviour.**
  - For every rule whose `src_if` or `dst_if` is `any` and whose addresses are specific, compute the interface by longest-prefix match of the rule's source/destination addresses against connected networks (from interface IPs) and static routes (from `m["routes"]`, enabled only; ignore dynamic routes, PBR, NAT). If the rule's addresses span several interfaces, produce **one rule per interface only when `opts.route_zones_split` is on** (default off, warning "can multiply the rule count"); otherwise keep `any` and add an info note.
  - If no route matches: keep `any`, ledger `changed` reason "no route found; interface left as any".
  - Mark every derived interface `guessed` and print the count in the Review row "Interfaces derived from routes (N)" with a table (rule, derived interface, matching route).
- **UI.** Map page, card "Routes used to find rule interfaces": the table of connected and static routes (Network, Via, Interface, Source: file/added), buttons **Add route** and **Delete selected** for engineer-supplied extra routes (needed when the ASA file lacks upstream routes), and a toggle matching `route_zones` (default off).
- **Defaults.** Off; the existing behaviour of the readers (derive only when unambiguous) stays until the toggle is on, so no current output changes.
- **Report.** "Interfaces derived from routes" table and, if split was used, "Rules expanded" (source rule -> N rules).

### F15. Compare two conversions (what changed since last run)

- **Why.** Customers keep changing the live firewall during a two-week migration. FC "Compare Two Conversions" and Sophos "Config Compare" let you re-convert and push only the delta; engineers otherwise redo everything.
- **UI.** Home page: link "Compare with an earlier run". Opens a dialog with two file slots (old and newer **source** backups, same vendor). Runs both through the same reader and shows a diff page (new page `diff`, not a step in the main flow).
- **Behaviour.**
  - Compare object by object using the Model, keyed by `(kind, name)`; for rules key by id, for routes by `(dst, gateway, interface)`. Status per item: **Added**, **Deleted**, **Changed** (same key, any field differs; show a field diff `Was -> Now`). Rules that moved position without other change are **Moved** (info).
  - Filters by kind and status; counts per kind at the top; the diff is the same `table()` component.
  - **Export delta**: tick rows (default none = all) and press "Export changes as CLI". For a FortiGate target the writer is run on a sub-Model containing only the ticked Added/Changed objects (plus their referenced dependencies marked "already exists on target") and, for Deleted, emits `delete` lines in a separate file `deletions.txt` that Ark never merges automatically (deletes are listed, not applied). For Sophos a smaller tar with only those entities. The delta uses the **same interface map** as the last run if the engineer loaded it with F6 import.
  - Never touches the first conversion's output.
- **Equivalence check (stretch, same page, behind "Check equivalence").** Using the Model of the source and the Model read back from the generated output (readers exist), report rule pairs where a sampled flow (every combination of the first source/destination address and first service in each rule, up to 5,000 samples) gets a different action. Start with a simple first-match evaluator in `analyze.py`; keep it labelled "sampled, not exhaustive".
- **Report.** Diff table in the post-migration report if a diff was run: "Changes since the first run".

---

## 3. Features to deliberately NOT copy

| Feature | Seen in | Why Ark skips it | What Ark does instead |
|---|---|---|---|
| Push straight to the device (REST API one-click, live log, retry failed objects) | FC, FMT, SM | Needs credentials for the customer's live box, network reachability from the engineer's laptop, API tokens, per-vendor session handling and rollback that Ark cannot guarantee. It breaks "local only" and "nothing leaves this PC" and puts a mistake straight into production. FC itself reports false successes on some profiles. | File output plus the load instructions and `config-error-log read` check; per-section numbered files (F12) so a failed section is re-run alone. |
| Live connect / SSH pull of the old config (including hit-count collection) | FMT (ASA), FC | Same credential and reachability problem; engineers already have the backup file; storing a device password is out of scope. | Optional paste/upload of `show access-list` and policy-statistics output for hit counts (section 4, item 1). |
| Licence, trial and activation, partner portal, ticket service | FC, SO | Ark is free and offline; licensing logic adds nothing for the user and needs a network. | None. |
| Cloud-hosted instance, cloud-delivered management (cdFMC, FortiGate Cloud, Security Cloud Control) | FMT, FC | Needs accounts, tokens and uploading customer configs; Ark's promise is that configs never leave the PC. | Local Windows exe. |
| FortiManager / FMC / Panorama / FortiProxy output formats | FC, FMT, EX | Different object models and ADOM/domain handling; the field jobs are single boxes. Large effort for a small share of work. | Revisit only if a customer needs managed output. |
| Telemetry ("Cisco Success Network"), software-update check that phones home | FMT | Violates "local only". | Version shown in the About dialog; engineer checks the GitHub release page. |
| Persistent project database and "resume migration" (PostgreSQL in FC, SQLite in FMT, per-project MariaDB in EX) | FC, FMT, EX | Stores secrets on disk; Ark deliberately keeps everything in memory. A refresh already restores the session through `/api/session` while the process runs. | Mapping export/import (F6) and `report.json` are the only things written, by the engineer, on purpose. |
| Docker/VM stack, RabbitMQ, web-server install | EX | EX is abandoned partly because of its weight. | One exe. |
| ML policy enrichment from traffic logs (App-ID), policy optimizer, rule-usage learning | EX, PA | Needs a log pipeline and a vendor-specific classifier; out of scope for a migration tool and not offline-friendly. | Hit-count import (backlog) is the lightweight equivalent. |
| NAT-merge engine (merging NAT rules into generated policies at varying depth) | FC | FC needs it because FortiGate policy NAT is per-policy and sources have separate NAT tables; it creates 2-3x the policies, can run for hours and is the source of FC's known failures ("Generate NAT policy failed"). Ark's model keeps NAT as its own list and the writers choose central or linked NAT (F11), which is predictable. | NAT strategy option (`safe` / `linked`) and an explicit note for every NAT that cannot be expressed. |
| Translating security profiles (AV, IPS, web filter, app control, SSL inspection) between vendors | FC, EX (app mapping) | Vendor signatures and categories do not map 1:1; any automatic mapping would give false security. FMT also leaves this to the engineer. | Ledger row `manual` per profile with "re-create on target" and, where the model carries a profile name on a rule, the rule is written with the profile slot empty and a note naming the source profile. |
| Palo Alto application mapping table | FC | Ark has no Palo Alto reader or writer; do not build UI ahead of a vendor. | Revisit when PAN-OS support exists. |
| SSL VPN to IPsec conversion wizard | FC | Specific to the FortiOS 7.6 tunnel-mode removal, needs user-group and pool decisions per portal; narrow audience; the existing 7.6.3 note covers the risk. | Version note stays; revisit if the 7.6 jobs appear. |
| Check Point, Juniper, SonicWall, WatchGuard, Huawei and other source vendors | FC, EX, SM | Not in the engineer's stated scope (FortiGate/Sophos/ASA); each reader is a project. | Add only on request. |
| Bulk conversion (zip of many devices sharing one mapping) | FC | Rare in field jobs; mapping export/import (F6) covers the reuse case at far lower cost. | F6 import. |
| Notification centre and support bundle | FMT | The bundle ships logs and the DB to the vendor; Ark has no vendor to send to and no DB. The notes list on Review already serves as the message log. | A redacted `report.json` the engineer can send themselves (Sanitize can be run on the source first). |
| Multi-context ASA merge into VRFs | FMT | Depends on a VRF-capable target model Ark does not yet write. | Convert one context at a time (item 8 in the inventory, backlog). |
| Rule-edit UI that rewrites the policy (change action, attach profiles, edit src/dst per rule) | FMT, FC | Turns Ark into a policy editor with its own undo and validation burden. The risky part (what changed vs source) is already covered by F5/F9 decisions. | Decisions are limited to migrate / migrate disabled / do not migrate; edits happen on the target box. |

## 4. Backlog after the top 15 (not specified here)

1. Hit-count import (ASA `show access-list` text, FortiGate policy statistics paste or CSV) shown as a column and used by F9 to flag never-hit rules with the Cisco caveat about counter resets (inventory 51).
2. ASA multi-context and FortiGate VDOM selection and rename in cross-vendor runs (inventory 8).
3. Capacity warning by target model (inventory 12, 52) once a device-limits table exists.
4. Sanitize: reversible mapping file, fixed INDEX-style naming option (`ADDR_n`, `INTERFACE_n`) and comment stripping to match the FortiConverter Obfuscator category list (inventory 72).
5. ASA as a write target (the nav and HOWTO already assume it; `migrate.run` raises today).
6. Bulk rename with prefix/suffix and find/replace (inventory 44) after F8 proves the rewrite-references code.
7. Pre-migration checklist screen (inventory 7) once the report exists.

## 5. Suggested implementation notes

- Add three small modules rather than growing `convert.py`/`sophos.py`: `names.py` (F3), `analyze.py` (F8, F9, F14, F15 helpers), `support.py` (F2). The ledger helper lives in `model.py` next to `note`.
- Everything works on the neutral Model, so one implementation serves FortiGate, Sophos and ASA sources; the FGT to FGT engine only needs adapters for F1, F4, F7 and F10 because it edits the original text tree.
- Tests: extend `test_ark.py` with (a) the ledger completeness invariant per sample file, (b) names limits, (c) duplicate merge keeps `model.validate(m) == []`, (d) analyze finds a planted shadow/redundant pair, (e) output round-trips through the readers with the inline comments present.
- Keep each feature behind its own option so the current outputs stay byte-identical until a feature is switched on; this keeps `build.bat` tests green during rollout.
