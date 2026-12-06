<p align="center"><img src="logo-readme.png" width="110" alt="Ark logo"></p>

<h1 align="center">Ark</h1>
<p align="center"><b>Firewall migration tool</b> &middot; FortiGate &middot; Sophos Firewall &middot; Cisco ASA &middot; Palo Alto PAN-OS &middot; Huawei USG &middot; SonicWall, any direction &middot; FortiGate &rarr; FortiGate (new model)</p>

Ark moves a firewall configuration to a new box: a newer FortiGate model, or across vendors between FortiGate and Sophos Firewall. It reads the old backup, lets you map interfaces to the new box, rewrites every rule, NAT, route and object that uses them, and gives you files to import or paste, with a review of everything that could not be carried exactly.

It runs on one Windows PC as `Ark.exe` (own window and tray icon). Backups hold passwords and keys, so Ark listens on `127.0.0.1` only, keeps files in memory, and never saves or sends them anywhere.

![Home: source, target and the support matrix](docs/screenshots/01-home.png)

## Features

| Area | What Ark does |
|---|---|
| **Read** | FortiGate backups (`.conf`, any 6.x/7.x), Sophos Firewall exports (`.tar` or `Entities.xml`), Cisco ASA running-config, PAN-OS XML / `set` / brace output, Huawei USG `display current-configuration` (`.cfg` / `vrpcfg.zip`), SonicWall settings `.exp` or E-CLI text. Vendor is detected automatically. |
| **Summary** | Interfaces, zones, SD-WAN, routes, DHCP, policies in match order, IPsec / SSL VPN, addresses, services, groups, VIPs, IP pools, security profiles, users, admins. Search, sort, right-click "where used", Excel export. |
| **Support matrix** | Before converting: what carries over for this pair (supported / partial / manual / not supported) and how much of each is in *your* file. |
| **Interface mapping** | Old interface &rarr; new port, Sophos zone or FortiGate zone. Every reference follows in one pass (swaps are safe). Management-port lock, auto-create zones, import/export mapping, hard checks before you continue. |
| **Clean-up** | Duplicate object finder and merge (with undo), unreferenced objects, rule analysis: shadowed, redundant, disabled, expired, overlapping, never hit; merge suggestions (info only); before / after per rule (right-click a rule). |
| **IPv6 and routing** | IPv6 addresses, groups, rules, interface addresses and static routes on every vendor (split per family where the target needs it); a basic BGP and OSPFv2 section (neighbors, networks, areas, passive interfaces, redistribution; interfaces through the map). NAT66/NPTv6, route-maps and passwords: notes only. |
| **Equivalence check** | Review > Equivalence: sampled flows from the rules' own addresses and ports are decided first-match on the source and on Ark's output read back; every flow decided differently is listed (sampled, not exhaustive) with its cause: unexplained (check by hand), shared zone (the map merged two interfaces), or in the ledger (expected). Also in the post report and per file in a batch. |
| **Capacity** | Type the new box's model on the Map page (prefilled from its backup): counts are checked against the vendor's published limits; over a limit is an action-required item on Review. |
| **Projects** | Header > Project: save the whole migration (both files, map, options, decisions, merges, renames, hit counts) in one `.arkproj`, encrypted for this Windows user (optional password); open it later to carry on. Typed VPN keys are never saved. |
| **Bulk rename** | Summary > Addresses / Services > Rename: prefix, suffix, replace, regex or case for many objects, with a preview; every reference follows; undo. |
| **Hit counts** | Paste the old box's counters (ASA `show access-list`, FortiGate `diagnose firewall iprope show 100004` / REST JSON / policy CSV, PAN-OS `show rule-hit-count`): Hits column and never-hit rules. |
| **VDOMs / contexts** | Multi-VDOM FortiGate: pick the VDOM to convert on Home. ASA system config: contexts listed (load each context's own config). |
| **Options** | Carry over by section, discard unreferenced objects, keep rule names, interfaces imported off, NAT linked/safe, first policy id, fallback port. |
| **Review gate** | Every "action required" item must be accepted or marked fixed before export (or export anyway, recorded in the report). Nothing is dropped silently: every object has a ledger row (converted / changed / partial / disabled / manual / unsupported / skipped). |
| **Output** | FortiGate &rarr; FortiGate: full restorable config (file A / file B) + clean CLI scripts. Cross-vendor: Sophos import `.tar`, or CLI as numbered section files with a load-order README (FortiGate, ASA, PAN-OS `set` commands, Huawei VRP, SonicWall E-CLI). Rules that cannot be expressed are written **disabled**, tagged `name_#id` with the reason; `# Error:` / `# Warning:` marks sit right above the object they concern. |
| **VPN keys** | Worksheet for pre-shared keys (they cannot be carried encrypted). Typed keys go into the output only, never to disk or the report. Site-to-site IPsec is written for every target (Sophos: policy-based, imported inactive; SonicWall: VPN policy, RANDOM key and disabled when none is typed). |
| **Device errors** | Export page: paste what the new box printed on load (console, `config-error-log`, commit/validate, Sophos import log); each error is tied to the output file and line, the object, its ledger row and a fix. Shown in the post report. |
| **Batch** | Many configs to one vendor in one go (optional `ark-ifmap.txt`): one zip with each file's outputs and reports plus `summary.csv`. Also `python batch.py <target> <files...>`. |
| **Guide** | Printable technician guide (`?` in the header, per-step `?` links): export and load per vendor, review statuses, limits, checklist. |
| **Compare** | Two backups of the same box: added / deleted / changed / moved, and export only the delta. |
| **Reports** | Pre- and post-migration reports, `report.json`, ledger CSVs, rule-analysis Excel, and "download everything" as one zip. |
| **Sanitize** | Safe copy of any config Ark reads (all six vendors; SonicWall `.exp` is decoded, cleaned and re-encoded) to share: secrets removed, IPs scrambled consistently, names, comments and your customer words replaced. |

## Screens

| | |
|---|---|
| ![Summary](docs/screenshots/02-summary.png) **Summary** of the old box | ![Policies](docs/screenshots/03-policies.png) **Policies** in match order |
| ![Map](docs/screenshots/05-map.png) **Map interfaces** to ports and zones, with options | ![Review](docs/screenshots/06-review.png) **Review gate**, VPN keys and the ledger |
| ![Rule analysis](docs/screenshots/07-rule-analysis.png) **Rule analysis** (shadowed, redundant...) | ![Export](docs/screenshots/08-export.png) **Export** files, reports and checklist |
| ![Interfaces](docs/screenshots/04-interfaces.png) **Interfaces**, VLANs, zones and where each is used | ![Sanitize](docs/screenshots/09-sanitize.png) **Sanitize** a config before sharing |
| ![Batch](docs/screenshots/11-batch.png) **Batch**: many configs to one vendor | ![Guide](docs/screenshots/12-guide.png) **Built-in guide** per vendor |
| ![Equivalence](docs/screenshots/13-equivalence.png) **Equivalence check**: sampled flows, source vs output | |

Dark mode:

![Dark mode](docs/screenshots/10-dark.png)

Screenshots use public test configurations only (`fixtures/`), never customer data.

## Use

1. **Source:** drop the old box's backup (FortiGate: System > Configuration > Backup, unencrypted; Sophos: Backup & firmware > Import export > Export).
2. **Target:** pick the vendor. Optionally drop a backup of the new box for its real port names (needed for a full FortiGate &rarr; FortiGate config).
3. **Map** interfaces, set options, **Review** and resolve, **Export**.
4. **Load:** FortiGate: restore file A or paste the sections in order, then `diagnose debug config-error-log read` before any reboot. Sophos: Import the `.tar`; interfaces arrive switched off, enable them after review.

## Build and test

```
for %t in (test_*.py) do python %t
build.bat
```

`build.bat` installs PyInstaller, Pillow, pystray and openpyxl, runs every test suite and writes `dist\Ark.exe`. Bump `VERSION` in `app.py` first. Development server: `python app.py 8929`, then http://localhost:8929. README screenshots: load a fixture, then `node tools/shots.mjs http://localhost:8929`. Guide: edit `docs/guide.md`, then `python tools/mkguide.py`.

Real customer backups go in `samples\` (ignored by git); tests use them when present.

## Limits

- A converted config is not supported by Fortinet or Sophos. Test it on the new box before it goes into service.
- Encrypted secrets: FortiGate &rarr; FortiGate copies them unchanged (they load when private-data-encryption is off). Across vendors they cannot be carried: re-enter them (the VPN key worksheet helps).
- Security profiles, dial-up and any/any route-based VPNs, HA and admin accounts are listed for manual work, not converted. Dynamic routing: basic BGP / OSPFv2 only (Sophos exports hold no routing; OSPFv3, RIP, route-maps by hand).
- The equivalence check samples flows: no difference found does not prove the rule bases are the same. NAT, users and schedules are not simulated.
- Projects use Windows DPAPI: a project opens only for the same Windows user on the same PC.
- Multi-VDOM FortiGate backups: FortiGate &rarr; FortiGate converts every VDOM through files A/B (CLI scripts cover single-VDOM); to another vendor, one VDOM at a time.

Created by Sameer Alhindi. Not affiliated with Fortinet, Sophos or Cisco; product names are trademarks of their owners.
