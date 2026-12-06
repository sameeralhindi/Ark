# Ark feature API contract (official-tool features, Dec 2026)

Specs: `docs/research/18-feature-gap-plan.md` (F1-F15). This file fixes the data shapes and endpoints so the backend
(`app.py` + new Python modules) and the UI (`index.html`) can be built in parallel. Cisco ASA is switched off
(`migrate.LATER`); features cover FortiGate -> FortiGate, FortiGate <-> Sophos, Sophos -> Sophos.

All POST bodies are JSON unless noted, need header `X-Ark: 1`, and return `{"error": "..."}` with 4xx on failure.

## Ledger (F1) - `model.ledger(m, kind, name, status, reason="", action="", target="", line=None)`
Row: `{kind, name, status, reason, action, target, line}`; status in
`converted | changed | partial | disabled | manual | unsupported | ignored | skipped`.
`m["ledger"]` list, `m["unparsed"]` list of `{line, text, why}`, `m["renames"]` `{kind: {old: new}}`.
Writers return the ledger in `write()` output as `"ledger"` (rows for what they wrote); `migrate.run` merges reader + writer rows.

## Endpoints

| Method + path | Body | Returns |
|---|---|---|
| GET `/api/support?src=fortigate&tgt=sophos` | - | `{"rows": [{"feature", "status": "Supported/Partial/Manual/Not supported", "detail", "count"}]}`; `count` = items of that feature in the loaded source (null if no source) |
| POST `/api/analyze` | `{}` | `{"duplicates": [Dup], "rules": [Finding], "unreferenced": [{"kind","name"}], "counts": {...}}` on the loaded source model |
| POST `/api/merge` | `{"sets": [{"kind": "address"|"service"|"addr_group"|"svc_group", "keep": name, "remove": [names]}]}` | applies to the in-memory source model, rewrites every reference; `{"merged": n, "history": [...], "analyze": <same as /api/analyze>}` |
| POST `/api/merge/undo` | `{}` | undoes the last merge batch; same shape as `/api/merge` |
| POST `/api/migrate` | `{"ifmap": {...}, "hostname", "opts": {Options}, "vpn_keys": {tunnel: key}, "decisions": {rule_id: "as_is"|"disabled"|"skip"}}` | as today plus `"ledger": [...]`, `"renames": {...}`, `"report_ready": true` |
| POST `/api/convert` (FGT->FGT) | as today plus `"opts": {Options}` | as today plus `"ledger"` |
| POST `/api/compare` (raw file body, header `X-Name`, `X-Slot: a|b`) | file | after both slots: `{"diff": [{"kind","key","status": "added|deleted|changed|moved","fields": [{"field","was","now"}]}], "counts": {...}}` |
| POST `/api/compare/export` | `{"keys": [[kind,key],...]}` | `{"files": [...]}` delta for the current target vendor (uses the last ifmap) |
| GET `/api/download/report.html?kind=pre|post` | - | printable report (pre: after source+target loaded; post: after a conversion) |
| GET `/api/download/report.json` | - | `{"meta":{...,"options":{}},"stats":{},"ledger":[],"notes":[],"decisions":[]}` |
| GET `/api/download/ledger.csv?status=...` | - | CSV of ledger rows (all when status omitted) |
| GET `/api/download/all.zip` | - | every output file + report.html + report.json + names-map.csv + unparsed-lines.txt + ark-ifmap.txt |
| GET `/api/download/vpn-keys.csv` | - | `Tunnel,Peer,IKE,Key` with empty Key column |

`Dup` = `{"kind", "value", "names": [..], "keep": suggested name, "refs": {name: count}}`.
`Finding` = `{"type": "shadowed|redundant|disabled|expired|overlap|mergeable|empty", "rule", "rule_name", "base", "why"}`.

## Options (F11) - keys and defaults (UI sends them in `opts`; backend fills defaults for missing keys)

| key | default | applies |
|---|---|---|
| `skip_sections` | `[]` (list of: interfaces, routes, objects, rules, nat, vpn, users, dhcp) - users is skipped by default in the UI | all |
| `discard_unref` | false FGT->FGT, true cross-vendor | all |
| `iface_disabled` | true cross-vendor | cross-vendor |
| `keep_names` | false | all |
| `nat_mode` | "linked" to Sophos, "safe" otherwise | cross-vendor |
| `policy_index_start` | 1 | FortiGate target |
| `fallback_iface` | "" | cross-vendor |
| `hairpin_discard` | false | cross-vendor |

## Added by the UI build (Dec 3)
- **POST `/api/review`**: `{"items": [{"key","level","kind","name","msg","choice": "fixed|accept|''","note"}], "forced": bool}` -> `{"ok": true}`.
  Sent when the Export page opens. Items are the F4 action-required rows; `choice` empty = unresolved. For the report sections
  "Decisions" (rows with a choice + note) and "Unresolved at export" (`forced` true = exported with N unresolved). Memory only.
- Optional fields the UI reads when present (degrades without them): note `kind`, `name`, `id`, `auto` (true = auto-resolved),
  `fix`/`action`; ledger row `id`, `auto`; `/api/migrate` and `/api/convert` payload `marks: [{file, line, level, text}]`
  (else the UI scans file previews / CLI text for `# Error:` / `# Warning:` / `! Warning:` / `<!-- Ark: Error: -->`);
  target port `mgmt: true` (else names `mgmt*`, `management*` count as management); model VPN `psk_status`.
- Review: a note whose `msg` equals an action-type ledger row's `reason` is shown once (as the ledger row, with the note's level).
- Options: the UI skips `users` by default for cross-vendor only; FGT -> FGT sends `skip_sections: []` (unchanged output).
- `/api/compare/export`: the UI downloads each `files[].url` in turn.
- Duplicates tab is list-only for FGT -> FGT (the backend refuses `/api/merge` there).

## UI state (page memory only)
`S.opts`, `S.decisions` (rule analysis), `S.resolved` (review gate: `{item_key: {"choice": "fixed|accept", "note": str}}`),
`S.vpnKeys`. Nothing secret goes to localStorage. Mapping export/import is a text file `ark-ifmap.txt`:
`source -> target [zone=Z] [nameif=N] [level=L]`, `#` comments.

## Backend additions (backend agent, 2026-12-03) - extensions only, no shape above changed
- `POST /api/analyze` accepts optional `{"by_name": true}` (duplicates by name ignoring case instead of by content).
  `counts` holds `rules_total`, `rules_analyzed`, `rules_compared`, `limited`, `duplicates`, `unreferenced` and one count per finding type.
- `POST /api/merge` / `undo` also return `"skipped": [str]` (sets refused, e.g. a group that would contain itself). `history` items:
  `{"kind","keep","removed":[..],"refs": n}`. Refused with 400 in the FortiGate -> FortiGate flow (that engine copies the file as is).
- `POST /api/migrate` response also has `"options"` (the options actually used, defaults filled). `vpn_keys`: each key 5-128 chars,
  no leading/trailing space, else 400 naming the tunnel; keys < 12 chars add a warn note. Keys are never stored after the run
  (only the tunnel names, for "entered" in the report).
- `POST /api/compare` with one slot loaded returns `{"slot","vendor","name","waiting": "a"|"b"}`; with both: `diff`, `counts`
  (`{kind: {added, deleted, changed, moved}}`), `a`, `b` (file names). `key` = name; rules by id; routes `"<dst> via <gw> on <if>"`.
- `POST /api/compare/export` files are `{"name","kind","size","preview","url"}`; `url` = `/api/download/<i>?delta=1`. Always includes
  `deletions.txt` (listed, never applied). Also returns `notes`, `deleted` (count), `ledger`.
- `GET /api/session` also returns `"merged"` (merge history) when merges exist.
- `GET /api/download/ledger.csv?status=a,b` accepts a comma list. `all.zip` also holds `ledger.csv`, `not-converted.csv`, `changed.csv`,
  `disabled.csv`, `not-carried.csv`.
- Options: every pair other than FortiGate -> FortiGate counts as cross-vendor for defaults (Sophos -> Sophos too).
- names.py: Sophos services/service groups are limited to 50 (as sophos.py writes them), other Sophos objects 60; forbidden
  characters are never laxer than today's writers (FortiGate also refuses `<>()#?\`; Sophos allows only `\w . - space : @ ( ) +`).

## Review fixes (2026-12-03) - shapes added or tightened
- **Options that change nothing are not offered.** `migrate.live(src, tgt)` -> (keys, sections) that take effect today:
  `skip_sections` (routes, rules, nat, vpn, users), `discard_unref`, `fallback_iface`, `hairpin_discard`, plus what the target
  writer lists in a module-level `OPTIONS` set (option keys, and `"skip:<section>"` for sections). POST `/api/mapinfo` returns
  `"live": {"options": [..], "sections": [..]}`; the UI shows only those. FGT -> FGT: no Options card (convert.py honours only
  `skip_sections`, and only for the CLI scripts; files A and B are always complete; CLI sections are picked on Export).
- `/api/migrate` and `/api/convert` answer 400 for an unknown option key or a wrong type/value (`skip_sections` list of known
  sections, booleans, `nat_mode` safe|linked, `policy_index_start` int >= 1, `fallback_iface` string). `/api/migrate` also 400s
  for `fallback_iface` that is not a target port or a mapped port, `vpn_keys` that is not an object, `decisions` that is not an
  object of `as_is|disabled|skip`. A valid option set away from its default that the pair cannot apply yet gives a warn note
  (area `options`) and is left out of the response `options` (which now holds only the options that took effect).
- `/api/migrate` response: `"vpn_keys": {tunnel: true|false}` = the output holds the typed key (names only). A writer may report
  it itself by returning `"vpn_keys": [tunnel names written]` from `write()`; else Ark searches the output files.
  Report key status: `entered` only when written, else `entered, not in the output: re-enter on the box`.
- POST `/api/review` exists (body above). 400 before a conversion or for a bad `choice`. Kept until the next convert/migrate.
  Report: "Decisions" and "Unresolved at export (N)" sections; report.json `"review": {"items": [...], "forced": bool}`.
- POST `/api/compare`: an upload of the other vendor is refused before the slot changes. `/api/compare/export`: 400 for keys
  not in the diff, and 400 until a conversion made an interface map (the delta uses it). A new source or target clears that map.
- `/api/session` `request` (FGT -> FGT) also holds `opts`.

## FortiGate -> FortiGate options in convert.py (2026-12-03) - replaces "no Options card" above
- `migrate.live("fortigate","fortigate")` = `skip_sections` (all sections but `interfaces`), `discard_unref`, `policy_index_start`,
  `force_keep`; returned as `ports.live` (`/api/source`, `/api/target`, `/api/session`). The UI shows the Options card on that map page.
- `skip_sections`: tables per section in `convert.SECTION_TABLES`. Left out of the CLI scripts and, for the tables in
  `convert.SAFE_AB`, of files A and B too (never system/hardware tables, local-in or DoS policies: those are CLI only, ledger
  reason says so). A table whose names something carried over still uses (any `set` value but free text, tunnel interfaces)
  stays everywhere with a warn note (area `Options`), so nothing dangles. The CLI "Prepare" step leaves the new box's own
  entries of a skipped section alone. A table left out of a restore file is at the new box's defaults.
- `discard_unref`: address, addrgrp, service custom/group and schedule entries nothing uses (transitive through used groups;
  entries of the new box's own file and built-ins count as used) are left out of A, B and CLI; ledger `skipped` "not referenced".
- `force_keep`: `[[kind, name]]`, kind in `address|addr_group|service|svc_group|schedule`, max 5000, names 1-200 chars (400 else).
  Those objects and everything they use are not discarded (cross-vendor: `migrate.prepare`, same rule). UI: Review > Not carried >
  "Move to carried" (only rows with reason "not referenced") re-runs the conversion.
- `policy_index_start` > 1 renumbers `firewall policy` ids in the file's order in file B and the CLI (file A keeps the old ids;
  no other FortiOS table refers to a policy id). Ledger rows `changed` "policy id X -> Y", `target` = new id. 1 keeps the ids.
- `keep_names`: no-op, always true (the file keeps every name); reported as true, never warns.
- `/api/convert` `ledger` comes from the engine (`convert.ledger`): port map rows, every change, every dropped entry.
- `/api/migrate` `ifmap` rows may carry `auto_zone: true` (made by Auto-create zones); the report lists them as "Zones created".
- `/api/migrate` payload `marks: [{file, line, level: error|warning, text}]`: from the writer's `write()["marks"]`, else scanned
  in the full output (scripts, XML, members of a .tar; a mark repeated in a later file, e.g. a per-section copy of the
  combined script, is listed once at its first file). Shown on Export.
- GET `/api/download/analysis.xlsx`: rule analysis, sheets Summary (count per finding) and Detail (groups expanded).

## Sophos writer (sophos.py, 2026-12-03)
- `sophos.OPTIONS = {"iface_disabled", "keep_names", "nat_mode", "skip:interfaces", "skip:objects"}`. No `skip:dhcp`: the Sophos
  output carries no DHCP, so there is nothing to leave out (not offered).
- `write()` also returns `"ledger"` (one row per source rule by id, address, addr_group, service, svc_group, nat, interface, source
  zone, route by `key_of`, vpn), `"renames"` `{kind: {old: new}}` (every name goes through `names.fit`) and
  `"marks"`: `[{"file": "Entities.xml", "line", "level": "error"|"warning", "text"}]` (passed on by `migrate.run`).
- Marks are `<!-- Ark: Error: ... -->` / `<!-- Ark: Warning: ... -->` on their own line directly before the element (Error =
  manual/unsupported/disabled rows, Warning = partial/changed rows: renames, split/flattened groups, a rule hidden after a zone
  merge, a DNAT no rule allows). Items not written get the comment where they would have been; IPsec at the end of the file.
  The tar still holds only `Entities.xml`; the importer, `read()` and `check()` ignore comments.
- Rule names `<name>_<id>` (`#` is outside the Sophos name characters Ark writes, so the F5 `_#` is `_`); unchanged when the name
  already ends in `_<id>`; `keep_names` keeps the source name. Description `Ark from <host> <vendor> rule <id>: <comment>`; a rule
  Ark disables: `Ark: written disabled: <reason> [from <host> <vendor> rule <id>]: <comment>` (max 255, reference never cut).
- F5: nothing is dropped. Unmapped side (zone Any), objects not written or unticked (a list with nothing left is Any), schedule,
  users, negated any, groups missing members: the rule is written `Disable`, ledger `disabled`. IPsec: see "Integration of Dec 5" (written since then).
- `nat_mode` `linked` (default): a rule that names the server port of a port-changing forward gets `<rule>_fwd` right after it
  (public address + public port, Accept). Ark never adds a rule for a DNAT no source rule allowed. `safe`: no added rules, an info
  note, the per-forward warning stays.
- `skip_sections` `interfaces`: no Interface/VLAN/Zone written, the mapped ports and zones are trusted to exist; `objects`: no
  hosts, services or groups; rules that use them are written disabled (`X (not selected)`), NAT that uses them is `manual`.
- Delta: objects with `exists` (interfaces and their zones, addresses, groups, services, NAT) are not written, only referenced;
  ledger `skipped` "already on the target (compare delta): not written again". `check(xml, ports=(), known=())` trusts `known`.

## FortiGate writer (fortigate_ir.write, 2026-12-03) - F1 F3 F5 F11 F12 F13
- `write()` also returns `"ledger"` (one row per source object it handled; the most serious status wins per object),
  `"renames"` (`{kind: {old: new}}`, also written into `m["renames"]`) and `"vpn_keys"` (source tunnel names whose typed key
  is in the output). Ledger `reason` equals the note `msg` where the writer also notes it (Review shows it once).
- `files`: `[0]` the combined script `<host>-to-fortigate.txt`, then one file per non-empty section in paste order
  (`01-system-interface`, `02-vpn-ipsec`, `03-system-zone`, `04-firewall-address`, `05-firewall-addrgrp`, `06-firewall-service`,
  `07-firewall-ippool`, `08-firewall-vip`, `09-router-static`, `10-firewall-policy`; `.txt`), then `README-load-order.txt`;
  all `kind: "script"`. VPN is 02, not the plan's 12: zones, routes and policies use its tunnel interfaces. No schedule or
  central-SNAT file (the writer writes neither). Every file starts with the same `#` header (Ark version, source host/vendor/
  version, `Date:` only when `opts["date"]` is passed - not a user option, `check()` refuses it - options, counts, error/warning
  counts). `# Error:` / `# Warning:` lines sit directly above the object (or where an unwritten one would have been).
- Rule names: `<name>_id<id>` (FortiOS refuses `#` in names, so not `_#<id>`); `keep_names` keeps the source name. Policy
  comment: `[Ark: <why disabled> | ]Ark from <host> <vendor> rule <id>[ line n][: <source comment>]`, max 255.
- `OPTIONS = {"keep_names", "policy_index_start", "iface_disabled", "nat_mode", "skip:interfaces", "skip:objects"}`.
  `policy_index_start` 1 keeps `edit 0` (FortiOS numbers them); > 1 writes explicit ids (warn note: existing ids are changed).
  `iface_disabled` adds `set status down` to every written interface except ports named `mgmt*`/`management*`.
  `nat_mode: linked` writes each VIP no rule uses with a DISABLED any-source policy `<nat>_nat` (ledger `disabled`); `safe`
  leaves it out (ledger `manual`). `skip:dhcp` is not declared: the writer writes no DHCP.
- Objects with `exists: true` (delta export) are not written; rules still name them (ledger `skipped`).

## Second review fixes (2026-12-03) - behaviour changes
- Rule key `disabled_why` (model.py): set by a reader that switches an enabled source rule off (FortiGate: an address/service it
  cannot carry; Sophos: exclusions, LOCAL zone, unknown objects). Writers write the rule disabled with that reason in the
  comment/Description, the ledger row (`disabled`, never "disabled in the source") and an Error mark; it counts in the
  "N rules were written disabled" warning.
- FortiGate and Sophos readers: a rule whose whole source/destination/service (FortiGate: also interface) list cannot be carried
  is kept DISABLED with that list as any and `disabled_why` (F5), not dropped. FortiGate reader: every object the reader drops gets its own ledger row with the real kind and
  key (address, addr_group, svc_group, nat, route `key_of`, vpn, rule id); objects that mean "any" get a `converted`/`changed` row.
  `migrate.infer_ledger` no longer turns reader notes already ledgered, or notes about rules the model holds, into rows.
- Interfaces get `fortilink: true` when FortiOS has `set fortilink enable` (Sophos writer: info note, `skipped`, no mark).
- `migrate.live/options/applied(..., engine=None)`: `engine=False` = the model path. `/api/mapinfo` and `migrate.run` always use
  it, so a FortiGate target chosen by vendor only gets `fortigate_ir.OPTIONS` and the cross-vendor defaults; the FGT -> FGT
  engine keeps its own set (both backups loaded).
- FortiGate writer: writes every model object when `discard_unref` is false (also the compare delta) and `force_keep` objects
  (with what they use); objects `exists`/left out by an option get no mark line. With `skip:objects`, objects whose FortiGate
  name differs from the source name are written anyway (the target cannot have the new name), with one warn note.
  `policy_index_start` above 4294967294 - count + 1 falls back to `edit 0` with an error note; `check()` refuses > 4294967294.
  A typed VPN key with `?`, a control character or non-ASCII is not written (random key + warning). Each unwritten VIP has its
  own ledger reason.
- `prepare()`: an object only rules left out (decisions, unticked rules, hairpins) used: reason
  `not referenced: only used by rule(s) <ids>, which ... not carried` ("Move to carried" matches reasons starting `not referenced`).
- `migrate.marks`: every marked line of a file is listed; only a copy in a later file (section file, tar member) is dropped.
- convert.py `skip_sections`: SAFE_AB tables are decided entry by entry (an entry still used stays, with what it uses; a tunnel's
  phase 2 stays with its phase 1; the new box's own named entries stay in A/B and are left to the new box in the CLI).
  Fully emptied tables go as before. `apply_options` returns `(tables, own)`; `cli_sections(..., own=())`.
- API: `/api/migrate` 400 when the body or `ifmap` is not an object; VPN keys with control characters 400 (UI too). File entries
  in the migrate payload carry `truncated: true` when the preview (first 120000 characters) is not the whole file; Copy then
  fetches the file. `/api/target` with a FortiGate backup while the source is one undoes merges (`merges_undone: n`).
  `/api/compare/export` 400 for an empty `keys`; its notes are the ticked items' (plus errors) and its ledger leaves out the
  "already on the target" rows. `sophos.write` returns `vpn_keys: []`.

## Cisco ASA stage (2026-12-04)

Cisco ASA is switched ON (remove "asa" from `migrate.LATER`). Pairs: asa->fortigate, asa->sophos, fortigate->asa, sophos->asa, asa->asa.

### Reader options (ASA source; asa.read(data, name="", opts=None))
| key | default | meaning |
|---|---|---|
| `asa_default_allow` | false | synthesise the implicit "higher to lower security level" permit for interfaces with no inbound ACL (never when a global ACL exists; note either way) |
| `asa_unref_acls` | false | also convert ACLs that are not bound by access-group (as disabled rules, ledger `disabled`) |
| `asa_inline_groups` | true | expand ASDM/CSM auto groups (`DM_INLINE_*`, `CSM_INLINE_*`) into their members |
| `extra_routes` | [] | `[{dst: "a.b.c.d/nn", gateway, interface}]` added to the routes used to derive rule destination interfaces (never written to the output) |
`migrate.run` re-reads an ASA source with these options when any differs from the default (`migrate.READ_OPTS`), and `migrate.check` validates them.

### Model additions
Rule: `acl` (ACL name), `line` (ACE line number, 1-based within the ACL, as in `show access-list`), `hits` (int or null).
Route: `extra: true` for routes from `extra_routes`.

### Endpoints
| Method + path | Body | Returns |
|---|---|---|
| POST `/api/hitcounts` | raw text of `show access-list` (header `X-Ark: 1`) | `{"matched": n, "unmatched": n, "rules": {rule_id: hits}}`; stores hits on the in-memory source model (rule.hits); FortiGate/Sophos sources: 400 |
| GET `/api/routes` | - | `{"routes": [{dst, gateway, interface, source: "file"|"connected"|"added"}]}` for an ASA source |
| POST `/api/routes` | `{"extra_routes": [...]}` | validates and stores; re-derives `guessed` interfaces; returns `{"routes": [...], "changed_rules": n}` |

### Analysis
`analyze` adds finding type `never_hit` (rule.hits == 0) with the caveat "counters reset on reboot or clear". Rule tables show a Hits column when any rule has hits.

### Writer (asa.write) - same contract as the others
ledger rows; names via `names.fit("asa", ...)`; rules that cannot be expressed written as `inactive` ACEs with a `remark Ark: <reason>` line above; marks `! Error: ...` / `! Warning: ...` above the object; numbered files 01-interfaces, 02-objects, 03-object-groups, 04-access-lists, 05-access-groups, 06-nat, 07-routes, 08-vpn + combined script + README-load-order.txt; module-level `OPTIONS` (honour keep_names, iface_disabled -> `shutdown`, skip_sections, nat_mode where it applies); `opts["vpn_keys"]` -> `tunnel-group X ipsec-attributes / ikev1|ikev2 ... pre-shared-key`, returning `vpn_keys: [names written]`.

### App / UI side of the ASA stage (2026-12-04) - shapes fixed while building; nothing above changed meaning
- `migrate.read(vendor, data, name="", opts=None)`: an ASA file is read with `migrate.read_opts(opts)` (READ_OPTS defaults
  filled) and the model keeps them as `m["read_opts"]`. **The re-read is done by `app.reread(ro)`, not inside `migrate.run`**
  (the app holds the raw file, the merge history and the hit counts): `/api/migrate` re-reads an ASA source when a reader
  option in `opts` differs from `m["read_opts"]` (keys not sent keep their stored value; `extra_routes` defaults to the list
  stored by POST `/api/routes`), then applies the merge history again (a merge that no longer applies: warn note, area
  `Merge`) and the last hit counts. A re-read clears the last output (`mig`) and the review answers.
- `asa_route_ifs` (bool, default true, ASA source only, not a reader option): false = rules the reader marked `guessed`
  get destination interface `any` in `migrate.prepare` (one warn note listing them). UI: the Routes card toggle.
- `migrate.live(src="asa", ...)` adds READ_OPTS keys and `asa_route_ifs`; other sources warn when one is set away from its
  default. `migrate.check` validates them; `migrate.check_routes(list, ifaces=None)` -> normalised
  `[{dst: network, gateway: "" | IPv4, interface}]`, at most 1000, interface must be a source interface name (API: 400 else).
- Routes with `extra: true` are removed by `migrate.prepare` for every target, ledger `skipped` reason
  `added on the Map page to find rule interfaces; never written`.
- `asa.parse_hitcounts(text) -> {(acl, line): hits}` (the parent line's hitcnt; expanded child lines share its number).
  POST `/api/hitcounts`: `matched` = source rules given a count, `unmatched` = pasted ACL lines no rule has (e.g. IPv6 ACEs);
  a paste with no counts is 400 and keeps the earlier counts. Counts live in the app (`STATE["hits"]`) and are put back on
  the rules after every re-read. GET/POST `/api/routes` also return `"guessed": n` (rules with `guessed`); POST
  `changed_rules` = rules whose src_if/dst_if changed, appeared or disappeared. Body/route errors 400; non-ASA source 400.
- `default_ifmap` for ASA -> ASA keeps the source nameif and security level.
- Report: context `"hits"` `{rule id: hits}`; a Hits column in the rule-analysis table and on rule rows of the ledger tables
  when present; report.json `"hits"`; analysis.xlsx Detail gets a Hits column when any rule has hits. ledger.csv unchanged.
  `never_hit` is only reported for enabled rules (a disabled rule is already `disabled`).
- support: 9 pairs (`support.PAIRS`); `support.asa_counts(text)` counts features the model does not hold (policy routes,
  AAA servers, trustpoints, SNMP, DHCP, DNS, NTP, logging, failover, dynamic routing, AnyConnect, dynamic crypto maps).
- `/api/migrate` `decisions` keys up to 300 characters (ASA rule ids hold the ACL name).

### asa.py details (2026-12-04) - values the shapes above take; no shape changed
- Reader ledger kinds besides the model ones: `acl` (an ACL that gives no rules: unbound `skipped`, crypto-map selector
  `changed`, standard/webtype `ignored`, bound to a missing nameif / control-plane `manual`) and `other` (one `ignored` row
  per command keyword the model does not hold, e.g. `logging`, `snmp-server`, `crypto ca`). Unreadable lines go to
  `m["unparsed"]`. `implicit_permit` is still accepted as the old name of `asa_default_allow`.
- `parse_hitcounts`: per (acl, line) max(parent hitcnt, sum of its expanded lines) - ASA prints the sum on the parent;
  max also covers outputs where the parent shows 0 or no count.
- Writer: `OPTIONS = {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"}`; `nat_mode` is not declared (the
  ASA script never adds rules for NAT). Combined file `<host>-to-asa.txt`. Rule remark `<name>_#<id> <comment>` (keep_names:
  `<name> <comment>`; reader-made names `<acl>-<line>` are not repeated), then for an inactive rule
  `remark Ark: <reason> [rule <id>]`, max 100 characters each. `iface_disabled` never shuts a `mgmt*`/`management*` port.
- VPN: written only for a fixed IPv4 peer, a mapped interface, pre-shared key, real local/remote subnets (no any/any:
  a crypto map would catch all traffic), AES with SHA (IKEv1: SHA-1) and DH 14/15/16/19/20/21; else not written, ledger
  `unsupported` (refused algorithms) or `manual`. IKE policies from priority 1000; one tunnel-group per peer (one key).

### Second review of the ASA stage (2026-12-05) - shapes added, no shape above changed
- **Model keys** (model.py documents them):
  - Vpn `pairs` `[[local, remote]]`: the source's own selectors (FortiGate phase 2s, ASA crypto-ACL ACEs); the ASA and
    FortiGate writers use them instead of every local x remote. Vpn `pfs` (phase-2 PFS group, `""` = none, absent =
    unknown) and `life2` (phase-2 SA lifetime, seconds) are now set by the ASA and FortiGate readers (the Huawei keys) and
    written by the ASA writer (`set pfs groupN`, `set security-association lifetime seconds`) and the FortiGate writer
    (`set dhgrp N` / `set pfs disable`, `set keylifeseconds`).
  - Group / Rule `lost` (str): the reader left members out (IPv6, unreadable); `migrate.run` raises their ledger rows
    from converted/changed to `partial` with that reason, for every target.
  - Rule `unbound: true`: an ASA rule from `asa_unref_acls` (switched off by the option); not counted in the F5 note.
  - Rule `ace` (str): the ASA reader's ACE text; `/api/hitcounts` compares it (`asa.ace_key`) with the pasted line.
  - Iface `acl` (bool, ASA reader): an inbound or the global ACL filters it. ASA source -> ASA target: an interface with
    `acl: false` gets no access-group and no deny-all (the implicit higher-to-lower permit stays); `implicit:*` rules are
    not written there.
  - Model `schedules` `{name: {"kind": "recurring", "days": ["monday", ...], "start": "hh:mm", "stop": "hh:mm"}}`: ASA
    time-ranges that are one simple `periodic` line. FortiGate writer: `config firewall schedule recurring` (in
    10-firewall-policy, before the policies) + `set schedule`; ASA writer: `time-range` (02-objects) + `time-range X` on
    the ACE. Other schedules still make the rule disabled.
  - Rule `guessed` only when a route lookup chose the interface; the fan-out of destination any is not guessed (one info
    note lists those rules).
- **Endpoints**: `/api/hitcounts` answers 400 when no pasted line has the ACL name and line of a rule (the earlier
  counts are kept) and returns `"mismatched": [rule ids]` (same ACL and line, another ACE: count not applied).
  `/api/migrate` answers 400 for an ifmap `port`/`nameif` with spaces or control characters and for a non-numeric
  `level`; `level` `""`/null = unset (the ASA writer keeps the source level, else by role; out of 0-100 is clamped with a
  warn note). `asa.parse_hitcounts(text, aces=None)` fills `aces` with each parent line's ACE text.
- **ASA writer**: a non-ASA rule with destination any and a destination-interface limit is written with the networks
  the source routes there (object-group, at most 256; not with dynamic/policy routing, nor for a WAN-like interface
  when no default route is in the file); a still-widened permit that comes before an enabled deny in the same ACL is
  written `inactive` (Ark remark, ledger `disabled`). A written tunnel is a destination interface (its crypto map's
  nameif); a rule FROM a tunnel is left out with a vpn-filter note. Identity NAT per crypto selector is written before
  a source NAT/PAT on the same interface. `skip_sections` `rules`: no ACL, access-group or deny-all. Compare delta
  (interfaces `exists`): no deny-all, no access-group (warn note). Text outside ASCII is left out of remarks and
  descriptions (warn note). Merged ports: warn (error when level/zone/role differ), ledger `partial` naming the dropped
  address. An ACE to the public address of a NAT that was not written is `inactive`. Unnamed source: `<vendor>-to-asa.txt`.
- **FortiGate writer**: a source NAT that covers a rule's addresses and services but only part of its interfaces (ASA
  rules fanned out, global ACL rules) becomes an extra policy `<name>_nat` with the NAT's interfaces and `set nat enable`
  right above the rule (rule ledger `changed`); the NAT row says "written" only then. ASA `static interface service`
  -> VIP with extip = that interface's address; host objects with that address mean the VIP (never the box itself).
- **Other**: support "IPsec site-to-site" also counts ASA l2l tunnel-groups that no crypto map uses (ledger `vpn`
  `tunnel-group X` `manual`). `analyze.deletions_text(dels, vendor, host, changed=())` lists changed rules of a delta
  (their old copy stays on the target). Sophos writer: the zone-merge shadow check stops after `TIME_BUDGET/3` s (info
  note). `migrate.prepare` and the emitted-name scan are linear (20,000 ACEs: seconds, not minutes).

## Integration of Dec 5 (2026-12-05) - device errors, VPN writers, VDOMs, hit counts, guide, batch, rule extras

All POST bodies are JSON unless marked raw (header `X-Ark: 1` as always). Errors: 400 `{"error"}`.

| Method + path | Body | Returns |
|---|---|---|
| POST `/api/errors` | `{"vendor"?: fortigate\|paloalto\|asa\|sophos\|huawei\|sonicwall (default: target vendor), "text": pasted box output}` | `{"vendor", "errors": [Err + "ref"], "matched": n with a file line, "unmatched": n level unmatched}`. Matched against the current run's files (cross-vendor: `mig.files`; FGT->FGT: file A, file B, CLI) and ledger. 400 before a run, empty/non-string text, unknown vendor. |
| POST `/api/vdom` | `{"vdom": name}` | FortiGate source only: the model path (cross-vendor run, analysis, hit counts, rule diff) reads that VDOM; run, merges, hit counts and review are cleared. `{"vendor", "vdoms", "vdom", "msummary"?}` (`msummary` only when the source is on the model path, i.e. not `#config-version` + convert.load). 400: not FortiGate, VDOM not in the file. FGT->FGT engine (both backups) is unchanged: files A/B copy every VDOM. |
| POST `/api/hitcounts` (raw text) | ASA `show access-list`; FortiGate `diagnose firewall iprope show 100004 <ids>` (6.x/7.x), REST monitor JSON or policy list CSV; PAN-OS `show rule-hit-count ... security rules all` table or XML API answer | dispatch by source vendor (`<module>.parse_hitcounts`). Rule key: ASA (acl, line), FortiGate policy id (= rule id), PAN-OS rule name. Same answer as before: `{"matched", "unmatched": pasted counts no rule has, "rules": {rule id: hits}, "mismatched": [ASA ids]}`; 400 for other vendors, nothing parsed, or no pasted count for a rule of this file (earlier counts kept). |
| POST `/api/batch` | `{"target": vendor, "files": [{"name", "data": base64}] (1-200), "ifmap"?: ark-ifmap.txt text, "opts"?: {Options}}` | runs `batch.run`; keeps the zip in memory (last one only). `{"summary": [summary.csv rows as {file, vendor, rules, converted, changed, disabled, manual, skipped, errors, notes}], "size", "url": "/api/download/batch.zip", "unused_map": [map lines no file used]}`. 400: no files, bad base64, unknown target, bad options or map line. A file that fails is a summary row `errors: "failed: ..."`. |
| GET `/api/download/batch.zip` | - | the last batch zip (`<file>/<outputs>`, `<file>/report.html`, `<file>/report.json`, `summary.csv`); 400 before a batch |
| POST `/api/merge-suggestions` | `{}` | `{"items": [{"rules": [ids], "field": src\|dst\|services, "at": id, "merged": Rule, "why"}], "limited": bool}` from `analyze.merge_suggestions` (10 s budget). Info only: nothing is merged. |
| POST `/api/rule-diff` | `{"ids"?: [rule ids]}` (all rules when omitted) | `{"rules": [{"id", "before": {name, src_if, dst_if, src, dst, services, action, enabled}, "after": same or null, "changed": [fields], "status", "reason", "todo"}]}` from `analyze.rule_diff(source model, last run, its ifmap, target vendor)`. 400 without a cross-vendor run (FGT->FGT has none) or `ids` not a list. |
| GET `/guide` (also `/guide.html`) | - | the bundled technician guide (`guide.html`, from `docs/guide.md` by `python tools/mkguide.py`); sections `id="s1"`..`s8"` |

Shapes added to existing answers (no shape above changed):
- `Err` (errors.py) = `{level: error|warning|info|unmatched, raw, line: int|null, file, command, kind, name, reason, fix, mark}`;
  `/api/errors` adds `ref: {kind, name, status} | null` = the ledger row it concerns (by target name, then source name; kind
  first, any kind next). Keys, passwords and ENC blobs are masked by errors.py.
- `/api/source` and `/api/session`: `vdoms: [names], vdom: the VDOM read` for a multi-VDOM FortiGate backup (absent for
  single-VDOM); `contexts: [names]` for an ASA system-context config (each context is a ledger row `manual`; nothing to pick:
  load each context's own config). `/api/session` also returns `hits: {rule id: count}` once a source model is read.
- Post report (`report.html?kind=post`, FGT->FGT report too): section "Errors from the device (n matched, m unmatched)" with
  Level, File:line, Command, Object, Reason, Fix, while the run that `/api/errors` used is the current one (a new run or a new
  source drops it). `report.json`: `"errors": [Err]` (same condition, else `[]`).
- `analyze` finding `never_hit` reads "0 hits in the pasted hit counts (counters reset on reboot or clear)" for every vendor.
- `migrate.read("fortigate", data, name, opts)` passes `opts["vdom"]` to `fortigate_ir.read`.
- Support matrix "IPsec site-to-site": Sophos target Partial "policy-based site-to-site, imported inactive; key typed on
  Review, else placeholder (any/any route-based by hand)"; SonicWall target Partial "site-to-site VPN policy, one proposal
  per phase; key typed on Review, else RANDOM and disabled (any remote / route-based by hand)". The VPN key worksheet on
  Review applies to every target; the writer's `vpn_keys` list says which typed keys are in the output.

UI (index.html):
- Home: VDOM select in the source card (multi-VDOM FortiGate; calls `/api/vdom`); ASA contexts listed. "Batch" card -> page
  `#batch`: drop many files, target vendor, optional ark-ifmap.txt, options discard_unref / iface_disabled / keep_names /
  users (`skip_sections`), Convert -> `/api/batch`, summary table, zip downloaded (button to download again).
- Header `?` opens `/guide`; the active step in the step bar has a `?` link to its guide section (Files s3, Summary s2,
  Map s2, Review s5, Export s4).
- Hit counts button for ASA, FortiGate and PAN-OS sources (Summary rules / policies, Review rule analysis); Hits column and
  `never_hit`. FortiGate multi-VDOM: no Hits column in the all-VDOM policy table (ids repeat across VDOMs); the analysis has it.
- Export (both paths): "Device errors" card: paste or file, vendor (default target), Match -> table Sev, File:line, Command
  (raw on hover), Object (link to its Review row, else the rule in Summary), Reason, Fix (+ Ark's mark).
- Review > Rule analysis: "Merge suggestions" (info only) and a before/after button per finding; right-click any rule row
  (Summary rules/policies, Review tables, device errors) -> "Before / after" (cross-vendor run only).

## Review fixes of Dec 5 (2026-12-05)
- `errors.parse`: secrets masked in every Err text field (keyword + optional type token `0|5|7|8|9|cipher|simple|
  irreversible-cipher|encrypted|hex|key|ENC`, plus `phash`, `psk`, `passphrase`; a secret value from the refused command is
  masked wherever the box repeats it). A prompt naming the object (FortiGate `(NAME)`, Huawei `...-NAME]`) picks which copy
  of a repeated line was refused. Sophos answers parse in linear time. `/api/errors`: 400 for text over 2 MB.
- `fortigate_ir.parse_hitcounts(text, vdom=None)`: with `vdom`, JSON objects / CSV rows naming another VDOM are dropped;
  ValueError when only other VDOMs are present, or when one policy id has two different counts. `/api/hitcounts` passes
  the model's VDOM (`root` for a single-VDOM file).
- `batch`: summary.csv gains a last column `notes` (VDOMs/contexts not read, interfaces with no port, other manual or
  unsupported items); the zip holds `map-unused.txt` when map lines named no interface of any file, and `/api/batch`
  returns them as `"unused_map": [names]`. Zip folder names avoid Windows device names (`_CON`) and trailing dots/spaces.
  `/api/clear` also drops the batch zip.
- `analyze.rule_diff`: `after.name` is the first written name, `after.also` the others (one rule written as several
  FortiGate policies); a source zone shows each mapped member once, and `"<zone> (not mapped)"` only when none is mapped.
- SonicWall target: site-to-site policies are `bound-to zone <zone of the WAN port>` (was `bound-to interface X1`).
  Sophos target: phase-2 AES-GCM gets `AuthenticationAlgorithm1 SHA2_256` (API-mandatory; GCM does not use it).

## IPv6, dynamic routing and trust features (2026-12-05)

### IPv6 in the model (every reader and writer)
- Addresses keep their types (host / subnet / range / fqdn / geo); an IPv6 value is simply an IPv6 literal (`2001:db8::1`, `2001:db8::/64`, `2001:db8::1-2001:db8::9`). `model.family(addr) -> 4 | 6 | 0` (0 = fqdn/geo/any) is the one helper everyone uses (add it to model.py if missing; append only).
- Groups may mix families only where the vendor allows; writers split per family where the target needs it (e.g. Sophos IPFamily, FortiGate addrgrp6, SonicWall IPv6 objects) and record `changed` in the ledger.
- Rules: `src`/`dst` may hold IPv6 objects; a rule with both families is fine in the model. Writers emit per-family rules where the target requires it (`<name>_v6`), else one rule.
- Interfaces: new optional key `ip6` ("2001:db8::1/64" or ""). Routes: `dst`/`gateway` may be IPv6. NAT66/NPTv6/NAT64: note only.
- Remove the "IPv6 not supported" drops; anything still impossible becomes a note + ledger row.

### Dynamic routing in the model
`m["bgp"] = {asn, router_id, neighbors: [{ip, remote_as, description, update_source, shutdown, ebgp_multihop}], networks: [cidr], redistribute: ["connected"|"static"|"ospf"]}` or None.
`m["ospf"] = {router_id, areas: [{id, networks: [cidr], interfaces: [ifname]}], passive: [ifname], redistribute: [...]}` or None.
Passwords/keys are never read. Readers fill what they can (notes for route-maps, prefix-lists, communities, VRFs); writers emit a basic BGP/OSPF section (with interface names mapped via ifmap), ledger rows `converted`/`partial`, and notes for what is left out. Route-maps/policies: note only.

### Trust features (new modules, then app)
- `simulate.py`: `equivalence(src_model, out_model, samples=5000) -> {"checked": n, "differences": [{flow: {src, dst, proto, port, src_if, dst_if}, before: {rule, action}, after: {rule, action}}], "skipped": [...]}`. First-match evaluation on each side; flows sampled from rule addresses/services (first/last address of each object, each port range edge); interfaces mapped with the ifmap. `out_model` = the target reader's read() of Ark's own output. Labelled "sampled, not exhaustive".
- `limits.py`: `LIMITS[vendor][model_pattern] = {policies, addresses, addr_groups, services, vips, ipsec_tunnels, routes, ...}` from official datasheets / maximum-values tables (cite in docs/research/limits.md); `check(m, vendor, model_name) -> [{item, count, limit, level}]`; unknown model -> vendor defaults with an "unknown model" note.
- `project.py`: `save(state_dict, password=None) -> bytes` and `load(bytes, password=None) -> state_dict`; encrypted with Windows DPAPI (ctypes CryptProtectData, user scope) plus optional password entropy; header `ARKPROJ1`; contains the source/target file bytes, ifmap, options, decisions, resolved items, merges, hit counts, extra routes, renames - never typed VPN keys. Opening on another Windows user/PC fails with a clear message.
- Bulk rename (`names.py` append): `bulk_rename(m, kind, mode, a, b) -> {old: new}` with modes prefix / suffix / replace / regex / upper / lower; rewrites every reference (reuse analyze's reference rewrite), validates limits via `fit`, undo-able like merges.

#### Trust modules as built (2026-12-05) - additions only, nothing above changed meaning
- `simulate.equivalence(src_model, out_model, samples=5000, ifmap=None)`: `ifmap` is the map migrate.run() used (None = interfaces kept their names). Result also has `"label": "sampled, not exhaustive"`; `before`/`after` also carry `"id"` (rule id, "" for the implicit deny `"(implicit deny)"`). `skipped` is a list of plain sentences (unmapped interfaces, NAT not simulated, users/schedules taken as matching, App-IDs evaluated by services, FQDN/geo flows matched by name only). Flows are in source terms (source interface names).
- `limits.check(m, vendor, model_name="") -> [{item, count, limit, level, note}]`: `note` (where the limit comes from) added; `level` is `error` (over a published limit of that model) / `warn` (>= 90 %, or over a vendor default) / `ok` / `info`. An unknown model (or a vendor that publishes none: Sophos, Huawei) gives a first row `{item: "model", count: 0, limit: 0, level: "info", note: "unknown model ..."}`. Items: policies, addresses, addr_groups, services, svc_groups, nat_rules, ipsec_tunnels, routes, zones, vlans, vlans_tunnels (only those the vendor publishes per model are checked). `limits.lookup(vendor, model_name) -> (pattern, row)`.
- `project.save(state, password=None) -> bytes` / `project.load(data, password=None) -> state`: file = `ARKPROJ1` + flag (`P` password / `-`) + 16-byte salt + DPAPI blob; bytes survive at any depth; every `vpn_keys` key is dropped at any depth. Errors are `ValueError` with the message to show (password needed / wrong password / other Windows user or PC / not an Ark project / damaged).
- `names.bulk_rename(m, kind, mode, a="", b="", vendor=None, only=None, history=None) -> {old: new}`: kind address / addr_group / service / svc_group / rule; `only` limits it to those names; built-in names and VIPs are never renamed; `vendor` (default m["vendor"]) picks the `fit` rules; with `history` (analyze's merge history list) one entry `{"snapshot", "merged": [], "renamed": {kind, mode, map}}` is pushed, so `analyze.undo(m, history)` reverts it. m["renames"][kind] and ledger rows follow the new names. Raises ValueError for an unknown kind/mode, empty text, or a bad regex.

#### Integration in the app (2026-12-05) - endpoints and shapes added; nothing above changed meaning

| Method + path | Body | Returns |
|---|---|---|
| POST `/api/equivalence` | `{}` | `simulate.equivalence` of the source model vs the target reader's `read()` of the current output (`migrate.equivalence`; cross-vendor: the run's first file and its ifmap; FGT->FGT: file B and the port map; a FortiGate output is read in the source model's VDOM) plus `"target": vendor`. Kept for the post report while that run is current. 400 before a run. |
| POST `/api/capacity` | `{"model": str (<= 60, no control characters)}` | `{"vendor", "model", "rows": limits.check(source model, target vendor, model)}`; the name is kept (`/api/session` `tgt_model_name`) until the target changes. 400 without a target vendor or a bad name. |
| POST `/api/rename` | `{"kind": address\|addr_group\|service\|svc_group\|rule, "mode": prefix\|suffix\|replace\|regex\|upper\|lower, "a", "b", "only"?: [names], "preview"?: bool}` | preview: `{"map": {old: new}, "applied": false}` (worked on a copy). Apply: `names.bulk_rename` on the source model with the merge history (target vendor's `fit` rules) -> `{"map", "applied": true, "history": analyze.merged, "renames": [{kind, mode, map}], "last_op": "rename"\|"merge"\|"", "msummary": model summary or null (FortiGate backup summary)}`; the run is dropped. 400 bad kind/mode/regex/text, FGT->FGT engine. |
| POST `/api/rename/undo` | `{}` | undoes the last history entry when it is a rename (same answer, `map` = new -> old); 400 when the last entry is a merge or there is none. |
| POST `/api/project/save` | `{"password"?: str (<= 200), "ui"?: {...}}` | the `.arkproj` file (`application/octet-stream`, `<hostname>.arkproj`) from `project.save`. Holds: both files' bytes and names, VDOM, ASA reader options (extra routes), merges and renames as the requests that made them, hit counts per rule id, the target model name, and the page's `ui` keys `ifmap, opts, decisions, resolved, autoZones, map, host, header, tmodel, dupKeep` (anything else, e.g. typed VPN keys, is dropped). 400 before a source is loaded. |
| POST `/api/project/open` | `{"data": base64 of the .arkproj, "password"?: str}` | state rebuilt (files read again, merges / renames / hit counts applied again; no run) -> `{"ui": {...}, "session": <same as GET /api/session>}`. 400 with `project.load`'s message: password needed, wrong password, other Windows user or PC, not an Ark project / damaged, newer layout. |

Shapes added to existing answers:
- `/api/migrate` and `/api/convert` take optional `"model"` (target model name; omitted = keep the last) and return `"capacity": [limits rows]`. Rows at `error` add an error note `{level: "error", area: "capacity", kind: "capacity", name: item, msg, fix}` (Review: action required, Fix here = Map); `warn` rows add an `info` note. No model name: no notes.
- `/api/session`: `tgt_model_name`, `renames_done: [{kind, mode, map}]`, `last_op`; FortiGate backup `summary.routing = {bgp, ospf, routes6} | null` (from the model reader). `msummary` is sent for any source read on the model path (FortiGate too). Model summary `rows[]` (and `/api/mapinfo` `rows`) gain `ip6`; `migrate.used_interfaces` counts interfaces with `ip6`, BGP update-sources and OSPF area / passive interfaces.
- History entries made by `/api/rename` carry `"req"` (the request), so an ASA re-read (`/api/routes`, reader options) and a project open replay merges and renames in order (`app.replay`).
- Support matrix: the row "Dynamic routing (OSPF/BGP)" is replaced by "IPv6", "BGP" and "OSPF" (last three rows of every pair). FGT->FGT: Supported (copied). Every other pair, the hand-written ones too: reader row combined with writer row; Sophos source BGP/OSPF is Manual (the export has no routing entity). Counts from the model: IPv6 = IPv6 address objects + interfaces with `ip6` + IPv6 routes; BGP = neighbors (1 if BGP has none); OSPF = areas. `support.asa_counts` / `fgt_counts` no longer count dynamic routing.
- Post report and `report.json`: "Equivalence check (n flows checked, m differences)" with the label, a table Flow / Interfaces / Before (rule) / Before / After (rule) / After and the not-simulated list (`"equivalence"`: the `/api/equivalence` answer or null); "Capacity of the new box" (`"capacity"`: limits rows; pre report too once a model is set).
- `batch`: summary.csv gains a last column `differences` ("n of m sampled flows", 1000 flows per file; empty when the check could not run) and each file's report has the equivalence section.

UI (index.html): header "Project" menu (Save project... with an optional password; Open project... asks for the password only when the file has one, then goes to Map: convert again to review). Summary: FortiGate Routing tab adds IPv6 static routes and BGP / OSPF tables; model summaries rename "Routes" to "Routing" (static routes + BGP / OSPF), show an IPv6 column on Interfaces and an IPv6 / BGP / OSPF line on Overview. Addresses / Services tabs (not FGT->FGT): "Rename..." dialog (kind, mode, text, Preview old -> new, Apply) and "Undo rename"; the FortiGate summary tags renamed objects "-> new". Map pages: "New box model" field (prefilled from the target backup's model) with fits / near / over-limit tags; support panel line "Capacity of X". Review: tab "Equivalence" (runs on open; checked, differences, label, table; Run again).
- Optional model keys the readers / writers already use (additions, documented here): OSPF area `"type"` (`normal|stub|nssa`;
  PAN-OS and SonicWall readers set it, Sophos / SonicWall writers use it) and `bgp["lost"]` / `ospf["lost"]` (ASA reader: what
  was left out, so the ledger row is `partial`). Ledger rows for routing are `("bgp", "AS <asn>")`, `("bgp", "neighbor <ip>")`,
  `("ospf", "OSPF")`, `("ospf", "area <id>")` in the FortiGate, ASA, Sophos, PAN-OS and SonicWall writers; the Huawei module
  names them by AS number / router ID (not unified yet).

#### Review fixes (2026-12-05) - additions only, nothing above changed meaning
- OSPF area `"type"` (`stub|nssa`) is now also read by the FortiGate (`set type`), ASA (`area N stub|nssa`) and Huawei
  (area view `stub` / `nssa`) readers and written by the FortiGate, ASA and Huawei writers (all six vendors carry it).
- `bgp["lost"]` / `ospf["lost"]` (str) are set by the FortiGate, ASA, Huawei and SonicWall readers. A redistribution with
  a filter (route-map / route-policy) is no longer put in `redistribute` (written unfiltered it would advertise every route
  of that kind): it goes to `lost`. `migrate.run` makes the writer's process rows (`bgp` / `ospf` rows that are not
  `neighbor ...` / `area ...`) `partial` with "left out by the reader: ..." when `lost` is set.
- A BGP section in which no neighbor is written is `partial` ("peers with nobody") on every writer.
- `migrate.default_ifmap`: a used source loopback gets a new loopback port where the target has them (FortiGate: same
  name; PAN-OS `loopback.N`; Huawei `LoopBackN`; ASA `LoopbackN`) and no zone of its own (unless the source gave one).
  Sophos and SonicWall have none: the interface row says so.
- `migrate.equivalence`: an ASA output whose interfaces were written `shutdown` (option) is read as if they were up, and
  `skipped` says so; an empty output raises "The output is empty ..." instead of "convert first".
  `simulate` also samples four interior addresses per object (first+1, last-1, the two middle ones).
- App: `/api/merge/undo` is refused (400) when the last history entry is a rename; FortiGate to FortiGate capacity counts
  every VDOM of the backup; project `ui.opts` keeps `migrate.OPTION_KEYS` only (save and open); a project that fails to read
  leaves the loaded session as it was; FortiGate headers with a two-part version (`5.02`, `7.04`) are accepted.
- Accepted exception: `/api/session` / `/api/convert` `result.cli` (FortiGate to FortiGate) is the paste-ready CLI and keeps
  the backup's ENC values and certificate keys, as the file B download does; it only goes to the local page. Reports,
  ledger, report.json, the zip and project files hold none.

#### Equivalence causes and FortiGate VLAN names (2026-12-06) - additions only
- `migrate.equivalence(..., ledger=None)`: with `ledger` (`run()["ledger"]`) each difference gets `"cause": {"kind", "text"}`
  (`migrate.causes`) and the result `"causes": {"": n, "shared": n, "ledger": n}`; differences are sorted unexplained first.
  The source rule behind an output rule is found by the writer's ledger `target` (also `target_N` / `target-x` splits),
  then the output rule's comment (`... rule <id> line N`, ASA `<name>_#<id>`), then the same name.
  - `"shared"`: the flow's source or destination interface is not one that rule names, but the map sends it to the same
    target zone (zone targets: Sophos, PAN-OS, Huawei, SonicWall) or port as one it names. Text: "A and B share zone Z on
    the target: rule R, written for B, now also matches A. Give them separate zones in the map ...".
  - `"ledger"`: the rule that decided before, or the rule behind the output rule that decided after, has a ledger row with
    status disabled / partial / manual / unsupported / skipped. Text "<rule>: <status>: <reason>". A before rule that is
    not active on the target (any of those but partial) wins over a shared zone; a `partial` row never explains a flow the
    output accepts and the source denied.
  - `""`: "No known cause: check this rule by hand."
- `/api/equivalence` and `batch` pass the run's ledger. Post report: heading "(n flows checked, m differences: a
  unexplained, b shared zone, c in the ledger)", a Cause column, and "Limits of this check" (was "Not simulated").
  `report.cause_text(q)`. summary.csv `differences`: "n of m sampled flows: a unexplained, b shared zone, c in the ledger"
  (no suffix when there are none).
- UI Review > Equivalence: count chips (unexplained / shared zone / in the ledger) and a Cause column.
- `migrate.vlan_port(iface, parent_port, tgt, taken)`: the suggested port of a source VLAN (`default_ifmap`, `batch.ifmap_for`).
  FortiGate target: the source name through `names.fit("fortigate", "interface", ...)` (15 characters; a FortiGate name
  stays as it is; Huawei `GigabitEthernet1/0/1.10` -> `GigabitEthe1.10`); other targets `<parent port>.<vlan id>`.
