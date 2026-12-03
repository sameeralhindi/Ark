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
  users, negated any, groups missing members: the rule is written `Disable`, ledger `disabled`. IPsec stays `manual` (never written).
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
