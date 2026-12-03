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
