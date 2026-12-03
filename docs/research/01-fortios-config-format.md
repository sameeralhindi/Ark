# FortiOS backup .conf format: parser / re-emitter research

Legend: **[SRC]** = confirmed from a fetched page (URL given). **[KNOWLEDGE]** = from my own prior knowledge of FortiOS, NOT confirmed in this research session; verify against the real sample files (100E and 121G backups) before relying on it. Official CLI-syntax pages (docs.fortinet.com 7.4.7 "CLI basics", id 896276) were too large to fetch usefully, so quoting/escaping/append/select rules below are [KNOWLEDGE] unless stated.

## 1. Header lines

Typical first lines (example from the task brief; field layout also confirmed by fotoobo docs):

```
#config-version=FG100E-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=admin
#conf_file_ver=1234567890123456
#buildno=1639
#global_vdom=1
```

| Field | Meaning | Confidence |
|---|---|---|
| `config-version=FG100E-7.2.8-FW-build1639-240313` | model code - FortiOS version - FW (firmware; "-FW-") - build number - build date (YYMMDD). Used on restore to identify model + firmware. | [SRC] Fortinet KB says the first line identifies model, firmware version, build: https://community.fortinet.com/t5/FortiGate/Technical-Tip-Understanding-FortiGate-Configuration-File-Format/ta-p/373020 . Sub-field breakdown is [KNOWLEDGE]. |
| `opmode=0` | 0 = NAT/route mode, 1 = transparent. | [KNOWLEDGE] |
| `vdom=0` / `vdom=1` | VDOM mode disabled / enabled. Controls which command grammar the parser accepts (see section 6). | [SRC] https://fotoobo.readthedocs.io/en/latest/developer/how_to/fortinet/fortigate/fortigate_config.html and the VDOM thread below |
| `user=admin` | admin account that took the backup. In a VDOM-scoped backup a `vd_name=` field appears too. | [SRC] KB 373020 |
| `#conf_file_ver=<16 digits>` | Internal config revision/checksum-like number. Changes on export even with no real change (Fortinet staff: may increment on each export because of encryption key generation, or signature auto-updates). Not meaningful to match. | [SRC] https://community.fortinet.com/t5/Support-Forum/About-the-change-of-quot-conf-file-ver-xxxxxxxxxxxxxxxx-quot-in/m-p/308487 ; no authoritative definition found. |
| `#buildno=1639` | firmware build number, duplicate of the build in line 1. | [KNOWLEDGE] |
| `#global_vdom=1` | marks that the file has a global section (present in VDOM-capable layouts). Exact semantics not documented anywhere I found. | [SRC] listed as one of 4 header lines in https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247 (via search snippet); meaning uncertain. |
| `#private-encryption-key=...` | present when private-data-encryption is on (see section 5). | [KNOWLEDGE]; PDE itself [SRC]. |

Other `#` lines are comments to the restore parser. A password-protected (encrypted) backup is a different, opaque format and cannot be parsed as text.

Backup variants: `execute backup config` = non-default settings only (plus a few important defaults); `backup full-config` includes every default. [SRC] https://community.fortinet.com/t5/FortiGate/Technical-Tip-Differences-between-FortiGate-CLI-commands-quot/ta-p/196889 and KB 373020. Consequence: absent `set` lines mean "default", and defaults differ between models and firmware versions. Do not assume a missing line has the same meaning on the new device.

## 2. What restore checks (model / firmware)

All [SRC] unless noted. Primary: https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247

- Unencrypted backup: source and destination models should match; same FortiOS version "highly recommended".
- Encrypted (password) backup: model, FortiOS version and password must all match.
- Different model: officially unsupported by TAC for hand-edited files. Fortinet's official path is FortiConverter (the KB says a free license exists for FortiGate-to-FortiGate conversion, via a ticket; this contradicts the engineer's "paid" claim, worth telling him, but I did not verify current terms).
- Documented manual workaround: replace the old file's header (`#config-version` line, in newer docs; the older KB says copy all four header lines) with the destination device's header, then fix interface names and model-specific sections. Doc: https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/541336 . Steps there: back up old, upgrade new unit to the SAME firmware as old, back up new, put new header on old file, fix interface layout, restore, reboot, run `diag debug config-error-log read`, fix, repeat until clean.
- Different firmware: the FortiGate "attempts an upgrade" of the config during restore; may change settings due to syntax/default differences. Hence best practice: put the new unit on the same firmware as the backup BEFORE restoring.
- Failure UI text: "Invalid configuration file or password required" (incompatible file or missing password).
- Manually edited files may silently drop profiles across versions.
- The older KB says: if source had a disk and target has none, remove `config system storage` and `config log disk setting` sections [SRC, via search snippet of 197247]. The fetched copy did not repeat this, so treat as likely but verify.

Design implication: converter must (a) rewrite the header to the target model, (b) rewrite every interface reference, (c) strip hardware-specific sections, (d) tell the user to match firmware first and to read `diag debug config-error-log read` after restore.

## 3. Syntax and nesting

[SRC for structure] fotoobo doc (https://fotoobo.readthedocs.io/en/latest/developer/how_to/fortinet/fortigate/fortigate_config.html): nested `config` -> nested objects; each `edit` ... `next` is one table entry; numeric `edit 1` is an id, named `edit "name"` is a key; `set key value`; quotes around values; each block closes with `end`.

```
config router static
    edit 1
        set gateway 10.0.0.1
        set device "port1"
    next
end
```

Rules I'd implement (grammar is [KNOWLEDGE]; verify against the sample files):

- Statement keywords: `config <path...>`, `edit <key>`, `next`, `end`, `set <name> <values...>`, `unset <name>`, `append <name> <values...>` (CLI-only, add to a multi-value field; rarely in backups), `select`/`unselect` (CLI only), `delete`, `purge`, `rename`, `move` (CLI only). In a normal `show`/backup file you will see essentially only `config`, `edit`, `set`, `unset`, `next`, `end`. [KNOWLEDGE] But the sample showed `unset` lines in Fortinet's own output (e.g. `unset im`) [SRC KB 196889 snippet]. Parser should accept unknown statement words and keep them verbatim rather than crash.
- `config <path>` has 1+ words (`config system interface`, `config firewall address`). Singleton blocks (e.g. `config system global`) have no `edit`; `set` lines go directly inside.
- `edit` key: unquoted number (policy id, `edit 1`) or a quoted/unquoted name (`edit "LAN120"`, `edit port1`). Names with spaces/special chars are quoted. `edit 0` is a CLI-only "assign next free id"; it does not appear in backups. [SRC for edit 0 meaning: https://community.fortinet.com/fortigate-3/technical-tip-using-the-edit-0-option-during-fortigate-configuration-to-avoid-overwriting-existing-parameters-93361 via search snippet]
- Nesting: `config` blocks can appear INSIDE an `edit` (e.g. `config ipv6` in `system interface`; `config secondaryip`, `config members`/`config service` in sdwan, `config srcintf`-style sub-tables in vpn). Closed by its own `end`; the parent entry then closes with `next`. Parser must be a recursive stack, not line-pattern matching. [KNOWLEDGE]
- Multi-value fields: space separated, each usually quoted: `set srcaddr "LAN120" "LAN130"`. Parse into a list of tokens and re-emit with the same quoting. [KNOWLEDGE]
- `set` value with `"` inside: backslash escape, `\"`, and `\\` for a literal backslash. Treat tokenizer as: inside quotes, backslash escapes the next char. [KNOWLEDGE, high-risk, test with real data].
- Multi-line values: certificates (`set certificate "-----BEGIN CERTIFICATE-----\nMIIB..."`) and private keys are emitted as a quoted string that spans multiple physical lines in the file; the closing quote may be many lines later. Same for `config system replacemsg` bodies, `set comments`, some `set buffer`. The tokenizer must be character-level and quote-aware across newlines, NOT line-by-line, or an `end`/`next` string inside a certificate/message can be mis-read. [KNOWLEDGE]
- Indentation is 4 spaces per level, cosmetic only. Re-emit consistently.
- Line endings: files can be CRLF or LF; preserve inside quoted multi-line values when possible, normalize elsewhere. [KNOWLEDGE]
- Encoding: Fortinet warns against rich-text editors that alter encoding (KB 197247, SRC). Read bytes as UTF-8 with `errors="surrogateescape"` or latin-1 round trip so no byte is lost; write the same way.

Round-trip requirement: parse to a tree that keeps every statement's raw token text, so parse(emit(parse(x))) equals parse(x) and an unmodified emit is byte-identical modulo whitespace. Unknown tokens pass through untouched.

## 4. Multi-VDOM layout

[SRC] https://community.fortinet.com/t5/Support-Forum/Loading-a-Converted-Global-VDOM-Configuration-to-a-New-FortiGate/m-p/330223 and fotoobo doc.

- `vdom=0` header: flat file, everything is the implicit root VDOM; no `config global` / `config vdom` wrappers.
- `vdom=1` header: file order is (1) `config vdom` + `edit <name>` + `next` + `end` to declare the VDOMs (root and others), (2) `config global` ... `end` containing global settings (system global, system interface physical settings, certificates, admin, ha, etc.), (3) one `config vdom` / `edit <vdom>` ... `end` block per VDOM containing that VDOM's firewall, router, vpn, etc.
- Restoring a multi-VDOM file to a unit that is NOT in multi-VDOM mode fails with parse errors (error -61) at the `config vdom`/`config global` boundaries. Target must already have `set vdom-mode multi-vdom` under `config system global`. A poster also had to add a `config global` line at top and an extra `end` at the end to get a converted file loaded. [SRC thread above]. Treat multi-VDOM as phase 2; first release should detect it, warn clearly, and either handle per-VDOM or refuse.
- Interfaces live in `config global`, `config system interface` while per-VDOM entries reference them through `set vdom "root"`. [KNOWLEDGE]

## 5. ENC secrets, private-data-encryption, certificates

- Secrets appear as `set password ENC <base64-ish blob>` (also `psksecret ENC ...`, `passwd`, `secret`, `key`, private keys). These are reversibly encrypted with a key that is a built-in constant per FortiOS family unless private-data-encryption is on. [KNOWLEDGE for the default-key behaviour]
- Private-data-encryption (PDE), [SRC] https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-restore-a-backup-configuration-file-with/ta-p/195668 :
  - Stronger encryption of those ENC values in the backup. Before FortiOS 7.6.1 you set a 32-hex-digit key (entered twice) under `config system global` > `set private-data-encryption enable`. From 7.6.1 a random key is generated. From 7.6.3 PDE only supported on devices with a TPM.
  - Restore requires the SAME key set first on the target (pre-7.6.1). Without it the GUI says the configuration was encrypted with a private key but encryption is not enabled. Errors in `diagnose debug config-error-log read` show ENC entries with "value parse error (error -1)". Losing the key means admin/user passwords, IPsec PSKs, SSH/cert private keys cannot be restored.
  - Portability: tied to key, not portable across hardware unless key matches; re-enabling with a new key breaks old backups (7.6.1+).
- Portability WITHOUT PDE: not confirmed by a Fortinet source in this research. Practically (KNOWLEDGE) ENC blobs from a non-PDE backup restore fine on another FortiGate of similar firmware, which is why same-model replacement works. Treat as: pass ENC values through unchanged, never try to decrypt or modify. If `private-data-encryption` is enabled in the source file, warn: the engineer must set the same key on the new device before restore, or else secrets must be re-entered.
- Masked backup: Fortinet can mask secrets as `FortinetPasswordMask` (KB 373020, SRC). If the converter sees that string, warn that those secrets are gone and must be re-entered; never paste them as real values.
- Certificates and keys: `config vpn certificate local` has `set certificate "-----BEGIN CERTIFICATE-----..."` and `set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----..."` (multi-line, the key ENC-wrapped) [KNOWLEDGE]. CA/remote certs similarly (`config vpn certificate ca`). Factory certs like `Fortinet_Factory`/`Fortinet_CA_SSL` are device-bound and NOT in the file; policies/VPNs referring to a device-specific factory cert name just reference the target's own. Copy local/CA certs verbatim; do not reformat the blob.

## 6. Fields to strip for clean CLI paste

- `set uuid <guid>`: strip. The device assigns new ones; Fortinet community guidance (copying address groups between VDOMs) is to leave uuid lines out of pasted scripts [SRC search snippet: https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-copy-the-address-group-from-one-VDOM-to/ta-p/205394 ; only a community source, no official doc found]. Appears on `firewall address/addrgrp/policy/vip/service...`, etc. Matches the engineer's example.
- Likely also device/runtime metadata, all [KNOWLEDGE], review with sample: `set uuid` variants (`set uuid-idx`), `set policyid`-ish counters are NOT metadata (keep ids unless user wants renumber), `config system ha` (peer-specific), `set hostname` (ask), `set serial`-like fields, license/FortiGuard state, `config system central-management`, `config system storage` and `config log disk setting` when target has no disk (SRC snippet), FortiSwitch/FortiAP managed device entries, `set mac`/`set macaddr` hardware MACs on physical interfaces, `set vdom` unchanged, `set snmp-index` (not portable).
- Do not strip: ENC values, certificates, `set comments`.

## 7. Section order and dependencies

- The backup is emitted in FortiOS's own fixed order (system global/interface early, then router, firewall objects, policies, vpn, etc.). Exact order is not documented; observe it from the sample 121G file and copy it. [KNOWLEDGE]
- Whole-file restore: the parser is order-tolerant for objects because the whole file is loaded then validated; the Fortinet-generated file orders things sensibly, and error -61 style failures come from structure, not object order. Not confirmed officially. Safest: re-emit sections in the original file order.
- CLI paste (line-by-line execution): order DOES matter. A reference to an undefined object is rejected immediately. Required order (KNOWLEDGE, consistent with the community tip that says run addresses before groups [SRC snippet]):
  1. `system interface` (VLANs, zones need their parent interfaces first), `system zone`
  2. `firewall address`, `firewall addrgrp` (members must exist; groups of groups need inner first), `firewall service custom` then `service group`, schedules, `firewall ippool`, `firewall vip` then `vipgrp`
  3. users/groups, security profiles (`webfilter profile`, `application list`, `antivirus`, `ips`, `dnsfilter`, `ssl-ssh-profile`), `router` pieces
  4. `vpn ipsec phase1-interface` -> `phase2-interface`, `vpn certificate` before things using it
  5. `firewall policy` last (references everything), plus `firewall central-snat-map`/`local-in-policy`
  Build a dependency graph from references and topologically sort for the paste output; keep unresolved references flagged.

## 8. Interface-name rewriting (what the tool must touch)

From KB 197247 [SRC]: after mapping old to new interface names, update every reference in firewall policies, static routes, policy routes, SD-WAN, IPsec VPN, zones, DHCP servers, VIPs, local-in policies, dynamic routing. Fields where interface names live (KNOWLEDGE, check each against sample): `srcintf`, `dstintf`, `device`, `interface`, `associated-interface`, `extintf`, `member` (zone/aggregate/sdwan `set interface`), `config members` seq entries, `set srcintf` in local-in, `set interface` in `system dhcp server`, `router ospf/bgp` `set interface`, `config system virtual-switch` (100E-style hardware switch vs 121G: different internal switch layout, the 100E uses `internal`/`port` naming; verify in the two files).
Do the rewrite structurally (on parsed `set` values for known fields), not by regex over text, so a comment containing "port1" is not altered. Also handle that renaming an interface used as `edit "port1"` key inside `config system interface` is the same rename.

## 9. Open items to settle from the user's real files

1. Exact header of both samples (model code for 121G, build, `global_vdom` presence).
2. Whether either file is multi-VDOM.
3. Real examples of multi-line quoted values, `\"` escapes, and any `append`/`unset` lines.
4. Which interface-reference fields actually occur.
5. Whether the 100E uses a hardware switch (`system virtual-switch`) that the 121G lacks.
6. Confirm Fortinet's current FortiConverter pricing (KB claims a free FortiGate-to-FortiGate license via ticket).

## Sources

- https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247
- https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/541336
- https://community.fortinet.com/t5/FortiGate/Technical-Tip-Understanding-FortiGate-Configuration-File-Format/ta-p/373020
- https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-restore-a-backup-configuration-file-with/ta-p/195668
- https://community.fortinet.com/t5/FortiGate/Technical-Tip-Differences-between-FortiGate-CLI-commands-quot/ta-p/196889
- https://community.fortinet.com/t5/Support-Forum/Loading-a-Converted-Global-VDOM-Configuration-to-a-New-FortiGate/m-p/330223
- https://community.fortinet.com/t5/Support-Forum/About-the-change-of-quot-conf-file-ver-xxxxxxxxxxxxxxxx-quot-in/m-p/308487
- https://fotoobo.readthedocs.io/en/latest/developer/how_to/fortinet/fortigate/fortigate_config.html
- https://github.com/acidjunk/fortigate-config-parser (Python parser/unparser to nested dict; ANTLR grammar in `antlr_grammar/`, worth reading for edge cases; not verified in depth)
- https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-copy-the-address-group-from-one-VDOM-to/ta-p/205394 (search snippet only)
