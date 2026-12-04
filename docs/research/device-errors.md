# What the new box says when Ark's output is loaded (errors.py)

`errors.parse(vendor, text, files, ledger=())` reads the box's answer and points each refusal at the output line, the
object, a cause and a fix. Formats below are the ones the parser and `test_errors.py` use. Checked 2026-12-05.

## FortiGate
- `diagnose debug config-error-log read`: one line per refused command, `>>> "config" "firewall" "policy64" @ root:command
  parse error (error -61)`; for a sub-command the path names the object: `"unset" "post-lang" @
  root.firewall.profile-protocol-options.scan.ftp:command parse error (error -61)`. Cleared by `... clear` or a reboot.
  [Fortinet: boot errors, error -61](https://community.fortinet.com/fortigate-3/technical-tip-boot-errors-explained-root-command-parse-error-error-61-104923),
  [clear the log](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-clear-the-config-error-log/ta-p/274613)
- CLI paste: the echoed `FGT (ctx) # set ...` line, then `entry not found in datasource` / `value parse error before 'X'` /
  `node_check_object fail! for interface-name X` and `Command fail. Return code -N`.
  [entry not found](https://community.fortinet.com/fortigate-3/troubleshooting-tip-error-entry-not-found-in-datasource-when-adding-an-address-object-via-cli-203598),
  [node_check_object](https://community.fortinet.com/fortigate-3/technical-tip-understanding-error-message-node-check-object-fail-for-interface-name-218061)
  (find the holder: `diagnose sys cmdb refcnt show system.interface.name X`).
- Codes: 1 generic syntax, -1 invalid length, -4 max entries, -5 duplicate, -8 invalid IP, -37 permission denied,
  -56 empty value, -61 input not as expected, -553 name conflicts with an interface/zone/switch, -651 input value invalid
  ([FortiOS 7.6 CLI error codes](https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/257686/cli-error-codes));
  -3 entry not found, -7 conflicts with system settings, -15 duplicate, -23 entry is used
  ([REST API codes](https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-Rest-API-response-error-codes/ta-p/202126)).
- Limit: an `edit 0` policy gets its id on the box; the log's `firewall.policy.<id>` is then matched by the command words.

## PAN-OS
- Commit/validate: `Validation Error:` then `rulebase -> security -> rules -> R -> destination 'X' is not a valid
  reference` (also `is not an allowed keyword`, `... is invalid`), then `Commit failed`; Panorama/multi-vsys prefix the
  path with `devices -> <host> -> vsys -> vsys1 ->`.
  [KB: EDL objects not a valid reference](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000PNZg),
  [KB: unexpected here](https://knowledgebase.paloaltonetworks.com/kcsArticleDetail?id=kA10g0000008U1O)
- Set mode: `Invalid syntax.` (unknown path/keyword) and `Server error : static 'X' is not a valid reference`.
  [CLI quick start](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/modify-the-configuration),
  [LIVEcommunity report](https://live.paloaltonetworks.com/t5/general-topics/add-network-to-address-group-via-cli/m-p/386214)

## Cisco ASA
- The echoed command, a `^` line under the bad token, `ERROR: % Invalid input detected at '^' marker.`; also
  `ERROR: specified object X does not exist`, `ERROR: % Incomplete command`, `specified object group has wrong type`,
  `WARNING: <acl> found duplicate element`.
  [object does not exist at boot](https://community.cisco.com/t5/network-management/cisco-asa5545x-startup-error-message/m-p/4305639/highlight/true),
  [wrong object-group type](https://community.cisco.com/t5/network-security/unable-to-create-acl-with-object-group-for-service-port/m-p/2716500)

## Sophos Firewall (XML API / import)
- Response: `<Response><Login><status>Authentication Successful</status></Login><IPHost><Status code="502">...</Status>
  </IPHost>...` one Status per entity in request order; the text can be a key (`Message.IPHostRecordExists`).
- Codes: 200 applied, 201-215 partial/warnings, 216 success, 500 could not be performed, 501 validation failed, 502 same
  name exists, 503 same parameters exist, 504-510 referred by another entity, 521 not compatible with API version,
  522-525 maximum reached, 526 record does not exist, 528 default entity not editable, 529 invalid XML, 530 version not
  supported, 599 no privilege. [Sophos API reference](https://docs.sophos.com/nsg/sophos-firewall/21.0/api/apiContentPage.html)
- 500 says nothing more: the field is in `/log/apiparser.log`.
  [community](https://community.sophos.com/sophos-xg-firewall/f/discussions/102719/create-firewall-policy---httpbased-response-501)

## Huawei USG (VRP)
- Echo `[USG-policy-security-rule-R] ...`, a `^` line, `Error: Unrecognized command found at '^' position.` (also Wrong
  parameter / Incomplete command / Too many parameters); object checks: `Error: The address set does not exist.`
  [VRP CLI overview](https://support.huawei.com/enterprise/en/doc/EDOC1100279274/cc702209/cli-overview-configuration),
  [address sets in policies](https://support.huawei.com/enterprise/en/doc/EDOC1100172313/4c244ae/referencing-address-objects-and-address-groups-in-security-policies)
- Assumed, not seen in a doc: the exact wording of the zone/address-set "does not exist" lines.

## SonicWall (SonicOS 7 E-CLI)
- The CLI shows its status messages with a `% ` prefix (`% Applying changes...`, `% Changes made.`); the messages are the
  API's: E_NO_MATCH "No matching command found.", E_SYNTAX "Invalid input detected.", E_INCOMPLETE_CMD, E_AMBIGUOUS_CMD,
  E_EXISTS "Already exists.", E_EXTRA_TEXT, E_RANGE "Out of bounds condition.", E_NOT_FOUND, E_NON_CONFIG.
  [KB: SonicOS API error codes](https://www.sonicwall.com/support/knowledge-base/list-of-error-codes-for-sonicos-api-calls/241224060101190),
  [API: status representation](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/About_SonicOS_API/status-and-error-representation.htm)
- Assumed: `% <message>` right under the echoed line for each refused command (only community posts show it).

## Fixes of 2026-12-05
- Masking: keyword + optional type token (`password 7 X`, `pre-shared-key 0 X`, `enable password 8 X`,
  `password irreversible-cipher X`, `psksecret ENC X`, `pre-shared-key hex X`) and `phash`/`psk`/`passphrase`; the
  secret values found in the refused command are also masked wherever the box repeats them (`value parse error before
  'X'`, the quoted config-error-log form) in raw, reason, fix, name and mark.
- Prompt context: when an echoed line exists in several objects, the prompt's object picks the copy: FortiGate
  `FGT (NAME) #` (the `edit NAME` the line sits in), Huawei `[sysname-policy-security-rule-NAME]` (the object whose name
  ends the prompt after a `-`). No context (ASA, PAN-OS, SonicWall prompts) keeps the paste-order rule.
- Sophos answers are scanned in linear time (status text `[^<]*`, one Login pattern, a name index for import lines);
  the generic XML-noise pattern no longer backtracks; /api/errors refuses a paste over 2 MB.
