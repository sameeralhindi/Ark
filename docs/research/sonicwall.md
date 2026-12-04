# SonicWall SonicOS 6.5 / 7.x - source formats and SonicOS 7 E-CLI target (sonicwall.py)

CONFIRMED = read in a SonicWall document or in at least two independent public parsers that say they were checked
against real exports. UNCONFIRMED = one source or inference; the code notes it.

## Sources
- SonicOS/X 7 E-CLI Reference Guide (PDF, fetched and searched in full):
  https://www.sonicwall.com/techdocs/pdf/sonicosx-7-command-line-interface-reference-guide.pdf
  (same text at assets-cms.sonicwall.com/technical-documentation/pdf/sonicosx-7-command-line-interface-reference-guide/...)
- SonicOS 6.5 E-CLI Reference Guide: https://www.sonicwall.com/techdocs/pdf/sonicos-6-5-enterprise-command-line-reference-guide.pdf
- KB, port forward by CLI: https://www.sonicwall.com/support/knowledge-base/kA1VN0000000HYr0AM
- KB, `show current-config` sample: https://www.sonicwall.com/support/knowledge-base/how-to-copy-a-sonicos-cli-configuration-from-the-command-line/kA1VN0000000LAx0AM
- KB, import a CLI text file (6.5+): https://www.sonicwall.com/support/knowledge-base/how-do-i-import-a-cli-text-file-into-a-sonicwall-firewall-6-5-0-0-above/kA1VN0000000Hs60AE
- KB, decode an .exp: https://www.sonicwall.com/support/knowledge-base/how-to-get-the-configurations-of-the-firewall-based-on-the-exporting-exp-settings-file/170503330364045
- KB, Allow / Deny / Discard: https://www.sonicwall.com/support/knowledge-base/what-does-the-allow-deny-discard-do-on-an-access-rule/220725123655973/
- Public .exp parsers: github.com/faridlav/SonicWallParser (C#, "verified against real 6.5.4, 7.1 and 7.3 exports",
  marks unverified values itself), github.com/pryorda/sonicwallRuleParser (Python 2, archived), nipper-ng
  `SonicWALL-SonicOS/filter.cpp`, github.com/hammerknife404/is-alive `src/sonicwall.rs`, Deenyoro/ShellScripts-Deen
  `sonicwall_exp_converter.ps1`, CluelessAtCoding/Efforts `parse_sonicwall_v3.py`.

## Export formats
| Format | How the engineer gets it | Read |
|---|---|---|
| `.exp` settings export | UI Device > Settings > Firmware & Settings > Export, or `export current-config exp ftp|scp ...` | yes |
| decoded `.exp` text | `base64 -d settings.exp | sed 's/&/\n/g'` (SonicWall KB) | yes |
| E-CLI text | `show current-config` (set `cli screen length session 1600` first), `export current-config cli ftp|scp ...` | yes |
| encrypted `.exp` | SonicOS 8 can export encrypted (AES-256-GCM) | no: error note asks for an unencrypted export |

`.exp` = base64 of URL-encoded `key=value` pairs joined by `&` (CONFIRMED). 7.x appends `&&` after the base64 (CONFIRMED:
KB says strip a trailing `&&` before `certutil -decode`; faridlav writes it). Values: `%20` etc.; faridlav decodes `+`
as space (HttpUtility.UrlDecode) and so does Ark (`unquote_plus`). Key families are indexed `name_N`. 6.5 and 7.x use the
same families (CONFIRMED by faridlav); 7.x adds `policyName_N`, `policyDefaultRule_N` (2 = built-in default rule),
`policyPriority_N`.

## .exp keys read
| Area | Keys | Values |
|---|---|---|
| device | `shortProdName`, `buildNum`, `firewallName` | |
| zones | `zoneObjId_N`, `zoneObjZoneType_N`, `zoneObjIntraZoneCom_N` | type 0 WAN untrusted, 1 LAN trusted, 2 DMZ public, 4 WLAN, 5 VPN, 6 multicast, 8 SSLVPN (faridlav) |
| interfaces | `iface_name_N`, `iface_ifnum_N`, `interface_Zone_N`, `iface_comment_N`, `iface_lan_ip/mask_N`, `iface_static_ip/mask/gateway_N`, `iface_mgmt_ip/netmask_N`, `iface_dhcp_enable_N`, `iface_vlan_tag_N`, `iface_vlan_parent_N` (= parent ifnum), `iface_port_disabled_N`, `portShutdown_N`, `iface_{https,http,ssh,ping,snmp}_mgmt_N` | VLAN names look like `X3:V3` |
| addresses | `addrObjId_N`, `addrObjType_N` (1 host, 2 range, 4 network, 8 group), `addrObjZone_N`, `addrObjIp1_N`, `addrObjIp2_N` (mask / range end); FQDN `addrObjFqdnId_N`, `addrObjFqdn_N`, `addrObjFqdnZone_N`; MAC `addrObjMacId_N`, IPv6 `addrObjV6Id_N` (not carried) | type 8 = group: CONFIRMED (pryorda, faridlav, is-alive); one script says MAC: rejected |
| address groups | `addro_atomToGrp_N` (member) + `addro_grpToGrp_N` (group) | |
| services | `svcObjId_N`, `svcObjType_N` (1 object, 2 group), `svcObjIpType_N` (6 TCP, 17 UDP, 1 ICMP, other = IP protocol), `svcObjPort1_N`, `svcObjPort2_N` | ICMP type in Port1: UNCONFIRMED |
| service groups | `so_atomToGrp_N` + `so_grpToGrp_N` | |
| rules (IPv4) | `policyAction_N`, `policySrcZone/DstZone_N`, `policySrcNet/DstNet_N`, `policyDstSvc_N`, `policySrcSvc_N`, `policyEnabled_N`, `policyLog_N`, `policyTime_N` (schedule), `policyWhom_N` (users), `policyComment_N`, `policyName_N`, `policyPriority_N` | empty = Any |
| NAT | `natPolicyOrigSrc/OrigDst/OrigSvc_N`, `natPolicyTransSrc/TransDst/TransSvc_N` (empty = original), `natPolicySrcIface/DstIface_N` (ifnum, -1 = any), `natPolicyEnabled_N`, `natPolicyReflexive_N`, `natPolicyComment_N`, `natPolicyNonDeletable_N` | |
| VPN | `vpnPolicyType_N` (0 site-to-site, 1 GroupVPN), `ipsecName_N`, `ipsecGwAddr_N`, `ipsecP1Exch_N`, `ipsecPh1/Ph2CryptAlg_N`, `ipsecPh1/Ph2AuthAlg_N`, `ipsecP1DHGrp_N`, `ipsecLocalNetwork_N`, `ipsecRemoteNetwork_N`, `ipsecBoundToIfnumOrZone_N`, `ipsecSaDisabled_N` | see below |

Rule action (`policyAction`): 2 Allow, 1 Discard, 0 Deny (is-alive, Deenyoro, pryorda agree; faridlav marks 0 "probably
Deny", nipper-ng reads 1 as reject). Deny sends a TCP reset, Discard drops silently (SonicWall KB) -> model reject / deny.
VPN codes: encryption 0 DES, 2 3DES, 4 AES-128, 5 AES-192, 6 AES-256; hash 1 MD5, 2 SHA1, 4 SHA-384, 5 SHA-512 (faridlav);
3 (both tables) is unverified, so Ark leaves such proposals empty. Exchange 1 Main / 2 Aggressive (IKEv1), 3 was seen on
an IKEv2 policy (faridlav) -> IKE 2. The authentication method key is unknown: `psk` stays false; keys are never read.

## SonicOS 7 E-CLI written (all CONFIRMED in the 7 E-CLI guide unless marked)
| Object | Ark writes |
|---|---|
| zone | `zone NAME` / `security-type trusted|untrusted|public` / `exit` (built-ins LAN WAN DMZ VPN SSLVPN MULTICAST WLAN MGMT are never created) |
| interface | `interface X0` or `interface X0 vlan 10` / `ip-assignment ZONE static|dhcp|pppoe` / `ip A netmask M` / `gateway G` / `exit` / `comment` / `management https|http|ping|snmp|ssh` / `shutdown-port` / `exit` |
| address | `address-object ipv4 NAME` / `host A` or `network A M` or `range A B` / `zone Z` / `exit` (name-only + sub-mode as in the guide's VPN example); `address-object fqdn NAME` / `domain D` / `zone Z` / `exit` |
| address group | `address-group ipv4 NAME` / `address-object ipv4|fqdn X`, `address-group ipv4 Y` / `exit` |
| service | `service-object NAME tcp|udp LO HI` (also `icmp <type-name>`, `gre`, `esp`, `ah`, `eigrp`, `custom N`; ICMP any = `custom 1`) / `exit` |
| service group | `service-group NAME` / `service-object X`, `service-group Y` / `exit` |
| access rule | `access-rule ipv4 from Z to Z action allow|deny|discard source address SPEC service SPEC destination address SPEC` / `name` / `priority manual N` / `comment` / `logging|no logging` / `enable|no enable` / `exit` |
| NAT | `nat-policy ipv4 inbound I outbound O source S translated-source TS destination D translated-destination TD service SV translated-service TSV` / `name` / `priority manual N` / `comment` / `reflexive` / `enable|no enable` / `exit` |
| route | `route-policy ipv4 interface I metric 1 source any destination SPEC service any gateway host G|default distance value N|auto` / `name` / `comment` / `exit` |

SPEC = `any` | `name X` (host/network/range object) | `group X` | `fqdn X` | literals `host A`, `network A M`, `range A B`;
service `protocol TCP B E` (inline, used for NAT port forwards). Without `primitive` each of these commands enters its
sub-mode (guide: "Add/edit ... and enter configuration mode"), so every block ends with `exit`; `commit` ends each part.
Rules are zone-to-zone with ONE source, destination and service: lists become a group named `<rule>_src|_dst|_svc`;
several zones become one rule per zone pair; a source/destination interface `any` becomes every mapped zone (there is
no `any` zone in `access-rule`, unlike app rules). Rule order: `priority manual k` per zone pair (k = model order).

Re-checked 2026-12-04 in the guide's PDF text (https://assets-cms.sonicwall.com/technical-documentation/pdf/
sonicosx-7-command-line-interface-reference-guide/sonicosx-7-command-line-interface-reference-guide.pdf): nat-policy
`service { any | group G | icmp-udp-tcp | name S | protocol <SVC_PROTOCOL> <BEGIN> <END> }` and the same `protocol` form
for `translated-service` (p. 628, "Example: TCP"); NAT `priority { auto | manual <UINT32> }` (p. 650); route-policy
`distance { auto | value <UINT8> }` (p. 684, example `distance value 10` p. 696); access rule
`priority { auto | end | manual <UINT32> }` (p. 874). NAT addresses also take literals `host A`, `network A M`,
`range A B` (translated-source/-destination too): Ark writes a literal IP in a model NAT (FortiGate VIP mapped IP) that way.
Port forwards: SonicOS access rules match the public (pre-NAT) address. ASA sources (ACLs on the real address) get the
public address added; other sources whose rule names the real server get an Error mark (ledger manual), never widened.
Built-in default access rules (`policyDefaultRule_N=2`) are not read (ledger skipped, one info note).

## Limits and unconfirmed points (open)
- Name lengths are not documented anywhere found (CLI guide types are `WORD or "QUOTED STRING"`, API schema says only
  `string`). Ark uses 63 for objects/rules/NAT, 31 for zones (names.py), and refuses `" \ ? #` in names.
- No documented comment syntax in E-CLI scripts: Ark's `# Error:` / `# Warning:` lines are review notes; the README tells
  the engineer to strip them (`findstr /v /b "#"`) before pasting or importing. With `import cli ... best-effort` an
  unknown line is expected to be skipped, but that was not tested on a box.
- Whether a one-line `address-object ipv4 NAME host A zone Z` enters a sub-mode is not documented: Ark uses the
  name-only form plus sub-commands (documented). `service-object NAME tcp B E` is documented to enter its mode.
- Built-in object names on the box: only HTTP, HTTPS and BGP are named by SonicWall documents and are reused; other
  well-known service names (DNS, SSH, ping...) and SonicOS default address names (`X1 IP`, `LAN Subnets`, `All X0
  Management IP`, ...) are avoided by renaming (`_2`). The NAT writer uses the built-in `<port> IP` object for the
  interface address (masquerade, port forward to the interface IP).
- `.exp` static route keys: not documented and not in faridlav's verified set. Ark reads `pbrObj*` and `routePol*`
  families (fields Src, Dst, Svc, Gw/Gateway, Iface/IfaceName, Metric) and says so in a note. Route policies with a
  source or service are not carried (policy-based routing). The WAN interface gateway becomes the default route.
- Route policies have no enable/disable command: a disabled source route is not written (ledger skipped).
- `ipsecSaDisabled` meaning (on = disabled) and the auth-method key are unverified. IPsec site-to-site is written since
  2026-12-05: see docs/research/ipsec-sophos-sonicwall.md.
- `policyWhom` raw value ("0"/empty = everyone) unverified; a rule with users is written disabled anyway.
- Auto-added rules: one public parser claims some auto-added rules show `policyEnabled=0` while active; not applied.
- SonicOS 8 `.exp` is accepted on the same keys with a warning note (no real export tested by anyone public).
- `show current-config` sub-command layout for access rules / NAT / routes was not seen in a public sample (the KB sample
  covers address groups). The reader parses the documented commands in either one-line or block form, indented or
  flat; unknown top-level blocks go to `m["unparsed"]` with one summary note.
