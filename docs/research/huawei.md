# Huawei USG / HiSecEngine (VRP) - research notes for huawei.py

Scope: USG6000 / USG6000E / USG6000F (HiSecEngine), VRP V500 / V600, the `security-policy` generation. Older USG2000/5000
(V300, `policy interzone ... outbound`) is detected and refused with a note.

Sources used (Huawei's own support.huawei.com pages render with JavaScript and could not be fetched; what is marked
"confirmed" below was seen in one of these):
- Huawei Cloud VPN guide, USG6600 V100R001C30SPC300: https://support.huaweicloud.com/intl/en-us/admin-vpn/vpn_admin_0015.html
- USG6000V `display current-configuration` (NAT server lab): https://cnblogs.com/huoxin7480/p/16089687.html
- USG6000V1 zones and security policy lab (`dis this` output): https://www.cnblogs.com/me80/p/8576552.html
- Huawei "Firewall Security Policy Essentials" (address-set object/group, `source-address-exclude`), seen through search
  snippets only: https://support.huawei.com/enterprise/en/doc/EDOC1100172313
- FortiConverter Huawei USG page (what a commercial converter carries): https://docs.fortinet.com/document/forticonverter/7.0.2/online-help/279269

## Export formats engineers get
| Format | How | Ark |
|---|---|---|
| `display current-configuration` text | CLI (SSH/console), saved from the terminal | read; console prompts and `---- More ----` paging are removed |
| `vrpcfg.cfg` | saved configuration on the CF card (FTP/SFTP, or Web UI "export") | same text as the display output |
| `vrpcfg.zip` | the saved configuration as the Web UI downloads it | read (first `.cfg` inside) |

Display layout (confirmed): `#` lines separate sections; global one-liners after `#` are indented one space
(` sysname FW`); sub-commands one space; security/NAT policy rule fields two spaces. Some copies are flattened (no
indentation) - Ark falls back to `#` separators and known section starts.

## Syntax Ark reads and writes
| Object | Syntax | Status |
|---|---|---|
| Interface | `interface GigabitEthernet1/0/1` / ` ip address A MASK` / ` undo shutdown` / ` service-manage ping permit` | confirmed |
| Sub-interface | `interface GigabitEthernet1/0/1.10` / ` vlan-type dot1q 10` | from memory, common |
| DHCP / PPPoE address | ` ip address dhcp-alloc` / ` ip address ppp-negotiate` | from memory |
| Zone | `firewall zone trust` / ` set priority 85` / ` add interface X`; custom `firewall zone name Z [id N]` | confirmed (built-ins); custom zone form from memory |
| Built-in zones | local 100, trust 85, dmz 50, untrust 5 | confirmed |
| Address set | `ip address-set N type object|group [id]` / ` address [id] IP mask LEN|DOTTED` / ` address IP 0` (wildcard 0 = host) / ` address IP WILDCARD` / ` address range A B` / ` address address-set N` | object + `mask 24` display + group nesting confirmed; range/wildcard from memory |
| Service set | `ip service-set N type object|group [id]` / ` service [id] protocol tcp|udp|sctp [source-port A [to B]] [destination-port C [to D]]` / ` service protocol icmp [icmp-type NAME | T C]` / ` service protocol N` / ` service service-set N` | a forum quote of `service 0 protocol udp destination-port 1194` only; rest from memory |
| Security policy | `security-policy` / ` rule name R` / `  source-zone Z` / `  destination-zone Z` / `  source-address address-set A` or `IP LEN` or `IP mask M` or `range A B` / `  service S` / `  action permit|deny` / `  disable` / `  description T` / `  policy logging` | zone/address/service/action confirmed (display shows `10.0.20.0 24`); disable/description/logging from memory |
| Exclusion | `  source-address-exclude ...` | confirmed in Huawei snippet; Ark writes negated rules with it but DISABLED |
| NAT pool | `nat address-group N [id]` / ` mode pat|no-pat local` / ` section [id] A B` | `mode pat` + `section 0 A B` confirmed; no-pat keyword from memory (writer warns) |
| NAT server | `nat server [NAME] [id] [zone Z] [protocol tcp|udp] global IP|interface IF [PORT] inside IP [PORT] [no-reverse]` | confirmed (`nat server FTP 0 zone untrust protocol tcp global 1.1.1.100 ftp inside 10.1.2.1`, port keywords such as `ftp`, `www`); `global interface` from memory |
| NAT policy | `nat-policy` / ` rule name R` / `  source-zone` / `  destination-zone` or `  egress-interface IF` / `  source-address ...` / `  action source-nat easy-ip|address-group P` / `  action no-nat` | from memory (images in the lab post) |
| Destination NAT policy | `  action destination-nat static address-to-address address IP [PORT]` | from memory (V500R005+); read only, written as a nat server |
| Static route | `ip route-static DST MASK|LEN [IF] [NEXTHOP] [preference N] [description T]` | confirmed (`... GigabitEthernet1/0/2 1.1.1.2`, `... NULL0`, `10.0.1.0 24 10.0.10.1`) |
| IPsec | `acl number 3xxx` + ` rule N permit ip source A W destination B W`; `ike proposal N` (`encryption-algorithm`, `authentication-algorithm`, `integrity-algorithm hmac-sha2-256`, `dh groupN`); `ike peer P` (`pre-shared-key`, `ike-proposal N`, `undo version 2`, `remote-address IP`); `ipsec proposal X` (`esp authentication-algorithm`, `esp encryption-algorithm`); `ipsec policy X SEQ isakmp` (`security acl`, `ike-peer`, `proposal`, `pfs dh-groupN`); interface ` ipsec policy X` | confirmed; `encryption-algorithm aes-256`, `prf hmac-sha2-256`, `sa duration N`, `esp encryption-algorithm aes-256`, `tunnel local IP|applied-interface`, `sa duration time-based N` confirmed for USG6000V2 (V500) by the Alibaba Cloud guide below; `local-address IP` is the V100R001 form (Huawei Cloud guide) |
| IPsec (not confirmed) | `3des`/`des` vs `3des-cbc`/`des-cbc` in `ike proposal`; IKEv2 `integrity-algorithm hmac-md5-96` / `hmac-sha1-96` (the -96 forms are from memory of the AR reference; sha2 has no suffix); `exchange-mode aggressive`; `ip domain-set name X type object` vs `domain-set name X` (the reader accepts both) | from memory; the writer marks them in the script |

Predefined services the reader knows (from memory): http, https, ftp, ssh, telnet, smtp, pop3, imap, dns, ntp, snmp,
snmptrap, tftp, syslog, rdp, ldap, bgp, rip, l2tp, pptp, sqlnet, icmp, gre, esp, ah, ospf. The writer reuses only
http, https, ftp, ssh, telnet, smtp, pop3, icmp (exact single-port definitions); a group never relies on a predefined
member (Ark writes its own object, e.g. `HTTP_2`).

## Semantics that matter for conversion
- Destination NAT (`nat server`) is applied before the security policy: Huawei rules name the INSIDE address and port.
  The reader adds the global address to such rules (model contract: rules name the public address); the writer swaps
  public -> inside (or drops it when the rule already names the inside address) and warns when a port forward changes
  the port (the rule must allow the inside port).
- Every interface must be in a zone for traffic to pass; one zone per interface. The writer uses the ifmap `zone`, else
  the source zone (LAN/inside/internal -> trust, WAN/outside/external -> untrust, DMZ -> dmz, LOCAL -> local), else one
  custom zone per interface that rules or NAT name. Custom zone priorities 80, 75, ... must be unique on the box.
- Policy NAT (FortiGate `nat enable`) becomes a nat-policy rule `<rule>_nat` with the rule's zones/addresses/services.
- Static route preference: Huawei default 60 (reader keeps it as distance; writer omits `preference` when 60).
- Changes take effect immediately; nothing survives a reboot until `save`.

## Limits Ark applies (could NOT confirm from the command reference)
- Names: 31 characters, `[A-Za-z0-9_.-]` only (no quoting needed). The real limits are probably longer
  (H3C uses 63; Huawei switch ACL names 64), so this only costs renames, never a refused line.
- Descriptions: 127 characters ASCII, no `?` (VRP online help) or quotes; route descriptions 35 characters, spaces -> `_`.
- Comment lines: VRP's own files use `#` as a separator and VRP tools (oxidized, hier_config, Notepad++ VRP
  highlighting) treat `#` lines as comments, but no Huawei document confirms that a pasted `# text` line is ignored at
  the console. Worst case the console prints an error for that line and changes nothing (a line starting with `#`
  cannot be a command). The README says so.

## Not converted (noted)
Virtual systems (only root), VRFs (`ip binding vpn-instance`, `vpn-instance` routes), secondary addresses, NULL0 routes,
IPv6, MAC addresses, non-contiguous wildcards, application/URL/category matching (rule disabled), time-range
definitions (rules disabled on targets that cannot recreate them), users and user groups, security profiles, HRP,
dynamic routing, policy-based routing, IPsec templates (dial-up) and manual SAs, bidirectional NAT in one nat-policy rule,
nat server port ranges and address ranges (writer), FQDN/domain-set and country objects (writer).

## Open questions
1. Is `# text` ignored when pasted at the VRP console on USG6000 V500/V600? (test on a lab box)
2. Exact name length limits for address-set, service-set, rule, zone, nat server.
3. `mode no-pat local` vs `no-pat global` keyword spelling per version.
4. `encryption-algorithm 3des` vs `3des-cbc`, and IKEv2 `hmac-sha1-96` vs `hmac-sha1`, on V500/V600 (aes-256 is confirmed).
5. Can a service-set group hold predefined services (writer currently avoids it)?
6. Is a port-specific `nat server ... global <interface address>` accepted, or is `global interface IF` required? (the writer keeps the address and warns; an all-ports nat server on the interface address is left out).
7. Is the domain-set keyword `ip domain-set` or `domain-set` on V500R005+?

## IKE/ESP to the box
Huawei security policy also controls traffic to and from the `local` zone, so a tunnel only comes up with rules that
allow IKE/ESP between the box and the peer. The Alibaba Cloud USG6000V2 guide writes them as `source-zone local` /
`destination-zone local` rules on the peer address. For a non-Huawei source the writer adds `ark_ike_<tunnel>_in/_out`
at the top of the security policy with service-set `ark_ike_esp` (udp 500, udp 4500, protocol 50). A Huawei source
already carries its own such rules, so none are added.

Sources added in the review pass: Alibaba Cloud, "Configure IPsec-VPN connections through next-gen USG series firewall
devices of Huawei" (https://help.aliyun.com/en/vpn/sub-product-ipsec-vpn/configure-ipsec-vpn-connections-through-next-gen-usg-series-firewall-devices-of-huawei);
Huawei Cloud VPN FAQ for USG6600 (https://support.huaweicloud.com/intl/en-us/vpn_faq/vpn_faq_00120.html).
