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
  the port (the rule must allow the inside port). See "Equivalence fixes (2026-12-06)" for what that swap cannot keep.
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
IPv6 NAT (NAT66 / NPTv6 / NAT64), OSPFv3, ICMPv6 type matching (writer), MAC addresses, non-contiguous wildcards, application/URL/category matching (rule disabled), time-range
definitions (rules disabled on targets that cannot recreate them), users and user groups, security profiles, HRP,
route policies / prefix lists / communities / peer groups / BGP and OSPF authentication, policy-based routing, IPsec templates (dial-up) and manual SAs, bidirectional NAT in one nat-policy rule,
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

## IPv6, BGP and OSPF (2026-12-05)
Huawei's own support.huawei.com / info.support.huawei.com pages still answer 403 or a JavaScript shell to fetches, so
what is "confirmed" below was seen in a fetched page; "snippet" = seen only in a search-result summary of the Huawei page.

| Object | Syntax Ark reads and writes | Status |
|---|---|---|
| IPv6 forwarding | system view `ipv6` (writer puts it first when any IPv6 line follows) | VRP common (blog below); not confirmed on USG |
| Interface | ` ipv6 enable` / ` ipv6 address 2001:db8::1 64` (reader also takes `A/LEN`) -> Iface `ip6` | VRP common (blog); `auto`, `eui-64`, link-local and a second address are noted |
| Address set | ` address N 2001:db8:: 64` / ` address N range A B`; one set may hold IPv4 and IPv6 entries, so nothing is split | secondary source (CSDN: "an address object may hold IPv4, IPv6 and MAC addresses"); entry form from memory, matches `ipv6 address A LEN` |
| Rule | `  source-address 2001:db8:: 64` inline, or an address-set holding IPv6; one rule may match both families | snippet (Huawei NAT64 CLI example: security-policy rule with an IPv6 source prefix; `display security-policy rule` lists IPv6 source/destination) |
| ICMPv6 service | reader: `protocol icmpv6 [icmpv6-type T C]` or `protocol 58`; writer: `service N protocol 58` (all ICMPv6) | from memory; the type keyword is not confirmed, so typed ICMPv6 services are not written (unsupported row) |
| Static route | `ipv6 route-static DST LEN [IF] [NEXTHOP] [preference N] [description T]` | snippet (S600-E command reference) + blog example `ipv6 route-static 2001:db8:2:: 48 2001:db8:0:1::2` |
| BGP | `bgp ASN` / ` router-id A` / ` peer IP as-number N` / ` peer IP connect-interface IF` / ` ipv4-family unicast` / `  network A MASK` / `  peer IP enable` | confirmed on USG (Huawei Cloud S2C VPN guide, fixture `extra/hwcloud-bgp-tunnel.cfg`) |
| BGP extras | ` peer IP description T`, ` peer IP ebgp-max-hop [N]`, ` peer IP ignore` (shutdown), `  import-route direct|static|ospf 1`, ` ipv6-family unicast` / `  network A LEN` / `  peer IPv6 enable` | VRP router references from memory; ipv6-family seen in the blog; not confirmed on USG (the writer says so in the ledger) |
| OSPF | `ospf 1 [router-id A]` / ` import-route direct|static|bgp` / ` silent-interface IF` / ` area A` / `  network A WILDCARD`; interface ` ospf enable N area A` (read only) | VRP common (switch/router references via search); not confirmed on USG |

Writer choices:
- OSPF area interfaces are written as `network <interface IPv4 address> 0.0.0.0` (the classic form) rather than
  interface `ospf enable`, which is not confirmed on USG.
- The model has one `redistribute` list: BGP `import-route` is written under ipv4-family only (never more than the
  source), with a ledger note when IPv6 families exist.
- Huawei security policy also filters traffic to the box. Huawei's "Firewall Security Policy Essentials" (snippet,
  "How to configure security policies to allow OSPF") uses Local <-> interface-zone rules with service ospf. For a
  non-Huawei source the writer adds `ark_ospf_in/_out` (protocol 89) and `ark_bgp_in/_out` (tcp 179 with the neighbor
  addresses) to the top of the security policy, as it does for IKE/ESP; a Huawei source carries its own.
- Passwords/keys (`peer X password cipher`, `ospf authentication-mode ... cipher`) are never read; notes and the
  unparsed list cut such lines after the keyword.
- Ledger rows: kind `bgp` named by the AS number, kind `ospf` named by the router-id (or `ospf`).
- Policy NAT of a dual-stack rule (rule nat=True holding IPv4 and IPv6 addresses) is written as a nat-policy rule
  for its IPv4 part only: a mixed address group gets an IPv4-only copy `<name>_v4` (ledger `changed`). A side with
  IPv6 addresses only would need NAT66, which is noted, not written (ledger `partial`).
- Second look (2026-12-05, later): searches for the USG `address` (address-set view) and `service` (service-set
  view) command pages with IPv6 / icmpv6 parameters found only other Huawei product lines (S-series, NE40E,
  CloudEngine) and H3C; hedex pages redirect to the support.huawei.com login. Open questions 8-10 stay open.

Sources (2026-12-05):
- Huawei Cloud, S2C VPN with a USG in BGP mode: https://support.huaweicloud.com/intl/en-us/admin-vpn/s2cvpn_admin_usg_00011.html
- VRP IPv6 commands (blog, generic VRP routers/switches): https://oneuptime.com/blog/post/2026-03-20-ipv6-huawei-network-equipment/view
- `ipv6 route-static` (S600-E V200R020C10 command reference, snippet): https://support.huawei.com/enterprise/en/doc/EDOC1100197525/e1db490b/ipv6-route-static
- Security policies to allow OSPF (snippet): https://support.huawei.com/enterprise/en/doc/EDOC1100172313/59798fc7/how-to-configure-security-policies-to-allow-ospf
- NAT64 CLI example with an IPv6 security-policy rule (snippet): https://info.support.huawei.com/hedex/api/pages/EDOC1100149308/AEJ0713J/17/resources/admin/sec_admin_cgn_nat64_0019.html
- Address objects hold IPv4, IPv6 and MAC (CSDN, secondary): https://blog.csdn.net/i12344/article/details/137892738

Open questions (IPv6 / routing):
8. Exact IPv6 address-set entry form on V500/V600 (`address 0 2001:db8:: 64` vs `... mask 64`) and the ICMPv6 type keyword.
9. Is the system-view `ipv6` command needed (or present) on USG6000E/F?
10. `peer X ignore`, `ebgp-max-hop`, `ipv6-family unicast` and `silent-interface` on USG firmware (all standard VRP).

## Review fixes (2026-12-05)
- OSPF area type: `area A` view `stub [no-summary]` / `nssa [...]` is read into the area `type` (extra options noted) and
  written back as `stub` / `nssa` in the area view. VRP syntax from the Huawei S-series / AR command references (USG
  pages still not reachable): [S1720-S6720 V200R011C10 OSPF commands](https://support.huawei.com/enterprise/en/doc/EDOC1000178165/753f0155/ospf-configuration-commands),
  [NetEngine 8000 OSPF configuration](https://support.huawei.com/enterprise/en/doc/EDOC1100279274/849e256b/ospf-configuration). Not confirmed on USG firmware.
- `import-route X route-policy P` (BGP and OSPF) is no longer carried: written without its route-policy it would import
  every X route. It goes to `lost` (ledger `partial` on every target). `import-route` with only cost / type keeps the protocol.
- A `bgp` section where no peer is written is `partial` ("peers with nobody").

## Equivalence fixes (2026-12-06)
Evidence that the policy sees the post-NAT address: the HiSecEngine USG6000F typical configuration example for
destination NAT of Internet users to intranet servers writes the NAT policy on the public 1.1.10.10/32 and the security
policy on the private server subnet 10.2.0.0/24 (seen through a search summary; the page renders with JavaScript):
https://support.huawei.com/enterprise/en/doc/EDOC1100387632/ba285225/cli-example-for-configuring-bidirectional-nat-source-nat--dynamic-destination-nat-for-internet-users-to-access-intranet-servers
No pre-NAT destination match for a security-policy rule was found in any source, so the consequences below are fixed:
- A rule naming the inside address also passes packets sent straight to that address (no translation). FortiGate VIP,
  PAN-OS, Sophos and SonicWall rules match only the public address (model contract; paloalto.md, sophos.md,
  sonicwall.md), so for those sources the swapped rule is written DISABLED with an Error mark and a `disabled` ledger
  row ("would also allow traffic from zone Z sent straight to Y"). ASA and Huawei sources already match the inside
  address: unchanged. Not flagged when a nat server of every port (zone covering the rule) translates every packet to
  that address first.
- Sources whose rules name the public port (Sophos, SonicWall; sophos.md "Port forwards"): a rule whose services miss
  the forward's public port never passed the forward there, so the global address is kept as written (exact: the nat
  server leaves the other ports of the global address alone). Only a rule that takes the public port is swapped.
- The reverse: a permit rule from a pre-NAT source that covers a nat server's inside address but not its global one
  also passes, on Huawei, the forwarded traffic (when the nat server's zone and inside port fall in the rule). A rule
  naming the server host itself is written DISABLED (Error, ledger `disabled`). A subnet/range rule that merely holds
  the server stays on with an Error mark and a `partial` ledger row: the forwarded traffic reaches only a server port
  the same sources already reach directly, and disabling LAN / site-to-site rules would cut far more (owner's choice
  to make it strict: 7 + 6 such rules in fwf60d-old-full / fgt72-hq-vdom / viewer-100f-vdom).
- Policy-based IPsec: decrypted traffic arrives in (and leaves by) the zone of the port carrying the ipsec policy,
  with all other traffic of that port. A permit rule whose side names the tunnel is limited to the tunnel's remote
  networks (ledger `partial`, which also says cleartext packets from those networks on that port still match); when
  the side also names other interfaces, the remote is any, or its addresses fall outside the remote, the rule is
  written DISABLED (Error). A deny rule is left wider (it blocks more, never less) with a `partial` row.
- Reader: a nat server of every port (no protocol, no port) translates every packet to its global address from its
  zone before the policy, so a rule that names that global address directly (as a host member) never matches it; the
  reader leaves it out of the rule's destinations when the zone covers all the rule's source zones and something else
  is left.
