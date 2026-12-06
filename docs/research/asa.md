# Cisco ASA: IPv6, BGP and OSPF syntax (IPv6 / dynamic routing round, 2026-12-05)

What `asa.py` reads and writes for the "IPv6, dynamic routing and trust features" section of `docs/features-api.md`,
and the official sources behind each line. Older ASA syntax notes: `08-cisco-asa-format.md` (corrected by
`13-multivendor-critique.md`).

## IPv6

| Item | Syntax Ark reads and writes | Source |
|---|---|---|
| Interface address | `ipv6 address 2001:db8::1/64 [standby X]` (interface mode). Also read, not carried (warn note): `eui-64`, `autoconfig`, `link-local`, `ipv6 enable` alone, `ipv6 nd ...`, `ipv6 ospf ...`, extra addresses, the standby address. `ipv6 enable` next to an address is implied and not reported. | [S1] |
| Static route | `ipv6 route if_name prefix/len gateway [distance]` (distance default 1); e.g. `ipv6 route inside ::/0 3FFE:1100:0:CC00::1`. IPv4 stays `route if_name ip mask gw [distance]`. | [S2] |
| Objects | `object network X` + `host 2001:db8::1` / `subnet 2001:db8::/64` / `range A B`; `network-object 2001:db8::/64` and `network-object host V6` in groups; groups may mix IPv4 and IPv6. | [S3], 08 s5-6 |
| ACEs | Unified ACLs (9.0+): `any` = IPv4 and IPv6, `any4`, `any6`; IPv6 literals only in prefix form (`2001:db8::/64`, `host V6`); protocol `icmp6`. Pre-9.0 `ipv6 access-list NAME permit ...` is read too (its `any` is IPv6 only). | [S4], 13 item 4 |
| NAT66 / NAT46 / NAT64 / NPTv6 | Any NAT that names IPv6 (`interface ipv6`, IPv6 objects): note + ledger `manual`, never written (spec). | spec |

Writer choices: one ACE per rule (the ASA needs no per-family split); the model's `any` is written `any4`, `any6` when the
other side of the rule is IPv6 only, `any` when it is both. A model address `::/0` is written as the keyword `any6`
(ledger `changed`). Bare ASA `any` is read as the model's `any` (note; level warn when the file has IPv6 interfaces).

## BGP (ASA 9.2(1)+; IPv6 address family 9.3(2)+; `neighbor update-source` 9.18(2)+)

```
router bgp 65010                          ! AS 1-4294967295 or asdot 1.0-XX.YY [S5]
 address-family ipv4 unicast
  bgp router-id 10.255.0.1                ! address-family ipv4 mode on the ASA [S5]
  neighbor 203.0.113.1 remote-as 64500
  neighbor 203.0.113.1 description ISP-A  ! listed in the ASA I-R command reference index [S7]
  neighbor 203.0.113.1 ebgp-multihop 3
  neighbor 10.1.0.2 update-source inside  ! 9.18(2) [S6]
  neighbor 203.0.113.1 activate
  neighbor 198.51.100.9 shutdown
  network 10.1.0.0 mask 255.255.255.0     ! [S5], [S8]
  redistribute connected | static | ospf 1
 exit-address-family
 address-family ipv6 unicast              ! 9.3(2) [S5]
  neighbor 2001:db8::1 remote-as 64500
  neighbor 2001:db8::1 activate
  network 2001:db8:1::/64
  redistribute connected | static
 exit-address-family
```
- Reader: the first `router bgp` process; per address family (ipv4/ipv6 unicast; VRF and multicast families -> `lost`).
  Never read: `neighbor X password` (only "password" is named in `lost`). Route-maps, prefix-lists, distribute-lists,
  timers, peer-groups, other redistributed protocols, metrics -> `lost`; ledger `bgp` `AS <n>` `partial`. The model has
  one `redistribute` list: when the two families differ, the difference goes to `lost`.
- Writer: neighbors into the address family of their IP; `network` per family; `redistribute connected/static` into
  every family that has neighbors; `redistribute ospf 1` only when OSPF is written. Left out with a note (ledger
  `partial`): invalid neighbors, unmapped `update_source`, other protocols. An AS number the ASA refuses: nothing
  written, ledger `manual`.

## OSPF (OSPFv2 only; routed mode)

```
router ospf 1
 router-id 10.255.0.1
 network 10.1.0.0 255.255.255.0 area 0          ! area: number or dotted [S9]
 redistribute static subnets                    ! connected / static [subnets] [route-map] [S9]
 redistribute bgp 65010 subnets
```
- Reader: the first `router ospf` process; interfaces of an area are the nameifs whose address a `network` covers.
  Keys are never read: interface `ospf message-digest-key` / `ospf authentication-key` and `area X authentication`
  are named in `lost` only.
- Writer: `network` lines from area networks and from the IPv4 address of mapped area interfaces. Left out with a note:
  IPv6 networks (OSPFv3 is per interface on the ASA: `ipv6 router ospf N` + interface `ipv6 ospf N area A` [S9]),
  `passive` (the 9.20 guide documents `passive-interface` under OSPFv3 only [S9]; the command reference has
  `passive-interface` for ipv6 router ospf, EIGRP, RIP and IS-IS and no OSPFv2 entry [S10], so the note tells the engineer
  to take the subnet out of `network ... area` and use `redistribute connected subnets`), other redistributed protocols.
- OSPF area types (2026-12-05 review): `area <id> stub [no-summary]` / `area <id> nssa` under `router ospf` are read into
  the area's `type` and written back (only stub / nssa; `no-summary` and other options are noted) [S9].
- Redistribution with a `route-map` is left out (BGP and OSPF; `lost` -> ledger `partial`): written without its filter it
  would advertise every route of that protocol.
- OSPFv3 (`ipv6 router ospf`), EIGRP, RIP, IS-IS, a second process: note + ledger `manual`, not converted.
- OSPF supports routed mode only, not transparent; OSPFv3 single context only [S9]. BGP in multi-context mode needs
  the process in the system context first [S8].

## Equivalence round (2026-12-06): destination interfaces, hairpin, NAT
Device facts used (ASA 8.3+, routed mode):
- An ACL filters on the way in and cannot name the egress interface; hairpin traffic (in and out the same interface) is
  dropped before any ACL unless `same-security-traffic permit intra-interface`, equal-level traffic unless
  `... inter-interface` [S3: 08-cisco-asa-format.md s8, line 252]. The reader keeps the options in `m["same_security"]`
  (simulate.py drops such flows on an ASA model unless listed) and, with intra-interface, fans a rule's 'any'
  destination out to its own ingress interface too.
- ACLs match the real (untranslated) address and port [S3 s9, line 259]: an ACE written for a port forward or static
  NAT also admits traffic sent straight to the real address. A source rule that named only the public address
  (FortiGate VIP, SonicWall/Sophos pre-NAT rules) is therefore wider on the ASA: the rule gets an `! Error:` mark and a
  ledger `partial` row; no ACE can tell the two apart. FortiOS translates before the policy lookup (Fortinet KB
  "VIP traffic not matching the firewall policy with an 'all' destination", [S11]); whether a VIP policy also matches a
  packet sent straight to the mapped IP is not stated there, so the mark stays for FortiGate sources too.
- An object NAT `nat (real,mapped) static ...` untranslates only on its mapped interface: an ACE for that server on any
  other ingress interface could only pass direct traffic, so it is not written there.
- A written port forward that no active source rule named by its public address, while an active ACE names its real
  address from the NAT's mapped side: `! Error:` on the NAT plus a ledger `partial` row (the Sophos writer's
  "no firewall rule allows the public address" check, seen from the ASA side).

Writer rule (never open more than the source): a rule limited to destination interfaces is written with the destination
networks the source routes there (static table; a WAN-like interface without a written default route = every network
not routed to the other interfaces, exact when DHCP/PPPoE adds the default). BGP/OSPFv2 count by interface: learning
only by the destination interfaces keeps the "everything else" form exact; learning elsewhere keeps the static
networks, with the learned-more-specific caveat in the ledger reason. Routing Ark cannot place (not converted, policy
routes, SD-WAN, dynamic neighbors) means no narrowing. An accept that still reaches other interfaces (FQDN, more than
256 networks, unknown routing, a VIP whose server routes elsewhere) is written `inactive` with an Error and a
`disabled` row: the source's implicit deny counts like a later deny. A deny keeps `partial` (it blocks more: safe).
The reader's EUI-64 interface networks are kept as Iface `net6` (connected network, address unknown; routing view only).

## Open points
- 4-byte AS numbers: the guide gives the range 1-4294967295 and asdot [S5]; no release note names the version that
  added them, so Ark writes them for any 9.x target.
- `neighbor description` syntax is in the command reference index [S7]; its page was not reachable (404/504).

## Sources
- [S1] ASA 9.20 general configuration guide, Routed and Transparent Mode Interfaces (IPv6 addressing):
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-routed-tfw.html
- [S2] ASA 9.20 guide, Static and Default Routes:
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-static.html
- [S3] `08-cisco-asa-format.md` s5-s6 (objects, groups) and the ASA 9.22 objects chapter cited there.
- [S4] `13-multivendor-critique.md` item 4 (ASA 9.22 access-acls: any/any4/any6).
- [S5] ASA 9.16 guide, BGP (bgp router-id in address-family ipv4 mode; IPv6 steps; version history 9.2(1) / 9.3(2)):
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/general/asa-916-general-config/route-bgp.html
- [S6] ASA 9.20 guide, BGP (`neighbor update-source`, loopback support 9.18(2)):
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-bgp.html
- [S7] ASA command reference I-R (index lists `neighbor description`):
  https://www.cisco.com/c/ja_jp/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R.pdf
- [S8] Cisco TechNote 118050, Configure BGP on ASA (example config, multi-context):
  https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/118050-config-bgp-00.html
- [S9] ASA 9.20 guide, OSPF:
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-ospf.html

Fixture: `fixtures/asa/asa920-synthetic-ipv6-routing.cfg` (synthetic; fake keys that tests prove are never read).
- [S11] Fortinet community KB, Troubleshooting Tip: VIP traffic not matching the firewall policy with an 'all'
  destination ("the packet is translated to the VIP's mapped IP before the policy lookup occurs"):
  https://community.fortinet.com/fortigate-3/troubleshooting-tip-vip-traffic-not-matching-the-firewall-policy-with-an-all-destination-140780
- [S10] ASA command reference I-R, pa - pn commands (passive-interface entries: ipv6 router ospf 9.0(1), isis 9.6(1),
  router eigrp 7.2(1), router rip 7.2(1); none for router ospf):
  https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R/pa-pn-commands.html
