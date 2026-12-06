# FortiGate: IPv6, BGP and OSPF (2026-12-05)

What `fortigate_ir.py` reads and writes for the features-api section "IPv6, dynamic routing and trust features", and
the FortiOS syntax it relies on. Test fixture: `fixtures/fortigate/extra/ark-synthetic-ipv6-bgp-ospf.conf` (written
for Ark from the sources below, not a device export).

## Syntax sources

| Topic | FortiOS syntax used | Source |
|---|---|---|
| IPv6 addresses | `config firewall address6` / `edit` / `set type ipprefix\|iprange\|fqdn\|geography` / `set ip6 x::/n`, `set start-ip`, `set end-ip`, `set fqdn`, `set country`. No wildcard-FQDN type (IPv4 only). | [FortiOS 7.4.2 CLI reference, config firewall address6](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/230620) |
| IPv6 groups | `config firewall addrgrp6` / `set member ...` - a namespace of its own: an IPv4 and an IPv6 object can share a name. | same reference tree (addrgrp6) |
| One policy, both families | FortiOS 6.4.0 removed `config firewall policy6` and consolidated mode; IPv4 and IPv6 live in `config firewall policy` (`srcaddr`/`dstaddr` + `srcaddr6`/`dstaddr6`). 6.2 and older backups still have `policy6` (read). | [6.4.0 new features: consolidated IPv4 and IPv6 policy](https://docs.fortinet.com/document/fortigate/6.4.0/new-features/815846/consolidated-ipv4-and-ipv6-policy-configuration), [7.0.0 CLI reference, firewall policy](https://docs.fortinet.com/document/fortigate/7.0.0/cli-reference/323620) |
| NAT64/NAT46 | 7.0.1 removed vip46/vip64/policy46/policy64/nat64 (moved to policy `nat46`/`nat64`). Ark: note + ledger row only. | [7.0.1 release notes](https://docs.fortinet.com/document/fortigate/7.0.1/fortios-release-notes/260777) |
| Interface IPv6 | `config system interface` / `edit` / `config ipv6` / `set ip6-address 2001:db8::1/64` / `set ip6-allowaccess ...` / `end`. | [7.2.8 admin guide, IPv6 quick start](https://docs.fortinet.com/document/fortigate/7.2.8/administration-guide/87102), [Fortinet community: SLAAC example](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-setup-the-FortiGate-to-assign-IPv6/ta-p/194156) |
| IPv6 static routes | `config router static6` / `edit 0` / `set dst x::/n` (default `::/0`) / `set gateway` / `set device` / `set distance` / `set priority` / `set status`. | [6.4.6 CLI reference, router static6](https://docs.fortinet.com/document/fortigate/6.4.6/cli-reference/536620), [7.2.4 admin guide](https://docs.fortinet.com/document/fortigate/7.2.4/administration-guide/87102) |
| BGP | One `config router bgp` for both families; IPv6 keywords end in 6. `set as`, `set router-id`, `config neighbor` / `edit "<IPv4 or IPv6 address>"` / `set remote-as`, `set description`, `set update-source "<interface>"`, `set shutdown enable`, `set ebgp-enforce-multihop enable` + `set ebgp-multihop-ttl`; `config network` / `edit 0` / `set prefix a.b.c.d m.m.m.m`; `config network6` / `set prefix6 x::/n`; `config redistribute "connected"` / `set status enable` (IPv6: `config redistribute6`). An IPv6 neighbor needs nothing beyond `remote-as`. `activate6` is on by default (`set activate6 disable` stops IPv6 over an IPv4 session). | [7.4.3 admin guide, BGP and IPv6](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/18177), [7.4.3 admin guide, basic IPv6 BGP example](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/206615), [7.4.1 CLI reference, router bgp](https://docs.fortinet.com/document/fortigate/7.4.1/cli-reference/536620), [Fortinet community: IPv6 prefixes over IPv4 peering](https://community.fortinet.com/t5/FortiGate/Technical-Tip-BGP-IPv6-prefixes-over-IPv4-peering/ta-p/336454) |
| OSPF (v2) | `config router ospf` / `set router-id a.b.c.d` / `set passive-interface "p1" "p2"` / `config area` / `edit 0.0.0.0` / `config network` / `edit 0` / `set prefix a.b.c.d m.m.m.m` / `set area 0.0.0.0` / `config redistribute "static"` / `set status enable`. Areas are by network prefix (every interface inside a prefix runs OSPF), not by interface. | [7.2.3 CLI reference, router ospf](https://docs.fortinet.com/document/fortigate/7.2.3/cli-reference/574620), [7.0.0 CLI reference, router ospf](https://docs.fortinet.com/document/fortigate/7.0.0/cli-reference/561620), [Fortinet community: passive interface](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Enabling-passive-interface-when-using-OSPF/ta-p/198769) |
| AS numbers | 1-4294967295 (asplain; the Batfish FortiOS grammar test `extra/bf-bgp.conf` uses 4294967295). Ark writes asdot input (`1.10`) as asplain (65546). | `fixtures/fortigate/extra/bf-bgp.conf` |

## Reader (FortiGate as source)

- IPv6: `address6` (prefix, range, fqdn, geography) and `addrgrp6` become model addresses/groups; a name already used by an
  IPv4 object gets `_v6` (info note). Rules carry `srcaddr6`/`dstaddr6` beside the IPv4 fields; FortiGate `all` becomes
  `all_v4` / `all_v6` when a rule names both families. 6.2 `policy6` is read too. Interface `ip6` (static only; other
  ip6-modes and ip6 settings such as `ip6-allowaccess` are notes). `router static6` -> routes.
- IP family of a policy (2026-12-06): IPv4 traffic matches `srcaddr`/`dstaddr`, IPv6 traffic `srcaddr6`/`dstaddr6`
  (6.4.0 consolidated policy, above), so a policy that names only one family (`all` included: it is the IPv4 table's
  object) never passes the other. A rule naming one family gets the model rule key `"family": 4 | 6` (a 6.2 `policy6`
  rule: 6); a dual-family rule has none. The model's `any` stays family-free; `all` is not turned into `all_v4` for
  IPv4-only rules because every writer special-cases `any` (that experiment changed hundreds of sweep flows). The
  FortiGate writer honours the key from any source (`family` 6: only `srcaddr6`/`dstaddr6`; 4: only `srcaddr`/`dstaddr`).
  The simulator and the other writers do not read it yet (sweep runner's cross-module list).
- Static route `dstaddr` (IPv4 `router static`, IPv6 `router static6` with `dstaddr6` objects): "Name of firewall address
  or address group" (datasources `firewall.address.name`, `firewall.addrgrp.name`; the object needs `allow-routing
  enable`) per the [7.2.4 CLI reference, router static](https://docs.fortinet.com/document/fortigate/7.2.4/cli-reference/577620)
  and [Fortinet community: named address objects and groups in static routes](https://community.fortinet.com/fortigate-3/technical-tip-how-to-add-named-address-objects-or-named-address-groups-in-the-static-routes-95793).
  The VPN wizard writes such a route to the remote group. Ark writes one model route per group member (same gateway,
  device, distance); a member that is not a host/subnet drops the whole route (ledger `manual`).
- NAT66/NAT64/NAT46 (`vip6`, `vip64`, `vip46`, `ippool6`, `policy64`/`policy46`, `nat64`/`nat46` policies, NAT on the
  IPv6 part of a policy): note + ledger row, never converted.
- BGP: AS, router ID, neighbors (remote AS, description, update source, shutdown, eBGP multihop TTL), `network` and
  `network6` prefixes, `redistribute` sources. Neighbor passwords are never read (warn note). Route maps, prefix lists,
  filters, `activate/activate6 disable`, neighbor groups and ranges (ledger `manual`), `redistribute6`, aggregates and
  other settings: notes.
- OSPF: router ID, areas (dotted), networks per area, passive interfaces, redistribute. Area settings (stub/NSSA,
  authentication), `ospf-interface` settings (cost, keys - names only, never values) and other settings: notes.
- `router ospf6` (OSPFv3), RIP, RIPng, IS-IS: note + ledger row `manual` (not carried).

## Writer (FortiGate as target)

- IPv6 addresses go to `firewall address6` / `addrgrp6`; a model group that mixes families is written twice (addrgrp for
  its IPv4 members, addrgrp6 for its IPv6 members; ledger `changed`). One FortiOS 7 policy carries both families. Only
  when a non-FortiGate source rule has NAT and both families is the IPv6 part split into `<name>_v6` without NAT (IPv6
  NAT is a note; ledger `changed`). A rule whose sources are only IPv4 and destinations only IPv6 (or the reverse) is
  `skipped` (it matches nothing).
- DNAT and rule destinations (2026-12-06): a FortiGate policy matches a VIP's external IP when the VIP is in `dstaddr`
  (09-cross-vendor-mapping.md, static 1:1 row). Only ASA 8.3+ ACLs name the real (post-NAT) address, so only for an
  ASA source are VIPs whose mapped IP is a rule destination added to that policy. PAN-OS (paloalto.md: rules match the
  pre-NAT address) and Sophos (09-cross-vendor-mapping.md notes: rules name the PUBLIC address) rules that name the
  real server never passed the NAT: a warning says so and nothing is added (adding it accepted traffic to the public
  address that the source denied). A DNAT that cannot be a VIP (e.g. PAN-OS destination `any` with a source condition)
  keeps its own Error; rules with destination `any` are still written (`all`).
- Interfaces: `config ipv6 / set ip6-address`. Routes: IPv6 to `router static6` (device from the port map, or the mapped
  interface whose IPv6 subnet holds the gateway); a route mixing families is `unsupported`.
- BGP/OSPF: the basic sections above, interfaces (update source, passive) through the port map. Ledger rows: the
  process (`bgp` "AS n" / `ospf` "OSPF"), each neighbor and each area: `converted`, or `partial`/`manual` with the
  reason. Areas given by interface (other vendors) become that interface's IPv4 subnet as an OSPF network. IPv6 OSPF
  networks (OSPFv3) are left out with a note; BGP redistribution is written for IPv4 (info note to add
  `redistribute6`).
- OSPF area type (2026-12-05 review): `config area` / `edit 0.0.0.1` / `set type {regular | nssa | stub}` is read into
  the model area `type` (stub / nssa) and written back; `stub-type no-summary` and other area options stay notes.
  Sources: [6.0.5 CLI reference, router {ospf | ospf6}](https://docs.fortinet.com/document/fortigate/6.0.5/cli-reference/302308/router-ospf-ospf6),
  [Fortinet community: OSPF stub, totally stub, NSSA](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Configuration-of-OSPF-Stub-Totally-Stub-NSSA-and/ta-p/194927).
- A redistribution with a route map is left out (`lost` -> ledger `partial`): written without it, every route of that
  kind would be redistributed. A BGP section with no neighbor written is `partial` ("peers with nobody").
