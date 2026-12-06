# Sophos Firewall: IPv6, BGP and OSPF (2026-12-05)

What sophos.py reads and writes for the "IPv6, dynamic routing and trust features" round of docs/features-api.md, and
where each piece of syntax comes from. Older Sophos research: 06, 10, 13 (13 wins), 15.

## IPv6 in Entities.xml

| Entity | IPv6 elements | Source |
|---|---|---|
| IPHost | `IPFamily` IPv4/IPv6 (default IPv4); HostType IP / Network / IPRange / IPList; for an IPv6 Network `Subnet` holds the prefix length (`64`), not a mask | API "Add IP Host" (v21.0); Sophos migration tool `migrate.pl` (IPv6 network: `subnet => netmask6`) + `tmpl/Host.tmpl` |
| IPHostGroup | `IPFamily`; one family per group (no IPv4 + IPv6 mix, no nesting, FQDN hosts in FQDNHostGroup) | API "Add Ip Host Group"; tool `tmpl/IPHostGroup.tmpl`; research 10 s.3 |
| FirewallRule | `IPFamily` IPv4/IPv6; one family per rule (the tool drops IPv6 networks from IPv4 rules "to satisfy SFOS source/destination family validation") | API FirewallRule (research 06); tool `migrate.pl` finalize_ipv4_firewall_networks |
| Interface | `IPv6Configuration` Enable/Disable, `IPv6Assignment` Static/DHCP/Delegated, `IPv6Address`, `Prefix` | API "Interface" (v20.0 / v21.0) |
| VLAN | `IPv6Configuration`, `IPv6Assignment`, `IPv6Address`, `IPv6Prefix` | API "Add VLAN" (v21.0) |
| Alias | `IPFamily` IPv6, `IPv6`, `Prefix` (1-128) | API "Add Alias" (v20.0 / v21.0) |
| UnicastRoute | `IPFamily` IPv6, `DestinationIP` (IPADDRESS6), `Netmask` = prefix length (0-128), `Gateway` IPv4 or IPv6 | API "Add Unicast Route" (v23.0); tool `migrate.pl` parse_one_static_route (`netmask = netmask6`, host route `128`) |
| NATRule | `IPFamily` IPv6 exists (NAT66) | API NATRule; Ark notes it only (spec) |

Limits that shape the writer:
- FQDN host objects do not resolve IPv6 (AAAA) on SFOS, so an FQDN cannot stand for IPv6 traffic in a rule: Ark
  writes such a rule (or its IPv6 half) disabled / partial with that reason. Source: avanet KB "Sophos Firewall IPv6
  support limitations" (SFOS 22, refers to the Sophos support matrix of 2026-01-08) - third party, not Sophos docs.
- DHCPv6 / SLAAC / prefix-delegated interface addresses are not carried (static only); noted.
- Link-local, multicast, loopback and the subnet's own address are not written as interface addresses.

## OSPF and BGP

- The XML API has no OSPF, BGP or RIP entity. The v21.0 API index Routing section lists: Unicast Route, Manage
  Multicast Route, SD-WAN route, Policy Route status change, SD-WAN profile, Health check profile, Gateway Object,
  PIM-SM Configuration (docs.sophos.com/nsg/sophos-firewall/21.0/api/list.html). An Entities.xml export therefore never
  holds dynamic routing: the reader leaves `bgp`/`ospf` None and says so (warn when rules use the BGP/OSPF services).
- Sophos configures OSPF/BGP in WebAdmin (Routing > OSPF / BGP) or on the console. Ark writes console commands to
  `sophos-routing.txt` (kind "script"), one block per protocol.
- Console path: SFOS 22 and older: `3. Route Configuration > 1. Configure Unicast Routing > 2 (OSPF) / 3 (BGP)`, then
  `enable`, `configure terminal`. SFOS 23: `3 > 1` opens `router#` directly (no `enable`); `router bgp` without the AS
  when one is already set; changing the AS deletes neighbors and networks. Saved with `end`, `write`.
  Source: avanet KB "Sophos Firewall: configure BGP" (SFOS 22/23); Sophos Community "How to configure BGP over RBVPN"
  and "How to configure OSPF over RBVPN" (menu path, `router bgp`, `write`, `show ip bgp`, `show ip ospf neighbor`).
- BGP commands written (same KB): `bgp router-id`, `no bgp ebgp-requires-policy` (SFOS 22+ runs FRR: without it no
  route is exchanged with an eBGP peer that has no policy; written only when a neighbor is eBGP; older firmware may
  call it unknown), `neighbor X remote-as N`, `description`, `update-source`, `ebgp-multihop N`, `shutdown`,
  `address-family ipv4 unicast` with `network a.b.c.d/m` + `redistribute` + `no neighbor <v6> activate`, and
  `address-family ipv6 unicast` with IPv6 networks + `neighbor <v6> activate`. WebAdmin BGP takes Local AS 1-4294967295.
- OSPF commands written (OSPFv2, FRR/Quagga syntax; same in WatchGuard's FRR OSPF reference): `ospf router-id`,
  `network a.b.c.d/m area X` (area dotted or integer), `area X stub` / `area X nssa` (optional model key "type", as the
  PAN-OS reader gives it), `passive-interface <port>`, `redistribute connected|static|rip|bgp`. Interfaces named in an
  area become the network of their IPv4 address. IPv6 networks (OSPFv3, SFOS v21+ per the v21 release blog) are left
  out with a note.
- Never written: passwords / MD5 keys (never read), route-maps, prefix-lists, communities, VRFs (readers note them).
- Device access: "Dynamic routing" must be allowed for the zones facing the peers (note).

## Port forwards: which port a source rule names (2026-12-06)

- Sophos matches a FirewallRule on the public (pre-NAT) address and the external port; the DNAT's `TranslatedService`
  holds the server port (research 06, DNAT notes).
- FortiGate (VIP policies) and ASA 8.3+ rules name the server port: for a port-changing forward (public 8080 -> server
  80) a rule naming 80 is written as is, and with `nat_mode` linked Ark adds `<rule>_fwd` for the public port.
- SonicWall and Sophos source rules already name the public port: the access rule is matched before the NAT action, on
  the original destination and service (SonicWall KB "Common mistakes with port forwarding", kA1VN0000000GD40AM;
  SonicOS 8 inbound port address translation example, access rule service = the public port). A rule naming only the
  server port never passed the forward there, so no `_fwd` rule is added (it would open the public port the source
  dropped); the DNAT then gets the "No firewall rule allows traffic" warning, as on the source.
- PAN-OS is left on the FortiGate path: which port its security rules name is unconfirmed (paloalto.md, open points).

## Ledger

| Object | Status | Name |
|---|---|---|
| OSPF / BGP written to the console file | partial (paste by hand; reason lists what was left out) | `OSPF`, `AS <asn>` (as fortigate_ir / paloalto) |
| BGP with an AS Sophos cannot take | manual | `AS <asn>` |
| Mixed-family group / rule | changed (`<name>_v6`) | group name / rule id |
| IPv6 NAT | manual (NAT66 / NPTv6 / NAT64 noted only) | NAT name |

## Sources
- Sophos Firewall API, Add IP Host / Edit IP Host (v21.0): https://docs.sophos.com/nsg/sophos-firewall/21.0/api/system/host%20and%20services/iphost/operations/AddIPHost&EditIPHost.html
- Sophos Firewall API, Add Unicast Route (v23.0): https://docs.sophos.com/nsg/sophos-firewall/23.0/api/configure/routing/unicastroute/operations/addunicastroute%26updateunicastroute.html
- Sophos Firewall API, Add VLAN (v21.0): https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/network/vlan/operations/AddVLAN&EditVLAN.html
- Sophos Firewall API, Interface (v20.0 / v21.0): https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/network/interface/operations/interface.html
- Sophos Firewall API, Add Alias (v21.0): https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/network/alias/operations/AddAlias&EditAlias.html
- Sophos Firewall API index (v21.0, Routing section): https://docs.sophos.com/nsg/sophos-firewall/21.0/api/list.html
- Sophos Migration Utility CLI (github.com/sophos/Sophos-Migration-Utility-CLI): migrate.pl, tmpl/Host.tmpl, tmpl/UnicastRoute.tmpl
- avanet KB, Sophos Firewall BGP configuration (SFOS 22/23): https://www.avanet.com/en/kb/sophos-firewall-bgp-configure/
- avanet KB, Sophos Firewall IPv6 support limitations: https://www.avanet.com/en/kb/sophos-firewall-ipv6-support-limitations/
- Sophos Community, How to configure BGP over RBVPN: https://community.sophos.com/sophos-xg-firewall/f/recommended-reads/124625/sophos-firewall-how-to-configure-bgp-over-rbvpn
- Sophos Community, How to configure OSPF over RBVPN: https://community.sophos.com/xg-firewall/f/recommended-reads/122682/sophos-xg-firewall-how-to-configure-ospf-over-rbvpn
- Sophos blog, Sophos Firewall v21 VPN and routing enhancements (OSPFv3 redistribution): https://www.sophos.com/en-us/blog/sophos-firewall-v21-vpn-and-routing-enhancements
- WatchGuard, OSPF Commands (FRR) - FRR syntax cross-check: https://www.watchguard.com/help/docs/help-center/en-US/Content/en-us/Fireware/dynamicrouting/ospf_commands_frr.html

Not verified: whether `passive-interface <port>` and `area X stub` behave the same on pre-FRR SFOS (ZebOS-era) builds;
whether `Any IPv6` is accepted as a FirewallRule network name (Ark writes an IPv6 any rule as IPFamily IPv6 with no
networks instead).
