# Palo Alto Networks PAN-OS (10.x-11.x) - research notes for paloalto.py (Dec 2026)

## Export formats an engineer gets
| Format | How | Ark reads |
|---|---|---|
| XML | Device > Setup > Operations > Export named configuration snapshot / running-config.xml; XML API `type=export&category=configuration` (`<response><result><config>` wrapper) | yes (root `<config version= detail-version=>`, DOCTYPE/ENTITY refused) |
| set commands | `set cli config-output-format set`, then `show` in configure mode (or `show config running`) | yes; prefixes `set vsys vsys1 ...`, `set shared ...`, `set config devices localhost.localdomain ...` (filesystem form) and none (single vsys) |
| brace | `show config running` / `show config merged` default output | yes (`config { devices { localhost.localdomain { ... } } }` or rooted at `deviceconfig {`) |

XML layout: `config/devices/entry[@name='localhost.localdomain']/{network,deviceconfig,vsys/entry[@name='vsys1']}`,
`config/shared` (shared objects, visible in every vsys). Lists are `<entry name=...>`, member lists `<member>`.
All three formats are turned into one tree (`{token: subtree}`), so there is one reader.

## Syntax used (reader and writer)
| Item | set syntax (single vsys) |
|---|---|
| L3 port | `set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24`; DHCP `layer3 dhcp-client enable yes`; `comment "x"`; `link-state down` |
| subinterface | `set network interface ethernet ethernet1/1 layer3 units ethernet1/1.10 tag 10` + `ip` |
| aggregate | `set network interface aggregate-ethernet ae1 layer3 ip ...`; members `set network interface ethernet ethernet1/4 aggregate-group ae1` |
| loopback / tunnel | `set network interface loopback units loopback.1 ip 10.255.0.1/32`; `set network interface tunnel units tunnel.1 ...` |
| mgmt profile | `set network profiles interface-management-profile P ping yes https yes ssh yes`; port `layer3 interface-management-profile P` |
| zone | `set zone Z network layer3 [ ethernet1/1 ethernet1/2 ]` |
| virtual router | `set network virtual-router default interface [ ... ]`; `... routing-table ip static-route R destination D nexthop ip-address G interface I admin-dist N metric N` |
| logical router (Advanced Routing, 10.2+/11.x) | XML `network/logical-router/entry/vrf/entry/routing-table/ip/static-route/entry` (same leaves; next hop `next-lr`) - read only |
| address | `set address A ip-netmask 10.0.0.0/24` / `ip-range a-b` / `fqdn x` / `ip-wildcard` ; `description` ; `tag` |
| address group | `set address-group G static [ a b ]`; dynamic `dynamic filter "'tag'"` |
| service | `set service S protocol tcp port 80,443,8000-8080 source-port ...` (tcp, udp, sctp only); predefined `service-http` (tcp 80,8080), `service-https` (tcp 443) |
| service group | `set service-group G members [ a b ]` |
| security rule | `set rulebase security rules R from/to/source/destination/source-user/application/service/category/action/negate-source/negate-destination/log-start/log-end/disabled/description/schedule/profile-setting/rule-type` ; actions allow, deny, drop, reset-client, reset-server, reset-both |
| NAT rule | `set rulebase nat rules N from/to/to-interface/source/destination/service` ; `source-translation dynamic-ip-and-port interface-address interface I` / `... translated-address [ a ]` ; `dynamic-ip translated-address` ; `static-ip translated-address X bi-directional yes` ; `destination-translation translated-address X translated-port P` ; `dynamic-destination-translation` ; `nat-type ipv4|nat64|nptv6` ; `disabled yes` |
| IPsec | `network ike crypto-profiles ike-crypto-profiles P encryption/hash/dh-group`, `ipsec-crypto-profiles P esp encryption/authentication, dh-group`, `network ike gateway G protocol version ikev2, protocol ikev2 ike-crypto-profile P, local-address interface/ip, peer-address ip|dynamic|fqdn, authentication pre-shared-key key K`, `network tunnel ipsec T auto-key ike-gateway G, auto-key ipsec-crypto-profile P, auto-key proxy-id X local/remote/protocol any, tunnel-interface tunnel.N` |
| crypto values | IKE encryption des, 3des, aes-128/192/256-cbc, aes-128/256-gcm; hash md5, sha1, sha256, sha384, sha512; ESP encryption + aes-128/256-gcm, null; ESP authentication none (GCM), md5, sha1, sha256, sha384, sha512; DH group1/2/5/14/15/16/19/20/21, IPsec dh-group also no-pfs |

## Limits (docs)
| Object | Limit |
|---|---|
| address, address group, service, rule names | 63 characters, case-sensitive; letters, digits, space, hyphen, underscore (zones also allow periods; real exports use periods in address names, so Ark allows `.` in object names but not in rule names) |
| zone | 31 characters, letters/digits/space/-/./_ |
| rule description | 1024 characters (Ark writes 1023) |
| static route admin distance | 10-240 (default 10); metric default 10 |
| translated port | one port 1-65535 |

## Semantics that matter for migration
- Security rules match the **pre-NAT addresses** and the **post-NAT destination zone** (same as the model's DNAT rule).
- Default rules: `intrazone-default` allow, `interzone-default` deny. The reader marks every zone `intrazone: allow`.
- `service application-default` = each application's own ports; App-ID (`application`) has no equivalent elsewhere:
  read as services any (or the listed services) + `profiles["app"]` + rule keys `applications`/`app_default`.
- ICMP and IP protocols are not service objects on PAN-OS: the writer maps them to App-ID (`ping`, `icmp`,
  `ipv6-icmp`, `gre`, `ipsec-esp`, `ipsec-ah`, `ospf`, `vrrp`, `igmp`, `pim`, `ip-in-ip`); a rule with ports and ICMP
  is split into `<rule>` + `<rule>-app`.
- App-ID `ping` is ICMP echo request/reply (types 8/0), `icmp` the other ICMP types: ICMP with no type is written as
  both `[ ping icmp ]`, echo as `ping` (LIVEcommunity threads "About APP-ID icmp and ping", "App ICMP vs. Ping";
  Applipedia itself not checked). `ipv6-icmp` is all of ICMPv6, `icmp` all of ICMP: the docs page "ICMP" says rules
  for ICMP / ICMPv6 "select the icmp or ipv6-icmp application", and "Control Specific ICMP or ICMPv6 Types and Codes"
  says one type/code needs a custom application (Configuration: category networking, subcategory ip-protocol, technology network-protocol; Advanced:
  ICMP Type or ICMPv6 Type, Type 0-255, optional Code; its example `ping6` = ICMPv6 type 128).
- So only an untyped ICMP / ICMPv6 service is exact by App-ID: `ping` for type 8 also passes type 0 (and the reverse),
  `icmp` for one type passes every non-echo type, `ipv6-icmp` for type 128 passes ND, unreachable and the rest. The
  writer flags such a service (ledger "matches more ICMP types/codes") and, in an allow rule, writes the App-ID half
  disabled (whole rule when it has no ports; `<rule>-app` of a split) with the reason; a deny rule stays on and is
  marked partial ("denies more"). A group whose untyped member already covers the wider App-ID stays exact. Custom
  applications are not written: the CLI leaves (`set application X default ident-by-icmp-type type N code C`, per
  pan-os-python `ApplicationObject`) and how App-ID ranks a signature-less custom app against `ping` were not
  confirmed, and the reader / equivalence check do not resolve custom App-IDs.
- Not confirmed: whether built-in `ping` also matches ICMPv6 echo (128/129). `simulate.APPS` assumes it; the docs'
  `ping6` custom-application example suggests it does not.
- URL `category`, `source-hip` / `destination-hip` (`hip-profiles` before 10.0), `rule-type intrazone|interzone` and the
  predefined `panw-*-list` EDLs are match criteria only PAN-OS has. Reader: rule keys `panos_match` + `disabled_why`
  (other vendors write the rule disabled, never wider); PAN-OS to PAN-OS writes them back and keeps the rule on.
  Intrazone with one zone and interzone with disjoint zones are exact as a plain rule and are not flagged.
- Intrazone rules take no destination zone (docs: "Components of a Security Policy Rule"); the writer writes `to` = `from`.
- DH group15/16/21: PAN-OS 10.2.0 and later, IKEv2 only (IKE/IPsec crypto profile docs). Writer: warning + partial on
  IKEv2, left out (manual) on IKEv1.
- Countries: two-letter region codes can stand directly in rule source/destination (not inside address groups).
  A group of countries is therefore written as its region codes in each rule that uses it (mixed groups: the
  address group of the rest + the codes).
- PAN-OS has no per-rule NAT: FortiGate policy NAT becomes a NAT rule `<rule>-nat` per egress port.
- Pasting: `set cli scripting-mode on` (without it the CLI takes about 20 pasted lines), `configure`, paste, `validate full`, `commit`.
- **No comment syntax** in the CLI (`#` lines are rejected with an error), so section files hold commands only and the
  `# Error:` / `# Warning:` marks live in the combined review file.

## Not confirmed (treated conservatively)
- Whether a security rule must name the original or the translated port for a port-changing destination NAT: docs
  pages fetched (Destination NAT, NAT Translated Packet tab) show only pre-NAT address + post-NAT zone. The writer
  warns "may need the original or the translated port; confirm in the traffic log" on every port-changing forward
  from another vendor (PAN-OS to PAN-OS copies rule and NAT unchanged).
- Default IKE version when `protocol version` is absent (reader: ikev2 if only an ikev2 profile is set, else ikev1).
- Whether a NAT rule `to` may be `any`: the writer always writes one zone (several zones -> one NAT rule each) and
  leaves a NAT out (manual) when no zone can be found.
- Exact `set network logical-router ...` CLI syntax for writing (writer uses virtual router `default`; README says so).
- A port with no address (zone member only) is written as `... layer3 mtu 1500` (loopback/tunnel units: `... mtu
  1500`), not as a bare container line: `mtu` is a leaf there in pan-os-python (`EthernetInterface`/`AggregateInterface`
  path `layer3/mtu`, `LoopbackInterface`/`TunnelInterface` path `mtu`) and 1500 is the default. Not tried on a device.
- Name character rules beyond the docs (periods in object names are accepted on real devices, per Batfish samples).

## IPv6, BGP and OSPF (2026-12-05 round)
| Item | set syntax (virtual router `default`) | Source |
|---|---|---|
| IPv6 on a port | `... layer3 ipv6 enabled yes`; `... layer3 ipv6 address 2001:db8::1/64 enable-on-interface yes` (units / loopback / tunnel: `... ipv6 enabled yes`, `... ipv6 address X`) | pan-os-python `Ipv6Address` (`/layer3/ipv6/address`, `enable-on-interface`), `{mode}/ipv6/enabled` |
| IPv6 objects | same `ip-netmask` / `ip-range` types as IPv4 (one object type for both families; groups and rules mix them) | Address objects page (below) |
| IPv6 static route | `... routing-table ipv6 static-route R destination D nexthop ipv6-address G interface I` | pan-os-python `StaticRouteV6` (`/routing-table/ipv6/static-route`, nexthop `ipv6-address`/`discard`) |
| BGP | `protocol bgp enable yes / router-id / local-as / install-route yes / reject-default-route no` | Configure BGP (PAN-OS); Batfish bgp sample |
| BGP peer | `peer-group G type ebgp|ibgp`; `peer-group G peer P peer-address ip X / peer-as N / local-address interface I / local-address ip A/len / connection-options multihop N / enable yes|no` | pan-os-python `BgpPeerGroup`/`BgpPeer` (`peer-address/ip`, `local-address/interface`, `local-address/ip`, `connection-options/multihop`); Batfish sample |
| IPv6 peer (MP-BGP) | `... enable-mp-bgp yes`, `address-family-identifier ipv6`, `subsequent-address-family-identifier unicast yes` | Configure a BGP Peer with MP-BGP for IPv4 or IPv6 Unicast; pan-os-python `BgpPeer` |
| network statement | none on PAN-OS: a redist rule named by the subnet, `redist-rules 10.1.0.0/24 address-family-identifier ipv4|ipv6 enable yes set-origin igp` | Configure BGP (Redist Rules: "IP subnet or a redistribution profile"); Batfish sample |
| redistribution | `protocol redist-profile P filter type connect|static|ospf|bgp|rip priority N action redist`; BGP `redist-rules P ...`; OSPF `export-rules P new-path-type ext-2` (IPv6 profiles are `redist-profile-ipv6`: not written) | pan-os-python `RedistributionProfile`, `OspfExportRules` |
| OSPF | `protocol ospf enable yes router-id X`; `area A type normal|stub|nssa`; `area A interface I enable yes [passive yes]` | OSPF Areas tab; Configure OSPF (PAN-OS); Batfish ospf sample |

Decisions: PAN-OS has no OSPF network statement, so the writer enables OSPF on each written port whose IPv4 address
lies in a source network; OSPFv3 (IPv6 OSPF) is note only both ways; NAT66 / NPTv6 / NAT64 are note only (PAN-OS
`nat-type nptv6|nat64` rules are not written). A BGP peer on a port with both an IPv4 and an IPv6 address also gets
`local-address ip` of the peer's family: the docs say "If the interface has more than one IP address, enter the IP
address" and MP-BGP needs the local address in the peer's family.

Not confirmed: `local-address ip` takes the interface's address entry with its prefix length (as the IKE gateway
`local-address ip` does in the synthetic XML); not tried on a device. Advanced Routing (logical-router) BGP/OSPF is
read only, never written.

Sources (this round):
- Configure BGP (PAN-OS): https://docs.paloaltonetworks.com/ngfw/networking/bgp/configure-bgp/configure-bgp-pan-os
- BGP Peer Group tab (local address by interface / IP): https://docs.paloaltonetworks.com/pan-os/11-2/pan-os-web-interface-help/network/network-virtual-routers/bgp/bgp-peer-group-tab
- MP-BGP for IPv4 or IPv6 unicast: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-networking-admin/bgp/configure-a-bgp-peer-with-mp-bgp-for-ipv4-or-ipv6-unicast
- OSPF Areas tab (normal / stub / NSSA): https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-web-interface-help/network/network-virtual-routers/ospf/ospf-areas-tab
- Configure OSPF (PAN-OS): https://docs.paloaltonetworks.com/ngfw/networking/ospf/configure-ospf/configure-ospf-pan-os
- pan-os-python network.py (paths above): https://github.com/PaloAltoNetworks/pan-os-python/blob/develop/panos/network.py
- Batfish set samples (real syntax): `fixtures/paloalto/extra/batfish-bgp-export-import-policies.txt`, `batfish-ospf.txt`

## Sources
- Customize the CLI / output format: https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-cli-quick-start/get-started-with-the-cli/customize-the-cli
- Load configuration from a text file (scripting mode, 20-line buffer): https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-cli-quick-start/use-the-cli/load-configurations
- Security rule building blocks (63 chars, 1024 description, actions, log defaults): https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/help/11-2/policies/policies-security/building-blocks-in-a-security-policy-rule.html
- Zones (31 chars, characters): https://docs.paloaltonetworks.com/ngfw/help/11-1/network/network-zones/building-blocks-of-security-zones
- Address objects (63 chars): https://docs.paloaltonetworks.com/pan-os/11-2/pan-os-web-interface-help/objects/objects-addresses
- NAT translated packet tab: https://docs.paloaltonetworks.com/ngfw/help/12-2/policies/policies-nat/nat-translated-packet-tab
- Destination NAT (pre-NAT address, post-NAT zone): https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/networking/nat/destination-nat.html
- Logical router static routes (admin distance 10-240): https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-networking-admin/advanced-routing/create-a-static-route
- No CLI comments (community): https://live.paloaltonetworks.com/t5/general-topics/comments-in-cli/m-p/176425
- XML paths and allowed values: pan-os-python `panos/network.py`, `objects.py`, `policies.py` (https://github.com/PaloAltoNetworks/pan-os-python)
- Sample configs: see `fixtures/paloalto/README.md` (Batfish, IronSkillet, VM-Series sample).
- IKE crypto profiles (group15/16/21: 10.2.0+, IKEv2 only): https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ike-crypto-profiles
- Intrazone rules have no destination zone: https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-admin/policy/security-policy/components-of-a-security-policy-rule
- App-ID ping vs icmp (community): https://live.paloaltonetworks.com/t5/general-topics/about-app-id-icmp-and-ping/td-p/34207 , https://live.paloaltonetworks.com/t5/general-topics/app-icmp-vs-ping/td-p/42191
- ICMP rules select icmp / ipv6-icmp: https://docs.paloaltonetworks.com/ngfw/networking/session-settings-and-timeouts/icmp ; one ICMP(v6) type needs a custom application: https://docs.paloaltonetworks.com/ngfw/networking/session-settings-and-timeouts/control-specific-icmp-or-icmpv6-types-and-codes
- Interface `mtu` leaves: https://github.com/PaloAltoNetworks/pan-os-python/blob/develop/panos/network.py
