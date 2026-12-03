# 12 - Open-source designs: IR fields, writers, name rules, pitfalls

Tags: CONFIRMED = read in a source (repo file or doc page, cited). UNVERIFIED = from general knowledge or a search summary only.
Repos were cloned read-only into `C:/Users/samee/AppData/Local/Temp/rewire-mv/{aerleon,batfish}/r` (never executed).

## 1. What the open-source projects actually do

| Project | Model | Takeaway for Rewire |
|---|---|---|
| Aerleon / Capirca (Apache-2.0) https://github.com/aerleon/aerleon | Vendor-neutral policy language: terms with src/dst address *names*, protocol, ports, icmp-type, action, logging, comment. One generator per vendor. Generators are **write-only** (no parsers). | Good model for the *writer side*; useless for parsing. |
| Batfish (Apache-2.0) https://github.com/batfish/batfish | One parser + vendor-specific representation per vendor (`representation/fortios`, `representation/cisco_asa`), converted to a vendor-independent model (ACL lines, IpSpace, Transformation for NAT, Zones). | Best source for *what fields each source vendor really has* and real name limits (grammar comments). |
| DirectFire_Converter (GPL-3.0, Python) https://github.com/glennake/DirectFire_Converter | ASA, FortiGate, SRX, ScreenOS, WatchGuard; direct translation, no documented IR. States "very early development, may be inaccurate", emits CLI snippets to merge, not full configs. [CONFIRMED page] | Do not copy (GPL); validates the "snippet + report" output style. |
| fwmig (Flask, Python) https://fwmig.readthedocs.io | Supports SRX, FortiGate, ASA, Check Point, PAN. ASA is destination only. **Does not convert zones, interfaces, NAT**; user must create interfaces/zones first. Sophos not supported. [CONFIRMED page] | Shows the common gap: nobody does NAT + zones. Rewire doing interface->zone mapping and NAT is the differentiator. |
| gateshift (BSL 1.1) https://github.com/gateshift/gateshift | Self-hosted, API push to Check Point/Fortinet/PAN/Cisco/OPNsense/AWS/Azure/GCP; no IR described; "can and will get things wrong". [CONFIRMED page] | Out of scope (live push). Sophos not listed. |
| Palo Alto Expedition (EOL Jan 2025) https://live.paloaltonetworks.com/t5/expedition-articles/expedition-supported-3rd-party-vendor-matrix/m-p/336922 | Supports ASA 8.2-9.6, FortiGate 4/5/6; staff: ASA only L4 rules; users: FortiGate NAT, VDOMs, interfaces not converted. IR not publicly documented. [search summary, UNVERIFIED detail] | Same lesson: NAT + interfaces are where converters fail. |
| Sophos Migration Utility CLI (GPL-2.0, Perl) https://github.com/sophos/Sophos-Migration-Utility-CLI | UTM -> `Entities.xml` tar. See doc 06. | Reference for element names only. |
| Sophos Config Studio | FortiGate .conf -> SFOS tar; report categories Supported/Partial/Manual/Not supported. See doc 06. | Copy the 4-category report UX. |
| FortiConverter (commercial) https://docs.fortinet.com/product/forticonverter | Fortinet-owned, ASA/others -> FortiOS. | Competitor; no source. |

No public project found that does FortiGate <-> Sophos or ASA <-> Sophos (searched "fortigate to sophos converter", Entities.xml). [CONFIRMED by search; absence not provable]

## 2. Aerleon/Capirca generator facts (read from code)

### Cisco ASA generator (`aerleon/lib/ciscoasa.py`, 372 lines) [CONFIRMED]
- Output is **only** extended ACL lines. No `object network`, no `object-group`, no `nat`, no `interface/nameif`, no `access-group` binding. It subclasses the IOS `ExtendedTerm`.
- Line shape (exact format string, note the **two spaces** after `extended`):
  `access-list <name> extended  <permit|deny> <proto> <src> [<sport>] <dst> [<dport>] [<icmp>] [log] [disable]`
- Header per term: `access-list <name> remark <term name>`; each comment line `access-list <name> remark <line[:100]>` -> **remark truncated to 100 chars** in code.
- Address rendering: single host -> `host A.B.C.D`; network -> `A.B.C.D <dotted netmask>`; v6 -> `addr/prefix` or `host addr`; any -> `any`.
- Ports: single -> `eq <port-or-name>`; span -> `range <lo> <hi>`. Multiple ports/addresses are **expanded as a full cartesian product** (nested loops over saddr x daddr x sport x dport x proto x icmp). This is the ACE explosion pitfall (section 7). Only mitigation in Aerleon: `enable_dsmo` summarizes address lists into discontiguous-mask nets (not valid ASA syntax semantics-wise; ASA has no wildcard masks) - so do not use it.
- Action map: accept->permit; deny/reject/reject-with-tcp-rst->deny; `next` -> comment `! next`.
- `established` only for TCP; UDP strips it. icmp-type rendered numerically via PortMap.
- Logging -> trailing `log`; `disable` appended when logging disabled.
- IPv4 and IPv6 terms rendered into separate filters; a term whose protocol mismatches the AF is replaced by two `remark` lines.

### FortiGate generator (`aerleon/lib/fortigate.py`, 783 lines) [CONFIRMED]
- Emits `config firewall address`, `config firewall addrgrp`, `config firewall address6` (+ grp), services (`firewall service custom`), then `config firewall policy` / `policy6` / `local-in-policy`.
- Policy ids are sequential counters starting 1 (`edit 1 ... next`); the term name goes into `set name "<term>"`; `set schedule "always"`; `set service` uses `"ALL"` when empty; `set srcaddr/dstaddr` use `"all"` when empty; logging -> `set logtraffic all|disable`, optional `logtraffic-start enable`.
- Actions limited to accept/deny. Comment limit constant `FORTIGATE_COMMENT_LIMIT = 1023` (code truncates >=1023). NOTE conflict: Fortinet's article (below) says firewall policy comments 63 chars in some builds; keep the safe value (63) unless target version known.
- ICMP services get suffix `-icmp`; ICMP service: `set protocol ICMP` + `set icmptype <n ...>`; TCP/UDP: `set tcp-portrange` / `set udp-portrange` (format `dst[:src]` per range, FortiOS syntax `dstlo-dsthi:srclo-srchi`).
- Address: `set type ipmask` + `set subnet A.B.C.D M.M.M.M`; v6 `set type ipprefix` + `set ip6 prefix`. Exclusions modelled via `set exclude enable` + `set exclude-member`. Duplicate term names raise an error (no auto-rename).
- Lesson: Aerleon writes **all** objects first, then policies, in dependency order. Same order for Rewire.

### Capirca/Aerleon policy IR (for comparison)
Term = name, source/destination address (names resolved via naming.py into IPv4/IPv6 nets, with exclude lists), protocol list, source/destination ports (ranges), icmp-type, option (established, tcp-established), action, logging, comment, owner, verbatim, expiration. Naming service resolves nested network/service *definitions* recursively into flat lists (so nesting is flattened before generation). [CONFIRMED from code structure; policy.py not read in full]

## 3. Batfish vendor models (what source configs really contain)

### FortiOS (`representation/fortios/*.java`, `grammar/fortios/*.g4`) [CONFIRMED]
- Classes: Policy, Address, Addrgrp, Service, ServiceGroup, Zone, Interface (+SecondaryIp), StaticRoute, AccessList/RouteMap, BgpProcess, InternetServiceName. **No VIP, IP pool, or NAT classes** (Batfish FortiOS has no NAT support; `grep vip|ippool` hits nothing in the grammar). So no design help for DNAT from Batfish on the Forti side.
- Policy fields: number (0-4294967294), name (1-35 chars), srcintf/dstintf (interface OR zone names, "any"), srcaddr, dstaddr, service (default "ALL"), status (enable/disable, default enable), action (accept/deny/ipsec, default deny), comments. Address `all`, service `ALL`.
- Address types parsed: ipmask (default), iprange (ip1/ip2), fqdn, wildcard, interface-subnet, geography, etc.; `allow-routing`, `associated-interface`. Address name 1-79 chars; service name up to 79; addrgrp supports nesting.
- Service: protocol TCP/UDP/SCTP, ICMP (icmptype, icmpcode uint8), IP (protocol-number 0-255), separate tcp/udp/sctp portrange src+dst (default source range 0-65535). Zone: name up to 35, `interface` list, `intrazone` allow/deny (default deny). Interface name up to 15, alias up to 25.
- Static route: seq 1-255 (key), dst, gateway, device, distance, priority, blackhole.

### Cisco ASA (`representation/cisco_asa/*.java`) [CONFIRMED]
- Object kinds: NetworkObject (Host, Subnet, Range, Fqdn), NetworkObjectGroup (group-object nesting allowed), ServiceObject, ServiceObjectGroup (typed tcp/udp/tcp-udp or untyped; nested via `group-object`), ProtocolObjectGroup, IcmpTypeObjectGroup. Names are one shared namespace for objects and groups.
- Interface: `nameif` + `security-level` + `ip address` (the ASA "zone" is the nameif; no zone object). Rules attach via `access-group <acl> in|out interface <nameif>` or `access-group <acl> global`.
- ACL line forms seen in real test configs: `access-list FILTER_IN extended permit ip any any`, `access-list X extended permit tcp any any eq 123`, `access-list ACL_ICMP extended permit object icmp-echo any any`, `access-list acl1 extended permit object os1 object on1 object on2` (service object + network objects in the ACE).
- Route: `route <nameif> <net> <mask> <gateway> <metric>`; `0.0.0.0 0.0.0.0` = default.
- NAT model `AsaNat`: fields inactive, insideInterface (real), outsideInterface (mapped), either may be `any`, realSource, mappedSource, realDestination, mappedDestination, twice (bool), dynamic (bool), section BEFORE (twice default) / OBJECT / AFTER (`after-auto`), line order. Sorting: BEFORE and AFTER by config line; OBJECT section: static before dynamic, then by object properties. Batfish notes **PAT and interface NAT not supported** in its model (so even Batfish skips the most common case).
- Real NAT syntax in Batfish test configs:
  ```
  object network source-real-1
   nat (inside,outside) static source-mapped-1
  object network r4
   nat (any,any) static 192.168.4.111
  object network r1
   nat (inside,outside) dynamic source-mapped-1
  nat (inside,outside) source static source-real source-mapped destination static dest-mapped dest-real description Static Twice NAT
  nat (inside,outside) after-auto source static A B destination static C D
  nat (inside,outside) source dynamic grp range-obj
  ```
- Port-forward + PAT syntax (Cisco doc 118996, https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/118996-config-asa-00.html) [CONFIRMED]:
  ```
  object network obj_172.16.11.15
   host 172.16.11.15
   nat (inside,outside) static 203.0.113.15 service tcp smtp smtp
  object network obj_172.16.11.0
   subnet 172.16.11.0 255.255.255.0
   nat (inside,outside) dynamic interface
  ```
  Also `nat (inside,outside) static interface service tcp https 4433` (community post, 9.18; UNVERIFIED which version first). Service form is `service <tcp|udp> <real-port> <mapped-port>` (real first, mapped second) [syntax from community summary, UNVERIFIED order; verify on a lab ASA or ASA 9.x NAT chapter https://www.cisco.com/c/en/us/td/docs/security/asa/asa924/configuration/firewall/asa-924-firewall-config.html].
- Object `nat` lives **inside** the `object network` block (one NAT per object); twice NAT is a global `nat` line. Dynamic NAT does not support port translation. [CONFIRMED search summary of 8.4 guide]

## 4. Recommended IR (Python dataclasses; all names preserved + canonical names)

Principle: **keep references by name, resolve lazily**; keep raw source name (`src_name`) separate from the emitted name (`name`), and keep a `notes: list[str]` and `source_ref` (file+line or policy id) on every item for the report. Everything has `vendor_extra: dict` for round-trip FortiGate->FortiGate.

```
Config:
  interfaces: list[Interface]; zones: list[Zone]
  addresses: dict[str, Address]; address_groups: dict[str, AddrGroup]
  services: dict[str, Service]; service_groups: dict[str, ServiceGroup]
  schedules: dict[str, Schedule]
  rules: list[Rule]            # ORDERED, order is semantic
  nat: list[NatRule]           # ORDERED
  routes: list[Route]
  vpns: list[Vpn]; users: list[UserSummary]
  report: list[Finding]        # level: converted|partial|manual|unsupported, where, why

Interface:  name:str, alias:str|None, zone:str|None, role:str|None (lan|wan|dmz|None),
            parent:str|None, vlan_id:int|None, ipv4:list[(ip,prefixlen)] (primary first, rest = secondary/alias),
            ipv6:list[(ip,prefixlen)], dhcp_client:bool, mode:'static'|'dhcp'|'pppoe', mtu:int|None,
            admin_up:bool, mac:str|None, description:str, security_level:int|None (ASA), mgmt_access:list[str]
Zone:       name:str, members:list[str] (interface names), intrazone:'allow'|'deny'|None, description
Address:    name, kind: 'host'|'subnet'|'range'|'fqdn'|'wildcard_fqdn'|'geo'|'wildmask'|'iface_subnet'|'dynamic'|'mac',
            ip:str|None, prefixlen:int|None (store mask as prefixlen), start:str|None, end:str|None,
            fqdn:str|None, country:list[str], family:4|6, interface:str|None, comment:str
AddrGroup:  name, members:list[str] (any address or group name), family, comment   # nesting kept; flatten on write when needed
Service:    name, entries:list[ServiceEntry], comment, builtin:bool
ServiceEntry: proto:'tcp'|'udp'|'sctp'|'icmp'|'icmp6'|'ip', src_ports:list[(lo,hi)]|None, dst_ports:list[(lo,hi)]|None,
              icmp_type:int|None, icmp_code:int|None, ip_proto:int|None
ServiceGroup: name, members:list[str], comment
Schedule:   name, kind:'always'|'onetime'|'recurring', start, end, days:list[str], times:(hh:mm,hh:mm)
Rule:       id:str|int (source id), name:str|None, enabled:bool, action:'accept'|'deny'|'reject',
            src_zones:list[str], dst_zones:list[str], src_ifaces:list[str], dst_ifaces:list[str]   # 'any' = []
            src_addrs:list[str], dst_addrs:list[str], src_negate:bool, dst_negate:bool,
            services:list[str], apps:list[str], users:list[str], groups:list[str], schedule:str|None,
            log:'none'|'session_end'|'all'|'start_end', nat_hint:'none'|'iface'|'pool'|'untouched' (Forti `nat enable`),
            ippool:str|None, comment:str, hit_count:int|None, inspection:dict (profiles by name, never converted),
            direction:'in'|'out'|'global' (ASA access-group), acl_name:str|None (ASA), inactive:bool, expiry
NatRule:    id, enabled:bool, kind:'snat_iface'|'snat_pool'|'snat_static'|'dnat'|'static_1to1'|'twice'|'nonat'|'port_forward',
            in_iface/zone, out_iface/zone (real/mapped), 
            orig_src, orig_dst, orig_service (addr/service names or literals),
            trans_src, trans_dst, trans_service  ('original'|'interface'|name|literal ip/range/port),
            pool:{start,end,type:'overload'|'one-to-one'|'fixed-port-range'}|None,
            bidirectional:bool, section:'before'|'object'|'after' (ASA), order:int, linked_rule:str|None,
            source_vendor_object: str  (e.g. Forti VIP name, ASA object name), comment
Route:      dst:'ip/prefix', gateway:str|None, iface:str|None, distance:int, priority/metric:int,
            blackhole:bool, enabled:bool, comment, family
Vpn (summary): name, kind:'s2s'|'ra', peer_ip, local_iface, ike_version, auth:'psk'|'cert', psk_present:bool (never the secret),
            phase1:{enc,hash,dh,lifetime}, phase2:{enc,hash,pfs,lifetime}, local_subnets:list, remote_subnets:list,
            route_based:bool, tunnel_iface:str|None, enabled:bool
UserSummary: name, kind:'local'|'ldap'|'radius'|'group', members:list  # report only, not converted
```

Notes on the choices:
- Store netmask as `prefixlen`; render dotted mask only in ASA/Sophos/FortiGate writers (all three want dotted masks for IPv4: Forti `subnet 10.0.0.0 255.255.255.0`, ASA `subnet 10.0.0.0 255.255.255.0`, Sophos `<Subnet>255.255.255.0</Subnet>`). Reject non-contiguous masks as "manual".
- Ports as list of `(lo,hi)` ints; a single port is `(p,p)`. Names (`www`, `smtp`) resolved to numbers at parse time via a shared table (ASA writes names optionally; keep numeric on output = safer, Aerleon uses names via PortMap).
- `src_zones`/`src_ifaces` both kept: FortiGate and ASA are interface-based, Sophos zone-based; the interface->zone map is an explicit user step (also in doc 06).
- ASA ACL rule = (acl_name, direction, interface) binding + ordered ACEs; to IR it becomes one Rule per ACE with `src_ifaces=[iface]` for `in` ACLs (ingress) or `dst_ifaces=[iface]` for `out` ACLs; `global` -> any.
- Hit counts (`(hitcnt=N)` in `show access-list`; FortiGate `diagnose firewall iprope`) are optional metadata for unused-rule reporting only.
- Do NOT put secrets (PSKs, `ENC` values) in the IR.

## 5. Writer rules per target

### 5.1 To ASA (text, CLI paste)
Emit order (dependency): `interface`/`nameif` (only if user wants; default comment-out), `object network`, `object service`, `object-group network|service|protocol|icmp-type`, `access-list`, `access-group`, `nat`, `route`.
- Prefer **object-groups** over Aerleon's cartesian expansion:
  ```
  object-group network OG-SRC
   network-object host 10.0.0.1
   network-object 10.1.0.0 255.255.0.0
   group-object OG-OTHER
  object-group service OG-SVC tcp
   port-object eq 443
   port-object range 8000 8010
  access-list OUTSIDE_IN extended permit tcp object-group OG-SRC object-group OG-DST object-group OG-SVC
  ```
  (syntax shapes CONFIRMED from Batfish test configs for group definitions; ACE usage `object-group` keyword UNVERIFIED in this session but standard.) Mixed tcp+udp+icmp in one rule needs `object-group service NAME` (untyped) using `service-object tcp destination eq 443`, or a **protocol-split** into multiple ACEs.
- ACL name = Rewire-generated per (interface, direction) e.g. `<nameif>_in`; one `access-group` per interface+direction. Ordering inside an ACL = rule order.
- Zone->interface: a FortiGate/Sophos rule from zone Z (N member interfaces) to ASA needs ACE in each member interface's ACL (N copies) OR a `global` ACL (ASA >= 9.x `access-group X global`, UNVERIFIED version) when rules are not interface specific. Note ASA ACLs are evaluated on **ingress**; the destination is matched by IP only (no dstintf), so a Forti rule `LAN->WAN` becomes an ACE in the LAN `in` ACL with destination = the original destination addresses. If the dst object is `all`, outbound-to-any shadowing risk: add warnings.
- Interface security-level: ASA default permits higher->lower without ACE and denies lower->higher; an explicit ACL on the interface replaces that implicit permit. Warn: converting only the "allow" rules from a deny-by-default platform to ASA is fine IF every interface has an ACL ending in explicit `deny ip any any log` (otherwise same-security/implicit permit differences). [general knowledge, UNVERIFIED]
- NAT: Forti `nat enable` policy -> `object network <src-subnet-obj>` + `nat (<in>,<out>) dynamic interface` (PAT) [syntax CONFIRMED Cisco doc]. Forti VIP port-forward -> `object network <real-host>` + `nat (<real_if>,<mapped_if>) static <public-ip|interface> service tcp <real> <mapped>`. Because one object can hold **one** NAT line, a host with several forwards needs one object per forward or **twice NAT** (`nat (in,out) source static <real> <mapped> service <svc_real> <svc_mapped>` - UNVERIFIED exact twice-NAT service form). ACLs reference the **real** (post-NAT) address of the inside host for ASA >= 8.3 [general knowledge, UNVERIFIED in a source read this session; verify on lab].
- Routes: `route <nameif> <net> <mask> <gw> <metric>` (metric = distance 1-255).
- Names: see section 6; remarks `access-list N remark text` max 100 chars.

### 5.2 To FortiGate (CLI paste, FortiOS 6.4-7.x)
Emit order: `config system interface`(optional), `config system zone`, `config firewall address`, `addrgrp`, `firewall service custom`, `service group`, `schedule`, `config firewall vip` (DNAT), `ippool`, `config firewall policy`, `config router static`.
- Follow Aerleon patterns: `edit "<name>"` ... `next`, `end`; `set subnet A M`; `set type iprange` + `set start-ip`/`set end-ip`; `set type fqdn` + `set fqdn`; `set tcp-portrange 80 443 8000-8010`; ICMP `set protocol ICMP` + `set icmptype 8` + `set icmpcode 0`; IP `set protocol IP` + `set protocol-number N`. Policy `set action accept|deny`, `set logtraffic all|utm|disable`, `set schedule "always"`, `set service "ALL"` default, `set srcaddr "all"`.
- Policy ids numeric, unique, in order; `set name` max 35. Policy uses `srcintf`/`dstintf` (interfaces or zones) - mapping from ASA nameif or Sophos zone is user-supplied (Sophos zone -> FortiGate zone is natural: create `config system zone` with the member interfaces).
- Negation: `set srcaddr-negate enable` / `dstaddr-negate`, `service-negate`. ASA/Sophos have no direct negation on rules except Sophos `Exclusions` sub-lists (doc 06) -> map to negate only if exactly one list.
- NAT: policy `set nat enable` (+ `set ippool enable`, `set poolname`) for SNAT; DNAT = `config firewall vip` (`set extip`, `set mappedip`, `set extintf`, `set portforward enable`, `set protocol tcp`, `set extport`, `set mappedport`) AND a policy with `dstaddr` = the VIP object. ASA mapped->real direction must be inverted (see 5.1). Fortinet VIP names share a namespace with addresses (conflict list below), so VIP and address with same name collide.
- ASA object-group nesting maps to FortiGate `addrgrp` nesting (supported); ASA service-object-group maps to `firewall service group`; an ASA service group mixing tcp+udp ports -> one custom service with both `tcp-portrange` and `udp-portrange`. A service ENTRY with **both source and destination** ports uses `dst:src` format (`443:1024-65535`).

### 5.3 To Sophos (Entities.xml tar)
See doc 06 (all element names, Position, Type values, 60-char names, flatten nested host groups, zone-based, NATRule + LinkedFirewallrule). Additional design points from this study:
- Host groups cannot nest (CONFIRMED by Sophos tool warning, doc 06) -> **flatten in IR before writing**; implement `flatten_group(name)` once in the engine and let the FortiGate/ASA writers opt out (they support nesting).
- Mixed IP/FQDN groups must be split into IPHostGroup + FQDNHostGroup; rule `Network` lists may reference both.
- Services of type `TCPorUDP` hold multiple `ServiceDetail` rows, so Forti/ASA service groups can often collapse to one Services object, but keep ServiceGroup for named reuse.

## 6. Name sanitising rules per vendor

| Vendor / object | Max length | Allowed chars | Source |
|---|---|---|---|
| FortiOS address, address group | **79** | letters, digits, space, `-`, `_` (others rejected; `< > ( ) # " '` give XSS-style error). Avoid spaces. | Batfish `Fortios_common.g4` ("1-79 characters"); Fortinet docs summary (7.4 tree shows `name (79)`; 6.0 handbook said 64) https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/651640 ; rules https://community.fortinet.com/fortigate-3/technical-tip-naming-rules-and-character-restrictions-98552 |
| FortiOS service, service group | **79** (service); group 79 (UNVERIFIED) | same | Batfish grammar "Up to 79 characters" |
| FortiOS firewall **policy name** | **35** | same | Batfish `Fortios_policy.g4` ("1-35") |
| FortiOS zone | 35 | same | Batfish grammar |
| FortiOS physical/VLAN interface | 15 (VLAN name 15); alias 25 | | Batfish; Fortinet article |
| FortiOS schedule | 32 | | Fortinet article |
| FortiOS policy comments | 63 (article) vs 1023 (Aerleon constant) -> use 63 | | conflict; use lower |
| FortiOS VDOM | 13 | | Fortinet article |
| FortiOS shared namespaces (dup NOT allowed) | address vs addrgrp; address/addrgrp vs VIP; service vs service group; VLAN vs interface; zone vs VLAN/VDOM | | Fortinet article |
| ASA network/service object, object-group | **64** | letters, digits, `_ - .` (network objects docs also list `,` and `/`; safest: `[A-Za-z0-9_.-]`) ; objects and groups share ONE namespace | Cisco 8.3/command-ref summary https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/o.pdf ; one old report of a 32-char limit (CSCuq80881, UNVERIFIED) -> safest 32? Recommend **<= 32 chars** if target version unknown, else 64 |
| ASA access-list name | no limit found | no spaces; `[A-Za-z0-9_.-]` | UNVERIFIED |
| ASA ACL remark | 100 (Aerleon truncates at 100) | no leading/trailing spaces; avoid quotes | CONFIRMED in code |
| ASA nameif | 48 (UNVERIFIED) | no spaces | UNVERIFIED |
| Sophos IPHost/FQDN/Services/rules/NAT | **60** | no commas, cannot start with `#`, `(`, `,`; XML-escape `& < > "` | doc 06 CONFIRMED API doc |
| Sophos some UTM-derived groups | tool truncates at 30 | | doc 06 |

Sanitiser algorithm (shared): (1) NFKD-normalise, replace each char outside the target set with `_`; (2) collapse repeats; (3) strip leading/trailing `_`/`-`; (4) truncate to max but keep a numeric suffix for uniqueness: on collision append `_2`, `_3` while re-truncating the stem; (5) **always** keep a rename map `old -> new` and emit it in the report; (6) apply the rename map to every reference (rules, groups, NAT) in one pass; (7) check cross-namespace collisions (Forti address vs VIP vs group; ASA objects vs object-groups); (8) never rename built-ins (`all`, `ALL`, `any`, `Any`, `HTTP`, `HTTPS`, `ping`).

## 7. Pitfalls documented / evident in these projects

1. **ACE explosion (ASA).** Aerleon/Capirca expand src x dst x sport x dport x proto x icmp as nested loops (CONFIRMED in `ciscoasa.py` `__str__`). A rule with 20 sources, 20 dests, 10 service entries = 4,000 ACEs. Use object-groups on ASA (section 5.1), and still report the *count* of ACEs/rules created vs source. ASA TCAM/rule-limit exceeded and ACL compile time rise with expansion (UNVERIFIED numbers).
2. **Order is semantic.** FortiGate, ASA ACLs and Sophos are first-match top-down. Preserve order; ASA NAT has fixed three sections (twice-before, object, twice-after) and static-before-dynamic inside object NAT (CONFIRMED in Batfish `AsaNat.compareTo`), so NAT order from other vendors cannot be reproduced exactly: emit in the section that preserves precedence, and flag when a later rule must precede an earlier one.
3. **Shadowing / dead rules.** Converting between interface-based (Forti/ASA) and zone-based (Sophos) merges multiple interfaces per zone: a rule that was specific to one interface becomes broader. Run a post-conversion shadow check (rule A shadows B if A's src/dst/service sets are supersets of B's and A precedes B) and report. Do NOT silently reorder.
4. **Implicit rules differ.** FortiGate: implicit deny; ASA: security-level implicit permit high->low; Sophos: implicit drop with default LAN->WAN rule usually present. Emit an explicit final deny (opt-in) and warn.
5. **NAT semantics differ.** ASA >= 8.3 ACLs match **real** (pre-NAT) addresses; FortiGate policy matches the **VIP object** (pre-DNAT public address); Sophos FirewallRule matches original/pre-NAT (doc 06, partially UNVERIFIED). Port-forward conversion must rewrite the destination in the policy accordingly. Even Batfish does not model PAT/interface NAT for ASA; fwmig and Expedition skip NAT. Treat NAT as best-effort + always list NAT in the report with "verify".
6. **One NAT per object (ASA).** Object NAT allows one `nat` line per `object network`; a host with two forwards or dynamic+static needs separate objects or twice NAT.
7. **Nested groups.** FortiGate/ASA allow nesting; Sophos host groups do not -> flatten (cycle-safe, with cycle detection; ASA allows `group-object` of undefined groups - Batfish test configs include references to undefined groups, so tolerate dangling references and report them).
8. **Dangling and undefined references** are common in real configs (Batfish test names `UNDEFINED_GROUP`, `onfake1`). Parser must not crash; record as finding.
9. **Predefined/built-in services** differ per vendor; fwmig leaves unconvertible predefined services (`junos-who`) as-is with an error note. Keep an editable mapping table built-in<->built-in (HTTP, HTTPS, DNS, PING/ICMP echo, SSH, SMTP...) and generate a custom service when no mapping exists.
10. **ICMP**: Forti `icmptype/icmpcode`, ASA `icmp echo` / `object service ... service icmp echo` names, Sophos type-name strings. Keep numeric in IR; map names per vendor (ASA names list needed: echo=8, echo-reply=0, unreachable=3, time-exceeded=11...).
11. **Protocol/port name tables**: ASA lets `eq www|smtp|domain`; resolve to numbers on parse (Aerleon keeps a PortMap).
12. **FQDN/wildcard/geo/dynamic** addresses: ASA has `fqdn` (needs DNS config), no geo (needs ASA 9.x geolocation objects, UNVERIFIED), no wildcard FQDN; Sophos FQDNHost + CountryGroup; Forti has all. Map what exists, report rest.
13. **IPv6** gets separate object types on Forti (`address6`, `policy6`), separate ACL types on ASA historically; Sophos has IPFamily field. Keep `family` in IR and split on write.
14. **Secrets**: `ENC` strings (FortiGate) and `$sha512$`/type-8/9 hashes (ASA) cannot be converted; PSKs left blank with placeholder and listed.
15. **Comment/remark length and quotes**: strip or escape `"`; ASA remark 100; Forti comments 63 (policy), Sophos Description (not limited in docs read).
16. **Duplicate names across kinds** (Forti VIP vs address). Check after rename.
17. **Single VDOM/context.** Config Studio, fwmig and Expedition all handle single VDOM/context; ASA multi-context and FortiGate multi-VDOM must be split per context/VDOM by the parser (report if >1).
18. **Do not run vendor commands to normalise**; parse only. All three projects emit snippets/warnings and tell users to validate before use (DirectFire, gateshift). Mirror that: every output file starts with a header comment/`remark` "generated by Rewire - review before use" (ASA/Forti CLI) or an XML comment (Entities.xml) - UNVERIFIED that Sophos importer tolerates a leading comment; put the notice in the report instead for Sophos.

## 8. Recommended pipeline (summary)

`parse(vendor_text) -> IR` ; `normalise(IR)` (resolve port/protocol names, expand `all`/`any`, dangling refs, explode zones) ; `map(IR, user_map)` (interface<->zone, port<->port renames, built-in service map) ; `sanitise(IR, target)` (names, section 6) ; `lower(IR, target)` (flatten groups if Sophos, split ICMP/TCP/UDP for ASA object-group service typing, NAT rewrite) ; `emit(target)` ; `report(findings)`. One parser per vendor (fgt, asa, sfos Entities.xml via ElementTree), one writer per vendor, **N+N instead of NxN**. Keep FortiGate->FortiGate working via the same IR + `vendor_extra` pass-through.

## 9. Sources

- Aerleon: https://github.com/aerleon/aerleon (files `aerleon/lib/ciscoasa.py`, `fortigate.py`) - read.
- Batfish: https://github.com/batfish/batfish (`projects/batfish/src/main/java/org/batfish/representation/{fortios,cisco_asa}`, `src/main/antlr4/org/batfish/grammar/fortios/*.g4`, test configs `src/test/resources/org/batfish/grammar/cisco_asa/testconfigs/asa-nat-*`, `asa-nested-*`, `asa-filters`) - read.
- DirectFire Converter https://github.com/glennake/DirectFire_Converter ; fwmig https://fwmig.readthedocs.io ; gateshift https://github.com/gateshift/gateshift ; Expedition vendor matrix https://live.paloaltonetworks.com/t5/expedition-articles/expedition-supported-3rd-party-vendor-matrix/m-p/336922 ; EOL notice https://pan.dev/expedition/docs/ - pages / summaries.
- Fortinet naming rules https://community.fortinet.com/fortigate-3/technical-tip-naming-rules-and-character-restrictions-98552 ; FortiOS text strings https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/651640 (only search summary read; body not retrieved).
- Cisco ASA objects (8.3 guide, command ref): https://www3-realm.cisco.com/en/US/docs/security/asa/asa83/configuration/guide/objects.html (fetch timed out; limits from search summary) ; NAT port-forward/PAT examples https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/118996-config-asa-00.html (read) ; twice NAT https://cisco.com/en/US/docs/security/asa/asa84/configuration/guide/nat_rules.html (index page only).
- Sophos: doc 06 in this folder.

## 10. Honest gaps

- ASA ACE `object-group` usage syntax, `access-group global`, twice-NAT service form, ASA nameif/ACL-name limits: not read in an official page this session; test on a lab ASA / ASA 9.x CLI book before trusting.
- Expedition's internal format and Capirca `policy.py` details not read.
- Exact FortiOS policy-comment limit conflicts between sources (63 vs 1023).
