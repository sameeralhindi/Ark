# 09 - Cross-vendor concept mapping: FortiGate (FGT) <-> Sophos SFOS <-> Cisco ASA

Tags: [CONFIRMED] = read in a source this session; [UNVERIFIED] = general knowledge or a search summary, not read on the page; [DESIGN] = my recommendation. Read 06-sophos-target.md for the Entities.xml element detail; this note only adds what is new or cross-vendor.

## 0. What the commercial tools actually do (and what is NOT public)

### 0.1 FortiConverter, Cisco ASA -> FortiGate  (docs.fortinet.com/document/forticonverter/7.0.3/online-help/814834, .../7.0.1/online-help/934353, .../6.0.3/online-help/115689)
- Source interface of an ACL line = the interface the ACL is bound to by `access-group ... in interface X`. "Because Cisco devices apply access-lists to source interfaces, FortiConverter can determine the source interfaces for output policies, but not the destination interfaces." [CONFIRMED, 6.0.1 help via search]
- Destination interface = optional "Route File" start option, "used to determine destination interfaces". Format: Linux `netstat -rn` style table with header `Destination Gateway Genmask Flags Metric Ref Use Iface`; "Destination" and "Gateway" must be in line 1 or the file is not parsed. If "Automatically generate policy interfaces" is ticked the route file is required. [CONFIRMED via search of Fortinet tech tip + 7.0.2 help; pages not read in full] So FortiConverter itself does NOT derive dstintf from the config alone; it needs routes supplied. Our tool should derive them from the ASA config's own `route` lines + connected subnets (better than FortiConverter) and let the user override.
- Security levels: no automatic mapping to FortiGate zones. One start option: "Add default 'accept all' rules from high to low security level interfaces" - "Cisco allows high-to-low security traffic by default. This creates matching rules when no access list exists." [CONFIRMED, 7.0.3 Cisco start options]. Fortinet forum advice: group same-level interfaces into zones (forum opinion). [CONFIRMED thread 209504]
- FortiConverter produced "one policy per ACL (line) and did not create the reverse policy" [CONFIRMED forum]. It expands nothing it does not need to: ASDM/CSM auto-created object groups are optionally expanded ("Suppress auto grouped items"), CSM-expanded multi-object ACLs are optionally recombined ("Combine expanded multi-object policies"). [CONFIRMED]
- Other options worth copying as report/UX switches [CONFIRMED]: discard unreferenced objects; policy index start 1 vs 10000; collect unreferenced access lists (ACLs used e.g. by auth servers, not bound with access-group); send-deny-packet when `service resetoutside`; "NGFW policy-based mode".
- Interface access: ASA has no `allowaccess`; FortiConverter enables all services on interfaces (we should NOT; default to none and report) [CONFIRMED statement, my advice differs - DESIGN].
- "_conflict" suffix on services that clash with service-group names (FortiGate shares one namespace for service and group) [CONFIRMED].
- Unsupported [CONFIRMED]: wildcard netmasks in ACLs and object-groups; "Double NAT, Identity NAT, and NAT Exemption"; static NATs with identical source and mapped IP are skipped (to reduce NAT policy count). FTD: only LINA (L4) converted, not Snort rules.
- NAT behaviour [CONFIRMED from the 6.0.3 "NAT merge examples" page; examples apply to ASA <= 8.2 source syntax only]:
  - `static (in,out) MAPPED REAL` -> VIP `extip=MAPPED mappedip=REAL extintf=<mapped-if> nat-source-vip enable`. If the ACL line's SOURCE equals the real host -> policy src=real, `nat enable` (VIP gives the source address). If the ACL's DESTINATION equals the mapped IP -> policy dstaddr = the VIP object, no nat.
  - `global (out) N IP` + `nat (in) N NET` -> IP pool `type one-to-one startip=endip=IP`; policy with `nat enable`, `ippool enable`, `poolname`.
  - `global (out) N interface` -> no pool; policy `nat enable` (egress interface address).
  - Policy NAT (`nat (in) N access-list X`) -> the global address becomes an ippool and the policy src/dst come from the ACL.
  - Options: "Enable central NAT merge" (central-snat-map instead of per-policy NAT), "Convert Static NATs into VIP/Central NAT pairs" (central SNAT + unidirectional VIP; else bidirectional VIP), "Ignore firewall policies with all/any addresses when processing NAT rules", NAT Merge Depth, merge matching method (by object name vs by content overlap), per-NAT-type selector (Dynamic, Static, Dynamic ACL, Static ACL, Object Dynamic, Object Static, Twice Dynamic, Twice Static).
  - Warning from the doc: if an ASA destination NAT becomes only a VIP in FGT, traffic may accidentally hit a central-NAT rule and get its source translated, because Cisco keeps SNAT+DNAT in one ordered list while FGT has VIP and central NAT as separate modules. [CONFIRMED]
- ASA 8.3+ (object NAT/twice NAT) and FTD are "supported" for NAT conversion per the 7.0.1 page, but I found no worked example of 8.3+ syntax; assume same output shapes (VIP / ippool / central SNAT). [UNVERIFIED]
- Global ACL: no documented option. [UNVERIFIED - the Start-options page has none]

### 0.2 Sophos Config Studio / "Fortinet to Sophos Firewall Migration Assistant"
- Closed web tool; no public source. Sources: Fortinet 6.x/7.x single-VDOM backups; target XGS/software/virtual SFOS 21.0+. Converts: interfaces, address objects (hosts), service objects, static routes, firewall rules. NOT migrated: users, groups, auth, VPN, dynamic routing, admin settings, Wi-Fi, app rules, syslog, alerts, certificates, passwords; IPv6 not supported. NAT rules are listed only for the SonicWall path, not the Fortinet one. [CONFIRMED https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant]
- Interfaces mapped to zones by role; "Firewall rules are zone-based in Sophos Firewall instead of the interface-based rules in FortiGate"; Port Mapping Wizard; status Supported/Partial/Manual/Not supported; Bulk update of rules. [CONFIRMED https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html]. The page has NO Cisco ASA section and no object-level mapping rules.
- The GitHub repo `sophos/Sophos-Migration-Utility-CLI` is Sophos UTM -> SFOS only (web search confirms). It contains NO FortiGate or ASA mapping code. [CONFIRMED by search; 06 already read the templates]. So the Forti/ASA -> Sophos rules in sections 1-8 below are original design, not copied from Sophos.
- Public GitHub search found no FortiGate->Entities.xml or ASA->Entities.xml converter. Cisco-side open source seen: `girafskind/ASA-FTD-parser` (ASA -> FDM, not relevant).

### 0.3 Cisco Secure Firewall Migration Tool (FMT), FortiGate -> FTD  (docs: cisco.com/c/en/us/td/docs/security/firepower/migration-tool/fortinet2ftd-with-fp-migration-tool/...)
Read: the "about" page (supported list). The workflow page is a table of contents only; the PDF could not be extracted by my fetcher, so the exact zone/ACP-rule mapping rules are [UNVERIFIED].
- Fully migrated [CONFIRMED]: network objects/groups (not wildcard FQDN, wildcard mask, dynamic objects); service objects/groups (nested groups expanded); URL and FQDN objects; central SNAT, access rules, NAT rules; physical, subinterfaces (ID = VLAN ID), aggregate interfaces; each VDOM as a separate FTD; time-based objects used by rules; IPv6.
- Partial: address groups with unsupported members; service groups mixing TCP/UDP and SCTP (SCTP dropped).
- Not migrated [CONFIRMED]: user/device/Internet-Service-ID rules; tunneling-protocol rules; services with unsupported ICMP type/code; NAT using block allocation, SCTP, host 0.0.0.0 or FQDN as src/dst; wildcard FQDN/wildcard IP/exclusion groups; consolidated v4/v6 policies; virtual-wire/redundant/tunnel/vdom-link/SD-WAN interfaces and zones; hardware/software-switch members (migrate as one L3 interface); static ECMP; system config; transparent VDOMs. A single policy on 50+ interfaces must be done manually.
- Behaviour: unsupported ACL rules arrive as DISABLED rules (not dropped); objects map 1:1; optional optimisation removes redundant/shadowed rules and unreferenced objects; deny rules log at connection start, permit rules log at end. Workflow stage "map interfaces, security zones and interface groups" (auto-zone mapping exists for the ASA path). [CONFIRMED via release notes search summary]
- Takeaways to copy: carry unsupported-but-translatable rules over as DISABLED with a note instead of dropping; expand nested groups when the target cannot nest; keep a report with supported/partial/manual/unsupported.

### 0.4 Not found / gaps
- No public algorithm for FortiConverter destination-interface derivation beyond the route file; no public Config Studio rule documentation; Cisco FMT Fortinet workflow page body not read.

## 1. Structural model (the middle model must hold this)

| Concept | FortiGate | Sophos SFOS | Cisco ASA |
|---|---|---|---|
| Logical name used by policy | interface name (`port1`, `wan1`, VLAN `vlan100`) or `system zone` name | zone (LAN/WAN/DMZ/VPN/Wi-Fi + custom). An interface belongs to exactly ONE zone [06] | `nameif` (e.g. `inside`) on a physical/sub/port-channel/BVI interface [CONFIRMED sample] |
| Trust ranking | none (roles lan/wan/dmz only labels) | none (zone types LAN/DMZ/WAN/VPN/LOCAL/Wi-Fi) | `security-level 0..100`: higher->lower allowed implicitly; lower->higher needs ACL; same-level blocked unless `same-security-traffic permit inter-interface` (or `intra-interface`) [CONFIRMED access-rules page] |
| Policy direction | srcintf + dstintf (lists, `any`) | SourceZones + DestinationZones (lists; Any; LOCAL as destination) | ACL bound to ONE interface inbound (or outbound, or `global`) [CONFIRMED]; destination interface implicit (routing) |
| Stateful return | yes | yes | yes |
| Evaluation | top-down, first match, implicit deny | top-down, first match, implicit deny | interface ACL(s) first, then global ACL, then implicit deny; first match [CONFIRMED] |
| IP family | per policy (policy vs policy6) | `IPFamily` per rule | `any4`/`any6`, `icmp`/`icmp6`, `host`/IPv6 prefix in same ACL |
| Name rules | 79 chars, spaces ok | 60 (Services: 50 [CONFIRMED API doc]), no commas, no leading `#` `(` `,` | objects/groups share ONE namespace, max 64, case-sensitive [CONFIRMED] |

### 1.1 Interface / zone mapping rules (all directions)
| From -> To | Rule |
|---|---|
| ASA nameif -> FGT | FGT interface name = user-chosen port (port mapping step; same as Config Studio's wizard). Keep nameif as FGT `alias` and as the description. Security-level to role: 0 -> `wan`, 100 -> `lan`, 1..99 -> `dmz` [DESIGN, only a default]. Policy srcintf/dstintf use the mapped port name. Optional: group same-level interfaces into a FGT zone (forum advice) - OFF by default because a zone merges policies. |
| ASA nameif -> Sophos | Port mapping like Config Studio. Zone default by level: 0 -> WAN, 100 -> LAN, other -> DMZ [DESIGN]; user can override per interface. Rules then use zones; several ASA interfaces in one zone make some ASA rules intrazone (see 3.3). |
| FGT interface -> Sophos | zone by `role` (wan->WAN, lan->LAN, dmz->DMZ, undefined->LAN user prompt) as Config Studio does [CONFIRMED]. FGT `system zone` with N interfaces -> Sophos zone = one zone object holding those ports; FGT interface in no zone -> own custom zone or the default for its role. |
| FGT zone/interface -> ASA | ASA has no zones for policy. Expand a FGT zone into its member interfaces (ACL ACE replicated per member, 3.4). Role -> security-level: wan 0, dmz 50, lan 100 [DESIGN]. Two interfaces with equal level -> emit `same-security-traffic permit inter-interface` ONLY if some policy needs it; report it. |
| Sophos zone -> ASA/FGT | zone -> its member interfaces (from `Interface`/`VLAN` `NetworkZone`/`Zone`). Sophos zone `Any` -> all interfaces; `LOCAL` destination -> traffic to the box itself (see 4.4). |
| VLAN | ASA: `interface Gi0/1.100` + `vlan 100` + `nameif`; FGT: `interface` type vlan, `vlanid`, `interface`; Sophos: `VLAN` element, parent `Interface`. Subinterface ID = VLAN ID is how FMT does it too [CONFIRMED]. |
| Secondary IP | FGT `secondary-ip`, Sophos `Alias`; ASA secondary IPs are not supported on routed interfaces -> manual [UNVERIFIED]. |
| Not portable | ASA failover/HA, contexts (FortiConverter has an option to convert multiple contexts [CONFIRMED], FMT does one VDOM per device), BVI/bridge-groups (transparent mode: unsupported in FMT [CONFIRMED]; report), port-channels (map as aggregate), redundant, virtual-wire, SD-WAN. |

## 2. Security policy mapping

### 2.1 Field table

| Middle-model field | FortiGate `firewall policy` | Sophos `FirewallRule/NetworkPolicy` (or UserPolicy) | Cisco ASA ACE |
|---|---|---|---|
| id/name | `edit <id>`, `set name` | `Name` (unique, max 60, no commas) -> use `<name or "policy">-<id>` | ACL name + position; remark via `access-list N remark text` [UNVERIFIED keyword] |
| enabled | `status enable/disable` | `Status Enable/Disable` | line has trailing `inactive` when disabled [CONFIRMED] |
| src interface(s) | `srcintf` (list, `any`) | `SourceZones/Zone` (list, `Any`) | the interface the ACL is bound to (`access-group A in interface X`); only one |
| dst interface(s) | `dstintf` (list, `any`) | `DestinationZones/Zone` (list, `Any`, `LOCAL`) | none: derived from routing at runtime |
| src addr | `srcaddr` list (addr/addrgrp, `all`) | `SourceNetworks/Network` list (`Any`) | one src field: `any`/`any4`/`any6`, `host IP`, `IP MASK`, `object N`, `object-group G`, `interface NAME` [CONFIRMED] |
| dst addr | `dstaddr` list (may be a VIP name) | `DestinationNetworks/Network` list | one dst field, same forms |
| service | `service` list (names, `ALL`) | `Services/Service` list (`Any`) | protocol position: `ip`, `tcp`, `udp`, `icmp`, `object SVC`, `object-group SVCGRP`, plus port operators `eq lt gt neq range` [CONFIRMED] |
| action | `accept` / `deny` (`ipsec` for tunnel policies) | `Accept` / `Reject` / `Drop` (default Drop) [CONFIRMED] | `permit` / `deny` |
| log | `logtraffic all/utm/disable` | `LogTraffic Enable/Disable` (default Disable) | `log [level] [interval N]` / `log disable` (syslog 106100); none = default 106023 deny logging [CONFIRMED] |
| schedule | `schedule` name (`always`) | `Schedule` name (sample "All The Time") [CONFIRMED sample; treat default name as UNVERIFIED] | `time-range NAME` (object defined separately) [CONFIRMED keyword] |
| users/groups | `users`, `groups` | `PolicyType=User`, `MatchIdentity Enable`, `Identity/Member` [CONFIRMED] | `user DOMAIN\u`, `user-group`, `object-group-user` in ACE [CONFIRMED]; needs Identity Firewall |
| NAT | `nat enable`, `ippool`, `poolname` OR central-snat-map / VIP | separate `NATRule` (+`LinkedFirewallrule`) | separate NAT statements (object/twice NAT), never in the ACL |
| UTM profiles | `utm-status`, `av-profile`, `webfilter-profile`, ... | WebFilter/ApplicationControl/IntrusionPrevention/ScanVirus... [CONFIRMED element names] | ASA has no UTM; ASA with FirePOWER module is out of scope |
| comment | `comments` | `Description` (max 255?) | `remark` |
| exclusions/negate | `srcaddr-negate`, `dstaddr-negate`, `service-negate` | `Exclusions` container (sources/dests/services) [CONFIRMED] | none (use ordered deny ACE before permit) |
| position | list order | `Position` (Top/Bottom/After/Before) + `Section` (Central_TOP, Local, Central_Bottom) [CONFIRMED]. Use Position Bottom per rule in order | ACE order inside each ACL |
| deny logging/disable | ... | ... | implicit deny at the end of every ACL [CONFIRMED] |

### 2.2 FortiGate/Sophos -> ASA ACE generation
1. For each policy in order, for each `srcintf` S (expand zones to member interfaces; `any` -> every nameif, see below): append ONE ACE to ACL `acl_<nameif S>_in`:
   `access-list <ACL> extended <permit|deny> <PROTO-OR-OBJGROUP> <SRC> [port] <DST> [port] [log [level]] [time-range X] [inactive]`.
2. Do not emit one ACE per (src x dst x service) when avoidable: create `object-group network` per src list and dst list, one `object-group service` for the service list (ASA `service-object` accepts tcp/udp/icmp/protocol members and nested `group-object`, so mixed services fit in one group) and reference it in the protocol slot: `permit object-group SVCGRP object-group SRCGRP object-group DSTGRP`. [CONFIRMED syntax: object-group SVC_GRP allowed as protocol; service-object forms from access-objects page.] A single member list is emitted inline.
3. Cross product only where grouping is impossible: FGT policy mixing `service ALL` with others (-> `ip`), or a service group containing ICMP + TCP when the user disables object-group-service output (then one ACE per protocol).
4. dstintf is DROPPED (ASA has none). Emit a report note if the dst addresses route out a different interface than the FGT policy's dstintf (use the ASA route table derived from FGT `router static` + connected nets).
5. Policy with `srcintf any`: replicate the ACE into every interface ACL at that position (keeps ordering exactly). Optional switch: put it in `access-group <ACL> global` instead (global ACL is evaluated only after ALL interface ACLs and only inbound [CONFIRMED]), which changes semantics if earlier interface ACEs would have matched; report it.
6. Interface ACL replaces the implicit high->low allow (the ACL's own implicit deny wins). So for every interface that gets an ACL we must append explicit permits for traffic that FGT allowed anyway. Because a FGT config is explicit (default deny) this is already true; no extra work. For Sophos/FGT policies the other direction (ASA lower->higher) is covered by the same explicit permits.
7. Per-interface ACL binding line: `access-group <ACL> in interface <nameif>`.
8. VIP in `dstaddr`: replace by the VIP's REAL (mapped) host in the ACE (ASA 8.3+ ACLs match the real, untranslated address on inbound traffic - see the Cisco example where `outside_acl` permits `object webserver` = 192.168.1.100 while the public address is `webserver-external-ip` [CONFIRMED sample, ASA 9.1]); generate the matching `nat (real,mapped) static` (section 5).
9. Deny-all/implicit: FGT final implicit deny -> nothing; ASA ACL implicit deny matches.
10. `schedule`: define `time-range NAME` (+ `periodic`/`absolute` lines [UNVERIFIED keywords]); `always` -> no clause.
11. FGT UTM profiles / users / app control: report only (unsupported), except users -> `user` clause if Identity Firewall chosen.

### 2.3 ASA -> FortiGate / Sophos policy generation
- One policy/rule per ACE (preserving group references as FGT addrgrp / Sophos IPHostGroup). Do not explode groups. Object-groups used in services become FGT service group / Sophos ServiceGroup. If an ACE's protocol is `ip` -> service `ALL` (FGT) / `Any` (Sophos). If the service is an `object-group service` mixing tcp/udp/icmp -> build FGT `service group` (members custom services) / Sophos `ServiceGroup`.
- Remarks (`access-list N remark`) attach to the next ACE as comment/description [DESIGN].
- ACE `inactive` -> FGT `status disable` / Sophos `Status Disable`. ACE `time-range` -> schedule object. `log` -> logtraffic all / LogTraffic Enable; `log disable` -> disable.
- `deny` -> FGT `deny` / Sophos `Drop` (ASA deny is a silent drop; use `Reject` only if the config has `service resetoutside` [CONFIRMED FortiConverter handles it via send-deny-packet]).
- Policy name `<ACL>-<line>`; keep original ACL line text as comment (FortiConverter has this option [CONFIRMED]).
- Ordering: process ACLs per interface; policies from different ACLs do not interact on ASA except through global ACL ordering, so any interleave is valid as long as each ACL's own order is preserved AND policies with different srcintf are not shadowed on the target: on FGT/Sophos a broad `srcintf any` policy would shadow; we never emit `any` as srcintf (except global ACL) so shadowing across interfaces is impossible. Preserve ACE order within one ACL.
- Global ACL (`access-group G global`) -> policies with `srcintf any` / SourceZones Any, placed AFTER all per-interface policies [CONFIRMED order]. Plus caution (UNVERIFIED): the global ACL applies to interfaces that also have an interface ACL only for traffic not matched there.
- Implicit security-level permit: for each interface pair (A high, B low) where A has NO inbound ACL, emit `accept all` A->B (FortiConverter option) as the LAST per-interface block, switchable, default ON with a report line because it widens the target if the user does not expect it. An interface that has an ACL gets none (ACL implicit deny replaces the implicit permit). [CONFIRMED semantics from access-rules page + FortiConverter option]. Same-level pairs: only if `same-security-traffic permit inter-interface` is present in the config (parse it) - then also emit accepts for equal-level pairs with no ACL; `permit intra-interface` -> allow srcintf==dstintf (hairpin) rules [CONFIRMED command names].
- ACE with `any` as source and destination `any` + service ip: translate literally (accept all) and flag as "risky".
- ASA outbound ACL (`access-group X out interface Y`): dstintf = Y, srcintf from routing of the source network (see 3). Uncommon; handle after inbound. [DESIGN]

## 3. Algorithm: derive srcintf/dstintf for each ASA ACE (ASA -> zone/interface based target)

### 3.1 Inputs parsed from the ASA config
- `interface ... / nameif N / security-level L / ip address A M [standby S]` -> connected route A/M via N [CONFIRMED sample]. (`ip address dhcp` / `pppoe`: no connected net known -> flag, route lookup cannot use it.)
- `route N NET MASK GW [metric] [tunneled|track X]` -> static route out N. Sample: `route outside 0.0.0.0 0.0.0.0 198.51.100.1 1` [CONFIRMED]. `tunneled` default route is for VPN traffic only -> exclude from lookup.
- `access-group ACL in interface N` | `out interface N` | `global`.
- Objects: `object network` (host/subnet/range/fqdn), `object-group network` (network-object host/IP-mask/object, group-object nested) [CONFIRMED syntax], resolved recursively to a list of (prefix or range).
- NAT: static/dynamic maps, to translate mapped addresses back to real (for ASA <= 8.2 ACLs written with mapped addresses, and for any ACL on the outside that uses the real address after un-NAT it is already real).
- Optional user-supplied route file (netstat format, same as FortiConverter) overrides/adds routes.

### 3.2 Algorithm
```
build RT = connected routes + static routes (ignore tunneled), each (prefix, len, nameif, metric)
function lookup(net):          # net = IPv4 prefix or range
    if range: split into minimal CIDRs and lookup each
    candidates = routes whose prefix contains net            # longest prefix wins
    if none: candidates = routes that OVERLAP net           # e.g. dst 10.0.0.0/8 when only 10.1.0.0/24 exists
    pick max prefix len; on tie lowest metric; on tie keep ALL (ECMP) as dst interface set
    return set of nameif (or {UNROUTED})

for ACL a bound 'in' on interface S:
  for each ACE e in a:
    srcintf = {S}
    D = resolve(e.dst) -> list of prefixes (any/any4 -> [0.0.0.0/0], fqdn -> UNKNOWN, interface X -> that interface's IP/32 => dst 'LOCAL'/self)
    if e.dst is 'interface X' or host equal to one of own interface IPs: dstintf = {self}  # FGT: no dstintf; use policy to local-in (flag manual); Sophos: DestinationZones LOCAL
    elif D == [0.0.0.0/0]:
        mode A (default): dstintf = ALL nameifs except S   # FGT 'any' also OK; Sophos Zone Any
                         (if the ASA only has one default route and the user chose 'precise': {default route nameif})
        mode B: dstintf = {nameif of default route}
    else:
        dstintf = union(lookup(p) for p in D)
        if UNROUTED in set: put the ACE in report 'destination not routable'; fall back to mode A
    if e.src is not any and dstintf contains a nameif whose connected net contains e.src entirely (src and dst on same net)  -> report
    if S in dstintf: allowed only if 'same-security-traffic permit intra-interface' OR it is U-turn VPN; else drop S from dstintf
    drop dstintf members M where level(S) <= level(M) is false AND ACL does not explicitly cover it? -> NO (the ACL decides, the level rule is only for implicit permits)
    emit policy with srcintf, dstintf
```
Refinements:
1. Pre-8.3 ASA (`static (in,out)`): the ACL on the OUTSIDE interface names the MAPPED (public) address; the real address lives on the inside. Step: for each ACE destination, if it falls in a static NAT's mapped range, replace by the real address BEFORE the route lookup and use the real address in the output policy (and keep VIP/mapped relationship in NAT output). For 8.3+ ACLs always carry real addresses [CONFIRMED sample]. Detect via `ASA Version`.
2. FQDN objects (`object network X / fqdn [v4|v6] name` [CONFIRMED]): destination unknown -> dstintf = default-route nameif (or all), report.
3. `any` as destination inside an ACL bound on the OUTSIDE interface (inbound from internet): dstintf = all non-outside interfaces (mode A) - this is "internet to anything"; strongly flag. On an inside ACL the same `any` means the internet -> default-route interface; splitting by mode B is the realistic meaning; recommendation: default mode B for `any` dst when the ACL interface has a HIGHER level than the default-route interface, mode A otherwise [DESIGN].
4. Multi-valued dstintf from one ACE: a single policy with several dstintf/DestinationZones is valid on both targets, so keep one policy. The user toggle "split per destination interface" gives one policy each (FortiConverter-like precision, more rules).
5. VPN: ACEs bound to the outside interface that match crypto-map ACL traffic (vpn-filter / `sysopt connection permit-vpn`): ASA `sysopt connection permit-vpn` bypasses interface ACLs for decrypted traffic [UNVERIFIED]; generate separate tunnel-interface policies from the crypto-map ACL (src = local nets, dst = remote nets) [DESIGN].
6. Interfaces with no nameif (shutdown) are skipped; ACLs bound to a missing interface go to report.
7. Zone targets (Sophos): after computing nameif sets map each nameif to its zone and dedupe; if srcZone == dstZone set the rule is intrazone (Sophos allows LAN->LAN rules [UNVERIFIED but 06 states it]; FGT policies with same srcintf/dstintf need `intrazone allow`? not for interface-to-interface same port: allowed if srcintf==dstintf).
8. Output ordering across interfaces: emit ACLs in order of descending security level of the bound interface? Not required (disjoint srcintf), keep config order.

### 3.3 Worked check (from the Cisco 9.1 sample [CONFIRMED])
- `outside_acl` (outside, level 0): `permit tcp any object webserver eq www`; webserver = 192.168.1.100 -> connected net of dmz (192.168.1.1/24) -> srcintf outside, dstintf dmz, dst = 192.168.1.100 (real), service tcp/80. NAT static `webserver -> webserver-external-ip tcp www www` -> VIP/NATRule built from it.
- `dmz_acl` (dmz, 50): `permit udp any object dns-server eq domain` -> dst 192.168.0.53 in inside connected -> dmz->inside; `deny ip any object inside-subnet`; `permit ip any any` -> dst any -> mode B -> default route interface outside -> dmz->outside, accept all. Inside interface has NO ACL: high->low implicit permit inside->dmz, inside->outside (level 100 > 50 > 0) -> two generated accept-all rules (option).

## 4. NAT mapping

### 4.1 ASA NAT forms (9.x) [CONFIRMED syntax from the NAT reference page]
```
object network NAME ; host|subnet|range|fqdn
  nat (REAL,MAPPED) static MAPPED_ADDR [service tcp|udp REALPORT MAPPEDPORT] [dns] [net-to-net]
  nat (REAL,MAPPED) dynamic {MAPPED_ADDR|MAPPED_OBJ|interface [ipv6]|pat-pool POOL} [dns]
nat (REAL,MAPPED) [line] source {static|dynamic} REAL_SRC MAPPED_SRC [destination static REAL_DST MAPPED_DST [service REAL_SVC MAPPED_SVC]] [dns] [route-lookup] [no-proxy-arp] [unidirectional] [inactive] [after-auto]
```
`no-proxy-arp`, `unidirectional`, `inactive`, `after-auto` exist but were not documented on the page I read (the sample in the Cisco VPN article uses `no-proxy-arp route-lookup`) [UNVERIFIED keyword semantics]. In `nat (A,B)` A = real interface, B = mapped; FQDN objects cannot be NATed [CONFIRMED]. ASA applies NAT in three sections: twice NAT (before auto), object NAT (auto), twice NAT after-auto [UNVERIFIED, standard Cisco knowledge]; order matters for first-match.

### 4.2 Mapping table

| Intent | ASA | FortiGate | Sophos NATRule |
|---|---|---|---|
| Interface PAT (most common outbound) | `object network LAN / subnet / nat (inside,outside) dynamic interface` | policy `set nat enable` (outgoing interface address) [CONFIRMED FortiConverter example 2B]; or central-snat-map entry `nat enable`, no pool | `OriginalSourceNetworks=LAN`, `OutboundInterfaces=<outside port>`, `TranslatedSource=MASQ`, `TranslatedDestination=Original`, `TranslatedService=Original` [CONFIRMED element set] |
| Dynamic pool / PAT pool | `dynamic POOLOBJ` (range object) or `pat-pool` | `ippool` (`type overload` many-to-one / `one-to-one` fixed) + `set ippool enable`, `poolname` [one-to-one CONFIRMED; overload name UNVERIFIED] | `TranslatedSource` = IP / range (accepts an IP or IPRange per API doc; whether a host-object NAME works is UNVERIFIED) |
| Static 1:1 (inbound server) | `object network SRV / host REAL / nat (dmz,outside) static PUBLIC` | `firewall vip` `extip PUBLIC`, `mappedip REAL`, `extintf <outside>`; policy outside->dmz `dstaddr <vip>` [CONFIRMED shape from FortiConverter] | NATRule: `OriginalDestinationNetworks`=PUBLIC host, `TranslatedDestination`=REAL (IP), `InboundInterfaces`/none; + FirewallRule WAN->DMZ with `DestinationNetworks`=PUBLIC (see note); 1:1 bidirectional also add SNAT: `OriginalSourceNetworks`=REAL, `OutboundInterfaces`=outside, `TranslatedSource`=PUBLIC, `NATMethod` OnetoOne [UNVERIFIED semantics] |
| Static port forward | `... static PUBLIC service tcp 80 8080` | VIP with `portforward enable`, `protocol tcp`, `extport 80`, `mappedport 8080` [UNVERIFIED keywords here; in 01-07 if parsed] | NATRule `OriginalServices`=service(tcp/80), `TranslatedService`=service(tcp/8080), `TranslatedDestination`=REAL [CONFIRMED fields] |
| Twice NAT (src+dst) | `nat (in,out) source dynamic A B destination static C D` | policy NAT `nat enable ippool` on a policy whose src/dst match A and C (FortiConverter "merge" does this), or central-snat-map with `orig-addr`, `dst-addr`; destination static -> VIP | one NATRule with both Original/Translated source and destination fields [CONFIRMED fields]; Sophos translates source AND destination in one rule |
| Identity NAT (exempt) | `nat (in,out) source static X X destination static Y Y` | not needed; no NAT on policy (or central-snat exempt rule) - FortiConverter does not support identity NAT/exemption [CONFIRMED] | NATRule with `TranslatedSource Original` ahead of MASQ (for VPN traffic); usually unnecessary |
| Static where real == mapped | | skipped by FortiConverter [CONFIRMED]; do the same | skip |
| No NAT between interfaces | nothing | no `nat enable` | no NATRule; Sophos default masquerade rule ("Default SNAT IPv4", MASQ) exists in v20 per docs search summary [CONFIRMED summary]; may be on or off; check |

Notes / pitfalls:
- Sophos DNAT: the FirewallRule's `DestinationNetworks` must be the PUBLIC (pre-NAT) address when matched with a DNAT NATRule [06 says so, partly UNVERIFIED], while on FGT the policy dstaddr is the VIP object and on ASA 8.3+ the ACL names the REAL address. Always normalise in the middle model: store `original_dst` (public) and `translated_dst` (real) and let each writer pick which one the policy uses: FGT -> vip name, Sophos -> public, ASA -> real.
- ASA NAT is bidirectional (static) by default; FGT VIP is bidirectional for source, so FGT needs `nat-source-vip`/reverse SNAT only when the server itself initiates; Sophos needs a second NATRule [CONFIRMED statement from Fortinet staff reply per search summary].
- ASA NAT applies per (real,mapped) interface pair, FGT VIP per `extintf` only, Sophos per Inbound/OutboundInterfaces. When writing ASA from FGT use the policy's srcintf/dstintf to fill `(real,mapped)`.
- FGT -> ASA: policy `nat enable` without ippool = interface PAT -> one `object network <srcaddr> / nat (srcintf,dstintf) dynamic interface` per distinct source object. This is object NAT: it applies to ALL traffic of that object out that interface, not just this policy. If the FGT policy has specific dstaddr/service, use twice NAT `source dynamic OBJ interface destination static DST DST` to keep scope [DESIGN]. Objects with both IP and subnet need 'object network' per entry (a group cannot carry NAT per [CONFIRMED: group w/ FQDN/mixed v4-v6 not usable for NAT]; object NAT needs an object, not an object-group -> create one `object network` per member).
- FGT central NAT mode (`set central-nat enable`): `central-snat-map` entries -> ASA twice NAT (ordered); VIPs -> static. FGT VIP on a zone/`extintf any` -> need an ASA mapped interface; pick from route lookup of extip.
- ASA<->Sophos per-service static PAT is directly expressible. Sophos NAT loopback/hairpin: not generated unless the user asks [06].
- ASA `dns` keyword (DNS rewrite): no equivalent anywhere -> report. `net-to-net`, NAT64/NAT46: manual. `route-lookup`: no equivalent.
- IP pool exhaustion semantics (PAT port block allocation): FGT `port-block-allocation` -> report; FMT cannot migrate it either [CONFIRMED].

## 5. Address objects

| Type | FortiGate (`firewall address`) | Sophos | ASA | Notes |
|---|---|---|---|---|
| host | `subnet IP 255.255.255.255` | `IPHost HostType=IP` | `host IP` | |
| subnet | `subnet IP MASK` | `IPHost Network + Subnet` | `subnet IP MASK` | ASA also accepts `network-object IP MASK` inline |
| range | `type iprange`, start-ip/end-ip | `IPHost IPRange` (Start/EndIPAddress) | `range IP1 IP2` | ASA range objects cannot be used for all NAT |
| FQDN | `type fqdn`, `fqdn` | `FQDNHost` | `object network X / fqdn [v4|v6] name` [CONFIRMED]; ACL use needs the object; cannot NAT | |
| wildcard FQDN `*.x.com` | `type wildcard-fqdn` | no direct object (FQDNHost wildcard support UNVERIFIED) | none | report manual |
| geography | `type geography`, country | `CountryGroup` (template exists) [06] | none | ASA geolocation needs Firepower | drop + report to ASA |
| wildcard (IP/mask-inverse) | `type wildcard` / `wildcard-fqdn` | none | wildcard in ACL (ASA has only netmask except for IOS) | FortiConverter and FMT: unsupported [CONFIRMED] |
| interface-subnet / dynamic / mac / dynamic fabric | `type interface-subnet` / `dynamic` / `mac` | none (interface IP can be `#PortX`) [06] | `interface NAME` keyword in ACE (the interface's own address) | resolve interface-subnet to the interface net at conversion time, warn |
| group | `addrgrp` (nested ok) | `IPHostGroup` (NO nesting; members must be IPHost) and `FQDNHostGroup` | `object-group network` with `group-object` (nesting ok) | Flatten for Sophos; FGT group with mixed FQDN+IP -> split into two Sophos groups and reference both in the rule [DESIGN]; nest preserved FGT<->ASA |
| IPv6 | `firewall address6` | IPHost with IPFamily IPv6 | `host`/`subnet` v6 prefix; `any6` | Sophos Config Studio/assistants: IPv6 not supported [CONFIRMED]; out of v1 scope |
| built-ins | `all`, `none` | `Any` | `any`, `any4`, `any6` [CONFIRMED] | |
| name limits | 79 | 60 no commas | 64 [CONFIRMED], case-sens | one rename table + collision report |
| ASA `object-group-network-service`/`network-service` | no | no | domain/app-id based objects | not convertible |
| ASA `object-group user/security` | users/groups | Identity | | manual |

Special: any prefix object that already exists on the target with a different definition -> rename `<name>_<srcvendor>` (FortiConverter uses `_conflict` for services [CONFIRMED]).

## 6. Services

### 6.1 Shapes
| Middle model | FortiGate `firewall service custom` | Sophos `Services` | ASA |
|---|---|---|---|
| TCP/UDP ports | `tcp-portrange "80 443 8000-8010 0-65535:1024"`, `udp-portrange`, optional `src:dst` | `Type TCPorUDP`, ServiceDetail per (Protocol, SourcePort, DestinationPort); ranges with `:` (`1024:2048`) [CONFIRMED]; source default `1:65535` | `object service X / service tcp [source eq/range..] destination eq 80` or `service-object tcp destination eq 80`; ranges `range 100 200` [CONFIRMED] |
| IP protocol | `protocol IP`, `protocol-number N` | `Type IP`, `ProtocolName` (GRE, ESP, AH, OSPFIGP, SCTP, ... list [CONFIRMED]) | `service gre` / `service 47` | map numbers to Sophos names via the table of IANA names (CONFIRMED list is IANA names; `IPProtoNN` for unnamed) |
| ICMP | `protocol ICMP`, `icmptype`, `icmpcode` | `Type ICMP`, `ICMPType` (name or number; "Any Type"), `ICMPCode` ("any code" or 0..15) [CONFIRMED lists], `ICMPv6Type` for v6 | `service icmp [type [code]]` or ACE `permit icmp SRC DST echo`; named types e.g. echo, echo-reply, unreachable, time-exceeded, ... [UNVERIFIED mnemonic list] |
| groups | `firewall service group` (nesting allowed) | `ServiceGroup` | `object-group service` (nesting via `group-object` of same type) [CONFIRMED] |

- ICMP numbers (standard): echo-reply 0, unreachable 3, source-quench 4, redirect 5, echo 8, router-advert 9, router-solicit 10, time-exceeded 11, parameter-problem 12, timestamp-request 13, timestamp-reply 14, info-request 15, info-reply 16, mask-request 17, mask-reply 18, traceroute 30. [UNVERIFIED mnemonics - standard IANA numbers] Sophos numeric set (-1,0,3,4,5,6,8,...) and named strings ("Echo Reply", "Echo", "Destination Unreachable", "Time Exceeded", ...) are [CONFIRMED], but the doc does not pair names with numbers, and 06's sample used "Echo Request" (not in this doc's list) and "Any Code" (doc says "any code"). Treat the exact strings as UNVERIFIED: take them from a real export; keep an editable table; default to "Any Type"/"any code" when unsure.
- FMT: services with unsupported ICMP type/code are not migrated; do the same: fall back to `ICMP any` + report.
- Sophos Services name max 50 [CONFIRMED]; `DestinationPort` required for TCP/UDP, so a source-port-only FGT service (`tcp-portrange 0:1024-2000`?) maps to `DestinationPort 1:65535`.
- ASA port-keyword table (ASA ACE `eq www`, etc.) [UNVERIFIED mnemonics, standard]: www/http 80, https 443, ftp 21, ftp-data 20, ssh 22, telnet 23, smtp 25, domain 53, pop3 110, imap4 143, ntp 123, snmp 161, snmptrap 162, ldap 389, ldaps 636, sqlnet 1521, rdp 3389, syslog 514, tftp 69, bgp 179, kerberos 88, netbios-ns 137, netbios-dgm 138, netbios-ssn 139, sip 5060, h323 1720, pptp 1723, isakmp 500, lpd 515, aol 5190. Always also accept numeric. Parser MUST know `eq/neq/lt/gt/range` semantics: `lt N` = 0..N-1, `gt N` = N+1..65535, `neq N` = two ranges [DESIGN, standard].
- FGT -> ASA: a FGT custom service with both tcp and udp ranges -> `object service` can hold only ONE protocol, so create `object-group service` with `service-object tcp destination ...` and `service-object udp destination ...` (this form exists [CONFIRMED]). Source-port restrictions map to `source eq/range`.
- FGT built-in services (`ALL`, `HTTP`, `HTTPS`, `DNS`, `PING`, `SSH`, `ALL_TCP`, ...) are [UNVERIFIED here, see fgt.py/other docs]. Keep an editable built-in table: name -> (proto, ports) so the writer can expand them for ASA (no built-ins except keywords) and for Sophos (whose built-in names must be confirmed from an export; safer to create explicit `Services` objects named like `tcp-443` than relying on a built-in name that may not exist).
- Sophos built-in objects to exploit: network `Any`, service `Any` [CONFIRMED docs summary]; built-in service names (HTTP, HTTPS, DNS, ...) exist but the full list was not found [UNVERIFIED].

## 7. Static routes

| Field | FortiGate `router static` | Sophos `UnicastRoute` | ASA `route` |
|---|---|---|---|
| dest | `dst IP MASK` | `DestinationIP` + `Netmask` | `route NAMEIF NET MASK GW` [CONFIRMED sample] |
| gateway | `gateway` | `Gateway` (leave `Interface` empty) | `GW` |
| interface | `device` | `Interface` (when no gateway) | `NAMEIF` (mandatory) |
| preference | `distance` (AD), `priority` (tie-break) | `AdministrativeDistance`, `Distance` [06, UNVERIFIED semantics] | trailing number = "metric" which is the admin distance, default 1 [UNVERIFIED semantics; value 1 CONFIRMED in sample] |
| default route | `dst 0.0.0.0 0.0.0.0` | 0.0.0.0/0 | `route outside 0 0 GW` |
| blackhole | `blackhole enable` | `Blackhole Enable` | `route <if> ... ` n/a; use `route null0` [UNVERIFIED] |
| disabled | `status disable` | `Status Disable` | none (comment out) |
| tunneled / track | `sdwan` | n/a | `tunneled`, `track N` -> report |
| named address dst | `dstaddr` | n/a | n/a | resolve to prefix |
| ECMP | several routes same dst | same | several same-metric routes | FMT does not migrate static ECMP [CONFIRMED]; copy but warn |

Writers need an interface mapping (nameif <-> port <-> Sophos Interface). FGT -> ASA: `device` -> nameif; if the route references an interface that has no ASA nameif it is dropped with a warning.

## 8. IPsec site-to-site name tables

### 8.1 Cisco ASA structure [CONFIRMED]
- IKEv1: `crypto ikev1 policy PRIO` {authentication pre-share|rsa-sig|crack; encryption des|3des|aes|aes-192|aes-256; hash sha|md5; group 1|2|5; lifetime 120..2147483647 (default 86400)}; `crypto ipsec ikev1 transform-set NAME esp-aes|esp-aes-192|esp-aes-256|esp-des|esp-3des|esp-null [esp-md5-hmac|esp-sha-hmac|esp-none]`.
- IKEv2: `crypto ikev2 policy PRIO` {integrity sha|md5|sha256|sha384|sha512|null; encryption des|3des|aes|aes-192|aes-256|aes-gcm|aes-gcm-192|aes-gcm-256|null; prf sha|md5|sha256|sha384|sha512; group 1|2|5|14|19|20|21|24; lifetime default 86400}; `crypto ipsec ikev2 ipsec-proposal TAG` { `protocol esp encryption` 3des|aes|aes-192|aes-256|aes-gcm(-192/-256)|aes-gmac(-192/-256)|des|null ; `protocol esp integrity` md5|sha-1|sha-256|sha-384|sha-512|null }.
- Crypto map: `crypto map MAP SEQ match address ACL`, `set peer IP`, `set ikev1 transform-set X` or `set ikev2 ipsec-proposal X`, `set pfs [group1|2|5|14|19|20|21|24]` (no PFS if omitted), `set security-association lifetime seconds N | kilobytes K` (defaults 28800 s / 4608000 KB); `crypto map MAP interface outside`; tunnel group `tunnel-group PEER type ipsec-l2l` + `ikev2 local-authentication pre-shared-key` / `ikev2 remote-authentication ...` or `ikev1 pre-shared-key`. PSKs are masked in `show run` -> not recoverable. [CONFIRMED structure; PSK masking UNVERIFIED]
- Selectors: the crypto-map `match address` ACL (local nets -> remote nets) [CONFIRMED]; VTI/route-based not read [UNVERIFIED].

### 8.2 Name tables

| Parameter | ASA IKEv2 / IPsec | FortiGate (phase1/phase2-interface) [UNVERIFIED names, standard] | Sophos VPNProfile [CONFIRMED] |
|---|---|---|---|
| IKE version | `crypto ikev1` vs `crypto ikev2` | `ike-version 1|2` | `keyexchange ikev1|ikev2` |
| Phase1 enc | des, 3des, aes, aes-192, aes-256, aes-gcm(-192,-256) | des, 3des, aes128, aes192, aes256, aes128gcm, aes256gcm, chacha20poly1305 | 3DES, AES128, AES192, AES256, TwoFish, Blowfish (IKEv1/2 UI), AES128GCM16, AES192GCM16, AES256GCM16 (no DES, no ChaCha) |
| Phase1 integrity | sha(=sha1), md5, sha256, sha384, sha512 | md5, sha1, sha256, sha384, sha512 | MD5, SHA1, SHA2_256, SHA2_384, SHA2_512 |
| PRF | prf sha/md5/sha256/384/512 | derived from hash | automatic, not configurable [CONFIRMED] |
| DH group | 1(768), 2(1024), 5(1536), 14(2048), 19(ecp256), 20(ecp384), 21(ecp521), 24(2048-bit w/ 256-bit subgroup); IKEv1 only 1,2,5 (14, 24 not with IKEv1) | dhgrp 1 2 5 14 15 16 17 18 19 20 21 27 28 29 30 31 32 (names are numbers) | `1(DH768)` `2(DH1024)` `5(DH1536)` `14(DH2048)` `15(DH3072)` `16(DH4096)` `17(DH6144)` `18(DH8192)` `19(ecp256)` `20(ecp384)` `21(ecp521)` `25(ecp192)` `26(ecp224)` `27(ecp224bp)` `28(ecp256bp)` `29(ecp384bp)` `30(ecp512bp or ecp521bp)` `31(curve25519)` - NOTE: group 24 has NO Sophos equivalent; map to 14 and report. The two Sophos pages disagree on 30 (ecp512bp vs ecp521bp): UNVERIFIED which string |
| Phase1 lifetime | `lifetime` seconds, default 86400 | `keylife` seconds, default 86400 | `KeyLife` 120..86400 s default 3600 |
| Phase2 enc | esp encryption list | `proposal aes256-sha256 ...` (enc-hash pairs) | EncryptionAlgorithm1/2/3 (also AES*GMAC) |
| Phase2 integrity | esp integrity sha-1/sha-256/... or esp-sha-hmac | in proposal | AuthenticationAlgorithm1/2/3 |
| PFS | `set pfs group N` (absent = no PFS) | `pfs enable|disable`, `dhgrp` | `PFSGroup` `None` | `SameasPhase-I` | group (sample XML writes `SameAsPhase1`; docs inconsistent [CONFIRMED discrepancy]) |
| Phase2 lifetime | `security-association lifetime seconds` default 28800, plus kilobytes default 4608000 | `keylifeseconds`, `keylife-type`, `keylifekbs` | `KeyLife` (seconds only, 120..86400); volume lifetime has no equivalent -> drop + report |
| DPD | `isakmp keepalive`/ikev2 default | `dpd on-idle|on-demand`, `dpd-retrycount`, `dpd-retryinterval` | `DeadPeerDetection`, `CheckPeerAfterEvery`, `WaitForResponseUpto`, `ActionWhenPeerUnreachable` Hold/Disconnect/ReInitiate |
| Auth | PSK via tunnel-group; certs `rsa-sig` | `authmethod psk|signature` | `AuthenticationType PresharedKey` (06) |
| Selectors | crypto-map ACL | phase2 `src-subnet/dst-subnet` or route-based (all 0.0.0.0/0) | `LocalSubnet`, `RemoteNetwork` in VPNIPSecConnection (06) |
| Peer | `set peer` | `remote-gw` | `RemoteHost` |
| Local interface | `crypto map ... interface NAMEIF` | `interface` | `LocalWANPort` |
| Mode | main/aggressive (IKEv1) | `mode main|aggressive` | `AuthenticationMode MainMode|AggressiveMode` |
| Multiple proposals | multiple policy numbers; multiple enc/int per IKEv2 policy | `proposal` list | up to 3 per phase |

Mapping rules: pick the strongest common algorithm when the source offers several and the target supports fewer; DES -> report (Sophos lacks it; map to 3DES or AES128 only if user accepts); output VPN connections DISABLED with placeholder PSK (06); selectors become the middle-model `local_subnets x remote_subnets`; ASA crypto-map ACL ACEs -> pairs of address objects. Route-based vs policy-based differences: report. Remote-access / SSL-VPN / AnyConnect / EZVPN: not converted (EZVPN would map to policy with tunnel as source per FortiConverter [CONFIRMED]).

## 9. Built-in / default objects per vendor (normaliser tables)
| Meaning | FortiGate | Sophos | ASA |
|---|---|---|---|
| any address | `all` | `Any` | `any`, `any4`, `any6` [CONFIRMED] |
| any service | `ALL` | `Any` | `ip` (protocol slot) |
| ping | `PING` | ICMP service with Echo (named exactly?) UNVERIFIED | `icmp ... echo` |
| web | `HTTP`, `HTTPS` | `HTTP`, `HTTPS` UNVERIFIED | `www`/`http`, `https` keywords |
| always schedule | `always` | "All The Time" (sample value) | no clause |
| FGT-only built-ins to drop | `none`, `FIREWALL_AUTH_PORTAL_ADDRESS`, `SSLVPN_TUNNEL_ADDR1`, `GSuite`/`Microsoft` ISDB-style names | | |
| default Sophos NAT | | "Default SNAT IPv4" (MASQ) [CONFIRMED summary] | |
| Sophos zones | | `LAN`, `WAN`, `DMZ`, `VPN`, `Wi-Fi`; rule destination also `LOCAL`, `Any` [CONFIRMED rule enums LAN/DMZ/VPN/WAN/LOCAL/Any] | |

Keep each table as data (JSON) the user can extend; resolve built-ins before ever emitting a name that might not exist on the target.

## 10. Report categories and "no equivalent" list
Use Sophos/FMT style: Converted, Converted with changes (rename, flatten, split, interface guessed), Manual, Not supported. Specific entries to produce:
- ASA -> FGT/Sophos: wildcard masks, identity/exemption NAT (FortiConverter drops), twice NAT with `dns`/`net-to-net`, `object-group-network-service`, TrustSec security-group ACEs, user/identity ACEs, time-range with complex periodic, ACLs not bound by `access-group` (FortiConverter "collect unreferenced ACLs" option), `access-group ... out`, interfaces without nameif, failover, contexts, BVI, `service resetoutside`, `sysopt`, `ip audit`, `inspect` policy-map (L7 inspection) - ASA modular policy framework (`class-map`/`policy-map`/`service-policy`) has no policy equivalent: report which `inspect` protocols (ftp, sip, h323, ...) were enabled [UNVERIFIED but standard].
- FGT -> ASA: UTM profiles, security-profile groups, application control, internet-service objects, dynamic addresses, VDOMs, SD-WAN rules, ippool port-block allocation, geography, wildcard-fqdn, FQDN in NAT (ASA cannot NAT FQDN [CONFIRMED]), VIP groups, load-balance VIPs, `set utm-status`, implicit deny logging differences, FGT zones (expand), `srcaddr-negate` (needs ordered deny emulation), 3+ srcintf replication.
- Sophos -> FGT/ASA: HTTPBased (WAF) rules, Identity-based match, security heartbeat, Sophos ATP/ZeroDay, traffic-shaping, `Exclusions` (map to negate on FGT; to a preceding deny ACE on ASA), FQDNHostGroup mixing, linked NAT rules.
- Secrets: never output PSKs; placeholders.
- Disabled-not-dropped policy (copy FMT): unsupported-but-structured rules are emitted `disable` / `inactive` with comment.

## 11. Implementation recommendations (summary)
1. Middle model fields: `zones/interfaces(name, port, nameif, level, role, zone, ip, vlan)`, `addresses(name, kind, value)`, `address_groups`, `services(name, entries[proto, sport, dport, icmp_type, icmp_code, ip_proto])`, `service_groups`, `policies(id, name, enabled, src_if[], dst_if[], src[], dst[], svc[], action, log, schedule, users[], comment, src_vendor_ref)`, `nat_rules(type: snat|dnat|static|identity, orig_src, orig_dst, orig_svc, trans_src, trans_dst, trans_svc, in_if, out_if, bidirectional, policy_ref)`, `routes`, `ipsec(...)`.
2. Interface/zone mapping step is mandatory for every pair; auto-suggest by role/level, user can edit (all three tools do this).
3. ASA reader: compute srcintf from `access-group`; dstintf from section 3; keep an "interface guessed" flag per policy and show it in the report.
4. Writers resolve built-in names from per-vendor tables; unknown -> create explicit object.
5. Test data: the Cisco 9.1 sample in section 3.3 is a valid minimal fixture for the ASA parser; for NAT, the four FortiConverter 8.2-style examples in 0.1 are fixtures for expected FGT outputs.

## 12. Sources
- FortiConverter Cisco start options (7.0.3): https://docs.fortinet.com/document/forticonverter/7.0.3/online-help/814834
- FortiConverter Cisco conversions (7.0.1): https://docs.fortinet.com/document/forticonverter/7.0.1/online-help/934353
- FortiConverter Cisco PIX/ASA NAT merge examples (6.0.3): https://docs.fortinet.com/document/forticonverter/6.0.3/online-help/115689
- FortiConverter route file tech tip: https://community.fortinet.com/forticonverter-13/technical-tip-forticonverter-route-file-format-for-importing-static-routes-214435 (via search); 6.2.1 Cisco routing information https://docs.fortinet.com/document/forticonverter/6.2.1/online-help/862360 (via search)
- Fortinet forum ASA ACL migration: https://community.fortinet.com/support-forum-92/converting-firewall-policy-from-cisco-asa-acl-209504
- Sophos Config Studio / other firewalls: https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html
- Sophos Fortinet migration assistant: https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant
- Sophos UTM migration utility repo (UTM only): https://github.com/sophos/Sophos-Migration-Utility-CLI
- Sophos API: NATRule https://docs.sophos.com/nsg/sophos-firewall/21.0/api/protect/firewall/natrule/operations/AddNATpolicy&EditNATpolicy.html ; FirewallRule https://docs.sophos.com/nsg/sophos-firewall/20.0/api/protect/firewall/securitypolicy/operations/Addfirewallrule&Editfirewallrule.html ; Services https://docs.sophos.com/nsg/sophos-firewall/20.0/api/system/host%20and%20services/services/operations/AddService&UpdateService.html ; VPNProfile https://docs.sophos.com/nsg/sophos-firewall/21.5/api/CONFIGURE/VPN/VPNProfile/operations/addvpnpolicy%26editvpnpolicy.html
- Sophos IPsec algorithms: https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Profiles/IPsecProfiles/IPsecEncryptionAlgorithms/index.html
- Sophos NAT rule types / default SNAT: https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/RulesAndPolicies/NATRules/NATRuleTypes/index.html (via search)
- Cisco FMT Fortinet guide: https://www.cisco.com/c/en/us/td/docs/security/firepower/migration-tool/fortinet2ftd-with-fp-migration-tool/m_about_the_migration_tool.html
- Cisco ASA 9.22 NAT examples: https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/configuration/firewall/asa-922-firewall-config/nat-reference.html
- Cisco ASA 9.22 ACLs: .../asa-922-firewall-config/access-acls.html ; access rules: .../access-rules.html ; 9.17 objects: https://www.cisco.com/c/en/us/td/docs/security/asa/asa917/configuration/firewall/asa-917-firewall-config/access-objects.html
- Cisco ASA 9.2 VPN IKE/IPsec: https://www.cisco.com/c/en/us/td/docs/security/asa/asa92/configuration/vpn/asa-vpn-cli/vpn-ike.html ; IKEv2 example https://www.cisco.com/c/en/us/support/docs/security-vpn/internet-security-association-key-management-protocol-isakmp/221560-configure-a-site-to-site-ikev2-tunnel-be.html
- Cisco ASA 9.1 DMZ sample config: https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/115904-asa-config-dmz-00.html

Honest limits: FortiGate-side keyword names (VIP port-forward, ippool types, phase1/2 proposals, built-in service names) were not re-read this session (reuse docs 01-05 and fgt.py); the Cisco FMT workflow body, ASA `unidirectional/no-proxy-arp/after-auto/time-range` details, Sophos ICMP name strings and Sophos built-in service names remain UNVERIFIED and need a real export / config sample.
