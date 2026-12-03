# 08 - Cisco ASA running-config as a SOURCE (ASA 9.x, pre-8.3 notes, FTD LINA)

Sources: Cisco ASA 9.x CLI/config guides (cisco.com); port table read from
https://www.cisco.com/c/en/us/td/docs/security/asa/asa92/configuration/general/asa-general-cli/ref-ports.html (CONFIRMED, fetched).
Everything else below is from working knowledge of the ASA CLI, not re-fetched in this run: treated as UNVERIFIED unless marked CONFIRMED.
The cisco.com command-reference URLs tried returned 404/504, so no live syntax page was read for access-list/NAT. Validate parsers against real configs (suggested public sample sources: GitHub repos with `ASA Version 9` configs, e.g. batfish `networks/` test configs, ciscoconfparse tests; UNVERIFIED, not cloned).

## 0. Export
- `show running-config` (aka `show run`): full config; passwords/keys are masked or encrypted (`password XXXX encrypted`, `pre-shared-key *****`).
- `more system:running-config`: shows pre-shared keys in clear text (UNVERIFIED on exact behavior for 9.x; historically true; newer code masks keys unless `more system:running-config` is used - this is the documented trick). Encrypted `username ... password <hash> encrypted` stays hashed.
- `show running-config all` adds defaults (noisy; do not use as input).
- Multi-context: each context has its own config; `changeto context X` then `show run`. System context has `context` blocks. Parser should detect `mode multiple`/`context` lines and warn.
- Input is plain text, one command per line; sub-commands are indented by ONE space; blocks are terminated by the next unindented line; `!` lines are comments/separators; `:` lines are header comments (`: Saved`, `: Hardware: ASA5525`, `: end`).

## 1. Header
```
: Saved
:
: Serial Number: ABC123
: Hardware:   ASA5525, 8192 MB RAM, CPU Clarion 2000 MHz
:
ASA Version 9.12(4)
!
hostname fw-edge
domain-name corp.local
enable password 8Ry2YjIyt7RRXU24 encrypted
names
...
: end
```
- Version line: `ASA Version 9.12(4)` (also `ASA Version 8.2(5)`, `PIX Version 6.3(5)`). Regex `^ASA Version (\S+)`. Major.minor decides NAT/object syntax: < 8.3 = old syntax (section 12).
- `hostname <name>`, `domain-name <d>`.
- Lines to ignore for conversion: `enable password`, `passwd`, `terminal width`, `boot system`, `ftp mode passive`, `dns server-group`, `ntp`, `snmp-server`, `logging`, `aaa`, `ssh`, `telnet`, `http`, `mtu`, `icmp unreachable`, `asdm image`, `no asdm history enable`, `arp timeout`, `timeout`, `console timeout`, `threat-detection`, `class-map`/`policy-map`/`service-policy` (inspection; report only), `prompt`, `call-home`, `Cryptochecksum:...`.

## 2. Interfaces
```
interface GigabitEthernet0/0
 description WAN uplink
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.248 standby 203.0.113.3
 ipv6 address 2001:db8::2/64
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/1.10
 vlan 10
 nameif users
 security-level 50
 ip address 10.10.10.1 255.255.255.0
!
interface GigabitEthernet0/2
 shutdown
 no nameif
 no security-level
 no ip address
!
interface Management0/0
 management-only
 nameif mgmt
 security-level 100
 ip address 192.168.1.1 255.255.255.0
!
interface Port-channel1
 nameif dmz
 security-level 50
 ip address 172.16.0.1 255.255.255.0
interface GigabitEthernet0/3
 channel-group 1 mode active
 no nameif
 no security-level
interface Redundant1
 member-interface GigabitEthernet0/4
 member-interface GigabitEthernet0/5
 nameif ...
interface BVI1
 ip address 10.9.9.1 255.255.255.0
interface GigabitEthernet0/6
 bridge-group 1
 nameif br1
 security-level 100
```
- Interface name token: type + number: `GigabitEthernet`, `TenGigabitEthernet`, `Management`, `Port-channel`, `Redundant`, `Ethernet`, `BVI`, `Vlan` (5505), `Tunnel`, `Loopback`, `Gi0/0` abbreviations don't appear in saved config.
- Subinterface: `.<n>` suffix + `vlan <id>` sub-command.
- `nameif <name>` is THE identifier used everywhere else (ACLs, NAT, routes, access-group). `security-level 0-100`. Zone mapping suggestion: one zone per nameif.
- IP forms: `ip address A.B.C.D MASK [standby A.B.C.D]`, `ip address dhcp [setroute]`, `ip address pppoe`. Masks are dotted (not CIDR). IPv6 `ipv6 address prefix/len` [eui-64], `ipv6 enable`.
- `shutdown` = admin down; `no nameif` unconfigured. Skip interfaces with no nameif for policy purposes.
- `speed`, `duplex`, `mac-address`, `delay`, `no shutdown` (not shown by default) ignorable. `management-only` flag noted.
- BVI/bridge-group (transparent mode: `firewall transparent` global line): flag; in transparent mode there are no routes/NAT as usual.
- Failover: `failover`, `failover lan unit primary`, `failover interface ip ...`: report only; `standby` IP gives HA peer address.
- Multi-context: `allocate-interface` lines in system config: report only.

## 3. names (pre-8.3 and still valid)
```
names
name 10.1.1.10 web-srv description Web server
name 10.1.1.0 inside-net
```
- Lines `name <ip> <alias> [description ...]` appear directly under `names` (unindented). Aliases are substituted in later commands wherever an IP is expected (`host web-srv`, `access-list ... host web-srv`, `object network x` / `host web-srv`). Parser: collect all `name` lines first, then substitute whole-token matches. In ASA 9.x show run, the alias is shown instead of the IP only when `names` is enabled; with `no names` raw IPs appear.

## 4. object network (CONFIRMED structure from Cisco docs on 8.3+, syntax UNVERIFIED this run)
```
object network WEB-SRV
 host 10.1.1.10
 description Web server
object network LAN
 subnet 10.1.1.0 255.255.255.0
object network RNG
 range 10.1.2.10 10.1.2.50
object network GOOGLE
 fqdn www.google.com
object network GOOGLE4
 fqdn v4 www.google.com
object network V6NET
 subnet 2001:db8::/64
object network V6HOST
 host 2001:db8::5
```
- Exactly one value line: `host IP` | `subnet IP MASK` (v4) | `subnet prefix/len` (v6) | `range IP IP` | `fqdn [v4|v6] name`. Optional `description`.
- Auto NAT inside: `nat (inside,outside) static 203.0.113.10` or `nat (inside,outside) dynamic interface` (section 11). The object's first value line gives the "real" address.
- Reserved/special: `any`, `any4`, `any6` are keywords not objects. Object names are case-sensitive.
- Names are global across object, object-group types of the same kind? Network objects and object-groups share one namespace (a name can't be both). Service objects separate.

## 5. object service
```
object service HTTP8080
 service tcp destination eq 8080
object service CUSTOM
 service tcp source range 1024 65535 destination eq 443
object service UDPRANGE
 service udp destination range 5000 5100
object service ICMPECHO
 service icmp echo
object service ICMP6
 service icmp6 echo-request
object service GRE
 service gre
object service PROTO50
 service 50
```
- Form: `service <proto> [source <op> <port>[ <port2>]] [destination <op> <port>[ <port2>]]`; proto = tcp|udp|sctp (ports), icmp|icmp6 (type [code]), or any other protocol keyword/number (ip, gre, esp, ah, ospf, eigrp, 0-255).
- Operators: `eq`, `lt`, `gt`, `neq`, `range lo hi`. `lt N` = 1..N-1, `gt N` = N+1..65535, `neq N` = all except N (needs expansion to two ranges 0/1-N-1 and N+1-65535). Ports are numbers or names from the table in section 14.

## 6. object-group (all types)
```
object-group network SERVERS
 description x
 network-object host 10.1.1.10
 network-object 10.1.2.0 255.255.255.0
 network-object object WEB-SRV
 network-object 2001:db8::/64
 group-object OTHER-GROUP
object-group service WEB-SVC tcp
 port-object eq www
 port-object range 8000 8100
 group-object OTHER-SVC
object-group service MIXED
 service-object tcp destination eq 443
 service-object udp destination eq 53
 service-object tcp-udp destination eq 53
 service-object icmp echo
 service-object ip
 service-object object HTTP8080
 group-object WEB-SVC
object-group protocol PROTOS
 protocol-object tcp
 protocol-object udp
 protocol-object 47
 group-object X
object-group icmp-type ICMP-OK
 icmp-object echo
 icmp-object echo-reply
 icmp-object unreachable
 group-object Y
object-group user ENG
 user-group DOMAIN\\Engineers
 user DOMAIN\\bob
object-group network-service? (no such thing)
```
- network groups: members `network-object host IP` | `network-object IP MASK` | `network-object IPv6/len` | `network-object object NAME` | `group-object NAME`. Old (pre-8.3) also `network-object IP MASK` with no objects.
- service groups come in TWO flavors:
  - Typed: `object-group service NAME tcp|udp|tcp-udp` (header carries the protocol) with `port-object eq|range ...` lines (destination ports only). Legacy but still produced.
  - Untyped (8.3+): `object-group service NAME` with `service-object ...` lines, each carrying its own protocol (`service-object tcp destination eq 443`, `service-object tcp source eq X destination eq Y`, `service-object object SVCOBJ`, `service-object icmp echo`, `service-object ip`, `service-object tcp-udp ...`).
- `object-group protocol` members `protocol-object <name|num>`. `object-group icmp-type` members `icmp-object <type>`.
- `object-group user` is identity firewall: summary only.
- Nesting: `group-object` can be nested (depth up to 10 documented; UNVERIFIED). Resolve recursively with cycle detection.
- Old syntax `object-group service NAME` with `port-object`, plus `object-group network` with `network-object`: same keywords; the typed header is the discriminator.

## 7. access-list (extended) in full
General form (UNVERIFIED this run, from ASA 9 command reference):
```
access-list <id> [line N] extended {permit|deny} <protocol> <src> [<src-port>] <dst> [<dst-port>] [log [<level>] [interval <s>] | log disable] [time-range <name>] [inactive]
access-list <id> [line N] remark <text>
access-list <id> standard {permit|deny} {any4 | host IP | IP MASK}     ! route-map / VPN split-tunnel use
access-list <id> webtype {permit|deny} url ...                          ! clientless VPN
access-list <id> ethertype {permit|deny} {ipx|bpdu|mpls-unicast|any|<hex>}   ! transparent mode
```
### 7.1 Protocol field
`ip` | `tcp` | `udp` | `icmp` | `icmp6` | `sctp` | any protocol keyword/number (`gre`, `esp`, `ah`, `ospf`, `eigrp`, `47`...) | `object-group <protocol-group>` | `object <service-object>` | `object-group <service-group>` (service group REPLACES protocol+ports: no port fields follow; the protocol slot is `object-group SVC`).
### 7.2 Address forms (src and dst identical)
- `any` (ASA 9.x: ipv4+ipv6; in 9.0+ `any` means both; `any4`, `any6` explicit)
- `host A.B.C.D` | `host <name-alias>`
- `A.B.C.D MASK` (dotted netmask, NOT wildcard. Cisco IOS-style wildcard doesn't apply)
- `A.B.C.D/len` is NOT valid for IPv4 (only IPv6: `2001:db8::/64`, `host 2001:db8::1`)
- `object NAME` (network object) | `object-group NAME`
- `interface <nameif>` (the interface's own IP; used as destination for to-the-box traffic)
- `user ...`/`user-group ...`/`security-group ...` (identity/TrustSec): flag unsupported.
- With names enabled: aliases in place of IPs.
### 7.3 Port field (only after tcp/udp/sctp protocol)
`eq <p>` | `lt <p>` | `gt <p>` | `neq <p>` | `range <lo> <hi>` | `object-group <service-group (typed)>` | `object <service-object>` (the object replaces the port field). Position matters: port after the SOURCE address = source port; port after DEST address = dest port. Common: `... any host 10.1.1.10 eq www`. Port values are numbers or names (section 14).
- icmp: after dest addr optional `<icmp-type> [code]` name/number or `object-group <icmp-type-group>`: `access-list X extended permit icmp any any echo-reply`.
### 7.4 Options
- `log` (default level 6, interval 300), `log informational interval 300`, `log disable`, `log default`.
- `time-range NAME` (defined elsewhere: `time-range BIZ` / ` periodic weekdays 8:00 to 17:00` / ` absolute start ... end ...`). Rule is only active in the range.
- `inactive` at end of line = disabled rule (convert to disabled/status off).
- `line N` is only a CLI insert position; saved config shows rules in order WITHOUT `line N`. `(hitcnt=N) 0x...` appears only in `show access-list`, not `show run`; strip if present.
- Remark: `access-list OUTSIDE_IN remark Allow web to DMZ` attaches to the NEXT rule(s) of that ACL (convention: remark precedes the rules it documents). Use as rule comment.
- Rule ordering: top-down, first match; implicit `deny ip any any` at end of every ACL (interface ACLs). Explicit deny is logged only if `log` set.
### 7.5 Examples
```
access-list OUTSIDE_IN extended permit tcp any host 203.0.113.10 eq https
access-list OUTSIDE_IN extended permit tcp any object WEB-SRV object-group WEB-SVC
access-list OUTSIDE_IN extended permit object-group MIXED any object-group SERVERS
access-list OUTSIDE_IN extended permit icmp any any echo-reply
access-list OUTSIDE_IN extended deny ip 10.0.0.0 255.0.0.0 any log
access-list INSIDE_OUT extended permit ip 10.1.1.0 255.255.255.0 any
access-list INSIDE_OUT extended permit udp object LAN eq 5000 any range 5000 5010 inactive
access-list OUTSIDE_IN extended permit tcp any4 host 203.0.113.10 range 8000 8100 log informational interval 60 time-range BIZ
access-list VPN_ACL extended permit ip 10.1.1.0 255.255.255.0 192.168.50.0 255.255.255.0
access-list SPLIT standard permit 10.1.1.0 255.255.255.0
```
- Parse approach (tokenizer): after `extended permit|deny`, read proto token: if `object-group`/`object` -> consume name, no ports follow (except typed protocol groups which are followed by address/ports as normal: decide by group type; a protocol-group is followed by normal src/dst, a service-group is followed by normal src/dst too but with no port fields). Then parse address (kw: any, any4, any6, host, object, object-group, interface, else IP+MASK) then optional port spec (only for tcp/udp/sctp) then dst address, dst port, then options.

## 8. access-group (binding) CONFIRMED conceptually (ASA docs), syntax UNVERIFIED re-fetch
```
access-group OUTSIDE_IN in interface outside
access-group INSIDE_OUT in interface inside
access-group EGRESS out interface inside
access-group GLOBAL_ACL global
access-group OUTSIDE_IN in interface outside per-user-override
```
- One inbound and one outbound ACL per interface; plus one `global` ACL (9.1(2)+; evaluated after interface ACLs, applies to ingress on all interfaces).
- Evaluation order for a packet arriving on interface X: interface-in ACL -> global ACL -> implicit deny (if ANY ACL applies on that interface; global implicit deny too).
- ACL name not bound by access-group: unused (e.g. crypto/VPN/NAT/split-tunnel ACL).
### Implicit behaviour with no ACL bound
- Traffic from higher to lower security-level: permitted (stateful) with no ACL.
- Lower to higher: denied unless ACL permits.
- Same security-level between two interfaces: denied unless `same-security-traffic permit inter-interface`.
- Same interface in/out (hairpin): denied unless `same-security-traffic permit intra-interface`.
- Once an inbound ACL is bound to an interface, it REPLACES the implicit allow: only listed rules pass (implicit `deny ip any any`).
- Management-only/to-the-box traffic is governed by `ssh/telnet/http` commands, not ACLs; ICMP to interface by `icmp permit`.
- Conversion rule: if interface has no inbound ACL, synthesize `permit all` from that zone to all lower-security zones; else use the ACL. Always add a synthesized disclaimer.

## 9. NAT (8.3+ syntax, with pre-8.3 in section 12)
Evaluation order: Section 1 = twice NAT (manual NAT, ordered, `after-auto` goes last), Section 2 = auto NAT (object NAT) (ordered by ASA: static before dynamic, then by longest prefix), Section 3 = twice NAT with `after-auto`. First match wins, translated once per direction.
ACLs match the REAL (untranslated) IP in 8.3+ (pre-8.3 they matched the translated/global IP) - key conversion nuance.
### 9.1 Auto NAT (object NAT; embedded in object network)
```
object network WEB-SRV
 host 10.1.1.10
 nat (inside,outside) static 203.0.113.10
object network WEB-SRV-PAT
 host 10.1.1.11
 nat (inside,outside) static interface service tcp 80 8080
object network INSIDE-NET
 subnet 10.1.1.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network PAT-POOL-RNG
 range 203.0.113.50 203.0.113.60
object network INSIDE2
 subnet 10.2.0.0 255.255.0.0
 nat (inside,outside) dynamic PAT-POOL-RNG
object network INSIDE3
 subnet 10.3.0.0 255.255.0.0
 nat (inside,outside) dynamic 203.0.113.99
object network INSIDE4
 subnet 10.4.0.0 255.255.0.0
 nat (inside,any) dynamic interface
object network INSIDE5
 subnet 10.5.0.0 255.255.0.0
 nat (inside,outside) static 203.0.113.0 net-to-net? ! (static to subnet: `static 192.0.2.0` 1:1 for subnet object, no extra keyword)
 nat (inside,outside) static NAMED-MAPPED-OBJ
 nat (inside,outside) static 203.0.113.10 dns
 nat (inside,outside) dynamic interface dns
 nat (inside,outside) dynamic pat-pool POOL-OBJ [round-robin] [extended] [flat [include-reserve]]
```
Syntax: `nat [(real_ifc,mapped_ifc)] {static mapped_inline_host_ip|mapped_obj|interface|any [net-to-net] [dns] [no-proxy-arp] [route-lookup] [service {tcp|udp|sctp} real_port mapped_port] | dynamic {mapped_obj|interface|[pat-pool mapped_obj [round-robin] [extended] [flat [include-reserve]]]} [interface [ipv6]] [dns]}`. Interfaces `(inside,outside)`; default `(any,any)` if the parens omitted. Real address = the object's own value. Semantics:
- `static <ip>` host: 1:1 (bidirectional): maps both directions. For a subnet object `static <subnet-obj>` = net-to-net 1:1.
- `static interface service tcp 80 8080` = port forward: outside iface IP:8080 -> inside host:80. ORDER: `service <proto> <real_port> <mapped_port>` (real first). Ports may be names or numbers.
- `dynamic interface` = PAT to egress interface IP (interface masquerade).
- `dynamic <obj>` = dynamic NAT pool (obj = range/subnet/host; host mapped = PAT to one IP).
### 9.2 Twice NAT (manual NAT)
```
nat (inside,outside) source static REAL REAL destination static REMOTE REMOTE   ! identity NAT / VPN exemption
nat (inside,outside) source static SRV-REAL SRV-MAPPED
nat (inside,outside) source static SRV-REAL SRV-MAPPED service HTTP8080 HTTP80
nat (inside,outside) source dynamic INSIDE-NET interface
nat (inside,outside) source dynamic any interface
nat (inside,outside) source dynamic INSIDE-NET POOL-OBJ
nat (inside,outside) source dynamic INSIDE-NET interface destination static DST-MAPPED DST-REAL
nat (inside,outside) 1 source static A B                        ! line number
nat (inside,outside) after-auto source dynamic any interface
nat (inside,outside) source static A B inactive description text
nat (inside,outside) source static A B no-proxy-arp route-lookup unidirectional
nat (inside,outside) source dynamic any pat-pool PL interface? 
nat (inside,outside) source static obj1 obj2 net-to-net
nat (inside,outside) source static any any destination static VPN-NET VPN-NET no-proxy-arp route-lookup   ! typical VPN NAT-exempt
```
Syntax: `nat [(real_ifc,mapped_ifc)] [line | after-auto] source {static real_obj mapped_obj [net-to-net] | dynamic real_obj {mapped_obj|interface|pat-pool ...} [interface [ipv6]]} [destination static mapped_dest_obj real_dest_obj] [service real_svc mapped_svc] [dns] [unidirectional] [inactive] [description d] [no-proxy-arp] [route-lookup]`.
- Order of objects: source: `static REAL MAPPED`. destination: `static MAPPED_DEST REAL_DEST` (note: mapped first for destination).
- `service REAL_SVC MAPPED_SVC`: service objects (not groups), real then mapped.
- Identity NAT (`static X X`): no translation (exempt), used for VPN or hairpin.
- `after-auto` places rule in section 3. `line N` is a position in section 1 (in saved config, appears as `nat (a,b) <n> ...`? Saved config shows rules in order without line numbers in most versions - UNVERIFIED).
- Parser rule: tokens after `source` are `static|dynamic` then names; for `dynamic ... interface` the literal word `interface` as mapped.
### 9.3 Static PAT port-forward patterns (what to convert)
(a) Auto NAT: `nat (inside,outside) static interface service tcp 3389 3389` or `static 203.0.113.5 service tcp 443 8443`.
(b) Twice NAT: `nat (inside,outside) source static SRV SRV-PUB service TCP-80 TCP-8080`.
Typically accompanied by `access-list OUTSIDE_IN permit tcp any host <REAL ip> eq 3389` (8.3+: ACL on REAL IP; objects) - pre-8.3 ACL used the mapped IP.
### 9.4 Pre-8.3 NAT -> see section 12.
### 9.5 Legacy/other: `nat (inside) 0 access-list X` (nat-exempt, pre-8.3), `policy NAT`, `nat control` (obsolete), `sysopt noproxyarp`. Flag.

## 10. Routing
```
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
route inside 10.50.0.0 255.255.0.0 10.0.0.254 1
route outside 198.51.100.0 255.255.255.0 203.0.113.9 5 track 1
route inside 10.60.0.0 255.255.0.0 10.0.0.253 1 tunneled
ipv6 route outside ::/0 2001:db8::1
```
- Form: `route <nameif> <net> <mask> <gateway> [<metric 1-255, default 1>] [track N] [tunneled]`. Default route = 0.0.0.0 0.0.0.0 (also `0 0`: `route outside 0 0 203.0.113.1` is accepted shorthand and shown as `0.0.0.0 0.0.0.0` in config). Metric = AD-like distance (1 default). `tunneled` = tunnel default gateway for VPN: flag.
- Other: `router ospf/eigrp/rip/bgp`: dynamic routing, report only. `sla monitor`/`track`: report. ECMP across interfaces.
- Connected networks are implicit (from `ip address`).

## 11. VPN (site-to-site summary)
### 11.1 IKEv1 (legacy; 8.x and 9.x)
```
crypto ikev1 enable outside
crypto ikev1 policy 10
 authentication pre-share
 encryption aes-256
 hash sha
 group 5
 lifetime 86400
crypto ipsec ikev1 transform-set TS-AES esp-aes-256 esp-sha-hmac
crypto ipsec security-association lifetime seconds 28800
crypto map OUTSIDE_MAP 10 match address VPN_ACL
crypto map OUTSIDE_MAP 10 set peer 198.51.100.1
crypto map OUTSIDE_MAP 10 set ikev1 transform-set TS-AES
crypto map OUTSIDE_MAP 10 set pfs group5
crypto map OUTSIDE_MAP 10 set security-association lifetime seconds 28800
crypto map OUTSIDE_MAP interface outside
tunnel-group 198.51.100.1 type ipsec-l2l
tunnel-group 198.51.100.1 ipsec-attributes
 ikev1 pre-shared-key *****
```
Pre-8.4: `crypto isakmp enable outside`, `crypto isakmp policy 10`, `crypto ipsec transform-set X esp-aes esp-sha-hmac`, `crypto map M 10 set transform-set X`, `tunnel-group x ipsec-attributes` / ` pre-shared-key *`.
### 11.2 IKEv2
```
crypto ikev2 policy 10
 encryption aes-256
 integrity sha256
 group 14
 prf sha256
 lifetime seconds 86400
crypto ipsec ikev2 ipsec-proposal PROP1
 protocol esp encryption aes-256
 protocol esp integrity sha-256
crypto map OUTSIDE_MAP 20 match address VPN_ACL2
crypto map OUTSIDE_MAP 20 set peer 198.51.100.2
crypto map OUTSIDE_MAP 20 set ikev2 ipsec-proposal PROP1
crypto ikev2 enable outside
tunnel-group 198.51.100.2 type ipsec-l2l
tunnel-group 198.51.100.2 ipsec-attributes
 ikev2 local-authentication pre-shared-key *****
 ikev2 remote-authentication pre-shared-key *****
```
- Summary mapping: Phase1 = ike policy (enc, hash/integrity, DH group, lifetime); Phase2 = transform-set/ipsec-proposal; local/remote subnets = the ACL named in `match address` (src = local, dst = remote); peer = `set peer`; PSK from tunnel-group (masked in show run: `*****`; real value only via `more system:running-config`).
- Crypto map applies to interface via `crypto map NAME interface <nameif>`. Multiple peers per entry: `set peer A B`. `set nat-t-disable`, `set reverse-route`, `crypto map NAME 10 set connection-type`.
- VTI: `interface Tunnel1` with `tunnel source/destination/mode ipsec ipv4`, `tunnel protection ipsec profile X` (9.7+): route-based; map to route-based IPsec.
- Group aliases: tunnel-group names equal peer IP for L2L.

## 12. Pre-8.3 differences (ASA 7.x/8.0-8.2, PIX)
- No `object network`/`object service`. Only `object-group` + `name`.
- NAT: `nat (inside) 1 10.1.1.0 255.255.255.0` + `global (outside) 1 interface` or `global (outside) 1 203.0.113.50-203.0.113.60` (dynamic NAT/PAT pair by id; id 0 = nat-exempt). `nat (inside) 0 access-list NONAT`. Static: `static (inside,outside) 203.0.113.10 10.1.1.10 netmask 255.255.255.255` (NOTE order: MAPPED first then REAL; reversed from 8.3 in other ways). Port forward: `static (inside,outside) tcp interface 80 10.1.1.10 8080 netmask 255.255.255.255` (mapped port, real IP, real port). `static (inside,outside) tcp 203.0.113.10 www 10.1.1.10 www netmask 255.255.255.255`.
- ACLs reference MAPPED (global) addresses for inbound-from-outside rules: after conversion, translate each ACL destination through the static table to REAL.
- Others same: `access-list ... extended permit ...`, `access-group`, `route`. Old ACL lines may have `access-list X permit ...` (no `extended` keyword = extended default when protocol follows) and `access-list X deny ip any any`. Treat missing `extended` as extended if next token is a protocol.
- `fixup protocol` -> inspect. `isakmp`/`crypto isakmp` for IKEv1 (see 11.1). `sysopt connection permit-ipsec` (VPN traffic bypasses interface ACLs; `sysopt connection permit-vpn` in 8.3+).
- Detect by `ASA Version` major.minor < 8.3 or presence of `nat (inside) N` + `global`.

## 13. Remote-access VPN / users summary
```
webvpn
 enable outside
 anyconnect image disk0:/anyconnect-win-4.10.bin 1
 anyconnect enable
 tunnel-group-list enable
group-policy GP-RA internal
group-policy GP-RA attributes
 vpn-tunnel-protocol ssl-client ikev2
 split-tunnel-policy tunnelspecified
 split-tunnel-network-list value SPLIT
 dns-server value 10.1.1.53
 default-domain value corp.local
tunnel-group RA-PROFILE type remote-access
tunnel-group RA-PROFILE general-attributes
 address-pool VPN-POOL
 authentication-server-group LDAP
 default-group-policy GP-RA
tunnel-group RA-PROFILE webvpn-attributes
 group-alias RA enable
ip local pool VPN-POOL 192.168.50.10-192.168.50.100 mask 255.255.255.0
aaa-server LDAP protocol ldap
aaa-server LDAP (inside) host 10.1.1.53
username bob password $sha512$... pbkdf2 privilege 15
username alice password XXXXXXXX encrypted privilege 0
username svc attributes
 vpn-group-policy GP-RA
```
- Report only: remote-access profiles (tunnel-group name, group-policy, pool, auth server). `username <name> password <hash> [encrypted|nt-encrypted|pbkdf2] [privilege N]`; hashes are NOT portable -> users listed by name only; passwords must be reset on target.
- `aaa-server`, `aaa authentication ...` : report only.

## 14. Well-known port/protocol names (ASA literal values) CONFIRMED (Cisco ASA 9.2 ref-ports, fetched)
Protocol literals (number): ah=51 eigrp=88 esp=50 gre=47 icmp=1 icmp6=58 igmp=2 igrp=9 ip=0 ipinip=4 ipsec=50 nos=94 ospf=89 pcp=108 pim=103 pptp=47 snp=109 tcp=6 udp=17. (`ip` = any protocol.)

TCP/UDP literals (name = port/proto; port on both tcp and udp when listed so):
aol=5190/tcp bgp=179/tcp biff=512/udp bootpc=68/udp bootps=67/udp chargen=19/tcp citrix-ica=1494/tcp cmd=514/tcp ctiqbe=2748/tcp daytime=13/tcp discard=9/tcp+udp domain=53/tcp+udp dnsix=195/udp echo=7/tcp+udp exec=512/tcp finger=79/tcp ftp=21/tcp ftp-data=20/tcp gopher=70/tcp https=443/tcp h323=1720/tcp hostname=101/tcp ident=113/tcp imap4=143/tcp irc=194/tcp isakmp=500/udp kerberos=750/tcp+udp klogin=543/tcp kshell=544/tcp ldap=389/tcp ldaps=636/tcp lpd=515/tcp login=513/tcp lotusnotes=1352/tcp mobile-ip=434/udp nameserver=42/udp netbios-ns=137/udp netbios-dgm=138/udp netbios-ssn=139/tcp nntp=119/tcp ntp=123/udp pcanywhere-status=5632/udp pcanywhere-data=5631/tcp pim-auto-rp=496/tcp+udp pop2=109/tcp pop3=110/tcp pptp=1723/tcp radius=1645/udp radius-acct=1646/udp rip=520/udp secureid-udp=5510/udp smtp=25/tcp snmp=161/udp snmptrap=162/udp sqlnet=1521/tcp ssh=22/tcp sunrpc(rpc)=111/tcp+udp syslog=514/udp tacacs=49/tcp+udp talk=517/tcp+udp telnet=23/tcp tftp=69/udp time=37/udp uucp=540/tcp who=513/udp whois=43/tcp www=80/tcp xdmcp=177/udp

Notes:
- No `rdp` literal (use 3389), no `dns` (use `domain`), no `http` (use `www`), no `ftps`/`imaps`/`pop3s` (numbers).
- Additional literals seen in other ASA versions (UNVERIFIED, not in the fetched table): cifs=3020/tcp+udp, rsh=514/tcp, rtsp=554/tcp, sip=5060/tcp+udp, pop3s, imap4s, smtps? (not sure), ssh etc. Parser fallback: unknown name -> report as unresolved, never guess.
- The table says kerberos=750 (ASA literal; real Kerberos is 88) and radius=1645/1646 (legacy ports). A converter should map the literal to the NUMBER the ASA uses, not to the IANA service name.
- Port conflicts: `domain` is tcp+udp 53; when a rule is `tcp ... eq domain` use tcp only, udp -> udp.
- ICMP type literals (name=type): echo-reply=0 unreachable=3 source-quench=4 redirect=5 alternate-address=6 echo=8 router-advertisement=9 router-solicitation=10 time-exceeded=11 parameter-problem=12 timestamp-request=13 timestamp-reply=14 information-request=15 information-reply=16 mask-request=17 mask-reply=18 conversion-error=31 mobile-redirect=32. ICMPv6 names: echo-request=128 echo-reply=129, packet-too-big=2, time-exceeded=3, parameter-problem=4, membership-query=130, membership-report=131, membership-reduction=132, router-solicitation=133, router-advertisement=134, neighbor-solicitation=135, neighbor-advertisement=136, neighbor-redirect=137 (UNVERIFIED).

## 15. Time ranges
```
time-range BIZ
 periodic weekdays 08:00 to 17:00
 absolute start 08:00 1 January 2025 end 17:00 31 December 2025
```
Report; map to schedule on target.

## 16. FTD (Firepower Threat Defense) LINA CLI
- FTD runs an ASA-derived data plane (LINA). `show running-config` in the FTD diagnostic CLI (`system support diagnostic-cli`, or `connect ftd` then `> show running-config` in newer versions) outputs ASA-like text: `interface`, `nameif`, `object network`, `nat`, `route`, `access-list`, `access-group`, `crypto map`. So the SAME parser works for the interface/object/NAT/route/crypto subset (CONFIRMED conceptually from Cisco FTD docs; UNVERIFIED on exact output of a given version).
- Access Control Policy (ACP) is NOT in LINA as ASA-style rules: FTD pushes the ACP to Snort + LINA as `access-list CSM_FW_ACL_ advanced permit ...` (note `advanced` instead of `extended`) with `access-list CSM_FW_ACL_ remark rule-id 268435456: ACCESS POLICY: MyPolicy - Mandatory/1` and `remark rule-id N: L7 RULE: name` lines. Rules reference `object-group` names like `FMC_INLINE_src_rule_268435456`, `FMC_INLINE_dst_rule_...`, `FMC_INLINE_svc_rule_...` and `object network`/`object-group network` auto-generated names. Application, URL, user, ISE/SGT, intrusion and file conditions are NOT in LINA (they live in Snort `show access-control-config`), so rules with L7 conditions appear as `permit ip any any` (trust/allow to Snort) and are lossy.
- `access-group CSM_FW_ACL_ global` (one global ACL), not per-interface.
- NAT policies show as `nat (inside,outside) source ...` twice NAT and `object network`+`nat` auto NAT with FMC-generated names (`FMC_NAT_...`? UNVERIFIED).
- Preferred input for FTD is FMC API / `show access-control-config` (full rules incl. L7, zones). Recommended message: "FTD LINA output is partial: policy rules appear but application/URL/IPS/user conditions are lost; use FMC export for full fidelity."
- Parser consequences: accept `access-list X advanced permit|deny`, treat `advanced` like `extended`; parse `remark rule-id N: <name>` as rule name/comment; resolve `FMC_INLINE_*` groups normally.

## 17. Parser design notes for Rewire
1. Line model: strip trailing spaces, drop `!` and `:` comment lines, group by top-level line (no leading space) + following lines with leading space. Special: `names` followed by unindented `name ...` lines; `crypto map`, `route`, `access-list`, `nat` are single-line top-level.
2. Passes: (a) names table, (b) interfaces (nameif->iface), (c) object network/service, (d) object-groups (resolve nested lazily), (e) access-list per name, (f) access-group bindings, (g) NAT (auto from object blocks; twice from top-level `nat`), (h) routes, (i) crypto/tunnel-group.
3. Resolve every ACL rule to (src set, dst set, service set, action, log, disabled, comment, interface/direction via access-group, line order).
4. Zone model: nameif = zone; ACL bound `in interface X` => srczone X, dstzone any (ASA can't tell dst zone from ACL; derive from route lookup of dst or use "any"); global ACL => any/any.
5. Report as unconvertible: time-range, user/security-group matches, FQDN objects (convert if target supports), identity NAT subtleties, `inactive` (convert as disabled), inspect/policy-map, QoS, failover, multi-context, VPN RA, dynamic routing.
6. Test inputs: write a synthetic config exercising every form in sections 3-11, plus pre-8.3 variants, plus FTD `advanced`/`CSM_FW_ACL_`.

## Confidence summary
- CONFIRMED (fetched): port/protocol/ICMP literal tables (sec 14, source: cisco.com ASA 9.2 "Addresses, Protocols, and Ports" page).
- UNVERIFIED (from knowledge; cisco.com command-reference fetches failed): all syntax in sections 1-13, 15-16. Highest-risk details to re-test on real configs: NAT `service` ordering, `after-auto`/line number display in saved config, `access-list ... advanced` for FTD, `more system:running-config` behavior on current 9.x, `any` vs `any4` semantic in 9.x, cifs/sip/rtsp literals.
