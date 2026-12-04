"""What Ark carries per vendor pair (F2). Filled from what the code does today, not from marketing:
FortiGate -> FortiGate = convert.py (full-config copy); the other pairs = reader -> model.py -> writer
(fortigate_ir.py, sophos.py, asa.py, paloalto.py, huawei.py, sonicwall.py read/write). Writer only notes it -> Manual;
not read at all -> Not supported. The 9 FortiGate / Sophos / ASA pairs are written out by hand (_T, _A); every pair
with PAN-OS, Huawei or SonicWall is the reader's row (_RD) combined with the writer's row (_WR): the worse status wins.

SUPPORT[(src, tgt)] = [(feature, status, detail)]; rows(src, tgt, counts) adds the per-file count.
"""
import re
S, P, M, N = "Supported", "Partial", "Manual", "Not supported"
VENDORS = ("fortigate", "sophos", "asa", "paloalto", "huawei", "sonicwall")
_HAND = (("fortigate", "fortigate"), ("fortigate", "sophos"), ("sophos", "fortigate"), ("sophos", "sophos"),
         ("asa", "fortigate"), ("asa", "sophos"), ("fortigate", "asa"), ("sophos", "asa"), ("asa", "asa"))
PAIRS = _HAND + tuple((s, t) for s in VENDORS for t in VENDORS if (s, t) not in _HAND)

_SO_VPN = "policy-based site-to-site, imported inactive; key typed on Review, else placeholder (any/any route-based by hand)"   # sophos.py _Writer.vpns
# feature: (FGT->FGT, FGT->Sophos, Sophos->FGT, Sophos->Sophos), each (status, detail)
_T = {
    "Interfaces and VLANs": ((S, "copied; ports remapped; hardware keys from the new model"),
                             (P, "physical + VLAN, IPv4 static/DHCP, imported OFF by default; secondary IPs, PPPoE by hand"),
                             (P, "physical + VLAN, IPv4 static/DHCP; alias IPs, PPPoE login by hand"),
                             (P, "physical + VLAN, imported OFF by default; alias IPs, PPPoE by hand")),
    "Aggregates": ((S, "copied; members remapped"), (M, "create the LAG by hand; rules keep its zone"),
                   (S, "LAG -> aggregate of the mapped members"), (M, "create the LAG by hand; rules keep its zone")),
    "Zones": ((S, "copied; members remapped"), (P, "zone per mapped interface; new zones get ping/DNS access only"),
              (S, "system zone of the mapped ports"), (P, "zone per mapped interface; new zones get ping/DNS access only")),
    "Static routes": ((S, "copied; interfaces remapped"), (S, "IPv4, gateway or mapped interface"),
                      (P, "IPv4 unicast; blackhole and IPv6 routes noted"), (P, "IPv4 unicast; blackhole and IPv6 routes noted")),
    "Policy routes": ((S, "copied; interfaces remapped"), (M, "listed in notes"), (N, ""), (N, "")),
    "SD-WAN": ((S, "members, zones, rules, health checks copied"), (P, "SD-WAN zones -> plain zones; rules, health checks noted"),
               (N, ""), (N, "")),
    "Address objects": ((S, "copied"), (S, "host, subnet, range -> IPHost"), (S, "host, subnet, range"), (S, "host, subnet, range")),
    "FQDN and geography objects": ((S, "copied"), (P, "FQDN -> FQDNHost; geography noted"),
                                   (P, "FQDN; country groups, MAC hosts noted"), (P, "FQDN; country groups, MAC hosts noted")),
    "Address groups": ((S, "copied"), (P, "flattened (no nesting); FQDN members in a separate group"),
                       (S, "addrgrp"), (P, "flattened; FQDN members in a separate group")),
    "Service objects": ((S, "copied"), (S, "TCP/UDP/ICMP/IP protocol"), (S, "custom services"), (S, "TCP/UDP/ICMP/IP protocol")),
    "Service groups (nested)": ((S, "copied"), (P, "flattened (no nesting)"), (S, "service groups"), (P, "flattened")),
    "Schedules": ((S, "copied"), (M, "rules that use one are written disabled"), (M, "rules that use one are written disabled"),
                  (M, "rules that use one are written disabled")),
    "Firewall rules": ((S, "copied; interfaces remapped; ids kept"), (S, "zones from the map; negation as exclusions; user rules disabled"),
                       (S, "policies; user rules written disabled"), (S, "user rules written disabled")),
    "Source NAT": ((S, "copied"), (P, "policy NAT -> linked NAT rule (MASQ or pool)"),
                   (P, "-> policy NAT on matching rules; others noted"), (P, "NAT rules; check order")),
    "Destination NAT / VIP": ((S, "copied"), (P, "VIP -> DNAT rule + public host"), (P, "DNAT -> VIP; port forwards"),
                              (P, "DNAT rules; check order")),
    "Central NAT": ((S, "copied"), (P, "single-entry central SNAT -> NAT rule; others noted"), (P, "written as policy NAT"),
                    (N, "")),
    "IP pools": ((S, "copied"), (P, "one IP host or range"), (P, "IP pool, overload"), (P, "one IP host or range")),
    "IPsec site-to-site": ((S, "copied; ENC keys load only with private-data-encryption off"), (P, _SO_VPN),
                           (P, "written with a RANDOM key: enter the real key"), (P, _SO_VPN)),
    "SSL VPN": ((P, "copied; tunnel mode removed on 7.6.3+ (noted)"), (M, "noted"), (N, ""), (N, "")),
    "Dial-up VPN": ((S, "copied"), (M, "noted"), (M, "not written; noted"), (M, "noted")),
    "Users and groups": ((S, "copied with ENC passwords"), (M, "names only; user rules disabled"),
                         (M, "names only; user rules disabled"), (M, "names only; user rules disabled")),
    "LDAP/RADIUS servers": ((S, "copied; ENC secrets"), (N, ""), (N, ""), (N, "")),
    "Security profiles": ((S, "copied; version rules applied"), (M, "listed per rule; set inspection by hand"),
                          (M, "names listed per rule; add profiles by hand"), (M, "names listed per rule")),
    "DHCP servers": ((S, "copied; interfaces remapped"), (M, "noted"), (N, ""), (N, "")),
    "DNS": ((S, "copied"), (N, ""), (N, ""), (N, "")),
    "NTP": ((S, "copied"), (N, ""), (N, ""), (N, "")),
    "Admin accounts": ((S, "copied; lock-out check"), (N, ""), (N, ""), (N, "")),
    "Certificates": ((P, "imported certs copied; the new box keeps its own"), (N, ""), (N, ""), (N, "")),
    "HA": ((P, "file A/B: copied, heartbeat remapped; not in CLI scripts"), (N, ""), (N, ""), (N, "")),
    "SNMP": ((S, "copied"), (N, ""), (N, ""), (N, "")),
    "Logging": ((S, "copied"), (N, ""), (N, ""), (N, "")),
    "Dynamic routing (OSPF/BGP)": ((S, "copied; interfaces remapped"), (M, "noted"), (N, ""), (N, "")),
}
# Cisco ASA pairs: (ASA->FGT, ASA->Sophos, FGT->ASA, Sophos->ASA, ASA->ASA). ASA reader: running-config 8.3+;
# ASA writer: CLI script per section (nameif/level from the map).
_ASA_IF = "physical + subinterface, nameif/level from the map, IPv4 static/DHCP; PPPoE by hand"
_ASA_VPN = "crypto map + tunnel-group for real selectors (key typed on Review, else RANDOM); any/any route-based tunnels by hand"
_A = {
    "Interfaces and VLANs": ((P, "physical + subinterfaces, IPv4 static/DHCP; standby and IPv6 addresses noted"),
                             (P, "physical + subinterfaces, imported OFF by default; standby and IPv6 noted"),
                             (P, _ASA_IF), (P, _ASA_IF), (P, _ASA_IF)),
    "Aggregates": ((S, "port-channel -> aggregate of the mapped members"), (M, "create the LAG by hand; rules keep its zone"),
                   (M, "add member ports with channel-group by hand"), (M, "add member ports with channel-group by hand"),
                   (M, "add member ports with channel-group by hand")),
    "Zones": ((N, "ASA traffic zones not read; target interfaces from the map"),
              (P, "zone per mapped interface (ASA has none); new zones get ping/DNS access only"),
              (P, "zones expanded to their member interfaces (ASA has no zones)"),
              (P, "zones expanded to their member interfaces (ASA has no zones)"), (N, "")),
    "Static routes": ((P, "IPv4; tunneled default, SLA tracking and IPv6 noted"), (P, "IPv4; tunneled default, SLA tracking and IPv6 noted"),
                      (P, "IPv4 with gateway; blackhole and interface-only routes noted"),
                      (P, "IPv4 with gateway; blackhole and interface-only routes noted"), (P, "IPv4; tunneled default and tracking noted")),
    "Policy routes": ((N, ""), (N, ""), (M, "listed in notes"), (N, ""), (N, "")),
    "SD-WAN": ((N, ""), (N, ""), (P, "members kept as interfaces; SD-WAN rules, health checks noted"), (N, ""), (N, "")),
    "Address objects": ((S, "host, subnet, range; names and inline addresses"), (S, "host, subnet, range -> IPHost"),
                        (S, "host, subnet, range -> object network"), (S, "host, subnet, range -> object network"),
                        (S, "host, subnet, range")),
    "FQDN and geography objects": ((P, "FQDN; IPv6 objects noted"), (P, "FQDN -> FQDNHost; IPv6 objects noted"),
                                   (P, "FQDN -> fqdn object; geography left out"), (P, "FQDN -> fqdn object; country groups left out"),
                                   (P, "FQDN; IPv6 objects noted")),
    "Address groups": ((S, "object-group network (nested)"), (P, "flattened (no nesting)"),
                       (S, "object-group network (nested)"), (S, "object-group network"), (S, "object-group network (nested)")),
    "Service objects": ((S, "object service, inline ports, port groups"), (S, "TCP/UDP/ICMP/IP protocol"),
                        (S, "object service"), (S, "object service"), (S, "object service, inline ports")),
    "Service groups (nested)": ((S, "service, port and protocol groups"), (P, "flattened (no nesting)"),
                                (S, "object-group service"), (P, "object-group service (Sophos groups are flat)"),
                                (S, "object-group service")),
    "Schedules": ((M, "time-range rules are written disabled"), (M, "time-range rules are written disabled"),
                  (M, "rules that use one are written inactive"), (M, "rules that use one are written inactive"),
                  (M, "time-range not carried; rules written inactive")),
    "Firewall rules": ((P, "interface ACLs -> policies; destination interface from routes; out ACLs partly disabled"),
                       (P, "interface ACLs -> rules; destination zone from routes; out ACLs partly disabled"),
                       (P, "ACL per source interface; destination interface not expressible (noted)"),
                       (P, "ACL per source interface; destination zone not expressible (noted)"),
                       (P, "bound ACLs re-written per mapped nameif; out ACLs partly disabled")),
    "Source NAT": ((P, "object/twice dynamic NAT -> policy NAT on matching rules; others noted"), (P, "object/twice dynamic NAT -> SNAT rules"),
                   (P, "twice NAT after-auto; service-scoped SNAT by hand"), (P, "twice NAT after-auto; service-scoped SNAT by hand"),
                   (P, "object/twice dynamic NAT; order kept")),
    "Destination NAT / VIP": ((P, "static NAT and static PAT -> VIP"), (P, "static NAT and static PAT -> DNAT rule"),
                              (P, "VIP -> object static NAT / static PAT (one port per rule)"),
                              (P, "DNAT -> object static NAT / static PAT (one port per rule)"), (P, "object static NAT / static PAT")),
    "Central NAT": ((P, "twice NAT read in order; translate-both noted"), (P, "twice NAT read in order; translate-both noted"),
                    (P, "central SNAT -> twice NAT after-auto"), (N, ""), (P, "twice NAT; translate-both noted")),
    "IP pools": ((P, "dynamic NAT pools -> IP pool"), (P, "one IP host or range"), (P, "PAT pool"), (P, "PAT pool"), (P, "PAT pool")),
    "IPsec site-to-site": ((P, "crypto map -> tunnel; RANDOM key unless typed on Review"), (P, _SO_VPN),
                           (P, _ASA_VPN), (P, _ASA_VPN), (P, "crypto map + tunnel-group; key typed on Review, else RANDOM")),
    "SSL VPN": ((M, "AnyConnect/webvpn noted"), (M, "AnyConnect/webvpn noted"), (M, "noted"), (N, ""), (M, "AnyConnect/webvpn noted")),
    "Dial-up VPN": ((M, "dynamic crypto maps noted"), (M, "dynamic crypto maps noted"), (M, "noted"), (M, "noted"),
                    (M, "dynamic crypto maps noted")),
    "Users and groups": ((M, "names only; identity rules disabled"), (M, "names only; identity rules disabled"),
                         (M, "not written; user rules written inactive"), (M, "not written; user rules written inactive"),
                         (M, "names only")),
    "LDAP/RADIUS servers": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "Security profiles": ((M, "inspection policies noted"), (M, "inspection policies noted"), (M, "dropped; listed per rule"),
                          (M, "dropped; listed per rule"), (M, "inspection policies noted")),
    "DHCP servers": ((M, "noted"), (M, "noted"), (M, "noted"), (N, ""), (M, "noted")),
    "DNS": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "NTP": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "Admin accounts": ((M, "usernames listed under users; passwords not carried"), (M, "usernames listed under users; passwords not carried"),
                       (N, ""), (N, ""), (M, "usernames listed under users; passwords not carried")),
    "Certificates": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "HA": ((M, "failover noted"), (M, "failover noted"), (N, ""), (N, ""), (M, "failover noted")),
    "SNMP": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "Logging": ((N, ""), (N, ""), (N, ""), (N, ""), (N, "")),
    "Dynamic routing (OSPF/BGP)": ((M, "noted; rule interfaces from static and connected routes only"),
                                   (M, "noted; rule zones from static and connected routes only"), (M, "noted"), (N, ""),
                                   (M, "noted; rule interfaces from static and connected routes only")),
}
SUPPORT = {p: [(f, *(v + _A[f])[i]) for f, v in _T.items()] for i, p in enumerate(_HAND)}

# Readers (file -> model), per feature: (FortiGate, Sophos, ASA, PAN-OS, Huawei, SonicWall). Manual / Not supported here
# means the model never holds it, so that row stands whatever the target.
_n = (N, "")
_RD = {
    "Interfaces and VLANs": ((P, "physical + VLAN, IPv4 static/DHCP; secondary IPs, PPPoE login noted"),
                             (P, "physical + VLAN, IPv4 static/DHCP; alias IPs, PPPoE login noted"),
                             (P, "physical + subinterfaces, IPv4 static/DHCP; standby and IPv6 noted"),
                             (P, "layer 3 ethernet + subinterfaces, IPv4 static/DHCP; secondary IPs, layer 2 / vwire noted"),
                             (P, "physical + dot1q subinterfaces, IPv4 static/DHCP/PPPoE; secondary IPs, VRFs noted"),
                             (P, "interfaces + VLANs, IPv4 static/DHCP; IPv6 noted")),
    "Aggregates": ((S, "aggregate with members"), (S, "LAG with members"), (S, "port-channel with members"),
                   (S, "aggregate-ethernet with members"), (S, "Eth-Trunk with members"), _n),
    "Zones": ((S, "zones with members"), (S, "zones of the ports"), (P, "ASA has none: zone per mapped interface"),
              (S, "layer 3 zones with members"), (S, "security zones with members"), (S, "zones and their interfaces")),
    "Static routes": ((P, "IPv4; blackhole and IPv6 noted"), (P, "IPv4 unicast; blackhole and IPv6 noted"),
                      (P, "IPv4; tunneled default, SLA tracking and IPv6 noted"),
                      (P, "IPv4 (virtual and logical routers); discard and IPv6 noted"), (P, "IPv4; NULL0 and VRF routes noted"),
                      (P, "IPv4 from undocumented .exp keys (check each); policy-based routes noted")),
    "Policy routes": ((M, "listed in notes"), _n, _n, (M, "PBF rulebase noted"), (M, "noted"), (M, "noted")),
    "SD-WAN": ((P, "members as zones; SD-WAN rules, health checks noted"), _n, _n, _n, _n, _n),
    "Address objects": ((S, "host, subnet, range"), (S, "host, subnet, range"), (S, "host, subnet, range; inline addresses"),
                        (S, "ip-netmask, ip-range; IPv6 and wildcards noted"), (S, "address-set entries; IPv6 and wildcards noted"),
                        (S, "host, network, range; MAC and IPv6 noted")),
    "FQDN and geography objects": ((S, "FQDN, geography"), (P, "FQDN; country groups, MAC hosts noted"), (P, "FQDN; IPv6 noted"),
                                   (P, "FQDN, region codes"), (P, "domain-set FQDN"), (P, "FQDN")),
    "Address groups": ((S, "nested"), (S, "IP host groups"), (S, "object-group network (nested)"),
                       (P, "static groups (nested); dynamic groups noted"), (S, "address-set groups (nested)"),
                       (S, "address groups (nested)")),
    "Service objects": ((S, "TCP/UDP/SCTP/ICMP/IP"), (S, "TCP/UDP/ICMP/IP protocol"), (S, "object service, inline ports"),
                        (S, "TCP/UDP/SCTP ports"), (S, "service-set TCP/UDP/SCTP/ICMP/IP"), (S, "TCP/UDP/ICMP/IP")),
    "Service groups (nested)": ((S, "nested"), (S, "service groups"), (S, "service, port and protocol groups"),
                                (S, "service groups (nested)"), (S, "service-set groups (nested)"), (S, "service groups (nested)")),
    "Schedules": ((P, "schedule per rule; recurring definitions read"), (P, "schedule name per rule"),
                  (P, "time-range per rule; simple periodic ones read"), (P, "schedule name per rule"),
                  (P, "time-range name per rule; definitions noted"), (P, "schedule name per rule")),
    "Firewall rules": ((S, "policies"), (S, "rules"), (P, "interface ACLs; destination interface from routes"),
                       (P, "security rules; App-ID read as services + note, URL category / HIP rules disabled"),
                       (P, "security-policy rules; application rules disabled"),
                       (P, "access rules (one zone pair each); built-in default rules not carried")),
    "Source NAT": ((S, "policy NAT, central SNAT"), (P, "SNAT rules"), (P, "object/twice dynamic NAT"),
                   (P, "dynamic-ip(-and-port), static-ip"), (P, "nat-policy easy-ip / address-group / no-nat"),
                   (P, "translated source")),
    "Destination NAT / VIP": ((S, "VIPs, port forwards"), (P, "DNAT rules"), (P, "static NAT and static PAT"),
                              (P, "destination translation; dynamic (FQDN) noted"), (P, "nat server, destination-nat"),
                              (P, "translated destination, reflexive")),
    "Central NAT": ((S, "central SNAT map in order"), _n, (P, "twice NAT in order; translate-both noted"),
                    (P, "NAT rulebase in order"), (P, "nat-policy in order"), (P, "NAT policies in order; both-way noted")),
    "IP pools": ((S, "IP pools"), (P, "one IP host or range"), (P, "dynamic NAT pools"), (P, "translated address lists"),
                 (P, "nat address-group (first section)"), (P, "translated-source objects")),
    "IPsec site-to-site": ((P, "phase 1/2 summary; ENC keys never carried"), (P, "summary; keys never carried"),
                           (P, "crypto map summary; keys never carried"), (P, "IKE gateway + tunnel summary; keys never read"),
                           (P, "ipsec policy and Tunnel + ipsec profile summary; keys never read"),
                           (P, "site-to-site and tunnel-interface summary; auth method and keys not read")),
    "SSL VPN": ((M, "noted"), _n, (M, "AnyConnect/webvpn noted"), (M, "GlobalProtect noted"), _n, _n),
    "Dial-up VPN": ((M, "noted"), (M, "noted"), (M, "dynamic crypto maps noted"), (M, "dynamic peers noted"),
                    (M, "IPsec templates noted"), (M, "GroupVPN noted")),
    "Users and groups": ((M, "names only"), (M, "names only"), (M, "names only"), (M, "source-user names only"),
                         (M, "noted; rules that use them say so"), (M, "noted; rules that use them say so")),
    "LDAP/RADIUS servers": (_n,) * 6,
    "Security profiles": ((M, "names per rule"), (M, "names per rule"), (M, "inspection policies noted"),
                          (M, "profile names per rule"), (M, "profile names per rule"), _n),
    "DHCP servers": ((M, "noted"), _n, (M, "noted"), (M, "noted"), _n, (M, "noted")),
    "DNS": (_n,) * 6, "NTP": (_n,) * 6,
    "Admin accounts": (_n, _n, (M, "usernames listed under users; passwords not carried"), _n, _n, _n),
    "Certificates": (_n,) * 6,
    "HA": (_n, _n, (M, "failover noted"), _n, (M, "HRP noted"), _n),
    "SNMP": (_n,) * 6, "Logging": (_n,) * 6,
    "Dynamic routing (OSPF/BGP)": ((M, "noted"), _n, (M, "noted; rule interfaces from static and connected routes only"),
                                   (M, "noted"), (M, "noted"), _n),
}
# Writers (model -> file), same order. Features missing here are not in the model: the reader's row stands.
_WR = {
    "Interfaces and VLANs": ((P, "IPv4 static/DHCP; alias IPs, PPPoE by hand"), (P, "imported OFF by default; PPPoE by hand"),
                             (P, "nameif/level from the map; PPPoE by hand"),
                             (P, "ethernetN/N + .tag subinterfaces, link-state down by default"),
                             (P, "dot1q subinterfaces, shutdown by default"), (P, "zone from the map, shutdown-port by default")),
    "Aggregates": ((S, "aggregate of the mapped members"), (M, "create the LAG by hand; rules keep its zone"),
                   (M, "add member ports with channel-group by hand"), (S, "aeN with aggregate-group members"),
                   (M, "written as one port; add Eth-Trunk members by hand"), (M, "written as one port; add members by hand")),
    "Zones": ((S, "zones of the mapped ports"), (P, "zone per mapped interface; new zones get ping/DNS access only"),
              (P, "expanded to their member interfaces"), (S, "zone per mapped interface"),
              (P, "trust/untrust/dmz or custom zones (unique priorities)"), (P, "built-in or custom zones from the map")),
    "Static routes": ((S, "IPv4"), (S, "IPv4, gateway or mapped interface"), (P, "with gateway; interface-only routes noted"),
                      (P, "virtual router default"), (P, "IPv4; routes into IPsec noted"), (P, "route-policy with gateway")),
    "Address objects": ((S, "address"), (S, "IPHost"), (S, "object network"), (S, "ip-netmask / ip-range"),
                        (S, "address-set"), (S, "address-object ipv4")),
    "FQDN and geography objects": ((S, "FQDN, geography"), (P, "FQDN -> FQDNHost; geography noted"),
                                   (P, "FQDN -> fqdn object; geography left out"), (P, "FQDN; countries as region codes in rules"),
                                   (M, "not written: create domain-sets by hand"), (P, "FQDN; countries not written")),
    "Address groups": ((S, "addrgrp (nested)"), (P, "flattened (no nesting); FQDN members in a separate group"),
                       (S, "object-group network (nested)"), (S, "static groups (nested)"), (S, "address-set groups"),
                       (S, "address-group (nested)")),
    "Service objects": ((S, "custom services"), (S, "TCP/UDP/ICMP/IP protocol"), (S, "object service"),
                        (P, "TCP/UDP/SCTP; ICMP and IP protocols as App-ID"), (S, "service-set"), (S, "service-object")),
    "Service groups (nested)": ((S, "service groups"), (P, "flattened (no nesting)"), (S, "object-group service"),
                                (S, "service groups"), (S, "service-set groups"), (S, "service-group (nested)")),
    "Schedules": ((P, "recurring schedules written; others disable the rule"), (M, "rules that use one are written disabled"),
                  (M, "rules that use one are written inactive"), (M, "rules that use one are written disabled"),
                  (M, "rules that use one are written disabled"), (M, "rules that use one are written disabled")),
    "Firewall rules": ((S, "policies"), (S, "zones from the map; negation as exclusions"),
                       (P, "ACL per source interface; destination interface not expressible"),
                       (P, "port-based (application any); ICMP rules split off"),
                       (P, "security-policy; negated rules disabled"), (P, "one access rule per zone pair; lists as groups")),
    "Source NAT": ((P, "policy NAT on matching rules; others noted"), (P, "linked / SNAT rules"), (P, "twice NAT after-auto"),
                   (P, "NAT rule per egress zone"), (P, "nat-policy easy-ip / address-group"), (P, "nat-policy translated-source")),
    "Destination NAT / VIP": ((P, "VIPs, port forwards"), (P, "DNAT rule + public host"),
                              (P, "object static NAT / static PAT (one port per rule)"),
                              (P, "destination translation; port changes warned"), (P, "nat server; port changes warned"),
                              (P, "nat-policy translated-destination")),
    "Central NAT": ((P, "written as policy NAT"), (P, "single-entry SNAT -> NAT rule; others noted"), (P, "twice NAT after-auto"),
                    (P, "NAT rulebase in order"), (P, "nat-policy in order"), (P, "NAT policies, priority in order")),
    "IP pools": ((P, "IP pool"), (P, "one IP host or range"), (P, "PAT pool"), (P, "translated addresses"),
                 (P, "nat address-group"), (P, "translated-source object")),
    "IPsec site-to-site": ((P, "RANDOM key unless typed on Review"), (P, _SO_VPN),
                           (P, "crypto map + tunnel-group; key typed on Review, else RANDOM"),
                           (P, "IKE gateway + tunnel; key typed on Review, else RANDOM"),
                           (P, "policy-based IPsec for real selectors (any/any route-based by hand); key typed on Review, else RANDOM"),
                           (P, "site-to-site VPN policy, one proposal per phase; key typed on Review, else RANDOM and disabled (any remote / route-based by hand)")),
    "Users and groups": ((M, "user rules written disabled"), (M, "user rules written disabled"),
                         (M, "user rules written inactive"), (M, "user rules written disabled"),
                         (M, "user rules written disabled"), (M, "user rules written disabled")),
    "Security profiles": ((M, "add profiles by hand"), (M, "set inspection by hand"), (M, "dropped; listed per rule"),
                          (M, "set profiles by hand"), (M, "set profiles by hand"), (M, "set security services by hand")),
}
_OVR = {("paloalto", "paloalto", "Firewall rules"): (P, "App-ID, URL categories, HIP and source-user written back as read"),
        ("paloalto", "paloalto", "Users and groups"): (P, "rules keep source-user; users come from the box's directory"),
        ("paloalto", "paloalto", "FQDN and geography objects"): (P, "FQDN, region codes")}
_RANK = {S: 0, P: 1, M: 2, N: 3}


def _pair(f, src, tgt):
    """(status, detail) of one feature for a pair not written out by hand."""
    if (src, tgt, f) in _OVR:
        return _OVR[(src, tgt, f)]
    rs, rd = _RD[f][VENDORS.index(src)]
    if rs in (M, N) or f not in _WR:
        return rs, rd
    ws, wd = _WR[f][VENDORS.index(tgt)]
    st = max(rs, ws, key=_RANK.get)
    return st, "" if st == N else "; ".join(dict.fromkeys(x for x in ((wd,) if ws in (M, N) else (rd, wd)) if x))


SUPPORT.update({p: [(f, *_pair(f, *p)) for f in _T] for p in PAIRS if p not in SUPPORT})

# writer stats key that proves a Supported cross-vendor row (used by the honesty test)
STAT = {"Address objects": {"fortigate": "addresses", "sophos": "IPHost"}, "Address groups": {"fortigate": "addr_groups"},
        "Service objects": {"fortigate": "services", "sophos": "Services"}, "Service groups (nested)": {"fortigate": "svc_groups"},
        "Firewall rules": {"fortigate": "rules", "sophos": "FirewallRule"}, "Static routes": {"sophos": "UnicastRoute"},
        "Zones": {"fortigate": "zones"}, "Aggregates": {"fortigate": "interfaces"}}
for f, k in (("Address objects", "objects"), ("Address groups", "object_groups"), ("Service objects", "objects"),
             ("Service groups (nested)", "object_groups")):
    STAT[f]["asa"] = k
for f, pan, hw, sw in (("Address objects", "address", "address", "addresses"), ("Address groups", "addr_group", "address", "addr_groups"),
                       ("Service objects", "service", "service", "services"), ("Service groups (nested)", "svc_group", "service", "svc_groups"),
                       ("Firewall rules", "rules", "security-policy", "rules"), ("Zones", "zones", "zone", ""),
                       ("Aggregates", "interfaces", "", "")):
    STAT[f].update({k: v for k, v in (("paloalto", pan), ("huawei", hw), ("sonicwall", sw)) if v})

# FortiGate tables per feature (counts from the loaded backup for what the model does not hold)
FGT_TABLES = {"Policy routes": ("router policy",), "Central NAT": ("firewall central-snat-map",),
              "SSL VPN": ("vpn ssl web portal",), "LDAP/RADIUS servers": ("user ldap", "user radius"),
              "DHCP servers": ("system dhcp server",), "Admin accounts": ("system admin",),
              "Certificates": ("vpn certificate local", "vpn certificate ca"), "SNMP": ("system snmp community", "system snmp user")}
# Sophos export tags per feature (a feature whose tags are not found gets count None, not 0)
SFOS_TAGS = {"DHCP servers": ("DHCPServer",), "LDAP/RADIUS servers": ("AuthenticationServer", "LDAPServer", "RADIUSServer"),
             "Certificates": ("Certificate", "CertificateAuthority"), "SNMP": ("SNMPCommunity", "SNMPv3User"),
             "SSL VPN": ("SSLVPNPolicy",), "Policy routes": ("SDWANPolicyRoute",),
             "Admin accounts": ("AdminSettings",)}
# ASA running-config lines per feature the model does not hold (counted in the file text)
ASA_RX = {"Policy routes": r"^ policy-route route-map ", "LDAP/RADIUS servers": r"^aaa-server \S+ (\(\S+\) )?host ",
          "Certificates": r"^crypto ca trustpoint ", "SNMP": r"^snmp-server (host|user) ", "DHCP servers": r"^dhcpd address ",
          "DNS": r"^ name-server ", "NTP": r"^ntp server ", "Logging": r"^logging host ", "HA": r"^failover lan unit ",
          "Dynamic routing (OSPF/BGP)": r"^router (ospf|bgp|eigrp|rip)\b", "SSL VPN": r"^tunnel-group \S+ type remote-access"}


def model_counts(m):
    """Feature -> number of items in a source Model (only features the Model holds)."""
    i, v = m["interfaces"], m["vpns"]
    dyn = sum(1 for x in v if x.get("peer") in ("", "dynamic") or not x.get("peer"))
    return {
        "Interfaces and VLANs": sum(1 for x in i if x["kind"] not in ("aggregate", "tunnel")),
        "Aggregates": sum(1 for x in i if x["kind"] == "aggregate"),
        "Zones": sum(1 for z in m["zones"] if not z.get("sdwan")), "SD-WAN": sum(1 for z in m["zones"] if z.get("sdwan")),
        "Static routes": sum(1 for r in m["routes"] if not r.get("extra")),
        "Address objects": sum(1 for a in m["addresses"] if a["type"] in ("host", "subnet", "range") and not a.get("pool")),
        "FQDN and geography objects": sum(1 for a in m["addresses"] if a["type"] in ("fqdn", "geo")),
        "Address groups": len(m["addr_groups"]), "Service objects": len(m["services"]),
        "Service groups (nested)": len(m["svc_groups"]), "Firewall rules": len(m["rules"]),
        "Source NAT": sum(1 for n in m["nat"] if n["kind"] == "snat") + sum(1 for r in m["rules"] if r.get("nat")),
        "Destination NAT / VIP": sum(1 for n in m["nat"] if n["kind"] in ("dnat", "static")),
        "IP pools": sum(1 for a in m["addresses"] if a.get("pool")),
        "IPsec site-to-site": len(v) - dyn + sum(1 for x in m.get("ledger") or [] if x["kind"] == "vpn"   # ASA:
                                                 and x["name"].startswith("tunnel-group ") and x["status"] == "manual"),  # no map
        "Dial-up VPN": dyn, "Users and groups": len(m.get("users") or []),
        "Security profiles": sum(1 for r in m["rules"] if r.get("profiles")),
        "Schedules": len({r["schedule"] for r in m["rules"] if r.get("schedule")}),
    }


def fgt_counts(conf):
    """Extra counts from a loaded FortiGate backup (convert.Conf: entries(), table())."""
    out = {f: sum(len(conf.entries(t)) for t in ts) for f, ts in FGT_TABLES.items()}
    has = lambda t, k, bad=("", "disable", "0"): int(bool(conf.table(t)) and conf.table(t).get1(k) not in bad)
    out["DNS"] = has("system dns", "primary", ("", "0.0.0.0"))
    out["NTP"] = has("system ntp", "ntpsync")
    out["HA"] = has("system ha", "mode", ("", "standalone"))
    out["Logging"] = sum(has(t, "status") for t in ("log syslogd setting", "log fortianalyzer setting", "log disk setting"))
    out["Dynamic routing (OSPF/BGP)"] = has("router bgp", "as") + has("router ospf", "router-id", ("", "0.0.0.0"))
    return out


def sophos_counts(tags):
    """Extra counts from a Sophos export: tags = {root child tag: count}."""
    out = {}
    for f, ts in SFOS_TAGS.items():
        n = sum(tags.get(t, 0) for t in ts)
        if n:
            out[f] = n
    return out


def asa_counts(text):
    """Extra counts from an ASA running-config (features the Model does not hold)."""
    out = {f: len(re.findall(rx, text, re.M)) for f, rx in ASA_RX.items()}
    out["Dial-up VPN"] = len(set(re.findall(r"^crypto dynamic-map (\S+ \d+) ", text, re.M)))
    return out


def rows(src, tgt, counts=None):
    """API rows; count is None when no source is loaded or the file does not say."""
    tab = SUPPORT.get((src, tgt))
    if tab is None:
        raise ValueError(f"No support table for {src} -> {tgt}.")
    c = counts
    return [{"feature": f, "status": s, "detail": d, "count": None if c is None else c.get(f)} for f, s, d in tab]
