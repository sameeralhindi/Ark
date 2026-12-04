"""What Ark carries per vendor pair (F2). Filled from what the code does today, not from marketing:
FortiGate -> FortiGate = convert.py (full-config copy); the other pairs = reader -> model.py -> writer
(fortigate_ir.py, sophos.py, asa.py read/write). Writer only notes it -> Manual; not read at all -> Not supported.

SUPPORT[(src, tgt)] = [(feature, status, detail)]; rows(src, tgt, counts) adds the per-file count.
"""
import re
S, P, M, N = "Supported", "Partial", "Manual", "Not supported"
PAIRS = (("fortigate", "fortigate"), ("fortigate", "sophos"), ("sophos", "fortigate"), ("sophos", "sophos"),
         ("asa", "fortigate"), ("asa", "sophos"), ("fortigate", "asa"), ("sophos", "asa"), ("asa", "asa"))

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
    "IPsec site-to-site": ((S, "copied; ENC keys load only with private-data-encryption off"), (M, "summary noted; build it on Sophos"),
                           (P, "written with a RANDOM key: enter the real key"), (M, "summary noted; build it by hand")),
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
    "IPsec site-to-site": ((P, "crypto map -> tunnel; RANDOM key unless typed on Review"), (M, "summary noted; build it on Sophos"),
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
SUPPORT = {p: [(f, *(v + _A[f])[i]) for f, v in _T.items()] for i, p in enumerate(PAIRS)}

# writer stats key that proves a Supported cross-vendor row (used by the honesty test)
STAT = {"Address objects": {"fortigate": "addresses", "sophos": "IPHost"}, "Address groups": {"fortigate": "addr_groups"},
        "Service objects": {"fortigate": "services", "sophos": "Services"}, "Service groups (nested)": {"fortigate": "svc_groups"},
        "Firewall rules": {"fortigate": "rules", "sophos": "FirewallRule"}, "Static routes": {"sophos": "UnicastRoute"},
        "Zones": {"fortigate": "zones"}, "Aggregates": {"fortigate": "interfaces"}}
for f, k in (("Address objects", "objects"), ("Address groups", "object_groups"), ("Service objects", "objects"),
             ("Service groups (nested)", "object_groups")):
    STAT[f]["asa"] = k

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
