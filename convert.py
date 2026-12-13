"""Read a FortiGate backup, summarise it, and convert it to another FortiGate model.

load(text)                    -> Conf (parsed file + header)
summary(conf)                 -> plain dict for the UI (interfaces, routes, policies, VPN, objects, profiles, VIPs, users)
target_ports(conf)            -> physical ports of the new model (from its baseline backup)
convert(src, tgt, mapping, opts) -> {"conf": text, "cli": [sections], "issues": [...], "changes": [...]}

Everything works on the parsed tree from fgt.py and only rewrites the fields listed in refs.py.
"""
import copy, ipaddress, json, os, re, sys
import fgt
from refs import (INTF_FIELDS, INTF_TABLES, SINGLE_REQUIRED, LIST_REQUIRED, DIRECT_USE, HARDWARE_BLOCKS,
                  PROFILE_FIELDS, OBJ_REFS, BUILTIN, cpath)

HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def _json(name):
    try:
        with open(os.path.join(HERE, "schema", name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


SCHEMA = _json("fortios_schema.json")
TZ = _json("timezones.json") or {}


# ---- versions -------------------------------------------------------------------
def vnum(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "0")[:3]) + (0,) * (3 - len(re.findall(r"\d+", v or "0")[:3]))


def schema_valid(path, key, version):
    """True / False / None (unknown) for 'set key' under path on that FortiOS version."""
    if not SCHEMA or not version:
        return None
    p = SCHEMA["paths"].get(path)
    if p is None:
        return None

    def inside(vr):
        return any(vnum(s) <= vnum(version) and (e == "" or vnum(version) <= vnum(e)) for s, e in (vr or [["v6.0.0", ""]]))
    if not inside(p.get("v")):
        return False
    if key is None:
        return True
    k = p["keys"].get(key)
    return None if k is None else inside(k.get("v"))


# ---- loading --------------------------------------------------------------------
class Conf:
    def __init__(self, text, name=""):
        if "\x00" in text[:4096]:
            raise ValueError("This is a binary file. Use the plain-text backup (.conf), not an encrypted one.")
        self.text = text
        self.name = name
        self.root = fgt.parse(text)
        self.head = fgt.header(self.root)
        if not self.head.get("model"):
            raise ValueError(f"The first line of this FortiGate backup is not understood: {self.head['raw'][:80]}"
                             if self.head.get("raw") else "This does not look like a FortiGate backup: the first line "
                             "should start with #config-version=FG...")
        if self.head.get("vdom") == "1" or any(c.kind == "config" and c.name == "vdom" for c in self.root.children):
            self.multivdom = True
        else:
            self.multivdom = False
        self.encrypted_backup = "private-data-encryption enable" in text
        self.masked = "FortinetPasswordMask" in text

    def tables(self, name):
        """All config blocks with this path at table level (handles 'config global' / 'config vdom')."""
        out = []
        for c in self.root.children:
            if c.kind != "config":
                continue
            if c.name == name:
                out.append(c)
            elif c.name == "global":
                out += [g for g in c.children if g.kind == "config" and g.name == name]
            elif c.name == "vdom":
                for v in c.edits():
                    out += [g for g in v.children if g.kind == "config" and g.name == name]
        return out

    def entries(self, name):
        return [e for t in self.tables(name) for e in t.edits()]

    def table(self, name):
        t = self.tables(name)
        return t[0] if t else None


def load(text, name=""):
    return Conf(text, name)


# ---- formatting helpers ------------------------------------------------------------
def cidr(ipmask):
    """['10.0.0.1', '255.255.255.0'] -> '10.0.0.1/24' (anything odd returned as text)."""
    if not ipmask:
        return ""
    if len(ipmask) == 2:
        try:
            return f"{ipmask[0]}/{ipaddress.IPv4Network('0.0.0.0/' + ipmask[1]).prefixlen}"
        except ValueError:
            pass
    return " ".join(ipmask)


def addr_value(e):
    t = e.get1("type", "ipmask")
    if t == "ipmask":
        s = e.get("subnet")
        if not s:
            return "0.0.0.0/0"
        v = cidr(s)
        return v[:-3] if v.endswith("/32") else v
    if t == "iprange":
        return f"{e.get1('start-ip')} - {e.get1('end-ip')}"
    if t == "fqdn":
        return e.get1("fqdn")
    if t == "geography":
        return "country " + e.get1("country")
    if t == "wildcard":
        return " ".join(e.get("wildcard") or [])
    if t == "wildcard-fqdn":
        return e.get1("wildcard-fqdn")
    if t == "interface-subnet":
        return "subnet of " + e.get1("interface")
    if t == "mac":
        return " ".join(e.get("macaddr") or [])
    if t == "dynamic":
        return "dynamic (" + e.get1("sub-type", "sdn") + ")"
    return t


def svc_value(e):
    proto = e.get1("protocol", "TCP/UDP/SCTP")
    if proto == "TCP/UDP/SCTP":
        out = []
        for k, p in (("tcp-portrange", "TCP"), ("udp-portrange", "UDP"), ("sctp-portrange", "SCTP")):
            for r in e.get(k) or []:
                out.append(f"{p}/{r.split(':')[0]}")
        if e.get1("fqdn") or e.get("iprange"):
            out.append("dst " + (e.get1("fqdn") or e.get1("iprange")))
        return " ".join(out) or "TCP/UDP (no ports)"
    if proto in ("ICMP", "ICMP6"):
        t = e.get1("icmptype")
        return proto + (f" type {t}" if t else "")
    if proto == "IP":
        return f"IP protocol {e.get1('protocol-number', '0')}"
    return proto


def plural(n, w):
    if n == 1:
        return f"1 {w}"
    return f"{n} {w[:-1] + 'ies' if w.endswith('y') else w + 's'}"


# ---- interfaces & usage -------------------------------------------------------------
def interface_names(conf):
    return {e.name for e in conf.entries("system interface")}


def zone_names(conf):
    z = {e.name for e in conf.entries("system zone")}
    for t in conf.tables("system sdwan") + conf.tables("system virtual-wan-link"):
        b = t.block("zone")
        if b:
            z |= {e.name for e in b.edits()}
    if conf.tables("system virtual-wan-link"):
        z.add("virtual-wan-link")
    return z


def owner(node):
    """Nearest edit above a node, and a readable label for it ('firewall policy 38 "DMZ-ISP"')."""
    n = node.parent
    while n is not None and n.kind != "edit":
        n = n.parent
    if n is None:
        p = node.parent
        return None, cpath(p) if p is not None else ""
    nm = n.get1("name")
    lbl = f"{cpath(n.parent)} {n.name}" + (f' "{nm}"' if nm and nm != n.name else "")
    return n, lbl


def interface_usage(conf):
    """interface name -> list of readable places it is referenced."""
    use = {}
    for n in conf.root.walk():
        if n.kind == "line" and n.cmd == "set":
            keys = INTF_FIELDS.get(cpath(n))
            if keys and n.key in keys:
                _, lbl = owner(n)
                for v, _ in n.vals:
                    use.setdefault(v, []).append(f"{lbl}: {n.key}")
        elif n.kind == "edit" and cpath(n.parent) in INTF_TABLES:
            _, lbl = owner(n.parent.children[0] if n.parent.children else n)
            use.setdefault(n.name, []).append(cpath(n.parent))
    return use


def containers(conf):
    """interface -> (kind, container name) for ports that sit inside a switch, zone, aggregate, SD-WAN..."""
    out = {}
    for vs in conf.entries("system virtual-switch"):
        p = vs.block("port")
        for e in (p.edits() if p else []):
            out.setdefault(e.name, []).append(("hardware switch", vs.name))
    for e in conf.entries("system switch-interface"):
        for m in e.get("member") or []:
            out.setdefault(m, []).append(("software switch", e.name))
    for e in conf.entries("system zone"):
        for m in e.get("interface") or []:
            out.setdefault(m, []).append(("zone", e.name))
    for e in conf.entries("system interface"):
        if e.get1("type") in ("aggregate", "redundant"):
            for m in e.get("member") or []:
                out.setdefault(m, []).append((e.get1("type"), e.name))
    for t in conf.tables("system sdwan") + conf.tables("system virtual-wan-link"):
        mb = t.block("members")
        for e in (mb.edits() if mb else []):
            i = e.get1("interface")
            if i:
                out.setdefault(i, []).append(("SD-WAN member", e.get1("zone", "virtual-wan-link")))
    return out


def iface_rows(conf):
    use, cont = interface_usage(conf), containers(conf)
    rows = []
    for e in conf.entries("system interface"):
        typ = e.get1("type", "physical")
        rows.append({
            "name": e.name, "type": typ, "alias": e.get1("alias"), "role": e.get1("role"), "mode": e.get1("mode", "static"),
            "ip": cidr(e.get("ip")) if e.get("ip") and e.get1("ip") != "0.0.0.0" else ("DHCP" if e.get1("mode") == "dhcp" else ("PPPoE" if e.get1("mode") == "pppoe" else "")),
            "access": " ".join(e.get("allowaccess") or []), "status": e.get1("status", "up"), "vlanid": e.get1("vlanid"),
            "parent": e.get1("interface"), "members": " ".join(e.get("member") or []), "speed": e.get1("speed"),
            "description": e.get1("description"), "vdom": e.get1("vdom"),
            "in": ", ".join(f"{k} {n}" for k, n in cont.get(e.name, [])),
            "refs": len(use.get(e.name, [])), "where": use.get(e.name, [])[:60],
            "secondary": len(e.block("secondaryip").edits()) if e.block("secondaryip") else 0,
        })
    return rows


# ---- summary -----------------------------------------------------------------------
def policy_rows(conf, table="firewall policy"):
    rows = []
    for i, e in enumerate(conf.entries(table), 1):
        prof = {k: e.get1(k) for k in PROFILE_FIELDS if e.get1(k)}
        rows.append({
            "seq": i, "id": e.name, "name": e.get1("name"), "status": e.get1("status", "enable"),
            "srcintf": e.get("srcintf") or [], "dstintf": e.get("dstintf") or [],
            "srcaddr": (e.get("srcaddr") or []) + (e.get("srcaddr6") or []), "dstaddr": (e.get("dstaddr") or []) + (e.get("dstaddr6") or []),
            "service": e.get("service") or [], "action": e.get1("action", "deny"), "schedule": e.get1("schedule"),
            "nat": e.get1("nat", "disable"), "pool": " ".join(e.get("poolname") or []) if e.get1("ippool") == "enable" else "",
            "users": (e.get("groups") or []) + (e.get("users") or []), "log": e.get1("logtraffic", "utm"),
            "inspection": e.get1("inspection-mode", "flow"), "profiles": prof, "comments": e.get1("comments"),
            "internet_service": e.get1("internet-service") == "enable",
        })
    return rows


def summary(conf):
    h = conf.head
    g = conf.table("system global")
    out = {"file": conf.name, "model": h.get("model"), "version": h.get("version"), "build": h.get("build"),
           "hostname": g.get1("hostname") if g else "", "alias": g.get1("alias") if g else "",
           "timezone": g.get1("timezone") if g else "", "multivdom": conf.multivdom,
           "encrypted_backup": conf.encrypted_backup, "masked": conf.masked,
           "admin_port": (g.get1("admin-sport", "443") if g else "443"), "lines": conf.text.count("\n")}
    out["interfaces"] = iface_rows(conf)
    out["zones"] = [{"name": e.name, "members": e.get("interface") or [], "intrazone": e.get1("intrazone", "deny"),
                     "description": e.get1("description")} for e in conf.entries("system zone")]
    sd = conf.table("system sdwan")
    if sd:
        zb, mb, hb, sb = sd.block("zone"), sd.block("members"), sd.block("health-check"), sd.block("service")
        out["sdwan"] = {
            "status": sd.get1("status", "disable"),
            "zones": [e.name for e in zb.edits()] if zb else [],
            "members": [{"seq": e.name, "interface": e.get1("interface"), "zone": e.get1("zone", "virtual-wan-link"),
                         "gateway": e.get1("gateway"), "status": e.get1("status", "enable"), "cost": e.get1("cost"),
                         "priority": e.get1("priority")} for e in (mb.edits() if mb else [])],
            "health": [{"name": e.name, "server": " ".join(e.get("server") or []), "protocol": e.get1("protocol", "ping"),
                        "members": " ".join(e.get("members") or [])} for e in (hb.edits() if hb else [])],
            "rules": [{"id": e.name, "name": e.get1("name"), "dst": " ".join(e.get("dst") or []),
                       "mode": e.get1("mode", "manual"), "members": " ".join(e.get("priority-members") or [])}
                      for e in (sb.edits() if sb else [])],
        }
    out["routes"] = [{"id": e.name, "status": e.get1("status", "enable"), "dst": cidr(e.get("dst")) if e.get("dst") else "0.0.0.0/0",
                      "gateway": e.get1("gateway"), "device": e.get1("device") or e.get1("sdwan-zone") or ("SD-WAN" if e.get1("sdwan") == "enable" else ""),
                      "distance": e.get1("distance", "10"), "priority": e.get1("priority"), "blackhole": e.get1("blackhole") == "enable",
                      "dstaddr": e.get1("dstaddr"), "comment": e.get1("comment")} for e in conf.entries("router static")]
    out["policy_routes"] = [{"id": e.name, "in": " ".join(e.get("input-device") or []), "src": " ".join(e.get("src") or e.get("srcaddr") or []),
                             "dst": " ".join(e.get("dst") or e.get("dstaddr") or []), "gateway": e.get1("gateway"),
                             "out": e.get1("output-device"), "status": e.get1("status", "enable")} for e in conf.entries("router policy")]
    dyn = []
    for name in ("router bgp", "router ospf", "router ospf6", "router rip", "router isis"):
        t = conf.table(name)
        if t and (t.lines() or any(b.edits() for b in t.children if b.kind == "config")):
            if name == "router bgp" and not t.get1("as"):
                continue
            if name in ("router ospf",) and not t.get1("router-id") and not (t.block("area") and t.block("area").edits()):
                continue
            if name in ("router rip", "router ospf6", "router isis") and not any(b.edits() for b in t.children if b.kind == "config"):
                continue
            dyn.append(name)
    out["dynamic_routing"] = dyn
    out["dhcp"] = [{"id": e.name, "interface": e.get1("interface"), "gateway": e.get1("default-gateway"), "netmask": e.get1("netmask"),
                    "range": ", ".join(f"{r.get1('start-ip')} - {r.get1('end-ip')}" for r in (e.block("ip-range").edits() if e.block("ip-range") else [])),
                    "dns": e.get1("dns-service", "specify") if e.get1("dns-service") else " ".join(x for x in (e.get1("dns-server1"), e.get1("dns-server2")) if x),
                    "status": e.get1("status", "enable")} for e in conf.entries("system dhcp server")]
    out["policies"] = policy_rows(conf)
    out["shaping_policies"] = [{"id": e.name, "name": e.get1("name"), "srcintf": " ".join(e.get("srcintf") or []), "dstintf": " ".join(e.get("dstintf") or []),
                                "service": " ".join(e.get("service") or []), "shaper": e.get1("traffic-shaper"),
                                "reverse": e.get1("traffic-shaper-reverse")} for e in conf.entries("firewall shaping-policy")]
    out["local_in"] = [{"id": e.name, "intf": " ".join(e.get("intf") or []), "src": " ".join(e.get("srcaddr") or []),
                        "dst": " ".join(e.get("dstaddr") or []), "service": " ".join(e.get("service") or []),
                        "action": e.get1("action", "deny")} for e in conf.entries("firewall local-in-policy")]
    # VPN
    p2 = conf.entries("vpn ipsec phase2-interface")
    out["ipsec"] = []
    for e in conf.entries("vpn ipsec phase1-interface"):
        out["ipsec"].append({
            "name": e.name, "interface": e.get1("interface"), "remote": e.get1("remote-gw") or e.get1("remotegw-ddns") or ("dial-up" if e.get1("type") == "dynamic" else ""),
            "type": e.get1("type", "static"), "ike": e.get1("ike-version", "1"), "mode": e.get1("mode", "main"),
            "auth": e.get1("authmethod", "psk"), "proposal": " ".join(e.get("proposal") or []), "dhgrp": " ".join(e.get("dhgrp") or []),
            "psk": bool(e.get("psksecret")), "modecfg": e.get1("mode-cfg") == "enable", "net_device": e.get1("net-device"),
            "peertype": e.get1("peertype", "any"), "usrgrp": e.get1("usrgrp"), "comments": e.get1("comments"),
            "phase2": [{"name": x.name, "src": x.get1("src-name") or cidr(x.get("src-subnet")) or "0.0.0.0/0",
                        "dst": x.get1("dst-name") or cidr(x.get("dst-subnet")) or "0.0.0.0/0", "proposal": " ".join(x.get("proposal") or []),
                        "pfs": x.get1("pfs", "enable")} for x in p2 if x.get1("phase1name") == e.name],
        })
    s = conf.table("vpn ssl settings")
    if s and (s.get("source-interface") or s.get("tunnel-ip-pools")):
        ar = s.block("authentication-rule")
        out["sslvpn"] = {"port": s.get1("port", "443"), "source_interface": " ".join(s.get("source-interface") or []),
                         "pools": " ".join(s.get("tunnel-ip-pools") or []), "cert": s.get1("servercert"),
                         "default_portal": s.get1("default-portal"), "status": s.get1("status", "enable"),
                         "rules": [{"groups": " ".join(r.get("groups") or []), "users": " ".join(r.get("users") or []), "portal": r.get1("portal")}
                                   for r in (ar.edits() if ar else [])],
                         "portals": [{"name": p.name, "tunnel": p.get1("tunnel-mode", "disable"), "web": p.get1("web-mode", "disable"),
                                      "split": p.get1("split-tunneling", "enable")} for p in conf.entries("vpn ssl web portal")]}
    # objects
    addr_use, svc_use = object_usage(conf)
    out["addresses"] = [{"name": e.name, "type": e.get1("type", "ipmask"), "value": addr_value(e), "interface": e.get1("associated-interface") or e.get1("interface"),
                         "comment": e.get1("comment"), "used": addr_use.get(e.name, 0)} for e in conf.entries("firewall address")]
    out["addresses6"] = [{"name": e.name, "type": e.get1("type", "ipprefix"), "value": e.get1("ip6") or e.get1("fqdn") or e.get1("type"),
                          "comment": e.get1("comment"), "used": addr_use.get(e.name, 0)} for e in conf.entries("firewall address6")]
    out["addrgrps"] = [{"name": e.name, "members": e.get("member") or [], "comment": e.get1("comment"), "used": addr_use.get(e.name, 0)}
                       for e in conf.entries("firewall addrgrp") + conf.entries("firewall addrgrp6")]
    out["services"] = [{"name": e.name, "category": e.get1("category"), "value": svc_value(e), "comment": e.get1("comment"),
                        "used": svc_use.get(e.name, 0)} for e in conf.entries("firewall service custom")]
    out["svcgrps"] = [{"name": e.name, "members": e.get("member") or [], "comment": e.get1("comment"), "used": svc_use.get(e.name, 0)}
                      for e in conf.entries("firewall service group")]
    out["schedules"] = [{"name": e.name, "days": " ".join(e.get("day") or []), "start": e.get1("start"), "end": e.get1("end")}
                        for e in conf.entries("firewall schedule recurring")] + \
                       [{"name": e.name, "days": "one-time", "start": " ".join(e.get("start") or []), "end": " ".join(e.get("end") or [])}
                        for e in conf.entries("firewall schedule onetime")]
    out["vips"] = [{"name": e.name, "extip": " ".join(e.get("extip") or []), "mapped": " ".join(e.get("mappedip") or []), "extintf": e.get1("extintf"),
                    "pf": e.get1("portforward") == "enable", "proto": e.get1("protocol", "tcp"), "extport": e.get1("extport"),
                    "mappedport": e.get1("mappedport"), "type": e.get1("type", "static-nat"), "comment": e.get1("comment"),
                    "used": addr_use.get(e.name, 0)} for e in conf.entries("firewall vip")]
    out["vipgrps"] = [{"name": e.name, "members": e.get("member") or [], "interface": e.get1("interface")} for e in conf.entries("firewall vipgrp")]
    out["ippools"] = [{"name": e.name, "type": e.get1("type", "overload"), "start": e.get1("startip"), "end": e.get1("endip"),
                       "arp": e.get1("arp-reply", "enable"), "comment": e.get1("comments"), "used": addr_use.get(e.name, 0)}
                      for e in conf.entries("firewall ippool")]
    # profiles
    prof_use = {}
    for p in out["policies"]:
        for k, v in p["profiles"].items():
            prof_use[(PROFILE_FIELDS[k], v)] = prof_use.get((PROFILE_FIELDS[k], v), 0) + 1
    profs = []
    for k, t in sorted(set(PROFILE_FIELDS.items()), key=lambda x: x[1]):
        if k in ("dlp-profile",) and t == "dlp sensor":
            continue
        for e in conf.entries(t):
            profs.append({"kind": t, "name": e.name, "comment": e.get1("comment") or e.get1("comments"),
                          "used": prof_use.get((t, e.name), 0), "detail": profile_detail(t, e)})
    seen, out["profiles"] = set(), []
    for p in profs:
        if (p["kind"], p["name"]) not in seen:
            seen.add((p["kind"], p["name"]))
            out["profiles"].append(p)
    # users
    out["users"] = [{"name": e.name, "type": e.get1("type", "password"), "status": e.get1("status", "enable"),
                     "twofactor": e.get1("two-factor", "disable"), "email": e.get1("email-to"),
                     "server": e.get1("ldap-server") or e.get1("radius-server") or e.get1("tacacs+-server")} for e in conf.entries("user local")]
    out["groups"] = [{"name": e.name, "type": e.get1("group-type", "firewall"), "members": e.get("member") or []} for e in conf.entries("user group")]
    out["auth_servers"] = [{"kind": k, "name": e.name, "server": e.get1("server"), "port": e.get1("port"),
                            "detail": e.get1("dn") or e.get1("nas-ip") or ""} for k in ("user ldap", "user radius", "user tacacs+")
                           for e in conf.entries(k)]
    out["admins"] = [{"name": e.name, "profile": e.get1("accprofile"), "trusted": " ".join(" ".join(e.get(f"trusthost{i}") or []) for i in range(1, 11) if e.get(f"trusthost{i}")),
                      "twofactor": e.get1("two-factor", "disable")} for e in conf.entries("system admin")]
    out["certs"] = [{"name": e.name, "kind": "local"} for e in conf.entries("vpn certificate local")] + \
                   [{"name": e.name, "kind": "CA"} for e in conf.entries("vpn certificate ca")]
    g_ha = conf.table("system ha")
    out["ha"] = {"mode": g_ha.get1("mode", "standalone"), "group": g_ha.get1("group-name"), "hbdev": " ".join(g_ha.get("hbdev") or []),
                 "monitor": " ".join(g_ha.get("monitor") or [])} if g_ha else {"mode": "standalone"}
    out["secrets"] = secret_list(conf)
    out["counts"] = {k: len(out[k]) for k in ("interfaces", "zones", "routes", "policies", "ipsec", "addresses", "addrgrps",
                                              "services", "svcgrps", "vips", "ippools", "profiles", "users", "groups", "admins")}
    out["counts"]["sslvpn"] = 1 if out.get("sslvpn") else 0
    return out


def profile_detail(t, e):
    if t == "webfilter profile":
        fl = e.block("ftgd-wf") and e.block("ftgd-wf").block("filters")
        return f"{len(fl.edits()) if fl else 0} category rules" + (", URL filter" if e.block("web") and e.block("web").get1("urlfilter-table") else "")
    if t == "application list":
        en = e.block("entries")
        return f"{len(en.edits()) if en else 0} entries"
    if t == "ips sensor":
        en = e.block("entries")
        return f"{len(en.edits()) if en else 0} entries"
    if t == "firewall ssl-ssh-profile":
        h = e.block("https")
        return "deep inspection" if h and h.get1("status") == "deep-inspection" else ("certificate inspection" if h and h.get1("status") == "certificate-inspection" else "")
    if t == "dnsfilter profile":
        return "FortiGuard categories" if e.block("ftgd-dns") else ""
    return e.get1("feature-set")


def object_usage(conf):
    """How many places reference each address / service name (policies, groups, VIP groups, SSL VPN...)."""
    a, s = {}, {}
    for n in conf.root.walk():
        if n.kind == "line" and n.cmd == "set":
            tabs = OBJ_REFS.get((cpath(n), n.key))
            if not tabs:
                continue
            bucket = s if tabs and tabs[0].startswith("firewall service") else a
            for v, _ in n.vals:
                bucket[v] = bucket.get(v, 0) + 1
    return a, s


SECRET_KEYS = {"password", "passwd", "psksecret", "psksecret-remote", "secret", "private-key", "key", "passphrase", "auth-pwd",
               "priv-pwd", "server-key", "secondary-secret", "tertiary-secret", "community", "md5-key", "auth-password", "priv-password"}


def secret_list(conf):
    """Every object that carries an encrypted secret (admin passwords, PSKs, LDAP binds...)."""
    out = []
    for n in conf.root.walk():
        if n.kind == "line" and n.cmd == "set" and n.key in SECRET_KEYS and n.vals and (n.vals[0][0] == "ENC" or n.key == "private-key"):
            _, lbl = owner(n)
            out.append({"where": lbl, "field": n.key})
    return out


# ---- target model -----------------------------------------------------------------
def physical(conf):
    return [e for e in conf.entries("system interface") if e.get1("type") == "physical"]


def target_ports(conf):
    cont = containers(conf)
    return [{"name": e.name, "speed": e.get1("speed"), "in": ", ".join(f"{k} {n}" for k, n in cont.get(e.name, [])),
             "mode": e.get1("mode", "static"), "ip": cidr(e.get("ip")) if e.get("ip") else ""} for e in physical(conf)]


def switch_ports(conf):
    """Ports that can sit in a hardware switch on this model (members of any virtual-switch in the baseline)."""
    out = set()
    for vs in conf.entries("system virtual-switch"):
        p = vs.block("port")
        out |= {e.name for e in (p.edits() if p else [])}
    return out


def suggest(src, tgt):
    """Default mapping: same-name ports carry over; a port in use (referenced or a member of a switch, zone or SD-WAN)
    with no same-name port goes to the next free plain port (portN, then xN) so its policies, VIPs and routes are not
    dropped; unused ports are left out. The engineer confirms every row on the Map page."""
    tnames = [p["name"] for p in target_ports(tgt)]
    out = {e.name: (e.name if e.name in tnames else "") for e in physical(src)}
    if "ha" in tnames and "ha" not in out.values() and out.get("ha1") == "":
        out["ha1"] = "ha"                                  # two HA ports on the old model, one on the new
    used = {i["name"] for i in summary(src)["interfaces"] if i["type"] == "physical" and (i["refs"] or i["in"])}
    taken = set(out.values()) | interface_names(src) | switch_ports(src)   # switch members with no interface entry keep their name
    free = [t for t in tnames if re.fullmatch(r"(port|x)\d+", t) and t not in taken]
    free.sort(key=lambda t: (t[0] == "x", int(re.sub(r"\D", "", t))))
    src_sw, tgt_sw = switch_ports(src), switch_ports(tgt)
    for k in out:
        if not out[k] and k in used and k != "modem" and not k.startswith(("ha", "mgmt")) and not re.match(r"npu\d+_vlink", k) and free:
            t = next((t for t in free if (t in tgt_sw) == (k in src_sw)), free[0])   # switch members prefer switch-capable ports
            free.remove(t)
            out[k] = t
    return out


# ---- conversion -------------------------------------------------------------------
class Report:
    def __init__(self):
        self.issues, self.changes, self.rows = [], [], []

    def add(self, level, area, msg, fix=""):
        self.issues.append({"level": level, "area": area, "msg": msg, "fix": fix})

    def change(self, where, field, old, new):
        self.changes.append({"where": where, "field": field, "old": old, "new": new})

    def row(self, kind, name, status, reason, action="", target=""):
        """Ledger row (docs/features-api.md) for one entry the engine dropped or changed."""
        self.rows.append({"kind": kind, "name": str(name), "status": status, "reason": reason, "action": action,
                          "target": target, "line": None})


def _detach(node):
    if node.parent is not None and node in node.parent.children:
        node.parent.children.remove(node)


def remap(root, M, rep):
    """Rename physical ports everywhere they are referenced, in one pass (swaps are safe). M: old -> new or None (dropped)."""
    doomed = []
    for t in [n for n in root.walk() if n.kind == "config" and cpath(n) in INTF_TABLES]:
        seen = set()
        for e in t.edits():
            new = M.get(e.name, e.name)
            if new is None:
                doomed.append((e, f"{e.name} is not mapped to the new model"))
                continue
            if new in seen:
                doomed.append((e, f"{new} is already listed there"))
                continue
            seen.add(new)
            if new != e.name:
                rep.change(cpath(t), "entry", e.name, new)
                e.name, e.raw, e.quoted = new, None, True
    for n in list(root.walk()):
        if n.kind == "line" and n.cmd in ("set", "append", "select"):
            p = cpath(n)
            keys = INTF_FIELDS.get(p)
            if not keys or n.key not in keys:
                continue
            old = [v for v, _ in n.vals]
            if not any(v in M for v in old):
                continue
            new, gone = [], []
            if n.key in ("hbdev", "backup-hbdev"):              # "ha1" 50 "ha2" 100: names with priorities
                i = 0
                while i < len(old):
                    nm, pr = old[i], old[i + 1] if i + 1 < len(old) and old[i + 1].isdigit() else None
                    step = 2 if pr is not None else 1
                    t = M.get(nm, nm)
                    if t is None:
                        gone.append(nm)
                    elif t not in new:
                        new += [t] + ([pr] if pr else [])
                    i += step
            else:
                for v in old:
                    t = M.get(v, v)
                    if t is None:
                        gone.append(v)
                    elif t not in new:
                        new.append(t)
            ed, lbl = owner(n)
            if new:
                n.vals = [(v, not v.isdigit()) for v in new]
                n.raw = None
                rep.change(lbl, n.key, " ".join(old), " ".join(new))
                if gone:
                    rep.add("warn", "Interfaces", f"{lbl}: {n.key} lost {_few(gone)} (not mapped to the new model).")
            else:
                if (p, n.key) in SINGLE_REQUIRED or (p, n.key) in LIST_REQUIRED:
                    if ed is not None:
                        doomed.append((ed, f"its {n.key} {', '.join(gone)} is not mapped to the new model"))
                    else:
                        _detach(n)
                else:
                    _detach(n)
                    rep.change(lbl, n.key, " ".join(old), "(removed)")
                    rep.add("warn", "Interfaces", f"{lbl}: {n.key} is now empty ({_few(gone)} not mapped).")
    gone_members = set()
    for ed, why in doomed:
        _, lbl = owner(ed.children[0]) if ed.children else (None, f"{cpath(ed.parent)} {ed.name}")
        lbl = f"{cpath(ed.parent)} {ed.name}" + (f' "{ed.get1("name")}"' if ed.get1("name") else "")
        if ed.parent is not None and ed in ed.parent.children:
            if cpath(ed.parent) in ("system sdwan members", "system virtual-wan-link members"):
                gone_members.add(ed.name)
            _detach(ed)
            area = "Policies" if "policy" in cpath(ed.parent) else "Interfaces"
            rep.add("error", area, f"Removed {lbl}: {why}.", "Map that port on the Interfaces step, or accept that this entry is not migrated.")
            rep.row(kind_of(cpath(ed.parent)), ed.name, "skipped", f"removed: {why}", "Map that port, or accept it is not migrated.")
    if gone_members:                                   # SD-WAN rules and health checks point at member numbers
        for sd in [n for n in root.walk() if n.kind == "config" and cpath(n) in ("system sdwan", "system virtual-wan-link")]:
            for sub, key in (("service", "priority-members"), ("health-check", "members"), ("service", "sla"), ("neighbor", "member")):
                b = sd.block(sub)
                for e in (b.edits() if b else []):
                    v = e.get(key)
                    if not v or not any(x in gone_members for x in v):
                        continue
                    left = [x for x in v if x not in gone_members]
                    if left:
                        e.set(key, left, quote=False)
                        rep.add("warn", "SD-WAN", f"SD-WAN {sub} {e.name}: removed member {', '.join(x for x in v if x in gone_members)} from {key}.")
                    elif sub == "service":
                        _detach(e)
                        rep.add("error", "SD-WAN", f"Removed SD-WAN rule {e.name} \"{e.get1('name')}\": all its members were removed.", "Map the ports of its SD-WAN members.")
                        rep.row("other", f"SD-WAN rule {e.name}", "skipped", "all its members were removed", "Map the ports of its SD-WAN members.")
                    else:
                        e.remove_line(key)
                        rep.add("warn", "SD-WAN", f"SD-WAN {sub} {e.name}: no members left in {key}.")
    return doomed


HW_KEYS = ("speed", "mediatype", "forward-error-correction", "snmp-index")


def _clone(node, parent):
    """Copy of a subtree (not its parents) hung under a new parent."""
    c = fgt.Node(node.kind, node.name, parent)
    c.cmd, c.key, c.vals, c.raw, c.quoted = node.cmd, node.key, list(node.vals), node.raw, node.quoted
    c.children = [_clone(x, c) for x in node.children]
    return c


def _reindex(node):
    for c in node.children:
        c.parent = node
        _reindex(c)


def rebuild_interfaces(out, tgt, F, rep):
    """system interface: the new model's physical ports (carrying the settings of the old port mapped onto each),
    then the old file's logical interfaces (VLANs, switches, aggregates, tunnels...)."""
    tab = out.table("system interface")
    if tab is None:
        return
    src_by_name = {e.name: e for e in tab.edits()}
    src_phys = [e for e in tab.edits() if e.get1("type") == "physical"]
    dropped = [e.name for e in src_phys if not F.get(e.name)]      # before any renaming below
    rev = {v: k for k, v in F.items() if v}          # F is the full map, same-name ports included
    tgt_tab = tgt.table("system interface")
    tgt_by_name = {e.name: e for e in tgt_tab.edits()} if tgt_tab else {}
    new = []
    for te in physical(tgt):
        s = rev.get(te.name)
        if s and s in src_by_name:
            e = src_by_name[s]
            e.name, e.raw, e.quoted = te.name, None, True
            si, ts = e.get1("speed"), te.get1("speed")
            if si and si != ts and si != "auto":
                e.remove_line("speed")
                rep.add("info", "Interfaces", f"{te.name}: dropped 'speed {si}' from {s} (the new port runs {ts or 'auto'}). Set it again if the link needs it.")
                rep.change(f"system interface {te.name}", "speed", si, "(removed)")
            for k in HW_KEYS:                             # the new port's own hardware settings win
                tv = te.get(k)
                if tv:
                    e.set(k, tv, quote=False)
                else:
                    e.remove_line(k)
            if s != te.name:
                rep.change("system interface", "port", s, te.name)
            new.append(e)
        else:
            new.append(_clone(te, tab))
    quiet = []
    for d in sorted(set(dropped), key=_natkey):
        e = src_by_name[d]
        if e.get("ip") and e.get1("ip") != "0.0.0.0" or e.get1("mode") in ("dhcp", "pppoe") or e.get1("alias"):
            rep.add("warn", "Interfaces", f"Old port {d} ({cidr(e.get('ip')) or e.get1('mode')}{', ' + e.get1('alias') if e.get1('alias') else ''}) is not mapped; its settings are not carried over.")
        else:
            quiet.append(d)
    if quiet:
        rep.add("info", "Interfaces", f"Old ports left out (no address, not mapped): {', '.join(quiet)}.")
    mapped_targets = {v for v in F.values() if v}
    for e in tab.edits():
        if e.get1("type") == "physical":
            continue
        if e.name in tgt_by_name and tgt_by_name[e.name].get1("type") == "physical":
            rep.add("error", "Interfaces", f"Old logical interface {e.name} has the same name as a physical port on the new model.",
                    "Rename it on the old box first, or leave it out.")
            rep.row("interface", e.name, "manual", "same name as a physical port on the new model: not written",
                    "Rename it on the old box first.")
            continue
        te = tgt_by_name.get(e.name)
        if te is not None and e.get1("type") == te.get1("type") and not e.get("member") and te.get("member"):
            mem = te.get("member")
            clash = [m for m in mem if m in mapped_targets]
            if clash:
                rep.add("warn", "Interfaces", f"{e.name}: the new model puts {', '.join(mem)} in it, but you mapped old ports onto {', '.join(clash)}. Members left empty; check it.")
            else:
                e.set("member", mem)
                rep.add("info", "Interfaces", f"{e.name}: kept the new model's members {', '.join(mem)}.")
        e.remove_line("snmp-index")
        new.append(e)
    names = {e.name for e in new}
    for te in tgt_tab.edits() if tgt_tab else []:
        if te.get1("type") != "physical" and te.name not in names:
            new.append(_clone(te, tab))
            rep.add("info", "Interfaces", f"Kept the new model's own interface {te.name} ({te.get1('type')}).")
    tab.children = [c for c in tab.children if c.kind != "edit"] + new
    for c in tab.children:
        c.parent = tab


def rebuild_switches(out, tgt, rep, F=None):
    tp = tgt.entries("system physical-switch")
    sw = tp[0].name if tp else None
    sp = switch_ports(tgt)
    have = {vs.name for vs in out.entries("system virtual-switch")}
    used = {v for v in (F or {}).values() if v}
    for i in [e for e in out.entries("system interface") if e.get1("type") == "hard-switch" and e.name not in have]:
        tv = next((v for v in tgt.entries("system virtual-switch") if v.name == i.name), None)
        free = [e.name for e in tv.block("port").edits() if e.name not in used] if tv is not None and tv.block("port") else []
        if free:                                       # the new box's own switch, minus the ports you mapped
            tab = out.table("system virtual-switch")
            if tab is None:
                ifs = out.table("system interface")
                tab = fgt.Node("config", "system virtual-switch", ifs.parent)
                ifs.parent.children.insert(ifs.parent.children.index(ifs) + 1, tab)
            c = _clone(tv, tab)
            pb = c.block("port")
            pb.children = [x for x in pb.children if not (x.kind == "edit" and x.name in used)]
            tab.children.append(c)
            rep.add("info", "Interfaces", f"Hardware switch {i.name} keeps the new box's free ports: {_few(free, 8)}.")
        else:
            _detach(i)
            rep.add("warn", "Interfaces", f"Removed hardware switch interface {i.name}: the new model has no free switch ports for it.",
                    "Use a software switch or a single port instead.")
            rep.row("interface", i.name, "skipped", "hardware switch removed: the new model has no free switch ports for it",
                    "Use a software switch or a single port instead.")
    for vs in out.entries("system virtual-switch"):
        if sw and vs.get1("physical-switch") and vs.get1("physical-switch") != sw:
            vs.set("physical-switch", [sw])
        p = vs.block("port")
        ports = [e.name for e in p.edits()] if p else []
        if not ports:
            rep.add("error", "Interfaces", f"Hardware switch {vs.name} has no ports left after mapping (a switch needs at least one).",
                    "Map at least one of its old ports.")
            continue
        bad = [x for x in ports if sp and x not in sp]
        if bad:
            rep.add("warn", "Interfaces", f"Hardware switch {vs.name} now contains {', '.join(bad)}, which are not switch ports on the new model.",
                    "Pick ports that belong to the new model's built-in switch (" + ", ".join(sorted(sp, key=_natkey)[:6]) + " ...).")
        rep.add("info", "Interfaces", f"Hardware switch {vs.name}: {', '.join(ports)}. All other new-model ports are left as separate ports.")


def _few(xs, n=4):
    return ", ".join(xs) if len(xs) <= n else ", ".join(xs[:n]) + f" and {len(xs) - n} more"


def _natkey(s):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


def _container(conf):
    """Where global sections live: 'config global' in a multi-VDOM file, else the top level."""
    return next((c for c in conf.root.children if c.kind == "config" and c.name == "global"), conf.root)


def swap_hardware(out, tgt, rep):
    """Hardware-only blocks come from the new model's file, in the new model's position."""
    home = _container(out)
    order = [c.name for c in _container(tgt).children if c.kind == "config"]
    for name in HARDWARE_BLOCKS:
        for t in out.tables(name):
            _detach(t)
            rep.change(name, "settings", "old model's", "new model's" if tgt.table(name) else "(removed: not on the new model)")
        src = tgt.table(name)
        if src is None:
            continue
        c = _clone(src, home)
        idx = order.index(name) if name in order else len(order)
        before = set(order[:idx])
        pos = next((i for i, n in enumerate(home.children) if n.kind != "other"), len(home.children))   # never above the header
        for i, n in enumerate(home.children):
            if n.kind == "config" and n.name in before:
                pos = i + 1
        home.children.insert(pos, c)
    rep.add("info", "Hardware", "Hardware sections (" + ", ".join(n for n in HARDWARE_BLOCKS if tgt.table(n)) + ") were taken from the new model's file.")


def set_header(out, tgt, mode, rep):
    sh, th = out.head, tgt.head
    if mode == "target":
        model, ver, build, date = th["model"], th["version"], th["build"], th["date"]
    else:
        model, ver, build, date = th["model"], sh["version"], sh["build"], sh["date"]
    line = f"#config-version={model}-{ver}-FW-build{build}-{date}:opmode={sh.get('opmode', '0')}:vdom={sh.get('vdom', '0')}:user={sh.get('user') or 'admin'}"
    for c in out.root.children:
        if c.kind == "other" and c.raw.startswith("#config-version="):
            c.raw = line
        elif c.kind == "other" and c.raw.startswith("#buildno=") and mode == "target":
            c.raw = f"#buildno={build}"
        elif c.kind == "other" and c.raw.startswith("#conf_file_ver=") and mode == "target":
            tv = next((x.raw for x in tgt.root.children if x.kind == "other" and x.raw.startswith("#conf_file_ver=")), None)
            if tv:
                c.raw = tv
    rep.change("file header", "config-version", sh["raw"], line)
    return line


# version rules: only what changes meaning; anything else the schema says is gone is dropped and reported
def _renamed(out, tgt_ver, rep):
    """Settings the old file has under a name or shape that 7.x replaced: carry the value over instead of letting the
    schema pass below drop it (dropping a web-filter blocklist, an AV scan or an SD-WAN default route would be silent)."""
    tv = "v" + tgt_ver
    gone = lambda path, key: schema_valid(path, key, tv) is False

    def swap(node, path, old, new, fn=lambda v: v):
        v = node.get(old)
        if v and gone(path, old) and schema_valid(path, new, tv) is not False:
            node.remove_line(old)
            node.set(new, fn(v), quote=False)
            rep.change(path, old, " ".join(v), f"{new} " + " ".join(fn(v)))
    for e in out.entries("webfilter profile"):
        if e.block("web"):
            swap(e.block("web"), "webfilter profile web", "blacklist", "blocklist")
    for e in out.entries("antivirus profile"):
        for b in e.children:
            if b.kind == "config":
                path, v = "antivirus profile " + b.name, b.get("options") or []
                if "quarantine" in v and gone(path, "options") and schema_valid(path, "quarantine", tv) is not False:
                    b.set("quarantine", ["enable"], quote=False)
                    rep.change(path, "options", " ".join(v), "quarantine enable")
                swap(b, path, "options", "av-scan",
                     lambda v: ["block" if "scan" in v else "monitor" if "avmonitor" in v else "disable"])
    vzones = {}                                                 # 'set sdwan enable' meant every SD-WAN member of its own VDOM
    for t in out.tables("system sdwan") + out.tables("system virtual-wan-link"):
        zones = vzones.setdefault(t.parent, [])                 # parent: the VDOM edit, or the root on single-VDOM
        for m in (t.block("members").edits() if t.block("members") else []):
            if m.get1("zone", "virtual-wan-link") not in zones:
                zones.append(m.get1("zone", "virtual-wan-link"))
    for tbl in ("router static", "router static6"):
        for e in out.entries(tbl):
            if e.get1("sdwan") == "enable" and gone(tbl, "sdwan") and schema_valid(tbl, "sdwan-zone", tv) is not False:
                zones = vzones.get(e.parent.parent, [])
                if not zones:
                    _detach(e)
                    rep.add("warn", "Routing", f"{tbl} {e.name} used SD-WAN, but the old box has no SD-WAN members; route left out.",
                            "Add it on the new box once SD-WAN is set up.")
                    rep.row("route", e.name, "skipped", "SD-WAN route with no SD-WAN members", "Add it on the new box once SD-WAN is set up.")
                    continue
                e.remove_line("sdwan")
                e.set("sdwan-zone", zones)
                rep.change(f"{tbl} {e.name}", "sdwan", "enable", "sdwan-zone " + " ".join(zones))
    for e in out.entries("system automation-stitch"):          # 'set action a b' became 'config actions' (one edit per action)
        a = e.get("action")
        if a and gone("system automation-stitch", "action") and schema_valid("system automation-stitch actions", "action", tv) is not False:
            e.remove_line("action")
            blk = fgt.Node("config", "actions", e)
            for i, name in enumerate(a, 1):
                ed = fgt.Node("edit", str(i), blk)
                ed.children.append(fgt.Node("line", parent=ed))
                ed.children[0].cmd, ed.children[0].key, ed.children[0].vals = "set", "action", [(name, True)]
                blk.children.append(ed)
            e.children.append(blk)
            rep.change(f"system automation-stitch {e.name}", "action", " ".join(a), "config actions")


def version_rules(out, src_ver, tgt_ver, rep):
    if vnum(tgt_ver) < vnum(src_ver):
        rep.add("error", "Firmware", f"The new box runs {tgt_ver}, older than the old box ({src_ver}). Upgrade the new box first.")
    g = out.table("system global")
    if g and vnum(tgt_ver) >= vnum("7.4.0") and vnum(src_ver) < vnum("7.4.0"):
        tz = g.get1("timezone")
        if tz and tz.isdigit():
            names = {str(int(k)): v for k, v in (TZ.get("index_to_name") or {}).items() if k.isdigit()}
            name = names.get(str(int(tz)))
            if name:
                g.set("timezone", [name])
                rep.change("system global", "timezone", tz, name)
                if int(tz) != 38:
                    lbl = {str(int(k)): v for k, v in (TZ.get("index_label") or {}).items() if k.isdigit()}.get(str(int(tz)), "")
                    rep.add("warn", "System", f"Time zone {tz} {lbl} was written as '{name}'. Check it on the new box (System > Settings).")
            else:
                g.remove_line("timezone")
                rep.add("warn", "System", f"Time zone {tz} could not be translated to the 7.4 name; removed. Set it on the new box.")
                rep.change("system global", "timezone", tz, "(removed)")
        if g.get1("dst") and vnum(tgt_ver) >= vnum("7.2.1"):
            g.remove_line("dst")
            rep.change("system global", "dst", "set", "(removed; 7.2.1+ follows the time zone)")
        algos = [l for l in g.lines() if l.key in ("ssh-enc-algo", "ssh-hsk-algo", "ssh-kex-algo", "ssh-mac-algo")]
        if algos and vnum(tgt_ver) >= vnum("7.4.4"):
            sc = out.table("system ssh-config")
            if sc is None:
                sc = fgt.Node("config", "system ssh-config", g.parent)
                g.parent.children.insert(g.parent.children.index(g) + 1, sc)
            for l in algos:
                g.children.remove(l)
                sc.set(l.key, [v for v, _ in l.vals], quote=False)
            rep.change("system global", "ssh algorithms", "system global", "system ssh-config")
    if vnum(tgt_ver) >= vnum("7.2.0") and vnum(src_ver) < vnum("7.2.0"):
        for name in ("firewall policy", "firewall proxy-policy"):
            for e in out.entries(name):
                d = e.get1("dlp-sensor")
                if d:
                    e.remove_line("dlp-sensor")
                    rep.add("warn", "Policies", f"{name} {e.name}: DLP sensor '{d}' removed (DLP was rebuilt in 7.2 as 'dlp profile').",
                            "Create a DLP profile on the new box and add it to this policy.")
                    rep.row(kind_of(name), e.name, "partial", f"DLP sensor '{d}' removed (7.2+ uses 'dlp profile')",
                            "Create a DLP profile on the new box and add it to this policy.")
        for t in out.tables("dlp sensor"):
            _detach(t)
            rep.add("info", "Profiles", f"Old-style 'dlp sensor' objects ({len(t.edits())}) left out: 7.2+ uses a different DLP design.")
            for e in t.edits():
                rep.row("other", f"dlp sensor {e.name}", "unsupported", "7.2+ has no 'dlp sensor' (rebuilt as 'dlp profile')",
                        "Create a DLP profile on the new box.")
    if vnum(tgt_ver) >= vnum("7.4.0") and vnum(src_ver) < vnum("7.4.0"):
        ls = out.table("log setting")
        if ls and ls.get1("log-invalid-packet"):
            v = ls.get1("log-invalid-packet")
            ls.remove_line("log-invalid-packet")
            ls.set("extended-log", [v], quote=False)
            rep.change("log setting", "log-invalid-packet", v, "extended-log " + v)
    if vnum(tgt_ver) >= vnum("7.4.1") and vnum(src_ver) < vnum("7.4.1"):
        ha = out.table("system ha")
        if ha and ha.get1("uninterruptible-upgrade"):
            v = ha.get1("uninterruptible-upgrade")
            ha.remove_line("uninterruptible-upgrade")
            ha.set("upgrade-mode", ["uninterruptible" if v == "enable" else "simultaneous"], quote=False)
            rep.change("system ha", "uninterruptible-upgrade", v, "upgrade-mode")
    # SSL VPN on 7.6.3+
    if vnum(tgt_ver) >= vnum("7.6.3") and out.table("vpn ssl settings") and out.table("vpn ssl settings").get("source-interface"):
        rep.add("error", "VPN", f"SSL VPN tunnel mode does not exist on FortiOS {tgt_ver}.", "Move remote users to IPsec (FortiClient) before going to 7.6.3+.")
    _renamed(out, tgt_ver, rep)
    # everything else the schema knows was valid before and is gone now
    dropped = {}
    for n in list(out.root.walk()):
        if n.kind != "line" or n.cmd != "set":
            continue
        p = cpath(n)
        if p.startswith("system admin gui-dashboard") or p.startswith("system sso-admin gui-dashboard"):
            continue
        if schema_valid(p, n.key, "v" + tgt_ver) is False and schema_valid(p, n.key, "v" + src_ver) is True:
            _detach(n)
            dropped.setdefault((p, n.key), 0)
            dropped[(p, n.key)] += 1
    for (p, k), c in sorted(dropped.items()):
        rep.add("info", "Firmware", f"{p}: removed 'set {k}' ({plural(c, 'line')}); FortiOS {tgt_ver} no longer has it.")
        rep.change(p, k, plural(c, "line"), f"(removed: not in FortiOS {tgt_ver})")


def apply_global(out, tgt, opts, rep):
    g, tg = out.table("system global"), tgt.table("system global")
    if not g:
        return
    sm = out.head.get("model", "")
    al = g.get1("alias")
    if tg and al and (sm.replace("FG", "") in al or al.startswith("FortiGate")):
        g.set("alias", [tg.get1("alias") or al])
        rep.change("system global", "alias", al, tg.get1("alias"))
    for k in ("virtual-switch-vlan",):                # hardware feature the new model's own config turns on
        if tg and tg.get(k) and not g.get(k):
            g.set(k, tg.get(k), quote=False)
            rep.change("system global", k, "", " ".join(tg.get(k)))
    hn = (opts.get("hostname") or "").strip()
    if hn and hn != g.get1("hostname"):
        rep.change("system global", "hostname", g.get1("hostname"), hn)
        g.set("hostname", [hn])
    if g.get1("admin-server-cert"):
        c = g.get1("admin-server-cert")
        if c not in {e.name for e in out.entries("vpn certificate local")} and c not in BUILTIN:
            rep.add("warn", "System", f"Admin web page uses certificate '{c}', which is not in the file.", "Import that certificate on the new box.")


def check(out, tgt_ports, rep, tgt=None):
    """Re-read the result and look for anything FortiOS would reject or that would not work."""
    defined = interface_names(out) | zone_names(out) | {"any", "virtual-wan-link"}
    defined |= {e.name for e in out.entries("vpn ipsec phase1-interface")}
    for n in out.root.walk():
        if n.kind == "line" and n.cmd == "set":
            keys = INTF_FIELDS.get(cpath(n))
            if keys and n.key in keys:
                for v, _ in n.vals:
                    if v and not v.isdigit() and v not in defined and "*" not in v:
                        _, lbl = owner(n)
                        rep.add("error", "Check", f"{lbl}: {n.key} points to '{v}', which does not exist in the new file.")
    cont = containers(out)
    for name, cs in cont.items():
        kinds = [c for c in cs if c[0] != "SD-WAN member"]
        if len(kinds) > 1:
            rep.add("error", "Check", f"{name} is in more than one place: " + "; ".join(f"{k} {c}" for k, c in kinds) + ".")
    member_of = {k: v for k, v in cont.items()}
    for n in out.root.walk():
        if n.kind == "line" and n.cmd == "set" and (cpath(n), n.key) in DIRECT_USE:
            for v, _ in n.vals:
                cs = member_of.get(v)
                if not cs:
                    continue
                if cpath(n) == "system sdwan members":
                    continue
                policy = cpath(n) == "firewall policy"
                kinds = [c for c in cs if c[0] in ("hardware switch", "software switch", "aggregate", "redundant") or policy]
                if kinds:
                    _, lbl = owner(n)
                    k, c = kinds[0]
                    rep.add("error", "Check", f"{lbl}: uses {v} directly, but {v} is a member of {k} {c}.", f"Use '{c}' instead, or take {v} out of {c}.")
    vsn = {v.name for v in out.entries("system virtual-switch")}
    for e in out.entries("system interface"):
        if e.get1("type") == "hard-switch" and e.name not in vsn:
            rep.add("error", "Check", f"Hardware switch {e.name} has no ports (no 'system virtual-switch' entry).")
    tp = {p["name"] for p in tgt_ports}
    for e in physical(out):
        if e.name not in tp:
            rep.add("error", "Check", f"Physical port {e.name} does not exist on the new model.")
    for n in out.root.walk():
        if n.kind == "config":
            seen = set()
            for e in n.edits():
                if e.name in seen:
                    rep.add("error", "Check", f"{cpath(n)}: '{e.name}' appears twice.")
                seen.add(e.name)
    known = {}
    for (p, k), tabs in OBJ_REFS.items():
        for t in tabs:
            if t not in known:
                known[t] = {e.name for e in out.entries(t)}
    missing = {}
    for n in out.root.walk():
        if n.kind == "line" and n.cmd == "set":
            tabs = OBJ_REFS.get((cpath(n), n.key))
            if not tabs:
                continue
            for v, _ in n.vals:
                if v in BUILTIN or any(v in known[t] for t in tabs):
                    continue
                if tgt is not None and any(v in {e.name for e in tgt.entries(t)} for t in tabs):
                    continue
                _, lbl = owner(n)
                missing.setdefault((v, n.key), []).append(lbl)
    for (v, k), where in missing.items():
        rep.add("warn", "Check", f"'{v}' ({k}) is used by {where[0]}{' and ' + plural(len(where) - 1, 'other') if len(where) > 1 else ''} but is not defined in the file.",
                "It may be a built-in object of the new box; otherwise create it before loading.")


# ---- options (F7, F11; docs/features-api.md) ----------------------------------------------------------------
# skip_sections -> tables. The CLI scripts leave out every table listed; files A and B only the SAFE ones (never
# system or hardware tables, nor local-in / DoS policies, which protect the box). A table something else still uses
# stays everywhere, with a note, so nothing points at a missing object.
SECTION_TABLES = {"interfaces": ("system interface", "system zone", "system virtual-switch", "system switch-interface",
                                 "system virtual-wire-pair"),
                  "routes": ("router ", "system sdwan", "system virtual-wan-link"),
                  "objects": ("firewall address", "firewall addrgrp", "firewall service ", "firewall schedule ",
                              "firewall wildcard-fqdn", "firewall multicast-address"),
                  "rules": ("firewall policy", "firewall local-in-policy", "firewall shaping-policy", "firewall proxy-policy",
                            "firewall DoS-policy", "firewall multicast-policy"),
                  "nat": ("firewall vip", "firewall ippool", "firewall central-snat-map"), "vpn": ("vpn ",), "users": ("user ",),
                  "dhcp": ("system dhcp ",)}
SAFE_AB = {"router static", "router static6", "router policy", "router policy6",
           "firewall address", "firewall address6", "firewall addrgrp", "firewall addrgrp6", "firewall service custom",
           "firewall service group", "firewall schedule onetime", "firewall schedule recurring", "firewall schedule group",
           "firewall wildcard-fqdn custom", "firewall wildcard-fqdn group", "firewall multicast-address",
           "firewall policy", "firewall policy6", "firewall shaping-policy", "firewall proxy-policy", "firewall multicast-policy",
           "firewall vip", "firewall vip6", "firewall vipgrp", "firewall ippool", "firewall ippool6", "firewall central-snat-map",
           "vpn ipsec phase1-interface", "vpn ipsec phase2-interface", "vpn ipsec phase1", "vpn ipsec phase2",
           "vpn ssl web portal", "vpn ssl settings", "user local", "user group", "user ldap", "user radius", "user tacacs+",
           "user fsso", "user peer", "user peergrp", "user saml", "system dhcp server"}
SECTION_LABEL = {"interfaces": "interfaces & zones", "routes": "routes", "objects": "addresses & services", "rules": "firewall rules",
                 "nat": "NAT", "vpn": "VPN", "users": "users & groups", "dhcp": "DHCP"}
OBJ_TABLES = ("firewall address", "firewall addrgrp", "firewall service custom", "firewall service group",
              "firewall schedule onetime", "firewall schedule recurring", "firewall schedule group")   # discard_unref
KINDS = (("firewall policy", "rule"), ("system interface", "interface"), ("system zone", "zone"), ("router static", "route"),
         ("firewall addrgrp", "addr_group"), ("firewall address", "address"), ("firewall service group", "svc_group"),
         ("firewall service", "service"), ("firewall schedule", "schedule"), ("firewall vip", "nat"), ("firewall ippool", "ippool"),
         ("vpn ", "vpn"), ("user ", "user"), ("system dhcp", "dhcp"))
QUIET = {"comment", "comments", "description", "name", "alias", "uuid"}     # free text, never a reference


def kind_of(table):
    return next((k for p, k in KINDS if table.startswith(p)), "other")


def _blocks(conf):
    """Every table-level config block (inside 'config global' / each VDOM too)."""
    for c in conf.root.children:
        if c.kind != "config":
            continue
        if c.name == "global":
            yield from (g for g in c.children if g.kind == "config")
        elif c.name == "vdom":
            yield from (g for v in c.edits() for g in v.children if g.kind == "config")
        else:
            yield c


def _used(conf, skip):
    """Names the config uses outside the nodes in skip (ids): every set/append value except free text, plus tunnel
    interfaces and port-list entries. Over-counts on purpose: a name that only looks used is kept, never left dangling."""
    out, todo = set(), [conf.root]
    while todo:
        n = todo.pop()
        if id(n) in skip:
            continue
        if n.kind == "line":
            if n.cmd in ("set", "append") and n.key not in QUIET:
                out.update(v for v, _ in n.vals)
            continue
        if n.kind == "edit" and (cpath(n.parent) in INTF_TABLES or (n.get1("type") == "tunnel" and cpath(n.parent) == "system interface")):
            out.add(n.name)
        todo += n.children
    return out


def _names(node):
    """Names a table defines (nested ones too, e.g. SD-WAN zones); numbered entries ('edit 5') are not referenced by name."""
    return {n.name for n in node.walk() if n.kind == "edit" and (n.quoted or not n.name.isdigit())}


def section_of(table, skip):
    return next((k for k in skip for p in SECTION_TABLES.get(k, ()) if table == p.strip() or table.startswith(p)), None)


PHASE2 = {"vpn ipsec phase2-interface": "vpn ipsec phase1-interface", "vpn ipsec phase2": "vpn ipsec phase1"}


def skipped_tables(out, tgt, skip, rep):
    """skip_sections -> ({table: section} left out whole, [(table, entry)] left out one by one, {(table, name)} of the
    new box's own entries). SAFE_AB tables with entries go entry by entry: an entry something carried over still uses
    stays (and so does what it uses), a tunnel's phase 2 stays with its phase 1; one note per table. Entries the new box
    has itself (factory objects) stay in files A and B and are left out of the CLI. The other tables (CLI only, or
    settings without entries) stay or go whole, as before."""
    tabs = {}
    for b in _blocks(out):
        sec = section_of(b.name, skip)
        if sec:
            tabs.setdefault(b.name, (sec, []))[1].append(b)
    each = {t for t, (_, bs) in tabs.items() if t in SAFE_AB and any(b.edits() for b in bs)}
    whole = {t: v for t, v in tabs.items() if t not in each}
    names = {t: set().union(*map(_names, bs)) for t, (_, bs) in whole.items()}
    cand, own = {}, set()
    for t in each:
        fac = {e.name for e in tgt.entries(t) if e.quoted or not e.name.isdigit()} | BUILTIN    # named: 'edit 1' is no name
        own |= {(t, e.name) for b in tabs[t][1] for e in b.edits() if e.name in fac}
        cand.update({id(e): (t, e) for b in tabs[t][1] for e in b.edits() if e.name not in fac})
    kept = {}
    while True:
        used = _used(out, set(cand) | {id(b) for _, bs in whole.values() for b in bs})
        p1 = {(t, e.name) for t in PHASE2.values() for e in out.entries(t) if id(e) not in cand}
        hit = [k for k, (t, e) in cand.items() if (e.quoted or not e.name.isdigit()) and e.name in used
               or t in PHASE2 and (PHASE2[t], e.get1("phase1name")) in p1]
        hitw = {t: sorted(names[t] & used) for t in whole if names[t] & used}
        if not hit and not hitw:
            break
        for k in hit:                                  # kept: something carried over uses it (or its phase 1 stays)
            t, e = cand.pop(k)
            kept.setdefault(t, []).append(e.name)
        for t, n in hitw.items():
            kept[t] = n
            del whole[t]
    for t, n in kept.items():
        left = sum(1 for x, _ in cand.values() if x == t)
        rep.add("warn", "Options", f"{t} is carried over although {SECTION_LABEL[tabs[t][0]]} is unticked: {_few(n)} still in use"
                + (f"; {left} other entr{'y is' if left == 1 else 'ies are'} left out." if left else "."), "Untick what uses it as well, or keep it.")
    return {t: s for t, (s, _) in whole.items()}, list(cand.values()), own


def unreferenced(out, tgt, keep=()):
    """[(table, entry)] of OBJ_TABLES that nothing uses, directly or through a used group. Factory objects (in the new
    box's own file, or built in) count as used; keep: {(kind, name)} forced in, with everything they use."""
    cand = {}
    for t in OBJ_TABLES:
        fac = {e.name for e in tgt.entries(t)} | BUILTIN
        for e in out.entries(t):
            if e.name not in fac and (kind_of(t), e.name) not in keep:
                cand[id(e)] = (t, e)
    while cand:
        used = _used(out, set(cand))
        hit = [k for k, (_, e) in cand.items() if e.name in used]
        if not hit:
            break
        for k in hit:
            del cand[k]
    return list(cand.values())


def renumber(conf, start, rep):
    """Policy ids start, start+1, ... in the file's order (nothing else in FortiOS refers to a policy by its id)."""
    for t in conf.tables("firewall policy"):
        es = t.edits()
        if start + len(es) - 1 > 4294967294:
            rep.add("error", "Options", f"First policy id {start} leaves no room for {len(es)} policies; ids kept.")
            continue
        for i, e in enumerate(es):
            new = str(start + i)
            if e.name != new:
                rep.row("rule", e.name, "changed", f"policy id {e.name} -> {new} (file B and CLI)", target=new)
                e.name, e.raw, e.quoted = new, None, False


def apply_options(results, tgt, opts, rep):
    """skip_sections, discard_unref and policy_index_start on both result trees (ids: file B / CLI only).
    -> (tables left out of the CLI scripts, {(table, name)} the CLI leaves to the new box). keep_names needs nothing here: FortiGate to FortiGate keeps every name."""
    out = results["target"]
    skip = opts.get("skip_sections") or []
    drop, gone, own = skipped_tables(out, tgt, skip, rep)
    for t, sec in drop.items():
        why = f"not selected ({SECTION_LABEL[sec]} unticked)"
        if t not in SAFE_AB:
            rep.row("other", t, "skipped", why + ": left out of the CLI scripts only; files A and B keep it (the box needs it)")
            continue
        es = out.entries(t)
        for e in es:
            rep.row(kind_of(t), e.name, "skipped", why + "; files A and B too")
        if not es:
            rep.row("other", t, "skipped", why + "; files A and B too")
        for res in results.values():
            for b in res.tables(t):
                _detach(b)
    for t in dict.fromkeys(t for t, _ in gone):        # entry by entry: what nothing carried over uses
        names = {e.name for x, e in gone if x == t}
        for n in names:
            rep.row(kind_of(t), n, "skipped", f"not selected ({SECTION_LABEL[section_of(t, skip)]} unticked); files A and B too")
        for res in results.values():
            for b in res.tables(t):
                for e in b.edits():
                    if e.name in names:
                        _detach(e)
                if not b.edits():                        # nothing left: the table goes, as when it is left out whole
                    _detach(b)
        if not out.tables(t):
            drop[t] = section_of(t, skip)
    if opts.get("discard_unref"):
        gone = unreferenced(out, tgt, {tuple(x) for x in opts.get("force_keep") or []})
        for t, e in gone:
            rep.row(kind_of(t), e.name, "skipped", "not referenced", "Move it to carried if it is needed.")
        for res in results.values():
            for t in {t for t, _ in gone}:
                names = {e.name for x, e in gone if x == t}
                for e in res.entries(t):
                    if e.name in names:
                        _detach(e)
    start = int(opts.get("policy_index_start") or 1)
    if start > 1:                                      # 1 (the default) keeps the old ids
        renumber(out, start, rep)
    absent = {t for t in PREP_TABLES if section_of(t, opts.get("skip_sections") or []) and not out.tables(t)}
    return {**drop, **dict.fromkeys(absent, "")}, own  # the CLI also leaves the new box's own entries there alone


def ledger(m, rep):
    """Every entry the engine dropped or changed; the rest of the file is copied as it is."""
    row = lambda k, n, st, why, tgt="": {"kind": k, "name": n, "status": st, "reason": why, "action": "", "target": tgt, "line": None}
    out = [row("interface", a, "changed" if b else "skipped", f"port {a} -> {b}" if b else "left out in the port map", b)
           for a, b in m.items()]
    out += [row(kind_of(c["where"]), c["where"], "changed", f"{c['field']}: {c['old']} -> {c['new']}")   # the entry is still carried
            for c in rep.changes]
    return out + rep.rows


def convert(src_text, tgt_text, mapping, opts=None):
    """mapping: {old physical port: new port or "" to leave it out}. opts: header ('source'|'target'), hostname,
    skip_sections, discard_unref, force_keep [[kind, name]], policy_index_start (see apply_options)."""
    opts = opts or {}
    src, tgt = load(src_text, "source"), load(tgt_text, "target")
    rep = Report()
    if src.multivdom or tgt.multivdom:
        rep.add("warn", "File", "Multi-VDOM backup: interfaces and policies are converted, but check each VDOM after loading. "
                "CLI scripts are not made for multi-VDOM backups: use file A or B.")
    if src.encrypted_backup:
        rep.add("error", "Secrets", "The old backup uses private-data-encryption. Set the same key on the new box before loading, or every password and key in the file fails.")
    if src.masked:
        rep.add("error", "Secrets", "The old backup was saved with passwords masked (FortinetPasswordMask). Those passwords are not in the file and must be typed again.")
    src_ports = {e.name for e in physical(src)}
    tp = target_ports(tgt)
    tnames = {p["name"] for p in tp}
    M = {}
    for s in src_ports:
        t = (mapping or {}).get(s, s if s in tnames else "")   # a port the caller did not mention keeps its name
        if t and t not in tnames:
            raise ValueError(f"{t} is not a port on the new model.")
        M[s] = t or None
    used = {}
    for s, t in M.items():
        if t:
            used.setdefault(t, []).append(s)
    dup = {t: s for t, s in used.items() if len(s) > 1}
    if dup:
        raise ValueError("Two old ports cannot go to the same new port: " + "; ".join(f"{', '.join(s)} -> {t}" for t, s in dup.items()))
    F = dict(M)
    M = {s: t for s, t in M.items() if t != s}            # unchanged names need no rewriting
    sv, tv = src.head["version"], tgt.head["version"]
    results = {}
    for mode in ("source", "target"):
        out = load(src_text, "converted")
        r = rep if mode == "target" else Report()
        remap(out.root, M, r)
        rebuild_interfaces(out, tgt, F, r)
        rebuild_switches(out, tgt, r, F)
        swap_hardware(out, tgt, r)
        apply_global(out, tgt, opts, r)
        if mode == "target":
            version_rules(out, sv, tv, r)
        set_header(out, tgt, mode, r)
        results[mode] = out
    drop, own = apply_options(results, tgt, opts, rep)
    out = results["target"]
    check(out, tp, rep, tgt)
    lock_out(out, tgt, rep, F)
    for s in secret_list(src)[:1]:
        rep.add("info", "Secrets", f"{plural(len(secret_list(src)), 'encrypted secret')} (admin and user passwords, keys) are copied as-is. "
                "They normally load on another FortiGate when private-data-encryption is off; test an admin login before moving cables.")
    if src.entries("system ha") or (src.table("system ha") and src.table("system ha").get1("mode", "standalone") != "standalone"):
        rep.add("warn", "HA", "HA cluster settings were converted (heartbeat ports remapped). Build the new cluster one unit at a time.")
    if vnum(sv) < vnum(tv):
        rep.add("info", "Firmware", f"The old file is FortiOS {sv}, the new box runs {tv}. "
                "File 'A' keeps the old version in its header so the FortiGate upgrades the syntax itself while loading; "
                "file 'B' and the CLI scripts are already written for " + tv + ".")
    mode = opts.get("header", "source")
    conf_text = fgt.write(results[mode].root)
    alt_text = fgt.write(results["target" if mode == "source" else "source"].root)
    m = {s: (t if t else "") for s, t in M.items()}
    return {"conf": conf_text, "conf_alt": alt_text, "mode": mode, "header": results[mode].head,
            "cli": [c for c in cli_sections(results["target"], tgt, opts, sv, drop, own) if c["id"] not in drop],
            "issues": dedupe(rep.issues), "changes": rep.changes, "map": m, "src": src.head, "tgt": tgt.head,
            "ledger": ledger(m, rep)}


def dedupe(issues):
    seen, out = set(), []
    order = {"error": 0, "warn": 1, "info": 2}
    for i in issues:
        k = (i["level"], i["msg"])
        if k not in seen:
            seen.add(k)
            out.append(i)
    return sorted(out, key=lambda i: order[i["level"]])


def lock_out(out, tgt, rep, F=None):
    """Warn when the way the engineer will reach the new box may not survive the load."""
    acc = [e for e in out.entries("system interface") if "https" in (e.get("allowaccess") or []) or "ssh" in (e.get("allowaccess") or [])]
    down = [e for e in acc if e.get1("status") == "down"]
    mg = [e for e in acc if e.get1("status") != "down"]
    for e in down:
        rep.add("warn", "Access", f"{e.name} allows admin access but is set to 'status down' (as on the old box). "
                f"If you are connected to the new box through {e.name}, you lose the connection when this loads.",
                f"Connect through another port or the console, or bring {e.name} up after loading.")
    if not mg:
        rep.add("error", "Access", "No interface allows HTTPS or SSH in the new file: you would be locked out after loading.",
                "Map the old management port, or add allowaccess https on a port before loading.")
    else:
        rep.add("info", "Access", "After loading, the box is reachable on: " + "; ".join(
            f"{e.name} {cidr(e.get('ip')) if e.get('ip') else e.get1('mode')} ({' '.join(x for x in e.get('allowaccess') if x in ('https', 'ssh', 'http'))})" for e in mg[:6]) + ".")
    for e in out.entries("system admin"):
        th = [" ".join(e.get(f"trusthost{i}")) for i in range(1, 11) if e.get(f"trusthost{i}")]
        if th:
            rep.add("info", "Access", f"Admin '{e.name}' may only log in from: {', '.join(th)}.")
    used = {v for v in (F or {}).values() if v}
    fac = [e.name for e in physical(tgt) if e.name not in used and (e.get1("mode") in ("dhcp", "pppoe") or
           any(x in (e.get("allowaccess") or []) for x in ("https", "ssh", "http"))) and e.name != "mgmt"]
    if fac:
        rep.add("warn", "Access", f"New-box ports you did not map keep their factory settings: {', '.join(fac)} "
                "(DHCP client and/or admin access). Disable them or remove the access if they are not needed.")
    g = out.table("system global")
    if g and g.get1("admin-sport") and g.get1("admin-sport") != "443":
        rep.add("info", "Access", f"The web admin page moves to port {g.get1('admin-sport')} (https://<ip>:{g.get1('admin-sport')}).")


# ---- CLI scripts ------------------------------------------------------------------
GROUPS = [
    ("Interfaces & zones", ("system interface", "system virtual-switch", "system switch-interface", "system zone", "system virtual-wire-pair")),
    ("Routing & SD-WAN", ("system sdwan", "router ", "system link-monitor")),
    ("Network services", ("system dhcp server", "system dns", "system ntp", "system dns-database", "system snmp", "system ddns")),
    ("Addresses", ("firewall address", "firewall addrgrp", "firewall multicast-address", "firewall wildcard-fqdn", "firewall internet-service-")),
    ("Services & schedules", ("firewall service", "firewall schedule")),
    ("VIPs & IP pools", ("firewall vip", "firewall ippool")),
    ("Users & authentication", ("user ", "system admin", "system accprofile")),
    ("Security profiles", ("antivirus ", "webfilter ", "application ", "ips ", "dnsfilter ", "firewall ssl-ssh-profile", "firewall profile-protocol-options",
                           "file-filter ", "dlp ", "emailfilter ", "voip ", "waf ", "icap ", "videofilter ", "firewall shaper")),
    ("VPN", ("vpn ",)),
    ("Policies", ("firewall policy", "firewall shaping-policy", "firewall local-in-policy", "firewall central-snat-map", "firewall proxy-policy", "firewall DoS-policy", "firewall multicast-policy")),
    ("Logging", ("log ",)),
    ("System", ("system ",)),
]
SKIP_CLI = tuple(HARDWARE_BLOCKS) + ("system replacemsg", "system custom-language", "wireless-controller", "switch-controller",
                                     "system sso-forticloud-admin", "system object-tagging", "system federated-upgrade",
                                     "system auto-install", "system console", "system ftm-push", "system central-management",
                                     "system fortiguard", "system session-helper", "system snmp sysinfo", "firewall internet-service-name",
                                     "firewall internet-service-definition", "system ipam", "log memory setting", "log null-device setting",
                                     "system automation-", "endpoint-control fctems", "system cluster-sync", "system ha")
DROP_KEYS = {"uuid", "snmp-index", "gui-ignore-release-overview-version"}
SKIP_SUB = {"gui-dashboard"}          # an admin's dashboard widget layout: cosmetic, and its keys changed in 7.4


def group_of(name):
    for g, pre in GROUPS:
        if any(name == p or name.startswith(p) for p in pre):
            return g
    return "Other"


SV = {"v": ""}        # FortiOS version of the old file while CLI is generated


def _old_key(l):
    """True if this key is known to exist on the old box's firmware (so leaving it out there meant 'default')."""
    return not SV["v"] or schema_valid(cpath(l), l.key, "v" + SV["v"]) is True


def _sig(l):
    return (l.cmd, l.key, tuple(v for v, _ in l.vals))


def _flat(node, pre=""):
    """Every line under a node with its position, so 'does the new box already have all of this' is a subset test."""
    out = set()
    for c in node.children:
        if c.kind == "line" and c.key not in DROP_KEYS:
            out.add((pre,) + _sig(c))
        elif c.kind == "config":
            out |= _flat(c, f"{pre}/config {c.name}")
            out.add((pre, "config", c.name, ()))
        elif c.kind == "edit":
            out |= _flat(c, f"{pre}/edit {c.name}")
            out.add((pre, "edit", c.name, ()))
    return out


def covered(node, base, exact=False):
    """True when the new box's entry already contains everything the old box set. exact: and has no settings of its own
    that the old entry leaves at default (factory objects like services are compared without exact)."""
    if base is None or not _flat(node) <= _flat(base):
        return False
    if exact:
        have = {l.key for l in node.lines() if l.cmd == "set"}
        if any(b.cmd == "set" and b.key not in have and b.key not in DROP_KEYS and _old_key(b) for b in base.lines()):
            return False
        if {b.name for b in base.edits()} - {x.name for x in node.edits()}:
            return False
    return True


def cli_sections(out, tgt, opts, sv="", drop=(), own=()):
    """Copy-paste CLI blocks for a new box that runs its factory/baseline config.
    Entries the new box already has are left out; entries it has in another form are made to match the old box.
    Order: certificates, then FortiOS's own order (dependencies first). drop: tables not carried (the new box's own
    entries there are left alone). own: {(table, name)} of unticked sections the new box keeps as its own."""
    SV["v"] = sv
    sections = []
    tgt_tabs = {c.name: c for c in tgt.root.children if c.kind == "config"}
    if out.multivdom:
        return sections                                    # multi-VDOM: use file A or B (explained in the review)
    prep = prep_section(out, tgt, drop)
    if prep:
        sections.append(prep)
    blocks = [c for c in out.root.children if c.kind == "config"]
    blocks = [c for c in blocks if c.name in OWN_CERTS] + [c for c in blocks if c.name not in OWN_CERTS]
    for blk in blocks:
        if blk.name in ("global", "vdom"):
            continue
        name = blk.name
        if name.startswith(SKIP_CLI):
            continue
        base = tgt_tabs.get(name)
        if name == "system virtual-switch":
            base = None                                   # ports were moved in the prepare step
        edits = blk.edits()
        if edits:
            base_edits = {e.name: e for e in base.edits()} if base else {}
            keep, same = [], 0
            for e in edits:
                b = base_edits.get(e.name)
                if b is not None and name in OWN_CERTS:     # the new box's own certificates and keys stay its own
                    same += 1
                    continue
                if covered(e, b) or (name, e.name) in own:     # factory object the old box left as it was / unticked
                    same += 1
                    continue
                keep.append((e, b))
            if not keep:
                continue
            body = [edit_cli(e, b, name) for e, b in keep]
            text = f"config {_cfgname(blk)}\n" + "".join(body) + "end\n"
            count = len(keep)
            new = sum(1 for _, b in keep if b is None)
            note = plural(count, "entry") + (f", {count - new} changed on top of the new box's own" if count - new and new else "")
            if same:
                note += f" ({same} already on the new box, left out)"
        else:
            if covered(blk, base, exact=name not in KEEP_EXTRA):
                continue
            text = settings_cli(blk, base)
            if not text:
                continue
            count, note = 0, "settings"
        sections.append({"id": name, "title": name, "group": group_of(name), "count": count, "note": note, "text": text,
                         "lines": text.count("\n")})
    return sections


OWN_CERTS = ("vpn certificate local", "vpn certificate ca", "firewall ssh local-key", "firewall ssh local-ca")


def _cfgname(blk):
    return blk.raw.strip()[len("config "):] if blk.raw else blk.name


def _strip(l):
    return l.kind == "line" and l.key in DROP_KEYS


def _ename(e):
    return fgt.quote(e.name) if (e.quoted or not e.name.isdigit()) else e.name


def _unsets(c_lines, base, ind, skip=()):
    """'unset' for every setting the new box has that the old entry leaves at default (only keys the old firmware knew)."""
    have = {l.key for l in c_lines if l.cmd == "set"}
    return [f"{ind}unset {b.key}\n" for b in base.lines()
            if b.cmd == "set" and b.key not in have and b.key not in DROP_KEYS and b.key not in skip and b.key not in SECURE_KEYS and _old_key(b)]


SECURE_KEYS = {"banned-cipher", "ssl-min-proto-ver", "ssl-max-proto-ver", "strong-crypto", "admin-https-ssl-banned-ciphers",
               "admin-https-ssl-versions", "ssl-static-key-ciphers", "admin-https-ssl-ciphersuites"}   # newer firmware's hardening stays


def edit_cli(e, base, table, depth=1):
    """One 'edit ... next' block. If the new box already has this entry in another form, the result is made to match
    the old entry exactly: differing lines are set, settings the old entry did not have are unset, sub-entries it did
    not have are deleted."""
    ind = "    " * depth
    out = [f"{ind}edit {_ename(e)}\n"]
    phys = table == "system interface" and e.get1("type") == "physical"
    bsig = {_sig(l) for l in base.lines()} if base is not None else set()
    if base is not None:
        if phys and base.get1("mode", "static") != "static" and not e.get1("mode"):
            out.append(f"{ind}    set mode static\n")
        out += _unsets(e.lines(), base, ind + "    ", ("type", "vdom", "mode") + (HW_KEYS if phys else ()))
    btype = base.get1("type") if base is not None else None
    for c in e.children:
        if c.kind == "line":
            if _strip(c) or _sig(c) in bsig or (c.key == "type" and (phys or (base is not None and c.vals and c.vals[0][0] == btype))):
                continue
            out.append(fgt.write(c, depth + 1))
        elif c.kind == "config":
            if c.name in SKIP_SUB:
                continue
            bsub = base.block(c.name) if base is not None else None
            if covered(c, bsub, exact=True):
                continue
            out.append(sub_cli(c, bsub, depth + 1))
        elif c.kind == "other" and c.raw.strip():
            out.append(c.raw + "\n")
    out.append(f"{ind}next\n")
    return "".join(out)


def sub_cli(c, base, depth, exact=True):
    ind = "    " * depth
    out = [f"{ind}config {_cfgname(c)}\n"]
    bsig = {_sig(l) for l in base.lines()} if base is not None else set()
    bmap = {b.name: b for b in base.edits()} if base is not None else {}
    if base is not None and exact:
        out += _unsets(c.lines(), base, ind + "    ")
        names = {x.name for x in c.edits()}
        out += [f"{ind}    delete {_ename(b)}\n" for b in base.edits() if b.name not in names]
    for x in c.children:
        if x.kind == "line":
            if not _strip(x) and _sig(x) not in bsig:
                out.append(fgt.write(x, depth + 1))
        elif x.kind == "edit":
            b = bmap.get(x.name)
            if not covered(x, b, exact=True):
                out.append(edit_cli(x, b, "", depth + 1))
        elif x.kind == "config":
            if x.name in SKIP_SUB:
                continue
            b = base.block(x.name) if base is not None else None
            if not covered(x, b, exact=True):
                out.append(sub_cli(x, b, depth + 1, exact))
    out.append(f"{ind}end\n")
    return "".join(out)


def settings_cli(blk, base):
    """Settings block (no entries): the lines that differ from the new box. 'system global' keeps the new box's own
    extra settings (alias, hardware features); other blocks are made to match the old box exactly."""
    body = sub_cli(blk, base, 0, exact=blk.name not in KEEP_EXTRA).splitlines(keepends=True)[1:-1]
    if not body:
        return ""
    return f"config {_cfgname(blk)}\n" + "".join(body) + "end\n"


KEEP_EXTRA = ("system global",)


PREP_TABLES = ("firewall policy", "system dhcp server", "router static", "firewall vip", "firewall ippool")


def prep_section(out, tgt, drop=()):
    """Before anything else: free the new box's ports from its factory switch/zones so they can be used on their own,
    and remove factory DHCP servers / policies / routes that the old box does not have (not in tables left out)."""
    lines = []
    want = {}
    for vs in out.entries("system virtual-switch"):
        p = vs.block("port")
        want[vs.name] = {e.name for e in (p.edits() if p else [])}
    for vs in tgt.entries("system virtual-switch"):
        p = vs.block("port")
        have = [e.name for e in (p.edits() if p else [])]
        keep = want.get(vs.name, set())
        rm = [x for x in have if x not in keep]
        add_first = [x for x in keep if x not in have]
        if not keep and rm:
            rm = rm[:-1]                                  # a hardware switch cannot be left with no ports
        if rm or add_first:
            lines.append(f"config system virtual-switch\n    edit {fgt.quote(vs.name)}\n        config port\n")
            lines += [f"            edit {fgt.quote(x)}\n            next\n" for x in sorted(add_first, key=_natkey)]
            lines += [f"            delete {fgt.quote(x)}\n" for x in rm]
            lines.append("        end\n    next\nend\n")
    fac = []
    for name in PREP_TABLES:
        if name in drop:
            continue
        mine = {e.name for e in out.entries(name)}
        theirs = [e for e in tgt.entries(name) if e.name not in mine]
        if theirs:
            fac.append(f"config {name}\n" + "".join(f"    delete {fgt.quote(e.name) if not e.name.isdigit() else e.name}\n" for e in theirs) + "end\n")
    if not lines and not fac:
        return None
    text = "".join(lines) + "".join(fac)
    return {"id": "prep", "title": "Prepare the new box", "group": "Prepare", "count": 0,
            "note": "run this first: removes factory DHCP/policies the old box does not have and frees ports from the built-in switch",
            "text": text, "lines": text.count("\n")}
