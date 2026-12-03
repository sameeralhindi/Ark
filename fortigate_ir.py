"""FortiGate side of cross-vendor migrations: FortiGate backup (.conf) <-> vendor-neutral Model (model.py).

read(text)     -> Model. One VDOM: on a multi-VDOM backup the VDOM with the most policies (the others are noted).
write(m, opts) -> one CLI script to paste on a FortiOS 7.x unit (single VDOM).
How FortiGate objects land in the model (see also model.py):
  VIP      -> an address named like the VIP holding the external IP (policies keep it as dst) plus a Nat whose orig_dst
              is that address: "static" for a VIP with nat-source-vip (1:1 both ways), else "dnat" (with ports for a
              port forward). The writer turns such rule destinations back into VIPs.
  IP pool  -> an address with an extra key "pool" (its FortiGate type); policy NAT stays on the rule (rule nat/pool).
  service  -> one Svc per protocol; a FortiGate service that mixes protocols or source ports becomes a group of Svcs.
"""
import ipaddress, re, secrets
import fgt, model
from convert import cidr
from model import ANY, note
from refs import PROFILE_FIELDS

# FortiOS 7.4 factory 'firewall service custom' (name:key vals;key vals). Used to fill built-ins a file leaves out and to
# reuse the target's own built-ins instead of redefining them.
PREDEF = (
    "ALL:protocol IP|ALL_TCP:tcp-portrange 1-65535|ALL_UDP:udp-portrange 1-65535|ALL_ICMP:protocol ICMP|"
    "ALL_ICMP6:protocol ICMP6|GRE:protocol IP;protocol-number 47|AH:protocol IP;protocol-number 51|"
    "ESP:protocol IP;protocol-number 50|AOL:tcp-portrange 5190-5194|BGP:tcp-portrange 179|DHCP:udp-portrange 67-68|"
    "DNS:tcp-portrange 53;udp-portrange 53|FINGER:tcp-portrange 79|FTP:tcp-portrange 21|FTP_GET:tcp-portrange 21|"
    "FTP_PUT:tcp-portrange 21|GOPHER:tcp-portrange 70|H323:tcp-portrange 1720 1503;udp-portrange 1719|"
    "HTTP:tcp-portrange 80|HTTPS:tcp-portrange 443|IKE:udp-portrange 500 4500|IMAP:tcp-portrange 143|"
    "IMAPS:tcp-portrange 993|Internet-Locator-Service:tcp-portrange 389|IRC:tcp-portrange 6660-6669|"
    "L2TP:tcp-portrange 1701;udp-portrange 1701|LDAP:tcp-portrange 389|NetMeeting:tcp-portrange 1720|"
    "NFS:tcp-portrange 111 2049;udp-portrange 111 2049|NNTP:tcp-portrange 119|NTP:tcp-portrange 123;udp-portrange 123|"
    "OSPF:protocol IP;protocol-number 89|PC-Anywhere:tcp-portrange 5631;udp-portrange 5632|PING:protocol ICMP;icmptype 8|"
    "TIMESTAMP:protocol ICMP;icmptype 13|INFO_REQUEST:protocol ICMP;icmptype 15|INFO_ADDRESS:protocol ICMP;icmptype 17|"
    "ONC-RPC:tcp-portrange 111;udp-portrange 111|DCE-RPC:tcp-portrange 135;udp-portrange 135|POP3:tcp-portrange 110|"
    "POP3S:tcp-portrange 995|PPTP:tcp-portrange 1723|QUAKE:udp-portrange 26000 27000 27910 27960|"
    "RAUDIO:udp-portrange 7070|REXEC:tcp-portrange 512|RIP:udp-portrange 520|RLOGIN:tcp-portrange 513:512-1023|"
    "RSH:tcp-portrange 514:512-1023|SCCP:tcp-portrange 2000|SIP:tcp-portrange 5060;udp-portrange 5060|"
    "SIP-MSNmessenger:tcp-portrange 1863|SAMBA:tcp-portrange 139|SMTP:tcp-portrange 25|SMTPS:tcp-portrange 465|"
    "SNMP:tcp-portrange 161-162;udp-portrange 161-162|SSH:tcp-portrange 22|SYSLOG:udp-portrange 514|"
    "TALK:udp-portrange 517-518|TELNET:tcp-portrange 23|TFTP:udp-portrange 69|MGCP:tcp-portrange 2428;udp-portrange 2427 2727|"
    "UUCP:tcp-portrange 540|VDOLIVE:tcp-portrange 7000-7010|WAIS:tcp-portrange 210|WINFRAME:tcp-portrange 1494 2598|"
    "X-WINDOWS:tcp-portrange 6000-6063|PING6:protocol ICMP6;icmptype 128|MS-SQL:tcp-portrange 1433 1434|"
    "MYSQL:tcp-portrange 3306|RDP:tcp-portrange 3389|VNC:tcp-portrange 5900|DHCP6:udp-portrange 546 547|"
    "SQUID:tcp-portrange 3128|SOCKS:tcp-portrange 1080;udp-portrange 1080|WINS:tcp-portrange 1512;udp-portrange 1512|"
    "RADIUS:udp-portrange 1812 1813|RADIUS-OLD:udp-portrange 1645 1646|CVSPSERVER:tcp-portrange 2401;udp-portrange 2401|"
    "AFS3:tcp-portrange 7000-7009;udp-portrange 7000-7009|TRACEROUTE:udp-portrange 33434-33535|"
    "RTSP:tcp-portrange 554 7070 8554;udp-portrange 554|MMS:tcp-portrange 1755;udp-portrange 1024-5000|"
    "KERBEROS:tcp-portrange 88 464;udp-portrange 88 464|LDAP_UDP:udp-portrange 389|SMB:tcp-portrange 445|NONE:tcp-portrange 0")

PROFILE_KIND = {"av-profile": "av", "webfilter-profile": "web", "application-list": "app", "ips-sensor": "ips",
                "ssl-ssh-profile": "ssl", "dnsfilter-profile": "dns"}


# ---- reading helpers ------------------------------------------------------------------------------------
class _E:
    """An entry merged from every 'edit NAME' of a table (a later block may change an entry); set/append/unset in order."""
    def __init__(self, name, nodes):
        self.name, self.nodes = name, nodes

    def get(self, key):
        v = None
        for n in self.nodes:
            for c in n.children:
                if c.kind == "line" and c.key == key:
                    vals = [x for x, _ in c.vals]
                    if c.cmd == "set":
                        v = vals
                    elif c.cmd == "append":
                        v = (v or []) + vals
                    elif c.cmd == "unset":
                        v = None
        return v

    def get1(self, key, default=""):
        v = self.get(key)
        return v[0] if v else default

    def sub(self, name):
        return _merge(c for n in self.nodes for c in n.children if c.kind == "config" and c.name == name)


def _merge(blocks):
    by = {}
    for b in blocks:
        for e in b.edits():
            by.setdefault(e.name, []).append(e)
    return [_E(k, v) for k, v in by.items()]


class _Fake(_E):
    """A predefined service from the PREDEF text."""
    def __init__(self, name, text):
        self.name, self.kv = name, {}
        for part in text.split(";"):
            k, _, v = part.partition(" ")
            self.kv[k] = v.split()

    def get(self, key):
        return self.kv.get(key)


PRE = {n: _Fake(n, t) for n, _, t in (x.partition(":") for x in PREDEF.split("|"))}


def _scope(root):
    """Top-level blocks to read: the global ones plus one VDOM's. -> (blocks, VDOM read, all VDOM names)."""
    common, vdoms = [], {}
    for c in root.children:
        if c.kind != "config":
            continue
        if c.name == "global":
            common += [g for g in c.children if g.kind == "config"]
        elif c.name == "vdom":
            for v in c.edits():
                vdoms.setdefault(v.name, []).extend(g for g in v.children if g.kind == "config")
        else:
            common.append(c)
    if not vdoms:
        return common, "", []
    pick = max(vdoms, key=lambda k: sum(len(b.edits()) for b in vdoms[k] if b.name == "firewall policy"))
    return common + vdoms[pick], pick, list(vdoms)


def _range(s):
    """'80' / '80-90' -> [lo, hi], or None."""
    m = re.fullmatch(r"(\d+)(?:-(\d+))?", s.strip())
    if not m:
        return None
    lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
    return [lo, hi] if 0 <= lo <= hi <= 65535 else None


def _svc(name, e):
    """FortiGate custom service -> ([Svc], None) or (None, why it cannot be converted).
    Several Svcs when it mixes protocols or source ports (the caller groups them under the original name)."""
    if e.get1("proxy") == "enable":
        return None, "it is an explicit-proxy service"
    proto, c = e.get1("protocol", "TCP/UDP/SCTP").upper(), e.get1("comment")
    if proto in ("ICMP", "ICMP6"):
        t, k = e.get1("icmptype"), e.get1("icmpcode")
        return [model.svc(name, proto.lower(), comment=c, icmp_type=int(t) if t.isdigit() else None,
                          icmp_code=int(k) if k.isdigit() else None)], None
    if proto in ("IP", "ALL"):
        n = e.get1("protocol-number", "0")
        if not n.isdigit() or int(n) > 255:
            return None, f"protocol number '{n}' is not valid"
        return [model.svc(name, "ip", comment=c, ipproto=int(n)) if int(n) else model.svc(name, "any", comment=c)], None
    if not proto.startswith("TCP/UDP"):
        return None, f"protocol {proto} (explicit proxy) has no equivalent"
    if e.get1("fqdn") or e.get1("iprange", "0.0.0.0") != "0.0.0.0":
        return None, "it only matches one destination address (iprange/fqdn), which a service elsewhere cannot do"
    if e.get("udplite-portrange"):
        return None, "UDP-Lite ports have no equivalent"
    by = {}                                              # source ports -> {protocol: [destination ranges]}
    for key, p in (("tcp-portrange", "tcp"), ("udp-portrange", "udp"), ("sctp-portrange", "sctp")):
        for r in e.get(key) or []:
            d, _, s = r.partition(":")
            dr, sr = _range(d), (_range(s) if s else [0, 65535])
            if dr is None or sr is None:
                return None, f"port range '{r}' is not understood"
            by.setdefault(() if sr[0] <= 1 and sr[1] == 65535 else tuple(sr), {}).setdefault(p, []).append(dr)
    if not by:
        return None, "it has no ports"
    parts = []
    for sk, ps in by.items():
        if ps.get("tcp") and ps.get("tcp") == ps.get("udp"):
            ps["tcp-udp"] = ps.pop("tcp")
            ps.pop("udp")
        parts += [(p, d, [list(sk)] if sk else []) for p, d in ps.items()]
    if len(parts) == 1:
        return [model.svc(name, parts[0][0], parts[0][1], parts[0][2], c)], None
    return [model.svc(f"{name}-{p}" + (str(i) if [q for q, _, _ in parts].count(p) > 1 else ""), p, d, s, c)
            for i, (p, d, s) in enumerate(parts, 1)], None


def _addr(e, ifaces):
    """FortiGate firewall address -> (type, value) or (None, why it cannot be converted)."""
    t = e.get1("type", "ipmask")
    if t == "ipmask":
        s = e.get("subnet")
        typ, v = model.classify(cidr(s) if s else "0.0.0.0/0")
        return (typ, v) if typ in ("host", "subnet", "any") else (None, f"subnet '{' '.join(s)}' is not understood")
    if t == "iprange":
        a, b = e.get1("start-ip"), e.get1("end-ip")
        try:
            if ipaddress.IPv4Address(a) > ipaddress.IPv4Address(b):
                return None, "the IP range ends before it starts"
        except ValueError:
            return None, "the IP range is incomplete"
        return ("host", a) if a == b else ("range", f"{a}-{b}")
    if t in ("fqdn", "wildcard-fqdn"):
        return ("fqdn", e.get1(t)) if e.get1(t) else (None, "the FQDN is empty")
    if t == "geography":
        return ("geo", e.get1("country")) if e.get1("country") else (None, "no country is set")
    if t == "interface-subnet":
        i = ifaces.get(e.get1("interface"))
        if i and i["ip"]:
            return "subnet", str(ipaddress.IPv4Interface(i["ip"]).network)
        return None, f"it is the subnet of interface '{e.get1('interface')}', which has no address in this file"
    return None, {"wildcard": "wildcard masks have no equivalent", "mac": "MAC addresses have no equivalent",
                  "dynamic": "dynamic (SDN/fabric) addresses have no equivalent"}.get(t, f"type '{t}' has no equivalent")


# ---- read -----------------------------------------------------------------------------------------------
def detect(text):
    t = (text.decode("utf-8", "replace") if isinstance(text, bytes) else text)[:20000].lstrip("﻿ \r\n\t")
    return t.startswith("#config-version=FG") or bool(re.search(r"^config (system|firewall|router|vpn) ", t, re.M)
                                                     and re.search(r"^\s+(edit|set) ", t, re.M))


def read(data, name=""):
    m = model.empty("fortigate")
    try:
        _read(m, data)
    except Exception as e:                               # contract: never raise on odd input
        note(m, "error", "file", f"The file could not be read completely ({type(e).__name__}); the result is incomplete.")
    return m


def _read(m, data):
    text = (data.decode("utf-8", "replace") if isinstance(data, bytes) else data).lstrip("﻿")
    if "\x00" in text[:4096]:
        note(m, "error", "file", "This is a binary (encrypted) backup. Use the plain-text .conf backup.")
        return
    root = fgt.parse(text)
    h = fgt.header(root)
    m["model"], m["version"] = h.get("model", ""), h.get("version", "")
    blocks, vdom, vdoms = _scope(root)
    T = lambda n: _merge(b for b in blocks if b.name == n)
    S = lambda n: _E("", [b for b in blocks if b.name == n])
    m["hostname"] = S("system global").get1("hostname")
    if vdoms:
        note(m, "warn", "vdom", f"Multi-VDOM backup: only VDOM '{vdom}' (the one with the most policies) was read. "
             f"Not converted: {', '.join(v for v in vdoms if v != vdom)}.")
    ifs = _read_interfaces(m, T, S, vdom)
    sdwan = _read_zones(m, T, S, ifs)
    amap, bad = {"all": ANY}, {}                           # FortiGate name -> model name (or ANY) / -> why not
    _read_addresses(m, T, ifs, amap, bad)
    central = S("system settings").get1("central-nat") == "enable"
    _read_vips(m, T, amap, bad, central)
    pools = _read_pools(m, T, amap)
    _read_groups(m, T, amap, bad)
    smap, sbad = {"ALL": ANY}, {}
    _read_services(m, T, smap, sbad)
    _read_policies(m, T, S, ifs, amap, bad, smap, sbad, pools, central)
    if central:
        _read_central_snat(m, T, amap, pools)
    _read_routes(m, T, ifs, amap, sdwan)
    _read_vpns(m, T, amap)
    m["users"] = [e.name for e in T("user local")] + [e.name for e in T("user group")]
    if m["users"]:
        note(m, "info", "user", f"{len(m['users'])} local users / user groups: only their names are read "
             "(no passwords, memberships or authentication servers).")
    _note_left_out(m, T, S)


def _read_interfaces(m, T, S, vdom):
    kinds = {"physical": "physical", "aggregate": "aggregate", "redundant": "aggregate", "hard-switch": "switch",
             "switch": "switch", "loopback": "loopback", "tunnel": "tunnel"}
    vsw = {e.name: [p.name for p in e.sub("port")] for e in T("system virtual-switch")}
    sw = {e.name: e.get("member") or [] for e in T("system switch-interface")}
    for e in T("system interface"):
        if vdom and e.get1("vdom") not in ("", vdom):
            continue
        t = e.get1("type", "physical")
        kind = "vlan" if e.get1("vlanid") else kinds.get(t, "other")
        ip = cidr(e.get("ip")) if e.get("ip") else ""
        try:
            ip = "" if not ip or ip.startswith("0.0.0.0/") else str(ipaddress.IPv4Interface(ip))
        except ValueError:
            note(m, "warn", "interface", f"Interface {e.name}: address '{ip}' is not understood and was left out.")
            ip = ""
        mode = e.get1("mode", "static")
        if mode not in ("static", "dhcp", "pppoe"):
            note(m, "warn", "interface", f"Interface {e.name}: addressing mode '{mode}' is not converted (read as static).")
            mode = "static"
        vid = e.get1("vlanid")
        m["interfaces"].append(model.iface(
            e.name, kind=kind, ip=ip, mode=mode, vlan=int(vid) if vid.isdigit() else None,
            parent=e.get1("interface") if kind in ("vlan", "tunnel") else "",
            members=e.get("member") or vsw.get(e.name) or sw.get(e.name) or [], description=e.get1("description"),
            enabled=e.get1("status", "up") != "down", access=e.get("allowaccess") or [],
            role=e.get1("role") if e.get1("role") in ("lan", "wan", "dmz") else "", alias=e.get1("alias")))
        sec = [cidr(x.get("ip")) for x in e.sub("secondaryip") if x.get("ip")]
        if sec:
            note(m, "warn", "interface", f"Interface {e.name}: secondary addresses {', '.join(sec)} are not converted.")
    return {i["name"]: i for i in m["interfaces"]}


def _read_zones(m, T, S, ifs):
    """System zones, and SD-WAN zones as plain zones of their member ports. -> {sdwan zone: [(port, gateway, on)]}"""
    for e in T("system zone"):
        z = {"name": e.name, "interfaces": e.get("interface") or []}
        if e.get1("intrazone") == "allow":
            z["intrazone"] = "allow"
            note(m, "warn", "zone", f"Zone {e.name} allows traffic between its interfaces without a policy (intrazone "
                 "allow); a target that cannot do this needs explicit rules.")
        m["zones"].append(z)
    sdwan = {}
    for t in ("system sdwan", "system virtual-wan-link"):
        s = S(t)
        members = s.sub("members")
        if not members or s.get1("status", "disable") != "enable":
            continue
        for mb in members:
            sdwan.setdefault(mb.get1("zone", "virtual-wan-link"), []).append(
                (mb.get1("interface"), mb.get1("gateway"), mb.get1("status", "enable") == "enable"))
        for zn in [z.name for z in s.sub("zone")] or ["virtual-wan-link"]:
            m["zones"].append({"name": zn, "interfaces": [p for p, _, _ in sdwan.get(zn, []) if p], "sdwan": True})
        note(m, "info", "sdwan", "SD-WAN zones were read as plain zones of their member ports; SD-WAN rules, health "
             "checks and member priorities are not converted.")
    for z in m["zones"]:
        for x in z["interfaces"]:
            if x in ifs:
                ifs[x]["zone"] = z["name"]
    return sdwan


def _read_addresses(m, T, ifs, amap, bad):
    for e in T("firewall address"):
        typ, v = _addr(e, ifs)
        if typ is None:
            bad[e.name] = v
            note(m, "info", "address", f"Address {e.name} not converted: {v}.")
        elif typ == "any":
            amap[e.name] = ANY
        else:
            if e.get1("type") == "interface-subnet":
                note(m, "info", "address", f"Address {e.name} (subnet of interface {e.get1('interface')}) was fixed to {v}.")
            m["addresses"].append(model.addr(e.name, typ, v, e.get1("comment")))
            amap[e.name] = e.name
    n6 = len(T("firewall address6")) + len(T("firewall addrgrp6"))
    if n6:
        note(m, "info", "address", f"{n6} IPv6 addresses/groups not converted (IPv6 is not supported).")


def _read_vips(m, T, amap, bad, central):
    for e in T("firewall vip"):
        why = ""
        typ, ext, mapped = e.get1("type", "static-nat"), e.get1("extip"), e.get("mappedip") or []
        if typ != "static-nat":
            why = f"VIP type '{typ}' has no equivalent"
        elif e.get("src-filter") or e.get("service") or e.get("extaddr") or e.get("mapped-addr"):
            why = "it uses a source filter, services or address objects"
        elif len(mapped) != 1:
            why = "it maps to several address ranges"
        else:
            et, ev = model.classify(ext)
            mt, mv = model.classify(mapped[0])
            if et not in ("host", "range") or mt not in ("host", "range"):
                why = f"external '{ext}' / mapped '{mapped[0]}' address is not understood"
        if why:
            bad[e.name] = why
            note(m, "warn", "nat", f"VIP {e.name} not converted: {why}.")
            continue
        pf, nsv = e.get1("portforward") == "enable", e.get1("nat-source-vip") == "enable"
        if pf and nsv:
            note(m, "warn", "nat", f"VIP {e.name}: nat-source-vip (connections the server starts leave with {ext}) is not "
                 "converted for a port forward; add an IP pool for that server's outbound traffic on the target.")
        m["addresses"].append(model.addr(e.name, et, ev, f"VIP {e.name}" + (f": {e.get1('comment')}" if e.get1("comment") else "")))
        amap[e.name] = e.name
        ei = e.get1("extintf", "any")
        m["nat"].append(model.nat(                       # 1:1 both ways only with nat-source-vip; otherwise one-way DNAT
            e.name, "static" if nsv and not pf else "dnat", in_if=ANY if ei == "any" else ei, orig_dst=e.name, trans_dst=mv,
            proto=e.get1("protocol", "tcp") if pf else "", orig_port=e.get1("extport") if pf else "",
            trans_port=(e.get1("mappedport") or e.get1("extport")) if pf else "", comment=e.get1("comment")))
    for e in T("firewall vipgrp"):
        mem = [x for x in e.get("member") or [] if x in amap]
        if not mem:
            bad[e.name] = "none of its VIPs could be converted"
            note(m, "warn", "nat", f"VIP group {e.name} not converted: none of its VIPs could be converted.")
            continue
        m["addr_groups"].append({"name": e.name, "members": mem, "comment": e.get1("comments") or e.get1("comment")})
        amap[e.name] = e.name
    if central and T("firewall vip"):
        note(m, "warn", "nat", "Central NAT mode: VIPs apply on their own and policies match the real (mapped) "
             "addresses, so the converted rules point at the servers' real addresses, not at the public ones. Review DNAT rules.")
    n6 = len(T("firewall vip6"))
    if n6:
        note(m, "info", "nat", f"{n6} IPv6 VIPs not converted (IPv6 is not supported).")


def _read_pools(m, T, amap):
    """IP pools -> addresses with "pool". -> {pool name: address name}"""
    pools, names = {}, {a["name"] for a in m["addresses"]}
    for e in T("firewall ippool"):
        a, b, typ = e.get1("startip"), e.get1("endip"), e.get1("type", "overload")
        t, v = model.classify(f"{a}-{b}" if a != b else a)
        if t not in ("host", "range"):
            note(m, "warn", "nat", f"IP pool {e.name} not converted: range '{a} - {b}' is not understood.")
            continue
        if typ not in ("overload", "one-to-one"):
            note(m, "warn", "nat", f"IP pool {e.name}: type '{typ}' is kept as a plain address range on other vendors.")
        n = e.name if e.name not in names else model.safe_name(e.name + "-pool", 79, set(x.lower() for x in names))
        names.add(n)
        m["addresses"].append(dict(model.addr(n, t, v, e.get1("comments")), pool=typ))
        pools[e.name] = n
    return pools


def _read_groups(m, T, amap, bad):
    raw = {}
    for e in T("firewall addrgrp"):
        if e.get1("exclude") == "enable":
            bad[e.name] = "address groups with exclusions have no equivalent"
            note(m, "warn", "address", f"Address group {e.name} not converted: it excludes members, which has no equivalent.")
        else:
            raw[e.name] = e

    def res(name, stack):
        if name in amap or name in bad:
            return amap.get(name)
        if name not in raw or name in stack:
            return None
        e = raw[name]
        mem, drop = [], []
        for x in e.get("member") or []:
            r = res(x, stack | {name})
            (mem if r else drop).append(r or x)
        if ANY in mem:
            mem = [ANY]
        if drop:
            note(m, "warn", "address", f"Address group {name}: members {', '.join(drop)} could not be converted and were "
                 "left out (rules using this group match less; for deny rules that means more traffic is allowed).")
        if not mem:
            bad[name] = "none of its members could be converted"
            return None
        m["addr_groups"].append({"name": name, "members": mem, "comment": e.get1("comment")})
        amap[name] = name
        return name
    for n in raw:
        res(n, frozenset())


def _read_services(m, T, smap, sbad):
    svcs = {e.name: e for e in T("firewall service custom")}
    names = set(svcs) | {e.name for e in T("firewall service group")}
    for name, e in svcs.items():
        if name not in smap:
            _add_svc(m, name, e, smap, sbad, names)
    groups = {e.name: e for e in T("firewall service group")}

    def res(name, stack):
        if name in smap or name in sbad:
            return smap.get(name)
        if name not in groups:
            if name in PRE:                              # built-in the file does not define (hand-written files)
                note(m, "info", "service", f"Service {name} is not defined in this file; the FortiOS default definition was used.")
                return _add_svc(m, name, PRE[name], smap, sbad, names)
            return None
        if name in stack:
            return None
        e = groups[name]
        if e.get1("proxy") == "enable":
            sbad[name] = "it is an explicit-proxy service group"
            return None
        mem, drop = [], []
        for x in e.get("member") or []:
            r = res(x, stack | {name})
            (mem if r else drop).append(r or x)
        if ANY in mem:
            mem = [ANY]
        if drop:
            note(m, "warn", "service", f"Service group {name}: members {', '.join(drop)} could not be converted and were left "
                 "out (rules using this group match less; for deny rules that means more traffic is allowed).")
        if not mem:
            sbad[name] = "none of its members could be converted"
            return None
        m["svc_groups"].append({"name": name, "members": mem, "comment": e.get1("comment")})
        smap[name] = name
        return name
    for n in groups:
        res(n, frozenset())
    return res


def _add_svc(m, name, e, smap, sbad, names):
    parts, why = _svc(name, e)
    if parts is None:
        sbad[name] = why
        note(m, "info", "service", f"Service {name} not converted: {why}.")
        return None
    if len(parts) == 1 and parts[0]["proto"] == "any":
        smap[name] = ANY
        return ANY
    if len(parts) > 1:
        for p in parts:
            p["name"] = model.safe_name(p["name"], 79, {x.lower() for x in names}, r"[\x00-\x1f]")
            names.add(p["name"])
        m["svc_groups"].append({"name": name, "members": [p["name"] for p in parts], "comment": e.get1("comment")})
    m["services"] += parts
    smap[name] = name
    return name


def _read_policies(m, T, S, ifs, amap, bad, smap, sbad, pools, central):
    known_if = set(ifs) | {z["name"] for z in m["zones"]}
    sched = {e.name: f"{' '.join(e.get('day') or [])} {e.get1('start')}-{e.get1('end')}".strip()
             for e in T("firewall schedule recurring")}
    sched.update({e.name: f"one-time {' '.join(e.get('start') or [])} to {' '.join(e.get('end') or [])}"
                  for e in T("firewall schedule onetime")})
    sched.update({e.name: "group of " + ", ".join(e.get("member") or []) for e in T("firewall schedule group")})
    used_sched = {}
    for e in T("firewall policy"):
        nm = e.get1("name")
        tag = f"Policy {e.name}" + (f' "{nm}"' if nm else "")
        action = e.get1("action", "deny")
        lose = (" It was a deny rule: traffic it blocked may now be allowed by a later rule."
                if action != "accept" else "")
        lvl = "error" if action != "accept" else "warn"
        if e.get1("internet-service") == "enable" or e.get1("internet-service-src") == "enable":
            note(m, lvl, "policy", f"{tag} not converted: it matches Internet Service (ISDB) objects, which have no equivalent.{lose}")
            continue
        s4, d4 = e.get("srcaddr") or [], e.get("dstaddr") or []
        v6 = e.get("srcaddr6") or e.get("dstaddr6")
        if not s4 or not d4:
            note(m, "info" if v6 and not lose else lvl, "policy", f"{tag} not converted: " + (
                "it is IPv6 only (IPv6 is not supported)." if v6 else "it has no source or destination address.") + lose)
            continue
        if v6:
            note(m, "warn", "policy", f"{tag}: its IPv6 part was not converted; the IPv4 part was.")
        if action == "ipsec":
            note(m, "error", "policy", f"{tag} not converted: policy-based IPsec has no equivalent; use a route-based tunnel.")
            continue
        if e.get1("service-negate") == "enable":
            note(m, lvl, "policy", f"{tag} not converted: negated services have no equivalent.{lose}")
            continue
        if action == "deny" and e.get1("send-deny-packet") == "enable":
            action = "reject"
        missing = []

        def refs(vals, table, badtab):
            out = []
            for x in vals:
                r = table.get(x)
                if r is None:
                    missing.append(f"{x} ({badtab.get(x, 'not defined in this file')})")
                elif r not in out:
                    out.append(r)
            return [ANY] if ANY in out else out
        src, dst = refs(s4, amap, bad), refs(d4, amap, bad)
        svcs = []
        for x in e.get("service") or ["ALL"]:
            if x not in smap and x not in sbad and x in PRE:
                _add_svc(m, x, PRE[x], smap, sbad, {s["name"] for s in m["services"]})
                note(m, "info", "service", f"Service {x} is not defined in this file; the FortiOS default definition was used.")
            svcs.append(x)
        svcs = refs(svcs, smap, sbad)
        ifl = {}
        for k in ("srcintf", "dstintf"):
            v = [ANY if x == "any" else x for x in e.get(k) or ["any"]]
            for x in v:
                if x != ANY and x not in known_if:
                    missing.append(f"{x} (interface not in this VDOM)")
            ifl[k] = [x for x in v if x == ANY or x in known_if]
        if missing:
            if not (src and dst and svcs and ifl["srcintf"] and ifl["dstintf"]):
                note(m, lvl, "policy", f"{tag} not converted: it uses {', '.join(missing)}.{lose}")
                continue
            note(m, lvl, "policy", f"{tag} converted DISABLED: it uses {', '.join(missing)}, which could not be converted "
                 f"and was left out of the rule. Review it before enabling.{lose}")
        users = (e.get("groups") or []) + (e.get("users") or []) + (e.get("fsso-groups") or [])
        pool = ""
        if e.get1("nat") == "enable" and e.get1("ippool") == "enable" and e.get("poolname"):
            pn = e.get("poolname")
            pool = pools.get(pn[0], "")
            if len(pn) > 1 or not pool:
                note(m, "warn", "nat", f"{tag}: source NAT uses pools {', '.join(pn)}; only {pool or 'none'} was kept.")
        if e.get1("nat") == "enable" and not central:
            nip = e.get("natip") or []
            if nip and nip[0] != "0.0.0.0":
                note(m, "warn", "nat", f"{tag}: its NAT address (natip {' '.join(nip)}) is not converted; the rule NATs to "
                     "the egress interface address instead.")
            if e.get1("fixedport") == "enable":
                note(m, "warn", "nat", f"{tag}: fixed source port (fixedport) is not converted; NAT may change source ports.")
        sc = e.get1("schedule", "always")
        if sc != "always":
            used_sched.setdefault(sc, []).append(e.name)
        m["rules"].append(model.rule(
            e.name, name=nm, enabled=e.get1("status", "enable") != "disable" and not missing,
            src_if=ifl["srcintf"], dst_if=ifl["dstintf"], src=src, dst=dst, services=svcs, action=action,
            log=e.get1("logtraffic") == "all", nat=e.get1("nat") == "enable" and not central, pool=pool if not central else "",
            users=users, schedule="" if sc == "always" else sc, comment=e.get1("comments"),
            profiles={PROFILE_KIND.get(k, k): e.get1(k) for k in PROFILE_FIELDS if e.get1(k)} if e.get1("utm-status") == "enable" else {},
            src_negate=e.get1("srcaddr-negate") == "enable", dst_negate=e.get1("dstaddr-negate") == "enable"))
    for sc, ids in used_sched.items():
        note(m, "warn", "schedule", f"Schedule '{sc}' ({sched.get(sc, 'not defined in this file')}) limits policies "
             f"{', '.join(ids)} to those times. A target that cannot recreate it gets these rules disabled.")


def _read_central_snat(m, T, amap, pools):
    for e in T("firewall central-snat-map"):
        tag = f"Central SNAT rule {e.name}"
        ins, outs = e.get("srcintf") or ["any"], e.get("dstintf") or ["any"]
        oa, da = e.get("orig-addr") or ["all"], e.get("dst-addr") or ["all"]
        if len(ins) > 1 or len(outs) > 1 or len(oa) > 1 or len(da) > 1 or any(x not in amap for x in oa + da):
            note(m, "warn", "nat", f"{tag} not converted: it lists several interfaces/addresses or unknown addresses; recreate it by hand.")
            continue
        pn = e.get("nat-ippool") or []
        trans = pools.get(pn[0], "") if pn else "interface"
        if not trans:
            note(m, "warn", "nat", f"{tag} not converted: IP pool {pn[0]} could not be converted.")
            continue
        proto = {"6": "tcp", "17": "udp", "132": "sctp"}.get(e.get1("protocol", "0"), "")
        port = e.get1("orig-port", "0")
        m["nat"].append(model.nat(
            f"central-snat-{e.name}", "snat" if e.get1("nat", "enable") == "enable" else "identity",
            enabled=e.get1("status", "enable") == "enable", in_if=ANY if ins[0] == "any" else ins[0],
            out_if=ANY if outs[0] == "any" else outs[0], orig_src=amap[oa[0]], orig_dst=amap[da[0]], proto=proto,
            orig_port="" if port in ("0", "") else port, trans_src=trans if e.get1("nat", "enable") == "enable" else "",
            comment=e.get1("comments")))


def _read_routes(m, T, ifs, amap, sdwan):
    addrs = {a["name"]: a for a in m["addresses"]}
    for e in T("router static"):
        tag = f"Static route {e.name}"
        dst = cidr(e.get("dst")) if e.get("dst") else "0.0.0.0/0"
        if e.get1("dstaddr"):
            a = addrs.get(e.get1("dstaddr"))
            dst = a["value"] if a and a["type"] in ("host", "subnet") else ""
        try:
            dst = str(ipaddress.IPv4Network(dst, strict=False))
        except ValueError:
            note(m, "warn", "route", f"{tag} not converted: its destination is not a plain subnet.")
            continue
        if e.get1("blackhole") == "enable":
            note(m, "warn", "route", f"{tag} ({dst}) is a blackhole route and was not converted; add a null/blackhole "
                 "route on the target or that traffic follows a less specific route.")
            continue
        if e.get1("internet-service") or e.get1("internet-service-custom"):
            note(m, "warn", "route", f"{tag} matches Internet Service objects and was not converted.")
            continue
        gw = e.get1("gateway") if e.get1("gateway") != "0.0.0.0" else ""
        d, pr = e.get1("distance", "10"), e.get1("priority")
        dist, on, com = int(d) if d.isdigit() else 10, e.get1("status", "enable") != "disable", e.get1("comment")
        rt = lambda *a: dict(model.route(*a), **({"priority": int(pr)} if pr.isdigit() else {}))
        zones = e.get("sdwan-zone") or (["virtual-wan-link"] if "enable" in (e.get1("sdwan"), e.get1("virtual-wan-link")) else [])
        if zones:
            mem = [x for z in zones for x in sdwan.get(z, []) if x[0]]
            if not mem:
                note(m, "warn", "route", f"{tag} ({dst}) goes through SD-WAN zone {', '.join(zones)}, which has no members; not converted.")
                continue
            for p, mgw, mon in mem:
                m["routes"].append(rt(dst, mgw or gw, p, dist, on and mon, com))
            note(m, "warn" if len(mem) > 1 else "info", "route", f"{tag} ({dst}) via SD-WAN zone {', '.join(zones)} became "
                 f"one route per member port ({', '.join(p for p, _, _ in mem)})" + (
                     ", all with the same distance and priority: traffic is shared between them (equal-cost), and fails "
                     "over only when a port goes down (no health checks)" if len(mem) > 1 else "") +
                 ". SD-WAN rules, health checks and member priorities are not kept; set distances by hand for a primary/backup link.")
            continue
        dev = e.get1("device")
        if dev and dev not in ifs:
            note(m, "warn", "route", f"{tag} ({dst}) uses interface {dev}, which is not in this VDOM; not converted.")
            continue
        m["routes"].append(rt(dst, gw, dev, dist, on, com))


def _read_vpns(m, T, amap):
    addrs = {a["name"]: a for a in m["addresses"]}
    nets = lambda x, sub, nm: ([cidr(x.get(sub))] if x.get(sub) else [addrs[x.get1(nm)]["value"]] if x.get1(nm) in addrs
                               else [x.get1(nm)] if x.get1(nm) else ["0.0.0.0/0"])
    p2 = T("vpn ipsec phase2-interface")
    for e in T("vpn ipsec phase1-interface"):
        ph2 = [x for x in p2 if x.get1("phase1name") == e.name]
        typ = e.get1("type", "static")
        peer = e.get1("remote-gw") or e.get1("remotegw-ddns") or ("dynamic" if typ == "dynamic" else "")
        m["vpns"].append({
            "name": e.name, "interface": e.get1("interface"), "peer": peer, "ike": 2 if e.get1("ike-version") == "2" else 1,
            "p1": e.get("proposal") or [], "p2": list(dict.fromkeys(p for x in ph2 for p in x.get("proposal") or [])),
            "dh": e.get("dhgrp") or [], "local": [n for x in ph2 for n in nets(x, "src-subnet", "src-name")],
            "remote": [n for x in ph2 for n in nets(x, "dst-subnet", "dst-name")],
            "psk": e.get1("authmethod", "psk") == "psk", "comment": e.get1("comments")})
        extra = "dial-up (dynamic peer)" if typ == "dynamic" else "with no remote gateway" if not peer else ""
        note(m, "warn", "vpn", f"IPsec tunnel {e.name} read as a summary only {('(' + extra + ') ') if extra else ''}"
             "- pre-shared keys and certificates are never carried over.")
    if T("vpn ipsec phase1"):
        note(m, "warn", "vpn", f"{len(T('vpn ipsec phase1'))} policy-based IPsec tunnels not converted.")


def _note_left_out(m, T, S):
    for table, what in (("firewall policy6", "IPv6 policies"), ("firewall local-in-policy", "local-in (to-the-firewall) policies"),
                        ("firewall proxy-policy", "explicit proxy policies"), ("firewall shaping-policy", "traffic shaping policies"),
                        ("firewall multicast-policy", "multicast policies"), ("firewall DoS-policy", "DoS policies"),
                        ("firewall security-policy", "NGFW security policies"), ("router policy", "policy routes"),
                        ("system dhcp server", "DHCP servers"), ("firewall interface-policy", "interface policies")):
        n = len(T(table))
        if n:
            note(m, "warn" if "polic" in what else "info", "other", f"{n} {what} not converted; recreate them on the target if needed.")
    if S("vpn ssl settings").get("source-interface"):
        note(m, "info", "vpn", "SSL-VPN settings and portals are not converted.")
    for t, k in (("router bgp", "as"), ("router ospf", "router-id")):
        if S(t).get1(k) not in ("", "0"):
            note(m, "warn", "route", f"Dynamic routing ({t}) is not converted.")


# ---- write ----------------------------------------------------------------------------------------------
FGT_BAD = r"[\"'<>()#?\\\x00-\x1f\x7f]"          # characters FortiOS rejects in names ('?' opens CLI help)
ACCESS = {"ping": "ping", "icmp": "ping", "https": "https", "webadmin": "https", "http": "http", "ssh": "ssh",
          "snmp": "snmp", "telnet": "telnet", "fgfm": "fgfm", "radius-acct": "radius-acct", "probe-response": "probe-response",
          "fabric": "fabric", "ftm": "ftm", "speed-test": "speed-test"}
PROP = re.compile(r"(des|3des|aes128|aes192|aes256|aes128gcm|aes256gcm|chacha20poly1305|aria128|aria192|aria256|seed|null)"
                  r"(-(md5|sha1|sha256|sha384|sha512|prfsha1|prfsha256|prfsha384|prfsha512))?")
_ENC = {"des": "des", "3des": "3des", "aes": "aes128", "aes-128": "aes128", "aes128": "aes128", "aes-192": "aes192",
        "aes192": "aes192", "aes-256": "aes256", "aes256": "aes256", "aes-gcm": "aes128gcm", "aes-gcm-256": "aes256gcm",
        "aes128gcm": "aes128gcm", "aes256gcm": "aes256gcm"}
_HASH = {"md5": "md5", "sha": "sha1", "sha1": "sha1", "sha-1": "sha1", "sha256": "sha256", "sha-256": "sha256",
         "sha2_256": "sha256", "sha384": "sha384", "sha-384": "sha384", "sha2_384": "sha384", "sha512": "sha512",
         "sha-512": "sha512", "sha2_512": "sha512", "null": "", "": ""}


def _prop(x, phase):
    """A proposal as FortiGate writes it, or None. Takes FortiGate 'aes256-sha256', ASA 'aes-256-sha256' /
    'aes-256-sha-256' / transform set 'esp-aes-256-esp-sha-hmac', Sophos 'AES256-SHA2_256'."""
    s = re.sub(r"esp-|-hmac", "", str(x).lower())
    m = PROP.fullmatch(s)
    if m and (m.group(2) or re.search("gcm|chacha", s)):  # only AEAD ciphers stand without an integrity part
        return s
    for e in sorted(_ENC, key=len, reverse=True):
        if s == e or s.startswith(e + "-"):
            enc, h = _ENC[e], _HASH.get(s[len(e) + 1:])
            if h is None:
                return None
            if "gcm" in enc:                             # GCM: no integrity; phase 1 names a PRF instead
                return enc if phase == 2 else f"{enc}-prf{h}" if h else None
            return f"{enc}-{h}" if h else None
    return None


STAT = {"system interface": "interfaces", "vpn ipsec phase1-interface": "vpns", "vpn ipsec phase2-interface": "vpn_phase2",
        "system zone": "zones", "firewall address": "addresses", "firewall addrgrp": "addr_groups",
        "firewall service custom": "services", "firewall service group": "svc_groups", "firewall ippool": "pools",
        "firewall vip": "vips", "firewall vipgrp": "vip_groups", "router static": "routes", "firewall policy": "rules"}


def _q(v):
    return fgt.quote(v)


def _txt(s, n):
    return re.sub(r"\s+", " ", (s or "").replace("?", "")).strip()[:n]


def _span(v):
    """host/subnet/range value -> (first, last) IPv4Address, or None."""
    try:
        if "-" in v:
            a, b = (ipaddress.IPv4Address(x.strip()) for x in v.split("-"))
            return (a, b) if a <= b else None
        n = ipaddress.IPv4Network(v, strict=False)
        return n.network_address, n.broadcast_address
    except ValueError:
        return None


def _pstr(r):
    return str(r[0]) if r[0] == r[1] else f"{r[0]}-{r[1]}"


def _sig(name, S, groups):
    """Comparable definition of a service or group (one entry per protocol and destination range), or None."""
    out = set()
    for leaf in model.flatten(name, groups):
        s = S.get(leaf)
        if s is None or s.get("proto") == "group":
            return None
        for p in (("tcp", "udp") if s["proto"] == "tcp-udp" else (s["proto"],)):
            for d in s["dst"] or [None]:
                out.add((p, tuple(d) if d else None, tuple(map(tuple, s["src"])), s["icmp_type"], s["icmp_code"], s["ipproto"]))
    return frozenset(out)


def _pre_sigs():
    m = model.empty("fortigate")
    smap = {}
    for n, e in PRE.items():
        _add_svc(m, n, e, smap, {}, set(PRE))
    A, S = model.index(m)
    groups = {g["name"]: g for g in m["svc_groups"]}
    return {n: _sig(n, S, groups) for n in PRE if smap.get(n) not in (None, ANY)}


PRE_SIG = _pre_sigs()


def write(m, opts=None):
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "fortigate.txt", "content": "", "kind": "script"}], "stats": {},
                "notes": [{"level": "error", "area": "output", "msg": f"The FortiGate script could not be written "
                           f"({type(e).__name__}: {e}). Nothing was produced; report this file."}]}


class _Writer:
    def __init__(self, m, opts):
        self.m, self.notes = m, []
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port", "")).strip()}
        self.A, self.S = model.index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.zones = {z["name"]: z for z in m["zones"]}
        self.taken_if = {"any", "virtual-wan-link", "sdwan"}
        self.taken_a, self.taken_s, self.taken_p, self.taken_pol = {"all", "none"}, {n.lower() for n in PRE}, set(), set()
        self.port_of, self.zone_of, self.in_zone = {}, {}, {}
        self.aname, self.sname, self.pname, self.vip_of = {}, {}, {}, {}
        self.cli, self.objs, self.vip_lines, self.vip_used, self.nat_failed = {}, {}, {}, set(), set()
        self.vip_by_nat, self.vip_info, self.vipgrp, self.tunnels = {}, {}, {}, {}

    def say(self, level, area, msg):
        self.notes.append({"level": level, "area": area, "msg": msg})

    def run(self):
        self.interfaces()
        self.vpns()
        self.zones_()
        self.vips()
        rules = self.rules()
        self.routes()
        self.objects()
        order = ["system interface", "vpn ipsec phase1-interface", "vpn ipsec phase2-interface", "system zone",
                 "firewall address", "firewall addrgrp", "firewall service custom", "firewall service group",
                 "firewall ippool", "firewall vip", "firewall vipgrp", "router static", "firewall policy"]
        self.cli["firewall policy"] = rules
        text = ""
        for sec in order:
            body = self.cli.get(sec) or []
            if body:
                text += f"config {sec}\n" + "".join(
                    f"    edit {k}\n" + "".join(f"        {l}\n" for l in lines) + "    next\n" for k, lines in body) + "end\n"
        stats = {STAT[k]: len(v) for k, v in self.cli.items() if v}
        stats["rules_disabled"] = sum(1 for _, l in rules if "set status disable" in l)
        host = re.sub(r"[^\w.-]", "_", self.m.get("hostname") or "") or self.m.get("vendor", "source")
        if not text:
            self.say("error", "output", "Nothing could be written: map at least one interface.")
        return {"files": [{"name": f"{host}-to-fortigate.txt", "content": text, "kind": "script"}],
                "notes": self.notes, "stats": stats}

    # -- interfaces, zones ------------------------------------------------------------------------------
    def interfaces(self):
        out, owner = [], {}
        for i in self.m["interfaces"]:
            row = self.ifmap.get(i["name"])
            if not row:
                continue
            p = str(row["port"]).strip()
            if i["kind"] == "tunnel":                    # the engineer pointed it at an interface the target already has
                self.port_of[i["name"]] = p
                continue
            if p in owner:
                self.say("warn", "interface", f"{i['name']} and {owner[p]} both map to {p}: only {owner[p]}'s address is "
                         f"written and rules of both use {p}.")
                self.port_of[i["name"]] = p
                continue
            lines = []
            kind = {"vlan": "VLAN", "loopback": "Loopback", "aggregate": "Aggregate"}.get(i["kind"], "")
            creates = i["kind"] in ("vlan", "loopback") or i["kind"] == "aggregate" and any(x in self.ifmap for x in i["members"])
            parent = str((self.ifmap.get(i["parent"]) or {}).get("port", "")).strip()
            if creates and (len(p) > 15 or i["kind"] == "vlan" and (not parent or i["vlan"] is None)):
                self.say("error", "interface", f"{kind} {i['name']} not written: " + (
                    f"the name {p} is longer than 15 characters" if len(p) > 15 else "its parent interface is not mapped"
                    if not parent else "it has no VLAN ID") + ". Rules and routes that use it are left out.")
                continue
            if i["kind"] == "vlan":
                lines += ['set vdom "root"', f"set interface {_q(parent)}", f"set vlanid {i['vlan']}"]
            elif i["kind"] == "loopback":
                lines += ['set vdom "root"', "set type loopback"]
            elif i["kind"] == "aggregate" and any(x in self.ifmap for x in i["members"]):
                mem = list(dict.fromkeys(str(self.ifmap[x]["port"]).strip() for x in i["members"] if x in self.ifmap))
                lines += ['set vdom "root"', "set type aggregate", "set member " + " ".join(map(_q, mem))]
                self.say("info", "interface", f"Aggregate {p} is created from {', '.join(mem)}; those ports must be free "
                         "(no address, not in a switch, zone or policy) on the target.")
            elif i["kind"] in ("aggregate", "switch"):
                self.say("info", "interface", f"{i['name']} ({i['kind']} of {', '.join(i['members']) or 'no ports'}) is "
                         f"written onto {p} as one interface; its member ports are not recreated.")
            if i["mode"] in ("dhcp", "pppoe"):
                lines.append(f"set mode {i['mode']}")
                if i["mode"] == "pppoe":
                    self.say("warn", "interface", f"{p}: PPPoE username and password must be entered on the target.")
            elif i["ip"]:
                try:
                    n = ipaddress.IPv4Interface(i["ip"])
                    lines += ["set mode static", f"set ip {n.ip} {n.netmask}"]
                except ValueError:
                    self.say("warn", "interface", f"{i['name']}: address '{i['ip']}' is not valid and was left out.")
            acc = list(dict.fromkeys(ACCESS[a.lower()] for a in i["access"] if a.lower() in ACCESS))
            drop = [a for a in i["access"] if a.lower() not in ACCESS]
            if drop:
                self.say("info", "interface", f"{p}: management access {', '.join(drop)} has no FortiGate equivalent.")
            if "telnet" in acc and self.m.get("vendor") != "fortigate":
                acc.remove("telnet")
                self.say("warn", "interface", f"{p}: telnet management access (cleartext) was not enabled; use SSH, or add "
                         "telnet to allowaccess by hand if it is really needed.")
            mg = [a for a in acc if a in ("ssh", "https", "http")]
            if mg and self.m.get("vendor") == "asa":
                self.say("warn", "interface", f"{p}: management access {', '.join(mg)} is open to every address that reaches "
                         f"{p}, while the ASA allowed it only from listed networks. Set trusted hosts on the admin accounts "
                         "(config system admin / set trusthost1 ...).")
            if acc:
                lines.append("set allowaccess " + " ".join(acc))
            if i["role"] in ("lan", "wan", "dmz"):
                lines.append(f"set role {i['role']}")
            alias = i.get("alias") or (i["name"] if i["name"] != p else "")
            if alias:
                lines.append(f"set alias {_q(_txt(alias, 25))}")
            if i["description"]:
                lines.append(f"set description {_q(_txt(i['description'], 255))}")
            if not i["enabled"]:
                lines.append("set status down")
            owner[p] = i["name"]
            self.port_of[i["name"]] = p
            self.taken_if.add(p.lower())
            if lines:
                out.append((_q(p), lines))
        out.sort(key=lambda x: any(l.startswith("set vlanid") for l in x[1]))      # VLANs after their parents
        if out:
            self.say("warn", "interface", "The script changes interfaces " + ", ".join(k.strip('"') for k, _ in out) + ". Paste "
                     "it from the console or a port it does not change, and first take these ports out of the target's "
                     "built-in switch or zones.")
        self.cli["system interface"] = out

    def vpns(self):
        out1, out2 = [], []
        for v in self.m["vpns"]:
            why = []
            port = self.port_of.get(v["interface"])
            if v["name"] in self.port_of:
                self.say("info", "vpn", f"IPsec tunnel {v['name']} not written: its tunnel interface is mapped to "
                         f"{self.port_of[v['name']]}, which must already exist on the target.")
                continue
            try:
                ipaddress.IPv4Address(v["peer"])
            except ValueError:
                why.append("the peer is not a fixed IPv4 address")
            if not port or v["interface"] in self.zones:
                why.append(f"its interface {v['interface'] or '(none)'} is not mapped")
            if v["ike"] not in (1, 2) or not v["psk"]:
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
            p1, p2 = [_prop(x, 1) for x in v["p1"]], [_prop(x, 2) for x in v["p2"]]
            if not v["p1"] or not v["p2"]:
                why.append("its proposals are not set")
            elif None in p1 + p2:
                why.append(f"its proposals {', '.join(x for x, y in zip(v['p1'] + v['p2'], p1 + p2) if y is None)} have "
                           "no FortiGate form")
            dhs = [re.match(r"\d+", str(x)) for x in v["dh"]]      # Sophos '14(DH2048)' -> 14
            if None in dhs:
                why.append("its DH groups are not numbers")
            loc, rem = v["local"] or ["0.0.0.0/0"], v["remote"] or ["0.0.0.0/0"]
            try:
                pairs = [(ipaddress.IPv4Network(a, strict=False), ipaddress.IPv4Network(b, strict=False)) for a in loc for b in rem]
            except ValueError:
                why.append("its protected networks are not plain subnets")
            if why:
                self.say("warn", "vpn", f"IPsec tunnel {v['name']} (peer {v['peer'] or '?'}) not written: {'; '.join(why)}. "
                         "Create it on the target by hand, then map its tunnel interface.")
                continue
            t = model.safe_name(v["name"], 15, self.taken_if, r"[^\w.\-]")
            dh = [f"set dhgrp {' '.join(dict.fromkeys(x.group() for x in dhs))}"] if dhs else []
            out1.append((_q(t), [f"set interface {_q(port)}", f"set ike-version {v['ike']}", "set peertype any",
                                 "set net-device disable", "set proposal " + " ".join(dict.fromkeys(p1))] + dh +
                       [f"set remote-gw {v['peer']}", f"set psksecret {_q(secrets.token_urlsafe(24))}"] +
                       ([f"set comments {_q(_txt(v['comment'], 255))}"] if v["comment"] else [])))
            for k, (a, b) in enumerate(pairs, 1):
                out2.append((_q(t if len(pairs) == 1 else f"{t}-{k}"), [
                    f"set phase1name {_q(t)}", "set proposal " + " ".join(dict.fromkeys(p2))] + dh +
                    [f"set src-subnet {a.network_address} {a.netmask}", f"set dst-subnet {b.network_address} {b.netmask}"]))
                if b.prefixlen and not any(r["interface"] == v["name"] and r["dst"] == str(b) for r in self.m["routes"]):
                    self.m = dict(self.m, routes=self.m["routes"] + [model.route(str(b), "", v["name"], 10, True, f"to {t}")])
            self.port_of[v["name"]] = t
            self.tunnels[t] = v
            self.say("warn", "vpn", f"IPsec tunnel {t} written with a RANDOM pre-shared key: set the real key "
                     f"(config vpn ipsec phase1-interface / edit {t} / set psksecret ...) and check proposals and PFS against the peer.")
        self.cli["vpn ipsec phase1-interface"], self.cli["vpn ipsec phase2-interface"] = out1, out2

    def zones_(self):
        out, used = [], {}
        for z in self.m["zones"]:
            mem = []
            for x in z["interfaces"]:
                p = self.port_of.get(x)
                if p and p in used:
                    self.say("warn", "zone", f"{p} is already in zone {used[p]}; it is not added to zone {z['name']}.")
                elif p and p not in mem:
                    mem.append(p)
            if not mem:
                self.say("info", "zone", f"Zone {z['name']} not written: none of its interfaces is mapped.")
                continue
            zn = model.safe_name(z["name"], 35, self.taken_if, FGT_BAD)
            if zn != z["name"]:
                self.say("info", "zone", f"Zone {z['name']} is written as {zn} (length, characters, or the name of a port).")
            self.zone_of[z["name"]] = zn
            for x in z["interfaces"]:
                if self.port_of.get(x) in mem:
                    self.in_zone[x] = zn
            used.update({p: zn for p in mem})
            out.append((_q(zn), ["set interface " + " ".join(map(_q, mem))] +
                        (["set intrazone allow"] if z.get("intrazone") == "allow" else [])))
            if z.get("sdwan"):
                self.say("info", "zone", f"SD-WAN zone {z['name']} written as a plain zone {zn} of {', '.join(mem)}; SD-WAN "
                         "rules and health checks are not converted.")
        self.cli["system zone"] = out

    def tif(self, x):
        """Target interface/zone name for a model interface/zone name, or None."""
        if x == ANY:
            return "any"
        if x in self.zone_of:
            return self.zone_of[x]
        if x in self.port_of and x not in self.in_zone:
            return self.port_of[x]
        return None

    # -- objects ----------------------------------------------------------------------------------------
    def value(self, x):
        """(type, value) of an address name or a literal IP/subnet/range."""
        a = self.A.get(x)
        if a is not None:
            return a["type"], a.get("value", "")
        return model.classify(x)

    def aref(self, x):
        """Target names for a model address/group name (VIPs not included), or None if it cannot be written."""
        if x == ANY:
            return ["all"]
        if x in self.aname:
            return self.aname[x]
        self.aname[x] = None                             # cycle guard; also the answer for a public address whose NAT failed
        a = None if x in self.nat_failed else self.A.get(x)
        if a is None:
            return None
        if a["type"] == "any":
            r = ["all"]
        elif a["type"] == "group":
            mem, drop = [], []
            for y in self.agroups[x]["members"]:
                t = self.aref(y)
                (mem if t else drop).append(t[0] if t else y)
            if "all" in mem:
                mem = ["all"]
            if drop:
                self.say("warn", "address", f"Address group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less; for deny rules that means more traffic is allowed).")
            r = None
            if mem == ["all"]:
                r = ["all"]
            elif mem:
                n = model.safe_name(x, 79, self.taken_a, FGT_BAD)
                self.objs.setdefault("firewall addrgrp", []).append((n, x, [f"set member {' '.join(map(_q, mem))}"] +
                                                                    self.comment(self.agroups[x]["comment"])))
                r = [n]
        else:
            lines = self.addr_lines(a)
            r = None
            if lines:
                n = model.safe_name(x, 79, self.taken_a, FGT_BAD)
                self.objs.setdefault("firewall address", []).append((n, x, lines + self.comment(a.get("comment"))))
                r = [n]
            else:
                self.say("warn", "address", f"Address {x} ({a['type']} '{a.get('value', '')}') cannot be written on FortiGate.")
        self.aname[x] = r
        return r

    def addr_lines(self, a):
        t, v = a["type"], a.get("value", "")
        if t in ("host", "subnet", "range"):
            sp = _span(v)
            if sp is None:
                return None
            if t == "range":
                return ["set type iprange", f"set start-ip {sp[0]}", f"set end-ip {sp[1]}"]
            try:
                n = ipaddress.IPv4Network(v if "/" in v else v + "/32", strict=False)
            except ValueError:
                return None
            return [f"set subnet {n.network_address} {n.netmask}"] if t == "subnet" or n.prefixlen == 32 else None
        if t == "fqdn" and v and re.fullmatch(r"[\w*.-]+", v):
            return ["set type wildcard-fqdn", f"set wildcard-fqdn {_q(v)}"] if "*" in v else ["set type fqdn", f"set fqdn {_q(v)}"]
        if t == "geo" and re.fullmatch(r"[A-Za-z]{2}", v):
            return ["set type geography", f"set country {_q(v.upper())}"]
        return None

    def comment(self, c, key="comment"):
        return [f"set {key} {_q(_txt(c, 255))}"] if _txt(c, 255) else []

    def sref(self, x):
        """Target names for a model service/group name, or None."""
        if x == ANY:
            return ["ALL"]
        if x in self.sname:
            return self.sname[x]
        self.sname[x] = None
        s = self.S.get(x)
        if s is None:
            return None
        if x in PRE_SIG and _sig(x, self.S, self.sgroups) == PRE_SIG[x]:
            r = [x]                                      # the target's own built-in, same definition
        elif s["proto"] == "group":
            mem, drop = [], []
            for y in self.sgroups[x]["members"]:
                t = self.sref(y)
                (mem if t else drop).append(t[0] if t else y)
            if "ALL" in mem:
                mem = ["ALL"]
            if drop:
                self.say("warn", "service", f"Service group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less; for deny rules that means more traffic is allowed).")
            r = None
            if mem == ["ALL"]:
                r = ["ALL"]
            elif mem:
                n = self.svc_name(x)
                self.objs.setdefault("firewall service group", []).append(
                    (n, x, [f"set member {' '.join(map(_q, mem))}"] + self.comment(self.sgroups[x]["comment"])))
                r = [n]
        elif s["proto"] == "any":
            r = ["ALL"]
        else:
            lines = self.svc_lines(s)
            r = None
            if lines:
                n = self.svc_name(x)
                self.objs.setdefault("firewall service custom", []).append((n, x, lines + self.comment(s.get("comment"))))
                r = [n]
            else:
                self.say("warn", "service", f"Service {x} ({s['proto']}) cannot be written on FortiGate.")
        self.sname[x] = r
        return r

    def svc_name(self, x):
        n = model.safe_name(x, 79, self.taken_s, FGT_BAD)
        if x in PRE:
            self.say("info", "service", f"Service {x} differs from the FortiGate built-in of the same name; written as {n}.")
        return n

    def svc_lines(self, s):
        p = s["proto"]
        ok = lambda r: isinstance(r, (list, tuple)) and len(r) == 2 and 0 <= r[0] <= r[1] <= 65535
        if p in ("tcp", "udp", "sctp", "tcp-udp"):
            if not all(ok(r) for r in s["dst"] + s["src"]):
                return None
            rng = [_pstr(d) + (f":{_pstr(sr)}" if sr else "") for d in (s["dst"] or [[1, 65535]]) for sr in (s["src"] or [None])]
            return [f"set {k}-portrange {' '.join(rng)}" for k in (("tcp", "udp") if p == "tcp-udp" else (p,))]
        if p in ("icmp", "icmp6"):
            t, c = s.get("icmp_type"), s.get("icmp_code")
            if (t is not None and not 0 <= t <= 255) or (c is not None and (t is None or not 0 <= c <= 255)):
                return None
            return [f"set protocol {p.upper()}"] + ([f"set icmptype {t}"] if t is not None else []) + \
                   ([f"set icmpcode {c}"] if c is not None else [])
        if p == "ip" and isinstance(s.get("ipproto"), int) and 0 < s["ipproto"] <= 255:
            return ["set protocol IP", f"set protocol-number {s['ipproto']}"]
        return None

    def pool(self, x):
        """ippool name for a NAT source (pool address name or literal IP/range), or None."""
        if x in self.pname:
            return self.pname[x]
        t, v = self.value(x)
        sp = _span(v) if t in ("host", "subnet", "range") else None
        r = None
        if sp:
            typ = (self.A.get(x) or {}).get("pool") or "overload"
            if typ not in ("overload", "one-to-one"):
                self.say("warn", "nat", f"IP pool {x}: type {typ} is written as overload.")
                typ = "overload"
            r = model.safe_name(x if x in self.A else f"pool-{v}", 79, self.taken_p, FGT_BAD)
            self.objs.setdefault("firewall ippool", []).append(
                (r, x, [f"set type {typ}", f"set startip {sp[0]}", f"set endip {sp[1]}"]))
        self.pname[x] = r
        return r

    def vips(self):
        for n in self.m["nat"]:
            if n["kind"] not in ("dnat", "static"):
                continue
            tag = f"NAT {n['name']}"
            if not n.get("enabled", True):
                self.say("info", "nat", f"{tag} is disabled and was not written.")
                continue
            why = ""
            et, ev = self.value(n["orig_dst"])
            mt, mv = self.value(n["trans_dst"])
            ext, mapped = _span(ev) if et in ("host", "subnet", "range") else None, _span(mv) if mt in ("host", "subnet", "range") else None
            ports = n["kind"] == "dnat" and bool(n.get("proto") or n.get("orig_port"))
            ei = "any" if n["in_if"] in (ANY, "") else self.port_of.get(n["in_if"])
            if n["in_if"] in self.zones:
                ei = "any"
                self.say("info", "nat", f"{tag}: listens on zone {n['in_if']}; a FortiGate VIP takes one interface, so it uses 'any'.")
            if not ext or not mapped:
                why = "its public or real address is not an IP, subnet or range"
            elif int(ext[1]) - int(ext[0]) != int(mapped[1]) - int(mapped[0]) and not ports:
                why = "the public and real ranges differ in size"
            elif not ei:
                why = f"its interface {n['in_if']} is not mapped"
            elif ext == mapped and not ports:
                self.say("info", "nat", f"{tag} translates an address to itself and needs nothing on FortiGate.")
                continue
            src = []
            if not why and n["orig_src"] not in (ANY, ""):
                leaves = model.flatten(n["orig_src"], self.agroups)
                vals = [self.value(y) for y in leaves]
                if all(t in ("host", "subnet", "range") and _span(v) for t, v in vals):
                    src = ["set src-filter " + " ".join(_q(v) for _, v in vals)]
                else:
                    why = "its source restriction is not a list of IPs"
            protos = [""]
            if ports and not why:
                pr = str(n.get("proto") or "").lower()
                protos = ["tcp", "udp"] if pr == "tcp-udp" else [pr]
                op, tp = _range(str(n.get("orig_port") or "")), _range(str(n.get("trans_port") or n.get("orig_port") or ""))
                if not set(protos) <= {"tcp", "udp", "sctp"} or not op or not tp:
                    why = f"protocol/port '{n['proto']} {n['orig_port']}' cannot be written as a port forward"
                elif tp[0] != tp[1] and tp[1] - tp[0] != op[1] - op[0]:
                    why = "the public and real port ranges differ in size"
            if why:
                self.say("warn", "nat", f"{tag} not written: {why}. Rules that use its public address are left out.")
                self.nat_failed.add(n["orig_dst"])
                continue
            for pr in protos:
                lines = [f"set extip {_pstr(ext)}", f"set mappedip {_q(_pstr(mapped))}", f"set extintf {_q(ei)}"] + src
                if pr:
                    lines += ["set portforward enable", f"set protocol {pr}", f"set extport {_pstr(op)}", f"set mappedport {_pstr(tp)}"]
                if n["kind"] == "static":                # 1:1 both ways: the server's own connections leave with the public IP
                    lines.append("set nat-source-vip enable")
                vn = model.safe_name(n["name"] + (f"-{pr}" if len(protos) > 1 else ""), 79, self.taken_a, FGT_BAD)
                self.vip_lines[vn] = (lines + self.comment(n["comment"]), n["name"])
                self.vip_info[vn] = {"ei": ei, "pf": (pr, op, tp) if pr else None}
                self.vip_of.setdefault(n["orig_dst"], []).append(vn)
                self.vip_by_nat.setdefault(n["name"], []).append(vn)

    def dst_ref(self, x, r):
        """Target names for a rule destination: VIPs for a NAT public address, plain addresses otherwise. VIPs count as
        used only once the rule is written (rules())."""
        if x in self.nat_failed:
            return None
        if x in self.vip_of:
            vs = list(self.vip_of[x])
            pf = [(self.vip_info.get(v) or {}).get("pf") for v in vs]
            if not all(pf):                              # a 1:1 VIP takes every port
                return vs
            vs = [v for v, f in zip(vs, pf) if self.covers(r["services"], f[0], f[1])]
            if not self.within(r["services"], pf):
                vs += self.aref(x) or []                 # traffic to the public address on ports no port forward takes
            return vs or None
        a = self.A.get(x)
        leaves = model.flatten(x, self.agroups) if a and a["type"] == "group" else []
        # shortcut: port forwards reached through a group get no plain-address copy; add one if groups of them appear
        if leaves and all(y in self.vip_of for y in leaves):
            vs = list(dict.fromkeys(v for y in leaves for v in self.vip_of[y]))
            eis = {(self.vip_info.get(v) or {}).get("ei") for v in vs}
            if len(eis) == 1 and None not in eis:        # a vipgrp's interface must match its members' extintf
                n = model.safe_name(x, 79, self.taken_a, FGT_BAD)
                self.vipgrp[n] = vs
                self.objs.setdefault("firewall vipgrp", []).append(
                    (n, x, [f"set interface {_q(eis.pop())}", f"set member {' '.join(map(_q, vs))}"]))
                vs = [n]
            self.vip_of[x] = vs
            return list(vs)
        if leaves and any(y in self.vip_of for y in leaves):
            self.say("warn", "nat", f"Address group {x} mixes NAT public addresses with others: rules using it match the "
                     "public addresses but the port forward/DNAT does not apply through it.")
        return self.aref(x)

    # -- rules ------------------------------------------------------------------------------------------
    def rules(self):
        out, acc = [], {"prof": [], "guessed": [], "real_vip": []}
        sn = [n for n in self.m["nat"] if n["kind"] in ("snat", "identity") and n.get("enabled", True)]
        hits = {n["name"]: 0 for n in sn}
        self.if_ips, self.written = {}, []
        for i in self.m["interfaces"]:
            try:
                if i["ip"]:
                    self.if_ips.setdefault(str(ipaddress.IPv4Interface(i["ip"]).ip), i["name"])
            except ValueError:
                pass
        for r in self.m["rules"]:
            try:
                lines = self.rule(r, sn, hits, acc)
            except Exception as e:                       # one odd rule must not stop the whole script
                lines = None
                self.say("error", "rule", f"Rule {r.get('id')} not written: it could not be converted ({type(e).__name__}).")
            if lines:
                out.append(("0", lines))
        for n in sn:
            if not hits[n["name"]] and n["kind"] == "snat":
                self.say("warn", "nat", f"Source NAT {n['name']} ({n['orig_src']} out of {n['out_if']} as {n['trans_src']}) "
                         "was not applied: no written rule carries exactly that traffic. Add 'set nat enable' to the right policies.")
        prof, guessed = acc["prof"], acc["guessed"]
        if prof:
            self.say("warn", "rule", f"Security profiles (antivirus, web filter, IPS, app control...) are not carried over: "
                     f"rules {', '.join(prof[:20])}{' ...' if len(prof) > 20 else ''} had them. Add profiles on the target.")
        if acc["real_vip"]:
            self.say("info", "nat", f"Rules {', '.join(acc['real_vip'][:20])}: the source rules name the real server addresses; "
                     "the matching VIPs (public addresses) were added next to them so the port forwards / static NAT apply.")
        if guessed:
            self.say("info", "rule", f"Rules {', '.join(guessed[:20])}: an interface was guessed from routes; check them.")
        unused = sorted(set(self.vip_lines) - self.vip_used)
        if unused:
            self.say("warn", "nat", f"VIPs {', '.join(unused)} not written: no written rule allows traffic to them, so these "
                     "port forwards / static NATs are not on the target. If the source let this traffic in, add a policy "
                     "with the VIP as destination (a VIP without a policy would only answer ARP for its address).")
        self.cli["firewall vip"] = [(_q(v), self.vip_lines[v][0]) for v in self.vip_lines if v in self.vip_used]
        self.tunnel_check(out)
        return out

    def rule(self, r, sn, hits, acc):
        """One policy's lines, or None (with a note) when it cannot be written."""
        tag = f"Rule {r['id']}" + (f" ({r['name']})" if r["name"] else "")
        deny = r["action"] != "accept"
        lvl, lose = ("error", " It was a deny rule: traffic it blocked may now be allowed by a later rule.") if deny else ("warn", "")
        if not (r["src"] and r["dst"] and r["services"] and r["src_if"] and r["dst_if"]):
            self.say(lvl, "rule", f"{tag} not written: its source, destination, service or interface list is empty.{lose}")
            return None
        si, di, gone = [], [], []
        for lst, a in ((r["src_if"], si), (r["dst_if"], di)):
            for x in lst:
                t = self.tif(x)
                if t is None:
                    gone.append(f"{x} (member of zone {self.in_zone[x]}, so policies must use the zone)" if x in self.in_zone else x)
                elif t not in a:
                    a.append(t)
        gone = list(dict.fromkeys(gone))
        if not si or not di:
            self.say(lvl, "rule", f"{tag} not written: interfaces {', '.join(gone)} cannot be used on the target (not mapped).{lose}")
            return None
        if gone:
            self.say("info", "rule", f"{tag}: interfaces {', '.join(gone)} cannot be used on the target (not mapped) and were left out of it.")
        fail = []

        def names(lst, f):
            res = []
            for x in lst:
                t = f(x)
                if t is None:
                    fail.append(x)
                else:
                    res += [y for y in t if y not in res]
            return res
        src, dst, svc = names(r["src"], self.aref), names(r["dst"], lambda x: self.dst_ref(x, r)), names(r["services"], self.sref)
        if fail:
            self.say(lvl, "rule", f"{tag} not written: {', '.join(fail)} could not be written on FortiGate.{lose}")
            return None
        src, dst, svc = (["all"] if "all" in src else src), (["all"] if "all" in dst else dst), (["ALL"] if "ALL" in svc else svc)
        if self.m.get("vendor") != "fortigate" and "all" not in dst:     # ASA/Sophos rules name the real (post-NAT) address
            add = [v for v in self.real_vips(r) if v not in dst]
            if add:
                dst += add
                acc["real_vip"].append(r["id"])
        vips = [v for x in dst for v in self.vipgrp.get(x, [x]) if v in self.vip_lines]
        self.vip_used.update(vips + [x for x in dst if x in self.vipgrp])
        for v in vips if r["action"] == "accept" else []:
            pf = self.vip_info[v]["pf"]
            if pf and pf[1] != pf[2] and self.covers(r["services"], pf[0], pf[1]) and not self.covers(r["services"], pf[0], pf[2]):
                self.say("warn", "nat", f"{tag}: VIP {v} forwards {pf[0]} port {_pstr(pf[1])} to {_pstr(pf[2])}. FortiGate "
                         f"policies match the real port {_pstr(pf[2])}, which this rule's services do not include, so the port "
                         f"forward is blocked. Add a service for {pf[0]}/{_pstr(pf[2])} to the policy.")
        for y in dict.fromkeys(z for x in r["dst"] if x != ANY for z in model.flatten(x, self.agroups)):
            t, v = self.value(y)
            if t == "host" and v in self.if_ips and y not in self.vip_of:
                self.say("warn", "rule", f"{tag}: destination {y} ({v}) is the address of interface {self.if_ips[v]}, i.e. "
                         "the firewall itself. FortiGate policies do not filter traffic to the unit: use 'set allowaccess' "
                         "on the interface or a local-in policy for it.")
                break
        on, extra = r["enabled"], []
        sch = r.get("schedule") or ""
        if sch and sch != "always":
            on = False
            self.say(lvl, "rule", f"{tag} written DISABLED: its schedule '{sch}' is not recreated. Create the schedule, "
                     f"add 'set schedule' and enable it.{lose}")
        if r["users"]:
            on = False
            self.say(lvl, "rule", f"{tag} written DISABLED: it is limited to users/groups {', '.join(r['users'])}, which "
                     f"are not migrated. Create them, add 'set groups' and enable it.{lose}")
        nat, pool = r["nat"], r["pool"]
        if not nat and r["action"] == "accept" and sn:
            nat, pool = self.match_snat(r, tag, sn, hits)
        if nat:
            extra.append("set nat enable")
            if pool:
                pn = self.pool(pool)
                if pn:
                    extra += ["set ippool enable", f"set poolname {_q(pn)}"]
                else:
                    on = False
                    self.say("warn", "rule", f"{tag} written DISABLED: its NAT pool {pool} could not be written.")
        if r["profiles"]:
            acc["prof"].append(r["id"])
        if r.get("guessed"):
            acc["guessed"].append(r["id"])
        self.written.append(r)
        nm = model.safe_name(r["name"] or f"rule-{r['id']}", 35, self.taken_pol, FGT_BAD)
        lines = [f"set name {_q(nm)}", f"set srcintf {' '.join(map(_q, si))}", f"set dstintf {' '.join(map(_q, di))}",
                 f"set action {'accept' if r['action'] == 'accept' else 'deny'}", f"set srcaddr {' '.join(map(_q, src))}",
                 f"set dstaddr {' '.join(map(_q, dst))}", 'set schedule "always"', f"set service {' '.join(map(_q, svc))}"]
        lines += ["set srcaddr-negate enable"] if r.get("src_negate") else []
        lines += ["set dstaddr-negate enable"] if r.get("dst_negate") else []
        lines += ["set send-deny-packet enable"] if r["action"] == "reject" else []
        lines += ["set logtraffic all"] if r["log"] else []
        return lines + extra + ([] if on else ["set status disable"]) + self.comment(r["comment"], "comments")

    def tunnel_check(self, out):
        """A tunnel no policy uses drops everything routed into it (ASA/Sophos let VPN traffic bypass their rules)."""
        used = {x.strip('"') for _, lines in out for l in lines if l.startswith(("set srcintf ", "set dstintf "))
                for x in l.split()[2:]}
        for t, v in self.tunnels.items():
            if t in used or self.in_zone.get(v["name"]) in used:
                continue
            try:
                rem = [ipaddress.IPv4Network(x, strict=False) for x in v["remote"] or ["0.0.0.0/0"]]
            except ValueError:
                rem = []
            ids = [r["id"] for r in self.written if any(
                (lo, hi) != (ipaddress.IPv4Address(0), ipaddress.IPv4Address(2 ** 32 - 1)) and
                any(lo <= n.broadcast_address and n.network_address <= hi for n in rem)
                for lo, hi in self.leaf_spans(r["dst"]) or [])]
            self.say("warn", "vpn", f"IPsec tunnel {t}: no written policy uses it, so traffic routed into it "
                     f"({', '.join(v['local'] or ['any'])} <-> {', '.join(v['remote'] or ['any'])}) is dropped. Add policies "
                     f"between the internal interfaces and {t} in both directions" +
                     (f"; rules {', '.join(ids[:20])} reach those networks through another interface and will not match "
                      "that traffic" if ids else "") + ".")

    def real_vips(self, r):
        """VIPs whose real (mapped) address is one of the rule's destinations, for rules that arrive on the NAT's
        public side (ASA 8.3+ rules match the real address; a FortiGate policy needs the VIP to translate)."""
        leaves = {y for x in r["dst"] if x != ANY for y in model.flatten(x, self.agroups)}
        spans = {_span(v) for t, v in map(self.value, leaves) if t in ("host", "subnet", "range")}
        out = []
        for n in self.m["nat"]:
            vs = self.vip_by_nat.get(n["name"])
            want, have = self.members(n["in_if"]), [self.members(x) for x in r["src_if"]]
            if not vs or (want is not None and None not in have and not want & set().union(*have)):
                continue
            t, v = self.value(n["trans_dst"])
            if n["trans_dst"] in leaves or (t in ("host", "subnet", "range") and _span(v) in spans):
                out += vs
        return out

    def svc_ranges(self, names):
        """(proto, lo, hi) for each destination range of the services (groups flattened); None when one is 'any'."""
        out = []
        for y in (z for x in names for z in model.flatten(x, self.sgroups)):
            s = self.S.get(y)
            if y == ANY or s is None or s["proto"] == "any":
                return None
            for p in (("tcp", "udp") if s["proto"] == "tcp-udp" else (s["proto"],)):
                out += [(p, d[0], d[1]) for d in s["dst"] or [[0, 65535]]]
        return out

    def within(self, names, pf):
        """True if every service only uses ports that one of the port forwards pf [(proto, ext ports, real ports)] takes."""
        rs = self.svc_ranges(names)
        return rs is not None and all(any(p == pr and op[0] <= lo and hi <= op[1] for pr, op, _ in pf) for p, lo, hi in rs)

    def covers(self, names, proto, ports):
        rs = self.svc_ranges(names)
        return rs is None or any(p == proto and lo <= ports[1] and ports[0] <= hi for p, lo, hi in rs)

    def leaf_spans(self, names):
        """IPv4 spans of address names (groups flattened), or None if one has no plain IP form."""
        out = []
        for x in names:
            for y in (model.flatten(x, self.agroups) if x != ANY else [ANY]):
                t, v = ("any", "") if y == ANY else self.value(y)
                sp = (ipaddress.IPv4Address(0), ipaddress.IPv4Address(2 ** 32 - 1)) if t == "any" else \
                    _span(v) if t in ("host", "subnet", "range") else None
                if sp is None:
                    return None
                out.append(sp)
        return out

    def members(self, x):
        if x in (ANY, ""):
            return None                                  # everything
        return set(self.zones[x]["interfaces"]) if x in self.zones else {x}

    def match_snat(self, r, tag, sn, hits):
        """Source NAT entries (rule-independent, e.g. ASA object NAT) applied to a policy: the first NAT that covers all
        of the rule's traffic wins; partial overlap is reported, not guessed."""
        rs, rd = self.leaf_spans(r["src"]), self.leaf_spans(r["dst"])
        def ifs_rel(rule_ifs, nat_if):
            want = self.members(nat_if)
            if want is None:
                return "all"
            have = set()
            for x in rule_ifs:
                mm = self.members(x)
                if mm is None:
                    return "some"
                have |= mm
            return "all" if have <= want else "some" if have & want else "none"

        def addr_rel(spans, nat_addr):
            if nat_addr in (ANY, ""):
                return "all"
            ns = self.leaf_spans([nat_addr])
            if spans is None or ns is None:
                return "some"
            if all(any(a <= lo and hi <= b for a, b in ns) for lo, hi in spans):
                return "all"
            return "some" if any(lo <= b and a <= hi for a, b in ns for lo, hi in spans) else "none"
        exempt = []
        for n in sn:
            rel = [ifs_rel(r["src_if"], n["in_if"]), ifs_rel(r["dst_if"], n["out_if"]), addr_rel(rs, n["orig_src"]),
                   addr_rel(rd, n["orig_dst"]), "all" if not (n["proto"] or n["orig_port"]) else "some"]
            if "none" in rel:
                continue
            if all(x == "all" for x in rel):
                hits[n["name"]] += 1
                if n["kind"] == "identity":
                    return False, ""
                if exempt:                               # doc 13 R4: VPN traffic NATed by a broad PAT policy
                    self.say("error" if self.m["vpns"] else "warn", "nat", f"{tag}: part of its traffic ({'; '.join(exempt)}) "
                             f"was exempt from NAT on the source, but this policy NATs all of it ({n['name']}). Add a policy "
                             "above it without NAT for that traffic (VPN traffic also needs the tunnel as its interface).")
                return True, "" if n["trans_src"] in ("interface", "") else n["trans_src"]
            if n["kind"] == "identity":                  # typically VPN traffic, which leaves by its own policy on FortiGate
                exempt.append(f"{n['orig_src']} to {n['orig_dst']}, {n['name']}")
                continue
            self.say("warn", "nat", f"{tag}: only part of its traffic matches source NAT {n['name']}; NAT was not applied to "
                     "it. Split the rule or add NAT by hand.")
            hits[n["name"]] += 1
            return False, ""
        return False, ""

    # -- routes -----------------------------------------------------------------------------------------
    def routes(self):
        out = []
        for r in self.m["routes"]:
            tag = f"Route {r['dst']}" + (f" via {r['gateway']}" if r["gateway"] else "")
            try:
                dst = ipaddress.IPv4Network(r["dst"], strict=False)
                gw = ipaddress.IPv4Address(r["gateway"]) if r["gateway"] else None
            except ValueError:
                self.say("warn", "route", f"{tag} not written: it is not a plain IPv4 route.")
                continue
            x, dev = r["interface"], None
            if x in self.zones:
                mem = [y for y in self.zones[x]["interfaces"] if y in self.port_of]
                x, dev = (mem[0], self.port_of[mem[0]]) if len(mem) == 1 else (x, None)
            elif x:
                dev = self.port_of.get(x)
            elif gw:
                for i in self.m["interfaces"]:
                    if i["name"] in self.port_of and i["ip"] and gw in ipaddress.IPv4Interface(i["ip"]).network:
                        dev = self.port_of[i["name"]]
                        break
            if not dev:
                self.say("warn", "route", f"{tag} not written: its interface {x or '(none, and no mapped interface holds the gateway)'} "
                         "is not mapped to one port.")
                continue
            dyn = not gw and any(i["name"] == x and i["mode"] in ("dhcp", "pppoe") for i in self.m["interfaces"])
            pr = r.get("priority")
            # shortcut: priority 0 (FortiOS 6.x default) is written as the 7.x default 1; differs only if 0 and 1 are mixed
            lines = [f"set dst {dst.network_address} {dst.netmask}"] + ([f"set gateway {gw}"] if gw else []) + \
                    [f"set device {_q(dev)}"] + (["set dynamic-gateway enable"] if dyn else []) + \
                    ([f"set distance {max(1, min(255, r['distance']))}"] if isinstance(r.get("distance"), int) and r["distance"] != 10 else []) + \
                    ([f"set priority {min(65535, pr)}"] if isinstance(pr, int) and pr > 1 else []) + \
                    ([] if r.get("enabled", True) else ["set status disable"]) + self.comment(r.get("comment"))
            out.append(("0", lines))
        self.cli["router static"] = out

    def objects(self):
        """Objects the written rules use. Groups are added after their members resolve, so the order is dependency order."""
        for sec in ("firewall address", "firewall addrgrp", "firewall service custom", "firewall service group",
                    "firewall ippool", "firewall vipgrp"):
            items = [x for x in self.objs.get(sec, []) if sec != "firewall vipgrp" or x[0] in self.vip_used]
            self.cli[sec] = [(_q(n), lines) for n, _, lines in items]
        renamed = [f"{src} -> {n}" for sec in self.objs.values() for n, src, _ in sec if n != src]
        if renamed:
            self.say("info", "names", f"Renamed for FortiGate (length, characters or clashes): {', '.join(renamed[:30])}"
                     f"{' ...' if len(renamed) > 30 else ''}.")
        left = [a["name"] for a in self.m["addresses"] if a["name"] not in self.aname and a["name"] not in self.vip_of
                and a["name"] not in self.pname] + \
               [g["name"] for g in self.m["addr_groups"] if g["name"] not in self.aname and g["name"] not in self.vip_of] + \
               [s["name"] for s in self.m["services"] + self.m["svc_groups"] if s["name"] not in self.sname]
        if left:
            self.say("info", "objects", f"{len(left)} objects no written rule uses were left out: {', '.join(left[:15])}"
                     f"{' ...' if len(left) > 15 else ''}.")
