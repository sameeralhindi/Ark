"""FortiGate side of cross-vendor migrations: FortiGate backup (.conf) <-> vendor-neutral Model (model.py).

read(data, name="", opts=None) -> Model. One VDOM: opts["vdom"], else the first VDOM that has policies (the others
                 are noted, one ledger row each); m["vdom"] = the VDOM read (multi-VDOM backups only).
vdoms(text)    -> [VDOM names] of a multi-VDOM backup in file order ([] for a single-VDOM file).
parse_hitcounts(text) -> {policy id: hits} from 'diagnose firewall iprope show 100004 <ids>' (6.x one-line and
                 7.x multi-line output), the GUI policy list CSV export or the REST monitor JSON (docs/research/hitcounts.md);
                 parse_hitcounts(text, vdom) keeps only that VDOM's counts and refuses mixed VDOMs.
write(m, opts) -> one CLI script to paste on a FortiOS 7.x unit (single VDOM).
How FortiGate objects land in the model (see also model.py):
  VIP      -> an address named like the VIP holding the external IP (policies keep it as dst) plus a Nat whose orig_dst
              is that address: "static" for a VIP with nat-source-vip (1:1 both ways), else "dnat" (with ports for a
              port forward). The writer turns such rule destinations back into VIPs.
  IP pool  -> an address with an extra key "pool" (its FortiGate type); policy NAT stays on the rule (rule nat/pool).
  service  -> one Svc per protocol; a FortiGate service that mixes protocols or source ports becomes a group of Svcs.
  IPv6     -> address6/addrgrp6 are model addresses/groups (a name an IPv4 object has gets "_v6"); rules hold both
              families; the writer splits groups into addrgrp + addrgrp6. NAT66/NAT64/NAT46: notes only.
  routing  -> router bgp / router ospf <-> m["bgp"] / m["ospf"] (basic sections, no passwords or keys; ospf6, RIP and
              IS-IS are notes). Syntax and sources: docs/research/fortigate.md.
"""
import csv, ipaddress, io, json, re, secrets, sys
import fgt, model
import names as _names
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

    def blk(self, name):
        """A sub-block of settings, not of entries ('config ipv6', 'config redistribute "static"')."""
        return _E(name, [c for n in self.nodes for c in n.children if c.kind == "config" and c.name == name])

    def keys(self):
        """Settings and non-empty sub-blocks of this entry, in file order."""
        return list(dict.fromkeys(c.key if c.kind == "line" else c.name for n in self.nodes for c in n.children
                                  if c.kind == "line" and c.cmd == "set" or c.kind == "config" and c.children))


def _merge(blocks):
    """Entries by name (one entry split over several blocks is merged). A repeated unquoted 'edit 0' is a new entry
    with the next free id, as FortiOS does: Ark's own scripts use it for every policy and route."""
    edits = [e for b in blocks for e in b.edits()]
    top = max((int(e.name) for e in edits if e.name.isdigit()), default=0)
    by, zero = {}, False
    for e in edits:
        k = e.name
        if k == "0" and not e.quoted:
            if zero:
                top += 1
                k = str(top)
            zero = True
        by.setdefault(k, []).append(e)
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


def _scope(root, want=""):
    """Top-level blocks to read: the global ones plus one VDOM's (want, else the first that has policies).
    -> (blocks, VDOM read, all VDOM names in file order)."""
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
    pick = want if want in vdoms else next((k for k in vdoms if any(b.name == "firewall policy" and b.edits()
                                                                     for b in vdoms[k])), next(iter(vdoms)))
    return common + vdoms[pick], pick, list(vdoms)


def vdoms(text):
    """VDOM names of a multi-VDOM backup, in file order; [] for a single-VDOM (or unreadable) file."""
    try:
        t = (text.decode("utf-8", "replace") if isinstance(text, bytes) else text).lstrip("\ufeff")
        return [] if "\x00" in t[:4096] else _scope(fgt.parse(t))[2]
    except Exception:
        return []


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
            if dr == [0, 0]:                             # 'tcp-portrange 0' (older FortiOS): no ports of this protocol
                continue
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


def _addr6(e):
    """FortiGate firewall address6 -> (type, value) or (None, why it cannot be converted)."""
    t = e.get1("type", "ipprefix")
    try:
        if t == "ipprefix":
            n = ipaddress.IPv6Network(e.get1("ip6", "::/0"), strict=False)
            return ("host", str(n.network_address)) if n.prefixlen == 128 else ("subnet", str(n))
        if t == "iprange":
            a, b = ipaddress.IPv6Address(e.get1("start-ip")), ipaddress.IPv6Address(e.get1("end-ip"))
            return (None, "the IP range ends before it starts") if a > b else ("host", str(a)) if a == b else ("range", f"{a}-{b}")
    except ValueError:
        return None, f"the {'prefix' if t == 'ipprefix' else 'range'} is not understood"
    if t == "fqdn":
        return ("fqdn", e.get1("fqdn")) if e.get1("fqdn") else (None, "the FQDN is empty")
    if t == "geography":
        return ("geo", e.get1("country")) if e.get1("country") else (None, "no country is set")
    return None, f"type '{t}' has no equivalent"


# ---- read -----------------------------------------------------------------------------------------------
def _gone(m, level, area, kind, name, msg, status="unsupported"):
    """A source object the reader does not carry: its note, and its ledger row (F1) with the note as the reason."""
    note(m, level, area, msg)
    model.ledger(m, kind, name, status, msg, "Recreate it on the target if needed.")


def detect(text):
    t = (text.decode("utf-8", "replace") if isinstance(text, bytes) else text)[:20000].lstrip("\ufeff \r\n\t")
    return t.startswith("#config-version=FG") or bool(re.search(r"^config (system|firewall|router|vpn) ", t, re.M)
                                                     and re.search(r"^\s+(edit|set) ", t, re.M))


def read(data, name="", opts=None):
    m = model.empty("fortigate")
    try:
        _read(m, data, str((opts or {}).get("vdom") or ""))
    except Exception as e:                               # contract: never raise on odd input
        note(m, "error", "file", f"The file could not be read completely ({type(e).__name__}); the result is incomplete.")
    return m


def _read(m, data, want=""):
    text = (data.decode("utf-8", "replace") if isinstance(data, bytes) else data).lstrip("\ufeff")
    if "\x00" in text[:4096]:
        note(m, "error", "file", "This is a binary (encrypted) backup. Use the plain-text .conf backup.")
        return
    root = fgt.parse(text)
    h = fgt.header(root)
    m["model"], m["version"] = h.get("model", ""), h.get("version", "")
    blocks, vdom, vdoms = _scope(root, want)
    T = lambda n: _merge(b for b in blocks if b.name == n)
    S = lambda n: _E("", [b for b in blocks if b.name == n])
    m["hostname"] = S("system global").get1("hostname")
    if want and want != vdom and (vdoms or want != "root"):
        note(m, "error", "vdom", f"VDOM '{want}' is not in this file" + (f" (VDOMs: {', '.join(vdoms)}); VDOM '{vdom}' "
             "was read instead." if vdoms else "; it is a single-VDOM backup and was read as it is."))
    if vdoms:
        m["vdom"] = vdom
        rest = [v for v in vdoms if v != vdom]
        why = "chosen" if vdom == want else "the first with policies"
        note(m, "warn", "vdom", f"Multi-VDOM backup: only VDOM '{vdom}' ({why}) was read." + (
             f" Not converted: {', '.join(rest)}; choose one of them as the VDOM to convert it." if rest else ""))
        for v in rest:
            model.ledger(m, "other", f"VDOM {v}", "skipped", f"Multi-VDOM backup: only VDOM '{vdom}' was read.",
                         "Convert it separately: choose it as the VDOM to read.")
    ifs = _read_interfaces(m, T, S, vdom)
    sdwan = _read_zones(m, T, S, ifs)
    amap, bad = {"all": ANY}, {}                           # FortiGate name -> model name (or ANY) / -> why not
    _read_addresses(m, T, ifs, amap, bad)
    central = S("system settings").get1("central-nat") == "enable"
    _read_vips(m, T, amap, bad, central)
    pools = _read_pools(m, T, amap)
    _read_groups(m, T, amap, bad)
    # IPv6 objects share the model's one namespace with IPv4 ones (FortiGate keeps them in separate tables)
    taken, ren = {x["name"].lower() for x in m["addresses"] + m["addr_groups"]} | {e.name.lower() for e in T("firewall addrgrp")} | {"all", "any"}, {}
    all4, all6 = (model.safe_name(f"all_v{f}", 79, taken) for f in (4, 6))   # explicit 'all' per family, made when used
    amap6, bad6 = {"all": all6}, {}
    v6name = lambda n: ren[n] if n in ren else ren.setdefault(n, model.safe_name(
        n if n.lower() not in taken else n + "_v6", 79, taken, r"[\x00-\x1f]"))
    _read_addresses6(m, T, amap6, bad6, v6name)
    _read_groups(m, T, amap6, bad6, "firewall addrgrp6", v6name, "IPv6 address group")
    smap, sbad = {"ALL": ANY}, {}
    _read_services(m, T, smap, sbad)
    _read_policies(m, T, S, ifs, amap, bad, smap, sbad, pools, central, amap6, bad6, all4)
    used = {x for r in m["rules"] for x in r["src"] + r["dst"]} | {x for g in m["addr_groups"] for x in g["members"]}
    for n, v, w in ((all4, "0.0.0.0/0", "IPv4"), (all6, "::/0", "IPv6")):
        if n in used:
            m["addresses"].append(model.addr(n, "subnet", v, f"every {w} address (FortiGate 'all')"))
    if central:
        _read_central_snat(m, T, amap, pools)
    _read_routes(m, T, ifs, amap, sdwan, amap6)
    _read_vpns(m, T, amap)
    _read_bgp(m, S("router bgp"))
    _read_ospf(m, S("router ospf"))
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
        if vdom and e.get1("vdom") != vdom:              # multi-VDOM: global interface table, each names its VDOM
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
        v6, ip6 = e.blk("ipv6"), ""
        if v6.get1("ip6-address") and not v6.get1("ip6-address").startswith("::/"):
            try:
                ip6 = str(ipaddress.IPv6Interface(v6.get1("ip6-address")))
            except ValueError:
                note(m, "warn", "interface", f"Interface {e.name}: IPv6 address '{v6.get1('ip6-address')}' is not understood "
                     "and was left out.")
        left6 = [k for k in v6.keys() if k not in ("ip6-address", "ip6-mode")]
        if v6.get1("ip6-mode", "static") != "static":
            note(m, "warn", "interface", f"Interface {e.name}: IPv6 addressing mode '{v6.get1('ip6-mode')}' is not converted.")
        elif ip6 and left6:
            note(m, "info", "interface", f"Interface {e.name}: IPv6 settings {', '.join(left6)} are not converted (only "
                 "its IPv6 address is).")
        if e.get1("vrf") not in ("", "0"):
            note(m, "warn", "interface", f"Interface {e.name} is in VRF {e.get1('vrf')}; VRFs are not converted (it lands "
                 "in the default routing table).")
        m["interfaces"].append(model.iface(
            e.name, kind=kind, ip=ip, mode=mode, vlan=int(vid) if vid.isdigit() else None,
            parent=e.get1("interface") if kind in ("vlan", "tunnel") else "",
            members=e.get("member") or vsw.get(e.name) or sw.get(e.name) or [], description=e.get1("description"),
            enabled=e.get1("status", "up") != "down", access=e.get("allowaccess") or [],
            role=e.get1("role") if e.get1("role") in ("lan", "wan", "dmz") else "", alias=e.get1("alias"),
            **({"fortilink": True} if e.get1("fortilink") == "enable" else {}), **({"ip6": ip6} if ip6 else {})))
        sec = [cidr(x.get("ip")) for x in e.sub("secondaryip") if x.get("ip")]
        if sec:
            note(m, "warn", "interface", f"Interface {e.name}: secondary addresses {', '.join(sec)} are not converted.")
    have = {i["name"] for i in m["interfaces"]}
    for e in T("vpn ipsec phase1-interface"):            # FortiOS makes its tunnel interface; some backups leave it out
        if e.name not in have:
            m["interfaces"].append(model.iface(e.name, kind="tunnel", parent=e.get1("interface")))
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
            _gone(m, "info", "address", "address", e.name, f"Address {e.name} not converted: {v}.")
        elif typ == "any":
            amap[e.name] = ANY
            model.ledger(m, "address", e.name, "converted" if e.name == "all" else "changed",
                         "" if e.name == "all" else "it matches every address: rules use the target's built-in any")
        else:
            if e.get1("type") == "interface-subnet":
                note(m, "info", "address", f"Address {e.name} (subnet of interface {e.get1('interface')}) was fixed to {v}.")
            m["addresses"].append(model.addr(e.name, typ, v, e.get1("comment")))
            amap[e.name] = e.name


def _read_addresses6(m, T, amap6, bad6, v6name):
    for e in T("firewall address6"):
        if e.name == "all":                              # the built-in: rules get the model's all-IPv6 address (_read)
            continue
        typ, v = _addr6(e)
        n = v6name(e.name)
        if typ is None:
            bad6[e.name] = v
            _gone(m, "info", "address", "address", n, f"IPv6 address {e.name} not converted: {v}.")
            continue
        if n != e.name:
            note(m, "info", "address", f"IPv6 address {e.name} is called {n} in the model: an IPv4 object has the same name.")
        m["addresses"].append(model.addr(n, typ, v, e.get1("comment")))
        amap6[e.name] = n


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
            _gone(m, "warn", "nat", "nat", e.name, f"VIP {e.name} not converted: {why}.")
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
            _gone(m, "warn", "nat", "addr_group", e.name, f"VIP group {e.name} not converted: none of its VIPs could be converted.")
            continue
        m["addr_groups"].append({"name": e.name, "members": mem, "comment": e.get1("comments") or e.get1("comment")})
        amap[e.name] = e.name
    if central and T("firewall vip"):
        note(m, "warn", "nat", "Central NAT mode: VIPs apply on their own and policies match the real (mapped) "
             "addresses, so the converted rules point at the servers' real addresses, not at the public ones. Review DNAT rules.")
    for t, what in (("firewall vip6", "IPv6 VIP (NAT66)"), ("firewall vip64", "NAT64 VIP"), ("firewall vip46", "NAT46 VIP")):
        for e in T(t):
            _gone(m, "warn", "nat", "nat", e.name, f"{what} {e.name} not converted: IPv6 NAT (NAT66/NAT64/NAT46) is "
                  "carried as a note only.", "manual")


def _read_pools(m, T, amap):
    """IP pools -> addresses with "pool". -> {pool name: address name}"""
    pools, names = {}, {a["name"] for a in m["addresses"]}
    for e in T("firewall ippool"):
        a, b, typ = e.get1("startip"), e.get1("endip"), e.get1("type", "overload")
        t, v = model.classify(f"{a}-{b}" if a != b else a)
        if t not in ("host", "range"):
            _gone(m, "warn", "nat", "address", e.name, f"IP pool {e.name} not converted: range '{a} - {b}' is not understood.", "manual")
            continue
        if typ not in ("overload", "one-to-one"):
            note(m, "warn", "nat", f"IP pool {e.name}: type '{typ}' is kept as a plain address range on other vendors.")
        n = e.name if e.name not in names else model.safe_name(e.name + "-pool", 79, set(x.lower() for x in names))
        names.add(n)
        m["addresses"].append(dict(model.addr(n, t, v, e.get1("comments")), pool=typ))
        pools[e.name] = n
    return pools


def _read_groups(m, T, amap, bad, table="firewall addrgrp", nm=lambda n: n, what="Address group"):
    raw = {}
    for e in T(table):
        if e.get1("exclude") == "enable":
            bad[e.name] = "address groups with exclusions have no equivalent"
            _gone(m, "warn", "address", "addr_group", nm(e.name),
                  f"{what} {e.name} not converted: it excludes members, which has no equivalent.")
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
            note(m, "warn", "address", f"{what} {name}: members {', '.join(drop)} could not be converted and were "
                 "left out (rules using this group match less; for deny rules that means more traffic is allowed).")
        if not mem:
            bad[name] = "none of its members could be converted"
            _gone(m, "warn", "address", "addr_group", nm(name), f"{what} {name} not converted: none of its members could be converted.")
            return None
        m["addr_groups"].append({"name": nm(name), "members": mem, "comment": e.get1("comment")})
        amap[name] = nm(name)
        if amap[name] != name:
            note(m, "info", "address", f"{what} {name} is called {amap[name]} in the model: an IPv4 object has the same name.")
        return amap[name]
    for n in raw:
        res(n, frozenset())


def _read_services(m, T, smap, sbad):
    svcs = {e.name: e for e in T("firewall service custom")}
    names = set(svcs) | {e.name for e in T("firewall service group")}
    for name, e in svcs.items():
        if name not in smap:
            _add_svc(m, name, e, smap, sbad, names)
        else:                                            # ALL: the built-in any service
            model.ledger(m, "service", name, "converted")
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
            _gone(m, "info", "service", "svc_group", name, f"Service group {name} not converted: {sbad[name]}.")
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
            _gone(m, "warn", "service", "svc_group", name, f"Service group {name} not converted: none of its members could be converted.")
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
        _gone(m, "info", "service", "service", name, f"Service {name} not converted: {why}.")
        return None
    if len(parts) == 1 and parts[0]["proto"] == "any":
        smap[name] = ANY
        model.ledger(m, "service", name, "converted" if name == "ALL" else "changed",
                     "" if name == "ALL" else "it matches every service: rules use the target's built-in any")
        return ANY
    if len(parts) > 1:
        for p in parts:
            p["name"] = model.safe_name(p["name"], 79, {x.lower() for x in names}, r"[\x00-\x1f]")
            names.add(p["name"])
        m["svc_groups"].append({"name": name, "members": [p["name"] for p in parts], "comment": e.get1("comment")})
    m["services"] += parts
    smap[name] = name
    return name


def _read_policies(m, T, S, ifs, amap, bad, smap, sbad, pools, central, amap6, bad6, all4):
    known_if = set(ifs) | {z["name"] for z in m["zones"]}
    ids4 = {e.name for e in T("firewall policy")}
    sched = {e.name: f"{' '.join(e.get('day') or [])} {e.get1('start')}-{e.get1('end')}".strip()
             for e in T("firewall schedule recurring")}
    sched.update({e.name: f"one-time {' '.join(e.get('start') or [])} to {' '.join(e.get('end') or [])}"
                  for e in T("firewall schedule onetime")})
    sched.update({e.name: "group of " + ", ".join(e.get("member") or []) for e in T("firewall schedule group")})
    used_sched = {}
    # FortiOS 6.4+ keeps IPv6 in 'firewall policy' (srcaddr6/dstaddr6); 6.2 and older in 'firewall policy6'
    for e, v6tab in [(e, False) for e in T("firewall policy")] + [(e, True) for e in T("firewall policy6")]:
        pid = e.name if not v6tab or e.name not in ids4 else f"{e.name}-v6"
        nm = e.get1("name")
        tag = f"{'IPv6 policy' if v6tab else 'Policy'} {e.name}" + (f' "{nm}"' if nm else "")
        action = e.get1("action", "deny")
        lose = (" It was a deny rule: traffic it blocked may now be allowed by a later rule."
                if action != "accept" else "")
        lvl = "error" if action != "accept" else "warn"
        drop = lambda level, msg: _gone(m, level, "policy", "rule", pid, msg)
        if e.get1("internet-service") == "enable" or e.get1("internet-service-src") == "enable":
            drop(lvl, f"{tag} not converted: it matches Internet Service (ISDB) objects, which have no equivalent.{lose}")
            continue
        if "enable" in (e.get1("nat64"), e.get1("nat46")):
            drop(lvl, f"{tag} not converted: it is a NAT64/NAT46 policy; IPv6 NAT is carried as a note only.{lose}")
            continue
        s4, d4, s6, d6 = (e.get(k) or [] for k in ("srcaddr", "dstaddr", "srcaddr6", "dstaddr6"))
        if v6tab:                                        # 6.2 policy6 says srcaddr/dstaddr; some exports srcaddr6/dstaddr6
            s4, d4, s6, d6 = [], [], s4 or s6, d4 or d6
        has4, has6 = bool(s4 and d4), bool(s6 and d6)
        if not has4 and not has6:
            drop(lvl, f"{tag} not converted: it has no source or destination address.{lose}")
            continue
        if action == "ipsec":
            drop("error", f"{tag} not converted: policy-based IPsec has no equivalent; use a route-based tunnel.")
            continue
        if e.get1("service-negate") == "enable":
            drop(lvl, f"{tag} not converted: negated services have no equivalent.{lose}")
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
        a4 = dict(amap, all=all4) if has4 and has6 else amap    # both families: 'all' must say which one it is
        src = (refs(s4, a4, bad) if has4 else []) + (refs(s6, amap6, bad6) if has6 else [])
        dst = (refs(d4, a4, bad) if has4 else []) + (refs(d6, amap6, bad6) if has6 else [])
        ng = lambda k: e.get1(k) == "enable"
        neg4, neg6 = (ng("srcaddr-negate"), ng("dstaddr-negate")), (
            (ng("srcaddr-negate"), ng("dstaddr-negate")) if v6tab else (ng("srcaddr6-negate"), ng("dstaddr6-negate")))
        if e.get1("nat") == "enable" and has6:
            note(m, "warn", "nat", f"{tag}: its source NAT also applies to its IPv6 traffic (NAT66" + (
                f", IPv6 pools {', '.join(e.get('poolname6'))} not converted" if e.get("poolname6") else "") +
                "); IPv6 NAT is carried as a note only: the rule's ledger row on the target says what NAT was written "
                "(other vendors: the IPv4 part at most).")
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
        why = ""
        if missing:                                      # F5: written disabled, never dropped; an emptied list becomes any
            empty = [k for k, v in (("source", src), ("destination", dst), ("service", svcs), ("source interface",
                     ifl["srcintf"]), ("destination interface", ifl["dstintf"])) if not v]
            src, dst, svcs = src or [ANY], dst or [ANY], svcs or [ANY]
            ifl = {k: v or [ANY] for k, v in ifl.items()}
            why = f"it uses {', '.join(missing)}, which could not be converted and was left out of the rule" + (
                f"; nothing was left in its {' and '.join(empty)} list, so it is written as any" if empty else "")
        if has4 and has6 and neg4 != neg6:
            why = (why + "; " if why else "") + "its IPv4 and IPv6 parts negate different sides, which one rule cannot carry"
        if why:
            note(m, lvl, "policy", f"{tag} converted DISABLED: {why}. Review it before enabling.{lose}")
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
            used_sched.setdefault(sc, []).append(pid)
        on = e.get1("status", "enable") != "disable"
        neg = neg4 if has4 else neg6
        m["rules"].append(model.rule(
            pid, name=nm, enabled=on and not why, **({"disabled_why": why} if on and why else {}),
            src_if=ifl["srcintf"], dst_if=ifl["dstintf"], src=src, dst=dst, services=svcs, action=action,
            log=e.get1("logtraffic") == "all", nat=e.get1("nat") == "enable" and not central, pool=pool if not central else "",
            users=users, schedule="" if sc == "always" else sc, comment=e.get1("comments"),
            profiles={PROFILE_KIND.get(k, k): e.get1(k) for k in PROFILE_FIELDS if e.get1(k)} if e.get1("utm-status") == "enable" else {},
            src_negate=neg[0], dst_negate=neg[1],
            # a policy matches only the families it names addresses for ('all' in srcaddr is IPv4 only, 6.4.0)
            **({"family": 4 if has4 else 6} if has4 != has6 else {})))
    for sc, ids in used_sched.items():
        note(m, "warn", "schedule", f"Schedule '{sc}' ({sched.get(sc, 'not defined in this file')}) limits policies "
             f"{', '.join(ids)} to those times. A target that cannot recreate it gets these rules disabled.")


def _read_central_snat(m, T, amap, pools):
    for e in T("firewall central-snat-map"):
        tag = f"Central SNAT rule {e.name}"
        drop = lambda msg: _gone(m, "warn", "nat", "nat", f"central-snat-{e.name}", msg, "manual")
        ins, outs = e.get("srcintf") or ["any"], e.get("dstintf") or ["any"]
        oa, da = e.get("orig-addr") or ["all"], e.get("dst-addr") or ["all"]
        if len(ins) > 1 or len(outs) > 1 or len(oa) > 1 or len(da) > 1 or any(x not in amap for x in oa + da):
            drop(f"{tag} not converted: it lists several interfaces/addresses or unknown addresses; recreate it by hand.")
            continue
        pn = e.get("nat-ippool") or []
        trans = pools.get(pn[0], "") if pn else "interface"
        if not trans:
            drop(f"{tag} not converted: IP pool {pn[0]} could not be converted.")
            continue
        proto = {"6": "tcp", "17": "udp", "132": "sctp"}.get(e.get1("protocol", "0"), "")
        port = e.get1("orig-port", "0")
        m["nat"].append(model.nat(
            f"central-snat-{e.name}", "snat" if e.get1("nat", "enable") == "enable" else "identity",
            enabled=e.get1("status", "enable") == "enable", in_if=ANY if ins[0] == "any" else ins[0],
            out_if=ANY if outs[0] == "any" else outs[0], orig_src=amap[oa[0]], orig_dst=amap[da[0]], proto=proto,
            orig_port="" if port in ("0", "") else port, trans_src=trans if e.get1("nat", "enable") == "enable" else "",
            comment=e.get1("comments")))


def _read_routes(m, T, ifs, amap, sdwan, amap6):
    addrs, groups = {a["name"]: a for a in m["addresses"]}, {g["name"]: g for g in m["addr_groups"]}
    for e, f in [(e, 4) for e in T("router static")] + [(e, 6) for e in T("router static6")]:
        tag = f"Static route {e.name}" if f == 4 else f"IPv6 static route {e.name}"
        gw, dev = (e.get1("gateway") if e.get1("gateway") not in ("0.0.0.0", "::") else ""), e.get1("device")
        dst = (cidr(e.get("dst")) or "0.0.0.0/0") if f == 4 else e.get1("dst", "::/0")
        drop = lambda msg: _gone(m, "warn", "route", "route", model.key_of("route", {"dst": dst or e.get1("dstaddr") or e.name,
                                 "gateway": gw, "interface": dev}), msg, "manual")
        dsts = [dst]
        if e.get1("dstaddr"):                            # an address or an address group (allow-routing): a route per member
            nm = (amap if f == 4 else amap6).get(e.get1("dstaddr"))
            dsts = [addrs[y]["value"] if addrs.get(y, {}).get("type") in ("host", "subnet") else ""
                    for y in model.flatten(nm, groups)] if nm else [""]
            dst = ", ".join(dsts) if all(dsts) else ""
        try:
            nets = [ipaddress.ip_network(x, strict=False) for x in dsts]
            if not nets or any(n.version != f for n in nets) or gw and ipaddress.ip_address(gw).version != f:
                raise ValueError
            dsts = list(dict.fromkeys(str(n) for n in nets))
            dst = ", ".join(dsts)
        except ValueError:
            drop(f"{tag} not converted: its destination is not a plain subnet.")
            continue
        if e.get1("blackhole") == "enable":
            drop(f"{tag} ({dst}) is a blackhole route and was not converted; add a null/blackhole "
                 "route on the target or that traffic follows a less specific route.")
            continue
        if e.get1("internet-service") or e.get1("internet-service-custom"):
            drop(f"{tag} matches Internet Service objects and was not converted.")
            continue
        d, pr = e.get1("distance", "10"), e.get1("priority")
        dist, on, com = int(d) if d.isdigit() else 10, e.get1("status", "enable") != "disable", e.get1("comment")
        rt = lambda *a: dict(model.route(*a), **({"priority": int(pr)} if pr.isdigit() else {}))
        zones = e.get("sdwan-zone") or (["virtual-wan-link"] if "enable" in (e.get1("sdwan"), e.get1("virtual-wan-link")) else [])
        if zones:
            mem = [x for z in zones for x in sdwan.get(z, []) if x[0]]
            if not mem:
                drop(f"{tag} ({dst}) goes through SD-WAN zone {', '.join(zones)}, which has no members; not converted.")
                continue
            for p, mgw, mon in mem:
                m["routes"] += [rt(x, (mgw if f == 4 else "") or gw, p, dist, on and mon, com) for x in dsts]
            note(m, "warn" if len(mem) > 1 else "info", "route", f"{tag} ({dst}) via SD-WAN zone {', '.join(zones)} became "
                 f"one route per member port ({', '.join(p for p, _, _ in mem)})" + (
                     ", all with the same distance and priority: traffic is shared between them (equal-cost), and fails "
                     "over only when a port goes down (no health checks)" if len(mem) > 1 else "") +
                 ". SD-WAN rules, health checks and member priorities are not kept; set distances by hand for a primary/backup link.")
            continue
        if dev and dev not in ifs:
            drop(f"{tag} ({dst}) uses interface {dev}, which is not in this VDOM; not converted.")
            continue
        m["routes"] += [rt(x, gw, dev, dist, on, com) for x in dsts]


def _read_vpns(m, T, amap):
    addrs = {a["name"]: a for a in m["addresses"]}
    nets = lambda x, sub, nm: ([cidr(x.get(sub))] if x.get(sub) else [addrs[x.get1(nm)]["value"]] if x.get1(nm) in addrs
                               else [x.get1(nm)] if x.get1(nm) else ["0.0.0.0/0"])
    p2 = T("vpn ipsec phase2-interface")
    for e in T("vpn ipsec phase1-interface"):
        ph2 = [x for x in p2 if x.get1("phase1name") == e.name]
        typ = e.get1("type", "static")
        peer = e.get1("remote-gw") or e.get1("remotegw-ddns") or ("dynamic" if typ == "dynamic" else "")
        v = {"name": e.name, "interface": e.get1("interface"), "peer": peer, "ike": 2 if e.get1("ike-version") == "2" else 1,
             "p1": e.get("proposal") or [], "p2": list(dict.fromkeys(p for x in ph2 for p in x.get("proposal") or [])),
             "dh": e.get("dhgrp") or [], "local": [n for x in ph2 for n in nets(x, "src-subnet", "src-name")],
             "remote": [n for x in ph2 for n in nets(x, "dst-subnet", "dst-name")],
             "pairs": [[a, b] for x in ph2 for a in nets(x, "src-subnet", "src-name") for b in nets(x, "dst-subnet", "dst-name")],
             "psk": e.get1("authmethod", "psk") == "psk", "comment": e.get1("comments")}
        if ph2:                                          # model.py Vpn "pfs"/"life2": phase 2 of the first selector
            x = ph2[0]
            g = (x.get("dhgrp") or e.get("dhgrp") or [None])[0]       # FortiOS: PFS on unless 'set pfs disable'
            if x.get1("pfs") == "disable":
                v["pfs"] = ""
            elif g:
                v["pfs"] = str(g)
            if x.get1("keylifeseconds").isdigit():
                v["life2"] = int(x.get1("keylifeseconds"))
        m["vpns"].append(v)
        extra = "dial-up (dynamic peer)" if typ == "dynamic" else "with no remote gateway" if not peer else ""
        note(m, "warn", "vpn", f"IPsec tunnel {e.name} read as a summary only {('(' + extra + ') ') if extra else ''}"
             "- pre-shared keys and certificates are never carried over.")
    for e in T("vpn ipsec phase1"):
        _gone(m, "warn", "vpn", "vpn", e.name, f"IPsec tunnel {e.name} not converted: policy-based IPsec has no equivalent; "
              "use a route-based tunnel.", "manual")


REDIST = ("connected", "static", "ospf", "bgp", "rip", "isis")      # FortiOS redistribute sources


def _prefix(vals):
    """'10.0.0.0 255.255.255.0' / '10.0.0.0/24' / '2001:db8::/32' -> normalised CIDR, or None."""
    try:
        return str(ipaddress.ip_network(cidr(vals) if vals and len(vals) == 2 else " ".join(vals or []), strict=False))
    except ValueError:
        return None


def _redist(m, b, proto, own, lost=None):
    """Enabled 'config redistribute "<src>"' entries. One with a route map is left out (lost): written without its
    filter it would redistribute every route of that kind."""
    out = []
    for r in REDIST:
        x = b.blk(f"redistribute {r}")
        if r != own and x.get1("status") == "enable":
            if x.get1("route-map"):
                why = f"{r} redistribution with route map {x.get1('route-map')}"
                note(m, "warn", "route", f"{proto}: the {why} is not converted: route maps are a note only, and without "
                     f"it every {r} route would be redistributed. Add it on the target with an equivalent filter.")
                if lost is not None:
                    lost.append(why + " (left out: route maps are not converted)")
                continue
            out.append(r)
    return out


def _asn(v):
    return int(v) if v.isdigit() else v


def _asplain(v):
    """AS number (int, '65001' or asdot '1.10') -> asplain text FortiOS takes (1-4294967295), or ''."""
    s = str(v if v is not None else "").strip()
    hi, dot, lo = s.partition(".")
    if dot and hi.isdigit() and lo.isdigit() and int(hi) < 65536 and int(lo) < 65536:
        s = str(int(hi) * 65536 + int(lo))
    return s if s.isdigit() and 0 < int(s) < 2 ** 32 else ""


def _ip4(v):
    """A usable IPv4 router ID (not 0.0.0.0)."""
    try:
        return ipaddress.IPv4Address(str(v or "")) != ipaddress.IPv4Address(0)
    except ValueError:
        return False


def _net(c):
    try:
        return ipaddress.ip_network(str(c or "").strip(), strict=False)
    except ValueError:
        return None


def _area(v):
    """OSPF area ID (0, '0', '0.0.0.1') -> dotted form FortiOS uses, or ''."""
    s = str(v if v is not None else "").strip()
    try:
        return str(ipaddress.IPv4Address(int(s) if s.isdigit() else s))
    except ValueError:
        return ""


def _read_bgp(m, b):
    """'config router bgp' -> m["bgp"] (model.py / features-api 'Dynamic routing'). Passwords are never read."""
    m["bgp"] = None
    if b.get1("as") in ("", "0"):
        return
    seen = ("as", "router-id", "neighbor", "network", "network6") + tuple(f"redistribute {r}" for r in REDIST)
    nb_seen = ("remote-as", "description", "update-source", "shutdown", "ebgp-enforce-multihop", "ebgp-multihop-ttl",
               "password", "activate", "activate6")
    lost = []
    bgp = {"asn": _asn(b.get1("as")), "router_id": b.get1("router-id") if b.get1("router-id") != "0.0.0.0" else "",
           "neighbors": [], "networks": [], "redistribute": _redist(m, b, "BGP", "bgp", lost)}
    if lost:
        bgp["lost"] = "; ".join(lost)
    for e in b.sub("neighbor"):
        bgp["neighbors"].append({"ip": e.name, "remote_as": _asn(e.get1("remote-as")), "description": e.get1("description"),
                                 "update_source": e.get1("update-source"), "shutdown": e.get1("shutdown") == "enable",
                                 "ebgp_multihop": int(e.get1("ebgp-multihop-ttl", "255")) if e.get1("ebgp-enforce-multihop")
                                 == "enable" and e.get1("ebgp-multihop-ttl", "255").isdigit() else 0})
        left = [k for k in e.keys() if k not in nb_seen] + [f"{k} disable" for k in ("activate", "activate6")
                                                             if e.get1(k) == "disable"]    # an address family switched off
        if left:
            note(m, "warn" if any(re.search("route-map|prefix-list|filter|distribute|activate", k) for k in left) else "info", "route",
                 f"BGP neighbor {e.name}: {', '.join(left)} not converted (route maps, prefix lists and filters are a note only).")
        if e.get("password"):
            note(m, "warn", "route", f"BGP neighbor {e.name} uses a password (MD5): it is never carried over; set it on the target.")
    for tab, key in (("network", "prefix"), ("network6", "prefix6")):
        for e in b.sub(tab):
            p = _prefix(e.get(key))
            if p:
                bgp["networks"].append(p)
            else:
                note(m, "warn", "route", f"BGP network {e.name}: prefix '{' '.join(e.get(key) or [])}' is not understood; not converted.")
            if [k for k in e.keys() if k != key]:
                note(m, "info", "route", f"BGP network {p or e.name}: {', '.join(k for k in e.keys() if k != key)} not converted.")
    for tab in ("neighbor-group", "neighbor-range", "neighbor-range6"):
        for e in b.sub(tab):
            _gone(m, "warn", "route", "bgp", f"{tab} {e.name}", f"BGP {tab} {e.name} (dynamic neighbors) not converted; "
                  "recreate it on the target.", "manual")
    r6 = [r for r in REDIST if b.blk(f"redistribute6 {r}").get1("status") == "enable"]
    left = [k for k in b.keys() if k not in seen and not k.startswith("redistribute") and k not in
            ("neighbor-group", "neighbor-range", "neighbor-range6")] + ([f"redistribute6 {' '.join(r6)}"] if r6 else [])
    if left:
        note(m, "warn", "route", f"BGP settings not converted: {', '.join(left)} (VRFs, aggregates, route maps, prefix lists "
             "and communities are a note only).")
    note(m, "info", "route", f"Dynamic routing (BGP AS {bgp['asn']}) read: {len(bgp['neighbors'])} neighbors, "
         f"{len(bgp['networks'])} networks; passwords are never read.")
    m["bgp"] = bgp


def _read_ospf(m, o):
    """'config router ospf' -> m["ospf"]. Authentication keys are never read; areas by network prefix (FortiGate has no
    per-interface area), so area "interfaces" stays empty."""
    m["ospf"] = None
    rid = o.get1("router-id") if o.get1("router-id") != "0.0.0.0" else ""
    nets, areas = o.sub("network"), o.sub("area")
    if not (rid or nets or areas):
        return
    lost = []
    ospf = {"router_id": rid, "areas": [], "passive": o.get("passive-interface") or [],
            "redistribute": _redist(m, o, "OSPF", "ospf", lost)}
    if lost:
        ospf["lost"] = "; ".join(lost)
    by = {}
    for e in areas:
        by[e.name] = {"id": e.name, "networks": [], "interfaces": []}
        if e.get1("type") in ("stub", "nssa"):
            by[e.name]["type"] = e.get1("type")
        left = [k for k in e.keys() if k != "type"]
        if left:
            note(m, "warn", "route", f"OSPF area {e.name}: {', '.join(left)} not converted (authentication, ranges, "
                 "NSSA/stub options).")
    for e in nets:
        p, a = _prefix(e.get("prefix")), e.get1("area", "0.0.0.0")
        if p:
            by.setdefault(a, {"id": a, "networks": [], "interfaces": []})["networks"].append(p)
        else:
            note(m, "warn", "route", f"OSPF network {e.name}: prefix is not understood; not converted.")
    ospf["areas"] = list(by.values())
    for e in o.sub("ospf-interface"):
        left = [k for k in e.keys() if k != "interface"]
        if left:
            note(m, "info", "route", f"OSPF interface {e.name} ({e.get1('interface')}): {', '.join(left)} not converted "
                 "(authentication keys are never read).")
    left = [k for k in o.keys() if k not in ("router-id", "passive-interface", "area", "network", "ospf-interface")
            and not k.startswith("redistribute")]
    if left:
        note(m, "warn", "route", f"OSPF settings not converted: {', '.join(left)}.")
    note(m, "info", "route", f"Dynamic routing (OSPF) read: {len(ospf['areas'])} areas, "
         f"{sum(len(a['networks']) for a in ospf['areas'])} networks.")
    m["ospf"] = ospf


def _note_left_out(m, T, S):
    for t in ("firewall policy64", "firewall policy46"):
        for e in T(t):
            _gone(m, "warn", "nat", "rule", f"{t.split()[1]} {e.name}", f"{t.split()[1].upper()} policy {e.name} not "
                  "converted: IPv6 NAT (NAT64/NAT46) is carried as a note only.", "manual")
    for table, what in (("firewall ippool6", "IPv6 IP pools (NAT66)"), ("firewall local-in-policy", "local-in (to-the-firewall) policies"),
                        ("firewall proxy-policy", "explicit proxy policies"), ("firewall shaping-policy", "traffic shaping policies"),
                        ("firewall multicast-policy", "multicast policies"), ("firewall DoS-policy", "DoS policies"),
                        ("firewall security-policy", "NGFW security policies"), ("router policy", "policy routes"),
                        ("system dhcp server", "DHCP servers"), ("firewall interface-policy", "interface policies")):
        n = len(T(table))
        if n:
            note(m, "warn" if "polic" in what else "info", "other", f"{n} {what} not converted; recreate them on the target if needed.")
    if S("vpn ssl settings").get("source-interface"):
        note(m, "info", "vpn", "SSL-VPN settings and portals are not converted.")
    for t in ("router ospf6", "router rip", "router ripng", "router isis"):
        if S(t).get1("router-id") not in ("", "0.0.0.0") or any(S(t).sub(k) for k in ("area", "interface", "network")):
            _gone(m, "warn", "route", "ospf" if t == "router ospf6" else "other", t, f"Dynamic routing ({t}) is not "
                  "converted" + (": OSPFv3 (IPv6) is not carried, only OSPFv2" if t == "router ospf6" else "") +
                  "; recreate it on the target.", "manual")



# ---- policy hit counts (docs/research/hitcounts.md) -----------------------------------------------------
HIT_ID, HIT_COL = ("id", "policy id", "policyid", "policy_id"), ("hit count", "hits", "hit_count", "hitcount")


def parse_hitcounts(text, vdom=None):
    """FortiGate policy hit counts -> {policy id (str, as rule ids): hits}. Takes:
    'diagnose firewall iprope show 100004 <id> [<id> ...]': 6.x 'idx=2 pkts/bytes=... hit count:663' on one line, 7.x
      'idx:2' / 'pkts:...' / 'hit count:822 (per-day counts)' on separate lines (the hit count line is left out when it
      is 0, so a policy block with counters but no hit count line is 0); other policy groups (e.g. 100001 local-in, named
      on the echoed command line) are skipped;
    REST monitor JSON (/api/v2/monitor/firewall/policy: "results": [{"policyid", "hit_count", ...}]);
    GUI list export (Policy & Objects > Firewall Policy > Export > CSV) with an ID and a Hit Count column.
    A policy with no count (an empty CSV cell) is left out, never read as 0.
    vdom: the VDOM the rules come from. Policy ids repeat across VDOMs, so JSON objects (and CSV rows) that name
    another VDOM ("vdom" key, as 'vdom=*' answers) are left out. ValueError when only other VDOMs are in the paste, or
    when one policy id comes with two different counts (a paste of several VDOMs that names none): another VDOM's 0
    must never stand for this one's."""
    if isinstance(text, bytes):
        text = text.decode("utf-8-sig", "replace")
    t, got = str(text or "").lstrip("\ufeff").strip(), []       # [(vdom or "", policy id, hits)]
    if t[:1] in ("{", "["):
        def walk(x, vd):
            if isinstance(x, dict):
                vd = x["vdom"] if isinstance(x.get("vdom"), str) else vd
                if "policyid" in x and type(x.get("hit_count")) is int:
                    got.append((vd, str(x["policyid"]), x["hit_count"]))
                for v in x.values():
                    walk(v, vd)
            elif isinstance(x, list):
                for v in x:
                    walk(v, vd)
        try:
            walk(json.loads(t), "")
        except ValueError:
            got = []
    elif re.search(r"\bidx[=:]\s*\d", t):
        grp, blk = 100004, None
        for mm in re.finditer(r"iprope show\s+(\d+)|\bidx[=:]\s*(\d+)|\bpkts[/:]|hit count:\s*(\d+)", t):
            if mm[1] is not None:
                grp, blk = int(mm[1]), None
            elif mm[2] is not None:
                blk = None
                if grp == 100004:
                    blk = ["", mm[2], None]
                    got.append(blk)
            elif blk is None:
                continue
            elif mm[3] is None:
                blk[2] = 0 if blk[2] is None else blk[2]
            else:
                blk[2] = int(mm[3])
        got = [tuple(b) for b in got if b[2] is not None]
    else:
        rows = list(csv.reader(io.StringIO(t)))
        for i, row in enumerate(rows):
            h = [c.strip().lower() for c in row]
            ic = next((h.index(k) for k in HIT_ID if k in h), None)
            hc = next((h.index(k) for k in HIT_COL if k in h), None)
            vc = next((h.index(k) for k in ("vdom", "virtual domain") if k in h), None)
            if ic is None or hc is None:
                continue
            for r in rows[i + 1:]:
                if len(r) > max(ic, hc):
                    pid, hits = r[ic].strip(), re.sub(r"[,\s]", "", r[hc])
                    if pid.isdigit() and hits.isdigit():
                        got.append((r[vc].strip() if vc is not None and len(r) > vc else "", pid, int(hits)))
            break
    vds = {vd for vd, _, _ in got if vd}
    if vdom is not None:
        mine = [x for x in got if x[0] in ("", vdom)]
        if got and not mine:
            raise ValueError(f"The pasted hit counts are for VDOM {', '.join(sorted(vds))}, not {vdom}: paste the "
                             f"counts of VDOM {vdom}.")
        got = mine
    out = {}
    for vd, pid, n in got:
        if out.setdefault(pid, n) != n:
            raise ValueError(f"Policy {pid} has two different hit counts in the paste" +
                             (f" (VDOMs {', '.join(sorted(vds))})" if len(vds) > 1 else " (several VDOMs?)") +
                             ": paste the counts of one VDOM.")
    return out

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
        "firewall vip": "vips", "firewall vipgrp": "vip_groups", "router static": "routes", "firewall policy": "rules",
        "firewall schedule recurring": "schedules", "firewall address6": "addresses6", "firewall addrgrp6": "addr_groups6",
        "router static6": "routes6", "router bgp": "bgp", "router ospf": "ospf"}
MAX_POLICY_ID = 4294967294                       # highest FortiOS policy id
OPTIONS = {"keep_names", "policy_index_start", "iface_disabled", "nat_mode", "skip:interfaces", "skip:objects"}  # migrate.live
VENDOR = {"fortigate": "FortiGate", "sophos": "Sophos", "asa": "ASA"}
SEV = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "skipped")   # ledger: most serious last
OBJ_SECS = ("firewall address", "firewall addrgrp", "firewall service custom", "firewall service group", "firewall address6",
            "firewall addrgrp6")
# Section files in paste order (F12). VPN before zones/routes/policies: they use its tunnel interfaces. The writer has no
# central SNAT (policy NAT only), so the plan's 11-central-snat file never occurs; 11 holds BGP/OSPF instead.
PARTS = (("01-system-interface", ("system interface",)),
         ("02-vpn-ipsec", ("vpn ipsec phase1-interface", "vpn ipsec phase2-interface")),
         ("03-system-zone", ("system zone",)), ("04-firewall-address", ("firewall address", "firewall address6")),
         ("05-firewall-addrgrp", ("firewall addrgrp", "firewall addrgrp6")),
         ("06-firewall-service", ("firewall service custom", "firewall service group")),
         ("07-firewall-ippool", ("firewall ippool",)), ("08-firewall-vip", ("firewall vip", "firewall vipgrp")),
         ("09-router-static", ("router static", "router static6")),
         ("10-firewall-policy", ("firewall schedule recurring", "firewall policy")), ("11-router-dynamic", ("router bgp", "router ospf")))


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


def _version():
    """Ark's version for script headers: app.VERSION, '' when app cannot be imported."""
    main = sys.modules.get("__main__")
    if getattr(main, "APP", "") == "Ark":                # python app.py: do not import a second copy of it
        return main.VERSION
    try:
        import app
        return app.VERSION
    except Exception:
        return ""


def write(m, opts=None):
    """-> {"files": [combined script, NN-section files..., README-load-order.txt] (all kind "script"), "notes", "stats",
    "ledger": one row per source object, "renames": {kind: {old: new}} (also in m["renames"]), "vpn_keys": [tunnels whose
    typed key is in the output]}."""
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "fortigate.txt", "content": "", "kind": "script"}], "stats": {}, "ledger": [],
                "notes": [{"level": "error", "area": "output", "msg": f"The FortiGate script could not be written "
                           f"({type(e).__name__}: {e}). Nothing was produced; report this file."}]}


class _Writer:
    def __init__(self, m, opts):
        self.m, self.src, self.opts, self.notes = m, m, opts, []    # self.m may become a copy (vpns() adds routes)
        self.L, self.rows, self.keyed, self.inside, self.vip_fail = {"ledger": []}, {}, [], {}, []
        self.skip, self.keys = set(opts.get("skip_sections") or ()), opts.get("vpn_keys") or {}
        self.exists = {(k, model.key_of(k, o)) for lst, k in model.LISTS.items() for o in m.get(lst) or [] if o.get("exists")}
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port", "")).strip()}
        self.A, self.S = model.index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.zones = {z["name"]: z for z in m["zones"]}
        self.taken_if = {"any", "virtual-wan-link", "sdwan"}
        self.taken_a, self.taken_s, self.taken_p, self.taken_pol = {"all", "none"}, {n.lower() for n in PRE}, set(), set()
        self.taken_a6, self.aname6, self.famc = {"all", "none"}, {}, {}      # IPv6 objects: their own FortiGate namespace
        self.port_of, self.zone_of, self.in_zone = {}, {}, {}
        self.aname, self.sname, self.pname, self.vip_of = {}, {}, {}, {}
        self.cli, self.objs, self.vip_lines, self.vip_used, self.nat_failed = {}, {}, {}, set(), set()
        self.vip_ifaddr = set()                          # host addresses that are an interface VIP's public address
        self.sched_of, self.sched_taken = {}, {"always", "none", "default-darrp-optimize"}   # schedule -> written name
        self.vip_by_nat, self.vip_info, self.vipgrp, self.tunnels, self.omitted = {}, {}, {}, {}, set()

    def say(self, level, area, msg, lk=None, status="", action="", target=""):
        """A note; with lk = (kind, source name) and a status also that object's ledger row (reason = the note)."""
        self.notes.append({"level": level, "area": area, "msg": msg})
        if lk and status:
            self.add(lk, status, msg, action, target)

    def add(self, lk, status, reason="", action="", target="", line=None):
        """A ledger row for source object lk (F1); run() keeps the most serious row per object."""
        row = model.ledger(self.L, lk[0], lk[1], status, reason, action, target, line)
        self.rows.setdefault((lk[0], row["name"]), []).append(row)

    def fit(self, kind, name, taken, lk=None, pre=None):
        """FortiGate name for an emitted object (F3); a change goes to m["renames"] and the object's ledger rows."""
        src = str(name)
        n, why = _names.fit("fortigate", kind, re.sub(pre, "_", src) if pre else src, taken)
        if n != src and lk:
            whys = ([why.rsplit(": ", 1)[1]] if why else []) + (["forbidden characters"] if pre and re.search(pre, src) else [])
            model.rename(self.src, lk[0], src, n)
            self.add(lk, "changed", f"renamed {src} to {n}: {', '.join(dict.fromkeys(whys))}", target=n)
        return n

    def omit(self, sec, lk):
        """Why an object that could be written is left out (options, delta export), or ''."""
        if sec == "system interface" and "interfaces" in self.skip:
            return "not selected (interfaces unticked): the port must exist on the target as named"
        if sec in OBJ_SECS and "objects" in self.skip:
            return "not selected (objects unticked): it must exist on the target with this name"
        return "already on the target (delta export): not written" if lk in self.exists else ""

    def marks(self, lk, seen):
        """'# Error:' / '# Warning:' lines for one object's ledger rows, once per file (F12)."""
        if lk is None or lk in seen or lk in self.omitted:
            return []
        seen.add(lk)
        out = []
        for r in self.rows.get(lk, []):
            if r["status"] not in ("converted", "skipped"):
                warn = r["status"] in ("changed", "partial") or r["reason"] == "disabled in the source"
                out.append(f"# {'Warning' if warn else 'Error'}: " + re.sub(r"\s+", " ", r["reason"].replace("?", "")).strip())
        return list(dict.fromkeys(out))

    def block(self, sec, seen):
        body, out = self.cli.get(sec) or [], []
        if body and (sec == "system interface" and "interfaces" in self.skip or sec in OBJ_SECS and "objects" in self.skip):
            out.append(f"# Warning: config {sec} is left out (not selected in the options): what the script uses from it "
                       "must already exist on the target." + (" Only objects whose name changes are written."
                                                              if any(k is not None for k, _, _ in body) else ""))
        for k, lines, lk in body:
            out += self.marks(lk, seen)                  # also where an object that was not written would have been
            if k == "":                                  # a settings block (router bgp/ospf), not a table of entries
                out += [f"    {l}" for l in lines]
            elif k is not None:
                out += [f"    edit {k}"] + [f"        {l}" for l in lines] + ["    next"]
        if any(k is not None for k, _, _ in body):
            out = [f"config {sec}"] + out + ["end"]
        return "".join(l + "\n" for l in out)

    def run(self):
        self.interfaces()
        self.vpns()
        self.zones_()
        self.vips()
        self.cli["firewall policy"] = self.rules()
        self.routes()
        self.dynamic()
        self.carry()
        self.objects()
        renamed = []
        for sec, body in self.cli.items():               # left out by an option or the delta export, each with a row
            for j, (k, lines, lk) in enumerate(body):
                why = k is not None and self.omit(sec, lk)
                if why and sec in OBJ_SECS and lk and lk not in self.exists and k != _q(lk[1]):
                    renamed.append(f"{lk[1]} -> {k.strip(chr(34))}")
                    continue                             # a new name cannot be on the target yet: written anyway
                if why:
                    body[j] = (None, None, lk)
                    self.omitted.add(lk)                 # not written on purpose: no '# Error:' line in its place
                    if lk:
                        self.add(lk, "skipped", why)
        if renamed:
            self.say("warn", "objects", f"Objects are unticked, but {len(renamed)} get a new name on FortiGate, so the target "
                     f"cannot have them yet: they are written anyway ({', '.join(renamed[:20])}{' ...' if len(renamed) > 20 else ''}).")
        self.fill()
        stats = {STAT[k]: sum(1 for e in v if e[0] is not None) for k, v in self.cli.items()}
        stats = {k: v for k, v in stats.items() if v}
        stats["rules_disabled"] = sum(1 for k, l, _ in self.cli["firewall policy"] if k is not None and "set status disable" in l)
        host = re.sub(r"[^\w.-]", "_", self.src.get("hostname") or "") or self.src.get("vendor", "source")
        if not any(e[0] is not None for v in self.cli.values() for e in v):
            self.say("error", "output", "Nothing could be written: map at least one interface.")
        led = []
        for rs in self.rows.values():
            r = max(rs, key=lambda x: SEV.index(x["status"]))
            led.append(dict(r, target=r["target"] or next((x["target"] for x in rs if x["target"]), ""),
                            line=r["line"] if r["line"] is not None else next((x["line"] for x in rs if x["line"] is not None), None)))
        return {"files": self.files(host, stats), "notes": self.notes, "stats": stats, "ledger": led,
                "renames": self.src.get("renames") or {}, "vpn_keys": list(self.keyed)}

    def fill(self):
        """A row for every source object no step reported on (F1: nothing is dropped silently)."""
        for x, vs in self.vip_of.items():                # NAT public addresses are written as the VIPs
            lk = ("addr_group" if x in self.agroups else "address", x)
            if lk not in self.rows and any(v in self.vip_used for v in vs):
                self.add(lk, "changed", f"written as VIP {', '.join(vs)}", target=", ".join(vs))
        for lst, kind in model.LISTS.items():
            for o in self.src.get(lst) or []:
                lk, act = (kind, model.key_of(kind, o)), ""
                if lk in self.rows:
                    continue
                if lk in self.exists:
                    st, why = "skipped", "already on the target (delta export): not written"
                elif kind == "interface":
                    st, why = "skipped", ("tunnel interface of an IPsec tunnel that was not written" if o.get("kind") == "tunnel"
                                          else "left out in the port map")
                elif kind == "address" and o["name"] in self.inside:
                    st, why = "changed", f"carried inside VIP {self.inside[o['name']]} (no address object needed)"
                elif kind in ("address", "addr_group", "service", "svc_group", "zone"):
                    st, why = "skipped", "not used by any written rule (the FortiGate script carries only what written rules use)"
                elif kind == "nat" and not o.get("enabled", True):
                    st, why = "skipped", "disabled in the source: not written"
                else:
                    st, why, act = "manual", "not in the output; see the notes", "Create it on the target if needed."
                self.add(lk, st, why, act)

    def header(self, stats, err, warn):
        s, o = self.src, self.opts
        src = " ".join(str(x) for x in (s.get("hostname"), VENDOR.get(s.get("vendor"), s.get("vendor")), s.get("version")) if x)
        val = lambda v: "/".join(map(str, v)) or "none" if isinstance(v, list) else {True: "on", False: "off"}.get(v, v)
        opt = [f"{k}={val(o[k])}"
               for k in ("skip_sections", "keep_names", "policy_index_start", "iface_disabled", "nat_mode") if k in o]
        lines = [f"Ark {_version()} - FortiGate CLI script (FortiOS 7.x, one VDOM)", f"Source: {src or 'unknown'}"] + \
                ([f"Date: {o['date']}"] if o.get("date") else []) + (["Options: " + ", ".join(opt)] if opt else []) + \
                ["Contents: " + ", ".join(f"{k} {v}" for k, v in stats.items() if v),
                 f"{err} errors and {warn} warnings are marked in the files.",
                 "Search this file for lines starting with # Error: and # Warning: before loading."]
        return "".join(f"# {_txt(l, 1000)}\n" for l in lines) + "\n"

    def files(self, host, stats):
        """The combined script, one file per section in paste order and README-load-order.txt (F12)."""
        parts = [(n, "".join(self.block(s, seen) for s in secs), sum(1 for s in secs for e in self.cli.get(s) or [] if e[0] is not None))
                 for n, secs in PARTS for seen in [set()]]
        parts = [p for p in parts if p[1]]
        text, main = "".join(b for _, b, _ in parts), f"{host}-to-fortigate.txt"
        if not text:
            return [{"name": main, "content": "", "kind": "script"}]
        head = self.header(stats, len(re.findall(r"^# Error:", text, re.M)), len(re.findall(r"^# Warning:", text, re.M)))
        readme = [f"Ark {_version()} - FortiGate script for {host}".replace("Ark  ", "Ark "), "",
                  f"Paste {main} in one go, or the parts below one by one in this order (each part only after the one before",
                  "it loaded without errors):"] + [f"  {k}. {n}.txt ({c} entries)" for k, (n, _, c) in enumerate(parts, 1)] + [
                  "", "Before loading: search the files for lines starting with # Error: and # Warning:.",
                  "Paste from the console or from a port the script does not change.",
                  "After each part run: diagnose debug config-error-log read   (lists the lines the FortiGate refused)."]
        return [{"name": main, "content": head + text, "kind": "script"}] + \
            [{"name": f"{n}.txt", "content": head + f"# Part {n}: load the parts in the order of README-load-order.txt.\n\n" + b,
              "kind": "script"} for n, b, _ in parts] + \
            [{"name": "README-load-order.txt", "content": "\n".join(readme) + "\n", "kind": "script"}]

    # -- interfaces, zones ------------------------------------------------------------------------------
    def interfaces(self):
        out, owner = [], {}
        for i in self.m["interfaces"]:
            row = self.ifmap.get(i["name"])
            if not row:
                continue
            p, lk = str(row["port"]).strip(), ("interface", i["name"])
            if i["kind"] == "tunnel":                    # the engineer pointed it at an interface the target already has
                self.port_of[i["name"]] = p
                self.add(lk, "changed", f"uses the target's existing interface {p} (not created)", target=p)
                continue
            if p in owner:
                self.say("warn", "interface", f"{i['name']} and {owner[p]} both map to {p}: only {owner[p]}'s address is "
                         f"written and rules of both use {p}.", lk, "partial", target=p)
                self.port_of[i["name"]] = p
                continue
            lines = []
            kind = {"vlan": "VLAN", "loopback": "Loopback", "aggregate": "Aggregate"}.get(i["kind"], "")
            creates = i["kind"] in ("vlan", "loopback") or i["kind"] == "aggregate" and any(x in self.ifmap for x in i["members"])
            parent = str((self.ifmap.get(i["parent"]) or {}).get("port", "")).strip()
            if creates and (len(p) > 15 or i["kind"] == "vlan" and (not parent or i["vlan"] is None)):
                self.say("error", "interface", f"{kind} {i['name']} not written: " + (
                    f"the name {p} is longer than 15 characters" if len(p) > 15 else "its parent interface is not mapped"
                    if not parent else "it has no VLAN ID") + ". Rules and routes that use it are left out.",
                    lk, "manual", "Create it on the target by hand.")
                out.append((None, None, lk))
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
                         f"written onto {p} as one interface; its member ports are not recreated.", lk, "changed", target=p)
            if i["mode"] in ("dhcp", "pppoe"):
                lines.append(f"set mode {i['mode']}")
                if i["mode"] == "pppoe":
                    self.say("warn", "interface", f"{p}: PPPoE username and password must be entered on the target.", lk,
                             "partial", "Enter the PPPoE account on the target.", p)
            elif i["ip"]:
                try:
                    n = ipaddress.IPv4Interface(i["ip"])
                    lines += ["set mode static", f"set ip {n.ip} {n.netmask}"]
                except ValueError:
                    self.say("warn", "interface", f"{i['name']}: address '{i['ip']}' is not valid and was left out.", lk,
                             "partial", "Set the address on the target.", p)
            acc = list(dict.fromkeys(ACCESS[a.lower()] for a in i["access"] if a.lower() in ACCESS))
            drop = [a for a in i["access"] if a.lower() not in ACCESS]
            if drop:
                self.say("info", "interface", f"{p}: management access {', '.join(drop)} has no FortiGate equivalent.", lk,
                         "partial", target=p)
            if "telnet" in acc and self.m.get("vendor") != "fortigate":
                acc.remove("telnet")
                self.say("warn", "interface", f"{p}: telnet management access (cleartext) was not enabled; use SSH, or add "
                         "telnet to allowaccess by hand if it is really needed.", lk, "partial", target=p)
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
            down = self.opts.get("iface_disabled") and not re.match(r"mgmt|management", p, re.I)   # never lock out the admin port
            if not i["enabled"] or down:
                lines.append("set status down")
            if down and i["enabled"] and not self.omit("system interface", lk):
                self.add(lk, "changed", f"{p} is written switched off (set status down): option 'import interfaces switched "
                         "off'.", "Bring it up at cutover (set status up).", p)
            if i.get("ip6"):
                try:
                    lines += ["config ipv6", f"    set ip6-address {ipaddress.IPv6Interface(i['ip6'])}", "end"]
                except ValueError:
                    self.say("warn", "interface", f"{i['name']}: IPv6 address '{i['ip6']}' is not valid and was left out.", lk,
                             "partial", "Set the IPv6 address on the target.", p)
            owner[p] = i["name"]
            self.port_of[i["name"]] = p
            self.taken_if.add(p.lower())
            self.add(lk, "converted", target=p)
            if lines:
                out.append((_q(p), lines, lk))
        out.sort(key=lambda x: any(l.startswith("set vlanid") for l in x[1] or []))   # VLANs after their parents
        shown = [k.strip('"') for k, _, lk in out if k and not self.omit("system interface", lk)]
        if shown:
            self.say("warn", "interface", "The script changes interfaces " + ", ".join(shown) + ". Paste "
                     "it from the console or a port it does not change, and first take these ports out of the target's "
                     "built-in switch or zones.")
        self.cli["system interface"] = out

    def vpns(self):
        out1, out2 = [], []
        for v in self.m["vpns"]:
            why, lk = [], ("vpn", v["name"])
            port = self.port_of.get(v["interface"])
            if v["name"] in self.port_of:
                self.say("info", "vpn", f"IPsec tunnel {v['name']} not written: its tunnel interface is mapped to "
                         f"{self.port_of[v['name']]}, which must already exist on the target.", lk, "skipped")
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
            try:                                         # "pairs": the source's own selectors, else every combination
                pairs = list(dict.fromkeys((ipaddress.IPv4Network(a, strict=False), ipaddress.IPv4Network(b, strict=False))
                                           for a, b in (v.get("pairs") or [(a, b) for a in loc for b in rem])))
            except (ValueError, TypeError):
                why.append("its protected networks are not plain subnets")
            if why:
                bad = any("FortiGate form" in w or "pre-shared key" in w for w in why)
                self.say("warn", "vpn", f"IPsec tunnel {v['name']} (peer {v['peer'] or '?'}) not written: {'; '.join(why)}. "
                         "Create it on the target by hand, then map its tunnel interface.", lk,
                         "unsupported" if bad else "manual", "Create it on the target by hand.")
                out1.append((None, None, lk))
                continue
            t = self.fit("interface", v["name"], self.taken_if, lk, r"[^\w.\-]")     # a phase1-interface is an interface: 15
            key = self.keys.get(v["name"])
            if key and (not isinstance(key, str) or "?" in key or not re.fullmatch(r"[ -~]+", key)):
                self.say("warn", "vpn", f"IPsec tunnel {t}: the typed key " + ("contains '?', which the FortiOS console reads "
                         "as help" if isinstance(key, str) and "?" in key else "holds a line break, a control character or a "
                         "non-ASCII character, which a pasted script cannot carry") + ", so it was not written. Enter it on "
                         "the target by hand.")
                key = None
            dh = [f"set dhgrp {' '.join(dict.fromkeys(x.group() for x in dhs))}"] if dhs else []
            pfs = re.sub(r"\D", "", str(v.get("pfs") or ""))  # model "pfs": the phase-2 group, "" = none, absent = unknown
            dh2 = dh if "pfs" not in v else [f"set dhgrp {pfs}"] if pfs else ["set pfs disable"]
            if isinstance(v.get("life2"), int) and 120 <= v["life2"] <= 172800:
                dh2 = dh2 + [f"set keylifeseconds {v['life2']}"]
            out1.append((_q(t), [f"set interface {_q(port)}", f"set ike-version {v['ike']}", "set peertype any",
                                 "set net-device disable", "set proposal " + " ".join(dict.fromkeys(p1))] + dh +
                       [f"set remote-gw {v['peer']}", f"set psksecret {_q(key or secrets.token_urlsafe(24))}"] +
                       ([f"set comments {_q(_txt(v['comment'], 255))}"] if v["comment"] else []), lk))
            for k, (a, b) in enumerate(pairs, 1):
                out2.append((_q(t if len(pairs) == 1 else f"{t}-{k}"), [
                    f"set phase1name {_q(t)}", "set proposal " + " ".join(dict.fromkeys(p2))] + dh2 +
                    [f"set src-subnet {a.network_address} {a.netmask}", f"set dst-subnet {b.network_address} {b.netmask}"], lk))
                if b.prefixlen and not any(r["interface"] == v["name"] and r["dst"] == str(b) for r in self.m["routes"]):
                    self.m = dict(self.m, routes=self.m["routes"] + [dict(model.route(str(b), "", v["name"], 10, True, f"to {t}"),
                                                                          added=True)])
            self.port_of[v["name"]] = t
            self.tunnels[t] = v
            if any(i["name"] == v["name"] for i in self.m["interfaces"]):
                self.add(("interface", v["name"]), "converted", "created by its IPsec tunnel", target=t)
            if key:                                      # F13: the typed key goes into the output, never into notes
                self.keyed.append(v["name"])
                self.add(lk, "converted", target=t)
            else:
                self.say("warn", "vpn", f"IPsec tunnel {t} written with a RANDOM pre-shared key: set the real key "
                         f"(config vpn ipsec phase1-interface / edit {t} / set psksecret ...) and check proposals and PFS "
                         "against the peer.", lk, "partial", "Enter the real key on the target.", t)
        self.cli["vpn ipsec phase1-interface"], self.cli["vpn ipsec phase2-interface"] = out1, out2

    def zones_(self):
        out, used = [], {}
        for z in self.m["zones"]:
            mem, lk = [], ("zone", z["name"])
            for x in z["interfaces"]:
                p = self.port_of.get(x)
                if p and p in used:
                    self.say("warn", "zone", f"{p} is already in zone {used[p]}; it is not added to zone {z['name']}.", lk, "partial")
                elif p and p not in mem:
                    mem.append(p)
            if not mem:
                self.say("info", "zone", f"Zone {z['name']} not written: none of its interfaces is mapped.", lk, "skipped")
                continue
            zn = self.fit("zone", z["name"], self.taken_if, lk)
            if zn != z["name"]:
                self.say("info", "zone", f"Zone {z['name']} is written as {zn} (length, characters, or the name of a port).")
            self.zone_of[z["name"]] = zn
            for x in z["interfaces"]:
                if self.port_of.get(x) in mem:
                    self.in_zone[x] = zn
            used.update({p: zn for p in mem})
            out.append((_q(zn), ["set interface " + " ".join(map(_q, mem))] +
                        (["set intrazone allow"] if z.get("intrazone") == "allow" else []), lk))
            self.add(lk, "converted", target=zn)
            if z.get("sdwan"):
                self.say("info", "zone", f"SD-WAN zone {z['name']} written as a plain zone {zn} of {', '.join(mem)}; SD-WAN "
                         "rules and health checks are not converted.", lk, "changed", target=zn)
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
        if a["type"] == "any" or a["type"] == "subnet" and a.get("value") == "0.0.0.0/0":
            r = ["all"]
            self.add(("address", x), "converted", target="all")
        elif a["type"] == "group":
            mem, drop, lk = [], [], ("addr_group", x)
            for y in self.agroups[x]["members"]:
                if self.fam(y) == {6}:                   # IPv6 members go into the addrgrp6 of the same name (aref6)
                    continue
                t = self.aref(y)
                (mem if t else drop).append(t[0] if t else y)
            if "all" in mem:
                mem = ["all"]
            if drop:
                self.say("warn", "address", f"Address group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less; for deny rules that means more traffic is allowed).", lk, "partial",
                         "Create the missing members on the target and add them to the group.")
            r = None
            if mem == ["all"]:
                r = ["all"]
                self.add(lk, "changed", "it holds all addresses: rules use all instead", target="all")
            elif mem:
                n = self.fit("addr_group", x, self.taken_a, lk)
                self.objs.setdefault("firewall addrgrp", []).append((n, x, [f"set member {' '.join(map(_q, mem))}"] +
                                                                    self.comment(self.agroups[x]["comment"])))
                self.add(lk, "converted", target=n)
                r = [n]
            else:
                self.say("warn", "address", f"Address group {x} not written: none of its members can be written on FortiGate.",
                         lk, "unsupported", "Create it on the target by hand.")
                self.objs.setdefault("firewall addrgrp", []).append((None, x, None))
        else:
            lines, lk = self.addr_lines(a), ("address", x)
            r = None
            if lines:
                n = self.fit("address", x, self.taken_a, lk)
                self.objs.setdefault("firewall address", []).append((n, x, lines + self.comment(a.get("comment"))))
                self.add(lk, "converted", target=n)
                r = [n]
            else:
                self.say("warn", "address", f"Address {x} ({a['type']} '{a.get('value', '')}') cannot be written on FortiGate.",
                         lk, "unsupported", "Create it on the target by hand, or change the rules that use it.")
                self.objs.setdefault("firewall address", []).append((None, x, None))
        self.aname[x] = r
        return r

    def fam(self, x):
        """IP families of a model address/group name: {4}, {6}, {0} (fqdn/geo/any: both), mixed for groups; set() unknown."""
        if x not in self.famc:
            leaves = model.flatten(x, self.agroups) if x in self.agroups else [x]
            self.famc[x] = {0 if y == ANY else model.family(self.A[y]) or (0 if self.A[y]["type"] in ("fqdn", "geo", "any")
                            else 4) for y in leaves if y == ANY or y in self.A and self.A[y]["type"] != "group"}
        return self.famc[x]

    def aref6(self, x):
        """Target names (address6/addrgrp6, FortiGate's IPv6 namespace) for the IPv6 side of a model name, or None."""
        if x == ANY:
            return ["all"]
        if x in self.aname6:
            return self.aname6[x]
        self.aname6[x] = None
        a = self.A.get(x)
        if a is None:
            return None
        lk = ("addr_group" if a["type"] == "group" else "address", x)
        if a["type"] == "group":
            mem, drop = [], []
            for y in self.agroups[x]["members"]:
                if 6 in self.fam(y):
                    t = self.aref6(y)
                    (mem if t else drop).append(t[0] if t else y)
            mem = ["all"] if "all" in mem else mem
            if drop:
                self.say("warn", "address", f"Address group {x}: IPv6 members {', '.join(drop)} could not be written and were "
                         "left out (rules using it match less; for deny rules that means more traffic is allowed).", lk,
                         "partial", "Create the missing members on the target and add them to the group.")
            lines = [f"set member {' '.join(map(_q, mem))}"] + self.comment(self.agroups[x]["comment"]) if mem != ["all"] else "all"
            sec = "firewall addrgrp6"
        else:
            lines = "all" if a["type"] == "any" else self.addr6_lines(a)
            lines = lines + self.comment(a.get("comment")) if isinstance(lines, list) else lines
            sec = "firewall address6"
        r = None
        if lines == "all":
            r = ["all"]
            self.add(lk, "converted", target="all")
        elif lines and (a["type"] != "group" or mem):
            r = [self.fit(lk[0], x, self.taken_a6, lk)]
            self.objs.setdefault(sec, []).append((r[0], x, lines))
            self.add(lk, "converted", target=r[0])
        else:
            self.say("warn", "address", f"{'Address group' if a['type'] == 'group' else 'Address'} {x} ('{a.get('value', '')}') "
                     "cannot be written as a FortiGate IPv6 object.", lk, "unsupported",
                     "Create it on the target by hand, or change the rules that use it.")
            self.objs.setdefault(sec, []).append((None, x, None))
        self.aname6[x] = r
        return r

    def addr6_lines(self, a):
        t, v = a["type"], a.get("value", "")
        if t in ("host", "subnet", "range") and model.family(v) == 6:
            try:
                if t == "range":
                    lo, hi = (ipaddress.IPv6Address(y.strip()) for y in v.split("-"))
                    return ["set type iprange", f"set start-ip {lo}", f"set end-ip {hi}"] if lo <= hi else None
                n = ipaddress.IPv6Network(v if "/" in v else v + "/128", strict=False)
                return "all" if n.prefixlen == 0 else [f"set ip6 {n}"]
            except ValueError:
                return None
        if t == "fqdn" and v and re.fullmatch(r"[\w.-]+", v):       # address6 has no wildcard-fqdn type
            return ["set type fqdn", f"set fqdn {_q(v)}"]
        if t == "geo" and re.fullmatch(r"[A-Za-z]{2}", v):
            return ["set type geography", f"set country {_q(v.upper())}"]
        return None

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
        lk = ("svc_group" if s["proto"] == "group" else "service", x)
        if x in PRE_SIG and _sig(x, self.S, self.sgroups) == PRE_SIG[x]:
            r = [x]                                      # the target's own built-in, same definition
            self.add(lk, "converted", target=x)
            for y in model.flatten(x, self.sgroups) if s["proto"] == "group" else []:
                self.add(("service", y), "changed", f"covered by the FortiGate built-in {x}", target=x)
        elif s["proto"] == "group":
            mem, drop = [], []
            for y in self.sgroups[x]["members"]:
                t = self.sref(y)
                (mem if t else drop).append(t[0] if t else y)
            if "ALL" in mem:
                mem = ["ALL"]
            if drop:
                self.say("warn", "service", f"Service group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less; for deny rules that means more traffic is allowed).", lk, "partial",
                         "Create the missing members on the target and add them to the group.")
            r = None
            if mem == ["ALL"]:
                r = ["ALL"]
                self.add(lk, "changed", "it holds all services: rules use ALL instead", target="ALL")
            elif mem:
                n = self.svc_name(x, lk)
                self.objs.setdefault("firewall service group", []).append(
                    (n, x, [f"set member {' '.join(map(_q, mem))}"] + self.comment(self.sgroups[x]["comment"])))
                self.add(lk, "converted", target=n)
                r = [n]
            else:
                self.say("warn", "service", f"Service group {x} not written: none of its members can be written on FortiGate.",
                         lk, "unsupported", "Create it on the target by hand.")
                self.objs.setdefault("firewall service group", []).append((None, x, None))
        elif s["proto"] == "any":
            r = ["ALL"]
            self.add(lk, "converted", target="ALL")
        else:
            lines = self.svc_lines(s)
            r = None
            if lines:
                n = self.svc_name(x, lk)
                self.objs.setdefault("firewall service custom", []).append((n, x, lines + self.comment(s.get("comment"))))
                self.add(lk, "converted", target=n)
                r = [n]
            else:
                self.say("warn", "service", f"Service {x} ({s['proto']}) cannot be written on FortiGate.", lk, "unsupported",
                         "Create it on the target by hand, or change the rules that use it.")
                self.objs.setdefault("firewall service custom", []).append((None, x, None))
        self.sname[x] = r
        return r

    def svc_name(self, x, lk):
        n = self.fit(lk[0], x, self.taken_s, lk)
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
        r, lk = None, ("address", x) if x in self.A else None
        if sp:
            typ = (self.A.get(x) or {}).get("pool") or "overload"
            if typ not in ("overload", "one-to-one"):
                self.say("warn", "nat", f"IP pool {x}: type {typ} is written as overload.", lk, "partial")
                typ = "overload"
            r = self.fit("ippool", x if lk else f"pool-{v}", self.taken_p, lk)
            self.objs.setdefault("firewall ippool", []).append(
                (r, x, [f"set type {typ}", f"set startip {sp[0]}", f"set endip {sp[1]}"]))
            if lk:
                self.add(lk, "changed", f"written as IP pool {r}", target=r)
        self.pname[x] = r
        return r

    def vips(self):
        for n in self.m["nat"]:
            if n["kind"] not in ("dnat", "static"):
                continue
            tag, lk = f"NAT {n['name']}", ("nat", n["name"])
            if not n.get("enabled", True):
                self.say("info", "nat", f"{tag} is disabled and was not written.", lk, "skipped")
                continue
            why = ""
            et, ev = self.value(n["orig_dst"])
            if n["orig_dst"] == "interface":             # ASA 'static interface service ...': the in_if's own address
                ip = next((i["ip"].split("/")[0] for i in self.m["interfaces"] if i["name"] == n["in_if"] and i["ip"]), "")
                et, ev = ("host", ip) if ip else (et, ev)
            mt, mv = self.value(n["trans_dst"])
            ext, mapped = _span(ev) if et in ("host", "subnet", "range") else None, _span(mv) if mt in ("host", "subnet", "range") else None
            ports = n["kind"] == "dnat" and bool(n.get("proto") or n.get("orig_port"))
            ei = "any" if n["in_if"] in (ANY, "") else self.port_of.get(n["in_if"])
            if n["in_if"] in self.zones:
                ei = "any"
                self.say("info", "nat", f"{tag}: listens on zone {n['in_if']}; a FortiGate VIP takes one interface, so it uses 'any'.",
                         lk, "changed")
            if not ext or not mapped:
                why = "its public or real address is not an IP, subnet or range"
            elif int(ext[1]) - int(ext[0]) != int(mapped[1]) - int(mapped[0]) and not ports:
                why = "the public and real ranges differ in size"
            elif not ei:
                why = f"its interface {n['in_if']} is not mapped"
            elif ext == mapped and not ports:
                self.say("info", "nat", f"{tag} translates an address to itself and needs nothing on FortiGate.", lk, "skipped")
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
                self.say("warn", "nat", f"{tag} not written: {why}. Rules that use its public address are written without it "
                         "(disabled) or left out.", lk, "manual" if "not mapped" in why else "unsupported",
                         "Create it on the target by hand.")
                self.vip_fail.append((None, None, lk))
                if n["orig_dst"] not in (ANY, "interface", ""):   # only a real public address loses its meaning
                    self.nat_failed.add(n["orig_dst"])
                continue
            for pr in protos:
                lines = [f"set extip {_pstr(ext)}", f"set mappedip {_q(_pstr(mapped))}", f"set extintf {_q(ei)}"] + src
                if pr:
                    lines += ["set portforward enable", f"set protocol {pr}", f"set extport {_pstr(op)}", f"set mappedport {_pstr(tp)}"]
                if n["kind"] == "static":                # 1:1 both ways: the server's own connections leave with the public IP
                    lines.append("set nat-source-vip enable")
                vn = self.fit("vip", n["name"] + (f"-{pr}" if len(protos) > 1 else ""), self.taken_a,
                              lk if len(protos) == 1 else None)
                self.vip_lines[vn] = (lines + self.comment(n["comment"]), n["name"])
                self.vip_info[vn] = {"ei": ei, "pf": (pr, op, tp) if pr else None, "mapped": mapped}
                if n["orig_dst"] != "interface":
                    self.vip_of.setdefault(n["orig_dst"], []).append(vn)
                else:                                    # rules name that address by a host object: it means this VIP
                    for a in self.m["addresses"]:
                        if a["type"] == "host" and str(a["value"]).strip() == ev and vn not in self.vip_of.get(a["name"], []):
                            self.vip_of.setdefault(a["name"], []).append(vn)
                            self.vip_ifaddr.add(a["name"])
                self.vip_by_nat.setdefault(n["name"], []).append(vn)
            if len(protos) > 1:
                vs = self.vip_by_nat[n["name"]]
                self.add(lk, "changed", f"written as {len(vs)} VIPs ({', '.join(vs)}): a FortiGate port forward takes one "
                         "protocol", target=", ".join(vs))
            for y in (n["trans_dst"], n["orig_src"]):    # carried inside the VIP (mappedip, src-filter)
                if self.A.get(y, {}).get("type") not in (None, "group"):
                    self.inside.setdefault(y, self.vip_by_nat[n["name"]][0])

    def dst_ref(self, x, r):
        """Target names for a rule destination: VIPs for a NAT public address, plain addresses otherwise. VIPs count as
        used only once the rule is written (rules())."""
        if x in self.nat_failed:
            return None
        if x in self.vip_ifaddr:                         # the box's own address: only its port forwards, never itself
            return list(self.vip_of[x])
        if x in self.vip_of:
            vs = list(self.vip_of[x])
            pf = [(self.vip_info.get(v) or {}).get("pf") for v in vs]
            if not all(pf):                              # a 1:1 VIP takes every port
                return vs
            # a FortiGate source policy names the mapped (server) port and matches only what its VIP translates; x is
            # then the reader's stand-in for the VIP, not an address of the source, so it is never written as one
            fgt = self.m.get("vendor") == "fortigate"
            vs = [v for v, f in zip(vs, pf) if self.covers(r["services"], f[0], f[2] if fgt else f[1])]
            if not fgt and not self.within(r["services"], pf):
                vs += self.aref(x) or []                 # traffic to the public address on ports no port forward takes
            return vs or None
        a = self.A.get(x)
        leaves = model.flatten(x, self.agroups) if a and a["type"] == "group" else []
        # shortcut: port forwards reached through a group get no plain-address copy; add one if groups of them appear
        if leaves and all(y in self.vip_of for y in leaves):
            vs = list(dict.fromkeys(v for y in leaves for v in self.vip_of[y]))
            eis = {(self.vip_info.get(v) or {}).get("ei") for v in vs}
            if len(eis) == 1 and None not in eis:        # a vipgrp's interface must match its members' extintf
                n = self.fit("addr_group", x, self.taken_a, ("addr_group", x))
                self.add(("addr_group", x), "changed", f"written as VIP group {n} (its members are NAT public addresses)", target=n)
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
            lk = ("rule", str(r.get("id")))
            self.pre = []                                # policies that must sit right above this one (NAT split)
            try:
                lines = self.rule(r, sn, hits, acc)
            except Exception as e:                       # one odd rule must not stop the whole script
                lines, self.pre = None, []
                self.say("error", "rule", f"Rule {r.get('id')} not written: it could not be converted ({type(e).__name__}).",
                         lk, "unsupported", "Create it on the target by hand.")
            out += [("0", x, lk) for x in self.pre]
            out.append(("0" if lines else None, lines, lk))   # not written: its '# Error:' line stands in its place
        for n in sn:
            lk = ("nat", n["name"])
            if hits[n["name"]]:
                self.add(lk, "changed", "written as policy NAT (set nat enable) on the policies that carry its traffic"
                         if n["kind"] == "snat" else "written as policies without NAT")
            elif n["kind"] == "snat":
                self.say("warn", "nat", f"Source NAT {n['name']} ({n['orig_src']} out of {n['out_if']} as {n['trans_src']}) "
                         "was not applied: no written rule carries exactly that traffic. Add 'set nat enable' to the right policies.",
                         lk, "manual", "Add 'set nat enable' to the right policies.")
            else:
                self.add(lk, "skipped", "no written rule carries its traffic")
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
        if unused and self.opts.get("nat_mode") == "linked":
            out += self.linked(unused)
            unused = []
        gone = list(dict.fromkeys(self.vip_lines[v][1] for v in unused))
        if unused:
            msg = (f"VIPs {', '.join(unused)} not written: no written rule allows traffic to them, so these port forwards / "
                   "static NATs are not on the target. If the source let this traffic in, add a policy with the VIP as "
                   "destination (a VIP without a policy would only answer ARP for its address).")
            self.say("warn", "nat", msg)
            for x in gone:                               # each NAT its own reason (and '# Error:' line)
                vs = [v for v in self.vip_by_nat[x] if v in unused]
                self.add(("nat", x), "manual", f"VIP {', '.join(vs)} not written: no written rule allows traffic to it. If the "
                         "source let this traffic in, add a policy with the VIP as destination.",
                         "Add a policy with the VIP as destination if the source allowed this traffic.")
        vips = [(_q(v), self.vip_lines[v][0], ("nat", self.vip_lines[v][1])) for v in self.vip_lines if v in self.vip_used]
        for x in dict.fromkeys(lk[1] for _, _, lk in vips):
            self.add(("nat", x), "converted", target=", ".join(v for v in self.vip_by_nat[x] if v in self.vip_used))
        self.cli["firewall vip"] = vips + self.vip_fail + [(None, None, ("nat", x)) for x in gone]
        self.tunnel_check(out)
        try:
            start = int(self.opts.get("policy_index_start") or 1)
        except (TypeError, ValueError):
            start = 1
        n = sum(1 for e in out if e[0] is not None)
        if start > 1 and start + n - 1 > MAX_POLICY_ID:
            self.say("error", "rule", f"First policy id {start} leaves no room for {n} policies (FortiOS ids end at "
                     f"{MAX_POLICY_ID}); they are written with 'edit 0' instead.")
            start = 1
        if start > 1:                                    # 1 (default): 'edit 0', FortiOS takes the next free ids
            ids = iter(range(start, start + len(out)))
            out = [(str(next(ids)) if k is not None else None, l, lk) for k, l, lk in out]
            n = sum(1 for e in out if e[0] is not None)
            if n:
                self.say("warn", "rule", f"Policies are written with ids {start} to {start + n - 1} (first policy id option). "
                         "A policy that already has one of these ids on the target is changed, not replaced: check "
                         "'show firewall policy' first.")
        return out

    def linked(self, vips):
        """nat_mode linked: a VIP no written rule uses is written with a DISABLED policy to it, so it is not lost (F11)."""
        out = []
        for v in vips:
            info, nat = self.vip_info[v], self.vip_lines[v][1]

            def holds(i):
                try:
                    return info["mapped"][0] in ipaddress.IPv4Interface(i["ip"]).network
                except ValueError:
                    return False
            hit = next((i["name"] for i in self.m["interfaces"] if i["name"] in self.port_of and i["ip"] and holds(i)), None)
            di = (self.in_zone.get(hit) or self.tif(hit)) if hit else None
            nm = _names.fit("fortigate", "rule", f"{nat[:30]}_nat", self.taken_pol)[0]
            self.vip_used.add(v)
            self.say("warn", "nat", f"VIP {v} is used by no written rule; with NAT strategy 'linked' it is written with the "
                     f"DISABLED policy {nm} (any source, all services, to {di or 'any interface'}). Narrow it, then enable it.",
                     ("nat", nat), "disabled", f"Narrow policy {nm}, then enable it.", v)
            out.append(("0", [f"set name {_q(nm)}", f"set srcintf {_q(info['ei'])}", f"set dstintf {_q(di or 'any')}",
                              "set action accept", 'set srcaddr "all"', f"set dstaddr {_q(v)}", 'set schedule "always"',
                              'set service "ALL"', "set status disable",
                              f"set comments {_q(f'Ark: linked NAT policy for VIP {v}; narrow it, then enable it')}"], ("nat", nat)))
        return out

    def rule(self, r, sn, hits, acc):
        """One policy's lines, or None (with a note) when it cannot be written."""
        tag = f"Rule {r['id']}" + (f" ({r['name']})" if r["name"] else "")
        deny = r["action"] != "accept"
        lvl, lose = ("error", " It was a deny rule: traffic it blocked may now be allowed by a later rule.") if deny else ("warn", "")
        lk = ("rule", str(r["id"]))
        if not (r["src"] and r["dst"] and r["services"] and r["src_if"] and r["dst_if"]):
            self.say(lvl, "rule", f"{tag} not written: its source, destination, service or interface list is empty.{lose}",
                     lk, "unsupported", "Create it on the target by hand.")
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
        local = [x for x in gone if x.upper() == "LOCAL" and not (self.zones.get(x) or {}).get("interfaces")]
        if local and self.m.get("vendor") == "sophos":     # Sophos zone LOCAL: traffic to the firewall itself
            self.say(lvl, "rule", f"{tag} not written: it is traffic to the firewall itself (Sophos zone LOCAL), which "
                     "FortiGate policies do not filter. Set allowaccess on the interface, or add a local-in policy.",
                     lk, "manual", "Set allowaccess or a local-in policy on the target.")
            return None
        nz = [x for x in r["src_if"] + r["dst_if"] if self.tif(x) is None]
        zm = [x for x in nz if x in self.in_zone]
        why = ("" if len(zm) == len(nz) else "not mapped, or ") + "FortiOS refuses a zone member in a policy" if zm else \
            "not mapped"
        if not si or not di:
            self.say(lvl, "rule", f"{tag} not written: interfaces {', '.join(gone)} cannot be used on the target ({why}).{lose}",
                     lk, "manual", "Use the zone in the rule, or take the port out of the zone (map the rest), or create "
                     "it on the target by hand." if zm else "Map its interfaces, or create it on the target by hand.")
            return None
        if gone:
            self.say("info", "rule", f"{tag}: interfaces {', '.join(gone)} cannot be used on the target ({why}) and were left out of it.",
                     lk, "partial")
        fail, off = [], []                               # off: why it is written disabled (F5), for its comment

        def resolve(lst, f):
            res = []
            for x in lst:
                t = f(x)
                if t is None:
                    fail.append(x)
                else:
                    res += [y for y in t if y not in res]
            return res
        # one FortiOS 7.x policy carries both families (srcaddr/dstaddr + srcaddr6/dstaddr6). 'any', FQDN and geo
        # addresses count for IPv6 only in a rule that names IPv6 addresses (ASA 'any' is both; a FortiGate 'all' is IPv4)
        rf = r.get("family")                             # the source rule matches only this IP family
        has6 = rf != 4 and (rf == 6 or any(6 in self.fam(x) for x in r["src"] + r["dst"]))
        in4 = lambda x: rf != 6 and (x == ANY or self.fam(x) != {6})
        in6 = lambda x: has6 and (x == ANY or 6 in self.fam(x) or self.fam(x) == {0} and x not in self.agroups)
        s4, d4, s6, d6 = ([x for x in r[k] if f(x)] for f in (in4, in6) for k in ("src", "dst"))
        p4, p6 = bool(s4 and d4), bool(s6 and d6)
        if not p4 and not p6:
            self.say("info", "rule", f"{tag} not written: its sources and destinations are of different IP families (IPv4 "
                     "on one side, IPv6 on the other), so it matches no traffic.", lk, "skipped")
            return None
        src, dst = (resolve(s4, self.aref), resolve(d4, lambda x: self.dst_ref(x, r))) if p4 else ([], [])
        src6, dst6 = (resolve(s6, self.aref6), resolve(d6, self.aref6)) if p6 else ([], [])
        svc = resolve(r["services"], self.sref)
        p4, p6 = p4 and bool(src and dst), p6 and bool(src6 and dst6)
        if fail and not ((p4 or p6) and svc):            # nothing left to match: even a disabled copy cannot be written
            self.say(lvl, "rule", f"{tag} not written: {', '.join(fail)} could not be written on FortiGate.{lose}",
                     lk, "unsupported", "Create those objects on the target, then the rule.")
            return None
        if fail:
            off.append(f"{', '.join(fail)} not on FortiGate")
            self.say(lvl, "rule", f"{tag} written DISABLED: {', '.join(fail)} could not be written on FortiGate and were left "
                     f"out of it. Create them, add them to the policy and enable it.{lose}", lk, "disabled", "Fix, then enable it.")
        src, dst, svc = (["all"] if "all" in src else src), (["all"] if "all" in dst else dst), (["ALL"] if "ALL" in svc else svc)
        src6, dst6 = (["all"] if "all" in src6 else src6), (["all"] if "all" in dst6 else dst6)
        add = [v for v in self.real_vips(r) if v not in dst] if p4 and self.m.get("vendor") != "fortigate" and "all" not in dst else []
        if add and self.m.get("vendor") == "asa":        # ASA 8.3+ rules name the real (post-NAT) address
            dst += add
            acc["real_vip"].append(r["id"])
            self.add(lk, "changed", f"VIPs {', '.join(add)} added as destinations so the NAT applies")
        elif add:                                        # PAN-OS, Sophos...: rules match the public address; flag, never widen
            self.say("warn", "nat", f"{tag}: its destination is the real server of VIPs {', '.join(add)}. The source rule "
                     "matches the public (pre-NAT) address, so it does not pass that NAT's traffic, and neither does this "
                     f"policy. If it should, add {', '.join(add)} to its dstaddr.")
        vips = [v for x in dst for v in self.vipgrp.get(x, [x]) if v in self.vip_lines]
        self.vip_used.update(vips + [x for x in dst if x in self.vipgrp])
        for v in vips if r["action"] == "accept" else []:
            pf = self.vip_info[v]["pf"]
            if pf and pf[1] != pf[2] and self.covers(r["services"], pf[0], pf[1]) and not self.covers(r["services"], pf[0], pf[2]):
                self.say("warn", "nat", f"{tag}: VIP {v} forwards {pf[0]} port {_pstr(pf[1])} to {_pstr(pf[2])}. FortiGate "
                         f"policies match the real port {_pstr(pf[2])}, which this rule's services do not include, so the port "
                         f"forward is blocked. Add a service for {pf[0]}/{_pstr(pf[2])} to the policy.", lk, "partial")
        for y in dict.fromkeys(z for x in r["dst"] if x != ANY for z in model.flatten(x, self.agroups)):
            t, v = self.value(y)
            if t == "host" and v in self.if_ips and y not in self.vip_of:
                self.say("warn", "rule", f"{tag}: destination {y} ({v}) is the address of interface {self.if_ips[v]}, i.e. "
                         "the firewall itself. FortiGate policies do not filter traffic to the unit: use 'set allowaccess' "
                         "on the interface or a local-in policy for it.", lk, "partial")
                break
        extra = []
        sch, sname = r.get("schedule") or "", "always"
        if sch and sch != "always" and self.schedule(sch):
            sname = self.schedule(sch)
        elif sch and sch != "always":
            off.append(f"schedule {sch} not recreated")
            self.say(lvl, "rule", f"{tag} written DISABLED: its schedule '{sch}' is not recreated. Create the schedule, "
                     f"add 'set schedule' and enable it.{lose}", lk, "disabled", "Fix, then enable it.")
        if r["users"]:
            off.append("users/groups not migrated")
            self.say(lvl, "rule", f"{tag} written DISABLED: it is limited to users/groups {', '.join(r['users'])}, which "
                     f"are not migrated. Create them, add 'set groups' and enable it.{lose}", lk, "disabled", "Fix, then enable it.")
        nat, pool, split = r["nat"], r["pool"], None
        if not nat and r["action"] == "accept" and sn and p4:
            nat, pool, split = self.match_snat(r, tag, sn, hits, si, di)
        if nat and not p4 and not (r["nat"] and self.m.get("vendor") == "fortigate"):
            nat, pool = False, ""
            self.say("warn", "nat", f"{tag}: its source NAT is not written for IPv6 traffic (NAT66 is carried as a note "
                     "only); the policy is written without NAT.", lk, "partial", "Add IPv6 NAT on the target if it is needed.")
        # FortiOS 'set nat enable' also NATs the IPv6 part; only a FortiGate source policy meant that (NAT66)
        v6own = p4 and p6 and nat and not (r["nat"] and self.m.get("vendor") == "fortigate")
        if nat:
            extra.append("set nat enable")
            if pool:
                pn = self.pool(pool)
                if pn:
                    extra += ["set ippool enable", f"set poolname {_q(pn)}"]
                else:
                    off.append(f"NAT pool {pool} not written")
                    self.say("warn", "rule", f"{tag} written DISABLED: its NAT pool {pool} could not be written.", lk,
                             "disabled", "Fix, then enable it.")
        if r["profiles"]:
            acc["prof"].append(r["id"])
            self.add(lk, "partial", "security profiles not carried: " + ", ".join(map(str, r["profiles"].values())),
                     "Add the profiles on the target.")
        if r.get("guessed"):
            acc["guessed"].append(r["id"])
            self.add(lk, "changed", "an interface was derived from routes; check it")
        if r.get("disabled_why"):                         # the reader switched it off: say why (comment, row, mark)
            off.append(r["disabled_why"])
            self.add(lk, "disabled", f"{tag} written DISABLED: {r['disabled_why']}.{lose}", "Fix, then enable it.")
        elif not r["enabled"]:
            self.add(lk, "disabled", "disabled in the source")
        on = r["enabled"] and not off
        self.written.append(r)
        nm = self.rule_name(r, lk)
        self.add(lk, "converted", target=nm, line=r.get("line"))
        a4 = [f"set srcaddr {' '.join(map(_q, src))}", f"set dstaddr {' '.join(map(_q, dst))}"] if p4 else []
        a6 = [f"set srcaddr6 {' '.join(map(_q, src6))}", f"set dstaddr6 {' '.join(map(_q, dst6))}"] if p6 else []
        neg = lambda f, on: [f"set {k}{f}-negate enable" for k in ("srcaddr", "dstaddr") if r.get(k[:3] + "_negate")] if on else []
        body = lambda a, n: [f"set action {'accept' if r['action'] == 'accept' else 'deny'}"] + a + [
            f"set schedule {_q(sname)}", f"set service {' '.join(map(_q, svc))}"] + n + (
            ["set send-deny-packet enable"] if r["action"] == "reject" else []) + (["set logtraffic all"] if r["log"] else [])
        lines = body(a4 + (a6 if not v6own else []), neg("", p4) + neg("6", p6 and not v6own))
        state, cm = ([] if on else ["set status disable"]), self.rule_comment(r, off)
        if v6own:                                        # the IPv6 part in its own policy, without NAT
            nm6 = _names.fit("fortigate", "rule", f"{nm[:32]}_v6", self.taken_pol)[0]
            self.pre.append([f"set name {_q(nm6)}", f"set srcintf {' '.join(map(_q, si))}", f"set dstintf {' '.join(map(_q, di))}"]
                            + body(a6, neg("6", True)) + state +
                            [f"set comments {_q(_txt('Ark: IPv6 part, without NAT | ' + cm, 255))}"])
            self.add(lk, "changed", f"split per IP family: policy {nm6} carries the IPv6 part without NAT (IPv6 NAT is a note "
                     f"only); {nm} carries the IPv4 part with NAT", target=f"{nm6}, {nm}")
        if split:                                        # the NAT's part of the rule, with NAT, right above it
            n, ci, co, pl = split
            nm2 = _names.fit("fortigate", "rule", f"{nm[:28]}_nat", self.taken_pol)[0]
            self.pre.append([f"set name {_q(nm2)}", f"set srcintf {' '.join(map(_q, ci))}",
                             f"set dstintf {' '.join(map(_q, co))}"] + lines + extra + ["set nat enable"] + pl + state +
                            [f"set comments {_q(_txt(f'Ark: source NAT {n} part of rule ' + str(r['id']) + ' | ' + cm, 255))}"])
            self.add(lk, "changed", f"split for source NAT {n}: policy {nm2} (with NAT) carries the traffic from "
                     f"{' '.join(ci)} to {' '.join(co)}; {nm} carries the rest without NAT", target=f"{nm2}, {nm}")
        return [f"set name {_q(nm)}", f"set srcintf {' '.join(map(_q, si))}", f"set dstintf {' '.join(map(_q, di))}"] + \
            lines + extra + state + [f"set comments {_q(cm)}"]

    def schedule(self, name):
        """A source schedule the model defines as a simple weekly window (model "schedules", ASA periodic time-range)
        -> its recurring schedule's FortiGate name (written once), else None (the rule is then written disabled)."""
        sd = (self.m.get("schedules") or {}).get(name)
        ok = isinstance(sd, dict) and sd.get("kind") == "recurring" and sd.get("days")
        if not ok or not all(re.fullmatch(r"\d\d:\d\d", str(sd.get(k) or "")) for k in ("start", "stop")):
            return None
        sec = self.cli.setdefault("firewall schedule recurring", [])
        if name not in self.sched_of:
            n = _names.fit("fortigate", "schedule", name, self.sched_taken)[0]
            self.sched_of[name] = n
            sec.append((_q(n), [f"set day {' '.join(sd['days'])}", f"set start {sd['start']}", f"set end {sd['stop']}"],
                        ("schedule", name)))
            self.add(("schedule", name), "converted" if n == name else "changed", "" if n == name else f"renamed to {n}",
                     target=n)
        return self.sched_of[name]

    def rule_name(self, r, lk):
        """'<name>_id<id>' (F5), or the source name with keep_names; truncation keeps the suffix (F3). The plan's '_#<id>'
        cannot be used: FortiOS refuses '#' in names (names.BAD)."""
        lim, base = _names.limit("fortigate", "rule"), r["name"] or ""
        suf = "" if self.opts.get("keep_names") else f"_id{r['id']}"
        want = base or ("rule" if suf else f"rule-{r['id']}")
        n = _names.fit("fortigate", "rule", want[:max(1, lim - len(suf))] + suf, self.taken_pol)[0]
        if n != want + suf:
            model.rename(self.src, "rule", want, n)
            self.add(lk, "changed", f"renamed {want + suf} to {n}: " + (f"too long ({len(want + suf)} > {lim})"
                     if len(want + suf) > lim else "forbidden characters or a name clash"), target=n)
        return n

    def rule_comment(self, r, off):
        """'Ark: <why disabled> | Ark from <host> <vendor> rule <id>[ line n]: <source comment>' in 255 characters; the
        source comment is cut first, then the reason, never the id (F5)."""
        who = " ".join(str(x) for x in (self.src.get("hostname"), VENDOR.get(self.src.get("vendor"), self.src.get("vendor"))) if x)
        head = _txt(f"Ark from {who} rule {r['id']}" + (f" line {r['line']}" if r.get("line") else ""), 255)
        why = _txt("Ark: " + "; ".join(off), max(0, 252 - len(head))) if off else ""
        text = f"{why} | {head}" if why else head
        orig = _txt(r.get("comment"), max(0, 253 - len(text)))
        return f"{text}: {orig}" if orig else text

    def tunnel_check(self, out):
        """A tunnel no policy uses drops everything routed into it (ASA/Sophos let VPN traffic bypass their rules)."""
        used = {x.strip('"') for k, lines, _ in out if k is not None for l in lines if l.startswith(("set srcintf ", "set dstintf "))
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
        """IPv4 spans of address names (groups flattened; IPv6 leaves left out), or None if one has no plain IP form."""
        out = []
        for x in names:
            for y in (model.flatten(x, self.agroups) if x != ANY else [ANY]):
                t, v = ("any", "") if y == ANY else self.value(y)
                if t in ("host", "subnet", "range") and model.family(v) == 6:
                    continue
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

    def match_snat(self, r, tag, sn, hits, si=(), di=()):
        """Source NAT entries (rule-independent, e.g. ASA object NAT) applied to a policy: the first NAT that covers all
        of the rule's traffic wins. -> (nat, pool, split): split = (NAT name, srcintf, dstintf, pool lines) when the NAT
        covers the rule's addresses but only some of its interfaces (an ASA rule fanned out to every interface, a global
        ACL rule): that part becomes its own policy with NAT above the rule. Other partial overlap is reported."""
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
                    return False, "", None
                if exempt:                               # doc 13 R4: VPN traffic NATed by a broad PAT policy
                    self.say("error" if self.m["vpns"] else "warn", "nat", f"{tag}: part of its traffic ({'; '.join(exempt)}) "
                             f"was exempt from NAT on the source, but this policy NATs all of it ({n['name']}). Add a policy "
                             "above it without NAT for that traffic (VPN traffic also needs the tunnel as its interface).",
                             ("rule", str(r["id"])), "partial")
                return True, "" if n["trans_src"] in ("interface", "") else n["trans_src"], None
            if n["kind"] == "identity":                  # typically VPN traffic, which leaves by its own policy on FortiGate
                exempt.append(f"{n['orig_src']} to {n['orig_dst']}, {n['name']}")
                continue
            part = self.nat_part(n, rel, si, di)
            if part:
                hits[n["name"]] += 1
                if exempt:
                    self.say("error" if self.m["vpns"] else "warn", "nat", f"{tag}: part of its traffic ({'; '.join(exempt)}) "
                             f"was exempt from NAT on the source, but the NAT part of this policy NATs all of it "
                             f"({n['name']}). Add a policy above it without NAT for that traffic.", ("rule", str(r["id"])), "partial")
                return False, "", (n["name"],) + part
            self.say("warn", "nat", f"{tag}: only part of its traffic matches source NAT {n['name']}; NAT was not applied to "
                     "it. Split the rule or add NAT by hand.", ("rule", str(r["id"])), "partial")
            return False, "", None
        return False, "", None

    def nat_part(self, n, rel, si, di):
        """(srcintf, dstintf, pool lines) of the policy carrying a source NAT's part of a rule, or None: only when the
        NAT covers the rule's addresses and services and just its interfaces are narrower."""
        if rel[2:] != ["all", "all", "all"] or n["kind"] != "snat":
            return None

        def port(x, have):
            if x in (ANY, ""):
                return list(have)
            t = self.tif(x)
            if t is None and x in self.in_zone:
                t = self.tif(self.in_zone[x])
            return [t] if t and (t in have or "any" in have) else None
        ci, co = port(n["in_if"], si), port(n["out_if"], di)
        if not ci or not co:
            return None
        pl = []
        if n["trans_src"] not in ("interface", ""):
            pn = self.pool(n["trans_src"])
            if not pn:
                return None
            pl = ["set ippool enable", f"set poolname {_q(pn)}"]
        return ci, co, pl

    # -- routes -----------------------------------------------------------------------------------------
    def routes(self):
        out, out6 = [], []
        for r in self.m["routes"]:
            tag = f"Route {r['dst']}" + (f" via {r['gateway']}" if r["gateway"] else "")
            lk = None if r.get("added") else ("route", model.key_of("route", r))     # added: made for a tunnel, not a source row
            try:
                dst = ipaddress.ip_network(r["dst"], strict=False)
                gw = ipaddress.ip_address(r["gateway"]) if r["gateway"] else None
                if gw and gw.version != dst.version:
                    raise ValueError
            except ValueError:
                self.say("warn", "route", f"{tag} not written: it is not a plain IPv4 or IPv6 route.", lk, "unsupported",
                         "Add it on the target by hand.")
                out.append((None, None, lk))
                continue
            x, dev = r["interface"], None
            if x in self.zones:
                mem = [y for y in self.zones[x]["interfaces"] if y in self.port_of]
                x, dev = (mem[0], self.port_of[mem[0]]) if len(mem) == 1 else (x, None)
            elif x:
                dev = self.port_of.get(x)
            elif gw:
                for i in self.m["interfaces"]:
                    ip = i.get("ip6") if dst.version == 6 else i["ip"]
                    if i["name"] in self.port_of and ip and gw in ipaddress.ip_interface(ip).network:
                        dev = self.port_of[i["name"]]
                        break
            if not dev:
                self.say("warn", "route", f"{tag} not written: its interface {x or '(none, and no mapped interface holds the gateway)'} "
                         "is not mapped to one port.", lk, "manual", "Map its interface, or add it on the target by hand.")
                out.append((None, None, lk))
                continue
            dyn = not gw and dst.version == 4 and any(i["name"] == x and i["mode"] in ("dhcp", "pppoe") for i in self.m["interfaces"])
            pr = r.get("priority")
            # shortcut: priority 0 (FortiOS 6.x default) is written as the 7.x default 1; differs only if 0 and 1 are mixed
            lines = [f"set dst {dst.network_address} {dst.netmask}" if dst.version == 4 else f"set dst {dst}"] + \
                    ([f"set gateway {gw}"] if gw else []) + \
                    [f"set device {_q(dev)}"] + (["set dynamic-gateway enable"] if dyn else []) + \
                    ([f"set distance {max(1, min(255, r['distance']))}"] if isinstance(r.get("distance"), int) and r["distance"] != 10 else []) + \
                    ([f"set priority {min(65535, pr)}"] if isinstance(pr, int) and pr > 1 else []) + \
                    ([] if r.get("enabled", True) else ["set status disable"]) + self.comment(r.get("comment"))
            (out if dst.version == 4 else out6).append(("0", lines, lk))
            if lk:
                self.add(lk, "converted" if r.get("enabled", True) else "disabled", "" if r.get("enabled", True) else
                         "disabled in the source", target=dev)
        self.cli["router static"], self.cli["router static6"] = out, out6

    # -- dynamic routing (features-api "IPv6, dynamic routing and trust features") ---------------------------
    def dynamic(self):
        """m["bgp"] / m["ospf"] -> a basic 'config router bgp' / 'config router ospf', interfaces through the port map.
        Passwords and keys are never in the model; route maps, prefix lists, communities and VRFs are notes only."""
        self.cli["router bgp"], self.cli["router ospf"] = self.bgp(), self.ospf()

    def finish(self, proto, lk, lines, left, extra):
        """One routing section: its ledger row (partial with what was left out) and notes."""
        if left:
            self.say("warn", "route", f"{proto} written with parts left out: {'; '.join(left)}.", lk, "partial",
                     "Complete it on the target.", lk[1])
        else:
            self.add(lk, "converted", target=lk[1])
        self.say("info", "route", f"{proto} is written as a basic section: {extra}")
        return [("", lines, lk)]

    def bgp(self):
        b = self.m.get("bgp")
        if not b:
            return []
        asn, left = _asplain(b.get("asn")), []
        lk = ("bgp", f"AS {b.get('asn')}")
        if not asn:
            self.say("error", "route", f"BGP not written: AS '{b.get('asn')}' is not a valid AS number.", lk, "manual",
                     "Configure BGP on the target by hand.")
            return [(None, None, lk)]
        lines = [f"set as {asn}"]
        if _ip4(b.get("router_id")):
            lines.append(f"set router-id {b['router_id']}")
        else:
            left.append("router ID (none valid in the source; FortiGate picks one)")
        nb = []
        for n in b.get("neighbors") or []:
            ip, ra = str(n.get("ip") or ""), _asplain(n.get("remote_as"))
            nlk, why = ("bgp", f"neighbor {ip}"), []
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                why.append("not an IP address")
            if not ra:
                why.append(f"remote AS '{n.get('remote_as')}' is not valid")
            if why:
                self.say("warn", "route", f"BGP neighbor {ip or '?'} not written: {'; '.join(why)}.", nlk, "manual",
                         "Add it on the target by hand.")
                continue
            nl = [f"set remote-as {ra}"] + ([f"set description {_q(_txt(n['description'], 63))}"]
                                            if _txt(n.get("description"), 63) else [])
            us = n.get("update_source") or ""
            if us and self.port_of.get(us):
                nl.append(f"set update-source {_q(self.port_of[us])}")
            elif us:
                why.append(f"update source {us} is not mapped")
            nl += ["set shutdown enable"] if n.get("shutdown") else []
            mh = n.get("ebgp_multihop")
            ttl = 255 if mh is True else mh if type(mh) is int else 0
            nl += ["set ebgp-enforce-multihop enable", f"set ebgp-multihop-ttl {max(1, min(255, ttl))}"] if ttl > 0 else []
            nb += [f"    edit {_q(ip)}"] + [f"        {l}" for l in nl] + ["    next"]
            self.add(nlk, "partial" if why else "converted", "; ".join(why), "Set it on the target." if why else "", ip)
            left += [f"neighbor {ip}: {w}" for w in why]
        lines += ["config neighbor"] + nb + ["end"] if nb else []
        if not nb:
            left.append("no neighbor was written, so BGP peers with nobody")
        for tab, key, fam in (("network", "prefix", 4), ("network6", "prefix6", 6)):
            ent = []
            for c in b.get("networks") or []:
                n = _net(c)
                if n is None and fam == 4:
                    left.append(f"network '{c}' (not a prefix)")
                elif n and n.version == fam:
                    ent += ["    edit 0", f"        set {key} " + (f"{n.network_address} {n.netmask}" if fam == 4 else str(n)),
                            "    next"]
            lines += [f"config {tab}"] + ent + ["end"] if ent else []
        lines += self.redist(b.get("redistribute"), "bgp", left)
        if b.get("redistribute") and any(":" in str(x) for x in [n.get("ip") for n in b.get("neighbors") or []] +
                                         list(b.get("networks") or [])):
            self.say("info", "route", f"BGP AS {asn}: redistribution is written for IPv4 (config redistribute); add "
                     "'config redistribute6' on the target if IPv6 routes must be redistributed too.")
        return self.finish(f"BGP AS {asn}", lk, lines, left, "AS, router ID, neighbors (remote AS, description, update "
                           "source, shutdown, eBGP multihop), networks and redistribution. Neighbor passwords are never "
                           "carried: set them on the target; route maps, prefix lists, communities, timers and VRFs are "
                           "not converted.")

    def ospf(self):
        o = self.m.get("ospf")
        if not o:
            return []
        lk, left, lines, nets, ids = ("ospf", "OSPF"), [], [], [], []
        if _ip4(o.get("router_id")):
            lines.append(f"set router-id {o['router_id']}")
        else:
            left.append("router ID (none valid in the source): set router-id on the target, FortiGate OSPF needs one")
        pas = [self.port_of[x] for x in o.get("passive") or [] if x in self.port_of]
        left += [f"passive interface {x} (not mapped)" for x in o.get("passive") or [] if x not in self.port_of]
        lines += ["set passive-interface " + " ".join(map(_q, dict.fromkeys(pas)))] if pas else []
        ifs = {i["name"]: i for i in self.m["interfaces"]}
        for a in o.get("areas") or []:
            aid, why = _area(a.get("id")), []
            if not aid:
                left.append(f"area '{a.get('id')}' (not an area ID)")
                continue
            got = []
            for c in a.get("networks") or []:
                n = _net(c)
                (got.append(n) if n and n.version == 4 else why.append(
                    f"IPv6 network {c} (OSPFv3 is not written)" if n else f"network '{c}' (not a prefix)"))
            for x in a.get("interfaces") or []:          # areas by interface (other vendors): the interface's subnet
                ip = (ifs.get(x) or {}).get("ip")
                if x not in self.port_of or not ip:
                    why.append(f"interface {x} ({'not mapped' if x not in self.port_of else 'no IPv4 address'})")
                else:
                    got.append(ipaddress.IPv4Interface(ip).network)
            ids.append(aid)
            nets += [(n, aid) for n in dict.fromkeys(got)]
            self.add(("ospf", f"area {aid}"), "partial" if why else "converted", "; ".join(why), target=aid)
            left += [f"area {aid}: {w}" for w in why]
        typ = {_area(a.get("id")): a.get("type") for a in o.get("areas") or [] if a.get("type") in ("stub", "nssa")}
        lines += ["config area"] + [y for aid in dict.fromkeys(ids) for y in [f"    edit {aid}"] + (
            [f"        set type {typ[aid]}"] if aid in typ else []) + ["    next"]] + ["end"] if ids else []
        lines += ["config network"] + [y for n, aid in nets for y in ("    edit 0", f"        set prefix {n.network_address} "
                                       f"{n.netmask}", f"        set area {aid}", "    next")] + ["end"] if nets else []
        if not nets:
            left.append("no network: OSPF runs on no interface")
        lines += self.redist(o.get("redistribute"), "ospf", left)
        return self.finish("OSPF", lk, lines, left, "router ID, areas, networks (an area given by interface gets that "
                           "interface's subnet), passive interfaces and redistribution. Authentication keys are never "
                           "carried; costs, timers and stub/NSSA options are not converted.")

    @staticmethod
    def redist(names, own, left):
        out = []
        for x in dict.fromkeys(names or []):
            if x in REDIST and x != own:
                out += [f'config redistribute "{x}"', "    set status enable", "end"]
            else:
                left.append(f"redistribution of '{x}'")
        return out

    def carry(self):
        """Objects no written rule uses, written all the same when the engineer keeps unreferenced objects (discard_unref
        off; also the compare delta, whose model holds only the chosen items) or moved them to carried (force_keep)."""
        fk = {tuple(x) for x in self.opts.get("force_keep") or []}
        every = self.opts.get("discard_unref") is False
        both = lambda x: [f(x) for f, on in ((self.aref, self.fam(x) != {6}), (self.aref6, 6 in self.fam(x))) if on]
        for kind, lst, f in (("address", "addresses", both), ("addr_group", "addr_groups", both),
                             ("service", "services", self.sref), ("svc_group", "svc_groups", self.sref)):
            for o in self.m[lst]:
                x = o["name"]                            # NAT public addresses are VIPs and pools ippools: only when used
                if (every or (kind, x) in fk) and (kind, x) not in self.exists and x not in self.vip_of \
                        and x not in self.nat_failed and not o.get("pool"):
                    f(x)

    def objects(self):
        """Objects the written rules use. Groups are added after their members resolve, so the order is dependency order."""
        for x, r6 in self.aname6.items():               # a group written in both tables
            if r6 and r6 != ["all"] and self.aname.get(x) not in (None, ["all"]) and x in self.agroups:
                self.add(("addr_group", x), "changed", f"split per IP family: addrgrp {self.aname[x][0]} holds its IPv4 "
                         f"members, addrgrp6 {r6[0]} its IPv6 members", target=r6[0])
        for sec, kind in (("firewall address", "address"), ("firewall addrgrp", "addr_group"), ("firewall address6", "address"),
                          ("firewall addrgrp6", "addr_group"), ("firewall service custom", "service"),
                          ("firewall service group", "svc_group"), ("firewall ippool", "address"), ("firewall vipgrp", "addr_group")):
            items = [x for x in self.objs.get(sec, []) if sec != "firewall vipgrp" or x[0] in self.vip_used]
            self.cli[sec] = [(_q(n) if n else None, lines, (kind, src) if sec != "firewall ippool" or src in self.A else None)
                             for n, src, lines in items]
        renamed = [f"{src} -> {n}" for sec in self.objs.values() for n, src, _ in sec if n and n != src]
        if renamed:
            self.say("info", "names", f"Renamed for FortiGate (length, characters or clashes): {', '.join(renamed[:30])}"
                     f"{' ...' if len(renamed) > 30 else ''}.")
        done = lambda x: x in self.aname or x in self.aname6 or x in self.vip_of
        left = [a["name"] for a in self.m["addresses"] if not done(a["name"]) and a["name"] not in self.pname] + \
               [g["name"] for g in self.m["addr_groups"] if not done(g["name"])] + \
               [s["name"] for s in self.m["services"] + self.m["svc_groups"] if s["name"] not in self.sname]
        if left:
            self.say("info", "objects", f"{len(left)} objects no written rule uses were left out: {', '.join(left[:15])}"
                     f"{' ...' if len(left) > 15 else ''}.")
