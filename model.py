"""Vendor-neutral firewall model used for cross-vendor migrations (FortiGate <-> Sophos Firewall <-> Cisco ASA).

Every reader turns a vendor file into a Model; every writer turns a Model into that vendor's import file.
Everything is plain dicts/lists so it goes to the browser as JSON unchanged.

Model = {
  "vendor": "fortigate" | "sophos" | "asa", "model": str, "version": str, "hostname": str,
  "interfaces": [Iface], "zones": [Zone], "addresses": [Addr], "addr_groups": [Group],
  "services": [Svc], "svc_groups": [Group], "rules": [Rule], "nat": [Nat], "routes": [Route],
  "vpns": [Vpn], "users": [str], "notes": [Note]
}
Iface  = {name, kind: physical|vlan|aggregate|switch|loopback|tunnel|other, ip: "a.b.c.d/nn"|"", mode: static|dhcp|pppoe,
          vlan: int|None, parent: str, members: [str], zone: str, description: str, enabled: bool, access: [str],
          role: lan|wan|dmz|"", level: int|None (ASA security-level), physical_port: str}
Zone   = {name, interfaces: [str]}
Addr   = {name, type: host|subnet|range|fqdn|geo|any, value: str, comment: str}
           host "10.0.0.1", subnet "10.0.0.0/24", range "10.0.0.1-10.0.0.9", fqdn "x.com", geo "SA"
Group  = {name, members: [str], comment: str}
Svc    = {name, proto: tcp|udp|tcp-udp|sctp|icmp|icmp6|ip|any, dst: [[lo, hi]], src: [[lo, hi]], icmp_type: int|None,
          icmp_code: int|None, ipproto: int|None, comment: str}
Rule   = {id: str, name: str, enabled: bool, src_if: [str], dst_if: [str], src: [str], dst: [str], services: [str],
          action: accept|deny|reject, log: bool, nat: bool, pool: str, users: [str], schedule: str, comment: str,
          profiles: {kind: name}}
          src_if/dst_if hold interface or zone names of the SOURCE model; "any" = all.
          src/dst hold address/group names (or "any"); services hold service/group names (or "any").
Nat    = {name, kind: dnat|snat, enabled, in_if, out_if, orig_src, orig_dst, proto, orig_port, trans_src, trans_dst, trans_port, comment}
          dnat: traffic to orig_dst[:orig_port] goes to trans_dst[:trans_port]; snat: orig_src leaving out_if becomes trans_src
          ("interface" = the outgoing interface address).
Route  = {dst: "a.b.c.d/nn", gateway: str, interface: str, distance: int, enabled: bool, comment: str}
Vpn    = {name, interface, peer, ike: 1|2, p1: [str], p2: [str], dh: [str], local: [str], remote: [str], psk: bool, comment}
Note   = {level: error|warn|info, area: str, msg: str}

Extra rule keys: "guessed": bool (a destination/source interface was derived from routes, not stated in the file),
"src_negate"/"dst_negate": bool, "line": int (position in the source file, for the report).
"disabled_why": str (the reader switched an enabled source rule off because part of it cannot be carried; writers
write it disabled with this reason, never as "disabled in the source").
Extra NAT kinds: "static" (1:1 both ways, ASA 'static' object NAT / FortiGate VIP without port forward and with
nat-source-vip; a FortiGate VIP without nat-source-vip is a one-way "dnat" with no ports),
"identity" (no translation / NAT exemption, e.g. ASA 'source static X X destination static Y Y' for VPN).
NAT trans_src may be: "interface" (masquerade/PAT on the egress interface), a pool name, an address name or an IP.
"static" uses the dnat fields (in_if = public side, orig_dst = public, trans_dst = real; the reverse SNAT is implied).
NAT orig_dst may be "interface" (the in_if address, e.g. an ASA port forward 'static interface service tcp 80 8080').
Policy source NAT (FortiGate 'nat enable', a NAT tied to one rule) is rule nat=True with rule pool "" (egress interface
address) or a pool address name; it covers only that rule's traffic. "snat"/"identity" Nat entries are rule-independent
(ASA object/twice NAT, FortiGate central SNAT) and the nat list is in precedence order (first match wins).
DNAT: a rule that allows DNAT'ed traffic names the PUBLIC (pre-NAT) address as dst, i.e. the Nat's orig_dst address
(the FortiGate reader makes one address per VIP, same name, holding the external IP). Writers that match real addresses
(ASA 8.3+) use trans_dst instead.
Such a rule names the services the source device matches: the public (pre-NAT) port for SonicWall and Sophos sources,
the server (post-NAT) port for FortiGate VIP policies, ASA 8.3+ and Huawei nat server (PAN-OS: unconfirmed); writers
convert to their own convention using m["vendor"] (docs/research/sophos.md "Port forwards").
Extra rule key "family": 4 | 6 (the device rule matches only that IP family, e.g. a FortiGate policy naming only IPv4
addresses or 'all', a policy6 rule, an ASA ACE with any4/any6 or one-family literals; absent = both / as the addresses
say).
Extra keys: Iface "net6": connected IPv6 network whose address is not fixed (ASA EUI-64); routing view only, writers
ignore it. Model "same_security": ["inter-interface", "intra-interface"] options the ASA source has (the device drops
traffic routed back out its ingress interface unless "intra-interface" is listed, and traffic between equal security
levels unless "inter-interface" is listed, before any ACL).
Extra keys: Iface "alias"; Zone "intrazone": "allow" (member interfaces talk without a rule), "sdwan": True (zone made
from SD-WAN members); Addr "pool": "overload"|"one-to-one"|... (the address is a source-NAT pool);
Route "priority": int (FortiGate static-route priority: between routes of equal distance the lower one wins).
Rule profile kinds: "av", "web", "app", "ips", "ssl", "dns" (other FortiGate profile fields keep their field name).

MODULE CONTRACT (fortigate_ir.py, asa.py, sophos.py):
  detect(text: str) -> bool                       is this file mine?
  read(data: str | bytes, name="") -> Model       never raises on odd input; unknown lines -> notes
  write(m: Model, opts: dict) -> {"files": [{"name": str, "content": str | bytes, "kind": "import"|"script"}],
                                   "notes": [Note], "stats": {...}}
  opts["ifmap"] = {source interface name: {"port": target port name, "zone": target zone (Sophos),
                   "nameif": str, "level": int (ASA)}}; source interfaces missing from ifmap are left out (and every
                   rule/route/NAT that needs them gets a note). Writers must never emit a reference to an object they
                   did not emit (closed-world check) and must keep names within the vendor's limits.


Built-in names: "any" is the universal address/service/interface name in the model. Readers map their vendor's
built-ins to it ("all"/"ALL" on FortiGate, "Any" on Sophos, "any"/"any4" on ASA); writers map it back.

PAN-OS (paloalto.py, vendor "paloalto"): optional rule keys "applications": [App-ID names] (the rule matched these
applications; also listed in profiles["app"] for the other writers) and "app_default": True (service
application-default, read as services any); Model "format": "xml" | "set" | "brace" (which PAN-OS export was read).
Rule "panos_match": {"category"|"source-hip"|"destination-hip"|"source"|"destination": [names], "rule-type": str}: match
criteria only PAN-OS has (URL categories, HIP profiles, predefined panw-* lists, intra/interzone); other vendors cannot
carry them, so the reader also puts them in "disabled_why"; "panos_why": str = the part of disabled_why (its end) they
caused, which the PAN-OS writer drops when it writes them back. Nat "panos_zones": [from, to] (dnat/static: the PAN-OS
NAT rule's own zones).

ASA / FortiGate readers (2026-12-05): Vpn "pairs": [[local, remote]] (the source's own selectors; absent = every local
with every remote), "pfs" and "life2" as below; Group and Rule "lost": str (members the reader left out, e.g. IPv6:
migrate.run makes their ledger rows 'partial'); ASA reader: Rule "unbound": True (from asa_unref_acls), Rule "ace": str
(the ACE text, to match pasted hit counts), Iface "acl": bool (an inbound or global ACL filters it; False = the ASA's
implicit higher-to-lower permit applies), Model "schedules": {name: {"kind": "recurring", "days": [monday..sunday],
"start": "hh:mm", "stop": "hh:mm"}} (simple periodic time-ranges; FortiGate and ASA writers write them).

Huawei (huawei.py): optional Vpn keys "pfs": str (phase-2 PFS DH group, "" = no PFS), "life1" / "life2": int | None
(IKE / IPsec SA lifetime in seconds, None = device default), "mode": "main" | "aggressive" | None (IKEv1 exchange
mode), "local_ip": str (explicit local tunnel address, "" = the interface address). An absent key = not known from
the source. For this reader "dh" holds the phase-1 group only.
"""
import ipaddress, re

ANY = "any"


def empty(vendor, **kw):
    m = {"vendor": vendor, "model": "", "version": "", "hostname": "", "interfaces": [], "zones": [], "addresses": [],
         "addr_groups": [], "services": [], "svc_groups": [], "rules": [], "nat": [], "routes": [], "vpns": [], "users": [],
         "notes": []}
    m.update(kw)
    return m


def iface(name, **kw):
    d = {"name": name, "kind": "physical", "ip": "", "mode": "static", "vlan": None, "parent": "", "members": [], "zone": "",
         "description": "", "enabled": True, "access": [], "role": "", "level": None, "physical_port": ""}
    d.update(kw)
    return d


def addr(name, type, value, comment=""):
    return {"name": name, "type": type, "value": value, "comment": comment}


def svc(name, proto, dst=None, src=None, comment="", icmp_type=None, icmp_code=None, ipproto=None):
    return {"name": name, "proto": proto, "dst": dst or [], "src": src or [], "comment": comment,
            "icmp_type": icmp_type, "icmp_code": icmp_code, "ipproto": ipproto}


def rule(id, **kw):
    d = {"id": str(id), "name": "", "enabled": True, "src_if": [ANY], "dst_if": [ANY], "src": [ANY], "dst": [ANY],
         "services": [ANY], "action": "deny", "log": False, "nat": False, "pool": "", "users": [], "schedule": "",
         "comment": "", "profiles": {}}
    d.update(kw)
    return d


def nat(name, kind, **kw):
    d = {"name": name, "kind": kind, "enabled": True, "in_if": ANY, "out_if": ANY, "orig_src": ANY, "orig_dst": ANY,
         "proto": "", "orig_port": "", "trans_src": "", "trans_dst": "", "trans_port": "", "comment": ""}
    d.update(kw)
    return d


def route(dst, gateway="", interface="", distance=10, enabled=True, comment=""):
    return {"dst": dst, "gateway": gateway, "interface": interface, "distance": distance, "enabled": enabled, "comment": comment}


def note(m, level, area, msg):
    m["notes"].append({"level": level, "area": area, "msg": msg})


# ---- addresses ----------------------------------------------------------------------------
def to_cidr(ip, mask):
    """'10.0.0.0', '255.255.255.0' -> '10.0.0.0/24' (also accepts a prefix length or a wildcard mask)."""
    try:
        if str(mask).isdigit():
            return f"{ip}/{int(mask)}"
        n = ipaddress.IPv4Network(f"0.0.0.0/{mask}")
        return f"{ip}/{n.prefixlen}"
    except ValueError:
        try:                                            # wildcard mask (0.0.0.255)
            inv = ".".join(str(255 - int(x)) for x in str(mask).split("."))
            return f"{ip}/{ipaddress.IPv4Network('0.0.0.0/' + inv).prefixlen}"
        except (ValueError, AttributeError):
            return f"{ip}/32"


def split_cidr(c):
    """'10.0.0.0/24' -> ('10.0.0.0', '255.255.255.0')."""
    ip, _, p = c.partition("/")
    p = int(p or 32)
    return ip, str(ipaddress.IPv4Network(f"0.0.0.0/{p}").netmask)


def classify(value):
    """Address value -> (type, normalised value)."""
    v = value.strip()
    if v.lower() in ("any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0"):
        return "any", ANY
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v):
        return "host", v
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", v):
        ip, p = v.split("/")
        if p == "32":
            return "host", ip
        try:
            return "subnet", str(ipaddress.IPv4Network(v, strict=False))
        except ValueError:
            return "subnet", v
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+\s*-\s*\d+\.\d+\.\d+\.\d+", v):
        a, b = [x.strip() for x in v.split("-")]
        return ("host", a) if a == b else ("range", f"{a}-{b}")
    return "fqdn", v


def addr_contains(a, ip):
    """True if an address (host/subnet/range/any) covers ip (a.b.c.d)."""
    try:
        x = ipaddress.IPv4Address(ip)
        if a["type"] == "any":
            return True
        if a["type"] == "host":
            return ipaddress.IPv4Address(a["value"]) == x
        if a["type"] == "subnet":
            return x in ipaddress.IPv4Network(a["value"], strict=False)
        if a["type"] == "range":
            lo, hi = a["value"].split("-")
            return ipaddress.IPv4Address(lo) <= x <= ipaddress.IPv4Address(hi)
    except ValueError:
        pass
    return False


def network_of(a):
    """IPv4Network that best describes an address (range -> smallest covering net), or None."""
    try:
        if a["type"] == "any":
            return ipaddress.IPv4Network("0.0.0.0/0")
        if a["type"] == "host":
            return ipaddress.IPv4Network(a["value"] + "/32")
        if a["type"] == "subnet":
            return ipaddress.IPv4Network(a["value"], strict=False)
        if a["type"] == "range":
            lo, hi = [ipaddress.IPv4Address(x) for x in a["value"].split("-")]
            n = ipaddress.IPv4Network(f"{lo}/32")
            while hi not in n and n.prefixlen > 0:
                n = n.supernet()
            return n
    except ValueError:
        pass
    return None


# ---- names ------------------------------------------------------------------------------------
def safe_name(name, limit, taken=None, bad=r"[^\w.\-+ /:@()]"):
    """A name that fits a vendor's length and character rules, unique within `taken` (a set that is updated)."""
    n = re.sub(bad, "_", name).strip() or "obj"
    n = n[:limit]
    if taken is not None:
        base, i = n, 2
        while n.lower() in taken:
            suf = f"_{i}"
            n = base[:limit - len(suf)] + suf
            i += 1
        taken.add(n.lower())
    return n


# ---- lookups and checks ----------------------------------------------------------------------
def index(m):
    """name -> object for addresses+groups and services+groups."""
    a = {x["name"]: x for x in m["addresses"]}
    a.update({x["name"]: dict(x, type="group") for x in m["addr_groups"]})
    s = {x["name"]: x for x in m["services"]}
    s.update({x["name"]: dict(x, proto="group") for x in m["svc_groups"]})
    return a, s


def flatten(name, groups, seen=None):
    """Members of a (possibly nested) group, as leaf names."""
    seen = seen if seen is not None else set()
    if name in seen:
        return []
    seen.add(name)
    g = groups.get(name)
    if g is None:
        return [name]
    out = []
    for x in g["members"]:
        out += flatten(x, groups, seen)
    return out


def validate(m):
    """Every name a rule/group/NAT uses must exist. Returns a list of problems (strings)."""
    a, s = index(m)
    ifs = {i["name"] for i in m["interfaces"]} | {z["name"] for z in m["zones"]} | {ANY}
    out = []
    for g in m["addr_groups"]:
        out += [f"address group {g['name']}: unknown member {x}" for x in g["members"] if x not in a and x != ANY]
    for g in m["svc_groups"]:
        out += [f"service group {g['name']}: unknown member {x}" for x in g["members"] if x not in s and x != ANY]
    for r in m["rules"]:
        tag = f"rule {r['id']}" + (f" ({r['name']})" if r["name"] else "")
        out += [f"{tag}: unknown address {x}" for x in r["src"] + r["dst"] if x not in a and x != ANY]
        out += [f"{tag}: unknown service {x}" for x in r["services"] if x not in s and x != ANY]
        out += [f"{tag}: unknown interface/zone {x}" for x in r["src_if"] + r["dst_if"] if x not in ifs]
    return out


def counts(m):
    return {k: len(m[k]) for k in ("interfaces", "zones", "addresses", "addr_groups", "services", "svc_groups", "rules",
                                   "nat", "routes", "vpns")}


# ---- well-known services shared by all writers -------------------------------------------------
WELL_KNOWN = {   # name -> (proto, port) used to map built-in service names between vendors
    "HTTP": ("tcp", 80), "HTTPS": ("tcp", 443), "SSH": ("tcp", 22), "TELNET": ("tcp", 23), "FTP": ("tcp", 21),
    "SMTP": ("tcp", 25), "SMTPS": ("tcp", 465), "POP3": ("tcp", 110), "POP3S": ("tcp", 995), "IMAP": ("tcp", 143),
    "IMAPS": ("tcp", 993), "DNS": ("tcp-udp", 53), "NTP": ("udp", 123), "SNMP": ("udp", 161), "LDAP": ("tcp", 389),
    "LDAPS": ("tcp", 636), "RDP": ("tcp", 3389), "SYSLOG": ("udp", 514), "TFTP": ("udp", 69), "KERBEROS": ("tcp-udp", 88),
    "MS-SQL": ("tcp", 1433), "MYSQL": ("tcp", 3306), "SMB": ("tcp", 445), "RADIUS": ("udp", 1812), "BGP": ("tcp", 179),
}


# ---- ledger: one row per source object and what happened to it (F1) ------------------------------
LEDGER_STATUS = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "ignored", "skipped")
LISTS = {"interfaces": "interface", "zones": "zone", "addresses": "address", "addr_groups": "addr_group",
         "services": "service", "svc_groups": "svc_group", "rules": "rule", "nat": "nat", "routes": "route", "vpns": "vpn"}


def ledger(m, kind, name, status, reason="", action="", target="", line=None):
    """Record what happened to one source object (readers and writers call this beside note())."""
    if status not in LEDGER_STATUS:
        raise ValueError(f"ledger status {status!r}")
    row = {"kind": kind, "name": str(name), "status": status, "reason": reason, "action": action, "target": target,
           "line": line}
    m.setdefault("ledger", []).append(row)
    return row


def unparsed(m, line, text, why):
    """A source line the reader could not use."""
    m.setdefault("unparsed", []).append({"line": line, "text": text, "why": why})


def rename(m, kind, old, new):
    """Remember old -> new so references are rewritten the same way everywhere."""
    if old != new:
        m.setdefault("renames", {}).setdefault(kind, {})[old] = new


def key_of(kind, obj):
    """Ledger/diff name of a model object: rules by id, routes by destination and next hop, the rest by name."""
    if kind == "rule":
        return str(obj["id"])
    if kind == "route":
        return f"{obj['dst']} via {obj.get('gateway') or '-'} on {obj.get('interface') or '-'}"
    return obj if isinstance(obj, str) else obj["name"]


# ---- IP family (IPv6 round, 2026-12-05) -------------------------------------------------------------
def family(a):
    """IP family of an address dict (host/subnet/range) or a bare value ('2001:db8::/64', '10.0.0.1-10.0.0.9'):
    4, 6, or 0 (fqdn / geo / any / group / unknown)."""
    if isinstance(a, dict):
        if a.get("type") not in ("host", "subnet", "range"):
            return 0
        a = a.get("value")
    v = str(a or "").strip().split("-")[0].split("/")[0].strip()
    try:
        return ipaddress.ip_address(v).version
    except ValueError:
        return 0
