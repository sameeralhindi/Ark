"""Huawei USG / HiSecEngine (VRP) side of cross-vendor migrations: 'display current-configuration' text, the saved
vrpcfg.cfg, or vrpcfg.zip <-> vendor-neutral Model (model.py). Syntax: USG6000 / USG6000E / USG6000F, V500 / V600
(security-policy, nat-policy, nat server, ip address-set, ip service-set). Research: docs/research/huawei.md.

read(data)     -> Model. Root system only (virtual systems are noted). Older USG V300 'policy interzone' rules are noted
                  as not converted. Works on indented display output and on flattened copies (no leading spaces).
write(m, opts) -> VRP CLI scripts (system-view ... return): the combined script, one numbered file per section, and
                  README-load-order.txt. Lines starting with '# Error:' / '# Warning:' mark what needs a look.
How Huawei objects land in the model:
  address-set object with one entry -> an address of that name; with several -> a group of addresses <set>_1, <set>_2...
  service-set object -> one Svc per protocol and source-port combination; several -> a group (as fortigate_ir does).
  security-policy rule -> rule, id = position (1-based), src_if/dst_if = zones, inline addresses and services get
                  generated objects (h_/n_/r_/tcp_... as asa.py). Rule names stay the Huawei names.
  nat server -> Nat "static" (no protocol, reverse allowed) or "dnat". Huawei rules name the INSIDE address; a permit
                  rule whose destination is (or holds) that address also gets the global address (model contract: rules name the
                  public address), so every writer finds the forward. The Huawei writer swaps it back.
  nat-policy rule -> Nat "snat" (easy-ip = "interface", address-group = pool address) / "identity" (no-nat) /
                  "dnat" (destination-nat static address-to-address). nat address-group -> address with "pool".
  ipsec policy (isakmp) + ike peer/proposal + acl -> Vpn summary (keys are never read); phase-1 DH in "dh", PFS,
                  SA lifetimes, IKEv1 exchange mode and an explicit local address in optional keys (model.py).
  interface TunnelN (tunnel-protocol ipsec, source, destination, ipsec profile) -> route-based Vpn named after the
                  tunnel (as FortiGate models them), networks any/any; the Huawei writer does not write any/any.
  Interface names typed with a space ('GigabitEthernet 1/0/1') are joined, so one port is one interface.
  IPv6: address-set entries, inline rule addresses, 'ipv6 address' (Iface "ip6"), 'ipv6 route-static' and ICMPv6
                  (protocol icmpv6 / 58) are read; one address-set may mix families, so nothing is split. IPv6 NAT
                  (NAT66 / NPTv6 / NAT64) is noted only; a dual-stack rule's policy NAT is written for its IPv4 part.
  bgp ASN (+ ipv4-family / ipv6-family unicast) -> m["bgp"]; ospf N -> m["ospf"] (model.py shapes, ledger kinds
                  "bgp" named by the AS and "ospf" named by the router-id). Passwords and keys are never read; route
                  policies, prefix lists, peer groups and VPN instances are noted.
"""
import io, ipaddress, re, secrets, sys, zipfile
import model
import names as _names
from model import ANY, note

BUILTIN = ("local", "trust", "dmz", "untrust")
ROLE = {"trust": "lan", "untrust": "wan", "dmz": "dmz"}
SYN = {"lan": "trust", "inside": "trust", "internal": "trust", "wan": "untrust", "outside": "untrust",
       "external": "untrust", "local": "local"}            # source zone names that mean a Huawei built-in zone
PORTS = {"ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53, "tftp": 69,
         "www": 80, "http": 80, "pop3": 110, "ntp": 123, "snmp": 161, "snmptrap": 162, "bgp": 179, "https": 443,
         "syslog": 514}                                  # port keywords VRP shows instead of numbers
ICMP = {"echo": (8, 0), "echo-reply": (0, 0), "net-unreachable": (3, 0), "host-unreachable": (3, 1),
        "protocol-unreachable": (3, 2), "port-unreachable": (3, 3), "fragmentneed-dfset": (3, 4),
        "source-route-failed": (3, 5), "source-quench": (4, 0), "net-redirect": (5, 0), "host-redirect": (5, 1),
        "net-tos-redirect": (5, 2), "host-tos-redirect": (5, 3), "ttl-exceeded": (11, 0), "reassembly-timeout": (11, 1),
        "parameter-problem": (12, 0), "timestamp-request": (13, 0), "timestamp-reply": (14, 0),
        "information-request": (15, 0), "information-reply": (16, 0)}
# Predefined service-sets the reader resolves (name -> proto, port). The writer only reuses WRITE_PRE (the most certain).
PRE = {"http": ("tcp", 80), "https": ("tcp", 443), "ftp": ("tcp", 21), "ssh": ("tcp", 22), "telnet": ("tcp", 23),
       "smtp": ("tcp", 25), "pop3": ("tcp", 110), "imap": ("tcp", 143), "dns": ("tcp-udp", 53), "ntp": ("udp", 123),
       "snmp": ("udp", 161), "snmptrap": ("udp", 162), "tftp": ("udp", 69), "syslog": ("udp", 514), "rdp": ("tcp", 3389),
       "ldap": ("tcp", 389), "bgp": ("tcp", 179), "rip": ("udp", 520), "l2tp": ("udp", 1701), "pptp": ("tcp", 1723),
       "sqlnet": ("tcp", 1521), "icmp": ("icmp", None), "gre": ("ip", 47), "esp": ("ip", 50), "ah": ("ip", 51),
       "ospf": ("ip", 89)}
WRITE_PRE = ("http", "https", "ftp", "ssh", "telnet", "smtp", "pop3", "icmp")
PROFILE = {"av": "av", "ips": "ips", "url-filter": "web", "app-control": "app", "dns-filter": "dns"}
TOP = re.compile(r"(interface|firewall zone|ip address-set|ip service-set|(ip )?domain-set|security-policy|nat-policy|"
                 r"nat address-group|destination-nat address-group|nat server|ip route-static|ike proposal|ike peer|"
                 r"ipsec proposal|ipsec policy \S+ \d+|acl|sysname|switch vsys|vsys|policy interzone|time-range|return)\b")
TOK = re.compile(r'"[^"]*"|\S+')
ENC_IN = {"des": "des", "3des": "3des", "aes-128": "aes128", "aes-cbc-128": "aes128", "aes-192": "aes192",
          "aes-cbc-192": "aes192", "aes-256": "aes256", "aes-cbc-256": "aes256"}
HASH_IN = {"md5": "md5", "sha1": "sha1", "sha2-256": "sha256", "sha2-384": "sha384", "sha2-512": "sha512"}
# "GigabitEthernet 1/0/1" (hand-typed or older exports) -> "GigabitEthernet1/0/1", so one port is one interface.
# Case-sensitive: VRP prints names capitalized; lowercase 'eth-trunk 1' / 'dialer bundle 1' are commands.
IFSPACE = re.compile(r"\b(GigabitEthernet|XGigabitEthernet|\d+GE|GE|Ethernet|Eth-Trunk|Vlanif|LoopBack|Tunnel|Dialer|"
                     r"Virtual-Template|NULL|Cellular|Vbdif|Nve)\s+(\d+(?:[/.:]\d+)*)\b")


def _ifjoin(raw):
    """Join interface type and number on a line; free text after description/alias stays as typed."""
    head, *tail = re.split(r"\b((?:description|alias)\b.*)", raw, maxsplit=1)
    return IFSPACE.sub(r"\1\2", head) + "".join(tail)


def _tok(s):
    return [x[1:-1] if len(x) > 1 and x[0] == x[-1] == '"' else x for x in TOK.findall(s)]


def _v4(x):
    try:
        ipaddress.IPv4Address(x)
        return True
    except ValueError:
        return False


def _plen(mask):
    """Dotted netmask -> prefix length, or None."""
    try:
        n = ipaddress.IPv4Network(f"0.0.0.0/{mask}")
        return n.prefixlen if str(n.netmask) == mask else None
    except ValueError:
        return None


def _v6spec(t):
    """IPv6 tokens -> (type, value) or (None, why): ['2001:db8::1'], ['2001:db8::', '64'], ['2001:db8::/64'],
    ['2001:db8::', 'mask', '64'], ['range', a, b]. '::/0' stays a subnet (all IPv6, not every address)."""
    try:
        if t[0] == "range":
            a, b = ipaddress.IPv6Address(t[1]), ipaddress.IPv6Address(t[2])
            return (None, "the range ends before it starts") if a > b else ("host", str(a)) if a == b else ("range", f"{a}-{b}")
        ip, _, p = t[0].partition("/")
        rest = [x for x in t[1:] if x != "mask"]
        n = ipaddress.IPv6Network(f"{ip}/{p or (rest[0] if rest else '128')}", strict=False)
    except (ValueError, IndexError):
        return None, f"'{' '.join(t)}' is not an IPv6 address"
    if n.prefixlen == 0 and ipaddress.IPv6Address(ip) != n.network_address:
        return None, f"prefix length 0 on {ip} is not understood"
    return ("host", str(n.network_address)) if n.prefixlen == 128 else ("subnet", str(n))


def _cls(v):
    """model.classify (IPv4 only) plus IPv6 literals; 0.0.0.0/0 stays an IPv4 subnet (as '::/0' stays IPv6)."""
    if ":" in str(v):
        r = _v6spec(["range", *v.split("-")] if "-" in v else [v])
        return r if r[0] else ("fqdn", v)
    return ("subnet", v) if v == "0.0.0.0/0" else model.classify(v)


def _safe(s):
    """A source line for notes with any secret cut off (cipher / plain passwords are never read or shown)."""
    return re.sub(r"\b(cipher|simple|plain|password)\b.*", r"\1 ...", s)


def _area(x):
    """OSPF area id '0' / '0.0.0.0' -> dotted form, or None."""
    try:
        return str(ipaddress.IPv4Address(int(x) if str(x).isdigit() else str(x)))
    except ValueError:
        return None


def _ipspec(t, setctx=False):
    """VRP address tokens -> (type, value) or (None, why). ['10.1.1.0', 'mask', '24'|'255.255.255.0'], ['10.1.1.0',
    '24'] (prefix), ['10.1.1.0', '0.0.0.255'] (wildcard), ['10.1.1.1', '0'] (address-set: wildcard 0 = host),
    ['range', a, b]; IPv6 forms as _v6spec."""
    if not t:
        return None, "no address"
    if ":" in t[0] or (t[0] == "range" and ":" in "".join(t[1:3])):
        return _v6spec(t)
    if t[0] == "range":
        if len(t) < 3 or not (_v4(t[1]) and _v4(t[2])):
            return None, f"range '{' '.join(t[1:])}' is not two IPv4 addresses"
        a, b = ipaddress.IPv4Address(t[1]), ipaddress.IPv4Address(t[2])
        if a > b:
            return None, "the range ends before it starts"
        return ("host", t[1]) if a == b else ("range", f"{t[1]}-{t[2]}")
    ip, rest = t[0], t[1:]
    if not _v4(ip):
        return None, f"'{' '.join(t)}' is not an IPv4 address"
    if not rest:
        return "host", ip
    kw = rest[0] in ("mask", "wildcard")
    mk = rest[1] if kw and len(rest) > 1 else rest[0]
    if mk.isdigit():
        n = 32 if setctx and mk == "0" and not kw else int(mk)
    elif rest[0] == "mask":
        n = _plen(mk)
    else:                                                # a bare dotted mask is a wildcard (0.0.0.255)
        n = _plen(".".join(str(255 - int(x)) for x in mk.split("."))) if re.fullmatch(r"\d+(\.\d+){3}", mk) else None
    if n is None or not 0 <= n <= 32:
        return None, f"mask '{mk}' is not understood (non-contiguous wildcards cannot be carried)"
    net = ipaddress.IPv4Network(f"{ip}/{n}", strict=False)
    return _cls(str(net) if n < 32 else ip)


def _port(x):
    if x.isdigit() and int(x) <= 65535:
        return int(x)
    if x.lower() in PORTS:
        return PORTS[x.lower()]
    raise ValueError(f"port '{x}' is not understood")


def _ports(t):
    """['80', 'to', '90', '443'] -> [[80, 90], [443, 443]]."""
    out, i = [], 0
    while i < len(t):
        lo = _port(t[i])
        hi = _port(t[i + 2]) if i + 2 < len(t) and t[i + 1] == "to" else lo
        out.append([min(lo, hi), max(lo, hi)])
        i += 3 if i + 2 < len(t) and t[i + 1] == "to" else 1
    return out


def _svc_entry(t):
    """Tokens after 'service [id]' -> ("set", name) | (proto, dst, src, icmp_type, icmp_code, ipproto) | (None, why)."""
    if len(t) >= 2 and t[0] == "service-set":
        return "set", t[1]
    if len(t) < 2 or t[0] != "protocol":
        return None, f"'{' '.join(t)}' is not understood"
    p, rest = t[1].lower(), t[2:]
    if p.isdigit():
        n = int(p)
        p = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}.get(n, "ip")
        if p == "ip":
            return (None, "protocol number above 255") if n > 255 else ("any" if n == 0 else "ip", [], [], None, None, n or None)
    if p in ("tcp", "udp", "sctp"):
        part, cur = {"source-port": [], "destination-port": []}, None
        for x in rest:
            if x in part:
                cur = x
            elif cur is None:
                return None, f"'{' '.join(rest)}' is not understood"
            else:
                part[cur].append(x)
        try:
            src, dst = _ports(part["source-port"]), _ports(part["destination-port"])
        except ValueError as e:
            return None, str(e)
        full = lambda lst: [] if any(a <= 1 and b == 65535 for a, b in lst) else lst
        return p, full(dst), full(src), None, None, None
    if p == "icmp":
        if not rest:
            return "icmp", [], [], None, None, None
        if rest[0] == "icmp-type" and len(rest) >= 2:
            if rest[1].lower() in ICMP:
                return ("icmp", [], [], *ICMP[rest[1].lower()], None)
            if rest[1].isdigit():
                return "icmp", [], [], int(rest[1]), int(rest[2]) if len(rest) > 2 and rest[2].isdigit() else None, None
        return None, f"ICMP type '{' '.join(rest)}' is not understood"
    if p in ("icmpv6", "icmp6"):                         # keyword form not confirmed; the writer uses 'protocol 58'
        if not rest:
            return "icmp6", [], [], None, None, None
        k = {"echo-request": (128, 0), "echo-reply": (129, 0)}.get(rest[-1].lower())
        if k or (len(rest) >= 2 and rest[1].isdigit()):
            return ("icmp6", [], [], *(k or (int(rest[1]), int(rest[2]) if len(rest) > 2 and rest[2].isdigit() else None)), None)
        return None, f"ICMPv6 type '{' '.join(rest)}' is not understood"
    return None, f"protocol '{p}' is not understood"


def _acl_net(k, word):
    """ACL rule tokens, 'source'/'destination' -> 'a.b.c.d/nn' ('0.0.0.0/0' when absent), or None."""
    i = k.index(word) if word in k else -1
    if i < 0 or i + 1 >= len(k) or not _v4(k[i + 1]):
        return "0.0.0.0/0"
    w = k[i + 2] if i + 2 < len(k) and re.fullmatch(r"\d+(\.\d+){3}|0", k[i + 2]) else "0"
    typ, v = _ipspec([k[i + 1], w], True)
    return "0.0.0.0/0" if typ == "any" else v if typ == "subnet" else f"{v}/32" if typ == "host" else None


def _trunkports(t):
    """'trunkport GigabitEthernet1/0/0 1/0/3' or '... 1/0/0 to 1/0/3' (type already joined to the first number) -> ports."""
    m = re.match(r"(\D+)(\d\S*)", t[1]) if len(t) > 1 else None
    if not m:
        return []
    typ, nums, out = m.group(1), [m.group(2)] + t[2:], []
    for k, x in enumerate(nums):
        if x == "to" and out and k + 1 < len(nums):
            head, lo = out[-1][len(typ):].rpartition("/")[::2]
            hi = nums[k + 1].rpartition("/")[2]
            if lo.isdigit() and hi.isdigit():
                out += [f"{typ}{head}/{p}" for p in range(int(lo) + 1, int(hi))]
        elif x != "to":
            out.append(typ + x)
    return out


def _gone(m, level, area, kind, name, msg, status="unsupported", line=None):
    """A source object the reader does not carry: its note and its ledger row (F1) with the note as the reason."""
    note(m, level, area, msg)
    model.ledger(m, kind, name, status, msg, "Recreate it on the target if needed.", line=line)


def _unzip(data):
    """vrpcfg.zip (saved configuration) -> the .cfg text, or ''."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = [n for n in z.namelist() if n.lower().endswith((".cfg", ".txt"))] or z.namelist()
            if names and z.getinfo(names[0]).file_size < 64 * 2 ** 20:
                return z.read(names[0]).decode("utf-8", "replace")
    except (zipfile.BadZipFile, OSError, RuntimeError, KeyError, ValueError):
        pass
    return ""


def _text(data):
    if isinstance(data, bytes):
        data = _unzip(data) if data[:4] == b"PK\x03\x04" else data.decode("utf-8", "replace")
    return data.lstrip("﻿")


def detect(text):
    t = _text(text if not isinstance(text, bytes) or text[:4] == b"PK\x03\x04" else text[:200000])[:200000]
    fw = re.search(r"^\s*(firewall zone \S|security-policy\s*$|ip address-set \S|ip service-set \S|nat-policy\s*$|"
                   r"policy interzone \S)", t, re.M)
    return bool(fw and re.search(r"^\s*!Software Version V\d{3}R|^\s*sysname \S|^#\s*$", t, re.M))


def read(data, name=""):
    m = model.empty("huawei")
    try:
        _Reader(m).run(_text(data))
    except Exception as e:                               # contract: never raise on odd input
        note(m, "error", "file", f"The file could not be read completely ({type(e).__name__}); the result is incomplete.")
    return m


# ---- read ---------------------------------------------------------------------------------------------------------
class _Reader:
    def __init__(self, m):
        self.m = m
        self.addrs, self.agroups, self.svcs, self.sgroups = {}, {}, {}, {}
        self.amap, self.abad, self.smap, self.sbad, self.gen = {}, {}, {}, {}, {}
        self.zones, self.ifs, self.ipsec_if, self.inside, self.tun = {}, {}, {}, {}, {}
        self.allport = {}                                # global IP of a nat server of every port -> [its zones]
        self.default_permit, self.ospf_if = None, []     # ospf_if: (process, area, interface) from 'ospf enable'

    def lines(self, text):
        out = []
        for no, raw in enumerate(text.splitlines(), 1):
            if "---- More ----" in raw:                  # pasted from a paged console: keep what follows the backspaces
                raw = re.split(r"\x1b\[\d*D", raw)[-1].replace("---- More ----", "")
            raw = _ifjoin(re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw).rstrip())
            if raw.strip() and not re.match(r"\s*(<[^<>\s]+>|\[[^\[\]\s]+\])", raw):   # console prompts
                out.append((no, raw))
        return out

    def blocks(self, lines):
        """[(line, head, [(line, child)])]. Indented display output by indentation; a flattened copy by '#' separators
        and the known section starts."""
        indented = any(r[0] in " \t" for _, r in lines)
        out, cur = [], None
        for no, raw in lines:
            s = raw.strip()
            if s.startswith(("#", "!")):                 # '#' alone separates sections; '# text' is a comment (Ark marks)
                v = re.match(r"!Software Version (\S+)", s)
                if v:
                    self.m["version"] = v.group(1)
                if s == "#" or s.startswith("!"):
                    cur = None
                continue
            if s in ("quit", "return", "system-view"):   # a pasted script (Ark's own output) leaves views explicitly
                if raw[0] not in " \t":
                    cur = None
                continue
            # display output indents the global one-liners after '#' (' sysname X'); routes and nat servers never nest
            top = cur is None or (raw[0] not in " \t" if indented else TOP.match(s)) or \
                re.match(r"(ipv6 route-static|ip route-static|nat server) ", s)
            if top:
                cur = (no, s, [])
                out.append(cur)
            elif cur is None:
                model.unparsed(self.m, no, s, "outside any section")
            else:
                cur[2].append((no, s))
        return out

    def run(self, text):
        bl = []
        for b in self.blocks(self.lines(text)):          # a ' #' inside 'bgp' splits off its address families: join them
            if bl and re.match(r"ipv[46]-family\b", b[1]) and re.match(r"bgp \S", bl[-1][1]):
                bl[-1][2].extend([(b[0], b[1])] + b[2])
            else:
                bl.append(b)
        vs = [i for i, b in enumerate(bl) if re.match(r"switch vsys \S", b[1])]
        if vs:
            names = list(dict.fromkeys(b[1].split()[2] for b in bl[vs[0]:] if re.match(r"switch vsys \S", b[1])))
            note(self.m, "warn", "vsys", f"Virtual systems {', '.join(names)}: only the root system was read; their "
                 "configuration is not converted.")
            bl = bl[:vs[0]]
        by = lambda pat: [b for b in bl if re.match(pat, b[1])]
        for b in by(r"sysname \S"):
            self.m["hostname"] = b[1].split(None, 1)[1]
        if by(r"policy interzone ") and not by(r"security-policy$"):
            note(self.m, "error", "file", "This is a USG V300 configuration (policy interzone): its rules are not "
                 "converted. Ark reads USG6000 V500/V600 security-policy configurations.")
        self.interfaces(by(r"interface \S"))
        self.zones_(by(r"firewall zone \S"))
        self.address_sets(by(r"ip address-set \S"), by(r"(ip )?domain-set \S"))
        self.service_sets(by(r"ip service-set \S"))
        pools = self.pools(by(r"(destination-)?nat address-group \S"))
        self.nat_servers(by(r"nat server\b"))
        self.rules(by(r"security-policy$"))
        self.nat_policy(by(r"nat-policy$"), pools)
        self.routes(by(r"ip(v6)? route-static \S"))
        self.m["bgp"] = self.bgp(by(r"bgp \S"))
        self.m["ospf"] = self.ospf(by(r"ospf(\s|$)"))
        self.vpns(bl)
        self.left_out(bl)
        m = self.m
        m["interfaces"], m["zones"] = list(self.ifs.values()), list(self.zones.values())
        m["addresses"], m["addr_groups"] = list(self.addrs.values()), list(self.agroups.values())
        m["services"], m["svc_groups"] = list(self.svcs.values()), list(self.sgroups.values())
        m["users"] = list(dict.fromkeys(u for r in m["rules"] for u in r["users"]))

    # -- interfaces and zones -----------------------------------------------------------------------------------------
    def interfaces(self, bl):
        trunk, acc = {}, {"ping": "ping", "ssh": "ssh", "https": "https", "http": "http", "telnet": "telnet", "snmp": "snmp"}
        for no, head, kids in bl:
            name = head.split(None, 1)[1].strip()
            if re.match(r"(?i)null\d", name):
                continue
            kind = ("vlan" if re.search(r"\.\d+$", name) else "switch" if re.match(r"(?i)vlanif", name) else
                    "aggregate" if re.match(r"(?i)eth-trunk", name) else "loopback" if re.match(r"(?i)loopback", name)
                    else "tunnel" if re.match(r"(?i)tunnel", name) else
                    "other" if re.match(r"(?i)(dialer|virtual-template|nve|wlan|vbdif)", name) else "physical")
            i = self.ifs.setdefault(name, model.iface(name, kind=kind, parent=name.rsplit(".", 1)[0] if kind == "vlan" else "",
                                                      ip6=""))
            if kind == "switch":
                i["vlan"] = int(re.sub(r"\D", "", name) or 0) or None
            for ln, s in kids:
                t = _tok(s)
                if t[:2] == ["ip", "address"] and len(t) >= 3:
                    if t[2] == "dhcp-alloc":
                        i["mode"] = "dhcp"
                    elif t[2] == "ppp-negotiate":
                        i["mode"] = "pppoe"
                    elif len(t) >= 4 and _v4(t[2]):
                        typ, v = _ipspec([t[2], "mask", t[3]])
                        cidr = f"{t[2]}/{v.split('/')[1] if typ == 'subnet' else 32}" if typ in ("subnet", "host") else ""
                        if "sub" in t[4:]:
                            note(self.m, "warn", "interface", f"Interface {name}: secondary address {t[2]} {t[3]} is not converted.")
                        elif cidr:
                            i["ip"] = cidr
                    else:
                        note(self.m, "warn", "interface", f"Interface {name}: '{s}' is not converted.")
                elif t[0] == "shutdown":
                    i["enabled"] = False
                elif t[:2] == ["undo", "shutdown"]:
                    i["enabled"] = True
                elif t[0] in ("description", "alias") and len(t) > 1:
                    i[t[0]] = s.split(None, 1)[1]
                elif t[0] == "vlan-type" and len(t) >= 3 and t[2].isdigit():
                    i["vlan"] = int(t[2])
                elif t[0] == "eth-trunk" and len(t) > 1:
                    trunk.setdefault(t[1], []).append(name)
                elif t[0] == "service-manage" and len(t) >= 3 and t[2] == "permit":
                    i["access"].append(acc.get(t[1], t[1]))
                elif t[0] == "service-manage" or t[:2] in (["ipv6", "enable"], ["undo", "service-manage"]):
                    pass
                elif t[:2] == ["ipv6", "address"] and len(t) > 2:   # 'A/LEN' or 'A LEN'; auto, eui-64, link-local: noted
                    plen = len(t) > 3 and t[3].isdigit()
                    try:
                        n6 = ipaddress.IPv6Interface(t[2] + (f"/{t[3]}" if plen else ""))
                    except ValueError:
                        n6 = None
                    if n6 and not t[3 + plen:] and not n6.is_link_local and not i.get("ip6"):
                        i["ip6"] = str(n6)
                    else:
                        note(self.m, "warn", "interface", f"Interface {name}: '{s}' is not converted (one static global "
                             "IPv6 address per interface is carried).")
                elif t[0] in ("ospf", "ospfv3"):
                    if t[:2] == ["ospf", "enable"] and "area" in t[:-1]:
                        self.ospf_if.append((t[2] if t[2] != "area" else "1", t[t.index("area") + 1], name))
                    else:
                        model.unparsed(self.m, ln, _safe(s), f"interface {name}: OSPF setting not converted")
                elif [x.lower() for x in t[:2]] == ["ipsec", "policy"] and len(t) > 2:
                    self.ipsec_if.setdefault(t[2], name)
                elif [x.lower() for x in t[:3]] == ["ipsec", "apply", "policy"] and len(t) > 3:    # V5 / Huawei Cloud form
                    self.ipsec_if.setdefault(t[3], name)
                elif kind == "tunnel" and t[0] in ("tunnel-protocol", "source", "destination") and len(t) > 1:
                    self.tun.setdefault(name, {})[t[0]] = t[1]
                elif kind == "tunnel" and t[:2] == ["ipsec", "profile"] and len(t) > 2:
                    self.tun.setdefault(name, {})["profile"] = t[2]
                elif t[0] == "trunkport" and _trunkports(t):
                    i["members"] = list(dict.fromkeys(i["members"] + _trunkports(t)))
                elif t[:3] == ["ip", "binding", "vpn-instance"]:
                    note(self.m, "warn", "interface", f"Interface {name} is in VPN instance (VRF) {t[3] if len(t) > 3 else '?'}; "
                         "VRFs are not converted, it is read as a normal interface.")
                else:
                    model.unparsed(self.m, ln, s, f"interface {name}: not converted")
        for k, mem in trunk.items():
            t = next((x for x in self.ifs.values() if x["kind"] == "aggregate" and re.sub(r"\D", "", x["name"]) == k), None)
            if t:
                t["members"] = list(dict.fromkeys(t["members"] + mem))

    def zones_(self, bl):
        for no, head, kids in bl:
            t = _tok(head)
            zn = t[3] if len(t) > 3 and t[2] == "name" else t[2]
            z = self.zone(zn)
            for ln, s in kids:
                k = _tok(s)
                if k[:2] == ["add", "interface"] and len(k) > 2:
                    z["interfaces"].append(k[2])
                    i = self.ifs.setdefault(k[2], model.iface(k[2], ip6=""))
                    i["zone"], i["role"] = zn, i["role"] or ROLE.get(zn.lower(), "")
                elif k[:2] != ["set", "priority"]:
                    model.unparsed(self.m, ln, s, f"zone {zn}: not converted")

    def zone(self, zn):
        return self.zones.setdefault(zn, {"name": zn, "interfaces": []})

    # -- objects --------------------------------------------------------------------------------------------------------
    def uniq(self, base):
        n, i = base, 2
        while n in self.addrs or n in self.agroups or n in self.amap or n.lower() == ANY:
            n, i = f"{base}_{i}", i + 1
        return n

    def gen_addr(self, typ, value):
        k = ("a", typ, value)
        if k not in self.gen:
            name = self.uniq({"host": "h_", "subnet": "n_", "range": "r_", "fqdn": "d_"}[typ] + value.replace("/", "_"))
            self.addrs[name] = model.addr(name, typ, value)
            self.gen[k] = name
        return self.gen[k]

    def gen_svc(self, e):
        p, dst, src, it, ic, ipp = e
        k = ("s", p, str(dst), str(src), it, ic, ipp)
        if k not in self.gen:
            f = lambda lst: "_".join(str(a) if a == b else f"{a}-{b}" for a, b in lst)
            base = (f"{p}_{f(dst) or 'all'}" + (f"_src{f(src)}" if src else "") if p in ("tcp", "udp", "sctp") else
                    f"{p}_{'any' if it is None else it}" + ("" if ic is None else f"_{ic}") if p in ("icmp", "icmp6") else
                    f"ip_{ipp}" if p == "ip" else "any_proto")[:60]
            n, i = base, 2
            while n in self.svcs or n in self.sgroups or n in self.smap:
                n, i = f"{base}_{i}", i + 1
            self.svcs[n] = model.svc(n, p, dst, src, icmp_type=it, icmp_code=ic, ipproto=ipp)
            self.gen[k] = n
        return self.gen[k]

    def address_sets(self, bl, dom):
        defs = {}
        for no, head, kids in bl:
            t = _tok(head)
            if len(t) > 2:
                defs[t[2]] = (no, t[4] if len(t) > 4 and t[3] == "type" else "object", kids)
        for no, head, kids in dom:                       # [ip] domain-set name X [type object] / add domain www.example.com
            t = _tok(head)[head.startswith("ip "):]
            nm = t[2] if len(t) > 2 and t[1] == "name" else t[1]
            doms = [_tok(s)[2] for _, s in kids if _tok(s)[:2] == ["add", "domain"] and len(_tok(s)) > 2]
            key = nm if nm not in defs else f"{nm}_domain"
            self.amap[f"domain-set:{nm}"] = key
            if len(doms) == 1:
                self.addrs[key] = model.addr(key, "fqdn", doms[0])
            elif doms:
                self.agroups[key] = {"name": key, "members": [self.gen_addr("fqdn", d) for d in doms], "comment": ""}
            else:
                self.abad[f"domain-set:{nm}"] = "the domain set is empty"
        self.defs = defs
        for n in defs:
            self.aset(n, set())

    def aset(self, name, busy):
        """Model name for address-set `name` (an address, a group or ANY), or None (reason in self.abad)."""
        if name in self.amap or name in self.abad:
            return self.amap.get(name)
        d = self.defs.get(name)
        if d is None or name in busy:
            self.abad[name] = "not defined in this file" if d is None else "it contains itself"
            return None
        busy.add(name)
        no, typ, kids = d
        ents, sets, drop, comment = [], [], [], ""
        for ln, s in kids:
            t = _tok(s)
            if t[0] == "description":
                comment = s.split(None, 1)[1] if len(t) > 1 else ""
                continue
            if t[0] != "address" or len(t) < 2:
                model.unparsed(self.m, ln, s, f"address set {name}: not understood")
                continue
            t = t[2:] if t[1].isdigit() and len(t) > 2 else t[1:]
            if t[0] == "address-set" and len(t) > 1:
                r = self.aset(t[1], busy)
                (sets if r else drop).append(r or f"{t[1]} ({self.abad.get(t[1])})")
                continue
            typ_v = (None, "MAC addresses have no equivalent") if t[0] == "mac" else _ipspec(t, True)
            (ents if typ_v[0] else drop).append(typ_v if typ_v[0] else f"{' '.join(t)} ({typ_v[1]})")
        busy.discard(name)
        if drop and (ents or sets):
            note(self.m, "warn", "address", f"Address set {name}: entries {', '.join(drop)} could not be converted and were "
                 "left out (rules using it match less; for deny rules that means more traffic is allowed).")
            model.ledger(self.m, "address" if typ == "object" and len(ents) == 1 and not sets else "addr_group", name,
                         "partial", f"entries left out: {', '.join(drop)}", "Add the missing entries on the target.", line=no)
        if any(e[0] == "any" for e in ents) or ANY in sets:
            self.amap[name] = ANY
            model.ledger(self.m, "address", name, "changed", "it matches every address: rules use any", line=no)
            return ANY
        if not ents and not sets:
            self.abad[name] = f"none of its entries can be converted: {', '.join(drop)}" if drop else "it is empty"
            _gone(self.m, "warn", "address", "address", name, f"Address set {name} not converted: {self.abad[name]}.", line=no)
            return None
        if len(ents) == 1 and not sets:
            self.addrs[name] = model.addr(name, ents[0][0], ents[0][1], comment)
        else:
            self.amap[name] = name                       # reserve the name before generating members
            mem, k = list(sets), 0
            for typ_v in ents:
                k += 1
                mn = self.uniq(f"{name}_{k}")
                self.addrs[mn] = model.addr(mn, *typ_v)
                mem.append(mn)
            self.agroups[name] = {"name": name, "members": list(dict.fromkeys(mem)), "comment": comment}
            if typ == "object":
                model.ledger(self.m, "address", name, "changed", f"address set with {len(ents)} entries: carried as a "
                             f"group of {len(ents)} addresses", target=name, line=no)
        self.amap[name] = name
        return name

    def service_sets(self, bl):
        self.sdefs = {}
        for no, head, kids in bl:
            t = _tok(head)
            if len(t) > 2:
                self.sdefs[t[2]] = (no, kids)
        for n in self.sdefs:
            self.sset(n, set())

    def sset(self, name, busy):
        if name in self.smap or name in self.sbad:
            return self.smap.get(name)
        d = self.sdefs.get(name)
        if d is None:
            return self.predef(name)
        if name in busy:
            self.sbad[name] = "it contains itself"
            return None
        busy.add(name)
        no, kids = d
        ents, sets, drop, comment = [], [], [], ""
        for ln, s in kids:
            t = _tok(s)
            if t[0] == "description":
                comment = s.split(None, 1)[1] if len(t) > 1 else ""
                continue
            if t[0] != "service" or len(t) < 2:
                model.unparsed(self.m, ln, s, f"service set {name}: not understood")
                continue
            e = _svc_entry(t[2:] if t[1].isdigit() else t[1:])
            if e[0] == "set":
                r = self.sset(e[1], busy)
                (sets if r else drop).append(r or f"{e[1]} ({self.sbad.get(e[1])})")
            elif e[0]:
                ents.append(e)
            else:
                drop.append(f"{' '.join(t[1:])} ({e[1]})")
        busy.discard(name)
        if drop and (ents or sets):
            note(self.m, "warn", "service", f"Service set {name}: entries {', '.join(drop)} could not be converted and were "
                 "left out (rules using it match less).")
            model.ledger(self.m, "svc_group" if sets or len(ents) > 1 else "service", name, "partial",
                         f"entries left out: {', '.join(drop)}", "Add the missing entries on the target.", line=no)
        if any(e[0] == "any" for e in ents) or ANY in sets:
            self.smap[name] = ANY
            return ANY
        parts = self.merge(ents)
        if not parts and not sets:
            self.sbad[name] = f"none of its entries can be converted: {', '.join(drop)}" if drop else "it is empty"
            _gone(self.m, "warn", "service", "service", name, f"Service set {name} not converted: {self.sbad[name]}.", line=no)
            return None
        self.smap[name] = name
        if len(parts) == 1 and not sets:
            self.svcs[name] = dict(parts[0], name=name, comment=comment)
        else:
            mem = list(sets)
            for k, p in enumerate(parts, 1):
                n, i = f"{name}-{p['proto']}{k}", 2
                while n in self.svcs or n in self.sdefs:
                    n, i = f"{name}-{p['proto']}{k}_{i}", i + 1
                self.svcs[n] = dict(p, name=n)
                mem.append(n)
            self.sgroups[name] = {"name": name, "members": list(dict.fromkeys(mem)), "comment": comment}
        return name

    @staticmethod
    def merge(ents):
        """Service entries -> Svcs: entries of one protocol and source port join; TCP and UDP with the same ports
        become tcp-udp."""
        by, out = {}, []
        for p, dst, src, it, ic, ipp in ents:
            if p in ("tcp", "udp", "sctp"):
                k = (p, str(src))
                cur = by.setdefault(k, [p, [], src, False])
                cur[3] = cur[3] or not dst                    # one entry without ports: every port
                cur[1] += [d for d in dst if d not in cur[1]]
            else:
                out.append(model.svc("", p, icmp_type=it, icmp_code=ic, ipproto=ipp))
        ported = [model.svc("", p, [] if every else sorted(dst), src) for p, dst, src, every in by.values()]
        for s in ported:
            twin = next((x for x in ported if s["proto"] == "tcp" and x["proto"] == "udp" and x["dst"] == s["dst"]
                         and x["src"] == s["src"]), None)
            if twin:
                s["proto"] = "tcp-udp"
                ported.remove(twin)
        return ported + out

    def predef(self, name):
        """A Huawei predefined service a rule names (not defined in the file) -> model service of that name."""
        p = PRE.get(name.lower())
        if p is None:
            self.sbad[name] = "not defined in this file (a predefined service Ark does not know)"
            return None
        proto, port = p
        self.svcs[name] = model.svc(name, proto, [[port, port]] if proto in ("tcp", "udp", "tcp-udp") else [],
                                    ipproto=port if proto == "ip" else None)
        self.smap[name] = name
        return name

    def pools(self, bl):
        out = {}
        for no, head, kids in bl:
            t = _tok(head)
            dest = t[0] == "destination-nat"
            nm = t[3] if dest else t[2]
            secs = [_tok(s)[1:] for _, s in kids if _tok(s)[0] == "section"]
            secs = [x[1:] if len(x) > 1 and x[0].isdigit() and not _v4(x[0]) else x for x in secs]
            mode = next((" ".join(_tok(s)[1:]) for _, s in kids if _tok(s)[0] == "mode"), "pat")
            if not secs or not all(_v4(y) for y in secs[0][:2]):
                _gone(self.m, "warn", "nat", "address", nm, f"NAT address group {nm} not converted: it has no IPv4 section "
                      "(IPv6 pools belong to NAT66/NAT64, which is not converted).", line=no)
                continue
            typ, v = _ipspec(["range", secs[0][0], secs[0][1] if len(secs[0]) > 1 and _v4(secs[0][1]) else secs[0][0]])
            if typ is None:
                _gone(self.m, "warn", "nat", "address", nm, f"NAT address group {nm} not converted: {v}.", line=no)
                continue
            key = nm if nm not in self.addrs and nm not in self.agroups and nm not in self.amap else self.uniq(f"{nm}_pool")
            a = model.addr(key, typ, v)
            if not dest:
                a["pool"] = "overload" if mode.startswith("pat") else "one-to-one" if "no-pat" in mode else mode
            self.addrs[key] = a
            out[(dest, nm)] = key
            if len(secs) > 1:
                note(self.m, "warn", "nat", f"NAT address group {nm}: only its first section ({v}) was kept; "
                     f"{len(secs) - 1} more are not converted.")
                model.ledger(self.m, "address", key, "partial", f"only the first of {len(secs)} sections is kept", line=no)
        return out

    # -- references in rules ------------------------------------------------------------------------------------------
    def addr_ref(self, t, missing):
        """Tokens after source-/destination-address -> model address name(s)."""
        if not t:
            return []
        if t[0] in ("address-set", "domain-set") and len(t) > 1:
            out = []
            for x in t[1:]:
                key = x if t[0] == "address-set" else f"domain-set:{x}"
                r = self.aset(x, set()) if t[0] == "address-set" else self.amap.get(key)
                if r:
                    out.append(r)
                else:
                    missing.append(f"{t[0]} {x} ({self.abad.get(key, 'not defined in this file')})")
            return out
        if t[0] in ("geo-location", "mac", "user", "region", "region-group"):
            missing.append(f"{' '.join(t)} (no equivalent)")
            return []
        if t[0] == "any":
            return [ANY]
        typ, v = _ipspec(t)
        if typ is None:
            missing.append(f"{' '.join(t)} ({v})")
            return []
        return [ANY] if typ == "any" else [self.gen_addr(typ, v)]

    def svc_ref(self, t, missing):
        if not t:
            return []
        if t[0] == "protocol":
            e = _svc_entry(t)
            if e[0] is None:
                missing.append(f"service {' '.join(t)} ({e[1]})")
                return []
            return [ANY] if e[0] == "any" else [self.gen_svc(e)]
        out = []
        for x in t:
            r = ANY if x == "any" else self.sset(x, set())
            if r:
                out.append(r)
            else:
                missing.append(f"service {x} ({self.sbad.get(x, 'not defined in this file')})")
        return out

    def one(self, names, base):
        """One model address name for a NAT field: ANY, the single name, or a group of several."""
        names = [x for x in dict.fromkeys(names) if x != ANY] if ANY not in names else []
        if len(names) <= 1:
            return names[0] if names else ANY
        g = self.uniq(base)
        self.agroups[g] = {"name": g, "members": names, "comment": "Ark: made from a NAT rule's address list"}
        return g

    def policy_rules(self, bl):
        """security-policy / nat-policy blocks -> [(line, name, [(line, tokens, text)])]."""
        out = []
        for no, head, kids in bl:
            for ln, s in kids:
                t = _tok(s)
                if t[:2] == ["rule", "name"] and len(t) > 2:
                    out.append((ln, t[2], []))
                elif out:
                    out[-1][2].append((ln, t, s))
                else:
                    out.append((ln, None, [(ln, t, s)]))
        return out

    def rules(self, bl):
        k = 0
        for no, nm, lines in self.policy_rules(bl):
            if nm is None:                               # lines of the security-policy view itself
                for ln, t, s in lines:
                    if t[:3] == ["default", "action", "permit"]:
                        self.default_permit = ln
                    else:
                        model.unparsed(self.m, ln, s, "security-policy: not converted")
                continue
            k += 1
            r = {"src_if": [], "dst_if": [], "src": [], "dst": [], "src_x": [], "dst_x": [], "services": [], "users": [],
                 "profiles": {}, "action": "deny", "enabled": True, "log": False, "schedule": "", "comment": ""}
            missing, cant = [], []
            for ln, t, s in lines:
                key, rest = t[0], t[1:]
                if key in ("source-zone", "destination-zone"):
                    for z in rest:
                        if z in self.zones or z.lower() in BUILTIN:
                            self.zone(z)
                            r["src_if" if key[0] == "s" else "dst_if"].append(z)
                        else:
                            missing.append(f"zone {z} (not defined in this file)")
                elif key in ("source-address", "destination-address", "source-address-exclude", "destination-address-exclude"):
                    side = ("src" if key[0] == "s" else "dst") + ("_x" if key.endswith("exclude") else "")
                    r[side] += self.addr_ref(rest, missing)
                elif key == "service":
                    r["services"] += self.svc_ref(rest, missing)
                elif key == "action" and rest:
                    r["action"] = "accept" if rest[0] == "permit" else "deny"
                elif key in ("disable", "enable") and not rest:
                    r["enabled"] = key == "enable"
                elif key == "description":
                    r["comment"] = s.split(None, 1)[1] if rest else ""
                elif key in ("policy", "session") and rest[:1] == ["logging"]:
                    r["log"] = True
                elif key == "profile" and len(rest) >= 2:
                    r["profiles"][PROFILE.get(rest[0], rest[0])] = rest[1]
                elif key in ("user", "user-group") or key == "access-authentication":
                    r["users"] += [x for x in rest if x not in ("any", "user-group", "user")] or ([] if "any" in rest else [s])
                elif key == "time-range" and rest:
                    r["schedule"] = rest[0]
                elif key in ("application", "category", "url-category", "service-exclude", "source-mac", "destination-mac",
                             "vlan", "terminal-type", "dscp"):
                    cant.append(s)
                elif key in ("long-link", "parent-group", "rule-group", "tag", "counting", "session-aging-time"):
                    model.unparsed(self.m, ln, s, f"rule {nm}: not converted (no effect on matching)")
                else:
                    model.unparsed(self.m, ln, s, f"rule {nm}: not understood")
                    cant.append(s)
            for side in ("src", "dst"):
                x = r.pop(side + "_x")
                if x and not r[side]:
                    r[side], r[side + "_negate"] = x, True
                elif x:
                    cant.append(f"{'source' if side == 'src' else 'destination'}-address-exclude together with an include list")
            why = "; ".join(([f"it uses {', '.join(missing)}, which could not be converted and was left out of the rule"]
                             if missing else []) + ([f"it matches on {', '.join(cant)}, which has no equivalent"] if cant else []))
            lose = " It was a deny rule: traffic it blocked may now be allowed by a later rule." if r["action"] != "accept" else ""
            if why:
                note(self.m, "error" if lose else "warn", "policy", f"Rule {k} ({nm}) converted DISABLED: {why}. Review it "
                     f"before enabling.{lose}")
            rule = model.rule(k, name=nm, enabled=r["enabled"] and not why, line=no,
                              **({"disabled_why": why} if why and r["enabled"] else {}),
                              **{f: list(dict.fromkeys(r[f])) or [ANY] for f in ("src_if", "dst_if", "src", "dst", "services")},
                              **{f: r[f] for f in ("action", "log", "users", "schedule", "comment", "profiles")},
                              **{f: True for f in ("src_negate", "dst_negate") if r.get(f)})
            for f in ("src", "dst", "services"):
                if ANY in rule[f]:
                    rule[f] = [ANY]
            self.dnat_dst(rule)
            self.m["rules"].append(rule)
        if self.default_permit:
            self.m["rules"].append(model.rule("default", name="default", action="accept", enabled=False, line=self.default_permit,
                                              disabled_why="the source allows everything no rule matches (default action "
                                              "permit); enable only if that is really wanted"))
            note(self.m, "error", "policy", "security-policy has 'default action permit': everything no rule matches is "
                 "allowed. It is carried as a last any-any permit rule, written DISABLED.")
        sch = sorted({r["schedule"] for r in self.m["rules"] if r["schedule"]})
        if sch:
            note(self.m, "warn", "schedule", f"Time ranges {', '.join(sch)} limit some rules to those times; their "
                 "definitions are not converted. A target that cannot recreate them gets these rules disabled.")

    def dnat_dst(self, r):
        """A permit rule to the inside address of a nat server also names the global address (model contract)."""
        if r["action"] != "accept" or r["dst"] == [ANY]:
            return
        A = {**self.addrs}
        G = {**self.agroups}
        add = []
        for x in r["dst"]:
            for y in model.flatten(x, G):
                a = A.get(y)
                for ip, pubs in self.inside.items():         # the inside host, or a subnet/range that holds it
                    for pub, zone in (pubs if a and model.addr_contains(a, ip) else []):
                        if zone in (ANY, "") or r["src_if"] == [ANY] or zone in r["src_if"]:
                            add.append(pub)
        def gone(x):                                     # every packet to it from the rule's zones is translated first
            a = A.get(x) or {}
            zs = self.allport.get(a.get("value")) if a.get("type") == "host" else None
            return bool(zs) and ("" in zs or (ANY not in r["src_if"] and set(r["src_if"]) <= set(zs)))
        drop = [x for x in r["dst"] if gone(x)]          # a global named in the (post-NAT) rule itself never matches
        add = [x for x in dict.fromkeys(add) if x not in r["dst"]]
        if add:
            r["dst"] += add
            note(self.m, "info", "nat", f"Rule {r['id']} ({r['name']}): the global address(es) {', '.join(add)} of its "
                 "nat server were added to its destinations (Huawei rules name the inside address).")
        if drop and len(drop) < len(r["dst"]):
            r["dst"] = [x for x in r["dst"] if x not in drop]
            note(self.m, "info", "nat", f"Rule {r['id']} ({r['name']}): {', '.join(drop)} left out of its destinations: a "
                 "nat server of every port translates that address before the policy.")

    # -- NAT ----------------------------------------------------------------------------------------------------------
    def nat_servers(self, bl):
        kw = {"zone", "protocol", "global", "inside", "vrrp", "no-reverse", "unr-route", "description", "vpn-instance",
              "inside-vpn-instance"}
        for k, (no, head, kids) in enumerate(bl, 1):
            t, i, f = _tok(head)[2:], 0, {}
            name = t[0] if t and t[0] not in kw and not t[0].isdigit() else ""
            i = 1 if name else 0
            if i < len(t) and t[i].isdigit():
                f["id"], i = t[i], i + 1
            name = name or f"nat-server-{f.get('id', k)}"
            tag, cur = f"NAT server {name}", None
            while i < len(t):
                x = t[i]
                if x == "description":
                    f["description"] = " ".join(t[i + 1:])
                    break
                if x in kw:
                    cur = x
                    f.setdefault(x, [])
                else:
                    f.setdefault(cur or "?", []).append(x)
                i += 1
            gone = lambda msg: _gone(self.m, "warn", "nat", "nat", name, f"{tag} not converted: {msg}.", "manual", no)
            if "vpn-instance" in f or "inside-vpn-instance" in f:
                gone("it uses a VPN instance (VRF)")
                continue
            g, ins = f.get("global") or [], f.get("inside") or []
            if any(":" in x for x in g + ins):
                gone("IPv6 NAT (NAT66 / NPTv6 / NAT64) is not converted")
                continue
            try:
                if g[:1] == ["interface"]:
                    gip, gport = "interface", _ports(g[2:])
                else:
                    gips = [x for x in g if _v4(x)]
                    gip, gport = gips, _ports(g[len(gips):])
                iips = [x for x in ins if _v4(x)]
                iport = _ports(ins[len(iips):])
            except ValueError as e:
                gone(str(e))
                continue
            if not iips or not gip:
                gone("its global or inside address is missing")
                continue
            proto = (f.get("protocol") or [""])[0].lower()
            if proto and not (proto in ("tcp", "udp") or proto.isdigit()):
                gone(f"protocol {proto} is not converted")
                continue
            proto = {"6": "tcp", "17": "udp"}.get(proto, proto)
            sp = [_ipspec(["range", x[0], x[-1]]) for x in ([] if gip == "interface" else [gip]) + [iips]]
            if any(x[0] is None for x in sp):
                gone(next(x[1] for x in sp if x[0] is None))
                continue
            orig, real = ("interface" if gip == "interface" else self.gen_addr(*sp[0])), self.gen_addr(*sp[-1])
            pstr = lambda p: "" if not p else str(p[0][0]) if len(p) == 1 or p[0] == p[-1] else f"{p[0][0]}-{p[-1][0]}"
            zone = (f.get("zone") or [""])[0]
            if zone:
                self.zone(zone)
            static = not proto and "no-reverse" not in f
            n = model.nat(name, "static" if static else "dnat", in_if=g[1] if gip == "interface" and len(g) > 1 else zone or ANY,
                          orig_dst=orig, trans_dst=real, proto=proto, orig_port=pstr(gport), trans_port=pstr(iport) or pstr(gport),
                          comment=f.get("description", ""), line=no)
            if gip == "interface" and zone:
                note(self.m, "info", "nat", f"{tag}: uses the address of {g[1]}; its zone {zone} is not kept.")
            self.m["nat"].append(n)
            if orig != "interface" and len(iips) == 1:
                self.inside.setdefault(iips[0], []).append((orig, zone))
            if orig != "interface" and len(gip) == 1 and not proto and not gport:
                self.allport.setdefault(gip[0], []).append(zone)

    def nat_policy(self, bl, pools):
        for no, nm, lines in self.policy_rules(bl):
            if nm is None:
                continue
            f, missing = {"src_if": [], "dst_if": [], "src": [], "dst": [], "services": []}, []
            act, out_if, on, comment = None, "", True, ""
            for ln, t, s in lines:
                key, rest = t[0], t[1:]
                if key in ("source-zone", "destination-zone"):
                    f["src_if" if key[0] == "s" else "dst_if"] += rest
                    for z in rest:
                        self.zone(z)
                elif key == "egress-interface" and rest:
                    out_if = rest[0]
                elif key in ("source-address", "destination-address"):
                    f["src" if key[0] == "s" else "dst"] += self.addr_ref(rest, missing)
                elif key == "service":
                    f["services"] += self.svc_ref(rest, missing)
                elif key == "action":
                    act = rest
                elif key in ("disable", "enable"):
                    on = key == "enable"
                elif key == "description":
                    comment = s.split(None, 1)[1] if rest else ""
                else:
                    missing.append(f"'{s}'")
            tag = f"NAT policy rule {nm}"
            gone = lambda msg: _gone(self.m, "warn", "nat", "nat", nm, f"{tag} not converted: {msg}.", "manual", no)
            if missing:
                gone(f"it uses {', '.join(missing)}, which could not be converted")
                continue
            if any(model.family(self.addrs.get(y) or {}) == 6 for x in f["src"] + f["dst"] for y in model.flatten(x, self.agroups)):
                gone("it translates IPv6 addresses; IPv6 NAT (NAT66 / NPTv6 / NAT64) is not converted")
                continue
            if len(f["src_if"]) > 1 or len(f["dst_if"]) > 1:
                note(self.m, "warn", "nat", f"{tag} lists several zones ({', '.join(f['src_if'] + f['dst_if'])}); it is "
                     "carried for any zone on that side: check it.")
            svc = [x for x in f["services"] if x != ANY]
            proto = port = ""
            if len(svc) == 1 and self.svcs.get(svc[0], {}).get("proto") in ("tcp", "udp", "tcp-udp") and \
                    len(self.svcs[svc[0]]["dst"]) == 1:
                s0 = self.svcs[svc[0]]
                proto, port = s0["proto"], f"{s0['dst'][0][0]}" + (f"-{s0['dst'][0][1]}" if s0['dst'][0][1] != s0['dst'][0][0] else "")
            elif svc:
                gone(f"its services {', '.join(svc)} are not one TCP/UDP port range")
                continue
            base = dict(enabled=on, in_if=f["src_if"][0] if len(f["src_if"]) == 1 else ANY,
                        out_if=out_if or (f["dst_if"][0] if len(f["dst_if"]) == 1 else ANY),
                        orig_src=self.one(f["src"], f"{nm}_src"), orig_dst=self.one(f["dst"], f"{nm}_dst"), proto=proto,
                        orig_port=port, comment=comment, line=no)
            a = act or []
            if a[:1] == ["no-nat"]:
                self.m["nat"].append(model.nat(nm, "identity", **base))
            elif a[:2] in (["source-nat", "easy-ip"], ["nat", "easy-ip"]):      # 'nat easy-ip': V5 / USG6600 V100 form
                self.m["nat"].append(model.nat(nm, "snat", trans_src="interface", **base))
            elif a[:2] == ["source-nat", "address-group"] and len(a) > 2 and (False, a[2]) in pools and len(a) == 3:
                self.m["nat"].append(model.nat(nm, "snat", trans_src=pools[(False, a[2])], **base))
            elif a[:4] == ["destination-nat", "static", "address-to-address", "address"] and len(a) in (5, 6) and _v4(a[4]) \
                    and base["orig_dst"] != ANY:
                self.m["nat"].append(model.nat(nm, "dnat", trans_dst=self.gen_addr("host", a[4]),
                                               trans_port=a[5] if len(a) > 5 else "", **base))
            else:
                gone(f"action '{' '.join(a) or '(none)'}' is not converted")

    # -- routes and IPsec ---------------------------------------------------------------------------------------------
    def routes(self, bl):
        for no, head, kids in bl:
            t = _tok(head)[2:]
            k = lambda msg, dst="?", gw="", dev="": _gone(self.m, "warn", "route", "route", model.key_of(
                "route", {"dst": dst, "gateway": gw, "interface": dev}), f"Static route '{head}' not converted: {msg}.", "manual", no)
            if t[:1] == ["vpn-instance"]:
                k("it belongs to a VPN instance (VRF)", f"{t[2]}/{t[3]}" if len(t) > 3 else "?")
                continue
            v6 = head.startswith("ipv6")                 # ipv6 route-static DST LEN [IF] [NEXTHOP] [preference N] ...
            hop = (lambda x: model.family(x) == 6) if v6 else _v4
            if len(t) < 3 or not hop(t[0]):
                k("it is not understood" if v6 else "it is not an IPv4 route")
                continue
            typ, v = _ipspec([t[0], t[1]] if v6 else [t[0], "mask", t[1]])
            if typ is None:
                k(v)
                continue
            dst = "0.0.0.0/0" if typ == "any" else v if typ == "subnet" else f"{v}/{128 if v6 else 32}"
            i, dev, gw, pref, desc = 2, "", "", 60, ""
            if i < len(t) and not hop(t[i]) and t[i] not in ("preference", "description", "tag", "vpn-instance"):
                dev, i = t[i], i + 1
            if i < len(t) and hop(t[i]):
                gw, i = str(ipaddress.ip_address(t[i])), i + 1
            while i < len(t):
                if t[i] == "preference" and i + 1 < len(t) and t[i + 1].isdigit():
                    pref, i = int(t[i + 1]), i + 2
                elif t[i] == "description":
                    desc = " ".join(t[i + 1:])
                    break
                elif t[i] == "vpn-instance":
                    gw = ""
                    break
                else:
                    i += 1
            if re.match(r"(?i)null\d", dev):
                k("it is a blackhole (NULL0) route; add one on the target if it is needed (Huawei uses them for NAT "
                  "addresses)", dst, gw, dev)
                continue
            if not dev and not gw:
                k("it has no next hop", dst)
                continue
            self.m["routes"].append(dict(model.route(dst, gw, dev, pref, True, desc), line=no))

    def vpns(self, bl):
        get = lambda pat: [b for b in bl if re.match(pat, b[1])]
        kv = lambda kids: [(_tok(s), s) for _, s in kids]
        acl = {}
        for no, head, kids in get(r"acl\b"):
            t = _tok(head)
            num = next((x for x in t[1:] if x.isdigit()), None)
            nets = [(_acl_net(k, "source"), _acl_net(k, "destination")) for k, x in kv(kids) if k[:1] == ["rule"] and "permit" in k]
            nets = [x for x in nets if None not in x]
            for key in (num, t[2] if len(t) > 2 and t[1] == "name" else None):
                if key:
                    acl[key] = nets
        props = {}
        for no, head, kids in get(r"ike proposal \S"):
            d = {}
            for k, s in kv(kids):
                if k[0] in ("encryption-algorithm", "authentication-algorithm", "integrity-algorithm") and len(k) > 1:
                    d.setdefault(k[0], k[1])
                elif k[0] == "dh" and len(k) > 1:
                    d["dh"] = re.sub(r"\D", "", k[1])
                elif k[:2] == ["sa", "duration"] and len(k) > 2 and k[2].isdigit():
                    d["life"] = int(k[2])
            props[_tok(head)[2]] = d
        peers = {}
        for no, head, kids in get(r"ike peer \S"):
            d = {"ike": 2, "psk": False}
            for k, s in kv(kids):
                if k[0] == "pre-shared-key":
                    d["psk"] = True
                elif k[0] == "ike-proposal" and len(k) > 1:
                    d["prop"] = k[1]
                elif k[0] == "remote-address" and len(k) > 1:
                    d["peer"] = next((x for x in k[1:] if _v4(x)), k[-1])
                elif k[:2] == ["undo", "version"] and k[2:3] == ["2"]:
                    d["ike"] = 1
                elif k[0] == "exchange-mode" and len(k) > 1:
                    d["mode"] = k[1]
            peers[_tok(head)[2]] = d
        isp = {}
        for no, head, kids in get(r"ipsec proposal \S"):
            d = {}
            for k, s in kv(kids):
                if k[:1] == ["esp"] and len(k) > 2:
                    d[k[1]] = k[2]
            isp[_tok(head)[2]] = d
        def add(name, iface, d, kids, nets, peer_ip="", local_ip="", comment=""):
            peer = peers.get((d.get("ike-peer") or [""])[0], {})
            p1, p2 = props.get(peer.get("prop"), {}), isp.get((d.get("proposal") or [""])[0], {})
            fp = lambda e, h: f"{ENC_IN[e]}-{HASH_IN[h]}" if e in ENC_IN and h in HASH_IN else f"{e}-{h}"
            life2 = next((int(k[3]) for k, _ in kv(kids) if k[:3] == ["sa", "duration", "time-based"] and k[3:4]
                          and k[3].isdigit()), None)
            self.m["vpns"].append({
                "name": name, "interface": iface, "peer": peer_ip or peer.get("peer", ""), "ike": peer.get("ike", 2),
                "p1": [fp(p1.get("encryption-algorithm", "default"), p1.get("authentication-algorithm", "default"))] if p1 else [],
                "p2": [fp(p2.get("encryption-algorithm", "default"), p2.get("authentication-algorithm", "default"))] if p2 else [],
                "dh": [p1["dh"]] if p1.get("dh") else [], "local": list(dict.fromkeys(a for a, _ in nets)),
                "remote": list(dict.fromkeys(b for _, b in nets)), "psk": peer.get("psk", False), "comment": comment,
                # optional keys (model.py); None / "" = not set, so the device default, which a Huawei target shares
                "pfs": re.sub(r"\D", "", (d.get("pfs") or [""])[0]), "life1": p1.get("life"), "life2": life2,
                "mode": peer.get("mode"), "local_ip": local_ip or next((x for x in (d.get("local-address") or []) +
                                                                        (d.get("tunnel") or [])[1:2] if _v4(x)), "")})
            note(self.m, "warn", "vpn", f"IPsec {comment or 'policy ' + name} read as a summary only - pre-shared keys and "
                 "certificates are never carried over.")

        pols = get(r"ipsec policy \S+ \d+")
        multi = {}
        for b in pols:
            multi[_tok(b[1])[2]] = multi.get(_tok(b[1])[2], 0) + 1
        for no, head, kids in pols:
            t = _tok(head)
            pname, seq = t[2], t[3]
            name = pname if multi[pname] == 1 else f"{pname}-{seq}"
            d = {k[0]: k[1:] for k, s in kv(kids) if k}
            if "isakmp" not in t or "template" in t or "manual" in t:
                _gone(self.m, "warn", "vpn", "vpn", name, f"IPsec policy {name} not converted: only isakmp policies with a "
                      "fixed peer are read (templates/dial-up and manual SAs are not).", "manual", no)
                continue
            add(name, self.ipsec_if.get(pname, ""), d, kids, acl.get((d.get("security") or ["", ""])[-1], []))
        # route-based: 'interface TunnelN / tunnel-protocol ipsec / source / destination / ipsec profile P' (USG6000E,
        # Huawei Cloud); the Vpn takes the tunnel's name, as FortiGate models them, and its selectors are any/any
        profs = {_tok(b[1])[2]: b for b in get(r"ipsec profile \S")}
        used = set()
        for tname, tu in self.tun.items():
            prof = tu.get("profile")
            if prof not in profs or tu.get("tunnel-protocol") != "ipsec":
                continue
            used.add(prof)
            no, head, kids = profs[prof]
            src = tu.get("source", "")
            bind = src if src in self.ifs else next((n for n, i in self.ifs.items() if i["kind"] != "tunnel" and
                                                     i["ip"].split("/")[0] == src), "")
            self.ifs[tname]["parent"] = bind
            add(tname, bind, {k[0]: k[1:] for k, s in kv(kids) if k}, kids, [("0.0.0.0/0", "0.0.0.0/0")],
                tu.get("destination", "") if _v4(tu.get("destination", "")) else "", src if _v4(src) else "",
                f"tunnel {tname} (ipsec profile {prof})")
        for p in sorted(set(profs) - used):
            _gone(self.m, "warn", "vpn", "vpn", p, f"IPsec profile {p} not converted: no 'tunnel-protocol ipsec' Tunnel "
                  "interface uses it.", "manual", profs[p][0])

    # -- dynamic routing (model.py: m["bgp"], m["ospf"]) ---------------------------------------------------------------
    def bgp(self, bl):
        """bgp ASN / router-id / peer IP as-number|description|connect-interface|ebgp-max-hop|ignore, then
        ipv4-family / ipv6-family unicast: network, import-route, peer IP enable. Passwords are never read."""
        if not bl:
            return None
        no, head, kids = bl[0]
        asn = (_tok(head) + [""])[1]
        b = {"asn": int(asn) if asn.isdigit() else asn, "router_id": "", "neighbors": [], "networks": [], "redistribute": []}
        nb, fam, ok, left = {}, "ipv4-family unicast", True, []    # the bgp view itself is IPv4 unicast
        red = {"direct": "connected", "static": "static", "ospf": "ospf"}
        for ln, s in kids:
            k = _tok(s)
            if k[0] in ("ipv4-family", "ipv6-family"):
                fam = " ".join(k)
                ok = fam in ("ipv4-family unicast", "ipv6-family unicast")
                if not ok:
                    left.append(f"address family '{fam}' (VPN instances / other families)")
                continue
            if not ok:
                continue                                 # inside a family Ark does not read (said once above)
            v6 = fam.startswith("ipv6")
            if k[0] == "router-id" and len(k) > 1:
                b["router_id"] = k[1]
            elif k[0] == "peer" and len(k) > 2 and model.family(k[1]):
                ip, what, arg = str(ipaddress.ip_address(k[1])), k[2], k[3:]
                p = nb.setdefault(ip, {"ip": ip, "remote_as": None, "description": "", "update_source": "", "shutdown": False,
                                       "ebgp_multihop": 0})
                if what == "as-number" and arg:
                    p["remote_as"] = int(arg[0]) if arg[0].isdigit() else arg[0]
                elif what == "description" and arg:
                    p["description"] = s.split(" description ", 1)[-1].strip()
                elif what == "connect-interface" and arg:
                    p["update_source"] = arg[0]
                elif what == "ebgp-max-hop":
                    p["ebgp_multihop"] = int(arg[0]) if arg and arg[0].isdigit() else 255     # VRP default hop count
                elif what == "ignore":
                    p["shutdown"] = True
                elif what != "enable":
                    left.append(_safe(s) + (" (keys are never read)" if what in ("password", "keychain") else ""))
            elif k[0] == "network" and len(k) > 1:
                typ, v = _ipspec(k[1:3] if v6 else [k[1], "mask", k[2]] if len(k) > 2 else [])
                if typ is None:
                    left.append(f"{s} (no mask)" if len(k) < 3 else f"{s} ({v})")
                else:
                    b["networks"].append("0.0.0.0/0" if typ == "any" else v if typ == "subnet" else f"{v}/{128 if v6 else 32}")
            elif k[0] == "import-route" and len(k) > 1 and k[1] in red and "route-policy" in k:
                left.append(f"'{s}': not carried (written without its route-policy it would import every {k[1]} route)")
            elif k[0] == "import-route" and len(k) > 1 and k[1] in red:
                b["redistribute"] = list(dict.fromkeys(b["redistribute"] + [red[k[1]]]))
                if len(k) > 2 + (k[1] == "ospf"):
                    left.append(f"'{s}': only the protocol is carried (cost / type not carried)")
            elif s not in ("undo synchronization",):
                left.append(_safe(s))
        for ip, p in nb.items():
            if p["remote_as"] is None:
                left.append(f"peer {ip} (its AS comes from a peer group; peer groups are not converted)")
            else:
                b["neighbors"].append(p)
        b["networks"] = list(dict.fromkeys(b["networks"]))
        if left:
            b["lost"] = "; ".join(left)[:1500]
        self.routing_note("bgp", str(b["asn"]), f"BGP AS {b['asn']}", left + [f"BGP process {x[1]}" for x in bl[1:]], no)
        return b

    def ospf(self, bl):
        """ospf [N] [router-id X] / import-route / silent-interface / area A / network ADDR WILDCARD, plus interface
        'ospf enable N area A'. OSPF in a VPN instance and further processes are noted."""
        main = [b for b in bl if not re.search(r"\bvpn-instance\b", b[1])]
        for no, head, kids in [b for b in bl if b not in main[:1]]:
            _gone(self.m, "warn", "routing", "ospf", head, f"'{head}' not converted: Ark carries one OSPF process (outside "
                  "VPN instances).", "manual", no)
        if not main:
            return None
        no, head, kids = main[0]
        t = _tok(head)
        pid = t[1] if len(t) > 1 and t[1].isdigit() else "1"
        o = {"router_id": t[t.index("router-id") + 1] if "router-id" in t[:-1] else "", "areas": [], "passive": [],
             "redistribute": []}
        areas, area, left = {}, None, []
        red = {"direct": "connected", "static": "static", "bgp": "bgp"}

        def get(a):
            aid = _area(a)
            if aid and aid not in areas:
                areas[aid] = {"id": aid, "networks": [], "interfaces": []}
                o["areas"].append(areas[aid])
            return areas.get(aid)
        for ln, s in kids:
            k = _tok(s)
            if k[0] == "area" and len(k) > 1:
                area = get(k[1])
                if area is None:
                    left.append(f"area {k[1]} (id not understood)")
            elif k[0] == "network" and len(k) > 2 and area is not None:
                typ, v = _ipspec(k[1:3])                 # 'network 10.0.0.0 0.0.0.255': a wildcard
                if typ is None:
                    left.append(f"area {area['id']} {s} ({v})")
                else:
                    area["networks"].append("0.0.0.0/0" if typ == "any" else v if typ == "subnet" else f"{v}/32")
            elif k[0] == "import-route" and len(k) > 1 and k[1] in red and "route-policy" in k:
                left.append(f"'{s}': not carried (written without its route-policy it would import every {k[1]} route)")
            elif k[0] == "import-route" and len(k) > 1 and k[1] in red:
                o["redistribute"] = list(dict.fromkeys(o["redistribute"] + [red[k[1]]]))
                if len(k) > 2:
                    left.append(f"'{s}': only the protocol is carried (cost / type not carried)")
            elif k[0] == "silent-interface" and len(k) > 1:
                o["passive"] += list(self.ifs) if k[1] == "all" else [k[1]]
            elif k[:2] == ["undo", "silent-interface"] and len(k) > 2:
                o["passive"] = [x for x in o["passive"] if x != k[2]]
            elif area is not None and k[0] in ("stub", "nssa"):
                area["type"] = k[0]
                if len(k) > 1:
                    left.append(f"area {area['id']}: {_safe(s)} (only the area type is carried)")
            elif area is not None and k[0] in ("authentication-mode",):
                left.append(f"area {area['id']} authentication (keys are never read)")
            else:
                left.append((f"area {area['id']}: " if area else "") + _safe(s))
        for p, a, ifn in self.ospf_if:
            if p == pid and get(a) is not None:
                get(a)["interfaces"].append(ifn)
        o["passive"] = list(dict.fromkeys(o["passive"]))
        if left:
            o["lost"] = "; ".join(left)[:1500]
        self.routing_note("ospf", o["router_id"] or "ospf", f"OSPF process {pid}", left, no)
        return o

    def routing_note(self, kind, name, tag, left, no):
        """Ledger row and notes for a dynamic routing section the reader carried (partial when something is left out)."""
        if left:
            note(self.m, "warn", "routing", f"{tag}: not converted: {'; '.join(left)[:1500]}.")
        note(self.m, "info", "routing", f"{tag}: read as a basic section. Passwords and keys are never read: set "
             "neighbor authentication on the target if the source uses it.")
        model.ledger(self.m, kind, name, "partial" if left else "converted", "left out: " + "; ".join(left)[:1500] if left
                     else "", "Recreate what was left out on the target." if left else "", line=no)

    def left_out(self, bl):
        done = re.compile(r"(interface|firewall zone|ip address-set|ip service-set|(ip )?domain-set|security-policy|nat-policy|"
                          r"(destination-)?nat address-group|nat server|ip route-static|ike proposal|ike peer|ipsec proposal|"
                          r"ipsec policy|ipsec profile|acl|sysname|return|time-range|policy interzone|ipv6 route-static|"
                          r"ipv6\s*$|bgp|ospf)\b")
        warn = {"ospfv3": "Dynamic routing (OSPFv3, IPv6)", "rip": "Dynamic routing (RIP/RIPng)",
                "isis": "Dynamic routing (IS-IS)", "policy-based-route": "Policy-based routes", "hrp": "Hot standby (HRP)",
                "route-policy": "Route policies (route-maps)", "ip ip-prefix": "IP prefix lists",
                "ip ipv6-prefix": "IPv6 prefix lists", "ip community-filter": "BGP community filters",
                "ip as-path-filter": "BGP AS-path filters", "ip vpn-instance": "VPN instances (VRFs)",
                "ipv6": "IPv6 settings", "nat64": "NAT64", "nat66": "NAT66 / NPTv6", "ip pool": "Address pools"}
        other, rest = {}, set()
        for no, head, kids in bl:
            if done.match(head):
                continue
            k = next((w for w in warn if head.startswith(w)), None)
            if k:
                other.setdefault(warn[k], 0)
                other[warn[k]] += 1
            else:
                rest.add(" ".join(_tok(head)[:2]))
        for what, n in other.items():
            note(self.m, "warn", "other", f"{what} not converted; recreate on the target if needed.")
        rest = sorted(rest)
        if rest:
            note(self.m, "info", "other", f"{len(rest)} other sections are not converted (system, management, logging, "
                 f"profiles...): {', '.join(rest[:25])}{' ...' if len(rest) > 25 else ''}.")


# ---- write ----------------------------------------------------------------------------------------------------------
OPTIONS = {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"}   # what write() honours (migrate.live)
VENDOR = {"fortigate": "FortiGate", "sophos": "Sophos", "asa": "ASA", "huawei": "Huawei"}
PUB_PORT = ("sophos", "sonicwall")                       # source rules name a port forward's public port (research sophos.md)
SEV = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "skipped")   # ledger: most serious last
PARTS = (("01-interfaces", ("interface",)), ("02-zones", ("zone",)), ("03-address-sets", ("address",)),
         ("04-service-sets", ("service",)), ("05-nat-address-groups", ("pool",)), ("06-routes", ("route", "routing")),
         ("07-security-policy", ("security-policy",)), ("08-nat", ("nat-policy", "nat-server")), ("09-ipsec", ("ipsec",)))
WRAP = ("security-policy", "nat-policy")
OBJ_SECS = ("address", "service", "pool")
DESC = 127                                               # description length written (conservative)
MGMT = re.compile(r"mgmt|management|^(GigabitEthernet|GE)0/0/0$", re.I)
ACCESS = {"ping": "ping", "icmp": "ping", "ssh": "ssh", "https": "https", "webadmin": "https", "http": "http",
          "snmp": "snmp", "telnet": "telnet"}
HW_ENC = {"des": "des", "3des": "3des", "aes128": "aes-128", "aes192": "aes-192", "aes256": "aes-256"}
HW_HASH = {"md5": "md5", "sha1": "sha1", "sha256": "sha2-256", "sha384": "sha2-384", "sha512": "sha2-512"}
HW_INTEG = {"md5": "hmac-md5-96", "sha1": "hmac-sha1-96"}   # IKEv2 integrity; sha2: hmac-sha2-256... (confirmed)
HW_DH = ("1", "2", "5", "14", "15", "19", "20", "21")    # 15: Huawei Cloud USG guide (fixtures/huawei/extra)


def _txt(s, n):
    """Free text safe to paste: ASCII, no '?' (VRP help), quotes or control characters."""
    return re.sub(r"\s+", " ", re.sub(r'[?"\x00-\x1f\x7f]|[^\x00-\x7f]', " ", str(s or ""))).strip()[:n]


def _span(v):
    try:
        if "-" in v:
            a, b = (ipaddress.IPv4Address(x.strip()) for x in v.split("-"))
            return (a, b) if a <= b else None
        n = ipaddress.IPv4Network(v, strict=False)
        return n.network_address, n.broadcast_address
    except ValueError:
        return None


def _version():
    main = sys.modules.get("__main__")
    if getattr(main, "APP", "") == "Ark":
        return main.VERSION
    try:
        import app
        return app.VERSION
    except Exception:
        return ""


def write(m, opts=None):
    """-> {"files": [combined script, NN-section files..., README-load-order.txt] (all kind "script"), "notes", "stats",
    "ledger", "renames", "vpn_keys": [tunnels whose typed key is in the output]}."""
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "huawei.txt", "content": "", "kind": "script"}], "stats": {}, "ledger": [],
                "notes": [{"level": "error", "area": "output", "msg": f"The Huawei script could not be written "
                           f"({type(e).__name__}: {e}). Nothing was produced; report this file."}]}


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts, self.notes = m, opts, []
        self.L, self.rows, self.keyed, self.omitted = {"ledger": []}, {}, [], set()
        self.skip, self.keys = set(opts.get("skip_sections") or ()), opts.get("vpn_keys") or {}
        self.exists = {(k, model.key_of(k, o)) for lst, k in model.LISTS.items() for o in m.get(lst) or [] if o.get("exists")}
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port", "")).strip()}
        self.A, self.S = model.index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.zones = {z["name"]: z for z in m["zones"]}
        self.taken_a, self.taken_s, self.taken_p, self.taken_r = {"any"}, set(PRE), set(), set()
        self.taken_z, self.taken_n, self.taken_v = set(BUILTIN) | {"any"}, set(), set()
        self.port_of, self.zone_of_if, self.zmem, self.tz, self.vpn_zone = {}, {}, {}, {}, {}
        self.aname, self.sname, self.pname, self.pub, self.ip_port = {}, {}, {}, {}, {}
        self.cli = {k: [] for _, secs in PARTS for k in secs}

    # -- bookkeeping (as fortigate_ir) ----------------------------------------------------------------------------------
    def say(self, level, area, msg, lk=None, status="", action="", target=""):
        self.notes.append({"level": level, "area": area, "msg": msg})
        if lk and status:
            self.add(lk, status, msg, action, target, err=level == "error")

    def add(self, lk, status, reason="", action="", target="", line=None, err=False):
        row = model.ledger(self.L, lk[0], lk[1], status, reason, action, target, line)
        if err:                                          # marked # Error: even when only changed/partial
            row["err"] = True
        self.rows.setdefault((lk[0], row["name"]), []).append(row)

    def fit(self, kind, name, taken, lk=None):
        src = str(name)
        n, why = _names.fit("huawei", kind, src, taken)
        if n != src and lk:
            model.rename(self.m, lk[0], src, n)
            self.add(lk, "changed", f"renamed '{src}' to '{n}': {why.rsplit(': ', 1)[1]}", target=n)
        return n

    def omit(self, sec, lk):
        if sec in ("interface", "zone") and "interfaces" in self.skip:
            return "not selected (interfaces unticked): it must exist on the target as named"
        if sec in OBJ_SECS and "objects" in self.skip:
            return "not selected (objects unticked): it must exist on the target with this name"
        return "already on the target (delta export): not written" if lk in self.exists else ""

    def marks(self, lk, seen):
        if lk is None or lk in seen or lk in self.omitted:
            return []
        seen.add(lk)
        out = []
        for r in self.rows.get(lk, []):
            if r["status"] not in ("converted", "skipped"):
                warn = r["status"] in ("changed", "partial") and not r.get("err") or r["reason"] == "disabled in the source"
                out.append(f"# {'Warning' if warn else 'Error'}: " + _txt(r["reason"], 2000))
        return list(dict.fromkeys(out))

    def block(self, sec, seen):
        body, out = self.cli.get(sec) or [], []
        for k, lines, lk in body:
            out += self.marks(lk, seen)
            if k is not None:
                out += lines
        if sec in WRAP and any(k is not None for k, _, _ in body):
            out = [sec] + out + ["quit"]
        return "".join(l + "\n" for l in out)

    def run(self):
        self.interfaces()
        self.zones_()
        self.vpns()
        self.routing()
        self.nat_servers()
        self.cli["security-policy"] += self.rules()     # after the IKE/ESP and routing rules put first
        self.nat_rules()
        self.routes()
        self.carry()
        renamed = []
        for sec, body in self.cli.items():               # left out by an option or the delta export, each with a row
            for j, (k, lines, lk) in enumerate(body):
                why = k is not None and self.omit(sec, lk)
                if why and sec in OBJ_SECS and (lk is None or (lk not in self.exists and k != lk[1])):
                    renamed.append(f"{lk[1]} -> {k}" if lk else k)
                    continue                             # a new or Ark-made name cannot be on the target yet: written anyway
                if why:
                    body[j] = (None, None, lk)
                    self.omitted.add(lk)
                    if lk:
                        self.add(lk, "skipped", why)
        if renamed:
            self.say("warn", "objects", f"Objects are unticked, but {len(renamed)} are renamed or made by Ark, so the target "
                     f"cannot have them yet: they are written anyway ({', '.join(renamed[:20])}{' ...' if len(renamed) > 20 else ''}).")
        self.fill()
        stats = {k: sum(1 for e in v if e[0] is not None) for k, v in self.cli.items()}
        stats = {k: v for k, v in stats.items() if v}
        stats["rules_disabled"] = sum(1 for k, l, _ in self.cli["security-policy"] if k is not None and "  disable" in l)
        host = re.sub(r"[^\w.-]", "_", self.m.get("hostname") or "") or self.m.get("vendor", "source")
        if not any(e[0] is not None for v in self.cli.values() for e in v):
            self.say("error", "output", "Nothing could be written: map at least one interface.")
        led = []
        for rs in self.rows.values():
            r = max(rs, key=lambda x: (SEV.index(x["status"]), bool(x.get("err"))))   # an Error row keeps its reason
            r = {k: v for k, v in r.items() if k != "err"}
            led.append(dict(r, target=r["target"] or next((x["target"] for x in rs if x["target"]), ""),
                            line=r["line"] if r["line"] is not None else next((x["line"] for x in rs if x["line"] is not None), None)))
        return {"files": self.files(host, stats), "notes": self.notes, "stats": stats, "ledger": led,
                "renames": self.m.get("renames") or {}, "vpn_keys": list(self.keyed)}

    def fill(self):
        for x, n in self.pub.items():
            lk = ("addr_group" if x in self.agroups else "address", x)
            if lk not in self.rows:
                self.add(lk, "changed", f"global address of a nat server: Huawei rules use the inside address {n['trans_dst']}")
        for lst, kind in model.LISTS.items():
            for o in self.m.get(lst) or []:
                lk = (kind, model.key_of(kind, o))
                if lk in self.rows:
                    continue
                if lk in self.exists:
                    st, why, act = "skipped", "already on the target (delta export): not written", ""
                elif kind == "interface":
                    st, why, act = "skipped", "left out in the port map", ""
                elif kind == "zone":
                    st, why, act = "skipped", "none of its interfaces is mapped", ""
                else:
                    st, why, act = "manual", "not in the output; see the notes", "Create it on the target if needed."
                self.add(lk, st, why, act)

    def header(self, stats, err, warn):
        s, o = self.m, self.opts
        src = " ".join(str(x) for x in (s.get("hostname"), VENDOR.get(s.get("vendor"), s.get("vendor")), s.get("version")) if x)
        val = lambda v: "/".join(map(str, v)) or "none" if isinstance(v, list) else {True: "on", False: "off"}.get(v, v)
        opt = [f"{k}={val(o[k])}" for k in ("skip_sections", "keep_names", "iface_disabled") if k in o]
        lines = [f"Ark {_version()} - Huawei USG VRP CLI script (USG6000/6000E/6000F V500/V600, root system)",
                 f"Source: {src or 'unknown'}"] + ([f"Date: {o['date']}"] if o.get("date") else []) + \
                (["Options: " + ", ".join(opt)] if opt else []) + \
                ["Contents: " + ", ".join(f"{k} {v}" for k, v in stats.items() if v),
                 f"{err} errors and {warn} warnings are marked in the files.",
                 "Search this file for lines starting with # Error: and # Warning: before loading.",
                 "Lines starting with # are comments. Nothing is saved until you run: save"]
        return "".join(f"# {_txt(l, 1000)}\n" for l in lines).replace("Ark  -", "Ark -") + "\n"

    def files(self, host, stats):
        parts = [(n, "".join(self.block(s, seen) for s in secs), sum(1 for s in secs for e in self.cli.get(s) or [] if e[0] is not None))
                 for n, secs in PARTS for seen in [set()]]
        parts = [p for p in parts if p[1]]
        text, main = "".join(b for _, b, _ in parts), f"{host}-to-huawei.txt"
        if not text:
            return [{"name": main, "content": "", "kind": "script"}]
        head = self.header(stats, len(re.findall(r"^# Error:", text, re.M)), len(re.findall(r"^# Warning:", text, re.M)))
        wrap = lambda b: "system-view\n" + b + "return\n"
        readme = [f"Ark {_version()} - Huawei USG script for {host}".replace("Ark  ", "Ark "), "",
                  f"Paste {main} in one go, or the parts below one by one in this order (each part only after the one before",
                  "it loaded without errors):"] + [f"  {k}. {n}.txt ({c} entries)" for k, (n, _, c) in enumerate(parts, 1)] + [
                  "", "Before loading: search the files for lines starting with # Error: and # Warning:.",
                  "Each file starts with system-view and ends with return. Lines starting with # are comments; if a",
                  "console answers one of them with an error, nothing was changed by it.",
                  "Paste from the console or from a port the script does not change. VRP prints 'Error:' under every",
                  "line it refuses: read the console output after each part.",
                  "Zones: an interface can be in one zone only. Take the ports out of their current zone first",
                  "(display zone; undo add interface ...). Custom zones get priorities 80, 75, 70...: they must not be",
                  "used by another zone on the box.",
                  "IPsec: ACL numbers 3999 downwards and IKE proposals 99 downwards are used; check they are free",
                  "(display acl all, display ike proposal). Algorithm keywords differ between firmware versions.",
                  "Nothing is kept after a reboot until you run: save"]
        return [{"name": main, "content": head + wrap(text), "kind": "script"}] + \
            [{"name": f"{n}.txt", "content": head + f"# Part {n}: load the parts in the order of README-load-order.txt.\n\n" + wrap(b),
              "kind": "script"} for n, b, _ in parts] + \
            [{"name": "README-load-order.txt", "content": "\n".join(readme) + "\n", "kind": "script"}]

    # -- interfaces and zones -------------------------------------------------------------------------------------------
    def interfaces(self):
        owner, out = {}, self.cli["interface"]
        for i in self.m["interfaces"]:
            row = self.ifmap.get(i["name"])
            if not row:
                continue
            p, lk = str(row["port"]).strip(), ("interface", i["name"])
            if not re.fullmatch(r"[\w/.:-]+", p):
                self.say("error", "interface", f"{i['name']}: port name '{p}' is not a Huawei interface name; not written.",
                         lk, "manual", "Map it to an interface name such as GigabitEthernet1/0/1.")
                continue
            if i["kind"] == "tunnel":
                self.port_of[i["name"]] = p
                self.add(lk, "changed", f"uses the target's existing interface {p} (not created)", target=p)
                continue
            if p in owner:
                self.say("warn", "interface", f"{i['name']} and {owner[p]} both map to {p}: only {owner[p]}'s address is "
                         f"written and rules of both use {p}.", lk, "partial", target=p)
                self.port_of[i["name"]] = p
                continue
            if i["kind"] == "vlan" and (i["vlan"] is None or "." not in p):
                self.say("error", "interface", f"VLAN {i['name']} not written: " + (
                    "it has no VLAN ID" if i["vlan"] is None else f"{p} is not a sub-interface name (such as "
                    f"GigabitEthernet1/0/1.{i['vlan']})") + ". Rules that use it are written disabled.", lk, "manual",
                    "Create it on the target by hand.")
                out.append((None, None, lk))
                continue
            lines = [f"vlan-type dot1q {i['vlan']}"] if i["kind"] == "vlan" else []
            if i["kind"] in ("aggregate", "switch"):
                self.say("info", "interface", f"{i['name']} ({i['kind']} of {', '.join(i['members']) or 'no ports'}) is "
                         f"written onto {p} as one interface; its member ports are not recreated.", lk, "changed", target=p)
            if i["description"] or i.get("alias"):
                lines.append(f"description {_txt(i['description'] or i.get('alias'), 80)}")
            if i["mode"] == "dhcp":
                lines.append("ip address dhcp-alloc")
            elif i["mode"] == "pppoe":
                self.say("warn", "interface", f"{p}: PPPoE (dialer interface, account) must be set up on the target by hand.",
                         lk, "partial", "Set up PPPoE on the target.", p)
            elif i["ip"]:
                try:
                    n = ipaddress.IPv4Interface(i["ip"])
                    lines.append(f"ip address {n.ip} {n.netmask}")
                    self.ip_port[str(n.ip)] = p
                except ValueError:
                    self.say("warn", "interface", f"{i['name']}: address '{i['ip']}' is not valid and was left out.", lk,
                             "partial", "Set the address on the target.", p)
            if i.get("ip6"):
                try:
                    n6 = ipaddress.IPv6Interface(i["ip6"])
                    lines += ["ipv6 enable", f"ipv6 address {n6.ip} {n6.network.prefixlen}"]
                except ValueError:
                    self.say("warn", "interface", f"{i['name']}: IPv6 address '{i['ip6']}' is not valid and was left out.",
                             lk, "partial", "Set the address on the target.", p)
            acc = list(dict.fromkeys(ACCESS[a.lower()] for a in i["access"] if a.lower() in ACCESS))
            drop = [a for a in i["access"] if a.lower() not in ACCESS]
            if drop:
                self.say("info", "interface", f"{p}: management access {', '.join(drop)} has no Huawei equivalent here.",
                         lk, "partial", target=p)
            if "telnet" in acc and self.m.get("vendor") != "huawei":
                acc.remove("telnet")
                self.say("warn", "interface", f"{p}: telnet management access (cleartext) was not enabled; use SSH, or add "
                         "'service-manage telnet permit' by hand if it is really needed.", lk, "partial", target=p)
            lines += [f"service-manage {a} permit" for a in acc]
            down = self.opts.get("iface_disabled") and not MGMT.search(p)    # never lock out the admin port
            lines.append("shutdown" if not i["enabled"] or down else "undo shutdown")
            if down and i["enabled"] and not self.omit("interface", lk):
                self.add(lk, "changed", f"{p} is written switched off (shutdown): option 'import interfaces switched off'.",
                         "Bring it up at cutover (undo shutdown).", p)
            owner[p] = i["name"]
            self.port_of[i["name"]] = p
            self.add(lk, "converted", target=p)
            out.append((p, [f"interface {p}"] + [" " + l for l in lines] + ["quit"], lk))
        out.sort(key=lambda x: "." in (x[0] or ""))     # sub-interfaces after their parents
        if any(" ipv6 enable" in e[1] for e in out if e[1]) or any(model.family(r["dst"]) == 6 for r in self.m["routes"]):
            out.insert(0, ("ipv6", ["ipv6"], None))      # system view: IPv6 forwarding on, before any IPv6 line
        shown = [k for k, _, lk in out if k and k != "ipv6" and not self.omit("interface", lk)]
        if shown:
            self.say("warn", "interface", "The script changes interfaces " + ", ".join(shown) + ". Paste it from the "
                     "console or a port it does not change.")

    def tzone(self, x, lk=None):
        """Huawei zone for a source zone / interface name: a built-in when the name means one, else a custom zone."""
        if x not in self.tz:
            low = x.lower()
            t = low if low in BUILTIN else SYN.get(low)
            if t:
                if lk and t != x:
                    self.add(lk, "changed", f"written as the Huawei built-in zone {t}", target=t)
            else:
                t = self.fit("zone", x, self.taken_z, lk)
            self.tz[x] = t
        return self.tz[x]

    def zones_(self):
        used = {x for r in self.m["rules"] for x in r["src_if"] + r["dst_if"]} |                {n.get(k) for n in self.m["nat"] for k in ("in_if", "out_if")}
        for i in self.m["interfaces"]:
            if i["name"] not in self.port_of:
                continue
            row = self.ifmap.get(i["name"]) or {}
            src = i.get("zone") or next((z["name"] for z in self.m["zones"] if i["name"] in z["interfaces"]), "")
            want = str(row.get("zone") or "").strip()
            if not (want or src or i["name"] in used):    # in no zone and named by nothing: left out of the zones
                continue
            tz = self.tzone(want) if want else self.tzone(src, ("zone", src)) if src else self.tzone(i["name"])
            self.zone_of_if[i["name"]] = tz
            self.zmem.setdefault(tz, []).append(i["name"])
        prio = iter([p for p in range(80, 5, -5) if p != 50] + [p for p in range(99, 1, -1) if p % 5])
        kind = {i["name"]: i["kind"] for i in self.m["interfaces"]}
        for tz, mem in self.zmem.items():
            ports = list(dict.fromkeys(self.port_of[x] for x in mem))
            head = [f"firewall zone {tz}"] if tz in BUILTIN else [f"firewall zone name {tz}", f" set priority {next(prio)}"]
            for x in mem:                                # a tunnel mapped to a port: the port only stands in for it
                if kind.get(x) == "tunnel":
                    msg = (f"Zone {tz}: {self.port_of[x]} stands in for tunnel interface {x}, which this script does not "
                           f"create. Create that tunnel/VPN on the target first, or the zone's rules apply to {self.port_of[x]} as it is.")
                    self.say("warn", "zone", msg, ("interface", x), "partial", "Create the tunnel on the target.", self.port_of[x])
                    head = [f"# Warning: {_txt(msg, 1000)}"] + head
            srcz = [z for z in self.zones if z in self.tz and self.tz[z] == tz]
            self.cli["zone"].append((tz, head + [f" add interface {p}" for p in ports] + ["quit"], ("zone", srcz[0]) if srcz else None))
            for z in srcz:
                self.add(("zone", z), "converted", target=tz)
        for z in self.zones.values():                    # a source zone split over several Huawei zones
            got = {self.zone_of_if[x] for x in z["interfaces"] if x in self.zone_of_if}
            if len(got) > 1:
                self.add(("zone", z["name"]), "partial", f"its interfaces went to Huawei zones {', '.join(sorted(got))}")

    def rzones(self, x):
        """Huawei zones for a rule's interface/zone name: [] = any, None = not mapped."""
        if x == ANY:
            return []
        if x in self.zones:
            got = [self.zone_of_if[y] for y in self.zones[x]["interfaces"] if y in self.zone_of_if]
            if got:
                return list(dict.fromkeys(got))
            return ["local"] if x.lower() == "local" else None
        if x in self.zone_of_if:
            return [self.zone_of_if[x]]
        if x in self.vpn_zone:
            return [self.vpn_zone[x]]
        return None

    # -- objects --------------------------------------------------------------------------------------------------------
    def value(self, x):
        a = self.A.get(x)
        return (a["type"], a.get("value", "")) if a is not None else _cls(x)

    def v6(self, x):
        """True if a model address/group name (or literal) holds an IPv6 address."""
        return any(model.family(self.A.get(y) or y) == 6 for y in model.flatten(x, self.agroups))

    def v4only(self, names):
        """Huawei address-sets for the non-IPv6 part of model names (a '<name>_v4' copy of a mixed group); None if
        nothing is left, ['any'] for any."""
        out = []
        for x in names:
            keep = [y for y in model.flatten(x, self.agroups) if model.family(self.A.get(y) or y) != 6]
            mem = [a for a in dict.fromkeys(map(self.aref, keep)) if a]
            if not self.v6(x) or "any" in mem:
                out.append(self.aref(x) if not self.v6(x) else "any")
            elif mem:
                n = self.fit("addr_group", f"{x}_v4", self.taken_a)
                self.cli["address"].append((n, [f"ip address-set {n} type group"] + [f" address {k} address-set {y}" for k, y
                                                                                     in enumerate(mem)] + ["quit"], None))
                out.append(n)
        out = [a for a in out if a]
        return None if not out else ["any"] if "any" in out else out

    def entry(self, t, v):
        """'address' line body for a host/subnet/range, or None. IPv6: 'A LEN' / 'range A B' in the same address-set
        (one set may hold both families)."""
        if t in ("host", "subnet", "range") and model.family(v) == 6:
            try:
                if t == "range":
                    a, b = (ipaddress.IPv6Address(x.strip()) for x in v.split("-"))
                    return f"range {a} {b}" if a < b else f"{a} 128" if a == b else None
                n = ipaddress.IPv6Network(v if "/" in v else v + "/128", strict=False)
                return f"{n.network_address} {n.prefixlen}"
            except ValueError:
                return None
        sp = _span(v) if t in ("host", "subnet", "range") else None
        if not sp:
            return None
        if t == "range":
            return f"range {sp[0]} {sp[1]}" if sp[0] != sp[1] else f"{sp[0]} mask 32"
        n = ipaddress.IPv4Network(v if "/" in v else v + "/32", strict=False)
        return f"{n.network_address} mask {n.prefixlen}"

    def aref(self, x):
        """Huawei address-set name for a model address/group name ('any' for ANY), or None."""
        if x == ANY:
            return "any"
        if x in self.aname:
            return self.aname[x]
        self.aname[x] = None                             # cycle guard
        a = self.A.get(x)
        lk = ("addr_group" if a and a["type"] == "group" else "address", x)
        if a is None:                                    # a literal IP in a rule or NAT field
            t, v = _cls(x)
            e = self.entry(t, v)
            r = self.emit_addr(f"h_{x}" if t == "host" else f"n_{x.replace('/', '_')}", e, "", None) if e else ("any" if t == "any" else None)
        elif a["type"] == "any":
            r = "any"
            self.add(lk, "converted", target="any")
        elif a["type"] == "group":
            mem, drop = [], []
            for y in self.agroups[x]["members"]:
                t = self.aref(y)
                (mem if t else drop).append(t or y)
            if drop:
                self.say("warn", "address", f"Address group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less; for deny rules that means more traffic is allowed).", lk, "partial",
                         "Create the missing members on the target and add them to the group.")
            if "any" in mem:
                r = "any"
                self.add(lk, "changed", "it holds all addresses: rules use any instead", target="any")
            elif mem:
                n = self.fit("addr_group", x, self.taken_a, lk)
                self.cli["address"].append((n, [f"ip address-set {n} type group"] + self.desc(self.agroups[x]["comment"]) +
                                            [f" address {k} address-set {y}" for k, y in enumerate(dict.fromkeys(mem))] + ["quit"], lk))
                self.add(lk, "converted", target=n)
                r = n
            else:
                self.say("warn", "address", f"Address group {x} not written: none of its members can be written on Huawei.",
                         lk, "unsupported", "Create it on the target by hand.")
                self.cli["address"].append((None, None, lk))
                r = None
        else:
            e = self.entry(a["type"], a.get("value", ""))
            if e:
                r = self.emit_addr(x, e, a.get("comment"), lk)
            else:
                why = ("FQDN objects are not written (create a domain-set by hand)" if a["type"] == "fqdn" else
                       "country objects are not written" if a["type"] == "geo" else "it is not an IP host, subnet or range")
                self.say("warn", "address", f"Address {x} ({a['type']} '{a.get('value', '')}') not written: {why}.", lk,
                         "unsupported", "Create it on the target by hand, or change the rules that use it.")
                self.cli["address"].append((None, None, lk))
                r = None
        self.aname[x] = r
        return r

    def emit_addr(self, name, entry, comment, lk):
        n = self.fit("address", name, self.taken_a, lk)
        self.cli["address"].append((n, [f"ip address-set {n} type object"] + self.desc(comment) + [f" address 0 {entry}", "quit"], lk))
        if lk:
            self.add(lk, "converted", target=n)
        return n

    def desc(self, c):
        return [f" description {_txt(c, DESC)}"] if _txt(c, DESC) else []

    def sref(self, x):
        """Huawei service-set name ('any' for ANY), or None."""
        if x == ANY:
            return "any"
        if x in self.sname:
            return self.sname[x]
        self.sname[x] = None
        s = self.S.get(x)
        if s is None:
            return None
        lk = ("svc_group" if s["proto"] == "group" else "service", x)
        pre = next((p for p in WRITE_PRE if s["proto"] != "group" and self.same(s, p)), None)
        if pre:
            r = pre
            self.add(lk, "converted" if pre == x else "changed", "" if pre == x else f"the Huawei predefined service {pre}", target=pre)
        elif s["proto"] == "any":
            r = "any"
            self.add(lk, "converted", target="any")
        elif s["proto"] == "group":
            mem, drop = [], []
            for y in self.sgroups[x]["members"]:
                t = self.sref(y)
                if t in WRITE_PRE:                       # groups get own objects: predefined members are not relied on
                    t = self.svc_obj(y, self.S[y], None)
                (mem if t else drop).append(t or y)
            if drop:
                self.say("warn", "service", f"Service group {x}: members {', '.join(drop)} could not be written and were left "
                         "out (rules using it match less).", lk, "partial", "Create the missing members on the target.")
            if "any" in mem:
                r = "any"
                self.add(lk, "changed", "it holds all services: rules use any instead", target="any")
            elif mem:
                n = self.fit("svc_group", x, self.taken_s, lk)
                self.cli["service"].append((n, [f"ip service-set {n} type group"] + self.desc(self.sgroups[x]["comment"]) +
                                            [f" service {k} service-set {y}" for k, y in enumerate(dict.fromkeys(mem))] + ["quit"], lk))
                self.add(lk, "converted", target=n)
                r = n
            else:
                self.say("warn", "service", f"Service group {x} not written: none of its members can be written on Huawei.",
                         lk, "unsupported", "Create it on the target by hand.")
                self.cli["service"].append((None, None, lk))
                r = None
        else:
            r = self.svc_obj(x, s, lk)
        self.sname[x] = r
        return r

    @staticmethod
    def same(s, p):
        proto, port = PRE[p]
        if proto == "icmp":
            return s["proto"] == "icmp" and s["icmp_type"] is None
        return s["proto"] == proto and s["dst"] == [[port, port]] and not s["src"]

    def svc_obj(self, x, s, lk):
        lines = self.svc_lines(s)
        if not lines:
            self.say("warn", "service", f"Service {x} ({s['proto']}) cannot be written on Huawei.", lk, "unsupported",
                     "Create it on the target by hand, or change the rules that use it.")
            self.cli["service"].append((None, None, lk))
            return None
        n = self.fit("service", x, self.taken_s, lk)
        self.cli["service"].append((n, [f"ip service-set {n} type object"] + self.desc(s.get("comment")) +
                                    [f" service {k} {l}" for k, l in enumerate(lines)] + ["quit"], lk))
        if lk:
            self.add(lk, "converted", target=n)
        return n

    @staticmethod
    def svc_lines(s):
        p = s["proto"]
        ok = lambda r: isinstance(r, (list, tuple)) and len(r) == 2 and 0 <= r[0] <= r[1] <= 65535
        rng = lambda r: f"{r[0]}" if r[0] == r[1] else f"{r[0]} to {r[1]}"
        if p in ("tcp", "udp", "sctp", "tcp-udp"):
            if not all(ok(r) for r in s["dst"] + s["src"]):
                return None
            return [f"protocol {q}" + (f" source-port {rng(sr)}" if sr else "") + (f" destination-port {rng(d)}" if d else "")
                    for q in (("tcp", "udp") if p == "tcp-udp" else (p,)) for d in (s["dst"] or [None]) for sr in (s["src"] or [None])]
        if p == "icmp":
            t, c = s.get("icmp_type"), s.get("icmp_code")
            if t is None:
                return ["protocol icmp"]
            if c is None and t in (0, 4, 8, 13, 14, 15, 16):    # types whose only code is 0
                c = 0
            return [f"protocol icmp icmp-type {t} {c}"] if c is not None and 0 <= t <= 255 and 0 <= c <= 255 else None
        if p == "icmp6":                                 # 'protocol icmpv6 <type>' is not confirmed; type matching is left out
            return ["protocol 58"] if s.get("icmp_type") is None else None
        if p == "ip" and isinstance(s.get("ipproto"), int) and 0 < s["ipproto"] <= 255:
            return [f"protocol {s['ipproto']}"]
        return None

    def pool(self, x):
        """nat address-group name for a NAT source (pool address name or literal IP/range), or None."""
        if x in self.pname:
            return self.pname[x]
        t, v = self.value(x)
        sp = _span(v) if t in ("host", "subnet", "range") else None
        r, lk = None, ("address", x) if x in self.A else None
        if sp:
            typ = (self.A.get(x) or {}).get("pool") or "overload"
            r = self.fit("pool", x if lk else f"pool-{v}", self.taken_p, lk)
            lines = [f"nat address-group {r}", " mode pat" if typ != "one-to-one" else " mode no-pat local",
                     f" section 0 {sp[0]} {sp[1]}", "quit"]
            self.cli["pool"].append((r, lines, lk))
            if lk:
                self.add(lk, "converted", target=r)
            if typ not in ("overload", "one-to-one"):
                self.say("warn", "nat", f"NAT pool {x}: type {typ} is written as PAT.", lk, "partial")
            elif typ == "one-to-one":
                self.say("warn", "nat", f"NAT pool {x} (one-to-one) is written as 'mode no-pat local'; check the mode on "
                         "your firmware.", lk, "partial")
        self.pname[x] = r
        return r

    def carry(self):
        """Every object the model holds (migrate.prepare already left out what the options discard)."""
        for kind, lst, f in (("address", "addresses", self.aref), ("addr_group", "addr_groups", self.aref),
                             ("service", "services", self.sref), ("svc_group", "svc_groups", self.sref)):
            for o in self.m[lst]:
                if (kind, o["name"]) not in self.exists and o["name"] not in self.pub and not o.get("pool"):
                    f(o["name"])
        for a in self.m["addresses"]:
            if a.get("pool") and (("address", a["name"]) not in self.exists):
                self.pool(a["name"])

    # -- rules ----------------------------------------------------------------------------------------------------------
    def rule_name(self, r, lk):
        lim, base = _names.limit("huawei", "rule"), r["name"] or ""
        suf = "" if self.opts.get("keep_names") or base.endswith(f"_id{r['id']}") else f"_id{r['id']}"
        want = base or ("rule" if suf else f"rule-{r['id']}")
        n = _names.fit("huawei", "rule", want[:max(1, lim - len(suf))] + suf, self.taken_r)[0]
        if n != want + suf:
            model.rename(self.m, "rule", want, n)
            self.add(lk, "changed", f"renamed '{want}' to '{n}': " + (f"too long ({len(want + suf)} > {lim})"
                     if len(want + suf) > lim else "forbidden characters or a name clash"), target=n)
        return n

    def comment(self, r, off):
        who = " ".join(str(x) for x in (self.m.get("hostname"), VENDOR.get(self.m.get("vendor"), self.m.get("vendor"))) if x)
        head = _txt(f"Ark from {who} rule {r['id']}", DESC)
        why = _txt("Ark: " + "; ".join(off), max(0, DESC - 3 - len(head))) if off else ""
        text = f"{why} | {head}" if why else head
        orig = _txt(re.sub(r"^.*?Ark from [^:]*rule \S+:?\s*", "", r.get("comment") or ""), max(0, DESC - 2 - len(text)))
        return f"{text}: {orig}" if orig else text

    def sides(self, r, tag, lk, off):
        """(source zones, destination zones, {"src"/"dst": addresses of a side that names an IPsec tunnel}); a side with
        nothing mapped becomes any and disables the rule."""
        out, cut = [], {}
        for side, key, lst in (("source", "src", r["src_if"]), ("destination", "dst", r["dst_if"])):
            if ANY in lst or not lst:
                out.append([])
                continue
            zs, gone, srcset, tun = [], [], set(), []
            for x in lst:
                t = self.rzones(x)
                if x not in self.zones and x not in self.zone_of_if and x in self.vpn_zone:
                    tun.append(x)                        # its zone is that of the port carrying the ipsec policy
                    srcset |= {v["interface"] for v in self.m["vpns"] if v["name"] == x}
                else:
                    srcset |= set(self.zones[x]["interfaces"]) if x in self.zones else {x}
                if t is None:
                    gone.append(x)
                else:
                    zs += [z for z in t if z not in zs]
            if gone and not zs:
                off.append(f"{side} {', '.join(gone)} not mapped")
                self.say("warn", "rule", f"{tag} written DISABLED: its {side} interfaces/zones {', '.join(gone)} are not mapped "
                         f"(the {side} is written as any). Map them, fix the rule and enable it.", lk, "disabled",
                         "Fix, then enable it.")
            elif gone:
                self.say("info", "rule", f"{tag}: {side} interfaces {', '.join(gone)} are not mapped and were left out of it.",
                         lk, "partial")
            if tun:
                cut[key] = self.tunnel_side(r, key, lst, tun, side, tag, lk, off)
            extra = sorted({y for z in zs for y in self.zmem.get(z, []) if y not in srcset})
            if extra and zs:
                self.add(lk, "partial", f"the {side} zone(s) {', '.join(zs)} also hold {', '.join(extra)}: the rule matches "
                         "their traffic too")
            out.append(zs)
        return out + [cut]

    def tunnel_side(self, r, key, lst, tun, side, tag, lk, off):
        """Decrypted policy-based IPsec traffic arrives in (leaves by) the zone of the port carrying the ipsec policy,
        together with all other traffic of that port: a permit rule side naming the tunnel is cut to the tunnel's remote
        networks, or the rule is written disabled. -> the addresses to write on that side."""
        names, vs = r[key], [v for v in self.m["vpns"] if v["name"] in tun]
        via = (f"IPsec tunnel {', '.join(tun)} arrives in zone {', '.join(dict.fromkeys(self.vpn_zone[x] for x in tun))} "
               f"with all other traffic of {', '.join(dict.fromkeys(v['interface'] for v in vs))}")
        if r["action"] != "accept":                      # a wider deny blocks more, never less
            self.add(lk, "partial", f"{via}: this deny rule blocks that traffic too")
            return names
        nets = list(dict.fromkeys(ipaddress.IPv4Network(n, strict=False) for v in vs for n in v["remote"] or ["0.0.0.0/0"]))
        out = [y for x in names if x != ANY for y in model.flatten(x, self.agroups) if not self.within(y, nets)]
        why = (f"its {side} also names other interfaces" if len(tun) < len(lst) else
               "the tunnel has no remote networks to limit it to" if any(n.prefixlen == 0 for n in nets) else
               f"its {side} {', '.join(out)} is not inside the tunnel's remote networks" if out else "")
        if why:
            off.append(f"{side} IPsec tunnel cannot be kept apart")
            self.say("error", "rule", f"{tag} written DISABLED: {via}, and {why}, so the rule cannot be limited to the "
                     "tunnel's traffic (it would allow that other traffic too). Fix it, then enable it.", lk, "disabled",
                     "Fix, then enable it.")
            return names
        nets = [str(n) for n in nets]
        self.add(lk, "partial", f"{via}: its {side} is limited to the tunnel's remote networks {', '.join(nets)} (cleartext "
                 "packets from them arriving on that port match too)")
        return nets if names == [ANY] else names

    def within(self, x, nets):
        t, v = self.value(x)
        sp = _span(v) if t in ("host", "subnet", "range") else None
        return bool(sp) and any(n.network_address <= sp[0] and sp[1] <= n.broadcast_address for n in nets)

    def rules(self):
        out = []
        self.pub = {}
        for n in self.m["nat"]:                          # Huawei rules match the inside (post-NAT) address
            if n["kind"] in ("dnat", "static") and n.get("enabled", True) and n["orig_dst"] not in (ANY, "", "interface") \
                    and n["trans_dst"] not in (ANY, ""):
                self.pub.setdefault(n["orig_dst"], n)
        for r in self.m["rules"]:
            lk = ("rule", str(r.get("id")))
            try:
                ent = self.rule(r, lk)
            except Exception as e:                       # one odd rule must not stop the whole script
                ent = None
                self.say("error", "rule", f"Rule {r.get('id')} not written: it could not be converted ({type(e).__name__}).",
                         lk, "unsupported", "Create it on the target by hand.")
            out.append((ent[0], ent[1], lk) if ent else (None, None, lk))
        return out

    def rule(self, r, lk):
        tag = f"Rule {r['id']}" + (f" ({r['name']})" if r["name"] else "")
        deny = r["action"] != "accept"
        lose = " It was a deny rule: traffic it blocked may now be allowed by a later rule." if deny else ""
        off = []
        sz, dz, cut = self.sides(r, tag, lk, off)
        fail = []
        dst = []
        ven = self.m.get("vendor")
        pre = ven not in ("asa", "huawei")              # its rules name the public (pre-NAT) address (model.py DNAT)
        frm = f"zone {', '.join(sz)}" if sz else "any zone"
        named = {v for x in r["dst"] if x not in self.pub and x != ANY for y in model.flatten(x, self.agroups)
                 for t, v in [self.value(y)] if t == "host"}
        for x in cut.get("dst", r["dst"]):
            if x in self.pub and not deny:
                n = self.pub[x]
                y = n["trans_dst"]
                t, v = self.value(y)
                if t == "host" and v in named:
                    self.add(lk, "changed", f"destination {x} (a NAT global address) left out: the rule already names the "
                             f"inside address {v}, which Huawei rules match after the nat server")
                    continue
                # SonicWall/Sophos rules match the public port (research sophos.md): one that misses the forwarded port
                # passes no forwarded traffic, and Huawei leaves the global address alone on the ports it does not forward
                if not (ven in PUB_PORT and n.get("orig_port") and
                        not self.svc_hits(r["services"], n.get("proto"), n["orig_port"])):
                    self.nat_port_check(r, n, tag, lk)
                    if pre and not self.translated(y, sz):   # Huawei has no pre-NAT destination match: not exact
                        off.append(f"would also allow traffic sent straight to {y}")
                        self.say("error", "rule", f"{tag} written DISABLED: destination {x} (a NAT global address) is "
                                 f"written as the inside address {y} because Huawei rules match after the nat server, so "
                                 f"the rule would also allow traffic from {frm} sent straight to {y}, which the source rule "
                                 "did not. Enable it if that is acceptable (or block that traffic upstream).", lk,
                                 "disabled", "Enable it if traffic sent straight to the inside address is acceptable.")
                    else:
                        self.add(lk, "changed", f"destination {x} (a NAT global address) is written as the inside address "
                                 f"{y}: Huawei rules match after the nat server")
                    x = y
            if x not in dst:
                dst.append(x)
        if pre and not deny:
            self.inside_only(r, sz, tag, lk, off)
        res = lambda lst, f: [y for y in dict.fromkeys(f(x) or fail.append(x) for x in lst) if y]
        src, dst, svc = res(cut.get("src", r["src"]), self.aref), res(dst, self.aref), res(r["services"], self.sref)
        if fail:
            off.append(f"{', '.join(fail)} not on Huawei")
            self.say("error" if deny else "warn", "rule", f"{tag} written DISABLED: {', '.join(fail)} could not be written "
                     f"on Huawei and were left out of it. Create them, add them to the rule and enable it.{lose}", lk,
                     "disabled", "Fix, then enable it.")
        src, dst, svc = ([] if "any" in v or not v else v for v in (src, dst, svc))
        neg = [k for k in ("src", "dst") if r.get(f"{k}_negate")]
        one = {4: "0.0.0.0/0", 6: "::/0"}.get(r.get("family"))
        if one:                                          # the source rule matches one IP family; no address is both
            src, dst = (v or ([] if k in neg else [self.aref(one)]) for k, v in (("src", src), ("dst", dst)))
        if neg:
            off.append("negated " + " and ".join("source" if k == "src" else "destination" for k in neg) +
                       " written as -exclude: check it")
            self.say("warn", "rule", f"{tag} written DISABLED: its negated addresses are written as "
                     "source/destination-address-exclude. Check the rule, then enable it.", lk, "disabled", "Fix, then enable it.")
        if r.get("schedule") and r["schedule"] != "always":
            off.append(f"schedule {r['schedule']} not recreated")
            self.say("warn", "rule", f"{tag} written DISABLED: its schedule '{r['schedule']}' is not recreated. Create a "
                     f"time-range, add it to the rule and enable it.{lose}", lk, "disabled", "Fix, then enable it.")
        if r["users"]:
            off.append("users/groups not migrated")
            self.say("warn", "rule", f"{tag} written DISABLED: it is limited to users/groups {', '.join(r['users'])}, which "
                     f"are not migrated.{lose}", lk, "disabled", "Fix, then enable it.")
        if r.get("disabled_why"):
            off.append(r["disabled_why"])
            self.add(lk, "disabled", f"{tag} written DISABLED: {r['disabled_why']}.{lose}", "Fix, then enable it.")
        elif not r["enabled"]:
            self.add(lk, "disabled", "disabled in the source")
        if r["profiles"]:
            self.add(lk, "partial", "security profiles not carried: " + ", ".join(map(str, r["profiles"].values())),
                     "Add the profiles on the target.")
        if r["action"] == "reject":
            self.add(lk, "changed", "reject is written as deny (no reset is sent)")
        if r.get("guessed"):
            self.add(lk, "changed", "an interface was derived from routes; check it")
        nm = self.rule_name(r, lk)
        self.add(lk, "converted", target=nm, line=r.get("line"))
        on = r["enabled"] and not off
        ad = lambda side, names, x="": [f"  {side}-address{x} address-set {a}" for a in names]
        lines = [f" rule name {nm}", f"  description {self.comment(r, off)}"] + \
                [f"  source-zone {z}" for z in sz] + [f"  destination-zone {z}" for z in dz] + \
                ad("source", src, "-exclude" if "src" in neg else "") + ad("destination", dst, "-exclude" if "dst" in neg else "") + \
                [f"  service {s}" for s in svc] + [f"  action {'deny' if deny else 'permit'}"] + \
                (["  policy logging"] if r["log"] else []) + ([] if on else ["  disable"]) + [" quit"]
        r["_hw"] = (nm, sz, dz, src, dst, svc, on)
        return nm, lines

    def inside_only(self, r, sz, tag, lk, off):
        """A permit rule that covers a nat server's inside address but not its global one: the source (pre-NAT) passed
        only traffic sent straight to it, Huawei (post-NAT) also passes the forwarded traffic. A rule naming the server
        itself is disabled; a subnet/range rule stays on with an Error (the forwarded traffic reaches only a server port
        the same sources already reach directly, and disabling LAN or site-to-site rules would cut far more)."""
        seen = set()
        leaves = [self.A.get(y) or dict(zip(("type", "value"), _cls(y))) for x in r["dst"] if x != ANY
                  for y in model.flatten(x, self.agroups, seen) if x not in self.pub]   # global addresses are swapped
        if not leaves or any(a["type"] == "any" for a in leaves):
            return
        host, net = [], []
        for p, n in self.pub.items():
            t, ip = self.value(n["trans_dst"])
            zs = self.rzones(n["in_if"]) if n["in_if"] not in (ANY, "") else None
            if p in seen or t != "host" or not any(model.addr_contains(a, ip) for a in leaves) or \
                    (sz and zs and len(zs) == 1 and zs[0] not in sz):          # the nat server's zone (nat_servers)
                continue
            if not n.get("orig_port") or self.svc_hits(r["services"], n.get("proto"), n.get("trans_port") or n["orig_port"]):
                named = any(a["type"] == "host" and a.get("value") == ip for a in leaves)
                (host if named else net).append(f"{ip} of nat server {n['name']} (global address {p})")
        why = (f"it covers the inside address {'; '.join(host or net)} but not the global address. Huawei rules match "
               "after the nat server, so on Huawei it also passes the traffic sent to the global address, which the "
               "source rule did not")
        if host:
            off.append("would also pass nat server traffic")
            self.say("error", "rule", f"{tag} written DISABLED: {why}. Enable it only if that traffic should pass too.", lk,
                     "disabled", "Check it, then enable it.")
        elif net:
            self.say("error", "rule", f"{tag}: {why} (the same sources reach that server port directly). Accept it, or "
                     "narrow the rule.", lk, "partial", "Accept it, or narrow the rule.")

    def translated(self, y, sz):
        """True if a nat server of every port translates each packet sent to address y from zones sz before the policy,
        so nothing sent straight to y ever reaches a rule naming it."""
        for p, n in self.pub.items():
            zs = self.rzones(n["in_if"]) if n["in_if"] not in (ANY, "") else None
            if self.value(p) == self.value(y) and not n.get("orig_port") and not n.get("proto") and \
                    (not zs or len(zs) != 1 or (sz and set(sz) <= {zs[0]})):     # every zone, or the rule's only zone
                return True
        return False

    def svc_hits(self, names, proto, port):
        """True if a rule's services take a NAT's proto/port ('' proto: tcp or udp); unknown names count as a hit."""
        p = str(port).split("-")[0]
        if not p.isdigit():
            return True
        protos = {"tcp", "udp"} if proto in ("", None, "tcp-udp") else {str(proto).lower()}
        for y in (y for x in names for y in model.flatten(x, self.sgroups)):
            s = self.S.get(y)
            if y == ANY or s is None or s["proto"] == "any":
                return True
            if s["proto"] == "ip":                       # all IP, or tcp/udp by protocol number: every port
                if s.get("ipproto") in (None, 0) or {6: "tcp", 17: "udp"}.get(s["ipproto"]) in protos:
                    return True
                continue
            sp = {"tcp", "udp"} if s["proto"] == "tcp-udp" else {s["proto"]}
            if sp & protos and (not s.get("dst") or any(int(lo) <= int(p) <= int(hi) for lo, hi in s["dst"])):
                return True
        return False

    def nat_port_check(self, r, n, tag, lk):
        if n.get("orig_port") and n.get("trans_port") and n["orig_port"] != n["trans_port"]:
            self.say("warn", "nat", f"{tag}: nat {n['name']} forwards port {n['orig_port']} to {n['trans_port']}. Huawei "
                     f"rules match the inside port {n['trans_port']}: check that the rule's services include it.", lk, "partial")

    # -- NAT ------------------------------------------------------------------------------------------------------------
    def nat_servers(self):
        for n in self.m["nat"]:
            if n["kind"] not in ("dnat", "static"):
                continue
            tag, lk = f"NAT {n['name']}", ("nat", n["name"])
            if not n.get("enabled", True):
                self.say("info", "nat", f"{tag} is disabled and was not written.", lk, "skipped")
                continue
            why, g = "", ""
            if any(self.v6(n[k]) for k in ("orig_dst", "trans_dst") if n[k] not in (ANY, "", "interface")):
                self.say("warn", "nat", f"{tag} not written: IPv6 NAT (NAT66 / NPTv6 / NAT64) is not written. Create it on "
                         "the target by hand.", lk, "unsupported", "Create it on the target by hand.")
                self.cli["nat-server"].append((None, None, lk))
                continue
            if n["orig_dst"] == "interface":
                g = f"interface {self.port_of.get(n['in_if'], '')}" if n["in_if"] in self.port_of else ""
                why = "" if g else f"its interface {n['in_if']} is not mapped"
            else:
                et, ev = self.value(n["orig_dst"])
                g = str(_span(ev)[0]) if et == "host" and _span(ev) else ""
                why = "" if g else "its global address is not one IPv4 host"
            mt, mv = self.value(n["trans_dst"])
            ins = str(_span(mv)[0]) if mt == "host" and _span(mv) else ""
            if not why and not ins:
                why = "its inside address is not one IPv4 host"
            pr = str(n.get("proto") or "").lower()
            op, tp = n.get("orig_port") or "", n.get("trans_port") or n.get("orig_port") or ""
            if not why and (op or tp) and (not re.fullmatch(r"\d+", str(op)) or not re.fullmatch(r"\d+", str(tp))):
                why = f"port '{op}' -> '{tp}' is not one port (port ranges are not written)"
            if not why and pr and pr not in ("tcp", "udp", "tcp-udp"):
                why = f"protocol {pr} is not written"
            own = self.ip_port.get(g)                    # single-IP site: the global address is a firewall port's
            if not why and own and not pr:
                why = (f"its global address {g} is the address of {own}; a nat server of every port would also take the "
                       "firewall's own traffic on it (management, IKE). Forward only the ports needed")
            elif not why and own:
                self.say("warn", "nat", f"{tag}: global address {g} is the address of {own}. If the device refuses the line, "
                         f"write 'global interface {own} {op}' instead; keep IKE (udp 500/4500) and management ports out of "
                         "forwards on this address.", lk, "partial")
            zone = ""
            if not why and n["in_if"] not in (ANY, "") and n["orig_dst"] != "interface":
                zs = self.rzones(n["in_if"])
                if zs and len(zs) == 1:
                    zone = f" zone {zs[0]}"
                else:
                    self.say("info", "nat", f"{tag}: its zone {n['in_if']} is not one mapped zone; the nat server applies to "
                             "every zone.", lk, "partial")
            if not why and n["orig_src"] not in (ANY, ""):
                self.say("warn", "nat", f"{tag}: the source restriction {n['orig_src']} cannot be set on a Huawei nat server; "
                         "the security policy still limits who reaches it.", lk, "partial")
            if why:
                self.say("warn", "nat", f"{tag} not written: {why}. Create it on the target by hand.", lk, "manual",
                         "Create it on the target by hand.")
                self.cli["nat-server"].append((None, None, lk))
                continue
            protos = ["tcp", "udp"] if pr == "tcp-udp" else [pr] if pr else [""]
            made = []
            for p in protos:
                nm = self.fit("nat", n["name"] + (f"-{p}" if len(protos) > 1 else ""), self.taken_n, lk if len(protos) == 1 else None)
                line = f"nat server {nm}{zone}" + (f" protocol {p}" if p else "") + f" global {g}" + (f" {op}" if p and op else "") + \
                       f" inside {ins}" + (f" {tp}" if p and tp else "") + ("" if n["kind"] == "static" and not p else " no-reverse")
                made.append(nm)
                self.cli["nat-server"].append((nm, [line], lk))
            if n["kind"] == "static" and pr:
                self.add(lk, "partial", "static NAT with ports: written as a port forward (no reverse)", target=", ".join(made))
            elif n["kind"] == "dnat" and not pr:
                self.add(lk, "changed", "one-way NAT of all ports: written with no-reverse", target=", ".join(made))
            self.add(lk, "converted", target=", ".join(made))

    def nat_rules(self):
        out = self.cli["nat-policy"]
        for n in self.m["nat"]:
            if n["kind"] not in ("snat", "identity"):
                continue
            lk, tag = ("nat", n["name"]), f"NAT {n['name']}"
            why = []
            sz = [] if n["in_if"] in (ANY, "") else self.rzones(n["in_if"])
            egress = self.port_of.get(n["out_if"]) if n["out_if"] in self.port_of and n["out_if"] not in self.zones else None
            dz = [] if n["out_if"] in (ANY, "") or egress else self.rzones(n["out_if"])
            if sz is None or dz is None:
                why.append(f"its interface {n['in_if'] if sz is None else n['out_if']} is not mapped")
            if any(self.v6(n[k]) for k in ("orig_src", "orig_dst", "trans_src") if n.get(k) not in (ANY, "", "interface", None)):
                self.say("warn", "nat", f"{tag} not written: IPv6 NAT (NAT66 / NPTv6 / NAT64) is not written. Create it on "
                         "the target by hand.", lk, "unsupported", "Create it on the target by hand.")
                out.append((None, None, lk))
                continue
            src, dst = self.aref(n["orig_src"]), self.aref(n["orig_dst"])
            if not src or not dst:
                why.append("its addresses cannot be written")
            svc = "any"
            if n.get("proto") or n.get("orig_port"):
                lo, _, hi = str(n.get("orig_port") or "1-65535").partition("-")
                s = model.svc(f"{n['name']}_svc", str(n.get("proto") or "tcp-udp").lower(), [[int(lo), int(hi or lo)]]) \
                    if lo.isdigit() and (hi or lo).isdigit() else None
                svc = self.svc_obj(s["name"], s, None) if s else None
                if not svc:
                    why.append(f"its service {n.get('proto')} {n.get('orig_port')} cannot be written")
            act = "no-nat"
            if n["kind"] == "snat":
                t = n.get("trans_src") or ""
                p = None if t == "interface" or not t else self.pool(t)
                act = "source-nat easy-ip" if t == "interface" else f"source-nat address-group {p}" if p else None
                if not act:
                    why.append(f"its translated address {t or '(none)'} cannot be written")
            if why:
                self.say("warn", "nat", f"{tag} not written: {'; '.join(why)}. Create it on the target by hand.", lk,
                         "manual", "Create it on the target by hand.")
                out.append((None, None, lk))
                continue
            nm = self.fit("nat", n["name"], self.taken_n, lk)
            out.append((nm, self.nat_lines(nm, sz, dz, egress, src, dst, svc, act, n.get("enabled", True), n.get("comment")), lk))
            self.add(lk, "converted", target=nm)
        for r in self.m["rules"]:                        # policy NAT (FortiGate 'nat enable') -> a nat-policy rule each
            if not r.get("nat") or "_hw" not in r or r["action"] != "accept":
                continue
            rn, sz, dz, src, dst, svc, on = r.pop("_hw")
            lk = ("rule", str(r["id"]))
            neg = [w for k, w in (("src_negate", "source"), ("dst_negate", "destination")) if r.get(k)]
            if neg:                                      # a plain address list would NAT exactly what the rule excludes
                self.say("warn", "nat", f"Rule {r['id']}: its source NAT is not written: the rule negates its "
                         f"{' and '.join(neg)}, and a nat-policy rule naming those addresses would translate exactly the "
                         "traffic the source excluded. Add the source NAT on the target by hand.", lk, "partial",
                         "Add the source NAT on the target.")
                continue
            mixed ={k: self.v4only(r[k]) for k in ("src", "dst") if any(self.v6(x) for x in r[k] if x != ANY)}
            if None in mixed.values():                   # a side with IPv6 addresses only: its traffic needs NAT66
                self.say("warn", "nat", f"Rule {r['id']}: its source NAT is not written: the rule holds IPv6 addresses and "
                         "IPv6 NAT (NAT66 / NPTv6) is not written. Add the IPv4 source NAT on the target.", lk, "partial",
                         "Add the source NAT on the target.")
                continue
            if mixed:                                    # dual-stack rule: NAT44 for its IPv4 part only
                src, dst = mixed.get("src", src), mixed.get("dst", dst)
                self.add(lk, "changed", "dual-stack rule: its source NAT is written for the IPv4 addresses only (IPv6 NAT / "
                         "NAT66 is not written)")
            p = self.pool(r["pool"]) if r.get("pool") else None
            if r.get("pool") and not p:
                self.say("warn", "nat", f"Rule {r['id']}: its NAT pool {r['pool']} could not be written; source NAT for it "
                         "is not written.", lk, "partial", "Add the source NAT on the target.")
                continue
            nm = self.fit("nat", f"{rn[:26]}_nat", self.taken_n)
            act = f"source-nat address-group {p}" if p else "source-nat easy-ip"
            out.append((nm, self.nat_lines(nm, sz, dz, None, *(x or ["any"] for x in (src, dst, svc)), act, on,
                                           f"Ark: NAT of rule {r['id']}"), None))   # the rule's marks stand above the rule
            self.add(lk, "changed", f"its source NAT is written as nat-policy rule {nm}")
        for r in self.m["rules"]:
            r.pop("_hw", None)

    @staticmethod
    def nat_lines(nm, sz, dz, egress, src, dst, svc, act, on, comment):
        many = lambda k, v: [f"  {k} address-set {a}" for a in (v if isinstance(v, list) else [v]) if a != "any"]
        return [f" rule name {nm}"] + ([f"  description {_txt(comment, DESC)}"] if _txt(comment, DESC) else []) + \
            [f"  source-zone {z}" for z in sz] + ([f"  egress-interface {egress}"] if egress else [f"  destination-zone {z}" for z in dz]) + \
            many("source-address", src) + many("destination-address", dst) + \
            [f"  service {s}" for s in (svc if isinstance(svc, list) else [svc]) if s != "any"] + \
            [f"  action {act}"] + ([] if on else ["  disable"]) + [" quit"]

    # -- routes ---------------------------------------------------------------------------------------------------------
    def routes(self):
        out = self.cli["route"]
        for r in self.m["routes"]:
            tag, lk = f"Route {r['dst']}" + (f" via {r['gateway']}" if r["gateway"] else ""), ("route", model.key_of("route", r))
            try:
                dst = ipaddress.ip_network(r["dst"], strict=False)
                gw = ipaddress.ip_address(r["gateway"]) if r["gateway"] else None
                if gw and gw.version != dst.version:
                    raise ValueError("mixed families")
            except ValueError:
                self.say("warn", "route", f"{tag} not written: it is not a plain IPv4 or IPv6 route.", lk, "unsupported",
                         "Add it on the target by hand.")
                out.append((None, None, lk))
                continue
            x, dev = r["interface"], None
            if x in self.vpn_zone:
                self.say("info", "route", f"{tag} not written: it points into IPsec tunnel {x}; Huawei policy-based IPsec "
                         "sends that traffic by the route towards the peer.", lk, "skipped")
                continue
            if x in self.zones:
                mem = [y for y in self.zones[x]["interfaces"] if y in self.port_of]
                dev = self.port_of[mem[0]] if len(mem) == 1 else None
            elif x:
                dev = self.port_of.get(x)
            if x and not dev:
                self.say("warn", "route", f"{tag} not written: its interface {x} is not mapped to one port.", lk, "manual",
                         "Map its interface, or add it on the target by hand.")
                out.append((None, None, lk))
                continue
            if not dev and not gw:
                self.say("warn", "route", f"{tag} not written: it has no gateway and no interface.", lk, "manual",
                         "Add it on the target by hand.")
                out.append((None, None, lk))
                continue
            if not r.get("enabled", True):
                self.say("info", "route", f"{tag} not written: it is disabled in the source and VRP static routes have no "
                         "off switch.", lk, "skipped")
                continue
            if not gw:
                self.add(lk, "partial", f"no next hop: written on {dev} only; on Ethernet add the gateway", target=dev)
            pref = r.get("distance")
            line = (f"ipv6 route-static {dst.network_address} {dst.prefixlen}" if dst.version == 6 else
                    f"ip route-static {dst.network_address} {dst.netmask}") + (f" {dev}" if dev else "") + (f" {gw}" if gw else "") + \
                   (f" preference {max(1, min(255, pref))}" if isinstance(pref, int) and pref != 60 else "") + \
                   (f" description {_txt(r.get('comment'), 35).replace(' ', '_')}" if _txt(r.get("comment"), 35) else "")
            out.append((line, [line], lk))
            self.add(lk, "converted", target=dev or str(gw))

    # -- dynamic routing ------------------------------------------------------------------------------------------------
    def routing(self):
        """m["bgp"] / m["ospf"] -> a basic 'bgp ASN' / 'ospf 1' section (interfaces through the port map). For a
        non-Huawei source, local-zone rules allow the routing protocol (Huawei policy also filters traffic to the box)."""
        out, own, done = self.cli["routing"], self.m.get("vendor") == "huawei", []
        asre = r"\d{1,10}(\.\d{1,5})?"
        for kind in ("bgp", "ospf"):
            x = self.m.get(kind)
            if not x:
                continue
            lk = (kind, str(x.get("asn")) if kind == "bgp" else x.get("router_id") or "ospf")
            if "routes" in self.skip:
                self.add(lk, "skipped", "not selected (routes unticked)")
                continue
            miss, chk, peers = [], [], []
            rid = str(x.get("router_id") or "")
            if rid and not _v4(rid):
                miss.append(f"router-id {rid} (not an IPv4 address)")
            port = lambda n: self.port_of.get(n) or next((self.port_of[i["name"]] for i in self.m["interfaces"]
                                                          if n and i["ip"].split("/")[0] == n and i["name"] in self.port_of), None)
            if kind == "bgp":
                asn = str(x.get("asn") or "")
                if not re.fullmatch(asre, asn):
                    self.say("warn", "routing", f"BGP not written: AS number '{asn}' is not understood. Create it on the "
                             "target by hand.", lk, "manual", "Create it on the target by hand.")
                    out.append((None, None, lk))
                    continue
                g, f4, f6 = [f"bgp {asn}"] + ([f" router-id {rid}"] if _v4(rid) else []), [], []
                for n in x.get("neighbors") or []:
                    ip, ras = str(n.get("ip") or ""), str(n.get("remote_as") or "")
                    if not model.family(ip) or not re.fullmatch(asre, ras):
                        miss.append(f"neighbor {ip or '?'} (address or AS '{ras}' not understood)")
                        continue
                    ip = str(ipaddress.ip_address(ip))
                    g.append(f" peer {ip} as-number {ras}")
                    if _txt(n.get("description"), 80):
                        g.append(f" peer {ip} description {_txt(n.get('description'), 80)}")
                    us = str(n.get("update_source") or "")
                    if us and port(us):
                        g.append(f" peer {ip} connect-interface {port(us)}")
                    elif us:
                        miss.append(f"neighbor {ip} update source {us} (not mapped)")
                    hop = n.get("ebgp_multihop")
                    if hop:
                        g.append(f" peer {ip} ebgp-max-hop" + (f" {hop}" if type(hop) is int and 1 < hop < 255 else ""))
                    if n.get("shutdown"):
                        g.append(f" peer {ip} ignore")
                    (f6 if model.family(ip) == 6 else f4).append(f"  peer {ip} enable")
                    peers.append(ip)
                if not peers:
                    miss.append("no neighbor was written, so BGP peers with nobody")
                nets = {4: [], 6: []}
                for c in x.get("networks") or []:
                    try:
                        nn = ipaddress.ip_network(c, strict=False)
                        nets[nn.version].append(f"  network {nn.network_address} " + str(nn.netmask if nn.version == 4 else nn.prefixlen))
                    except ValueError:
                        miss.append(f"network {c} (not a prefix)")
                red = {"connected": "direct", "static": "static", "ospf": "ospf 1"}
                miss += [f"redistribute {r}" for r in x.get("redistribute") or [] if r not in red]
                imp =[f"  import-route {red[r]}" for r in x.get("redistribute") or [] if r in red]
                f4, f6 = imp + nets[4] + f4, nets[6] + f6
                lines = g + [" ipv4-family unicast"] + f4 + [" quit"] + ([" ipv6-family unicast"] + f6 + [" quit"] if f6 else [])
                if f6:                               # the model holds one redistribute list: IPv4 only, never more
                    chk.append("ipv6-family unicast follows VRP; not confirmed on every USG firmware" +
                               ("; redistribution is written under ipv4-family only" if imp else ""))
                rules = ("bgp", [" service 0 protocol tcp destination-port 179", " service 1 protocol tcp source-port 179"], peers)
            else:
                lines = ["ospf 1" + (f" router-id {rid}" if _v4(rid) else "")]
                red = {"connected": "direct", "static": "static", "bgp": "bgp"}
                lines += [f" import-route {red[r]}" for r in x.get("redistribute") or [] if r in red]
                miss += [f"redistribute {r}" for r in x.get("redistribute") or [] if r not in red]
                lines += list(dict.fromkeys(f" silent-interface {port(p)}" for p in x.get("passive") or [] if port(p)))
                miss += [f"passive interface {p} (not mapped)" for p in x.get("passive") or [] if not port(p)]
                ifs = {i["name"]: i for i in self.m["interfaces"]}
                for a in x.get("areas") or []:
                    aid, body = _area(a.get("id")), []
                    for c in a.get("networks") or []:
                        try:
                            nn = ipaddress.ip_network(c, strict=False)
                            (body.append(f"  network {nn.network_address} {nn.hostmask}") if nn.version == 4 else
                             miss.append(f"area {aid} network {c} (IPv6: OSPFv3 is not written)"))
                        except ValueError:
                            miss.append(f"area {aid} network {c} (not a prefix)")
                    for n in a.get("interfaces") or []:
                        ip = (ifs.get(n) or {}).get("ip", "").split("/")[0]
                        if port(n) and _v4(ip):          # the interface's own address: 'network A 0.0.0.0'
                            body.append(f"  network {ip} 0.0.0.0")
                        else:
                            miss.append(f"area {aid} interface {n} ({'no IPv4 address' if port(n) else 'not mapped'})")
                    if aid and body:
                        typ = [f"  {a['type']}"] if a.get("type") in ("stub", "nssa") else []
                        lines += [f" area {aid}"] + typ + list(dict.fromkeys(body)) + [" quit"]
                    elif not aid:
                        miss.append(f"area {a.get('id')} (id not understood)")
                if x.get("areas") and any(a.get("interfaces") for a in x["areas"]):
                    chk.append("area interfaces are written as 'network <interface address> 0.0.0.0'")
                rules = ("ospf", [" service 0 protocol 89"], [])
            out.append((lines[0], lines + ["quit"], lk))
            tag = f"BGP AS {x.get('asn')}" if kind == "bgp" else "OSPF (process 1)"
            if miss:
                self.say("warn", "routing", f"{tag}: left out: {'; '.join(miss)}. Add them on the target by hand.")
            self.add(lk, "partial" if miss else "converted", "; ".join(([f"left out: {'; '.join(miss)}"] if miss else []) + chk),
                     "Add what was left out on the target." if miss else "", lines[0])
            if not own:                                  # Huawei policy filters traffic to the box (local zone) too
                adr = [a for a in map(self.aref, rules[2]) if a]
                svc = self.fit("service", f"ark_{rules[0]}", self.taken_s)
                self.cli["service"].append((svc, [f"ip service-set {svc} type object"] + rules[1] + ["quit"], None))
                for d, z, side in (("in", "destination-zone", "source"), ("out", "source-zone", "destination")):
                    rn = self.fit("rule", f"ark_{rules[0]}_{d}", self.taken_r)
                    self.cli["security-policy"].append((rn, [f" rule name {rn}", f"  description Ark: {tag} with the box",
                                                             f"  {z} local"] + [f"  {side}-address address-set {a}" for a in adr] +
                                                        [f"  service {svc}", "  action permit", " quit"], None))
                    done.append(rn)
        if self.cli["routing"]:
            self.say("info", "routing", "BGP/OSPF neighbor passwords and keys are never carried: set authentication on the "
                     "target if the source uses it." + (f" Security-policy rules {', '.join(done)} allow the routing "
                                                         "protocol to and from the box (local zone)." if done else ""))

    # -- IPsec ----------------------------------------------------------------------------------------------------------
    def alg(self, p):
        """Normalised proposal 'aes256-sha256' -> (Huawei encryption, Huawei hash) or None."""
        enc, _, h = (p or "").partition("-")
        return (HW_ENC[enc], HW_HASH[h]) if enc in HW_ENC and h in HW_HASH else None

    def vpns(self):
        from fortigate_ir import _prop                   # one proposal parser for every vendor's spelling
        out, acl, prop, pol, svc = self.cli["ipsec"], 3999, 99, {}, None
        own = self.m.get("vendor") == "huawei"           # a Huawei source carries its own local-zone rules for IKE/ESP
        for v in self.m["vpns"]:
            lk, why = ("vpn", v["name"]), []
            port = self.port_of.get(v["interface"])
            if not _v4(v.get("peer") or ""):
                why.append("the peer is not a fixed IPv4 address")
            if not port:
                why.append(f"its interface {v['interface'] or '(none)'} is not mapped")
            if v["ike"] not in (1, 2) or not v["psk"]:
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
            a1 = [self.alg(_prop(x, 1)) for x in v["p1"]]
            a2 = [self.alg(_prop(x, 2)) for x in v["p2"]]
            if not a1 or not a2:
                why.append("its proposals are not set")
            elif not a1[0] or not a2[0]:
                why.append(f"its proposals {', '.join(v['p1'][:1] + v['p2'][:1])} have no Huawei form here (DES/3DES/AES-CBC "
                           "with MD5/SHA1/SHA2 only)")
            dh = [re.match(r"\d+", str(x)) for x in v["dh"]]
            if None in dh or (dh and dh[0].group() not in HW_DH):
                why.append(f"its DH group is not one Huawei writes ({', '.join(HW_DH)})")
            try:
                pairs = [(ipaddress.IPv4Network(a, strict=False), ipaddress.IPv4Network(b, strict=False))
                         for a in v["local"] or ["0.0.0.0/0"] for b in v["remote"] or ["0.0.0.0/0"]]
            except ValueError:
                why.append("its protected networks are not plain subnets")
            else:
                if any(a.prefixlen == 0 and b.prefixlen == 0 for a, b in pairs):
                    why.append("its protected networks are any (a route-based tunnel): a policy-based ACL would encrypt all "
                               "traffic leaving the interface; build it as a Tunnel interface with an ipsec profile")
            if why:
                bad = any("Huawei form" in w or "pre-shared" in w for w in why)
                self.say("warn", "vpn", f"IPsec tunnel {v['name']} (peer {v.get('peer') or '?'}) not written: {'; '.join(why)}. "
                         "Create it on the target by hand.", lk, "unsupported" if bad else "manual", "Create it on the target by hand.")
                out.append((None, None, lk))
                continue
            n = self.fit("vpn", v["name"], self.taken_v, lk)
            key = self.keys.get(v["name"])
            if key and (not isinstance(key, str) or not re.fullmatch(r"[!-~]+", key) or "?" in key):
                self.say("warn", "vpn", f"IPsec tunnel {n}: the typed key holds a space, '?', a control or non-ASCII character, "
                         "which a pasted VRP script cannot carry, so it was not written. Enter it on the target by hand.")
                key = None
            (e1, h1), (e2, h2) = a1[0], a2[0]
            g = dh[0].group() if dh else None if own else "14"   # a Huawei source without 'dh' keeps the device default
            # optional Vpn keys (model.py); an absent key = not known from the source, so it is named in the warning
            pm = re.search(r"PFS (?:group)?(\d+)", v.get("comment") or "")           # the ASA reader's comment
            pfs = str(v["pfs"] or "") if "pfs" in v else pm[1] if pm else None
            life = lambda k, lo: v.get(k) if isinstance(v.get(k), int) and lo <= v[k] <= 604800 else None
            l1, l2 = life("life1", 60), life("life2", 30)
            ifip = next((i["ip"].split("/")[0] for i in self.m["interfaces"] if i["name"] == v["interface"] and i["ip"]), "")
            lip = v.get("local_ip") if _v4(v.get("local_ip") or "") and v.get("local_ip") != ifip else ""
            gaps = [w for w, k in (("PFS (none written)", "pfs"), ("IKE SA lifetime", "life1"), ("IPsec SA lifetime", "life2"))
                    if k not in v and not (k == "pfs" and pfs)] + ([] if dh or own else ["IKE DH group (group14 written)"]) + \
                   (["IKEv1 exchange mode (main)"] if v["ike"] == 1 and "mode" not in v else [])
            gaps += [f"{w} SA lifetime {v[k]} s (out of range, not written)" for w, k, x in (("IKE", "life1", l1), ("IPsec", "life2", l2))
                     if v.get(k) is not None and x is None]
            if pfs and pfs not in HW_DH:
                gaps.append(f"PFS group {pfs} (no Huawei form, none written)")
                pfs = ""
            check = ([f"tunnel local {lip} is the V500/V600 form (older firmware: local-address)"] if lip else []) + \
                    (["DES/3DES are weak and their keyword (3des or 3des-cbc) differs between firmware versions"]
                     if {e1, e2} & {"des", "3des"} else []) + \
                    ([f"integrity-algorithm {HW_INTEG[h1]} is not confirmed for every firmware"] if v["ike"] == 2 and h1 in HW_INTEG else [])
            if port not in pol:
                pol[port] = (self.fit("vpn", f"ark_ipsec_{len(pol) + 1}", self.taken_v), [])
            pname, lst = pol[port]
            k = len(lst) + 1
            lines = [f"acl number {acl}"] + [f" rule {5 * j} permit ip source {a.network_address} {a.hostmask} destination "
                                              f"{b.network_address} {b.hostmask}" for j, (a, b) in enumerate(pairs, 1)] + ["quit"]
            lines += [f"ike proposal {prop}", f" encryption-algorithm {e1}", f" authentication-algorithm {h1}"] + \
                     ([f" integrity-algorithm {HW_INTEG.get(h1, 'hmac-' + h1)}", f" prf hmac-{h1}"] if v["ike"] == 2 else []) + \
                     ([f" dh group{g}"] if g else []) + [" authentication-method pre-share"] + \
                     ([f" sa duration {l1}"] if l1 else []) + ["quit"]
            lines += [f"ike peer {n}"] + ([" undo version 2"] if v["ike"] == 1 else []) + \
                     ([" exchange-mode aggressive"] if v["ike"] == 1 and v.get("mode") == "aggressive" else []) + \
                     [f" pre-shared-key {key or secrets.token_urlsafe(24)}", f" ike-proposal {prop}", f" remote-address {v['peer']}", "quit"]
            lines += [f"ipsec proposal {n}", f" esp authentication-algorithm {h2}", f" esp encryption-algorithm {e2}", "quit",
                      f"ipsec policy {pname} {k * 10} isakmp", f" security acl {acl}", f" ike-peer {n}", f" proposal {n}"] + \
                     ([f" pfs dh-group{pfs}"] if pfs else []) + ([f" tunnel local {lip}"] if lip else []) + \
                     ([f" sa duration time-based {l2}"] if l2 else []) + ["quit"]
            made = []
            if not own and lk not in self.exists:        # Huawei drops IKE/ESP to the box unless local-zone rules allow it
                if svc is None:
                    svc = self.fit("service", "ark_ike_esp", self.taken_s)
                    self.cli["service"].append((svc, [f"ip service-set {svc} type object", " service 0 protocol udp destination-port 500",
                                                      " service 1 protocol udp destination-port 4500", " service 2 protocol 50", "quit"], None))
                pa, dsc = self.aref(v["peer"]), _txt(f"Ark: IKE and ESP with IPsec peer {v['peer']} (tunnel {n})", DESC)
                for d, z, side in (("in", "destination-zone", "source"), ("out", "source-zone", "destination")):
                    rn = self.fit("rule", f"ark_ike_{n}"[:_names.limit("huawei", "rule") - 4] + f"_{d}", self.taken_r)
                    self.cli["security-policy"].append((rn, [f" rule name {rn}", f"  description {dsc}", f"  {z} local",
                                                             f"  {side}-address address-set {pa}", f"  service {svc}",
                                                             "  action permit", " quit"], None))
                    made.append(rn)
            if k == 1:
                lines += [f"interface {port}", f" ipsec policy {pname}", "quit"]
            lst.append(n)
            acl, prop = acl - 1, prop - 1
            out.append((n, lines, lk))
            if v["interface"] in self.zone_of_if:
                self.vpn_zone[v["name"]] = self.zone_of_if[v["interface"]]
                if any(i["name"] == v["name"] for i in self.m["interfaces"]):
                    self.add(("interface", v["name"]), "changed", f"IPsec runs on {port}: rules use its zone "
                             f"{self.vpn_zone[v['name']]}", target=self.vpn_zone[v["name"]])
            self.add(lk, "partial", f"written as policy-based IPsec on {port} (ACL {acl + 1}); algorithm keywords follow "
                     "USG6000 V500/V600 (aes-256, sha2-256, hmac-sha2-256)" + "".join(f"; {c}" for c in check) +
                     (f"; not in the source, check against the peer: {', '.join(gaps)}" if gaps else "") +
                     (f"; security-policy rules {' and '.join(made)} allow IKE/ESP with the peer" if made else
                      "; IKE/ESP to the box needs the source's local-zone rules (carried with its other rules)"),
                     "Check it against the peer.", n)
            if key:
                self.keyed.append(v["name"])
            else:
                self.say("warn", "vpn", f"IPsec tunnel {n} written with a RANDOM pre-shared key: set the real key (ike peer "
                         f"{n} / pre-shared-key ...).", lk, "partial", "Enter the real key on the target.", n)
