"""Cisco ASA <-> vendor-neutral Model (see the MODULE CONTRACT in model.py).

read(data, name="", opts=None) -> Model
    ASA 8.3+/9.x 'show running-config'; also tolerates 'show access-list' pastes and FTD LINA output.
    opts["implicit_permit"] = True synthesises the ASA's implicit higher-to-lower security-level permits
    (off by default: they widen the target, so a note is written instead; see docs/research/13 item 4).
write(m, opts) -> {"files": [ASA CLI script to paste in config mode], "notes", "stats"}

Research: docs/research/08 (syntax), 09 (mapping), 13 (corrections: port table, implicit permit, split object NAT).
"""
import ipaddress, re
from model import (ANY, empty, iface, addr, svc, rule, nat, route, note, to_cidr, classify, safe_name, flatten,
                   validate, index)

# ---- ASA literal tables (ASA 9.22 "Addresses, Protocols, and Ports", corrected per note 13) ----------------------
PROTOS = {"ah": 51, "eigrp": 88, "esp": 50, "gre": 47, "icmp": 1, "icmp6": 58, "igmp": 2, "igrp": 9, "ip": 0,
          "ipinip": 4, "ipsec": 50, "nos": 94, "ospf": 89, "pcp": 108, "pim": 103, "pptp": 47, "snp": 109, "tcp": 6,
          "udp": 17, "sctp": 132}
PORTS = {"aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "cifs": 3020,
         "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748, "daytime": 13, "discard": 9, "dnsix": 195, "domain": 53,
         "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70, "h323": 1720, "hostname": 101,
         "http": 80, "https": 443, "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "klogin": 543, "kshell": 544,
         "ldap": 389, "ldaps": 636, "login": 513, "lotusnotes": 1352, "lpd": 515, "mobile-ip": 434, "nameserver": 42,
         "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfs": 2049, "nntp": 119, "ntp": 123,
         "pcanywhere-data": 5631, "pcanywhere-status": 5632, "pim-auto-rp": 496, "pop2": 109, "pop3": 110,
         "pptp": 1723, "radius": 1645, "radius-acct": 1646, "rip": 520, "rsh": 514, "rtsp": 554, "secureid-udp": 5510,
         "sip": 5060, "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22, "sunrpc": 111, "syslog": 514,
         "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540, "who": 513, "whois": 43,
         "www": 80, "xdmcp": 177,
         "kerberos": 750}   # kerberos=750 is the legacy (9.2) literal: read only, never written (writer emits numbers)
ICMP4 = {"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5, "alternate-address": 6, "echo": 8,
         "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12,
         "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15, "information-reply": 16,
         "mask-request": 17, "mask-reply": 18, "traceroute": 30, "conversion-error": 31, "mobile-redirect": 32}
ICMP6 = {"unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "echo": 128,
         "echo-request": 128, "echo-reply": 129, "membership-query": 130, "membership-report": 131,
         "membership-reduction": 132, "router-solicitation": 133, "router-advertisement": 134,
         "neighbor-solicitation": 135, "neighbor-advertisement": 136, "neighbor-redirect": 137, "router-renumbering": 138}
LOG_LEVELS = {"emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging"}
PORTED = ("tcp", "udp", "sctp", "tcp-udp")
OPS = ("eq", "lt", "gt", "neq", "range")
IGNORE = set("""hostname domain-name enable passwd names name interface object object-group access-list access-group
nat route crypto tunnel-group username same-security-traffic time-range banner ftp dns pager logging mtu icmp asdm arp
timeout aaa aaa-server user-identity ssh telnet http snmp-server ntp threat-detection class-map policy-map
service-policy prompt call-home Cryptochecksum: license service-module no console dynamic-access-policy-record
password-policy password priority-queue ip ipv6 monitor-interface tcp-map snmp-map xlate boot terminal clock
management-access mac-address jumbo-frame flow-export vpn-sessiondb ssl quit end isakmp object-group-search
crashinfo auto-update smart-licensing service dhcp-client webvpn group-policy dhcpd dhcprelay ASA PIX NGFW
failover router global static mode context firewall sysopt nat-control fixup""".split())

def _txt(s, limit):
    """Free text for a remark/description: one line, no '?' (pasting '?' into the ASA CLI opens help)."""
    return " ".join(re.sub(r"[?\x00-\x1f]", " ", str(s or "")).split())[:limit].strip()


def _v4(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def _plen(mask):
    """Prefix length of a contiguous dotted netmask, else None (ASA never takes wildcard masks)."""
    try:
        n = int(ipaddress.IPv4Address(mask))
    except ValueError:
        return None
    inv = ~n & 0xFFFFFFFF
    return None if inv & (inv + 1) else 32 - inv.bit_length()


def _pfmt(ranges):
    return "_".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def _lookup(table, net):
    """Interfaces traffic to `net` leaves by: the best route containing it, plus every more specific route inside it.
    table = [(IPv4Network, ifname, metric)] (connected routes have metric 0)."""
    cont = [t for t in table if net.subnet_of(t[0])]
    out = []
    if cont:
        best = max(t[0].prefixlen for t in cont)
        cand = [t for t in cont if t[0].prefixlen == best]
        low = min(t[2] for t in cand)
        out = [t[1] for t in cand if t[2] == low]
    out += [t[1] for t in table if t[0].subnet_of(net) and t[0] != net]
    return list(dict.fromkeys(out))


def _nets(a):
    """IPv4 networks of a model address dict; None when unknown (fqdn, geo, IPv6)."""
    try:
        if a["type"] == "any":
            return [ipaddress.IPv4Network("0.0.0.0/0")]
        if a["type"] == "host":
            return [ipaddress.IPv4Network(a["value"] + "/32")]
        if a["type"] == "subnet":
            return [ipaddress.IPv4Network(a["value"], strict=False)]
        if a["type"] == "range":
            lo, hi = [ipaddress.IPv4Address(x.strip()) for x in a["value"].split("-")]
            return list(ipaddress.summarize_address_range(lo, hi))
    except (ValueError, TypeError):
        pass
    return None


def _addr_nets(name, a_idx, groups, seen=None):
    """Networks covered by an address or (nested) group name; None if any member is unknown."""
    if name == ANY:
        return [ipaddress.IPv4Network("0.0.0.0/0")]
    out = []
    for leaf in flatten(name, groups, seen):
        a = a_idx.get(leaf)
        n = _nets(a) if a and a.get("type") != "group" else None
        if n is None:
            return None
        out += n
    return out


def detect(text):
    if isinstance(text, bytes):
        text = text[:200000].decode("utf-8", "replace")
    t = text[:200000]
    if t.lstrip().startswith("<") or "#config-version=" in t[:300] or re.search(r"^config system ", t, re.M):
        return False
    return bool(re.search(r"^(ASA|PIX|NGFW) Version \d", t, re.M)
                or re.search(r"^access-list \S+ (line \d+ )?(extended|advanced|remark) ", t, re.M)
                or (re.search(r"^interface \S+", t, re.M) and re.search(r"^ nameif \S+", t, re.M)))


# =====================================================================================================================
# read
# =====================================================================================================================
class _Reader:
    def __init__(self, text, opts):
        self.opts = opts or {}
        self.m = empty("asa")
        self.aliases = {}
        self.addrs, self.agroups = {}, {}            # name -> model dict (insertion ordered)
        self.svcs, self.sgroups = {}, {}
        self.v6 = set()                              # IPv6-only network object/group names
        self.porttype = {}                           # typed port group name -> tcp|udp|tcp-udp
        self.portranges = {}                         # typed port group name -> [[lo,hi]] (own members) and nested
        self.netkinds = {}                           # declared network object/group names (for generated-name clashes)
        self.svckinds = {}                           # declared service names -> object|service|protocol|icmp-type
        self.gen = {}                                # (kind, key) -> generated name
        self.ifs = {}                                # nameif -> info
        self.unknown = {}
        self.protogroups = set()
        self.natno = 0
        self.badnat = set()
        self.blocks = self._blocks(text)

    # ---- notes -------------------------------------------------------------------------------------------------
    def n(self, level, area, msg):
        note(self.m, level, area, msg)

    # ---- text -> blocks ----------------------------------------------------------------------------------------
    def _blocks(self, text):
        out, cur = [], None
        self.paste = False
        for no, raw in enumerate(text.splitlines(), 1):
            line = raw.rstrip()
            s = line.strip()
            if not s or s[0] in "!:" or s.startswith("Cryptochecksum"):
                continue
            if not re.match(r"\s*(description|banner|name|remark)\b", line) and " remark " not in line:
                line = re.sub(r"\s+!\s.*$", "", line)            # trailing '! comment' (Batfish-style fixtures)
            if re.match(r"\s*access-list \S+;", line) or re.match(r"\s*access-list cached", line) or \
                    re.match(r"\s+alert-interval", line):
                self.paste = True                                 # 'show access-list' headers
                continue
            if "(hitcnt=" in line:
                self.paste = True
                line = re.sub(r"\(hitcnt=\d+\)", "", line)
                line = re.sub(r"\(inactive\)", " inactive", line)
                line = re.sub(r"\s+0x[0-9a-fA-F]+\s*$", "", line).rstrip()
            if line[0] in " \t":
                if cur is not None:
                    cur[2].append(line.strip())
                continue
            cur = (no, line.split(), [])
            out.append(cur)
        return out

    def ip(self, tok):
        return self.aliases.get(tok, tok)

    # ---- generated objects -------------------------------------------------------------------------------------
    def _uniq(self, base, *taken):
        n, i = base, 2
        while any(n in d for d in taken) or n.lower() == ANY:
            n = f"{base}_{i}"
            i += 1
        return n

    def gen_addr(self, typ, value):
        k = ("a", typ, value)
        if k not in self.gen:
            pre = {"host": "h_", "subnet": "n_", "range": "r_"}[typ]
            base = pre + (value.replace("/", "_") if typ == "subnet" else value)
            name = self._uniq(base, self.netkinds, self.addrs, self.agroups)
            self.addrs[name] = addr(name, typ, value)
            self.gen[k] = name
        return self.gen[k]

    def gen_svc(self, s):
        """Name for an inline service (stable, deduplicated by definition)."""
        k = ("s", s["proto"], tuple(map(tuple, s["dst"])), tuple(map(tuple, s["src"])), s["icmp_type"], s["icmp_code"],
             s["ipproto"])
        if k not in self.gen:
            p = s["proto"]
            if p in PORTED:
                full = [[1, 65535]]
                base = f"{p}_" + ("all" if not s["dst"] or s["dst"] == full else _pfmt(s["dst"]))
                if s["src"] and s["src"] != full:
                    base += "_src" + _pfmt(s["src"])
            elif p in ("icmp", "icmp6"):
                base = p + ("_any" if s["icmp_type"] is None else f"_{s['icmp_type']}") + \
                    ("" if s["icmp_code"] is None else f"_{s['icmp_code']}")
            else:
                base = f"ip_{s['ipproto']}"
            base = base[:60]
            name = self._uniq(base, self.svckinds, self.svcs, self.sgroups)
            self.svcs[name] = dict(s, name=name)
            self.gen[k] = name
        return self.gen[k]

    # ---- small parsers -----------------------------------------------------------------------------------------
    def port(self, tok):
        if tok.isdigit() and int(tok) <= 65535:
            return int(tok)
        if tok in PORTS:
            return PORTS[tok]
        raise ValueError(f"unknown port name '{tok}'")

    def ports(self, t, i):
        """Port operator at t[i] -> ([[lo,hi]...], next index)."""
        op = t[i]
        if op == "range":
            return [[self.port(t[i + 1]), self.port(t[i + 2])]], i + 3
        p = self.port(t[i + 1])
        if op == "eq":
            r = [[p, p]]
        elif op == "lt":
            r = [[1, p - 1]]
        elif op == "gt":
            r = [[p + 1, 65535]]
        else:                                                     # neq: two ranges, port 0 left out (note 13 G3)
            r = [x for x in ([1, p - 1], [p + 1, 65535]) if x[0] <= x[1]]
        if not r or r[0][0] > r[0][1]:
            raise ValueError(f"'{op} {t[i + 1]}' matches no port")
        return r, i + 2

    def proto(self, tok):
        """ASA protocol token -> (model proto, ipproto)."""
        p = PROTOS.get(tok, int(tok) if tok.isdigit() and int(tok) < 256 else None)
        if p is None:
            raise ValueError(f"unknown protocol '{tok}'")
        return {0: ("any", None), 1: ("icmp", None), 6: ("tcp", None), 17: ("udp", None), 58: ("icmp6", None),
                132: ("sctp", None)}.get(p, ("ip", p))

    def icmp(self, proto, t, i):
        """Optional ICMP type [code] at t[i] -> (type, code, next index)."""
        tab = ICMP6 if proto == "icmp6" else ICMP4
        if i < len(t) and (t[i] in tab or t[i].isdigit()):
            ty = tab.get(t[i], int(t[i]) if t[i].isdigit() else None)
            i += 1
            if i < len(t) and t[i].isdigit():
                return ty, int(t[i]), i + 1
            return ty, None, i
        return None, None, i

    def svc_spec(self, t, name=""):
        """'tcp source eq 1 destination range 2 3' / 'icmp echo' / 'gre' / 'udp eq 53' -> model service dict."""
        proto = t[0]
        if proto == "tcp-udp":
            p, ipp = "tcp-udp", None
        else:
            p, ipp = self.proto(proto)
        s = svc(name, p, ipproto=ipp)
        i = 1
        if p in PORTED:
            src = dst = None
            while i < len(t):
                if t[i] == "source":
                    src, i = self.ports(t, i + 1)
                elif t[i] == "destination":
                    dst, i = self.ports(t, i + 1)
                elif t[i] in OPS:
                    dst, i = self.ports(t, i)
                else:
                    raise ValueError(f"unexpected '{t[i]}'")
            s["dst"], s["src"] = dst or [[1, 65535]], src or []
        elif p in ("icmp", "icmp6"):
            s["icmp_type"], s["icmp_code"], i = self.icmp(p, t, 1)
            if i < len(t):
                raise ValueError(f"unexpected '{t[i]}'")
        elif len(t) > 1:
            raise ValueError(f"unexpected '{t[1]}'")
        return s

    def net_member(self, t, i):
        """Address at t[i] inside objects/groups/NAT: 'host X' | 'X MASK' | 'v6/len' | 'object N' -> (name|None, i)."""
        if t[i] == "host":
            v = self.ip(t[i + 1])
            if _v4(v):
                return self.gen_addr("host", v), i + 2
            return None, i + 2                                   # IPv6 host
        if t[i] == "object":
            return t[i + 1], i + 2
        v = self.ip(t[i])
        if _v4(v):
            pl = _plen(t[i + 1]) if i + 1 < len(t) else None
            if pl is None:
                raise ValueError(f"bad netmask '{' '.join(t[i:i + 2])}'")
            if pl == 32:
                return self.gen_addr("host", v), i + 2
            return self.gen_addr("subnet", str(ipaddress.IPv4Network(f"{v}/{pl}", strict=False))), i + 2
        if ":" in v:
            return None, i + 1
        raise ValueError(f"unknown address '{t[i]}'")

    # ---- passes ------------------------------------------------------------------------------------------------
    def run(self):
        m = self.m
        for p in (self.pass_header, self.pass_interfaces, self.pass_objects, self.pass_routes, self.pass_acls,
                  self.pass_nat, self.link_dnat, self.pass_vpn, self.pass_misc):
            try:
                p()
            except Exception as e:                                   # one odd block must not cost the whole file
                self.n("error", "General", f"Part of the ASA file could not be read ({p.__name__}: "
                                           f"{type(e).__name__}: {e}); what that part holds is missing.")
        m["addresses"] = list(self.addrs.values())
        m["addr_groups"] = list(self.agroups.values())
        m["services"] = list(self.svcs.values())
        m["svc_groups"] = list(self.sgroups.values())
        for p in validate(m):
            self.n("error", "Check", f"Internal reference problem (please report): {p}")
        return m

    def pass_header(self):
        vers, hosts = [], []
        for no, t, ch in self.blocks:
            if len(t) >= 3 and t[0] in ("ASA", "PIX", "NGFW") and t[1] == "Version":
                vers.append((t[0], t[2]))
            elif t[0] == "hostname" and len(t) > 1:
                hosts.append(t[1])
            elif t[0] == "name" and len(t) >= 3 and (_v4(t[1]) or ":" in t[1]):
                self.aliases[t[2]] = t[1]
            elif t[0] == "object" and len(t) >= 3:
                (self.netkinds if t[1] == "network" else self.svckinds)[t[2]] = t[1]
            elif t[0] == "object-group" and len(t) >= 3:
                (self.netkinds if t[1] == "network" else self.svckinds)[t[2]] = t[1]
        m = self.m
        if hosts:
            m["hostname"] = hosts[0]
        if vers:
            m["model"] = {"PIX": "PIX", "NGFW": "FTD"}.get(vers[0][0], "ASA")
            m["version"] = vers[0][1]
        if len(vers) > 1 or len(set(hosts)) > 1:
            self.n("warn", "General", f"The file holds {max(len(vers), len(set(hosts)))} configurations "
                                      f"({', '.join(dict.fromkeys(hosts)) or 'unnamed'}); they were read as one.")
        self.ftd = m["model"] == "FTD" or any(t[0] == "access-list" and len(t) > 2 and t[2] == "advanced"
                                               for _, t, _ in self.blocks)
        mv = re.match(r"(\d+)\.(\d+)", m["version"])
        self.pre83 = m["model"] == "PIX" or bool(mv and (int(mv[1]), int(mv[2])) < (8, 3))
        if self.pre83:
            self.n("error", "General", f"Version {m['version']} is older than 8.3: its ACLs name translated (public) "
                                       "addresses and its NAT syntax (nat/global/static) is not converted. Upgrade the "
                                       "config to 8.3+ syntax first or check every rule by hand.")
        if self.ftd:
            m["model"] = "FTD"
            self.n("warn", "General", "This is FTD (LINA) output: application, URL, user, intrusion and file conditions "
                                      "live in Snort and are not in this file. Use the FMC export for full fidelity.")
        if self.paste:
            self.n("warn", "General", "This looks like 'show access-list' output: hit counts were removed. Paste "
                                      "'show running-config' too, so objects, interfaces and bindings are known.")

    def pass_interfaces(self):
        raw = []
        for no, t, ch in self.blocks:
            if t[0] != "interface" or len(t) < 2:
                continue
            d = {"hw": t[1], "nameif": "", "level": None, "ip": "", "mode": "static", "standby": "", "shut": False,
                 "desc": "", "vlan": None, "chan": None, "bridge": None, "mgmt": False, "members": [], "v6": False}
            for c in ch:
                c_t = c.split()
                k = c_t[0]
                if k == "nameif" and len(c_t) > 1:
                    d["nameif"] = c_t[1]
                elif k == "security-level" and len(c_t) > 1 and c_t[1].isdigit():
                    d["level"] = int(c_t[1])
                elif k == "ip" and len(c_t) > 2 and c_t[1] == "address":
                    if c_t[2] in ("dhcp", "pppoe"):
                        d["mode"] = c_t[2]
                    elif len(c_t) > 3 and _v4(self.ip(c_t[2])) and _plen(c_t[3]) is not None:
                        d["ip"] = to_cidr(self.ip(c_t[2]), _plen(c_t[3]))
                        if "standby" in c_t:
                            d["standby"] = self.ip(c_t[c_t.index("standby") + 1])
                elif k == "shutdown":
                    d["shut"] = True
                elif k == "description":
                    d["desc"] = c[len("description"):].strip()
                elif k == "vlan" and len(c_t) > 1 and c_t[1].isdigit():
                    d["vlan"] = int(c_t[1])
                elif k == "channel-group" and len(c_t) > 1:
                    d["chan"] = c_t[1]
                elif k == "bridge-group" and len(c_t) > 1:
                    d["bridge"] = c_t[1]
                elif k == "management-only":
                    d["mgmt"] = True
                elif k == "member-interface" and len(c_t) > 1:
                    d["members"].append(c_t[1])
                elif k == "ipv6":
                    d["v6"] = True
            raw.append(d)
        name_of = {d["hw"]: d["nameif"] or d["hw"] for d in raw}
        standby, v6 = [], []
        for d in raw:
            hw, low = d["hw"], d["hw"].lower()
            kw = {"physical_port": hw, "ip": d["ip"], "mode": d["mode"], "enabled": not d["shut"],
                  "description": d["desc"], "level": d["level"] if d["nameif"] else None}
            if "." in hw:
                kw.update(kind="vlan", vlan=d["vlan"], parent=name_of.get(hw.split(".")[0], hw.split(".")[0]))
            elif low.startswith("port-channel"):
                num = re.sub(r"\D", "", hw)
                kw.update(kind="aggregate", members=[name_of[x["hw"]] for x in raw if x["chan"] == num])
            elif low.startswith("bvi"):
                num = re.sub(r"\D", "", hw)
                kw.update(kind="switch", members=[name_of[x["hw"]] for x in raw if x["bridge"] == num])
                self.n("warn", "Interfaces", f"{hw} is a bridge (transparent/bridge-group) interface: converted as a "
                                             "switch with its members; check the bridging design on the target.")
            elif low.startswith("redundant"):
                kw.update(kind="other", members=[name_of.get(x, x) for x in d["members"]])
                self.n("warn", "Interfaces", f"{hw} is an ASA redundant pair ({', '.join(d['members'])}): map it by hand.")
            elif low.startswith("tunnel"):
                kw.update(kind="tunnel")
            elif low.startswith("loopback"):
                kw.update(kind="loopback")
            elif low.startswith("vlan"):
                kw.update(kind="vlan", vlan=int(re.sub(r"\D", "", hw) or 0) or None)
            if d["nameif"]:
                lv = d["level"]
                kw["role"] = "" if lv is None or d["mgmt"] else "wan" if lv == 0 else "lan" if lv == 100 else "dmz"
                self.ifs[d["nameif"]] = {"level": lv if lv is not None else 0, "mgmt": d["mgmt"], "on": not d["shut"],
                                         "net": ipaddress.IPv4Interface(d["ip"]) if d["ip"] else None, "hw": hw}
                if d["mgmt"]:
                    self.n("info", "Interfaces", f"{d['nameif']} ({hw}) is management-only: it carries no through "
                                                 "traffic, so no rule was given it as a destination.")
            if d["standby"]:
                standby.append(f"{name_of[hw]} {d['standby']}")
            if d["v6"]:
                v6.append(name_of[hw])
            self.m["interfaces"].append(iface(name_of[hw], **kw))
        if standby:
            self.n("info", "Interfaces", "Failover standby addresses were not converted: " + ", ".join(standby) + ".")
        if v6:
            self.n("info", "Interfaces", "IPv6 interface addresses were not converted (IPv4 only): " + ", ".join(v6) + ".")

    def pass_objects(self):
        self.objnat = []                                              # (object name, nat tokens, line no)
        descs = {}
        for no, t, ch in self.blocks:
            if t[0] == "object" and len(t) >= 3 and t[1] == "network":
                self.obj_network(t[2], ch, no, descs)
            elif t[0] == "object" and len(t) >= 3 and t[1] == "service":
                self.obj_service(t[2], ch)
        for no, t, ch in self.blocks:
            if t[0] == "object-group" and len(t) >= 3:
                self.obj_group(t[1], t[2], t[3:], ch)
        self.timeranges = {t[1]: ch for no, t, ch in self.blocks if t[0] == "time-range" and len(t) > 1}

    def obj_network(self, name, ch, no, descs):
        for c in ch:
            t = c.split()
            k = t[0]
            try:
                if k == "description":
                    descs[name] = c[len("description"):].strip()
                    if name in self.addrs:
                        self.addrs[name]["comment"] = descs[name]
                elif k == "host":
                    v = self.ip(t[1])
                    self._set_obj(name, "host", v, descs.get(name, ""))
                elif k == "subnet":
                    v = self.ip(t[1])
                    if "/" in v or ":" in v:
                        self._set_obj(name, "v6", v, "")
                    else:
                        pl = _plen(t[2])
                        if pl is None:
                            raise ValueError(f"bad netmask {t[2]}")
                        self._set_obj(name, "subnet", str(ipaddress.IPv4Network(f"{v}/{pl}", strict=False)),
                                      descs.get(name, ""))
                elif k == "range":
                    a, b = self.ip(t[1]), self.ip(t[2])
                    self._set_obj(name, "range", f"{a}-{b}", descs.get(name, ""))
                elif k == "fqdn":
                    fam = t[1] if t[1] in ("v4", "v6") else ""
                    self._set_obj(name, "v6" if fam == "v6" else "fqdn", t[-1], descs.get(name, ""))
                elif k == "nat":
                    self.objnat.append((name, t[1:], no))
                else:
                    self.n("warn", "Objects", f"object network {name}: '{c}' not converted.")
            except (IndexError, ValueError) as e:
                self.n("error", "Objects", f"object network {name}: could not read '{c}' ({e}).")

    def _set_obj(self, name, typ, value, comment):
        if typ == "host" and not _v4(value) or typ == "range" and not all(_v4(x) for x in value.split("-")) or typ == "v6":
            self.v6.add(name)
            self.addrs.pop(name, None)
            return
        self.addrs[name] = addr(name, typ, value, comment)

    def obj_service(self, name, ch):
        comment, spec = "", None
        for c in ch:
            t = c.split()
            if t[0] == "description":
                comment = c[len("description"):].strip()
            elif t[0] == "service" and len(t) > 1:
                try:
                    spec = self.svc_spec(t[1:], name)
                except (IndexError, ValueError) as e:
                    self.n("error", "Services", f"object service {name}: could not read '{c}' ({e}); left out.")
        if spec:
            spec["comment"] = comment
            self.svcs[name] = spec

    def obj_group(self, kind, name, rest, ch):
        comment = next((c[len("description"):].strip() for c in ch if c.startswith("description")), "")
        if kind == "network":
            mem, v6 = [], 0
            for c in ch:
                t = c.split()
                try:
                    if t[0] == "network-object":
                        x, _ = self.net_member(t, 1)
                        if x is None:
                            v6 += 1
                        else:
                            mem.append(x)
                    elif t[0] == "group-object":
                        mem.append(t[1])
                    elif t[0] != "description":
                        self.n("warn", "Objects", f"object-group {name}: '{c}' not converted.")
                except (IndexError, ValueError) as e:
                    self.n("error", "Objects", f"object-group {name}: could not read '{c}' ({e}); member left out.")
            if v6:
                self.n("info", "Objects", f"object-group {name}: {v6} IPv6 member(s) left out (IPv4 only).")
            if not mem and v6:
                self.v6.add(name)
                return
            self.agroups[name] = {"name": name, "members": mem, "comment": comment}
        elif kind == "service":
            typ = rest[0] if rest and rest[0] in ("tcp", "udp", "tcp-udp") else None
            mem = []
            if typ:
                self.porttype[name] = typ
                self.portranges[name] = []
            for c in ch:
                t = c.split()
                try:
                    if t[0] == "port-object" and typ:
                        r, _ = self.ports(t, 1)
                        self.portranges[name].append(r)
                        mem.append(self.gen_svc(svc("", typ, dst=r)))
                    elif t[0] == "service-object":
                        if t[1] == "object":
                            mem.append(t[2])
                        else:
                            mem.append(self.gen_svc(self.svc_spec(t[1:])))
                    elif t[0] == "group-object":
                        mem.append(t[1])
                        if typ:
                            self.portranges[name].append(("group", t[1]))
                    elif t[0] != "description":
                        self.n("warn", "Services", f"object-group service {name}: '{c}' not converted.")
                except (IndexError, ValueError) as e:
                    self.n("error", "Services", f"object-group service {name}: could not read '{c}' ({e}); "
                                                "member left out.")
            self.sgroups[name] = {"name": name, "members": mem, "comment": comment}
        elif kind == "protocol":
            mem = []
            for c in ch:
                t = c.split()
                try:
                    if t[0] == "protocol-object":
                        p, ipp = self.proto(t[1])
                        mem.append(ANY if p == "any" else self.gen_svc(svc("", p, dst=[[1, 65535]] if p in PORTED else [],
                                                                            ipproto=ipp)))
                    elif t[0] == "group-object":
                        mem.append(t[1])
                except (IndexError, ValueError) as e:
                    self.n("error", "Services", f"object-group protocol {name}: could not read '{c}' ({e}).")
            self.sgroups[name] = {"name": name, "members": mem, "comment": comment}
            self.protogroups.add(name)
        elif kind == "icmp-type":
            mem = []
            for c in ch:
                t = c.split()
                try:
                    if t[0] == "icmp-object":
                        ty, code, _ = self.icmp("icmp", t, 1)
                        if ty is None:
                            raise ValueError(f"unknown ICMP type '{t[1]}'")
                        mem.append(self.gen_svc(svc("", "icmp", icmp_type=ty, icmp_code=code)))
                    elif t[0] == "group-object":
                        mem.append(t[1])
                except (IndexError, ValueError) as e:
                    self.n("error", "Services", f"object-group icmp-type {name}: could not read '{c}' ({e}).")
            self.sgroups[name] = {"name": name, "members": mem, "comment": comment}
        else:
            self.n("warn", "Objects", f"object-group {kind} {name} is not supported (identity/TrustSec/other); rules "
                                      "that use it are left out.")

    def fix_groups(self):
        """Drop dangling group members (with a note); a group left empty is removed."""
        for groups, known, what in ((self.agroups, lambda x: x in self.addrs or x in self.agroups, "address"),
                                    (self.sgroups, lambda x: x == ANY or x in self.svcs or x in self.sgroups, "service")):
            changed = True
            while changed:
                changed = False
                for g in list(groups.values()):
                    bad = [x for x in g["members"] if not known(x)]
                    if bad:
                        v6 = [x for x in bad if x in self.v6]
                        if [x for x in bad if x not in self.v6]:
                            self.n("warn", "Objects", f"{what} group {g['name']}: undefined member(s) "
                                                      f"{', '.join(x for x in bad if x not in self.v6)} left out.")
                        if v6:
                            self.n("info", "Objects", f"{what} group {g['name']}: IPv6 member(s) {', '.join(v6)} left out.")
                        g["members"] = [x for x in g["members"] if known(x)]
                        changed = True
                    if not g["members"]:
                        del groups[g["name"]]
                        if bad and all(x in self.v6 for x in bad):
                            self.v6.add(g["name"])
                        else:
                            self.n("warn", "Objects", f"{what} group {g['name']} is empty and was left out.")
                        changed = True

    # ---- routes ------------------------------------------------------------------------------------------------
    def pass_routes(self):
        self.table = [(i["net"].network, n, 0) for n, i in self.ifs.items() if i["net"] and i["on"]]
        v6 = 0
        for no, t, ch in self.blocks:
            if t[0] == "ipv6" and len(t) > 1 and t[1] == "route":
                v6 += 1
            if t[0] != "route" or len(t) < 5:
                continue
            ifn, net, mask, gw = t[1], self.ip(t[2]), t[3], self.ip(t[4])
            net, mask = ("0.0.0.0" if net == "0" else net), ("0.0.0.0" if mask == "0" else mask)
            pl = _plen(mask)
            rest = t[5:]
            dist = int(rest[0]) if rest and rest[0].isdigit() else 1
            if not _v4(net) or pl is None or not _v4(gw):
                self.n("warn", "Routes", f"Route '{' '.join(t)}' could not be read; left out.")
                continue
            dst = str(ipaddress.IPv4Network(f"{net}/{pl}", strict=False))
            if "tunneled" in rest:
                self.n("warn", "Routes", f"Tunneled default route via {gw} ({ifn}) applies only to VPN traffic; left out "
                                         "(recreate it as a VPN-specific route on the target).")
                continue
            if ifn not in self.ifs:
                self.n("warn", "Routes", f"Route to {dst} uses interface {ifn}, which has no nameif in this config.")
            cm = f"track {rest[rest.index('track') + 1]}" if "track" in rest and rest.index("track") + 1 < len(rest) else ""
            if cm:
                self.n("info", "Routes", f"Route to {dst} via {gw} is tracked ({cm}): the SLA monitor was not converted.")
            self.m["routes"].append(route(dst, gw, ifn, dist, True, cm))
            self.table.append((ipaddress.IPv4Network(dst), ifn, dist))
        if v6:
            self.n("info", "Routes", f"{v6} IPv6 route(s) were not converted (IPv4 only).")
        if any(t[0] == "router" for _, t, _ in self.blocks):
            self.n("warn", "Routes", "Dynamic routing (router ospf/eigrp/bgp/rip) is not converted; destination "
                                     "interfaces were derived from static and connected routes only.")

    # ---- ACLs --------------------------------------------------------------------------------------------------
    def pass_acls(self):
        self.fix_groups()
        acls, kinds = {}, {}
        for no, t, ch in self.blocks:
            if t[0] != "access-list" or len(t) < 3:
                continue
            name, rest = t[1], t[2:]
            line = None
            if rest[0] == "line" and len(rest) > 2 and rest[1].isdigit():
                line, rest = int(rest[1]), rest[2:]
            lst = acls.setdefault(name, [])
            line = line or len(lst) + 1
            if rest[0] == "remark":
                lst.append(("remark", " ".join(rest[1:]), line, no, ch))
            elif rest[0] in ("extended", "advanced"):
                lst.append(("ace", rest[1:], line, no, ch))
            elif rest[0] in ("permit", "deny"):                     # pre-8.3: 'extended' left out
                lst.append(("ace", rest, line, no, ch))
            else:
                kinds[name] = rest[0]
                lst.append(("other", rest, line, no, ch))
        self.acls = acls
        binds = []
        for no, t, ch in self.blocks:
            if t[0] != "access-group" or len(t) < 3:
                continue
            if t[2] == "global":
                binds.append((t[1], "global", ""))
            elif len(t) >= 5 and t[2] in ("in", "out") and t[3] == "interface":
                if "control-plane" in t:
                    self.n("info", "Rules", f"ACL {t[1]} filters to-the-box traffic (control-plane) on {t[4]}; "
                                            "not converted (recreate as local-in / device access rules).")
                    continue
                if "per-user-override" in t:
                    self.n("info", "Rules", f"ACL {t[1]} on {t[4]}: per-user-override (downloadable ACLs) not converted.")
                binds.append((t[1], t[2], t[4]))
        self.binds = binds
        count = {}
        for a, _, _ in binds:
            count[a] = count.get(a, 0) + 1
        self.bare_any = []
        has_global = any(d == "global" for _, d, _ in binds)
        same = [t[2] for _, t, _ in self.blocks if t[0] == "same-security-traffic" and len(t) > 2 and t[1] == "permit"]
        self.inter, self.intra = "inter-interface" in same, "intra-interface" in same
        outs, ins, glob = [], [], []
        bound = set()
        for acl, d, ifn in binds:
            if acl not in acls:
                self.n("warn", "Rules", f"access-group binds ACL {acl} ({d} {ifn}) but the ACL is not defined.")
                continue
            if d != "global" and ifn not in self.ifs:
                self.n("warn", "Rules", f"ACL {acl} is bound to interface {ifn}, which has no nameif; its rules were "
                                        "left out.")
                continue
            if acl in kinds:
                self.n("error", "Rules", f"ACL {acl} ({kinds[acl]}) is bound to {ifn or 'global'}: only extended ACLs "
                                         "are converted; its rules were left out.")
                continue
            bound.add(acl)
            tag = acl if count[acl] == 1 else f"{acl}@{ifn or 'global'}"
            rs = self.acl_rules(acl, tag, d, ifn)
            (outs if d == "out" else glob if d == "global" else ins).append((acl, ifn, rs))
        if self.paste and not binds:                                # show access-list paste: no bindings at all
            for acl in acls:
                if acl not in kinds and any(e[0] == "ace" for e in acls[acl]):
                    self.n("warn", "Rules", f"ACL {acl}: no access-group binding in the input, so its rules were "
                                            "given source interface 'any'. Set the real interface on the target.")
                    glob.append((acl, "", self.acl_rules(acl, acl, "global", "")))
                    bound.add(acl)
        rules = []
        for acl, ifn, rs in outs:                                   # outbound ACLs: restrictions on traffic leaving ifn
            first_permit = next((i for i, r in enumerate(rs) if r["action"] == "accept"), len(rs))
            for i, r in enumerate(rs):
                if i >= first_permit and r["enabled"]:
                    r["enabled"] = False
                    r["comment"] = ("[disabled: outbound ACL] " + r["comment"]).strip()
            if rs:
                self.n("error", "Rules", f"ACL {acl} filters traffic leaving {ifn} (access-group out). A flat policy "
                                         "list cannot combine it with the inbound ACLs: its leading deny rules were kept "
                                         f"(placed first), the other {len(rs) - first_permit} were added DISABLED and its "
                                         f"implicit deny for traffic to {ifn} is lost. Review them by hand.")
            rules += rs
        for _, _, rs in ins:
            rules += rs
        for _, _, rs in glob:
            rules += rs
        if glob and not self.paste:
            self.n("warn", "Rules", "Global ACL rules apply to every interface and were placed after all interface "
                                    "rules (ASA order: interface ACL, then global ACL, then implicit deny).")
            lv = [i["level"] for i in self.ifs.values() if i["on"] and not i["mgmt"]]
            if not self.inter and len(lv) != len(set(lv)):
                self.n("warn", "Rules", "Some interfaces share a security level and same-security-traffic is off: the "
                                        "ASA blocks traffic between them even when a global rule permits it. Global "
                                        "rules were converted with destination 'any'; restrict them on the target.")
        self.m["rules"] = rules
        crypto_acls = {t[6] for _, t, _ in self.blocks if t[0] == "crypto" and len(t) > 6 and t[4] == "match"}
        unbound = [a for a in acls if a not in bound and a not in crypto_acls and a not in kinds]
        if unbound:
            self.n("info", "Rules", "ACLs not bound by access-group (used by VPN filters, class-maps, split tunnels or "
                                    "unused) were not converted to rules: " + ", ".join(unbound[:20]) +
                   (f" (+{len(unbound) - 20} more)" if len(unbound) > 20 else "") + ".")
        if self.bare_any:
            self.n("info", "Rules", f"{len(self.bare_any)} rule(s) use bare 'any', which on ASA 9.x matches IPv4 and "
                                    "IPv6; they were converted as IPv4 any: " + ", ".join(self.bare_any[:10]) +
                   (" ..." if len(self.bare_any) > 10 else ""))
        self.implicit(has_global, {ifn for _, d, ifn in binds if d == "in" and ifn in self.ifs})

    def implicit(self, has_global, with_acl):
        """ASA lets a higher security level reach a lower one when the interface has no inbound ACL."""
        live = [n for n, i in self.ifs.items() if i["on"] and not i["mgmt"]]
        gaps = []
        for s in live:
            if s in with_acl:
                continue
            lv = self.ifs[s]["level"]
            lower = [d for d in live if d != s and (self.ifs[d]["level"] < lv or self.inter and self.ifs[d]["level"] == lv)]
            if lower:
                gaps.append((s, lower))
        if not gaps:
            return
        if has_global:
            self.n("warn", "Rules", "Interfaces without an inbound ACL (" + ", ".join(s for s, _ in gaps) + ") rely on "
                                    "the ASA's implicit higher-to-lower permit, which a global ACL may override. No "
                                    "rule was created; verify their traffic with packet-tracer on the ASA.")
            return
        if not self.opts.get("implicit_permit"):
            for s, lower in gaps:
                self.n("warn", "Rules", f"Interface {s} (level {self.ifs[s]['level']}) has no inbound ACL: the ASA lets "
                                        f"it reach {', '.join(lower)} implicitly. No rule was created (the target "
                                        "denies by default); add one, or read the config with implicit permits on.")
            return
        for s, lower in gaps:
            self.m["rules"].append(rule(f"implicit:{s}", name=f"implicit-{s}", src_if=[s], dst_if=lower, action="accept",
                                        services=[ANY], comment=f"Synthesised: ASA implicit permit from {s} (level "
                                        f"{self.ifs[s]['level']}) to lower levels"))
            self.n("warn", "Rules", f"Synthesised an allow-all rule from {s} to {', '.join(lower)} (the ASA's implicit "
                                    "higher-to-lower permit). It widens the target if that traffic was not intended.")

    def acl_rules(self, acl, tag, d, ifn):
        out, remark = [], []
        names = {}
        for kind, body, line, no, ch in self.acls[acl]:
            if kind == "remark":
                mm = re.match(r"rule-id (\d+): (?:(L[47]) )?RULE: (.*)", body)
                if mm:
                    names[mm[1]] = (mm[3].strip(), mm[2] == "L7")
                elif not body.startswith("rule-id"):
                    remark.append(body)
                continue
            if kind != "ace":
                continue
            cm = " / ".join(remark)
            remark = []
            r = self.ace(acl, tag, line, body, d, ifn, cm, names)
            if r is None and ch and all(c.startswith("access-list ") for c in ch):
                for j, c in enumerate(ch, 1):                       # show access-list: use the expanded lines
                    ct = c.split()
                    ct = ct[4:] if len(ct) > 4 and ct[2] == "line" else ct[2:]
                    if ct and ct[0] in ("extended", "advanced"):
                        x = self.ace(acl, f"{tag}.{j}", line, ct[1:], d, ifn, cm, names)
                        if x:
                            out.append(x)
                continue
            if r:
                out.append(r)
        return out

    def addr_tok(self, t, i):
        """ACE address at t[i] -> (kind, value, next): kind any|name|v6|iface|err."""
        k = t[i]
        if k in ("any", "any4"):
            return "any", k, i + 1
        if k == "any6":
            return "v6", k, i + 1
        if k == "interface":
            return "iface", t[i + 1], i + 2
        if k in ("object", "object-group"):
            x = t[i + 1]
            if x in self.v6:
                return "v6", x, i + 2
            if x in self.addrs or x in self.agroups:
                return "name", x, i + 2
            return "err", f"undefined {k} {x}", i + 2
        if k == "host":
            v = self.ip(t[i + 1])
            return ("name", self.gen_addr("host", v), i + 2) if _v4(v) else ("v6", v, i + 2)
        v = self.ip(k)
        if _v4(v):
            pl = _plen(t[i + 1])
            if pl is None:
                return "err", f"bad netmask {t[i + 1]}", i + 2
            if pl == 0:
                return "any", "0.0.0.0", i + 2
            if pl == 32:
                return "name", self.gen_addr("host", v), i + 2
            return "name", self.gen_addr("subnet", str(ipaddress.IPv4Network(f"{v}/{pl}", strict=False))), i + 2
        if ":" in v:
            return "v6", v, i + 1
        return "err", f"unknown address '{k}'", i + 1

    def ace(self, acl, tag, line, t, d, ifn, comment, l7names):
        rid = f"{tag}:{line}"
        text = " ".join(t)

        def skip(level, why):
            self.n(level, "Rules", f"{rid} ({text}): {why}; rule left out.")
            return None
        try:
            act = t[0]
            if act not in ("permit", "deny", "trust"):
                return skip("error", f"unknown action '{act}'")
            i = 1
            pspec = t[i]
            if pspec in ("object", "object-group"):
                pname = t[i + 1]
                i += 2
                if pname not in self.svcs and pname not in self.sgroups:
                    return skip("error", f"undefined service {pname}")
                ptype = "proto-group" if pname in self.protogroups else "svc"
            else:
                pname = None
                p, ipp = self.proto(pspec)
                ptype = p
                i += 1
            users, sgt, ifc = [], False, {}
            while t[i] in ("user", "user-group", "object-group-user", "security-group", "object-group-security", "ifc"):
                if t[i] == "ifc":
                    ifc["src"] = t[i + 1]
                    i += 2
                elif t[i] == "security-group":
                    sgt, i = True, i + 3
                elif t[i] == "object-group-security":
                    sgt, i = True, i + 2
                else:
                    users.append(t[i + 1])
                    i += 2
            sk, sv, i = self.addr_tok(t, i)
            ported = ptype in PORTED or ptype == "proto-group"
            sport = dport = None
            if i < len(t) and ported and t[i] in OPS:
                sport, i = self.ports(t, i)
            elif i + 1 < len(t) and t[i] == "object-group" and t[i + 1] in self.porttype:
                sport, i = ("group", t[i + 1]), i + 2
            while i < len(t) and t[i] in ("ifc", "security-group", "object-group-security"):
                if t[i] == "ifc":
                    ifc["dst"] = t[i + 1]
                    i += 2
                else:
                    sgt, i = True, i + (3 if t[i] == "security-group" else 2)
            dk, dv, i = self.addr_tok(t, i)
            icmp = None
            if i < len(t) and ported and t[i] in OPS:
                dport, i = self.ports(t, i)
            elif i + 1 < len(t) and t[i] == "object-group" and t[i + 1] in self.porttype:
                dport, i = ("group", t[i + 1]), i + 2
            elif ptype in ("icmp", "icmp6"):
                if i + 1 < len(t) and t[i] == "object-group":
                    if t[i + 1] not in self.sgroups:
                        return skip("error", f"undefined icmp-type group {t[i + 1]}")
                    icmp, i = t[i + 1], i + 2
                else:
                    ty, code, i = self.icmp(ptype, t, i)
                    if ty is not None:
                        icmp = (ty, code)
            log, enabled, sched, rule_id, opts_bad = False, True, "", "", []
            while i < len(t):
                o = t[i]
                if o == "log":
                    i += 1
                    if i < len(t) and t[i] in ("disable", "default"):
                        log, i = t[i] == "default", i + 1
                        continue
                    log = True
                    if i < len(t) and (t[i] in LOG_LEVELS or t[i].isdigit()):
                        i += 1
                    if i < len(t) and t[i] == "interval":
                        i += 2
                elif o == "inactive":
                    enabled, i = False, i + 1
                elif o == "time-range":
                    sched, i = t[i + 1], i + 2
                elif o == "rule-id":
                    rule_id, i = t[i + 1], i + 2
                elif o == "event-log":
                    log, i = t[i + 1] != "disable", i + 2
                else:
                    opts_bad.append(o)
                    i += 1
            if opts_bad:
                return skip("error", f"unexpected '{' '.join(opts_bad)}'")
        except IndexError:
            return skip("error", "could not read the line")
        except ValueError as e:
            return skip("error", str(e))
        for k, v in ((sk, sv), (dk, dv)):
            if k == "err":
                return skip("error", v)
            if k == "v6":
                return skip("info", f"IPv6 address {v} (IPv4 only)")
        if sk == "iface":
            return skip("info", f"source is the ASA's own interface {sv} (from-the-box traffic is not filtered by ACLs)")
        if dk == "iface":
            return skip("warn", f"destination is the ASA's own interface {dv} (to-the-box traffic); recreate it as a "
                                "local-in / device-access rule on the target")
        # services
        try:
            if pname:
                services = [pname]
            elif ptype == "any":
                services = [ANY]
            elif ptype in PORTED:
                services = self.ace_ports(ptype, sport, dport)
            elif ptype in ("icmp", "icmp6"):
                if isinstance(icmp, str):
                    services = [icmp]
                else:
                    ty, code = icmp or (None, None)
                    services = [self.gen_svc(svc("", ptype, icmp_type=ty, icmp_code=code))]
            else:
                services = [self.gen_svc(svc("", "ip", ipproto=ipp))]
            if ptype == "proto-group" and (sport or dport):
                services = []
                for leaf in flatten(pname, self.sgroups):
                    s = self.svcs.get(leaf)
                    if s and s["proto"] in PORTED:
                        services += self.ace_ports(s["proto"], sport, dport)
                    elif s or leaf == ANY:
                        self.n("info", "Rules", f"{rid}: protocol {s['ipproto'] if s else 'ip'} of group {pname} takes "
                                                "no ports; left out of this rule (as on the ASA).")
                if not services:
                    return skip("error", f"protocol group {pname} has no TCP/UDP member for the port match")
        except ValueError as e:
            return skip("error", str(e))
        # interfaces
        guessed = False
        if ifc.get("src"):
            src_if = [ifc["src"]] if ifc["src"] != "any" else [ANY]
        elif d == "in":
            src_if = [ifn]
        else:
            src_if = [ANY]
        if ifc.get("dst"):
            dst_if = [ifc["dst"]] if ifc["dst"] != "any" else [ANY]
        elif d == "out":
            dst_if = [ifn]
        else:
            dst_if, guessed = self.dst_ifs(rid, src_if[0], dv if dk == "name" else ANY), True
            if dst_if is None:
                return None
        sname = sv if sk == "name" else ANY
        dname = dv if dk == "name" else ANY
        if "any" in (sv, dv):
            self.bare_any.append(rid)
        r = rule(rid, name=f"{tag}-{line}", enabled=enabled, src_if=src_if, dst_if=dst_if, src=[sname], dst=[dname],
                 services=services, action="deny" if act == "deny" else "accept", log=log, schedule=sched,
                 comment=comment, users=users, line=line, guessed=guessed)
        if act == "trust":
            self.n("info", "Rules", f"{rid}: FTD 'trust' converted as allow (trusted traffic skips inspection on FTD).")
        if rule_id and rule_id in l7names:
            nm, l7 = l7names[rule_id]
            r["name"] = nm[:60]
            if l7 and act != "deny":
                r["enabled"] = False
                self.n("error", "Rules", f"{rid} is FTD L7 rule '{nm}': its real action and conditions are decided "
                                         "in Snort, not in this ACE. Added DISABLED; rebuild it from FMC.")
        if users:
            self.n("warn", "Rules", f"{rid}: identity match ({', '.join(users)}) kept as rule users; check the target "
                                    "has the same identity source.")
        if sgt:
            r["enabled"] = False
            self.n("error", "Rules", f"{rid}: TrustSec security-group match cannot be converted; rule added DISABLED.")
        if sched:
            tr = self.timeranges.get(sched)
            self.n("warn", "Rules", f"{rid}: active only in time-range {sched} (" + ("; ".join(tr) if tr else
                                    "not defined in this file") + "). Recreate the schedule on the target; until then "
                                    "the rule follows the target's handling of a missing schedule.")
        return r

    def ace_ports(self, proto, sport, dport):
        """Inline/group port match -> list of service names (a typed group of the same protocol is kept by name)."""
        if sport is None and isinstance(dport, tuple) and self.porttype.get(dport[1]) == proto:
            return [dport[1]]
        sr = self.group_ranges(sport[1]) if isinstance(sport, tuple) else (sport or [])
        dr = self.group_ranges(dport[1]) if isinstance(dport, tuple) else (dport or [[1, 65535]])
        return [self.gen_svc(svc("", proto, dst=dr, src=sr))]

    def group_ranges(self, g, seen=None):
        seen = seen or set()
        if g in seen or g not in self.portranges:
            raise ValueError(f"port group {g} is undefined or not a port group")
        seen.add(g)
        out = []
        for x in self.portranges[g]:
            out += self.group_ranges(x[1], seen) if isinstance(x, tuple) else x
        return sorted(out)

    def dst_ifs(self, rid, src, dname):
        """Destination interfaces from longest-prefix routing (mode A for 'any': every interface but the source)."""
        live = [n for n, i in self.ifs.items() if i["on"] and not i["mgmt"]]
        if dname == ANY:
            cands = [n for n in live if n != src] if src != ANY else [ANY]
        else:
            nets = _addr_nets(dname, self.addrs, self.agroups)
            if nets is None:
                self.n("warn", "Rules", f"{rid}: destination {dname} is an FQDN/unknown address, so its interface "
                                        "could not be derived; all interfaces except the source were used.")
                cands = [n for n in live if n != src] if src != ANY else [ANY]
            else:
                cands = []
                for net in nets:
                    cands += _lookup(self.table, net)
                cands = list(dict.fromkeys(cands))
                if not cands:
                    self.n("warn", "Rules", f"{rid}: no route covers destination {dname}; all interfaces except the "
                                            "source were used.")
                    cands = [n for n in live if n != src] if src != ANY else [ANY]
        if src == ANY or cands == [ANY]:
            return cands or [ANY]
        lv = self.ifs.get(src, {}).get("level")
        keep = [c for c in cands if (c != src or self.intra) and
                (c == src or self.inter or self.ifs.get(c, {}).get("level") != lv)]
        if not keep:
            why = "back out of its own interface" if cands == [src] else "to an interface of the same security level"
            self.n("warn", "Rules", f"{rid}: destination {dname} is only reachable {why} ({', '.join(cands)}), which the "
                                    "ASA blocks without same-security-traffic; the rule can never match. Left out.")
            return None
        return keep

    # ---- NAT ---------------------------------------------------------------------------------------------------
    def nat_name(self, tok, what):
        """NAT address token -> model name ('any', 'interface', object/group or a generated host)."""
        if tok in ("any", "interface"):
            return tok
        if tok in self.addrs or tok in self.agroups:
            return tok
        v = self.ip(tok)
        if _v4(v):
            return self.gen_addr("host", v)
        if tok in self.v6:
            raise ValueError(f"{what} {tok} is IPv6")
        raise ValueError(f"{what} {tok} is not defined")

    def ifpair(self, tok):
        mm = re.fullmatch(r"\(([^,()]+),([^,()]+)\)", tok)
        if not mm:
            return None
        for x in mm.groups():
            if x != "any" and x not in self.ifs and x not in self.badnat:
                self.badnat.add(x)
                self.n("warn", "NAT", f"NAT uses interface {x}, which has no nameif in this config.")
        return mm[1], mm[2]

    def svc_port(self, name):
        s = self.svcs.get(name)
        if not s or s["proto"] not in ("tcp", "udp", "sctp"):
            raise ValueError(f"service {name} is not a single tcp/udp/sctp object")
        r = s["src"] if s["src"] and s["src"] != [[1, 65535]] else s["dst"]
        if len(r) != 1 or r[0][0] != r[0][1]:
            raise ValueError(f"service {name} is not a single port")
        return s["proto"], str(r[0][0])

    def pass_nat(self):
        sec1, sec2, sec3 = [], [], []
        for obj, t, no in self.objnat:
            try:
                x = self.obj_nat(obj, t)
                if x:
                    sec2.append(x)
            except (IndexError, ValueError) as e:
                self.n("error", "NAT", f"object {obj}: 'nat {' '.join(t)}' not converted ({e}).")
        for no, t, ch in self.blocks:
            if t[0] in ("global", "static") or t[0] == "nat" and len(t) > 2 and t[2].isdigit() and t[1].count(",") == 0:
                self.n("error", "NAT", f"Pre-8.3 NAT '{' '.join(t)}' not converted.")
                continue
            if t[0] != "nat":
                continue
            try:
                x = self.twice_nat(t[1:])
                if x:
                    (sec3 if "after-auto" in t else sec1).append(x)
            except (IndexError, ValueError) as e:
                self.n("error", "NAT", f"'{' '.join(t)}' not converted ({e}).")

        def key(n):                                                  # ASA object NAT order: static first, smaller first
            a = self.addrs.get(n["_real"])
            nets = _nets(a) if a else None
            size = sum(x.num_addresses for x in nets) if nets else 1 << 33
            first = int(nets[0].network_address) if nets else 0
            return (0 if n["_static"] else 1, size, first, n["_real"])
        sec2.sort(key=key)
        for n in sec1 + sec2 + sec3:
            n.pop("_real", None)
            n.pop("_static", None)
            self.m["nat"].append(n)

    def obj_nat(self, obj, t):
        if obj in self.v6:
            self.n("info", "NAT", f"object {obj}: IPv6 NAT not converted.")
            return None
        if obj not in self.addrs:
            raise ValueError("the object has no IPv4 host/subnet/range")
        if self.addrs[obj]["type"] == "fqdn":
            raise ValueError("FQDN objects cannot be translated")
        i = 0
        ri = mi = ANY
        pair = self.ifpair(t[0])
        if pair:
            ri, mi = pair
            i = 1
        kind, rest = t[i], t[i + 1:]
        cm = f"object NAT on {obj}"
        flags = [x for x in rest if x in ("dns", "net-to-net", "no-proxy-arp", "route-lookup", "unidirectional")]
        if "dns" in flags:
            self.n("warn", "NAT", f"object {obj}: DNS rewrite ('dns') has no equivalent; not converted.")
        if kind == "static":
            mapped = self.nat_name(rest[0], "mapped address")
            a, v = self.addrs[obj], self.ip(rest[0])
            if _v4(v) and a["type"] == "subnet":           # inline IP: same netmask as the real network
                mapped = self.gen_addr("subnet", f"{v}/{a['value'].split('/')[1]}")
            elif _v4(v) and a["type"] == "range":           # inline IP: range of the same size
                lo, hi = [int(ipaddress.IPv4Address(x)) for x in a["value"].split("-")]
                mapped = self.gen_addr("range", f"{v}-{ipaddress.IPv4Address(int(ipaddress.IPv4Address(v)) + hi - lo)}")
            ident = mapped == obj or (mapped in self.addrs and self.addrs[mapped]["value"] == self.addrs[obj]["value"])
            if "service" in rest:
                j = rest.index("service")
                proto, rp, mp = rest[j + 1], self.port(rest[j + 2]), self.port(rest[j + 3])
                return nat(f"{obj}-nat", "dnat", in_if=mi, out_if=ri, orig_dst=mapped, proto=proto, orig_port=str(mp),
                           trans_dst=obj, trans_port=str(rp), comment=cm + " (static PAT)", _real=obj, _static=True)
            if ident:
                return nat(f"{obj}-nat", "identity", in_if=ri, out_if=mi, orig_src=obj, comment=cm, _real=obj,
                           _static=True)
            if mapped == "interface":
                self.n("warn", "NAT", f"object {obj}: static NAT to the {mi} interface address takes every port of "
                                      "that address; check it on the target.")
            k = "snat" if "unidirectional" in flags else "static"
            if k == "snat":
                return nat(f"{obj}-nat", "snat", in_if=ri, out_if=mi, orig_src=obj, trans_src=mapped,
                           comment=cm + " (static, unidirectional)", _real=obj, _static=True)
            return nat(f"{obj}-nat", "static", in_if=mi, out_if=ri, orig_dst=mapped, trans_dst=obj, comment=cm,
                       _real=obj, _static=True)
        if kind == "dynamic":
            if rest[0] == "pat-pool":
                mapped = self.nat_name(rest[1], "PAT pool")
                extra = [x for x in rest[2:] if x in ("round-robin", "extended", "flat", "include-reserve",
                                                      "block-allocation")]
                if extra:
                    self.n("info", "NAT", f"object {obj}: PAT pool options {' '.join(extra)} not converted.")
                if "interface" in rest[2:]:
                    self.n("warn", "NAT", f"object {obj}: fallback to the interface address when the pool is full "
                                          "is not converted.")
            else:
                mapped = self.nat_name(rest[0], "mapped address")
                if mapped != "interface" and len(rest) > 1 and rest[1] == "interface":
                    self.n("warn", "NAT", f"object {obj}: fallback to the interface address when {rest[0]} is "
                                          "exhausted is not converted.")
            self.mark_pool(mapped, rest[0] == "pat-pool")
            return nat(f"{obj}-nat", "snat", in_if=ri, out_if=mi, orig_src=obj, trans_src=mapped, comment=cm,
                       _real=obj, _static=False)
        raise ValueError(f"unknown NAT type '{kind}'")

    def link_dnat(self):
        """model.py: a rule allowing DNAT'ed traffic names the PUBLIC address. ASA 8.3+ ACLs name the real one, so
        the public address is added next to it (the real one stays: the ASA also passes traffic routed to it)."""
        pubs = []
        for n in self.m["nat"]:
            if n["kind"] not in ("static", "dnat") or not n["enabled"] or not n["trans_dst"] or n["orig_dst"] in ("", ANY):
                continue
            pub = n["orig_dst"]
            if pub == "interface":
                i = self.ifs.get(n["in_if"])
                if not i or not i["net"]:
                    continue
                pub = self.gen_addr("host", str(i["net"].ip))
            if pub != n["trans_dst"]:
                pubs.append((n["in_if"], n["trans_dst"], pub))
        val = lambda x: (self.addrs[x]["type"], self.addrs[x]["value"]) if x in self.addrs else x
        done = []
        for r in self.m["rules"]:
            leaves = set(r["dst"])
            for d in r["dst"]:
                leaves |= set(flatten(d, self.agroups))
            leaves |= {val(x) for x in leaves}                       # same server under another name (host X)
            add = [p for i, real, p in pubs if (real in leaves or val(real) in leaves) and p not in r["dst"] and
                   (i == ANY or ANY in r["src_if"] or i in r["src_if"])]
            if add:
                r["dst"] = r["dst"] + list(dict.fromkeys(add))
                done.append(r["id"])
        if done:
            self.n("info", "Rules", f"{len(done)} rule(s) allow traffic to servers behind static NAT or port forwards: "
                                    "their public (pre-NAT) addresses were added to the destination next to the real "
                                    "ones (ASA ACLs name the real address): " + ", ".join(done[:15]) +
                   (" ..." if len(done) > 15 else ""))

    def mark_pool(self, name, pat):
        """Addr 'pool' (model.py): pat-pool or a single mapped host = overload (PAT); a range/subnet = dynamic NAT."""
        a = self.addrs.get(name)
        if a and a["type"] in ("host", "range", "subnet"):
            kind = "overload" if pat or a["type"] == "host" else "one-to-one"
            if a.get("pool") and a["pool"] != kind:
                self.n("info", "NAT", f"{name} is used both as a PAT pool and as a dynamic NAT pool; kept as PAT pool.")
                kind = "overload"
            a["pool"] = kind

    def twice_nat(self, t):
        i = 0
        ri = mi = ANY
        pair = self.ifpair(t[0])
        if pair:
            ri, mi = pair
            i = 1
        after = False
        if t[i] == "after-auto":
            after, i = True, i + 1
        elif t[i].isdigit():
            i += 1
        if t[i] != "source":
            raise ValueError("not a 'source static|dynamic' NAT")
        st = t[i + 1]
        real = self.nat_name(t[i + 2], "real source")
        i += 3
        pool_opts = []
        patpool = t[i] == "pat-pool"
        if patpool:
            mapped = self.nat_name(t[i + 1], "PAT pool")
            i += 2
        else:
            mapped = self.nat_name(t[i], "mapped source")
            i += 1
        dm = dr = sr = sm = None
        uni = inactive = False
        desc = ""
        while i < len(t):
            o = t[i]
            if o == "destination":
                if t[i + 1] != "static":
                    raise ValueError("destination must be static")
                dm, dr = self.nat_name(t[i + 2], "mapped destination"), self.nat_name(t[i + 3], "real destination")
                i += 4
            elif o == "service":
                sr, sm = t[i + 1], t[i + 2]
                i += 3
            elif o == "description":
                desc = " ".join(t[i + 1:])
                break
            elif o == "unidirectional":
                uni, i = True, i + 1
            elif o == "inactive":
                inactive, i = True, i + 1
            elif o in ("no-proxy-arp", "route-lookup", "net-to-net", "round-robin", "extended", "flat",
                       "include-reserve", "block-allocation", "interface", "ipv6"):
                pool_opts.append(o)
                i += 1
            elif o == "dns":
                self.n("warn", "NAT", f"NAT {' '.join(t)}: DNS rewrite has no equivalent; not converted.")
                i += 1
            else:
                raise ValueError(f"unexpected '{o}'")
        if "interface" in pool_opts and mapped != "interface":
            self.n("warn", "NAT", f"NAT {' '.join(t)}: fallback to the interface address is not converted.")
        cm = " ".join(x for x in ("twice NAT", "after-auto" if after else "", desc) if x)
        self.natno += 1
        nm = f"nat-{self.natno}"
        base = dict(enabled=not inactive, comment=cm)
        proto = op = tp = ""
        if sr:
            if sr not in self.svcs or sm not in self.svcs:
                raise ValueError(f"service {sr if sr not in self.svcs else sm} is not defined")
            proto, tp = self.svc_port(sr)
            _, op = self.svc_port(sm)
        src_t = real != mapped and not (real in self.addrs and mapped in self.addrs and
                                        self.addrs[real]["value"] == self.addrs[mapped]["value"])
        dst_t = dm is not None and dm != dr
        scope = dm or ANY
        if st == "dynamic":
            self.mark_pool(mapped, patpool)
            if dst_t:
                self.n("warn", "NAT", f"{nm} ({' '.join(t[:12])}...): translates source and destination; check it.")
            if sr:
                self.n("warn", "NAT", f"{nm}: limited to service {sr}; check that the target keeps that scope.")
            return nat(nm, "snat", in_if=ri, out_if=mi, orig_src=real, trans_src=mapped, orig_dst=scope,
                       trans_dst=dr if dst_t else "", proto=proto, orig_port=tp, trans_port=tp, **base)
        if st != "static":
            raise ValueError(f"unknown source type '{st}'")
        if not src_t and not dst_t:
            if sr and op != tp:
                return nat(nm, "dnat", in_if=mi, out_if=ri, orig_src=scope, orig_dst=real, proto=proto,
                           orig_port=op, trans_dst=real, trans_port=tp, **base)
            return nat(nm, "identity", in_if=ri, out_if=mi, orig_src=real, orig_dst=scope, **base)
        if src_t and not dst_t:
            if sr:
                return nat(nm, "dnat", in_if=mi, out_if=ri, orig_src=scope, orig_dst=mapped, proto=proto,
                           orig_port=op, trans_dst=real, trans_port=tp, **base)
            if uni:
                return nat(nm, "snat", in_if=ri, out_if=mi, orig_src=real, trans_src=mapped, orig_dst=scope, **base)
            return nat(nm, "static", in_if=mi, out_if=ri, orig_src=scope, orig_dst=mapped, trans_dst=real, **base)
        if not src_t and dst_t:
            if sr and op != tp:
                self.n("warn", "NAT", f"{nm}: destination port translation {sm}->{sr}: check the port direction.")
            return nat(nm, "dnat", in_if=ri, out_if=mi, orig_src=real, orig_dst=dm, trans_dst=dr, proto=proto,
                       orig_port=op, trans_port=tp, **base)
        self.n("warn", "NAT", f"{nm} ({' '.join(t[:12])}...): translates source and destination; check it.")
        return nat(nm, "snat", in_if=ri, out_if=mi, orig_src=real, trans_src=mapped, orig_dst=dm, trans_dst=dr,
                   proto=proto, orig_port=op, trans_port=tp, **base)

    # ---- VPN / users / leftovers ---------------------------------------------------------------------------------
    def pass_vpn(self):
        maps, ifmap, pol, tsets, props, tgs = {}, {}, {1: [], 2: []}, {}, {}, {}
        for no, t, ch in self.blocks:
            if t[0] == "crypto" and len(t) > 3 and t[1] == "map":
                if t[3] == "interface" and len(t) > 4:
                    ifmap[t[2]] = t[4]
                elif t[3].isdigit() and len(t) > 5:
                    e = maps.setdefault((t[2], int(t[3])), {"peer": "", "acl": "", "ike": 1, "p2": [], "pfs": "", "life": ""})
                    if t[4] == "match" and t[5] == "address" and len(t) > 6:
                        e["acl"] = t[6]
                    elif t[4] == "set" and t[5] == "peer" and len(t) > 6:
                        e["peer"] = self.ip(t[6])
                    elif t[4] == "set" and t[5] in ("ikev1", "ikev2"):
                        e["ike"] = 2 if t[5] == "ikev2" else 1
                        e["p2"] = t[7:]
                    elif t[4] == "set" and t[5] == "transform-set":
                        e["p2"] = t[6:]
                    elif t[4] == "set" and t[5] == "pfs":
                        e["pfs"] = t[6] if len(t) > 6 else "group2"
                    elif t[4] == "set" and t[5] == "security-association" and "seconds" in t:
                        e["life"] = t[t.index("seconds") + 1]
            elif t[0] == "crypto" and len(t) > 3 and t[2] == "policy" and t[1] in ("ikev1", "ikev2", "isakmp"):
                kv = {}
                for c in ch:
                    ct = c.split()
                    if ct and ct[0] in ("encryption", "hash", "integrity", "group", "prf"):
                        kv[ct[0]] = ct[1:]
                v = 2 if t[1] == "ikev2" else 1
                integ = kv.get("integrity") or kv.get("hash") or ["sha"]
                pol[v].append(([f"{e}-{h}" for e in kv.get("encryption", ["3des"]) for h in integ], kv.get("group", [])))
            elif t[0] == "crypto" and t[1:2] == ["ipsec"] and "transform-set" in t:
                j = t.index("transform-set")
                if len(t) > j + 1:
                    tsets[t[j + 1]] = "-".join(t[j + 2:])
            elif t[0] == "crypto" and t[1:2] == ["ipsec"] and "ipsec-proposal" in t[:4] and t[-1] != "ipsec-proposal":
                enc = next((c.split()[3:] for c in ch if c.startswith("protocol esp encryption")), [])
                integ = next((c.split()[3:] for c in ch if c.startswith("protocol esp integrity")), [])
                props[t[t.index("ipsec-proposal") + 1]] = [f"{e}-{h}" for e in enc for h in integ] or enc
            elif t[0] == "crypto" and t[1:2] == ["dynamic-map"]:
                self.dynmap = True
            elif t[0] == "tunnel-group" and len(t) > 2:
                g = tgs.setdefault(t[1], {"type": "", "psk": False})
                if t[2] == "type" and len(t) > 3:
                    g["type"] = t[3]
                if any("pre-shared-key" in c for c in ch):
                    g["psk"] = True
        for (mp, seq), e in sorted(maps.items()):
            loc, rem = [], []
            for kind, body, line, no, ch in self.acls.get(e["acl"], []):
                if kind != "ace":
                    continue
                toks = body
                try:
                    j = 1 + (2 if toks[1] in ("object", "object-group") else 1)
                    sk, sv, j = self.addr_tok(toks, j)
                    dk, dv, j = self.addr_tok(toks, j)
                except (IndexError, ValueError):
                    continue
                for k, v, lst in ((sk, sv, loc), (dk, dv, rem)):
                    nets = [ipaddress.IPv4Network("0.0.0.0/0")] if k == "any" else \
                        _addr_nets(v, self.addrs, self.agroups) if k == "name" else None
                    lst += [str(x) for x in nets or []]
            p2 = []
            for x in e["p2"]:
                p2 += props.get(x, [tsets[x]] if x in tsets else [])
            v = e["ike"]
            tg = tgs.get(e["peer"], {})
            cm = f"crypto map {mp} {seq}" + (f", PFS {e['pfs']}" if e["pfs"] else "") + \
                (f", SA lifetime {e['life']}s" if e["life"] else "")
            self.m["vpns"].append({"name": f"{mp}-{seq}", "interface": ifmap.get(mp, ""), "peer": e["peer"], "ike": v,
                                   "p1": [x for p in pol[v] for x in p[0]], "p2": p2,
                                   "dh": list(dict.fromkeys(g for p in pol[v] for g in p[1])),
                                   "local": list(dict.fromkeys(loc)), "remote": list(dict.fromkeys(rem)),
                                   "psk": bool(tg.get("psk")), "comment": cm})
        if self.m["vpns"]:
            self.n("warn", "VPN", f"{len(self.m['vpns'])} site-to-site tunnel(s) summarised only: recreate them and "
                                  "enter the pre-shared keys on the target (keys are never read). The ASA lets decrypted "
                                  "VPN traffic bypass interface ACLs by default (sysopt connection permit-vpn): add "
                                  "matching VPN policies on the target.")
        if getattr(self, "dynmap", False):
            self.n("warn", "VPN", "Dynamic crypto maps (remote peers with unknown addresses) are not converted.")
        ra = [k for k, g in tgs.items() if g["type"] == "remote-access"]
        if ra or any(t[0] in ("webvpn", "group-policy") for _, t, _ in self.blocks):
            self.n("info", "VPN", "Remote-access VPN (AnyConnect/webvpn, group-policy, tunnel-group "
                                  f"{', '.join(ra) or '-'}) is not converted.")

    def pass_misc(self):
        users = []
        special = {"failover": ("warn", "General", "Failover (HA) settings are not converted."),
                   "mode": ("error", "General", "Multiple-context mode: convert each context's own config separately."),
                   "context": ("error", "General", "Security contexts found: convert each context's config separately."),
                   "firewall": ("error", "General", "Transparent firewall mode: routes/NAT/rules behave differently; "
                                                    "converted as routed, check by hand."),
                   "policy-map": ("info", "General", "Inspection policies (class-map/policy-map/service-policy) are not "
                                                     "converted; the target's own application inspection applies."),
                   "sysopt": ("info", "General", "sysopt settings are not converted."),
                   "dhcpd": ("info", "General", "DHCP server settings are not converted.")}
        said = set()
        mgmt = {}
        for no, t, ch in self.blocks:
            k = t[0]
            if k == "username" and len(t) > 1 and t[1] not in users and "attributes" not in t[2:3]:
                users.append(t[1])
            elif k in ("ssh", "http", "telnet") and len(t) >= 4 and t[-1] in self.ifs and _v4(self.ip(t[1])):
                mgmt.setdefault(t[-1], set()).add({"http": "https"}.get(k, k))
            elif k == "service" and len(t) > 1 and t[1] in ("resetinbound", "resetoutside"):
                self.n("info", "Rules", f"'service {t[1]}' (TCP resets for denied traffic) not converted: denies are "
                                        "silent drops on the target.")
            if special.get(k) and k not in said and (k != "mode" or t[1:2] == ["multiple"]) and                     (k != "firewall" or t[1:2] == ["transparent"]):
                said.add(k)
                self.n(*special[k])
            if k not in IGNORE and k != "username" and not (k.startswith("crypto") or k.startswith("tunnel")):
                self.unknown.setdefault(k, 0)
                self.unknown[k] += 1
        for i in self.m["interfaces"]:
            if i["name"] in mgmt:
                i["access"] = sorted(mgmt[i["name"]])
        if mgmt:
            self.n("info", "Interfaces", "Device management access (ssh/https/telnet) was read per interface; the "
                                         "allowed source networks were not converted.")
        self.m["users"] = users
        if users:
            self.n("info", "Users", f"{len(users)} local user(s) listed by name only; passwords cannot be converted "
                                    "and must be set again on the target.")
        if self.unknown:
            self.n("info", "General", "Commands not converted: " + ", ".join(f"{k} ({v})" for k, v in
                                                                             sorted(self.unknown.items())) + ".")


def read(data, name="", opts=None):
    if isinstance(data, bytes):
        data = data.decode("utf-8-sig", "replace")
    try:
        m = _Reader(data, opts).run()
    except Exception as e:                                           # contract: never raise on odd input
        m = empty("asa")
        note(m, "error", "General", f"The ASA file could not be read ({type(e).__name__}: {e}).")
    return m


# =====================================================================================================================
# write
# =====================================================================================================================
RESERVED = {"any", "any4", "any6", "host", "interface", "object", "object-group", "ip", "tcp", "udp", "icmp", "icmp6",
            "range", "eq", "log", "inactive", "source", "destination", "static", "dynamic", "subnet", "fqdn", "service",
            "description", "pat-pool", "after-auto"}
NAMECHARS = r"[^A-Za-z0-9_.\-]"
ICMP_CODE0 = {"icmp": {0, 8, 13, 14, 15, 16, 17, 18}, "icmp6": {128, 129}}   # types whose only code is 0


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts = m, opts or {}
        self.notes, self.taken, self.renamed = [], set(RESERVED), []
        self.out = {k: [] for k in ("if", "obj", "grp", "svc", "sgrp", "acl", "ag", "nat", "route", "same")}
        self.a_idx, self.s_idx = index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.aref, self.sref, self.body, self.gen = {}, {}, {}, {}
        self.objnat_used, self.said, self.partial = set(), set(), set()   # partial: groups that lost members
        self.stats = {"interfaces": 0, "objects": 0, "object_groups": 0, "aces": 0, "nat": 0, "routes": 0,
                      "rules_left_out": 0}

    def n(self, level, area, msg):
        self.notes.append({"level": level, "area": area, "msg": msg})

    def once(self, key, level, area, msg):
        if key not in self.said:
            self.said.add(key)
            self.n(level, area, msg)

    def name(self, src, limit=64):
        base = f"obj_{src}" if re.fullmatch(r"[\d./]+", src) else src   # '10.1.1.1' would read as an inline IP
        x = safe_name(base, limit, self.taken, NAMECHARS)
        if x != src:
            self.renamed.append(f"{src} -> {x}")
        return x

    # ---- interfaces ---------------------------------------------------------------------------------------------
    def setup_ifs(self):
        src = {i["name"]: i for i in self.m["interfaces"]}
        self.zones = {z["name"]: list(z["interfaces"]) for z in self.m["zones"]}
        for z in self.m["zones"]:
            if z.get("intrazone") == "allow" and len(z["interfaces"]) > 1:
                self.n("warn", "Rules", f"Zone {z['name']} lets its interfaces ({', '.join(z['interfaces'])}) talk "
                                        "without a rule; ASA ACLs cannot say 'to these interfaces', so no rule was "
                                        "made. Add ACEs for that traffic by hand.")
        ifmap = self.opts.get("ifmap")
        if ifmap is None:
            ifmap = {k: {} for k, i in src.items() if i.get("level") is not None or i["ip"]}
            self.n("info", "Interfaces", "No interface map was given: source interfaces keep their names as nameif and "
                                         "no interface hardware is configured.")
        self.map, byport, bynif = {}, {}, {}
        for s, row in ifmap.items():
            row = row or {}
            i = src.get(s)
            if i is None:
                self.n("warn", "Interfaces", f"Interface map names {s}, which is not a source interface; ignored.")
                continue
            port = row.get("port") or ""
            if port and port in byport:
                self.map[s] = dict(self.map[byport[port]])
                self.n("info", "Interfaces", f"{s} and {byport[port]} both map to {port}: merged as "
                                             f"{self.map[s]['nameif']}.")
                continue
            nif = re.sub(r"[^A-Za-z0-9_.\-]", "_", row.get("nameif") or s)[:48]
            base, k = nif, 2
            while nif.lower() in bynif:
                nif = f"{base[:45]}_{k}"
                k += 1
            if nif != base:
                self.n("warn", "Interfaces", f"nameif {base} is used twice; {s} became {nif}.")
            bynif[nif.lower()] = s
            lvl = row.get("level")
            if lvl is None:
                lvl = i.get("level")
            if lvl is None:
                lvl = {"wan": 0, "lan": 100}.get(i.get("role"), 50)
            self.map[s] = {"nameif": nif, "level": max(0, min(100, int(lvl))), "port": port}
            if port:
                byport[port] = s
                self.emit_if(i, self.map[s])
        self.nif_level = {v["nameif"]: v["level"] for v in self.map.values()}

    def emit_if(self, i, row):
        port, L = row["port"], [f"interface {row['port']}"]
        if "." in port:
            sub = port.rsplit(".", 1)[1]
            vid = i.get("vlan") or (int(sub) if sub.isdigit() else None)
            if not vid:
                self.n("error", "Interfaces", f"{port} is a subinterface but {i['name']} has no VLAN id; set 'vlan' "
                                              "by hand.")
            else:
                L.append(f" vlan {vid}")
            self.once("parent", "info", "Interfaces", "Subinterfaces need their parent port up ('no shutdown'); parent "
                                                      "ports that are not in the interface map were not touched.")
        elif i.get("kind") == "vlan" and i.get("vlan"):
            self.n("warn", "Interfaces", f"{i['name']} is VLAN {i['vlan']} but maps to {port}, which is not a "
                                         "subinterface: the traffic will be untagged.")
        if port.lower().startswith("port-channel"):
            self.n("info", "Interfaces", f"{port}: add its member ports with 'channel-group' by hand.")
        if _txt(i.get("description"), 200):
            L.append(" description " + _txt(i["description"], 200))
        L += [f" nameif {row['nameif']}", f" security-level {row['level']}"]
        if i["mode"] == "dhcp":
            L.append(" ip address dhcp setroute")
        elif i["mode"] == "pppoe":
            self.n("warn", "Interfaces", f"{i['name']} uses PPPoE: configure 'vpdn group' and 'ip address pppoe' on "
                                         f"{port} by hand.")
        elif i["ip"]:
            try:
                ip = ipaddress.IPv4Interface(i["ip"])
                L.append(f" ip address {ip.ip} {ip.netmask}")
            except ValueError:
                self.n("warn", "Interfaces", f"{i['name']}: address {i['ip']} is not IPv4; left out.")
        L.append(" no shutdown" if i.get("enabled", True) else " shutdown")
        if port.lower().startswith("management"):
            self.n("warn", "Interfaces", f"{port} is a management port: it carries no through traffic unless "
                                         "'no management-only' is set.")
        self.out["if"] += L
        self.stats["interfaces"] += 1

    def expand(self, names):
        """Source interface/zone names -> (mapped source interface names, unmapped names)."""
        out, miss = [], []
        for x in names:
            if x == ANY:
                out += list(self.map)
                continue
            for y in self.zones.get(x, [x]):
                (out if y in self.map else miss).append(y)
        return list(dict.fromkeys(out)), list(dict.fromkeys(miss))

    def nifs(self, names):
        ifs, _ = self.expand(names)
        return list(dict.fromkeys(self.map[x]["nameif"] for x in ifs))

    # ---- objects --------------------------------------------------------------------------------------------------
    def addr_ref(self, name, stack=()):
        """Model address/group -> ('object'|'object-group', asa name), written on first use; None if impossible."""
        if name in self.aref:
            return self.aref[name]
        self.aref[name] = None
        a = self.a_idx.get(name)
        if a is None:
            lit = self.lit(name)                                     # a literal IP/CIDR/range (e.g. a VIP's real IP)
            if lit:
                self.aref[name] = ("object", lit)
                return self.aref[name]
            self.n("error", "Objects", f"Address {name} is not defined in the source model; references left out.")
            return None
        if a["type"] != "group":
            body = self.addr_body(a)
            if body is None:
                return None
            asa = self.name(name)
            self.obj(asa, body, a.get("comment", ""))
            self.aref[name] = ("object", asa)
            return self.aref[name]
        mem, bad = [], []
        for x in self.agroups[name]["members"]:
            if x == ANY:
                mem.append(" network-object 0.0.0.0 0.0.0.0")
                continue
            if x in stack or x == name:                            # cycle: flatten that branch to its leaves
                for leaf in flatten(x, self.agroups):
                    r = self.addr_ref(leaf, stack + (name,))
                    mem += [f" network-object object {r[1]}"] if r and r[0] == "object" else []
                continue
            r = self.addr_ref(x, stack + (name,))
            if r is None:
                bad.append(x)
            else:
                mem.append(f" network-object object {r[1]}" if r[0] == "object" else f" group-object {r[1]}")
                if x in self.partial:
                    self.partial.add(name)
        if bad:
            self.partial.add(name)
            self.n("warn", "Objects", f"Address group {name}: member(s) {', '.join(bad)} cannot be written; left out "
                                      "of the group.")
        mem = list(dict.fromkeys(mem))
        if not mem:
            self.n("warn", "Objects", f"Address group {name} has no member the ASA can hold; rules that use it are "
                                      "left out.")
            return None
        asa = self.name(name)
        g = self.agroups[name]
        self.out["grp"] += [f"object-group network {asa}"] + \
            ([" description " + _txt(g["comment"], 200)] if _txt(g.get("comment"), 200) else []) + mem
        self.stats["object_groups"] += 1
        self.aref[name] = ("object-group", asa)
        return self.aref[name]

    def addr_body(self, a):
        t, v = a["type"], str(a["value"]).strip()
        try:
            if t == "host":
                return f"host {ipaddress.IPv4Address(v)}"
            if t == "subnet":
                net = ipaddress.IPv4Network(v, strict=False)
                return f"subnet {net.network_address} {net.netmask}"
            if t == "range":
                lo, hi = [ipaddress.IPv4Address(x.strip()) for x in v.split("-")]
                if lo <= hi:
                    return f"range {lo} {hi}"
            if t == "any":
                return "subnet 0.0.0.0 0.0.0.0"
            if t == "fqdn" and re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9-]+)+", v):
                self.once("fqdn", "info", "Objects", "FQDN objects need DNS on the ASA ('dns domain-lookup' and a "
                                                     "'dns server-group'); set it up before relying on them.")
                return f"fqdn v4 {v}"
        except ValueError:
            pass
        self.n("warn", "Objects", f"Address {a['name']} ({t} {v}) has no ASA equivalent (IPv4 host/subnet/range/FQDN "
                                  "only); left out with every rule that needs it.")
        return None

    def obj(self, asa, body, comment=""):
        self.out["obj"] += [f"object network {asa}", f" {body}"] + ([" description " + _txt(comment, 200)] if _txt(comment, 200) else [])
        self.body[asa] = body
        self.stats["objects"] += 1

    def lit(self, v):
        """A literal IP / CIDR / range (NAT or pool) -> written object name, or None."""
        v = str(v).strip()
        try:
            if "-" in v:
                lo, hi = [ipaddress.IPv4Address(x.strip()) for x in v.split("-")]
                body, base = f"range {lo} {hi}", f"r_{lo}-{hi}"
            elif "/" in v and not v.endswith("/32"):
                net = ipaddress.IPv4Network(v, strict=False)
                body, base = f"subnet {net.network_address} {net.netmask}", f"n_{net.network_address}_{net.prefixlen}"
            else:
                ip = ipaddress.IPv4Address(v.split("/")[0])
                body, base = f"host {ip}", f"h_{ip}"
        except ValueError:
            return None
        if body not in self.gen:
            self.gen[body] = self.name(base)
            self.obj(self.gen[body], body)
        return self.gen[body]

    # ---- services -------------------------------------------------------------------------------------------------
    def svc_lines(self, s):
        """Model service -> ASA service specs ('tcp destination eq 80', ...), or None if impossible. Numbers only."""
        p = s["proto"]

        def norm(rs):
            out = []
            for lo, hi in rs or []:
                lo, hi = int(lo), int(hi)
                if hi < 1 or lo > hi or hi > 65535:
                    return None
                if lo <= 1 and hi >= 65535:
                    return []
                out.append((max(lo, 1), hi))
            return out
        if p in ("tcp", "udp", "sctp", "tcp-udp"):
            d, sr = norm(s.get("dst")), norm(s.get("src"))
            if d is None or sr is None:
                return None
            op = lambda r: f"eq {r[0]}" if r[0] == r[1] else f"range {r[0]} {r[1]}"
            dl = [f"destination {op(r)}" for r in d] or [""]
            sl = [f"source {op(r)}" for r in sr] or [""]
            return [" ".join(x for x in (p, a, b) if x) for a in sl for b in dl]
        if p in ("icmp", "icmp6"):
            t, c = s.get("icmp_type"), s.get("icmp_code")
            if t is not None and c is not None and not (c == 0 and t in ICMP_CODE0.get(p, ())):
                self.n("warn", "Services", f"Service {s['name']} ({p} type {t} code {c}) was written as the whole ICMP "
                                           f"type {t}: every code of that type matches. Add the code by hand if needed.")
            return [p + (f" {t}" if t is not None else "")]          # type only: a code (e.g. echo '8 0') may be refused
        if p == "ip":
            return [str(s["ipproto"]) if s.get("ipproto") is not None else "ip"]
        if p == "any":
            return ["ip"]
        return None

    def svc_ref(self, name, stack=()):
        if name in self.sref:
            return self.sref[name]
        self.sref[name] = None
        s = self.s_idx.get(name)
        if s is None:
            self.n("error", "Services", f"Service {name} is not defined in the source model; references left out.")
            return None
        if s["proto"] == "group":
            mem, bad = [], []
            for x in self.sgroups[name]["members"]:
                if x == ANY:
                    mem.append(" service-object ip")
                    continue
                if x in stack or x == name:
                    continue                                        # cycle: its members are reached anyway
                r = self.svc_ref(x, stack + (name,))
                if r is None:
                    bad.append(x)
                else:
                    mem.append(f" service-object object {r[1]}" if r[0] == "object" else f" group-object {r[1]}")
                    if x in self.partial:
                        self.partial.add(name)
            if bad:
                self.partial.add(name)
                self.n("warn", "Services", f"Service group {name}: member(s) {', '.join(bad)} cannot be written; left "
                                           "out of the group.")
            mem = list(dict.fromkeys(mem))
            if not mem:
                self.n("warn", "Services", f"Service group {name} has no member the ASA can hold; rules that use it "
                                           "are left out.")
                return None
            asa = self.name(name)
            self.out["sgrp"] += [f"object-group service {asa}"] + mem
            self.stats["object_groups"] += 1
            self.sref[name] = ("object-group", asa)
            return self.sref[name]
        lines = self.svc_lines(s)
        if not lines:
            self.n("warn", "Services", f"Service {name} ({s['proto']}) has no ASA equivalent; left out with every rule "
                                       "that needs it.")
            return None
        asa = self.name(name)
        if len(lines) == 1 and s["proto"] != "tcp-udp":            # 'tcp-udp' exists only in object-group service
            self.out["svc"] += [f"object service {asa}", f" service {lines[0]}"] + \
                ([" description " + _txt(s["comment"], 200)] if _txt(s.get("comment"), 200) else [])
            self.stats["objects"] += 1
            self.sref[name] = ("object", asa)
        else:                                                       # several ports/protocols: an object-group
            self.out["sgrp"] += [f"object-group service {asa}"] + [f" service-object {x}" for x in lines]
            self.stats["object_groups"] += 1
            self.sref[name] = ("object-group", asa)
        return self.sref[name]

    def combo(self, kind, refs):
        """Several names in one rule field -> one generated object-group."""
        key = (kind, tuple(refs))
        if key not in self.gen:
            asa = self.name(f"ark_{'net' if kind == 'network' else 'svc'}_{len(self.gen) + 1}")
            sub = "network-object" if kind == "network" else "service-object"
            self.out["grp" if kind == "network" else "sgrp"] += [f"object-group {kind} {asa}"] + [
                f" {sub} object {r[1]}" if r[0] == "object" else f" group-object {r[1]}" for r in refs]
            self.stats["object_groups"] += 1
            self.gen[key] = asa
        return f"object-group {self.gen[key]}"

    def field(self, kind, names):
        """Rule address/service list -> ACE tokens, or None when a name cannot be written."""
        if not names or ANY in names:
            return "any4" if kind == "network" else "ip"
        refs = []
        for x in dict.fromkeys(names):
            r = self.addr_ref(x) if kind == "network" else self.svc_ref(x)
            if r is None:
                return None
            refs.append(r)
        if len(refs) == 1:
            return f"{refs[0][0]} {refs[0][1]}"
        return self.combo(kind, refs)

    # ---- routing view of the SOURCE model (to report lost destination-interface limits) ----------------------------
    def setup_routes(self):
        tab = []
        for i in self.m["interfaces"]:
            if i["ip"] and i.get("enabled", True):
                try:
                    tab.append((ipaddress.IPv4Interface(i["ip"]).network, i["name"], 0))
                except ValueError:
                    pass
        for r in self.m["routes"]:
            if r.get("enabled", True) and r.get("interface"):
                try:
                    tab.append((ipaddress.IPv4Network(r["dst"], strict=False), r["interface"],
                                int(r.get("distance") or 1)))
                except (ValueError, TypeError):
                    pass
        self.table = tab

    def reach(self, names):
        """Mapped nameifs the destination addresses route to; None when unknown (FQDN, geo...)."""
        if not names or ANY in names:
            return set(self.nif_level)
        out = set()
        for x in names:
            nets = self.nets(x)
            if nets is None:
                return None
            for net in nets:
                out |= {self.map[i]["nameif"] for i in _lookup(self.table, net) if i in self.map}
        return out

    # ---- rules -> ACLs --------------------------------------------------------------------------------------------
    def rules(self):
        acl_of, lost_dst, rejects, sched, prof, swaps, pending = {}, [], [], [], [], [], []
        same = set()
        swap = self.swap                                     # filled by nat(): only NAT that was really written
        for r in self.m["rules"]:
            rid = r["id"] + (f" ({r['name']})" if r.get("name") and r["name"] != r["id"] else "")

            def skip(level, why, opens=True):
                if opens and r["action"] != "accept" and r.get("enabled", True):
                    level, why = "error", why + ". This was a deny/reject rule: traffic it blocked may now pass " \
                                                "through later permit rules"
                self.n(level, "Rules", f"Rule {rid}: {why}; left out.")
                self.stats["rules_left_out"] += 1
            srcs, miss = self.expand(r["src_if"])
            if not srcs:                                     # nothing arrives from an unmapped interface
                skip("warn", f"source interface(s) {', '.join(r['src_if'])} are not in the interface map", False)
                continue
            if miss:
                self.n("warn", "Rules", f"Rule {rid}: source interface(s) {', '.join(miss)} are not mapped; written "
                                        "for the mapped ones only.")
            if r.get("src_negate") or r.get("dst_negate"):
                skip("error", "negated source/destination has no ASA equivalent")
                continue
            if r.get("users"):
                skip("error", f"it matches users/groups ({', '.join(r['users'])}); ASA identity firewall is not set up "
                              "by this tool")
                continue
            dst, fwd, sw = [], [], []                            # fwd: (real, (proto, real port, public port))
            for x in r["dst"]:
                leaves = flatten(x, self.agroups)                    # VIP groups: swap the VIPs inside them too
                lost = [y for y in leaves if y in self.pubs and y not in swap]
                if lost:
                    self.n("warn", "Rules", f"Rule {rid}: {', '.join(lost)} is the public address of a NAT that was "
                                            "not written (see the NAT notes); the ACE keeps the public address, which "
                                            "does not match translated traffic until that NAT exists.")
                if not any(y in swap for y in leaves):
                    dst.append(x)
                    continue
                for y in leaves:
                    for real, pt in swap.get(y, [(y, None)]):
                        if pt:
                            fwd.append((real, pt))
                        else:
                            dst.append(real)
                    if y in swap:
                        sw.append(f"{r['id']}: {y} -> {', '.join(dict.fromkeys(e[0] for e in swap[y]))}")
            covered = {y: set(flatten(y, self.agroups)) - {y} for y in dst}   # drop names a group already holds
            vals, keep = set(), []                                             # ... or the same address again
            for x in dict.fromkeys(dst):
                a = self.a_idx.get(x)
                v = (a["type"], a["value"]) if a and a["type"] != "group" else None
                if any(x in c for y, c in covered.items() if y != x) or v and v in vals:
                    continue
                vals.add(v)
                keep.append(x)
            dst = keep
            sv, sa = self.field("service", r["services"]), self.field("network", r["src"])
            da = self.field("network", dst) if dst else ""
            if None in (sv, sa, da):
                skip("error", "it uses an address or service that cannot be written (see the object notes)")
                continue
            bodies, reals = ([f"{sv} {sa} {da}"] if dst else []), list(dst)
            for real, (proto, rp, mp) in dict.fromkeys(fwd):     # a port forward: one ACE on the real address+port
                # FortiGate policies and ASA ACLs match the real port; Sophos rules name the public service
                if self.svc_hits(r["services"], proto, mp if self.m.get("vendor") == "sophos" else rp):
                    ref = self.addr_ref(real)
                    bodies.append(f"{proto} {sa} {ref[0]} {ref[1]} eq {rp}")
                    reals.append(real)
            bodies = list(dict.fromkeys(bodies))
            if not bodies:
                skip("warn", "none of its services matches a port that its NAT destination forwards (FortiGate and "
                             "ASA rules match the real port, Sophos rules the public one), so it let nothing through",
                     False)
                continue
            swaps += sw
            part = [x for x in r["src"] + dst + r["services"] if x in self.partial]
            if part and r["action"] != "accept":
                self.n("error", "Rules", f"Rule {rid}: this deny uses {', '.join(part)}, which lost members on the "
                                         "ASA, so it blocks less than on the source; traffic it blocked may now pass.")
            act = "permit" if r["action"] == "accept" else "deny"
            if r["action"] == "reject":
                rejects.append(r["id"])
            inactive = not r.get("enabled", True)
            sc = r.get("schedule") or ""
            if sc and sc.lower() not in ("always", "all the time", "any"):
                sched.append(f"{r['id']} ({sc})")
                inactive = True
            if r.get("profiles"):
                prof.append(r["id"])
            src_nifs = list(dict.fromkeys(self.map[x]["nameif"] for x in srcs))
            if ANY in r["dst_if"]:
                dst_nifs = set(self.nif_level)
            else:
                dst_nifs = set(self.nifs(r["dst_if"]))
                if not dst_nifs:                     # e.g. Sophos LOCAL (to the box) or an unmapped WAN: never widen
                    skip("warn", f"destination interface(s) {', '.join(r['dst_if'])} are not in the interface map "
                                 "(to-the-box rules must be recreated as device access)", False)
                    continue
                pending.append((r["id"], self.reach(reals), dst_nifs, src_nifs))
            tail = [x for x in ("log" if r.get("log") else "", "inactive" if inactive else "") if x]
            rem = _txt(f"{r.get('name') or 'rule ' + r['id']} {r.get('comment') or ''}", 100)
            for nif in src_nifs:
                acl = acl_of.setdefault(nif, safe_name(f"{nif}_access_in", 241, None, NAMECHARS))
                self.out["acl"].append(f"access-list {acl} remark {rem}")
                for b in bodies:
                    self.out["acl"].append(f"access-list {acl} extended " + " ".join([act, b] + tail))
                    self.stats["aces"] += 1
                if act == "permit" and r.get("enabled", True):   # rules off at the source open nothing
                    for d in dst_nifs:
                        if d == nif and ANY not in r["dst_if"]:
                            same.add("intra-interface")
                        elif d != nif and self.nif_level.get(d) == self.nif_level[nif]:
                            same.add("inter-interface")
            if r.get("nat") and sw:
                self.n("warn", "NAT", f"Rule {rid}: its source NAT on traffic to a port forward / static NAT (e.g. "
                                      "FortiGate VIP + NAT) was not written. The ASA applies one NAT rule per "
                                      "connection, so the server sees the client's own address and must reply through "
                                      "the ASA; if it cannot, add 'nat (<in>,<out>) source dynamic any interface "
                                      "destination static <public> <real>' by hand.")
            elif r.get("nat"):
                self.policy_nat(r, srcs, dst, live=not inactive)
        for rid, rch, dst_nifs, src_nifs in pending:     # what the ASA would let the ACE reach beyond dst_if
            for s in src_nifs:
                blocked = {d for d in self.nif_level if d == s and "intra-interface" not in same or
                           d != s and self.nif_level[d] == self.nif_level[s] and "inter-interface" not in same}
                if rch is None or rch - dst_nifs - blocked:
                    lost_dst.append(rid)
                    break
        for nif, acl in acl_of.items():
            self.out["ag"].append(f"access-group {acl} in interface {nif}")
        empty_ifs = [nif for nif in self.nif_level if nif not in acl_of]
        for nif in empty_ifs:
            acl = safe_name(f"{nif}_access_in", 241, None, NAMECHARS)
            self.out["acl"].append(f"access-list {acl} extended deny ip any any")
            self.out["ag"].append(f"access-group {acl} in interface {nif}")
        if empty_ifs:
            self.n("info", "Rules", "No rule starts on " + ", ".join(empty_ifs) + ": each got an ACL that denies all, "
                                    "so the ASA's implicit higher-to-lower permit does not open traffic the source "
                                    "firewall blocked.")
        for x in sorted(same):
            self.out["same"].append(f"same-security-traffic permit {x}")
            self.n("info", "Rules", f"Added 'same-security-traffic permit {x}': some rules allow traffic between "
                                    "interfaces of equal security level (or back out of the same interface).")
        if lost_dst:
            self.n("warn", "Rules", f"{len(lost_dst)} rule(s) were limited to destination interfaces, which ASA ACLs "
                                    "cannot express (they filter on the way in); on the ASA they also match that "
                                    "traffic to other interfaces: " + ", ".join(lost_dst[:15]) +
                   (" ..." if len(lost_dst) > 15 else ""))
        if rejects:
            self.n("info", "Rules", f"{len(rejects)} reject rule(s) became 'deny' (the ASA drops silently): "
                                    + ", ".join(rejects[:15]))
        if sched:
            self.n("warn", "Rules", "Rules with a schedule were written INACTIVE (no time-range definition is carried "
                                    "over): " + ", ".join(sched[:15]) + ". Create the time-range, add it to the ACE "
                                    "and remove 'inactive'.")
        if prof:
            self.n("warn", "Rules", f"{len(prof)} rule(s) had security profiles (AV/IPS/web/app control); the ASA has "
                                    "no equivalent and they were dropped: " + ", ".join(prof[:15]))
        if swaps:
            self.n("info", "Rules", "ASA ACLs match the real (untranslated) address and port, so destinations that "
                                    "are NAT public addresses were replaced by the real ones, and each port forward "
                                    "became its own ACE on the real port (only for ports the rule's services allow): "
                   + "; ".join(swaps[:15]) + (" ..." if len(swaps) > 15 else ""))

    def svc_hits(self, names, proto, port):
        """Do the rule's services let proto/port (one port of a port forward) through?"""
        num = {"tcp": 6, "udp": 17, "sctp": 132}[proto]
        for x in names:
            for y in flatten(x, self.sgroups):
                s = self.s_idx.get(y) or {"proto": "any" if y == ANY else ""}
                p = s["proto"]
                if p == "any" or p == "ip" and s.get("ipproto") in (None, num):
                    return True
                if (p == proto or p == "tcp-udp" and proto != "sctp") and not s.get("src") and \
                        (not s.get("dst") or any(int(lo) <= port <= int(hi) for lo, hi in s["dst"])):
                    return True
        return False

    # ---- NAT ------------------------------------------------------------------------------------------------------
    def natref(self, v):
        if v in ("", ANY):
            return "any"
        if v == "interface":
            return "interface"
        if v in self.a_idx:
            if _addr_nets(v, self.a_idx, self.agroups) is None:      # FQDN/geo/IPv6 cannot be translated
                return None
            r = self.addr_ref(v)
            return r[1] if r else None
        return self.lit(v)

    def nets(self, v):
        """IPv4 networks of an address/group name or a literal IP/CIDR/range; None when unknown."""
        if v in self.a_idx or v == ANY:
            return _addr_nets(v, self.a_idx, self.agroups)
        return _nets(dict(zip(("type", "value"), classify(str(v)))))

    def size(self, v):
        """Number of addresses behind a NAT address (name or literal); None when unknown."""
        nets = self.nets(v)
        return sum(x.num_addresses for x in nets) if nets else None

    def objnat(self, real, line):
        """Object NAT on model address `real`; a copy of the object is made when it already carries a NAT."""
        r = self.addr_ref(real)
        if not r or r[0] != "object":
            return False
        asa = r[1]
        if asa in self.objnat_used:
            body = self.body[asa]
            asa = self.name(f"{asa}_nat")
            self.obj(asa, body)
        self.objnat_used.add(asa)
        self.out["nat"] += [f"object network {asa}", f" {line}"]
        self.stats["nat"] += 1
        return True

    def twice(self, line):
        if line not in self.out["nat"]:
            self.out["nat"].append(line)
            self.stats["nat"] += 1

    def ports(self, n):
        """NAT port fields -> [(proto, real, mapped)], [] when none, None when ASA static PAT cannot hold them."""
        op, tp = str(n.get("orig_port") or "").strip(), str(n.get("trans_port") or "").strip()
        if not op and not tp:
            return []
        op, tp = op or tp, tp or op
        if not re.fullmatch(r"\d+", op) or not re.fullmatch(r"\d+", tp):
            return None
        protos = {"tcp": ["tcp"], "udp": ["udp"], "sctp": ["sctp"], "tcp-udp": ["tcp", "udp"]}.get(
            (n.get("proto") or "").lower())
        if protos is None:
            return None
        return [(p, int(tp), int(op)) for p in protos]

    def nat(self):
        """Runs before rules(): self.swap (public name -> [(real, port triple|None)]) holds only NAT really written."""
        self.swap, self.pubs, bidir, jumped, snats = {}, set(), [], [], []
        for k, n in enumerate(self.m["nat"], 1):
            tag = n.get("name") or f"NAT {k}"

            def skip(level, why):
                self.n(level, "NAT", f"{tag} ({n['kind']}): {why}; left out.")
            if not n.get("enabled", True):
                skip("info", "disabled on the source")
                continue
            kind = n["kind"]
            if kind in ("static", "dnat") and n.get("trans_dst") and n.get("orig_dst") in self.a_idx:
                self.pubs.add(n["orig_dst"])
            ins, outs = self.nat_ifs(n["in_if"]), self.nat_ifs(n["out_if"])
            if not ins or not outs:
                skip("warn", f"interface {n['in_if'] if not ins else n['out_if']} is not in the interface map")
                continue
            if kind == "snat":
                snats.append(n)
            if kind == "identity":
                ov = lambda a, b: a == b or bool({a, b} & {ANY, ""})
                prev = next((s for s in snats if ov(n["in_if"], s["in_if"]) and ov(n["out_if"], s["out_if"])), None)
                if prev:
                    jumped.append(f"{tag} (after {prev.get('name') or 'a source NAT'})")
                s, d = self.natref(n["orig_src"]), self.natref(n["orig_dst"])
                if None in (s, d) or "interface" in (s, d):
                    skip("error", "an address cannot be written")
                    continue
                for a in ins:
                    for b in outs:
                        self.twice(f"nat ({a},{b}) source static {s} {s}" +
                                   (f" destination static {d} {d}" if d != "any" else "") + " no-proxy-arp" +
                                   (" route-lookup" if "any" not in (a, b) else ""))
            elif kind in ("static", "dnat"):
                if self.nat_static(n, ins, outs, skip) and kind == "dnat" and not self.ports(n):
                    bidir.append(tag)
            elif kind == "snat":
                self.nat_snat(n, ins, outs, skip)
            else:
                skip("error", f"unknown NAT kind '{kind}'")
        if self.stats["nat"]:
            self.n("info", "NAT", "Static NAT and port forwards were written as object NAT where possible (one NAT per "
                                  "object; extra copies of the object were made). Source NAT was written as twice NAT "
                                  "'after-auto' in the source's order, so 1:1 static NAT keeps priority.")
        if bidir:
            self.n("warn", "NAT", "ASA static NAT works both ways: connections the server opens itself now also leave "
                                  "with the public address (and win over the source PAT), while on the source only "
                                  "inbound traffic was translated. Check mail (SPF/reputation) and partner allow-lists: "
                                  + ", ".join(bidir[:15]) + (" ..." if len(bidir) > 15 else ""))
        if jumped:
            self.n("warn", "NAT", "Identity NAT (no translation) is checked before source NAT on the ASA, but on the "
                                  "source it came after a source NAT on the same interfaces; where both match, the "
                                  "traffic is now NOT translated: " + ", ".join(jumped[:15]))

    def nat_ifs(self, v):
        return ["any"] if v in ("", ANY) else self.nifs([v])

    def nat_static(self, n, ins, outs, skip):
        if n.get("trans_dst") or n["kind"] == "dnat":
            real, mapped = n.get("trans_dst") or n.get("orig_dst"), n.get("orig_dst")
            rifs, mifs, scope = outs, ins, n.get("orig_src") or ANY
        else:
            real, mapped = n.get("orig_src"), n.get("trans_src")
            rifs, mifs, scope = ins, outs, n.get("orig_dst") or ANY
        if not real or real in (ANY, "interface") or not mapped or mapped == ANY:
            return skip("error", "real or mapped address is missing")
        if self.natref(real) is None:
            return skip("error", f"{real} cannot be written (FQDN, geo or IPv6 addresses cannot be translated)")
        if rifs == ["any"]:                                          # e.g. a FortiGate VIP: find the server's side
            rch = self.reach([real])
            if not rch:
                return skip("warn", f"the interface behind {real} could not be derived from routes")
            rifs = sorted(rch)
            self.n("info", "NAT", f"{n.get('name')}: real-side interface derived from routes: {', '.join(rifs)}.")
        pts = self.ports(n)
        if pts is None:
            return skip("error", f"ports {n.get('orig_port')}->{n.get('trans_port')} ({n.get('proto') or '?'}) are not "
                                 "one tcp/udp port (ASA static PAT maps one port per rule)")
        a = self.a_idx.get(mapped, {})
        own = [] if a.get("type") != "host" else list(dict.fromkeys(     # the public IP is a mapped interface's own
            v["nameif"] for s, v in self.map.items() for i in self.m["interfaces"]
            if i["name"] == s and i["ip"].split("/")[0] == str(a["value"]).strip()))
        if len(own) == 1 and (mifs == ["any"] or own[0] in mifs):
            mapped, mifs = "interface", own
            self.n("info", "NAT", f"{n.get('name')}: the public address is interface {own[0]}'s own address; written "
                                  "as 'static interface'.")
        mref = "interface" if mapped == "interface" else self.natref(mapped)
        sref = self.natref(scope)
        if mref is None or sref is None:
            return skip("error", "an address cannot be written (FQDN, geo or IPv6 addresses cannot be translated)")
        if mref == "interface" and not pts:
            return skip("warn", "1:1 static NAT to the interface address would take every port of the firewall's "
                                "own address")
        sr, sm = self.size(real), (1 if mapped == "interface" else self.size(mapped))
        if sr and sm and sr != sm:
            return skip("error", f"real {real} ({sr} addresses) and mapped {mapped} ({sm}) differ in size; ASA static "
                                 "NAT maps address for address")
        single = self.a_idx.get(real, {}).get("type") != "group" and self.a_idx.get(mapped, {}).get("type") != "group"
        done = []                                                    # port triples (None: all ports) written
        for ri in rifs:
            for mi in mifs:
                if mref == "interface" and mi == "any":
                    skip("warn", "mapped to 'interface' but the outside interface is 'any'")
                elif sref == "any" and single:
                    for pt in pts or [None]:
                        line = f"nat ({ri},{mi}) static {mref}" + (f" service {pt[0]} {pt[1]} {pt[2]}" if pt else "")
                        if self.objnat(real, line):
                            done.append(pt)
                        else:
                            skip("error", f"{real} cannot be written as an object")
                elif not pts:
                    rr = self.natref(real)
                    if rr is None:
                        return skip("error", f"{real} cannot be written")
                    self.twice(f"nat ({ri},{mi}) source static {rr} {mref}" +
                               (f" destination static {sref} {sref}" if sref != "any" else ""))
                    done.append(None)
                else:
                    skip("error", "a port forward limited to some sources (or to a group of servers) needs twice NAT "
                                  "with service objects; create it by hand")
        pub = n.get("orig_dst")
        if done and pub in self.pubs and pub != real:                # what rules() swaps to the real address
            e = self.swap.setdefault(pub, [])
            e += [(real, pt) for pt in dict.fromkeys(done) if (real, pt) not in e]
        return bool(done)

    def nat_snat(self, n, ins, outs, skip):
        real, mapped = n.get("orig_src") or ANY, n.get("trans_src") or ""
        if n.get("orig_port") or n.get("trans_port") or n.get("proto"):
            return skip("error", "source NAT limited to a service cannot be expressed safely; create it by hand")
        if not mapped:
            return skip("error", "no translated source")
        mref = "interface" if mapped == "interface" else self.natref(mapped)
        if mref is None:
            return skip("error", f"pool/address {mapped} cannot be written")
        mref = self.poolref(mapped, mref)
        dref = self.natref(n.get("orig_dst") or ANY)
        tdst = self.natref(n["trans_dst"]) if n.get("trans_dst") else None
        rr = self.natref(real)
        if None in (dref, rr) or n.get("trans_dst") and tdst is None:
            return skip("error", "an address cannot be written")
        for a in ins:                    # always twice NAT after-auto: object NAT would be re-sorted ahead of it
            for b in outs:
                if mref == "interface" and b == "any":
                    skip("warn", "PAT to the interface address needs a specific outgoing interface")
                    continue
                dst =f" destination static {dref} {tdst or dref}" if dref != "any" or tdst else ""
                self.twice(f"nat ({a},{b}) after-auto source dynamic {rr} {mref}{dst}")

    def poolref(self, name, mref):
        """Mapped side of dynamic NAT: a range/subnet pool is a PAT pool unless the model marks it one-to-one."""
        if not self.body.get(mref, "").startswith(("range", "subnet")):
            return mref                                              # 'interface' or one host: PAT already
        if self.a_idx.get(name, {}).get("pool") == "one-to-one":
            return mref                                              # dynamic NAT, no port translation
        self.once("patpool", "info", "NAT", "Address pools were written as PAT pools (many-to-one with port "
                                            "translation) unless the source marks them one-to-one.")
        return f"pat-pool {mref}"

    def policy_nat(self, r, srcs, dst, live=True):
        """FortiGate-style 'nat enable' on a rule -> twice NAT scoped by source and destination (after-auto).
        live=False (rule written inactive): the NAT goes into a note only, a live NAT would outlast its rule."""
        outs = self.nifs(r["dst_if"]) if ANY not in r["dst_if"] else []
        if not outs:
            self.n("warn", "NAT", f"Rule {r['id']}: source NAT on a rule without a mapped destination interface; "
                                  "left out.")
            return
        sa, da = self.field("network", r["src"]), self.field("network", dst)
        pool = r.get("pool") or ""
        mref = "interface" if not pool else self.natref(pool)
        if mref is None or None in (sa, da):
            self.n("error", "NAT", f"Rule {r['id']}: source NAT pool/address cannot be written; left out.")
            return
        mref = self.poolref(pool, mref)
        s = "any" if sa == "any4" else sa.split()[1]
        d = "any" if da == "any4" else da.split()[1]
        lines = [f"nat ({a},{b}) after-auto source dynamic {s} {mref}" + (f" destination static {d} {d}" if d != "any"
                                                                           else "")
                 for a in dict.fromkeys(self.map[x]["nameif"] for x in srcs) for b in outs]
        if not live:
            self.n("info", "NAT", f"Rule {r['id']} is written inactive (disabled or scheduled), so its source NAT was "
                                  "not written; add it when you enable the rule: " + "; ".join(lines))
            return
        for line in lines:
            self.twice(line)
        self.once("polnat", "warn", "NAT", "Source NAT set on rules was written as twice NAT scoped by source and "
                                           "destination; the rule's service is not part of the NAT scope on the ASA.")

    # ---- routes ---------------------------------------------------------------------------------------------------
    def routes(self):
        for r in self.m["routes"]:
            tag = f"Route to {r.get('dst')}"
            if not r.get("enabled", True):
                self.n("info", "Routes", f"{tag}: disabled on the source; left out.")
                continue
            try:
                net = ipaddress.IPv4Network(r["dst"], strict=False)
                gw = ipaddress.IPv4Address(r.get("gateway") or "")
            except ValueError:
                self.n("warn", "Routes", f"{tag}: needs an IPv4 destination and gateway (blackhole/interface-only "
                                         "routes are not converted); left out.")
                continue
            ifn = r.get("interface") or ""
            if not ifn:                                              # connected network that holds the gateway
                ifn = next((t[1] for t in self.table if t[2] == 0 and gw in t[0]), "")
            if ifn not in self.map:
                self.n("warn", "Routes", f"{tag} via {gw}: interface {ifn or '?'} is not in the interface map; left "
                                         "out.")
                continue
            dist = max(1, min(255, int(r.get("distance") or 1)))
            self.out["route"].append(f"route {self.map[ifn]['nameif']} {net.network_address} {net.netmask} {gw} {dist}")
            self.stats["routes"] += 1

    # ---- assemble --------------------------------------------------------------------------------------------------
    def run(self):
        m = self.m
        self.setup_ifs()
        self.setup_routes()
        self.nat()                                                   # first: rules() swaps only NAT really written
        self.rules()
        self.routes()
        if m.get("vpns"):
            self.n("warn", "VPN", f"{len(m['vpns'])} VPN tunnel(s) were not written (" + ", ".join(
                f"{v['name']} peer {v.get('peer') or '?'}" for v in m["vpns"][:10]) + "): create crypto maps, "
                "tunnel-groups and keys by hand.")
        if m.get("users"):
            self.n("info", "Users", f"{len(m['users'])} user(s) not written: passwords cannot be migrated.")
        if self.renamed:
            self.n("info", "Objects", f"{len(self.renamed)} name(s) changed to fit ASA rules (64 characters: letters, "
                                      "digits, _ - .): " + ", ".join(self.renamed[:20]) +
                   (" ..." if len(self.renamed) > 20 else ""))
        unused = len([1 for g in ("addresses", "addr_groups", "services", "svc_groups") for x in m[g]
                      if x["name"] not in self.aref and x["name"] not in self.sref])
        if unused:
            self.n("info", "Objects", f"{unused} object(s) not used by any rule or NAT were not written.")
        o = self.out
        src = {"fortigate": "FortiGate", "sophos": "Sophos Firewall", "asa": "Cisco ASA"}.get(m.get("vendor"),
                                                                                            m.get("vendor") or "?")
        head = [f"! Generated by Ark from the {src} configuration {m.get('hostname') or '(unnamed)'}. Review before "
                "use.", "! Paste in configuration mode (configure terminal)."]
        sect = lambda title, lines: ([f"! ---- {title}"] + lines) if lines else []
        text = "\n".join(head + sect("interfaces", o["if"]) + sect("network objects", o["obj"]) +
                         sect("network object-groups", o["grp"]) + sect("service objects", o["svc"]) +
                         sect("service object-groups", o["sgrp"]) + sect("same-security", o["same"]) +
                         sect("access lists", o["acl"]) + sect("access-group", o["ag"]) + sect("nat", o["nat"]) +
                         sect("routes", o["route"])) + "\n"
        self.check(text)
        host = re.sub(r"[^A-Za-z0-9_.-]", "_", m.get("hostname") or "asa")
        return {"files": [{"name": f"{host}-asa.txt", "content": text, "kind": "script"}], "notes": self.notes,
                "stats": self.stats}

    def check(self, text):
        """Closed world: every object, ACL and nameif the script references is defined in it (or in the map)."""
        defined = set(re.findall(r"^object(?:-group)? \S+ (\S+)", text, re.M))
        acls = set(re.findall(r"^access-list (\S+) ", text, re.M))
        nifs, bad = set(self.nif_level), []
        for line in text.splitlines():
            if line.startswith(("!", "object ", "object-group ")) or re.match(r"\s*description |access-list \S+ remark ",
                                                                              line):
                continue                                             # free text may say 'object' too
            refs = re.findall(r"(?<![\w-])(?:object-group|object|group-object|pat-pool) (\S+)", line)
            for pat in (r"source (?:static|dynamic) (\S+) (\S+)", r"destination static (\S+) (\S+)",
                        r"^\s*nat \(\S+\) (?:static|dynamic) (\S+)"):
                mm = re.search(pat, line)
                refs += list(mm.groups()) if mm else []
            bad += [f"{x} in '{line.strip()}'" for x in refs if x not in defined and x not in ("any", "interface",
                                                                                                 "pat-pool")]
            mm = re.match(r"access-group (\S+) in interface (\S+)", line)
            if mm and (mm[1] not in acls or mm[2] not in nifs):
                bad.append(line)
            mm = re.match(r"route (\S+) ", line)
            if mm and mm[1] not in nifs:
                bad.append(line)
            mm = re.match(r"\s*nat \(([^,]+),([^)]+)\)", line)
            if mm:
                bad += [f"nameif {x}" for x in mm.groups() if x != "any" and x not in nifs]
            if len(line) > 512:
                bad.append(f"line longer than 512 characters: {line[:60]}...")
        for b in bad:
            self.n("error", "Check", f"Internal reference problem in the ASA script (please report): {b}")


def write(m, opts=None):
    return _Writer(m, opts or {}).run()
