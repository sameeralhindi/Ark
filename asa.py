"""Cisco ASA <-> vendor-neutral Model (see the MODULE CONTRACT in model.py).

read(data, name="", opts=None) -> Model
    ASA 8.3+/9.x 'show running-config'; also tolerates 'show access-list' pastes and FTD LINA output.
    opts (docs/features-api.md "Cisco ASA stage"): asa_default_allow (synthesise the implicit higher-to-lower permit,
    off: it widens the target; docs/research/13 item 4; old name implicit_permit), asa_unref_acls (unbound ACLs as
    disabled rules), asa_inline_groups (expand DM_INLINE_*/CSM_INLINE_* groups, on), extra_routes ([{dst, gateway,
    interface}] used only to derive rule interfaces; model routes with extra=True, never written).
    Rules carry acl, line (as 'show access-list' numbers them, remarks included) and hits (None).
    Every source item the model does not hold gets its own ledger row (m["ledger"]); lines it cannot read go to
    m["unparsed"].
write(m, opts) -> {"files": [combined script, NN-section files, README-load-order.txt], "notes", "stats", "ledger",
                   "renames", "vpn_keys"}
parse_hitcounts(text) -> {(acl, line): hits} from 'show access-list'; connected_routes(m) -> connected networks.
contexts(text) -> [context names] of a multi-context ASA's system-context config (each context's own running-config is
    what read() converts; the system config only allocates interfaces).

Research: docs/research/08 (syntax), 09 (mapping), 13 (corrections: port table, implicit permit, split object NAT).
"""
import ipaddress, re, secrets, unicodedata
import fortigate_ir, model, names
from model import (ANY, empty, iface, addr, svc, rule, nat, route, note, to_cidr, classify, safe_name, flatten,
                   validate, index, key_of)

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
# commands the reader turns into model items or notes of their own; every other command gets one 'ignored' ledger row
HANDLED = set("""hostname names name interface object object-group access-list access-group nat route crypto tunnel-group
username same-security-traffic time-range ASA PIX NGFW global static router end quit ssh http telnet context""".split())

def _txt(s, limit):
    """Free text for a remark/description: one line of printable ASCII (accents dropped, other scripts left out: a
    console or SSH paste of non-ASCII is unreliable), no '?' (pasting '?' into the ASA CLI opens help)."""
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode()
    return " ".join(re.sub(r"[?\x00-\x1f\x7f]", " ", s).split())[:limit].strip()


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


DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")


def _periodic(lines):
    """A time-range body -> model schedule {"kind": "recurring", "days", "start", "stop"} when it is one simple
    'periodic <days> hh:mm to hh:mm' line (no absolute limit, same-day window); else None (rules keep the name only)."""
    if len(lines) != 1:
        return None
    t = lines[0].lower().split()
    if len(t) < 5 or t[0] != "periodic" or t[-2] != "to":
        return None
    days = []
    for x in t[1:-3]:
        days += {"daily": DAYS, "weekdays": DAYS[:5], "weekend": DAYS[5:]}.get(x, (x,) if x in DAYS else ("?",))
    hm = [re.fullmatch(r"(\d{1,2}):(\d{2})", x) for x in (t[-3], t[-1])]
    if not days or "?" in days or None in hm or any(int(h[1]) > 23 or int(h[2]) > 59 for h in hm):
        return None
    start, stop = (f"{int(h[1]):02d}:{h[2]}" for h in hm)
    if stop <= start:
        return None
    return {"kind": "recurring", "days": [d for d in DAYS if d in days], "start": start, "stop": stop}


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
        o = self.opts = opts or {}
        self.default_allow = bool(o.get("asa_default_allow", o.get("implicit_permit")))
        self.unref, self.inline = bool(o.get("asa_unref_acls")), o.get("asa_inline_groups") is not False
        self.extra = o.get("extra_routes") or []
        self.declared, self.why = {}, {}             # object name -> (ledger kind, line); -> why the model lacks it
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
        self.lost = {}                               # group name -> [why members were left out] (model key "lost")
        self.fanned = []                             # rules whose destination any was given every other interface
        self.blocks = self._blocks(text)

    # ---- notes -------------------------------------------------------------------------------------------------
    def n(self, level, area, msg):
        note(self.m, level, area, msg)

    def gone(self, level, area, kind, key, msg, status="manual", line=None, action="Recreate it on the target if needed."):
        """A source item the model does not carry: its note and its own ledger row (F1), the note as the reason."""
        if level:
            self.n(level, area, msg)
        model.ledger(self.m, kind, key, status, msg, action, line=line)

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
                  self.pass_lost, self.pass_nat, self.link_dnat, self.pass_inline, self.pass_vpn, self.pass_misc,
                  self.pass_stub_ifs, self.pass_ledger):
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
                self.declared.setdefault(t[2], ("address" if t[1] == "network" else "service", no))
            elif t[0] == "object-group" and len(t) >= 3:
                (self.netkinds if t[1] == "network" else self.svckinds)[t[2]] = t[1]
                self.declared.setdefault(t[2], ({"network": "addr_group", "security": "addr_group", "user": "user"}
                                                .get(t[1], "svc_group"), no))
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
        self.m["schedules"] = {k: s for k, s in ((k, _periodic(ch)) for k, ch in self.timeranges.items()) if s}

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
                self.why.setdefault(name, f"object network {name}: could not read '{c}' ({e}).")

    def _set_obj(self, name, typ, value, comment):
        if typ == "host" and not _v4(value) or typ == "range" and not all(_v4(x) for x in value.split("-")) or typ == "v6":
            self.v6.add(name)
            self.why[name] = f"Address {name} is IPv6 ({value}); Ark converts IPv4 only."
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
                    self.why[name] = f"object service {name}: could not read '{c}' ({e}); left out."
                    self.n("error", "Services", self.why[name])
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
                        self.lost.setdefault(name, []).append(f"'{c}' not converted")
                except (IndexError, ValueError) as e:
                    self.n("error", "Objects", f"object-group {name}: could not read '{c}' ({e}); member left out.")
                    self.lost.setdefault(name, []).append(f"'{c}' could not be read")
            if v6:
                self.n("info", "Objects", f"object-group {name}: {v6} IPv6 member(s) left out (IPv4 only).")
                if mem:
                    self.lost.setdefault(name, []).append(f"{v6} IPv6 member(s) left out (IPv4 only)")
            if not mem and v6:
                self.v6.add(name)
                self.why[name] = f"Address group {name} holds only IPv6 members; Ark converts IPv4 only."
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
            self.why[name] = f"object-group {kind} {name} is not supported (identity/TrustSec/other); rules that use "                              "it are left out."
            self.n("warn", "Objects", self.why[name])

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
                        und = [x for x in bad if x not in self.v6]
                        if und:
                            self.n("warn", "Objects", f"{what} group {g['name']}: undefined member(s) "
                                                      f"{', '.join(und)} left out.")
                            self.lost.setdefault(g["name"], []).append(f"member(s) {', '.join(und)} left out "
                                                                        "(undefined or not convertible)")
                        if v6:
                            self.n("info", "Objects", f"{what} group {g['name']}: IPv6 member(s) {', '.join(v6)} left out.")
                            self.lost.setdefault(g["name"], []).append(f"IPv6 member(s) {', '.join(v6)} left out "
                                                                        "(IPv4 only)")
                        g["members"] = [x for x in g["members"] if known(x)]
                        changed = True
                    if not g["members"]:
                        del groups[g["name"]]
                        if bad and all(x in self.v6 for x in bad):
                            self.v6.add(g["name"])
                            self.why[g["name"]] = f"Address group {g['name']} holds only IPv6 members; Ark converts "                                                   "IPv4 only."
                        else:
                            self.why[g["name"]] = f"{what} group {g['name']} is empty and was left out."
                            self.n("warn", "Objects", self.why[g["name"]])
                        changed = True

    def pass_lost(self):
        """Model key "lost" on groups that lost members (also through nested groups) and on the rules that use them:
        migrate.run makes their ledger rows 'partial' for every target (F1: narrower than on the ASA)."""
        groups = dict(self.agroups, **self.sgroups)
        why = {}
        for g in groups:
            own, seen, todo = list(self.lost.get(g, [])), {g}, list(groups[g]["members"])
            while todo:                                              # nested groups that lost members
                x = todo.pop()
                if x in groups and x not in seen:
                    seen.add(x)
                    todo += groups[x]["members"]
                    if self.lost.get(x):
                        own.append(f"its member group {x} lost members")
            if own:
                why[g] = "; ".join(dict.fromkeys(own))
        for g, w in why.items():
            groups[g]["lost"] = w
            model.ledger(self.m, "addr_group" if g in self.agroups else "svc_group", g, "partial", f"{g}: {w}",
                         "Check that the members left out are not needed.", line=self.declared.get(g, ("", None))[1])
        for r in self.m["rules"]:
            used = [x for f in ("src", "dst", "services") for x in r[f] if x in why]
            if used:
                r["lost"] = "uses " + ", ".join(f"{x} ({why[x]})" for x in used)
                if r["action"] != "accept" and r["enabled"] and any("IPv6" not in why[x] for x in used):
                    self.n("warn", "Rules", f"{r['id']}: this deny {r['lost']}, so it blocks less than on the ASA.")

    # ---- routes ------------------------------------------------------------------------------------------------
    def pass_routes(self):
        self.table = [(i["net"].network, n, 0) for n, i in self.ifs.items() if i["net"] and i["on"]]
        v6 = 0
        for no, t, ch in self.blocks:
            if t[0] == "ipv6" and len(t) > 4 and t[1] == "route":
                v6 += 1
                model.ledger(self.m, "route", key_of("route", {"dst": t[3], "gateway": t[4], "interface": t[2]}),
                             "unsupported", "IPv6 route: Ark converts IPv4 only.", "Add it on the target if needed.",
                             line=no)
            if t[0] == "router" and len(t) > 1:
                self.gone("warn", "Routes", "route", " ".join(t[:3]), f"Dynamic routing ({' '.join(t[:3])}) is not "
                          "converted; destination interfaces were derived from static and connected routes only.",
                          line=no, action="Set up dynamic routing on the target by hand.")
            if t[0] != "route":
                continue
            if len(t) < 5:
                self.gone("warn", "Routes", "route", " ".join(t), f"Route '{' '.join(t)}' could not be read; left out.",
                          line=no)
                model.unparsed(self.m, no, " ".join(t), "route without network, mask and gateway")
                continue
            ifn, net, mask, gw = t[1], self.ip(t[2]), t[3], self.ip(t[4])
            rk = key_of("route", {"dst": f"{net} {mask}", "gateway": gw, "interface": ifn})
            net, mask = ("0.0.0.0" if net == "0" else net), ("0.0.0.0" if mask == "0" else mask)
            pl = _plen(mask)
            rest = t[5:]
            dist = int(rest[0]) if rest and rest[0].isdigit() else 1
            if not _v4(net) or pl is None or not _v4(gw):
                self.gone("warn", "Routes", "route", rk, f"Route '{' '.join(t)}' could not be read; left out.", line=no)
                model.unparsed(self.m, no, " ".join(t), "not an IPv4 network, netmask and gateway")
                continue
            dst = str(ipaddress.IPv4Network(f"{net}/{pl}", strict=False))
            if "tunneled" in rest:
                self.gone("warn", "Routes", "route", key_of("route", {"dst": dst, "gateway": gw, "interface": ifn}),
                          f"Tunneled default route via {gw} ({ifn}) applies only to VPN traffic; left out (recreate it "
                          "as a VPN-specific route on the target).", line=no)
                continue
            if ifn not in self.ifs:
                self.n("warn", "Routes", f"Route to {dst} uses interface {ifn}, which has no nameif in this config.")
            cm = f"track {rest[rest.index('track') + 1]}" if "track" in rest and rest.index("track") + 1 < len(rest) else ""
            if cm:
                self.n("info", "Routes", f"Route to {dst} via {gw} is tracked ({cm}): the SLA monitor was not converted.")
            self.m["routes"].append(route(dst, gw, ifn, dist, True, cm))
            self.table.append((ipaddress.IPv4Network(dst), ifn, dist))
        added = 0
        for k, e in enumerate(self.extra, 1):                       # the engineer's routes: rule interfaces only
            try:
                net = ipaddress.IPv4Network(str(e.get("dst") or ""), strict=False)
                gw, ifn = str(e.get("gateway") or "").strip(), str(e.get("interface") or "")
                if gw:
                    ipaddress.IPv4Address(gw)
                if ifn not in self.ifs:
                    raise ValueError(f"interface {ifn or '(none)'} has no nameif in this file")
            except (ValueError, AttributeError) as x:
                self.n("warn", "Routes", f"Added route {k} was ignored: {x}.")
                continue
            self.m["routes"].append(dict(route(str(net), gw, ifn, 1, True, "added in Ark to find rule interfaces"),
                                         extra=True))
            self.table.append((net, ifn, 1))
            added += 1
        if added:
            self.n("info", "Routes", f"{added} route(s) added in Ark were used to find the rules' destination "
                                     "interfaces; they are not written to the output.")
        if v6:
            self.n("info", "Routes", f"{v6} IPv6 route(s) were not converted (IPv4 only).")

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
                    self.gone("info", "Rules", "acl", t[1], f"ACL {t[1]} filters to-the-box traffic (control-plane) on "
                              f"{t[4]}; not converted (recreate as local-in / device access rules).", line=no)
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
                self.gone("warn", "Rules", "acl", acl, f"ACL {acl} is bound to interface {ifn}, which has no nameif; its "
                          "rules were left out.")
                continue
            if acl in kinds:
                self.gone("error", "Rules", "acl", acl, f"ACL {acl} ({kinds[acl]}) is bound to {ifn or 'global'}: only "
                          "extended ACLs are converted; its rules were left out.", "unsupported")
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
                    r["disabled_why"] = f"outbound ACL {acl} (access-group out on {ifn}) cannot be combined with the " \
                                        "inbound rules in one policy list; review it by hand"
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
        crypto_acls = {t[6]: t[2] for _, t, _ in self.blocks if t[0] == "crypto" and len(t) > 6 and t[4] == "match"}
        unbound = [a for a in acls if a not in bound and a not in crypto_acls and a not in kinds]
        use, names = {}, set(acls)                                  # ACL name -> commands that name it
        for _, t, ch in self.blocks:
            if t[0] not in ("access-list", "access-group"):
                for x in [" ".join(t)] + ch:
                    for a in set(x.split()) & names:
                        use.setdefault(a, set()).add(t[0])
        by = lambda a: f"used by {', '.join(sorted(use[a]))}" if a in use else "not used anywhere"
        for a, mp in crypto_acls.items():
            if a in acls and a not in bound:
                model.ledger(self.m, "acl", a, "changed", f"VPN selector of crypto map {mp}: carried as the tunnel's "
                             "local and remote networks, not as rules.", line=acls[a][0][3])
        for a in acls:
            if a in kinds and a not in bound and a not in crypto_acls:
                model.ledger(self.m, "acl", a, "ignored", f"{kinds[a]} ACL {a} ({by(a)}): not a firewall rule list; not "
                             "converted.", line=acls[a][0][3])
        if unbound and self.unref:                                  # asa_unref_acls: kept, but switched off
            for a in unbound:
                for r in self.acl_rules(a, a, "global", ""):
                    if r["enabled"]:
                        r["enabled"] = False
                        r["disabled_why"] = f"ACL {a} is not bound by access-group ({by(a)}): converted disabled for " \
                                            "review"
                    r["unbound"] = True                             # switched off by the option, not by the target
                    rules.append(r)
            self.n("warn", "Rules", f"{len(unbound)} ACL(s) not bound by access-group were converted as DISABLED rules "
                                    "with source interface any (option 'convert unbound ACLs'): " + ", ".join(unbound[:20])
                   + (f" (+{len(unbound) - 20} more)" if len(unbound) > 20 else "") + ".")
        elif unbound:
            for a in unbound:
                model.ledger(self.m, "acl", a, "skipped", f"ACL {a} is not bound by access-group ({by(a)}): not "
                             "converted. Turn on 'convert unbound ACLs' to carry it as disabled rules.",
                             line=acls[a][0][3])
            self.n("info", "Rules", "ACLs not bound by access-group (used by VPN filters, class-maps, split tunnels or "
                                    "unused) were not converted to rules: " + ", ".join(unbound[:20]) +
                   (f" (+{len(unbound) - 20} more)" if len(unbound) > 20 else "") + ".")
        self.m["rules"] = rules
        if self.fanned:
            self.n("info", "Rules", f"{len(self.fanned)} rule(s) with destination any were given every other interface "
                                    "as destination interface (an ASA ACL does not limit it): " +
                   ", ".join(self.fanned[:10]) + (" ..." if len(self.fanned) > 10 else ""))
        if self.bare_any:
            self.n("info", "Rules", f"{len(self.bare_any)} rule(s) use bare 'any', which on ASA 9.x matches IPv4 and "
                                    "IPv6; they were converted as IPv4 any: " + ", ".join(self.bare_any[:10]) +
                   (" ..." if len(self.bare_any) > 10 else ""))
        self.implicit(has_global, {ifn for _, d, ifn in binds if d == "in" and ifn in self.ifs})

    def implicit(self, has_global, with_acl):
        """ASA lets a higher security level reach a lower one when the interface has no inbound ACL. Iface key "acl":
        an inbound or the global ACL filters it (an ASA target keeps the implicit permit where it is False)."""
        for i in self.m["interfaces"]:
            if i["name"] in self.ifs:
                i["acl"] = has_global or i["name"] in with_acl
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
        if not self.default_allow:
            for s, lower in gaps:
                self.n("warn", "Rules", f"Interface {s} (level {self.ifs[s]['level']}) has no inbound ACL: the ASA lets "
                                        f"it reach {', '.join(lower)} implicitly. No rule was created: a FortiGate or "
                                        "Sophos target denies that traffic (an ASA target keeps the implicit permit); "
                                        "add a rule, or read the config with implicit permits on.")
            return
        for s, lower in gaps:
            self.m["rules"].append(rule(f"implicit:{s}", name=f"implicit-{s}", src_if=[s], dst_if=lower, action="accept",
                                        services=[ANY], comment=f"Synthesised: ASA implicit permit from {s} (level "
                                        f"{self.ifs[s]['level']}) to lower levels", acl="", line=None, hits=None))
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
            kids = bool(ch) and all(c.startswith("access-list ") for c in ch)   # show access-list: expanded lines
            r = self.ace(acl, tag, line, body, d, ifn, cm, names, no, quiet=kids)
            if r is None and kids:
                for j, c in enumerate(ch, 1):                       # the parent names objects the paste lacks
                    ct = c.split()
                    ct = ct[4:] if len(ct) > 4 and ct[2] == "line" else ct[2:]
                    if ct and ct[0] in ("extended", "advanced"):
                        x = self.ace(acl, f"{tag}.{j}", line, ct[1:], d, ifn, cm, names, no)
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

    def ace(self, acl, tag, line, t, d, ifn, comment, l7names, no=None, quiet=False):
        """One ACE -> model rule, or None (left out: note + ledger row, unless quiet). F5: an object, address or service
        that cannot be carried makes the rule DISABLED with that field as any (disabled_why), not dropped."""
        rid = f"{tag}:{line}"
        text = " ".join(t)

        def skip(level, why, status="manual", bad_line=False):
            if quiet:
                return None
            msg = f"{rid} ({text}): {why}; rule left out."
            self.gone(level, "Rules", "rule", rid, msg, status, no, "Recreate it on the target if it is still needed.")
            if bad_line:
                model.unparsed(self.m, no, f"access-list {acl} {text}", why)
            return None
        missing = []                                                # F5: (field, why) carried as any, rule disabled
        try:
            act = t[0]
            if act not in ("permit", "deny", "trust"):
                return skip("error", f"unknown action '{act}'", bad_line=True)
            i = 1
            pspec = t[i]
            if pspec in ("object", "object-group"):
                pname = t[i + 1]
                i += 2
                if pname not in self.svcs and pname not in self.sgroups:
                    missing.append(("service", f"undefined service {pname}"))
                    ptype = "undef"
                else:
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
                        missing.append(("service", f"undefined icmp-type group {t[i + 1]}"))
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
                return skip("error", f"unexpected '{' '.join(opts_bad)}'", bad_line=True)
        except IndexError:
            return skip("error", "could not read the line", bad_line=True)
        except ValueError as e:
            return skip("error", str(e), bad_line=True)
        for k, v in ((sk, sv), (dk, dv)):
            if k == "v6":
                return skip("info", f"IPv6 address {v} (IPv4 only)", "unsupported")
        if sk == "iface":
            return skip("info", f"source is the ASA's own interface {sv} (from-the-box traffic is not filtered by ACLs)",
                        "unsupported")
        if dk == "iface":
            return skip("warn", f"destination is the ASA's own interface {dv} (to-the-box traffic); recreate it as a "
                                "local-in / device-access rule on the target")
        for side, k, v in (("source", sk, sv), ("destination", dk, dv)):
            if k == "err":
                missing.append((side, v))
        if missing and quiet:
            return None
        sk, sv = ("any", "any4") if sk == "err" else (sk, sv)
        dk, dv = ("any", "any4") if dk == "err" else (dk, dv)
        # services
        try:
            if ptype == "undef" or isinstance(icmp, str) and icmp not in self.sgroups:
                services = [ANY]
            elif pname:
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
                    missing.append(("service", f"protocol group {pname} has no TCP/UDP member for the port match"))
                    services = [ANY]
        except ValueError as e:
            if quiet:
                return None
            missing.append(("service", str(e)))
            services = [ANY]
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
            dst_if, guessed = self.dst_ifs(rid, src_if[0], dv if dk == "name" else ANY, no)
            if dst_if is None:
                return None
        sname = sv if sk == "name" else ANY
        dname = dv if dk == "name" else ANY
        if "any" in (sv, dv):
            self.bare_any.append(rid)
        r = rule(rid, name=f"{tag}-{line}", enabled=enabled, src_if=src_if, dst_if=dst_if, src=[sname], dst=[dname],
                 services=services, action="deny" if act == "deny" else "accept", log=log, schedule=sched,
                 comment=comment, users=users, line=line, guessed=guessed, acl=acl, hits=None, ace=text)
        if missing:                                                 # F5: kept, switched off, the field is any
            why = "it uses " + ", ".join(f"{w} ({f})" for f, w in missing) + ", which could not be converted; " + \
                  " and ".join(dict.fromkeys(f for f, _ in missing)) + " written as any"
            lose = " It was a deny rule: traffic it blocked may now be allowed by a later rule." if act == "deny" else ""
            if enabled:
                r["enabled"], r["disabled_why"] = False, why
            self.n("error" if lose else "warn", "Rules", f"{rid} converted DISABLED: {why}. Review it before "
                                                         f"enabling.{lose}")
        if act == "trust":
            self.n("info", "Rules", f"{rid}: FTD 'trust' converted as allow (trusted traffic skips inspection on FTD).")
        if rule_id and rule_id in l7names:
            nm, l7 = l7names[rule_id]
            r["name"] = nm[:60]
            if l7 and act != "deny":
                if r["enabled"]:
                    r["enabled"], r["disabled_why"] = False, f"FTD L7 rule '{nm}': its real action and conditions " \
                                                             "are decided in Snort, not in this ACE; rebuild it from FMC"
                self.n("error", "Rules", f"{rid} is FTD L7 rule '{nm}': its real action and conditions are decided "
                                         "in Snort, not in this ACE. Added DISABLED; rebuild it from FMC.")
        if users:
            self.n("warn", "Rules", f"{rid}: identity match ({', '.join(users)}) kept as rule users; check the target "
                                    "has the same identity source.")
        if sgt:
            if r["enabled"]:
                r["enabled"], r["disabled_why"] = False, "TrustSec security-group match cannot be converted"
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

    def dst_ifs(self, rid, src, dname, no=None):
        """-> (destination interfaces, guessed) from longest-prefix routing; guessed only when a route lookup chose
        them. Mode A for 'any' (and FQDN / unrouted destinations): every interface but the source, not guessed."""
        live = [n for n, i in self.ifs.items() if i["on"] and not i["mgmt"]]
        fan = lambda: [n for n in live if n != src] if src != ANY else [ANY]
        guessed = False
        if dname == ANY:
            cands = fan()
            if src != ANY:
                self.fanned.append(rid)
        else:
            nets = _addr_nets(dname, self.addrs, self.agroups)
            if nets is None:
                self.n("warn", "Rules", f"{rid}: destination {dname} is an FQDN/unknown address, so its interface "
                                        "could not be derived; all interfaces except the source were used.")
                cands = fan()
            else:
                cands = []
                for net in nets:
                    cands += _lookup(self.table, net)
                cands, guessed = list(dict.fromkeys(cands)), True
                if not cands:
                    self.n("warn", "Rules", f"{rid}: no route covers destination {dname}; all interfaces except the "
                                            "source were used.")
                    cands, guessed = fan(), False
        if not cands:                                               # no other live interface: keep the rule as any
            return [ANY], False
        if src == ANY or cands == [ANY]:
            return cands, guessed
        lv = self.ifs.get(src, {}).get("level")
        keep = [c for c in cands if (c != src or self.intra) and
                (c == src or self.inter or self.ifs.get(c, {}).get("level") != lv)]
        if not keep:
            why = "back out of its own interface" if cands == [src] else "to an interface of the same security level"
            self.gone("warn", "Rules", "rule", rid, f"{rid}: destination {dname} is only reachable {why} "
                      f"({', '.join(cands)}), which the ASA blocks without same-security-traffic; the rule can never "
                      "match. Left out.", "ignored", no, "")
            return None, False
        return keep, guessed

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
                x = self.obj_nat(obj, t, no)
                if x:
                    sec2.append(x)
            except (IndexError, ValueError) as e:
                self.gone("error", "NAT", "nat", f"{obj}-nat", f"object {obj}: 'nat {' '.join(t)}' not converted ({e}).",
                          line=no)
        for no, t, ch in self.blocks:
            if t[0] in ("global", "static") or t[0] == "nat" and len(t) > 2 and t[2].isdigit() and t[1].count(",") == 0:
                self.gone("error", "NAT", "nat", f"line {no}", f"Pre-8.3 NAT '{' '.join(t)}' not converted.",
                          "unsupported", no)
                continue
            if t[0] != "nat":
                continue
            self.natno += 1                                          # nat-<n>: the n-th twice NAT line, read or not
            try:
                x = self.twice_nat(t[1:])
                if x:
                    (sec3 if "after-auto" in t else sec1).append(x)
            except (IndexError, ValueError) as e:
                self.gone("error", "NAT", "nat", f"nat-{self.natno}", f"'{' '.join(t)}' not converted ({e}).", line=no)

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

    def obj_nat(self, obj, t, no=None):
        if obj in self.v6:
            self.gone("info", "NAT", "nat", f"{obj}-nat", f"object {obj}: IPv6 NAT not converted.", "unsupported", no)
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

    def pass_inline(self):
        """asa_inline_groups: rules name the members of ASDM/CSM auto groups (DM_INLINE_*, CSM_INLINE_*), as ASDM shows
        them; a group then used nowhere else leaves the model (its ledger row says so)."""
        if not self.inline:
            return
        groups = dict(self.agroups, **self.sgroups)
        auto = lambda x: x in groups and re.match(r"(DM|CSM)_INLINE_", x)

        def leaves(x, seen=()):
            if not auto(x) or x in seen:
                return [x]
            done.add(x)
            return [y for z in groups[x]["members"] for y in leaves(z, seen + (x,))]
        done = set()
        for r in self.m["rules"]:
            for f in ("src", "dst", "services"):
                if any(auto(x) for x in r[f]):
                    new = list(dict.fromkeys(y for x in r[f] for y in leaves(x)))
                    r[f] = [ANY] if ANY in new else new
        keep = set()                                                 # still named by NAT or an ordinary group
        todo = [v for n in self.m["nat"] for v in (n["orig_src"], n["orig_dst"], n["trans_src"], n["trans_dst"])] +                [x for g in groups.values() if not auto(g["name"]) for x in g["members"]] +                [x for r in self.m["rules"] for f in ("src", "dst", "services") for x in r[f]]
        while todo:
            x = todo.pop()
            if x not in keep:
                keep.add(x)
                todo += groups[x]["members"] if auto(x) else []
        gone = []
        for x in sorted(done):
            if x not in keep:
                (self.agroups if x in self.agroups else self.sgroups).pop(x)
                gone.append(x)
                model.ledger(self.m, "addr_group" if x in self.netkinds else "svc_group", x, "changed",
                             f"ASDM/CSM auto group {x} was expanded into the rules that use it (option 'expand inline "
                             "groups'): they name its members.", line=self.declared.get(x, ("", None))[1])
        if done:
            self.n("info", "Objects", f"{len(done)} ASDM/CSM auto group(s) (DM_INLINE_*, CSM_INLINE_*) were expanded "
                                      "into the rules that use them" + (f"; {len(gone)} were then used nowhere else and "
                                      "were left out" if gone else "") + ".")

    def pass_ledger(self):
        """A row for every declared object the model does not hold and no step has given a row (F1)."""
        have = set(self.addrs) | set(self.agroups) | set(self.svcs) | set(self.sgroups)
        done = {(r["kind"], r["name"]) for r in self.m.get("ledger") or []}
        v6 = []
        for x, (kind, no) in self.declared.items():
            if x in have or (kind, x) in done:
                continue
            why = self.why.get(x) or f"{kind.replace('_', ' ')} {x} could not be read; see the notes."
            if x in self.v6:
                v6.append(x)
            model.ledger(self.m, kind, x, "unsupported" if x in self.v6 or "not supported" in why else "manual", why,
                         "Recreate it on the target if needed.", line=no)
        if v6:
            self.n("info", "Objects", f"{len(v6)} IPv6 object(s)/group(s) were not converted (IPv4 only): " +
                   ", ".join(v6[:15]) + (" ..." if len(v6) > 15 else "") + ".")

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
        maps, ifmap, pol, tsets, props, tgs, dyn = {}, {}, {1: [], 2: []}, {}, {}, {}, {}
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
            elif t[0] == "crypto" and t[1:2] == ["dynamic-map"] and len(t) > 2:
                dyn.setdefault(t[2], no)
            elif t[0] == "tunnel-group" and len(t) > 2:
                g = tgs.setdefault(t[1], {"type": "", "psk": False})
                if t[2] == "type" and len(t) > 3:
                    g["type"] = t[3]
                if any("pre-shared-key" in c for c in ch):
                    g["psk"] = True
        for (mp, seq), e in sorted(maps.items()):
            loc, rem, pairs = [], [], []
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
                got = []
                for k, v, lst in ((sk, sv, loc), (dk, dv, rem)):
                    nets = [ipaddress.IPv4Network("0.0.0.0/0")] if k == "any" else \
                        _addr_nets(v, self.addrs, self.agroups) if k == "name" else None
                    lst += [str(x) for x in nets or []]
                    got.append([str(x) for x in nets or []])
                pairs += [[a, b] for a in got[0] for b in got[1]]        # one ACE: every source with every destination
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
                                   "pairs": [list(x) for x in dict.fromkeys(map(tuple, pairs))],
                                   "pfs": re.sub(r"\D", "", e["pfs"]),
                                   "life2": int(e["life"]) if e["life"].isdigit() else None,
                                   "psk": bool(tg.get("psk")), "comment": cm})
        if self.m["vpns"]:
            self.n("warn", "VPN", f"{len(self.m['vpns'])} site-to-site tunnel(s) read (peer, proposals, protected "
                                  "networks, PFS); pre-shared keys are never read: type them on the Review page or enter "
                                  "them on the target. The ASA lets decrypted VPN traffic bypass interface ACLs by "
                                  "default (sysopt connection permit-vpn): check the VPN policies on the target.")
        mapped = {e["peer"] for e in maps.values()}
        for k, g in tgs.items():                                     # a peer and key with no crypto map: not a tunnel
            if g["type"] == "ipsec-l2l" and k not in mapped:
                no = next((n for n, t, _ in self.blocks if t[:2] == ["tunnel-group", k]), None)
                self.gone("warn", "VPN", "vpn", f"tunnel-group {k}", f"Site-to-site tunnel-group {k} has no crypto map "
                          "entry naming it as peer, so no tunnel was read (no networks or proposals); its key is never "
                          "read. Recreate the tunnel by hand if it is still used.", line=no,
                          action="Recreate it on the target by hand if needed.")
        for k, no in dyn.items():
            self.gone("warn", "VPN", "vpn", f"dynamic-map {k}", f"Dynamic crypto map {k} (peers with unknown addresses) is "
                      "not converted.", line=no, action="Recreate it on the target by hand.")
        ra = [k for k, g in tgs.items() if g["type"] == "remote-access"]
        if ra or any(t[0] in ("webvpn", "group-policy") for _, t, _ in self.blocks):
            self.n("info", "VPN", "Remote-access VPN (AnyConnect/webvpn, group-policy, tunnel-group "
                                  f"{', '.join(ra) or '-'}) is not converted.")
        for k in ra:
            self.gone("", "VPN", "vpn", f"tunnel-group {k}", f"Remote-access tunnel-group {k} (AnyConnect/IPsec "
                      "client) is not converted.", "unsupported", action="Rebuild remote access on the target.")

    def pass_stub_ifs(self):
        """A config fragment (no interface blocks): each nameif that NAT, rules, routes or VPNs use gets a stub interface
        with no address, so it can still be mapped."""
        m, have = self.m, {i["name"] for i in self.m["interfaces"]}
        used = [x for n in m["nat"] for x in (n["in_if"], n["out_if"])] + [x for r in m["rules"] for x in r["src_if"] + r["dst_if"]]             + [r["interface"] for r in m["routes"]] + [v.get("interface", "") for v in m["vpns"]]
        stub = [x for x in dict.fromkeys(used) if x and x != ANY and x not in have]
        m["interfaces"] += [iface(x, kind="other") for x in stub]
        if stub:
            self.n("info", "Interfaces", f"{', '.join(stub)}: used by NAT, rules, routes or VPNs, but this file has no "
                                         "interface block for them (partial config); added with no address so they can be mapped.")

    def pass_misc(self):
        users = []
        special = {"failover": ("warn", "General", "Failover (HA) settings are not converted."),
                   "mode": ("error", "General", "Multiple-context mode: convert each context's own config separately."),
                   "firewall": ("error", "General", "Transparent firewall mode: routes/NAT/rules behave differently; "
                                                    "converted as routed, check by hand."),
                   "policy-map": ("info", "General", "Inspection policies (class-map/policy-map/service-policy) are not "
                                                     "converted; the target's own application inspection applies."),
                   "sysopt": ("info", "General", "sysopt settings are not converted."),
                   "dhcpd": ("info", "General", "DHCP server settings are not converted.")}
        said = set()
        mgmt, other = {}, {}
        for no, t, ch in self.blocks:
            k = t[0]
            ck = "crypto ca" if k == "crypto" and t[1:2] == ["ca"] else \
                f"no {t[1]}" if k == "no" and len(t) > 1 else k           # trustpoints; 'no X' under what it negates
            if ck not in HANDLED and not (k == "ipv6" and t[1:2] == ["route"]):
                other.setdefault(ck, [0, no])[0] += 1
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
                self.unknown[ck] = self.unknown.get(ck, 0) + 1
        ctx = [(t[1], next((c.split()[1] for c in ch if c.split()[:1] == ["config-url"] and len(c.split()) > 1), ""),
                no) for no, t, ch in self.blocks if t[0] == "context" and len(t) > 1]
        if ctx:
            self.n("error", "General", "System context of a multi-context ASA: it holds no rules, objects or NAT of its "
                   f"contexts ({', '.join(c + (f' {u}' if u else '') for c, u, _ in ctx)}). Load each context's own "
                   "running-config ('changeto context <name>' then 'show running-config'); Ark cannot fetch it.")
        for c, u, no in ctx:
            model.ledger(self.m, "other", f"context {c}", "manual", "Security context: its rules live in its own "
                         "running-config" + (f" ({u})" if u else "") + ", not in the system config.",
                         f"Load 'changeto context {c}' + 'show running-config' as its own source file.", line=no)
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
        for k, (cnt, no) in sorted(other.items()):
            why = special[k][2] if k in special else f"{cnt} '{k}' command(s) not converted (settings outside the "                                                       "rule base: recreate them on the target if needed)."
            model.ledger(self.m, "other", k, "ignored", why, line=no)


def read(data, name="", opts=None):
    if isinstance(data, bytes):
        data = data.decode("utf-8-sig", "replace")
    try:
        m = _Reader(data, opts).run()
    except Exception as e:                                           # contract: never raise on odd input
        m = empty("asa")
        note(m, "error", "General", f"The ASA file could not be read ({type(e).__name__}: {e}).")
    return m


def contexts(text):
    """Security contexts of a multi-context ASA's system-context config ('context X' blocks), in file order; [] for a
    single-mode config or a context's own config (which read() converts as usual)."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return list(dict.fromkeys(re.findall(r"^context (\S+)", str(text or ""), re.M)))


HIT = re.compile(r"^\s*access-list (\S+) line (\d+) (?:extended|advanced|standard|webtype|ethertype) (.*)$", re.M)


def parse_hitcounts(text, aces=None):
    """'show access-list' output -> {(acl, line): hits}. The first line with an (acl, line) is the ACE as configured;
    the indented lines after it (same acl and line) are its object-group expansions. ASA prints the parent's hitcnt
    as the sum of its expanded lines, so the parent count is used; max(parent, sum of children) guards outputs whose
    parent shows 0 or no count (counts never go negative, so max is right for 'never hit' either way). aces: a dict
    to fill with (acl, line) -> the parent line's ACE text (compare with ace_key before trusting the count)."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    first, kids = {}, {}
    for mm in HIT.finditer(str(text or "")):
        k = (mm[1], int(mm[2]))
        h = re.search(r"\(hitcnt=(\d+)\)", mm[3])
        h = int(h[1]) if h else None
        if k not in first:
            first[k] = h
            if aces is not None:
                aces[k] = mm[3]
        elif h is not None:
            kids[k] = kids.get(k, 0) + h
    out = {k: max(h or 0, kids.get(k, 0)) for k, h in first.items() if h is not None or k in kids}
    return out


def ace_key(text):
    """An ACE's match part for comparing a pasted 'show access-list' line with the rule read from the config: the
    tokens before log/inactive/time-range options, any4 as any, counters and hashes dropped."""
    t = re.sub(r"\(hitcnt=\d+\)|\(inactive\)|\b0x[0-9a-fA-F]+\b", " ", str(text or "")).split()
    out = []
    for x in t:
        if x in ("log", "inactive", "time-range", "rule-id", "event-log"):
            break
        out.append("any" if x == "any4" else x)
    return tuple(out)


def connected_routes(m):
    """Connected networks of a model's enabled, addressed interfaces (what the reader routes rule destinations by,
    besides static and added routes): [{dst, gateway: "", interface, source: "connected"}]."""
    out = []
    for i in m.get("interfaces") or []:
        try:
            if i.get("ip") and i.get("enabled", True):
                out.append({"dst": str(ipaddress.IPv4Interface(i["ip"]).network), "gateway": "",
                            "interface": i["name"], "source": "connected"})
        except ValueError:
            pass
    return out


# =====================================================================================================================
# write
# =====================================================================================================================
RESERVED = {"any", "any4", "any6", "host", "interface", "object", "object-group", "ip", "tcp", "udp", "icmp", "icmp6",
            "range", "eq", "log", "inactive", "source", "destination", "static", "dynamic", "subnet", "fqdn", "service",
            "description", "pat-pool", "after-auto"}
NAMECHARS = r"[^A-Za-z0-9_.\-]"
ICMP_CODE0 = {"icmp": {0, 8, 13, 14, 15, 16, 17, 18}, "icmp6": {128, 129}}   # types whose only code is 0
OPTIONS = {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"}   # what write() honours (migrate.live)
# ledger: the most serious row per object wins (last); MARKED: the F12 line a row's status gets above the object
SEV = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "ignored", "skipped")
MARKED = {"changed": "Warning", "partial": "Warning", "disabled": "Error", "manual": "Error", "unsupported": "Error"}
OBJ_KINDS = ("address", "addr_group", "service", "svc_group")
VENDOR = {"fortigate": "FortiGate", "sophos": "Sophos Firewall", "asa": "Cisco ASA"}
# F12 section files in paste order -> the self.out lists they hold. Objects before the groups that hold them, ACLs before
# their access-groups; NAT, routes and VPN last (they use objects and nameifs; VPN also its own crypto ACLs).
PARTS = (("01-interfaces", ("if",)), ("02-objects", ("obj", "svc")), ("03-object-groups", ("grp", "sgrp")),
         ("04-access-lists", ("acl",)), ("05-access-groups", ("same", "ag")), ("06-nat", ("nat",)),
         ("07-routes", ("route",)), ("08-vpn", ("vpn",)))
DH_OK = ("14", "15", "16", "19", "20", "21")     # DH groups current ASA releases take (1, 2, 5 and 24 were removed)


def _vpn_prop(x, phase, ike):
    """A model proposal -> ASA words, or None when current ASA software cannot take it. Phase 1: (encryption,
    integrity, prf); phase 2: (encryption, integrity) as an IKEv1 transform set or an IKEv2 ipsec-proposal names them.
    Only AES (CBC; GCM with IKEv2) with SHA is written: current ASA releases refuse DES, 3DES and MD5, and IKEv1 there
    takes SHA-1 only. fortigate_ir._prop reads the FortiGate, ASA and Sophos spellings."""
    p = fortigate_ir._prop(x, phase)
    if not p:
        return None
    enc, _, h = p.partition("-")
    e = {"aes128": "aes", "aes192": "aes-192", "aes256": "aes-256", "aes128gcm": "aes-gcm",
         "aes256gcm": "aes-gcm-256"}.get(enc)
    h = {"sha1": "sha", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512"}.get(h.replace("prf", ""), "")
    gcm = bool(e) and "gcm" in e
    if not e or ike == 1 and (gcm or h != "sha") or not gcm and not h or gcm and phase == 1 and not h:
        return None
    if ike == 1:
        return (e, "sha", "") if phase == 1 else ("esp-" + e, "esp-sha-hmac")
    if phase == 1:
        return e, "null" if gcm else h, h
    return e, "null" if gcm else "sha-1" if h == "sha" else h.replace("sha", "sha-")


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts = m, opts or {}
        self.notes, self.taken, self.taken_misc, self.renamed, self.rn = [], set(RESERVED), set(), [], {}
        self.L, self.rows = {"ledger": []}, {}         # F1: rows per (kind, key); run() keeps the most serious
        self.out = {k: [] for k in ("if", "obj", "grp", "svc", "sgrp", "acl", "ag", "nat", "route", "same", "vpn")}
        self.a_idx, self.s_idx = index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.aref, self.sref, self.body, self.gen = {}, {}, {}, {}
        self.objnat_used, self.said, self.partial = set(), set(), set()   # partial: groups that lost members
        self.skip, self.keep = set(self.opts.get("skip_sections") or ()), bool(self.opts.get("keep_names"))
        self.exists = {(k, str(key_of(k, o))) for lst, k in model.LISTS.items() for o in m.get(lst) or []
                       if o.get("exists")}
        self.trusted = set()      # names used but not written (unticked objects, compare delta): they must exist
        self.keyed, self.tunnels = [], {}              # VPN: tunnels whose typed key is written; tunnel -> nameif
        self.vpn_sel = []                              # (tunnel, nameif, [(local, remote)]) written
        self.ranges = {}                               # model schedule -> written time-range
        self.stats = {"interfaces": 0, "objects": 0, "object_groups": 0, "aces": 0, "nat": 0, "routes": 0, "vpns": 0,
                      "rules_left_out": 0, "rules_disabled": 0}

    def n(self, level, area, msg):
        self.notes.append({"level": level, "area": area, "msg": msg})

    def once(self, key, level, area, msg):
        if key not in self.said:
            self.said.add(key)
            self.n(level, area, msg)

    def add(self, lk, status, reason="", action="", target=""):
        """A ledger row for source object lk = (kind, key) (F1)."""
        row = model.ledger(self.L, lk[0], lk[1], status, reason, action, target)
        self.rows.setdefault((lk[0], row["name"]), []).append(row)

    def say(self, level, area, msg, lk=None, status="", action="", target="", sec=None):
        """A note; with lk and status also that object's ledger row (reason = the note, so Review shows it once); with
        sec also the place of its '! Error:' line in that section (where the object would have been)."""
        self.n(level, area, msg)
        if lk and status:
            self.add(lk, status, msg, action, target)
            if sec:
                self.out[sec].append(("@", lk))

    def marks(self, lk, seen):
        """'! Error:' / '! Warning:' lines for one object's rows, once per file (F12). 'disabled in the source' is a
        warning. No row ever holds a key."""
        lk = (lk[0], str(lk[1]))
        if lk in seen:
            return []
        seen.add(lk)
        out = []
        for r in self.rows.get(lk, []):
            lvl = "Warning" if r["reason"] == "disabled in the source" else MARKED.get(r["status"])
            if lvl:
                t = _txt(r["reason"] or r["status"], 400)
                named = re.search(rf"(?<![\w.]){re.escape(lk[1])}(?![\w.])", t)
                out.append(f"! {lvl}: " + (t if named else f"{lk[0]} {_txt(lk[1], 100)}: {t}"))
        return list(dict.fromkeys(out))

    def name(self, src, lk=None):
        """ASA name for an emitted object (F3): names.fit, with the stricter characters this writer always used ('?'
        opens CLI help) and 'obj_' before an IP-like name (it would read as an address). With lk (a source object) a
        change gets a 'changed' row and goes into renames."""
        src = str(src)
        ip_like = bool(re.fullmatch(r"[\d./]+", src))
        x, why = names.fit("asa", lk[0] if lk else "default", re.sub(NAMECHARS, "_", "obj_" + src if ip_like else src),
                           self.taken)
        if x != src:
            self.renamed.append(f"{src} -> {x}")
            if lk:
                whys = (["it reads as an address"] if ip_like else []) + \
                       (["forbidden characters"] if re.search(NAMECHARS, src) else []) + ([why.split(": ", 1)[1]] if why else [])
                self.rn.setdefault(lk[0], {})[src] = x
                self.add(lk, "changed", f"renamed {src} to {x}: {', '.join(dict.fromkeys(whys))}", target=x)
        return x

    def misc(self, base):
        """A generated name for an ACL, crypto map, transform set or proposal (their own namespaces on the ASA)."""
        return names.fit("asa", "default", re.sub(NAMECHARS, "_", base), self.taken_misc)[0]

    def omit(self, lk, asa=None):
        """Why a source object that could be written is left out on purpose (options, compare delta), else ''."""
        if lk in self.exists:
            return "already on the target (compare delta): not written again"
        if lk[0] == "interface" and "interfaces" in self.skip:
            return "not selected (interfaces unticked): the port must already be set up on the ASA as mapped"
        if lk[0] in OBJ_KINDS and "objects" in self.skip:
            if asa != lk[1]:
                self.once("skipobj", "warn", "Objects", "Objects are unticked, but some get a new name on the ASA, so "
                                                        "the target cannot have them yet: they are written anyway.")
                return ""
            return "not selected (objects unticked): it must exist on the ASA with this name"
        return ""

    def put(self, sec, lk, asa, lines, stat="objects"):
        """Write one object or group, or leave a source object out on purpose (its name is then trusted to exist)."""
        why = lk and self.omit(lk, asa)
        if why:
            self.trusted.add(asa)
            self.add(lk, "skipped", why, target=asa)
            return
        if lk:
            self.out[sec].append(("@", lk))
            self.add(lk, "converted", target=asa)
        self.out[sec] += lines
        self.stats[stat] += 1

    # ---- interfaces ---------------------------------------------------------------------------------------------
    def setup_ifs(self):
        src = {i["name"]: i for i in self.m["interfaces"]}
        self.zones = {z["name"]: list(z["interfaces"]) for z in self.m["zones"]}
        for z in self.m["zones"]:
            if z.get("intrazone") == "allow" and len(z["interfaces"]) > 1:
                self.n("warn", "Rules", f"Zone {z['name']} lets its interfaces ({', '.join(z['interfaces'])}) talk "
                                        "without a rule; ASA ACLs cannot say 'to these interfaces', so no rule was "
                                        "made. Add ACEs for that traffic by hand.")
            self.add(("zone", z["name"]), "changed", f"the ASA has no zones: rules of zone {z['name']} were written "
                     f"into the ACLs of its interfaces ({', '.join(z['interfaces']) or 'none'})")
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
            lk = ("interface", s)
            port = str(row.get("port") or "")
            if port and not re.fullmatch(r"[A-Za-z][A-Za-z0-9/._:-]{0,63}", port):    # a line break would add a command
                self.say("error", "Interfaces", f"{s}: port name {port!r} is not an ASA interface name; no interface "
                                                "was configured for it.", lk, "manual", "Fix the port in the map.")
                port = ""
            if port and port in byport:
                first, i0 = byport[port], src[byport[port]]
                self.map[s] = dict(self.map[first])
                lv = self.lvl(row.get("level"), i, s)
                diff = [w for w, a, b in (("security level", lv, self.map[first]["level"]),
                                          ("zone", i.get("zone") or "", i0.get("zone") or ""),
                                          ("role", i.get("role") or "", i0.get("role") or "")) if a != b]
                lost = f"; its address {i['ip']} is not written" if i.get("ip") and i["ip"] != i0.get("ip") else ""
                self.say("error" if diff else "warn", "Interfaces", f"{s} and {first} both map to {port}: merged as "
                         f"{self.map[s]['nameif']} (level {self.map[first]['level']}); the rules of {s} are written into "
                         f"its ACL{lost}" + (f". They differ in {', '.join(diff)}: the merged interface takes {first}'s"
                                             if diff else "") + ".", lk, "partial" if diff or lost else "changed",
                         "Map it to its own port unless the merge is intended.", target=port)
                continue
            nif = re.sub(r"[^A-Za-z0-9_.\-]", "_", row.get("nameif") or s)[:48]
            base, k = nif, 2
            while nif.lower() in bynif:
                nif = f"{base[:45]}_{k}"
                k += 1
            if nif != base:
                self.say("warn", "Interfaces", f"nameif {base} is used twice; {s} became {nif}.", lk, "changed",
                         target=nif)
            bynif[nif.lower()] = s
            if row.get("nameif") and base != str(row["nameif"])[:48]:
                self.say("warn", "Interfaces", f"nameif '{row['nameif']}' of {s} holds characters an ASA nameif cannot "
                                               f"take; written as {nif}.", lk, "changed", target=nif)
            self.map[s] = {"nameif": nif, "level": self.lvl(row.get("level"), i, s), "port": port}
            if port:
                byport[port] = s
                self.emit_if(i, self.map[s], lk)
            else:
                self.add(lk, "changed", f"no interface map: used as nameif {nif}; no interface was configured",
                         target=nif)
        self.nif_level = {v["nameif"]: v["level"] for v in self.map.values()}

    def lvl(self, v, i, s):
        """Security level from the map (else the source level, else by role); 0-100, with a note when changed."""
        d = i.get("level") if i.get("level") is not None else {"wan": 0, "lan": 100}.get(i.get("role"), 50)
        if v is None or v == "":
            return max(0, min(100, int(d)))
        try:
            n = int(v)
        except (TypeError, ValueError):
            self.once(f"lvl-{s}", "warn", "Interfaces", f"{s}: security level '{v}' is not a number; {d} was written.")
            return max(0, min(100, int(d)))
        if not 0 <= n <= 100:
            self.once(f"lvl-{s}", "warn", "Interfaces", f"{s}: security level {n} is outside 0-100; "
                                                       f"{max(0, min(100, n))} was written.")
        return max(0, min(100, n))

    def emit_if(self, i, row, lk):
        port, nif, L = row["port"], row["nameif"], [f"interface {row['port']}"]
        why = self.omit(lk)
        if why:
            self.add(lk, "skipped", f"{why} ({port}: nameif {nif}, security-level {row['level']})", target=port)
            return
        self.out["if"].append(("@", lk))
        if "." in port:
            sub = port.rsplit(".", 1)[1]
            vid = i.get("vlan") or (int(sub) if sub.isdigit() else None)
            if not vid:
                self.say("error", "Interfaces", f"{port} is a subinterface but {i['name']} has no VLAN id; set 'vlan' "
                                                "by hand.", lk, "partial")
            else:
                L.append(f" vlan {vid}")
            self.once("parent", "info", "Interfaces", "Subinterfaces need their parent port up ('no shutdown'); parent "
                                                      "ports that are not in the interface map were not touched.")
        elif i.get("kind") == "vlan" and i.get("vlan"):
            self.say("warn", "Interfaces", f"{i['name']} is VLAN {i['vlan']} but maps to {port}, which is not a "
                                           "subinterface: the traffic will be untagged.", lk, "changed")
        if port.lower().startswith("port-channel"):
            self.n("info", "Interfaces", f"{port}: add its member ports with 'channel-group' by hand.")
        if _txt(i.get("description"), 200):
            L.append(" description " + _txt(i["description"], 200))
        L += [f" nameif {nif}", f" security-level {row['level']}"]
        if i["mode"] == "dhcp":
            L.append(" ip address dhcp setroute")
        elif i["mode"] == "pppoe":
            self.say("warn", "Interfaces", f"{i['name']} uses PPPoE: configure 'vpdn group' and 'ip address pppoe' on "
                                           f"{port} by hand.", lk, "partial")
        elif i["ip"]:
            try:
                ip = ipaddress.IPv4Interface(i["ip"])
                L.append(f" ip address {ip.ip} {ip.netmask}")
            except ValueError:
                self.say("warn", "Interfaces", f"{i['name']}: address {i['ip']} is not IPv4; left out.", lk, "partial")
        # F11 iface_disabled: written shut down until the cut-over; never the management port (no lock-out)
        down = self.opts.get("iface_disabled") and i.get("enabled", True) and \
            not any(re.match(r"mgmt|management", x, re.I) for x in (port, nif))
        L.append(" no shutdown" if i.get("enabled", True) and not down else " shutdown")
        if down:
            self.add(lk, "changed", f"{port} is written shut down (option 'import interfaces switched off'): enter "
                                    "'no shutdown' on it at the cut-over", target=f"{port} ({nif})")
        else:
            self.add(lk, "converted", target=f"{port} ({nif})")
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

    def nifs(self, names, vpn=False):
        """Mapped nameifs of source interfaces/zones; vpn: a written IPsec tunnel counts as its crypto map's interface
        (rule destinations only: NAT into a tunnel is not the same as NAT out of that interface)."""
        ifs, miss = self.expand(names)
        return list(dict.fromkeys([self.map[x]["nameif"] for x in ifs] + [self.tunnels[x] for x in miss
                                                                           if vpn and x in self.tunnels]))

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
            lk = ("address", name)
            body = self.addr_body(a, lk)
            if body is None:
                return None
            asa = self.name(name, lk)
            self.obj(asa, body, a.get("comment", ""), lk)
            self.aref[name] = ("object", asa)
            return self.aref[name]
        lk = ("addr_group", name)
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
            self.say("warn", "Objects", f"Address group {name}: member(s) {', '.join(bad)} cannot be written; left out "
                                        "of the group.", lk, "partial")
        mem = list(dict.fromkeys(mem))
        if not mem:
            self.say("warn", "Objects", f"Address group {name} has no member the ASA can hold; rules that use it are "
                                        "written inactive.", lk, "unsupported", sec="grp")
            return None
        asa = self.name(name, lk)
        g = self.agroups[name]
        self.put("grp", lk, asa, [f"object-group network {asa}"] +
                 ([" description " + _txt(g["comment"], 200)] if _txt(g.get("comment"), 200) else []) + mem,
                 "object_groups")
        self.aref[name] = ("object-group", asa)
        return self.aref[name]

    def addr_body(self, a, lk=None):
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
        self.say("warn", "Objects", f"Address {a['name']} ({t} {v}) has no ASA equivalent (IPv4 host/subnet/range/FQDN "
                                    "only); left out, and rules that need it are written inactive.", lk, "unsupported",
                 sec="obj")
        return None

    def obj(self, asa, body, comment="", lk=None):
        self.body[asa] = body
        self.put("obj", lk, asa, [f"object network {asa}", f" {body}"] +
                 ([" description " + _txt(comment, 200)] if _txt(comment, 200) else []))

    def lit(self, v):
        """A literal IP / CIDR / range (NAT, pool or VPN network) -> written object name, or None."""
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
    def svc_lines(self, s, lk=None):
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
                self.say("warn", "Services", f"Service {s['name']} ({p} type {t} code {c}) was written as the whole "
                                             f"ICMP type {t}: every code of that type matches. Add the code by hand if "
                                             "needed.", lk, "partial")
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
            lk = ("svc_group", name)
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
                self.say("warn", "Services", f"Service group {name}: member(s) {', '.join(bad)} cannot be written; "
                                             "left out of the group.", lk, "partial")
            mem = list(dict.fromkeys(mem))
            if not mem:
                self.say("warn", "Services", f"Service group {name} has no member the ASA can hold; rules that use it "
                                             "are written inactive.", lk, "unsupported", sec="sgrp")
                return None
            asa = self.name(name, lk)
            self.put("sgrp", lk, asa, [f"object-group service {asa}"] + mem, "object_groups")
            self.sref[name] = ("object-group", asa)
            return self.sref[name]
        lk = ("service", name)
        lines = self.svc_lines(s, lk)
        if not lines:
            self.say("warn", "Services", f"Service {name} ({s['proto']}) has no ASA equivalent; left out, and rules "
                                         "that need it are written inactive.", lk, "unsupported", sec="svc")
            return None
        asa = self.name(name, lk)
        if len(lines) == 1 and s["proto"] != "tcp-udp":            # 'tcp-udp' exists only in object-group service
            self.put("svc", lk, asa, [f"object service {asa}", f" service {lines[0]}"] +
                     ([" description " + _txt(s["comment"], 200)] if _txt(s.get("comment"), 200) else []))
            self.sref[name] = ("object", asa)
        else:                                                       # several ports/protocols: an object-group
            self.put("sgrp", lk, asa, [f"object-group service {asa}"] + [f" service-object {x}" for x in lines],
                     "object_groups")
            self.sref[name] = ("object-group", asa)
        return self.sref[name]

    def combo(self, kind, refs):
        """Several names in one rule field -> one generated object-group."""
        key = (kind, tuple(refs))
        if key not in self.gen:
            asa = self.name(f"ark_{'net' if kind == 'network' else 'svc'}_{len(self.gen) + 1}")
            sub = "network-object" if kind == "network" else "service-object"
            self.put("grp" if kind == "network" else "sgrp", None, asa, [f"object-group {kind} {asa}"] + [
                f" {sub} object {r[1]}" if r[0] == "object" else f" group-object {r[1]}" for r in refs],
                "object_groups")
            self.gen[key] = asa
        return f"object-group {self.gen[key]}"

    def field(self, kind, names):
        """Rule address/service list -> (ACE tokens, names that cannot be written). Those are left out of the field;
        with none left it is any (F5: the caller then writes the rule inactive)."""
        anyw = "any4" if kind == "network" else "ip"
        if not names or ANY in names:
            return anyw, []
        refs, bad = [], []
        for x in dict.fromkeys(names):
            r = self.addr_ref(x) if kind == "network" else self.svc_ref(x)
            (refs if r else bad).append(r or x)
        if not refs:
            return anyw, bad
        return (f"{refs[0][0]} {refs[0][1]}" if len(refs) == 1 else self.combo(kind, refs)), bad

    # ---- routing view of the SOURCE model (to report lost destination-interface limits) ----------------------------
    def setup_routes(self):
        tab = []
        for i in self.m["interfaces"]:
            if i["ip"] and i.get("enabled", True):
                try:
                    tab.append((ipaddress.IPv4Interface(i["ip"]).network, i["name"], 0))
                except ValueError:
                    pass
        conn = list(tab)
        for r in self.m["routes"]:
            if not r.get("enabled", True):
                continue
            try:
                ifn = r.get("interface") or next((t[1] for t in conn if ipaddress.IPv4Address(r.get("gateway") or "")
                                                  in t[0]), "")      # no interface: the connected net of the gateway
                if ifn:
                    tab.append((ipaddress.IPv4Network(r["dst"], strict=False), ifn, int(r.get("distance") or 1)))
            except (ValueError, TypeError):
                pass
        self.table = tab
        notes = " ".join(str(n.get("msg") or "") for n in self.m.get("notes") or [])
        self.dyn = bool(re.search(r"Dynamic routing|policy routes|SD-WAN", notes, re.I))   # the table is not all
        self.has_default = any(not net.prefixlen for net, _, _ in tab)

    def can_narrow(self, names):
        """Is the source's static routing table the whole story for these destination interfaces? Not with dynamic or
        policy routing, nor for a WAN-like interface when no default route is written (DHCP/PPPoE/gateway objects add
        one at run time)."""
        if self.dyn:
            return False
        if self.has_default:
            return True
        src = {i["name"]: i for i in self.m["interfaces"]}
        zone = {y: z["name"] for z in self.m["zones"] for y in z["interfaces"]}
        for x in {y for n in names for y in self.zones.get(n, [n])}:
            i = src.get(x) or {}
            if i.get("role") == "wan" or i.get("mode") in ("dhcp", "pppoe") or i.get("level") == 0 or                     re.search(r"wan|outside|internet|isp", f"{x} {zone.get(x, '')} {i.get('zone') or ''}", re.I):
                return False
        return True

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
    def label(self, r):
        """The rule's remark (the ASA has no rule names): '<name>_#<id> <comment>' (F5), with keep_names
        '<name> <comment>'. A name the ASA reader made up ('<acl>-<line>') is not repeated. Max 100 characters, the
        reference first so it is never cut."""
        rid, nm, cm = str(r["id"]), str(r.get("name") or ""), str(r.get("comment") or "")
        if re.sub(r"\W", "", nm) == re.sub(r"\W", "", rid):
            nm = ""
        head = nm if self.keep else (f"{nm}_#{rid}" if nm else f"rule {rid}")
        return _txt(" ".join(x for x in (head, cm) if x), 100) or _txt(f"rule {rid}", 100)

    @staticmethod
    def ark_remark(why, rid):
        """'Ark: <why> [rule <id>]' within the 100-character remark; the reference is never cut."""
        ref, why = f" [rule {_txt(rid, 80)}]", _txt(f"Ark: {why}", 1000)
        return (why if len(why) <= 100 - len(ref) else why[:97 - len(ref)].rstrip() + "...") + ref

    def routed(self, names):
        """IPv4 networks whose best route in the SOURCE routing table leaves by one of the source interfaces `names`
        (zones expanded; a written tunnel also by its remote networks): exactly what a FortiGate/Sophos destination
        interface limit allows. None when it cannot be said (nothing routes there, or the table is too large)."""
        want = {y for x in names for y in self.zones.get(x, [x])}
        if len(self.table) > 2000:
            return None
        best = {}
        for net, ifn, metric in self.table:
            if net not in best or metric < best[net][1]:
                best[net] = (ifn, metric)
        out = []
        for net, (ifn, _) in best.items():
            if ifn not in want:
                continue
            parts = [net]
            for q in best:                                   # longest prefix wins: carve out every more specific route
                if q != net and q.subnet_of(net):
                    parts = [y for p in parts if not p.subnet_of(q)
                             for y in (p.address_exclude(q) if q.subnet_of(p) else [p])]
            out += parts
        for v in self.m.get("vpns") or []:
            if v["name"] in want and v["name"] in self.tunnels:
                for x in v.get("remote") or []:
                    try:
                        out.append(ipaddress.IPv4Network(x, strict=False))
                    except ValueError:
                        return None
        return list(ipaddress.collapse_addresses(out)) or None

    def rules(self):
        acl_of, lost_dst, rejects, sched, prof, swaps, pending = {}, [], [], [], [], [], []
        same, narrowed, at = set(), [], []
        swap = self.swap                                     # filled by nat(): only NAT really written
        asa_src = self.m.get("vendor") == "asa"
        for r in self.m["rules"]:
            rid = r["id"] + (f" ({r['name']})" if r.get("name") and r["name"] != r["id"] else "")
            lk, on = ("rule", str(r["id"])), r.get("enabled", True)

            def skip(level, why, opens=True, status="manual", action="Create it on the ASA by hand if still needed."):
                if opens and r["action"] != "accept" and on:
                    level, why = "error", why + ". This was a deny/reject rule: traffic it blocked may now pass " \
                                                "through later permit rules"
                self.say(level, "Rules", f"Rule {rid}: {why}; left out.", lk, status, action, sec="acl")
                self.stats["rules_left_out"] += 1
            if asa_src and str(r["id"]).startswith("implicit:"):
                nif = self.nifs(r["src_if"])
                self.add(lk, "converted", "kept as the ASA's implicit higher-to-lower permit: no ACL is bound to "
                         f"{', '.join(nif) or r['src_if'][0]}, as on the source", target=", ".join(nif))
                continue
            srcs, miss = self.expand(r["src_if"])
            if not srcs and miss and all(x in self.tunnels for x in miss):
                wide = r["action"] == "accept" and all(r[f] == [ANY] for f in ("src", "dst", "services"))
                skip("warn" if wide or not on else "error", f"it filters traffic arriving from IPsec tunnel "
                     f"{', '.join(miss)}, written as a crypto map on {', '.join(self.tunnels[x] for x in miss)}. The "
                     "ASA passes decrypted VPN traffic without checking interface ACLs (sysopt connection permit-vpn, "
                     "on by default), so the tunnel's networks reach everything" + ("" if wide else ": restrict them "
                     "with a vpn-filter ACL in the tunnel's group-policy"), False,
                     action="Add a vpn-filter to the tunnel's group-policy if the traffic must be limited.")
                continue
            if not srcs:                                     # nothing arrives from an unmapped interface: no ACL for it
                skip("warn", f"source interface(s) {', '.join(r['src_if'])} are not in the interface map", False)
                continue
            if miss:
                self.say("warn", "Rules", f"Rule {rid}: source interface(s) {', '.join(miss)} are not mapped; written "
                                          "for the mapped ones only.", lk, "partial")
            why = []                                         # F5: what makes Ark write the rule inactive
            src, dst0 = r["src"], r["dst"]
            if r.get("src_negate"):
                why.append(f"its negated source ({', '.join(src)}) has no ASA equivalent: written as any")
                src = [ANY]
            if r.get("dst_negate"):
                why.append(f"its negated destination ({', '.join(dst0)}) has no ASA equivalent: written as any")
                dst0 = [ANY]
            if r.get("users"):
                why.append(f"it matches users/groups ({', '.join(r['users'])}); ASA identity firewall is not set up by "
                           "this tool: written without them")
            dst, fwd, sw, gone = [], [], [], []                  # fwd: (real, (proto, real port, public port))
            for x in dst0:
                leaves = flatten(x, self.agroups)                    # VIP groups: swap the VIPs inside them too
                gone += [y for y in leaves if y in self.pubs and y not in swap]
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
            if gone:                                         # the ACE would name a public address no NAT translates
                why.append(f"its destination {', '.join(dict.fromkeys(gone))} is the public address of a NAT that was "
                           "not written (see the NAT notes): the ACE would match nothing until that NAT exists")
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
            src_nifs = list(dict.fromkeys(self.map[x]["nameif"] for x in srcs))
            if ANY in r["dst_if"]:
                dst_nifs = set(self.nif_level)
            else:
                dst_nifs = set(self.nifs(r["dst_if"], vpn=True))
                vpn = [x for x in r["dst_if"] if x in {v["name"] for v in self.m.get("vpns") or []}]
                if not dst_nifs and vpn:
                    why.append(f"its destination is IPsec tunnel {', '.join(vpn)}, which was not written (see the VPN "
                               "notes)")
                elif not dst_nifs:                   # e.g. Sophos LOCAL (to the box) or an unmapped WAN: never widen
                    why.append(f"its destination interface(s) {', '.join(r['dst_if'])} are not in the interface map "
                               "(to-the-box rules must be recreated as device access)")
                elif not asa_src and on and not why and dst == [ANY] and not fwd and self.can_narrow(r["dst_if"]):
                    nets = self.routed(r["dst_if"])          # F5: the destination interface limit as networks
                    if nets and len(nets) <= 256 and nets != [ipaddress.IPv4Network("0.0.0.0/0")]:
                        dst = [str(n) for n in nets]
                        narrowed.append(r["id"])
                        self.add(lk, "changed", f"rule {r['id']}: its destination interface limit "
                                 f"({', '.join(r['dst_if'])}) was written as the networks the source routes there: "
                                 "ASA ACLs filter on the way in")
            sv, bad_s = self.field("service", r["services"])
            sa, bad_a = self.field("network", src)
            da, bad_d = self.field("network", dst) if dst else ("", [])
            for bad, what, lst in ((bad_a, "source", src), (bad_d, "destination", dst),
                                   (bad_s, "service", r["services"])):
                if bad:
                    why.append(f"its {what} {', '.join(bad)} cannot be written (see the object notes)" +
                               (f": the {what} is written as any" if len(bad) == len(dict.fromkeys(lst)) else
                                ": left out of the rule"))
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
                     False, "ignored", "")
                continue
            swaps += sw
            if sw:
                self.add(lk, "changed", "its NAT public destination was replaced by the real address and port (ASA "
                                        "ACLs match untranslated traffic)")
            part = [x for x in r["src"] + dst + r["services"] if x in self.partial]
            if part:
                self.add(lk, "partial", f"it uses {', '.join(part)}, which lost members on the ASA")
                if r["action"] != "accept":
                    self.n("error", "Rules", f"Rule {rid}: this deny uses {', '.join(part)}, which lost members on the "
                                             "ASA, so it blocks less than on the source; traffic it blocked may now pass.")
            act = "permit" if r["action"] == "accept" else "deny"
            if r["action"] == "reject":
                rejects.append(r["id"])
                self.add(lk, "changed", "reject became deny (the ASA drops silently)")
            sc = r.get("schedule") or ""
            timed = sc and sc.lower() not in ("always", "all the time", "any")
            tr = timed and self.time_range(sc)              # a simple weekly window: written as a time-range
            if timed and not tr:
                sched.append(f"{r['id']} ({sc})")
            timed = timed and not tr
            if r.get("profiles"):
                prof.append(r["id"])
                self.add(lk, "partial", "its security profiles (" + ", ".join(map(str, r["profiles"].values())) +
                         ") have no ASA equivalent and were dropped")
            ark = "; ".join(why + ([f"schedule {sc} is not carried over (no time-range)"] if timed else [])) or \
                r.get("disabled_why") or ""
            inactive = not on or bool(ark)
            if why:
                lose = " This was a deny/reject rule: traffic it blocked may now pass through later permit rules." \
                    if r["action"] != "accept" and on else ""
                self.n("error" if lose else "warn" if on else "info", "Rules",
                       f"Rule {rid}: written INACTIVE: {'; '.join(why)}.{lose}")
            if ark:
                self.add(lk, "disabled", ark + ("" if on or r.get("disabled_why") else
                                                " (it was also disabled in the source)"),
                         "Fix what the reason names, then remove 'inactive'.")
                self.stats["rules_disabled"] += 1
            elif not on:
                self.add(lk, "disabled", "disabled in the source")
            tail = [x for x in ("log" if r.get("log") else "", f"time-range {tr}" if tr else "",
                                "inactive" if inactive else "") if x]
            rem, arem = self.label(r), ark and self.ark_remark(ark, r["id"])
            acls, pos = [], []
            for nif in src_nifs:
                acl = acl_of.setdefault(nif, safe_name(f"{nif}_access_in", 241, None, NAMECHARS))
                acls.append(acl)
                self.out["acl"] += [("@", lk), f"access-list {acl} remark {rem}"] + \
                    ([f"access-list {acl} remark {arem}"] if arem else [])
                pos.append((len(self.out["acl"]), acl, len(bodies)))        # where its ACEs start in this ACL
                for b in bodies:
                    self.out["acl"].append(f"access-list {acl} extended " + " ".join([act, b] + tail))
                    self.stats["aces"] += 1
                if act == "permit" and on and not why:   # rules off at the source or switched off by Ark open nothing
                    for d in dst_nifs:
                        if d == nif and ANY not in r["dst_if"]:
                            same.add("intra-interface")
                        elif d != nif and self.nif_level.get(d) == self.nif_level[nif]:
                            same.add("inter-interface")
            at.append((r, act == "deny" and on and not ark, set(src_nifs), pos, dst_nifs))
            if on and not why and ANY not in r["dst_if"] and r["id"] not in narrowed:
                pending.append((r["id"], self.reach(reals), dst_nifs, src_nifs, len(at) - 1))
            if not ark and on:
                self.add(lk, "converted", target=", ".join(acls))
            if r.get("nat") and sw:
                self.n("warn", "NAT", f"Rule {rid}: its source NAT on traffic to a port forward / static NAT (e.g. "
                                      "FortiGate VIP + NAT) was not written. The ASA applies one NAT rule per "
                                      "connection, so the server sees the client's own address and must reply through "
                                      "the ASA; if it cannot, add 'nat (<in>,<out>) source dynamic any interface "
                                      "destination static <public> <real>' by hand.")
            elif r.get("nat"):                               # the NAT's own interface pair already limits it
                self.policy_nat(r, srcs, [ANY] if r["id"] in narrowed else dst, live=not inactive)
        shadow = []                                      # (rule, deny ids it shadows, ACE positions) -> made inactive
        for rid, rch, dst_nifs, src_nifs, k in pending:   # what the ASA would let the ACE reach beyond dst_if
            for s in src_nifs:
                blocked = {d for d in self.nif_level if d == s and "intra-interface" not in same or
                           d != s and self.nif_level[d] == self.nif_level[s] and "inter-interface" not in same}
                if rch is None or rch - dst_nifs - blocked:
                    r, _, nifs, pos, dn = at[k]          # a later deny it would now match and the source did not
                    later = [str(x[0]["id"]) for x in at[k + 1:] if x[1] and x[2] & nifs and x[4] - dn and
                             self.overlaps(r, x[0])]
                    if r["action"] == "accept" and later:
                        shadow.append((r, later, pos))
                        break
                    lost_dst.append(rid)
                    self.add(("rule", str(rid)), "partial", "limited to destination interfaces, which ASA ACLs cannot "
                             "express (they filter on the way in): it also matches that traffic to other interfaces")
                    break
        for r, later, pos in sorted(shadow, key=lambda x: -x[2][0][0] if x[2] else 0):
            why = (f"it would shadow later deny rule(s) {', '.join(later[:5])}: an ASA ACL cannot limit it to "
                   f"destination interface(s) {', '.join(r['dst_if'])}, so active it also matches traffic to the others")
            for start, acl, n in sorted(pos, reverse=True):     # bottom up: insertions keep earlier positions
                for j in range(start, start + n):
                    self.out["acl"][j] += " inactive"
                self.out["acl"].insert(start, f"access-list {acl} remark {self.ark_remark(why, r['id'])}")
            self.add(("rule", str(r["id"])), "disabled", why, "Split it by destination network, then remove 'inactive'.")
            self.stats["rules_disabled"] += 1
            self.n("error", "Rules", f"Rule {r['id']}: written INACTIVE: {why}.")
        unbound = []
        open_nifs = set()                                 # ASA source: interfaces that had no inbound ACL keep none
        if asa_src:
            src_if = {i["name"]: i for i in self.m["interfaces"]}
            open_nifs = {v["nameif"] for s, v in self.map.items() if src_if.get(s, {}).get("acl") is False} - \
                {v["nameif"] for s, v in self.map.items() if src_if.get(s, {}).get("acl")}
        delta = {self.map[s]["nameif"] for s in self.map if ("interface", s) in self.exists}
        for nif, acl in acl_of.items():
            if nif in open_nifs:
                unbound.append(acl)
            elif nif not in delta:
                self.out["ag"].append(f"access-group {acl} in interface {nif}")
        empty_ifs = [nif for nif in self.nif_level if nif not in acl_of and nif not in open_nifs and nif not in delta]
        if "rules" in self.skip:
            empty_ifs = []
            self.n("info", "Rules", "Firewall rules are unticked: no ACL and no access-group was written, so the ACLs "
                                    "already bound on the ASA stay as they are.")
        for nif in empty_ifs:
            acl = safe_name(f"{nif}_access_in", 241, None, NAMECHARS)
            self.out["acl"].append(f"access-list {acl} extended deny ip any any")
            self.out["ag"].append(f"access-group {acl} in interface {nif}")
        self.taken_misc |= {safe_name(f"{nif}_access_in", 241, None, NAMECHARS).lower() for nif in self.nif_level}
        if empty_ifs:
            self.n("info", "Rules", "No rule starts on " + ", ".join(empty_ifs) + ": each got an ACL that denies all, "
                                    "so the ASA's implicit higher-to-lower permit does not open traffic the source "
                                    "firewall blocked.")
        if open_nifs:
            self.n("info", "Rules", f"{', '.join(sorted(open_nifs))} had no inbound ACL on the source ASA: no ACL was "
                                    "bound to them, so the ASA's implicit higher-to-lower permit stays as it was" +
                   (f" (ACL(s) {', '.join(unbound)} hold only review copies of unbound rules and are not bound)"
                    if unbound else "") + ".")
        if delta & set(acl_of):
            self.n("warn", "Rules", "Compare delta: the new entries are appended to ACL(s) " +
                   ", ".join(acl_of[x] for x in sorted(delta & set(acl_of))) + ", which the earlier run bound (no "
                   "access-group was written again). Appended entries go to the end of each ACL: move them with "
                   "'access-list <acl> line <n> ...' where order matters, and remove the old entry of a changed rule "
                   "by hand (see deletions.txt).")
        for x in sorted(same):
            self.out["same"].append(f"same-security-traffic permit {x}")
            self.n("info", "Rules", f"Added 'same-security-traffic permit {x}': some rules allow traffic between "
                                    "interfaces of equal security level (or back out of the same interface).")
        if narrowed:
            self.n("info", "Rules", f"{len(narrowed)} rule(s) with destination any were limited to the networks the "
                                    "source routes to their destination interface (ASA ACLs filter on the way in and "
                                    "cannot name an outgoing interface): " + ", ".join(narrowed[:15]) +
                   (" ..." if len(narrowed) > 15 else ""))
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

    def _nets_of(self, names):
        """IPv4 networks of address names; None = any or unknown (FQDN, geo)."""
        out = []
        for x in names or [ANY]:
            n = None if x == ANY else self.nets(x)
            if n is None:
                return None
            out += n
        return out

    def _svc_of(self, names):
        """[(protocols, port ranges or None)] of services; None = any or unknown."""
        out = []
        for y in (z for x in names or [ANY] for z in flatten(x, self.sgroups)):
            s = self.s_idx.get(y)
            if y == ANY or s is None or s["proto"] in ("any", "group") or s["proto"] == "ip" and s.get("ipproto") is None:
                return None
            ip = {6: "tcp", 17: "udp", 1: "icmp"}.get(s.get("ipproto"), f"ip{s.get('ipproto')}")
            p = {"tcp", "udp"} if s["proto"] == "tcp-udp" else {ip} if s["proto"] == "ip" else {s["proto"]}
            out.append((p, (s.get("dst") or [[1, 65535]]) if s["proto"] in PORTED else None))
        return out

    def overlaps(self, a, b):
        """Can rules a and b match one packet? False only when their sources, destinations or services are disjoint."""
        for f in ("src", "dst"):
            x, y = self._nets_of(a[f]), self._nets_of(b[f])
            if x is not None and y is not None and not any(p.overlaps(q) for p in x for q in y):
                return False
        x, y = self._svc_of(a["services"]), self._svc_of(b["services"])
        return x is None or y is None or any(
            pa & pb and (ra is None or rb is None or any(int(l1) <= int(h2) and int(l2) <= int(h1) for l1, h1 in ra
                                                         for l2, h2 in rb)) for pa, ra in x for pb, rb in y)

    def time_range(self, name):
        """A model schedule that is a simple weekly window -> the name of its ASA time-range (written once), else ''."""
        sd = (self.m.get("schedules") or {}).get(name)
        ok = isinstance(sd, dict) and sd.get("kind") == "recurring" and sd.get("days")
        if not ok or not all(re.fullmatch(r"\d\d:\d\d", str(sd.get(k) or "")) for k in ("start", "stop")):
            return ""
        if name not in self.ranges:
            days = [d for d in DAYS if d in sd["days"]]
            word = {tuple(DAYS): "daily", DAYS[:5]: "weekdays", DAYS[5:]: "weekend"}.get(tuple(days))
            word = word or " ".join(d.capitalize() for d in days)
            t = self.ranges[name] = self.misc(name)
            self.out["obj"] += [f"time-range {t}", f" periodic {word} {sd['start']} to {sd['stop']}"]
            self.add(("schedule", name), "converted" if t == name else "changed", "" if t == name else f"renamed to {t}",
                     target=t)
        return self.ranges[name]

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
            lk, before = ("nat", str(tag)), self.stats["nat"]
            self.out["nat"].append(("@", lk))

            def skip(level, why, status="manual"):
                self.say(level, "NAT", f"{tag} ({n['kind']}): {why}; left out.", lk, status,
                         "Create it on the ASA by hand if it is still needed.")
            if not n.get("enabled", True):
                self.say("info", "NAT", f"{tag} ({n['kind']}): disabled on the source; left out.", lk, "skipped")
                continue
            if lk in self.exists:
                self.add(lk, "skipped", "already on the target (compare delta): not written again")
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
                    self.add(lk, "changed", "identity NAT is checked before source NAT on the ASA; on the source it "
                                            f"came after {prev.get('name') or 'a source NAT'}")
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
                    self.add(lk, "changed", "written as ASA static NAT, which works both ways: connections the server "
                                            "opens itself also leave with the public address")
            elif kind == "snat":
                self.nat_snat(n, ins, outs, skip)
            else:
                skip("error", f"unknown NAT kind '{kind}'", "unsupported")
            if self.stats["nat"] > before:
                self.add(lk, "converted")
            elif lk not in self.rows:
                self.add(lk, "manual", "not written; see the NAT notes", "Create it on the ASA by hand.")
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
            return skip("error", f"{real} cannot be written (FQDN, geo or IPv6 addresses cannot be translated)",
                        "unsupported")
        if rifs == ["any"]:                                          # e.g. a FortiGate VIP: find the server's side
            rch = self.reach([real])
            if not rch:
                return skip("warn", f"the interface behind {real} could not be derived from routes")
            rifs = sorted(rch)
            self.n("info", "NAT", f"{n.get('name')}: real-side interface derived from routes: {', '.join(rifs)}.")
        pts = self.ports(n)
        if pts is None:
            return skip("error", f"ports {n.get('orig_port')}->{n.get('trans_port')} ({n.get('proto') or '?'}) are not "
                                 "one tcp/udp port (ASA static PAT maps one port per rule)", "unsupported")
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
            return skip("error", "an address cannot be written (FQDN, geo or IPv6 addresses cannot be translated)",
                        "unsupported")
        if mref == "interface" and not pts:
            return skip("warn", "1:1 static NAT to the interface address would take every port of the firewall's "
                                "own address")
        sr, sm = self.size(real), (1 if mapped == "interface" else self.size(mapped))
        if sr and sm and sr != sm:
            return skip("error", f"real {real} ({sr} addresses) and mapped {mapped} ({sm}) differ in size; ASA static "
                                 "NAT maps address for address", "unsupported")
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
                dst = f" destination static {dref} {tdst or dref}" if dref != "any" or tdst else ""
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
        (sa, bs), (da, bd) = self.field("network", r["src"]), self.field("network", dst)
        pool = r.get("pool") or ""
        mref = "interface" if not pool else self.natref(pool)
        if mref is None or bs or bd:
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
            lk, tag = ("route", key_of("route", r)), f"Route to {r.get('dst')}"
            ifn = r.get("interface") or ""
            if r.get("extra"):
                self.add(lk, "skipped", "added in Ark only to find rule interfaces: not written")
                continue
            if not r.get("enabled", True):
                self.say("info", "Routes", f"{tag}: disabled on the source; left out.", lk, "skipped")
                continue
            if lk in self.exists:
                self.add(lk, "skipped", "already on the target (compare delta): not written again")
                continue
            if ifn in self.tunnels:                                  # a route into an IPsec tunnel written as crypto map
                self.add(lk, "skipped", f"route into IPsec tunnel {ifn}: an ASA crypto map needs no tunnel route; "
                                        f"traffic to {r.get('dst')} must leave {self.tunnels[ifn]} (check the default "
                                        "route)")
                continue
            try:
                net = ipaddress.IPv4Network(r["dst"], strict=False)
                gw = ipaddress.IPv4Address(r.get("gateway") or "")
            except ValueError:
                self.say("warn", "Routes", f"{tag}: needs an IPv4 destination and gateway (blackhole/interface-only "
                                           "routes are not converted); left out.", lk, "manual",
                         "Add it on the ASA by hand.", sec="route")
                continue
            if not ifn:                                              # connected network that holds the gateway
                ifn = next((t[1] for t in self.table if t[2] == 0 and gw in t[0]), "")
            if ifn not in self.map:
                self.say("warn", "Routes", f"{tag} via {gw}: interface {ifn or '?'} is not in the interface map; left "
                                           "out.", lk, "manual", "Map the interface, or add the route by hand.",
                         sec="route")
                continue
            dist = max(1, min(255, int(r.get("distance") or 1)))
            line = f"route {self.map[ifn]['nameif']} {net.network_address} {net.netmask} {gw} {dist}"
            self.out["route"].append(line)
            self.add(lk, "converted", target=line)
            self.stats["routes"] += 1

    # ---- site-to-site VPN (crypto map, policy based) --------------------------------------------------------------
    def vpns(self):
        """IPsec tunnels -> IKE policies, crypto ACL, transform sets / IPsec proposals, crypto map entry and tunnel-group
        with the typed pre-shared key (F13; else a random one and a warning). Left out (with a note) whatever an ASA
        would refuse or read differently: dynamic peers, route-based any/any selectors, DES/3DES/MD5, DH 1/2/5/24."""
        keys = self.opts.get("vpn_keys") if isinstance(self.opts.get("vpn_keys"), dict) else {}
        pol, enable, maps, peers, done = {1: {}, 2: {}}, {}, {}, {}, []
        body = []
        for v in self.m.get("vpns") or []:
            lk = ("vpn", str(v["name"]))
            tag = f"IPsec tunnel {v['name']} (peer {v.get('peer') or 'none'})"
            if lk in self.exists:
                self.add(lk, "skipped", "already on the target (compare delta): not written again")
                continue
            why, refused = [], False
            ifn = v.get("interface") or ""
            nif = self.map[ifn]["nameif"] if ifn in self.map else ""
            try:
                peer = str(ipaddress.IPv4Address(str(v.get("peer") or "").strip()))
            except ValueError:
                peer = ""
                why.append("the peer is not a fixed IPv4 address")
            if not nif:
                why.append(f"its interface {ifn or '(none)'} is not mapped")
            ike = v.get("ike")
            if ike not in (1, 2) or not v.get("psk"):
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
                ike = 2
            p1 = list(dict.fromkeys(x for x in (_vpn_prop(y, 1, ike) for y in v.get("p1") or []) if x))
            p2 = list(dict.fromkeys(x for x in (_vpn_prop(y, 2, ike) for y in v.get("p2") or []) if x))
            if not v.get("p1") or not v.get("p2"):
                why.append("its proposals are not set")
            elif not p1 or not p2:
                refused = True
                why.append(f"none of its {'phase 1' if not p1 else 'phase 2'} proposals ("
                           f"{', '.join(v['p1'] if not p1 else v['p2'])}) is one current ASA releases take (AES with "
                           "SHA; IKEv1 only SHA-1; no DES, 3DES or MD5)")
            dh = list(dict.fromkeys(g.group() for g in (re.match(r"\d+", str(x).replace("group", ""))
                                                        for x in v.get("dh") or []) if g))
            groups = [g for g in dh if g in DH_OK]
            if dh and not groups:
                refused = True
                why.append(f"its DH group(s) {', '.join(dh)} are refused by current ASA releases (use 14, 19, 20 or 21)")
            loc, rem = v.get("local") or [], v.get("remote") or []
            raw = v.get("pairs") or [[a, b] for a in loc for b in rem]    # "pairs": the source's own selectors
            try:
                pairs = list(dict.fromkeys((ipaddress.IPv4Network(a, strict=False), ipaddress.IPv4Network(b, strict=False))
                                           for a, b in raw))
            except (ValueError, TypeError):
                pairs = []
                why.append("its protected networks are not plain IPv4 subnets")
            if not raw or any(not a.prefixlen or not b.prefixlen for a, b in pairs):
                why.append("its protected networks are any (a route-based tunnel): an ASA crypto map needs the real "
                           "local and remote networks, else it would encrypt all traffic leaving the interface")
            if why:
                self.say("warn", "VPN", f"{tag} not written: {'; '.join(dict.fromkeys(why))}. Create it on the ASA by "
                                        "hand.", lk, "unsupported" if refused else "manual",
                         "Create it on the ASA by hand.", sec="vpn")
                continue
            if not dh:
                groups = ["14"]
                self.say("warn", "VPN", f"{tag}: the source names no DH group; group 14 was written. Check it against "
                                        "the peer.", lk, "partial")
            elif len(groups) < len(dh):
                self.say("warn", "VPN", f"{tag}: DH group(s) {', '.join(g for g in dh if g not in groups)} left out "
                                        "(refused by current ASA releases).", lk, "changed")
            if len(p1) < len(v["p1"]) or len(p2) < len(v["p2"]):
                self.say("warn", "VPN", f"{tag}: proposals current ASA releases refuse (DES, 3DES, MD5; IKEv1 with SHA-2"
                                        " or GCM) were left out.", lk, "changed")
            t = self.misc(v["name"])
            for e, i_, prf in p1:                                    # IKE policies are global: shared when equal
                for g in (groups if ike == 1 else [" ".join(groups)]):
                    pol[ike].setdefault((e, i_, prf, g), None)
            enable[(ike, nif)] = None
            mp = maps.setdefault(nif, self.misc(f"{nif}_map"))
            seq = 10 * (1 + sum(1 for x in done if x[1] == mp))
            acl = self.misc(f"{t}_cryptomap")
            L = [("@", lk)] + [f"access-list {acl} extended permit ip object {self.lit(str(a))} object {self.lit(str(b))}"
                               for a, b in pairs]
            props = []
            for k, (e, i_) in enumerate(p2[:11], 1):                 # a crypto map entry takes 11 at most
                x = self.misc(f"{t}-{'ts' if ike == 1 else 'prop'}{k}")
                props.append(x)
                L += [f"crypto ipsec ikev1 transform-set {x} {e} {i_}"] if ike == 1 else \
                    [f"crypto ipsec ikev2 ipsec-proposal {x}", f" protocol esp encryption {e}",
                     f" protocol esp integrity {i_}"]
            L += [f"crypto map {mp} {seq} match address {acl}", f"crypto map {mp} {seq} set peer {peer}",
                  f"crypto map {mp} {seq} set ikev{ike} {'transform-set' if ike == 1 else 'ipsec-proposal'} " +
                  " ".join(props)]
            pm = re.search(r"PFS (?:group)?(\d+)", v.get("comment") or "")      # older models: 'PFS group14' in comment
            pfs = re.sub(r"\D", "", str(v["pfs"] or "")) if "pfs" in v else pm[1] if pm else None
            if pfs in DH_OK:
                L.append(f"crypto map {mp} {seq} set pfs group{pfs}")
            elif pfs:
                self.say("warn", "VPN", f"{tag}: PFS group {pfs} is refused by current ASA releases; the crypto map was "
                                        "written without PFS. Set a PFS group both ends take (14, 19, 20 or 21).", lk,
                         "partial", "Set the same PFS group on both ends.")
            life = v.get("life2")
            if isinstance(life, int) and 120 <= life <= 2147483647:
                L.append(f"crypto map {mp} {seq} set security-association lifetime seconds {life}")
            body += L
            key = keys.get(v["name"])
            if key is not None and not (isinstance(key, str) and re.fullmatch(r"[!-~]{1,128}", key) and "?" not in key):
                self.n("warn", "VPN", f"{tag}: the typed key holds a space, '?', a control or non-ASCII character, or is "
                                      "longer than 128 characters, which a pasted ASA script cannot carry, so it was not "
                                      "written. Enter it on the ASA by hand.")
                key = None
            p = peers.setdefault(peer, {"ike": set(), "key": None, "by": ""})
            p["ike"].add(ike)
            if key and p["key"] is None:
                p["key"], p["by"] = key, v["name"]
            elif key and key != p["key"]:
                self.n("warn", "VPN", f"{tag}: the ASA holds one pre-shared key per peer; the key typed for "
                                      f"{p['by']} was written, not this one.")
                key = None
            done.append((v, mp, seq, peer, key, lk, t))
            self.tunnels[v["name"]] = nif
            self.vpn_sel.append((v["name"], nif, pairs))
            self.stats["vpns"] += 1
        if not done:
            return
        out, prio = self.out["vpn"], 1000                            # 1000+: the ASA's own policies keep their numbers
        for (ver, e, i_, prf, g) in [(1,) + x for x in pol[1]] + [(2,) + x for x in pol[2]]:
            out += [f"crypto ikev{ver} policy {prio}"] + ([" authentication pre-share"] if ver == 1 else []) + \
                [f" encryption {e}", f" {'hash' if ver == 1 else 'integrity'} {i_}", f" group {g}"] + \
                ([f" prf {prf}"] if ver == 2 else [])
            prio += 10
        out += body + [f"crypto map {mp} interface {nif}" for nif, mp in maps.items()] + \
            [f"crypto ikev{ver} enable {nif}" for ver, nif in enable]
        for peer, p in peers.items():
            k = p["key"] or secrets.token_urlsafe(24)
            out += [f"tunnel-group {peer} type ipsec-l2l", f"tunnel-group {peer} ipsec-attributes"]
            out += [f" ikev1 pre-shared-key {k}"] if 1 in p["ike"] else []
            out += [f" ikev2 remote-authentication pre-shared-key {k}",
                    f" ikev2 local-authentication pre-shared-key {k}"] if 2 in p["ike"] else []
        for v, mp, seq, peer, key, lk, t in done:
            target = f"crypto map {mp} {seq}, tunnel-group {peer}"
            if key or peers[peer]["key"]:
                if key:
                    self.keyed.append(v["name"])
                self.add(lk, "converted", "" if key else f"uses the key typed for {peers[peer]['by']} (one key per peer)",
                         target=target)
            else:
                self.say("warn", "VPN", f"IPsec tunnel {t} written with a RANDOM pre-shared key: set the real one "
                                        f"(tunnel-group {peer} ipsec-attributes) and check proposals, PFS and lifetimes "
                                        "against the peer.", lk, "partial", "Enter the real key on the ASA.", target)
        self.n("warn", "VPN", f"{len(done)} site-to-site tunnel(s) were written as crypto map entries ({', '.join(maps.values())}"
                              "). Before loading: if the ASA already has a crypto map on that interface, 'crypto map ... "
                              "interface' replaces it (merge the entries instead); Ark's IKE policies use priorities "
                              "1000 and up. The ASA lets decrypted traffic bypass the interface ACLs (sysopt connection "
                              "permit-vpn, on by default). Where a source NAT/PAT also covers tunnel traffic, an "
                              "identity NAT for each selector was written first in 06-nat.")

    def vpn_nat(self):
        """Identity NAT for each written crypto selector whose traffic a written source NAT/PAT out of the same interface
        would translate first (it would then miss the crypto ACL and leave in clear text). Section 1 (manual NAT, before
        object and after-auto NAT); skipped where the source model already has an identity NAT covering the pair."""
        dyn = [mm for x in self.out["nat"] if isinstance(x, str) for mm in
               [re.search(r"nat \(([^,]+),([^)]+)\) (?:after-auto )?(?:source )?dynamic ", x)] if mm]
        have = [(self.nets(n["orig_src"]), self.nets(n["orig_dst"])) for n in self.m["nat"]
                if n["kind"] == "identity" and n.get("enabled", True)]
        inside = lambda net, nets: nets is not None and any(net.subnet_of(x) for x in nets)
        lines, names = [], []
        for name, nif, pairs in self.vpn_sel:
            if not any(mm[2] in (nif, "any") for mm in dyn):
                continue
            for a, b in pairs:
                if any(inside(a, s) and inside(b, d) for s, d in have):
                    continue
                ins = sorted(x for x in (self.reach([str(a)]) or set()) if x != nif) or ["any"]
                for i in ins:
                    lines.append(f"nat ({i},{nif}) source static {self.lit(str(a))} {self.lit(str(a))} destination "
                                 f"static {self.lit(str(b))} {self.lit(str(b))} no-proxy-arp" +
                                 ("" if i == "any" else " route-lookup"))
            names.append(name)
        if lines:
            lines = list(dict.fromkeys(lines))
            self.out["nat"][0:0] = ["! Ark: identity NAT so VPN traffic is not translated by the source NAT below "
                                    f"(tunnel {', '.join(names)})"] + lines
            self.stats["nat"] += len(lines)
            self.n("info", "VPN", f"Identity NAT written for {len(lines)} crypto selector(s) of {', '.join(names)}: the "
                                  "source NAT/PAT on the same interface would otherwise translate tunnel traffic before "
                                  "the crypto ACL sees it.")

    # ---- assemble --------------------------------------------------------------------------------------------------
    def carry(self):
        """Objects nothing written uses, written all the same when the engineer keeps unreferenced objects
        (discard_unref off; also the compare delta) or moved them to carried (force_keep)."""
        fk = {tuple(x) for x in self.opts.get("force_keep") or []}
        every = self.opts.get("discard_unref") is False
        for kind, lst, f in (("address", "addresses", self.addr_ref), ("addr_group", "addr_groups", self.addr_ref),
                             ("service", "services", self.svc_ref), ("svc_group", "svc_groups", self.svc_ref)):
            for o in self.m[lst]:
                if every or (kind, o["name"]) in fk:
                    f(o["name"])

    def fill(self):
        """A row for every source object no step reported on (F1: nothing is dropped silently)."""
        for lst, kind in model.LISTS.items():
            for o in self.m.get(lst) or []:
                lk = (kind, str(key_of(kind, o)))
                if lk in self.rows:
                    continue
                act = ""
                if lk in self.exists:
                    st, why = "skipped", "already on the target (compare delta): not written again"
                elif kind == "interface" and o["name"] in self.tunnels:
                    st, why = "changed", f"tunnel interface of IPsec tunnel {o['name']}: written as a crypto map entry " \
                                         f"on {self.tunnels[o['name']]} (the ASA needs no tunnel interface)"
                elif kind == "interface":
                    st, why = "skipped", "left out in the port map"
                elif kind in OBJ_KINDS:
                    st, why = "skipped", "not used by any written rule or NAT (the ASA script carries only what they use)"
                else:
                    st, why, act = "manual", "not in the output; see the notes", "Create it on the ASA if needed."
                self.add(lk, st, why, act)

    def run(self):
        m = self.m
        self.setup_ifs()
        self.setup_routes()
        self.nat()                                                   # first: rules() swaps only NAT really written
        self.vpns()                                                  # before rules() (tunnel destinations), routes()
        self.rules()
        self.vpn_nat()                                               # after rules(): their source NAT is known
        self.routes()
        self.carry()
        self.fill()
        if m.get("users"):
            self.n("info", "Users", f"{len(m['users'])} user(s) not written: passwords cannot be migrated.")
        odd = [str(x.get(k) or "") for lst in ("interfaces", "addresses", "addr_groups", "services", "svc_groups", "rules")
               for x in m.get(lst) or [] for k in ("comment", "description") if re.search(r"[^\x00-\x7f]", str(x.get(k) or ""))]
        if odd:
            self.n("warn", "Objects", f"{len(odd)} comment(s)/description(s) hold characters outside ASCII (e.g. Arabic): "
                                      "those characters were left out of the ASA remarks and descriptions (accents "
                                      "dropped), because a console or SSH paste of them is unreliable.")
        if self.renamed:
            self.n("info", "Objects", f"{len(self.renamed)} name(s) changed to fit ASA rules (64 characters: letters, "
                                      "digits, _ - .): " + ", ".join(self.renamed[:20]) +
                   (" ..." if len(self.renamed) > 20 else ""))
        unused = len([1 for g in ("addresses", "addr_groups", "services", "svc_groups") for x in m[g]
                      if x["name"] not in self.aref and x["name"] not in self.sref])
        if unused:
            self.n("info", "Objects", f"{unused} object(s) not used by any rule or NAT were not written.")
        host = re.sub(r"[^A-Za-z0-9_.-]", "_", m.get("hostname") or m.get("vendor") or "source")   # unnamed: the vendor
        files = self.files(host)
        led = []
        for rs in self.rows.values():                                # the most serious row per object
            r = max(rs, key=lambda x: SEV.index(x["status"]))
            led.append(dict(r, target=r["target"] or next((x["target"] for x in rs if x["target"]), "")))
        return {"files": files, "notes": self.notes, "stats": self.stats, "ledger": led, "renames": self.rn,
                "vpn_keys": list(self.keyed)}

    def header(self, err, warn):
        s, o = self.m, self.opts
        src = " ".join(str(x) for x in (s.get("hostname"), VENDOR.get(s.get("vendor"), s.get("vendor")), s.get("version"))
                       if x)
        val = lambda v: ("/".join(map(str, v)) or "none") if isinstance(v, list) else {True: "on", False: "off"}.get(v, v)
        opt = [f"{k}={val(o[k])}" for k in ("skip_sections", "keep_names", "iface_disabled") if k in o]
        st = self.stats
        lines = [f"Ark {fortigate_ir._version()} - Cisco ASA CLI script (ASA 9.x, routed mode, one context)".replace(
                     "Ark  ", "Ark "), f"Generated by Ark from the {VENDOR.get(s.get('vendor'), '?')} configuration "
                                       f"{s.get('hostname') or '(unnamed)'}. Review before use.",
                 f"Source: {src or 'unknown'}"] + ([f"Date: {o['date']}"] if o.get("date") else []) + \
                (["Options: " + ", ".join(opt)] if opt else []) + \
                ["Contents: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in st.items() if v),
                 f"{err} errors and {warn} warnings are marked in the files.",
                 "Search for lines starting with ! Error: and ! Warning: before loading.",
                 "Paste in configuration mode (configure terminal)."]
        return "".join(f"! {_txt(x, 1000)}\n" for x in lines)

    def files(self, host):
        """The combined script, one file per section in paste order and README-load-order.txt (F12)."""
        def render(secs, seen):
            out = []
            for sec in secs:
                for x in self.out[sec]:
                    out += self.marks(x[1], seen) if isinstance(x, tuple) else [x]
            return out
        parts = [(n, render(secs, set())) for n, secs in PARTS]
        parts = [(n, ls, sum(1 for x in ls if x[:1] not in (" ", "!") and " remark " not in x)) for n, ls in parts if ls]
        seen, text = set(), ""
        for n, secs in PARTS:                                        # combined: each mark once, at its first place
            ls = render(secs, seen)
            text += "".join(x + "\n" for x in [f"! ---- {n}"] + ls) if ls else ""
        self.check(text)
        main = f"{host}-to-asa.txt"
        head = self.header(len(re.findall(r"^! Error:", text, re.M)), len(re.findall(r"^! Warning:", text, re.M)))
        if not parts:
            return [{"name": main, "content": head, "kind": "script"}]
        src = self.m.get("hostname") or f"the unnamed {VENDOR.get(self.m.get('vendor'), 'source')} configuration"
        readme = [f"Ark {fortigate_ir._version()} - Cisco ASA script from {src}".replace("Ark  ", "Ark "), "",
                  f"Paste {main} in one go (configure terminal), or the parts below one by one in this order (each part",
                  "only after the one before it loaded without errors):"] + \
                 [f"  {k}. {n}.txt ({c} entries)" for k, (n, _, c) in enumerate(parts, 1)] + \
                 ["", "Before loading: search the files for lines starting with ! Error: and ! Warning:.",
                  "Paste from the console or from an interface the script does not change.",
                  "The ASA prints ERROR: for each line it refuses: stop there, fix the line, then paste the rest.",
                  "After loading: test flows with packet-tracer, then save with write memory."] + \
                 (["", "08-vpn.txt (and the combined script) hold pre-shared keys: keep them private."]
                  if self.stats["vpns"] else [])
        return [{"name": main, "content": head + text, "kind": "script"}] + \
            [{"name": f"{n}.txt", "content": head + f"! Part {n}: load the parts in the order of README-load-order.txt.\n"
              + "".join(x + "\n" for x in ls), "kind": "script"} for n, ls, _ in parts] + \
            [{"name": "README-load-order.txt", "content": "\n".join(readme) + "\n", "kind": "script"}]

    def check(self, text):
        """Closed world: every object, ACL and nameif the script references is defined in it (or in the map, or is
        trusted to exist: objects left out by an option or the compare delta). Key lines are never quoted."""
        defined = set(re.findall(r"^object(?:-group)? \S+ (\S+)", text, re.M)) | self.trusted
        acls = set(re.findall(r"^access-list (\S+) ", text, re.M))
        nifs, bad = set(self.nif_level), []
        for line in text.splitlines():
            if line.startswith(("!", "object ", "object-group ")) or "pre-shared-key" in line or \
                    re.match(r"\s*description |access-list \S+ remark ", line):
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
            mm = re.match(r"route (\S+) ", line) or re.match(r"crypto (?:map \S+ interface|ikev[12] enable) (\S+)$",
                                                             line)
            if mm and mm[1] not in nifs:
                bad.append(line)
            mm = re.match(r"crypto map \S+ \d+ match address (\S+)$", line)
            if mm and mm[1] not in acls:
                bad.append(line)
            mm = re.match(r"\s*nat \(([^,]+),([^)]+)\)", line)
            if mm:
                bad += [f"nameif {x}" for x in mm.groups() if x != "any" and x not in nifs]
            if len(line) > 512:
                bad.append(f"line longer than 512 characters: {line[:60]}...")
        for b in bad:
            self.n("error", "Check", f"Internal reference problem in the ASA script (please report): {b}")


def write(m, opts=None):
    """-> {"files": [combined script, NN-section files, README-load-order.txt] (all kind "script"), "notes", "stats",
    "ledger" (one row per source object), "renames" ({kind: {old: new}}), "vpn_keys" (tunnels whose typed key is in
    the output)}."""
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "asa.txt", "content": "", "kind": "script"}], "stats": {}, "ledger": [],
                "vpn_keys": [], "notes": [{"level": "error", "area": "output", "msg": f"The ASA script could not be "
                                           f"written ({type(e).__name__}: {e}). Nothing was produced; report this file."}]}
