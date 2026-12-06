"""Traffic equivalence check (trust feature): does Ark's output decide sampled flows the way the source did?

equivalence(src_model, out_model, samples=5000, ifmap=None) ->
  {"checked": int, "label": "sampled, not exhaustive",
   "differences": [{"flow": {src, dst, proto, port, src_if, dst_if},
                    "before": {"rule", "id", "action"}, "after": {"rule", "id", "action"}}],
   "skipped": [str]}
out_model is the target reader's read() of Ark's own output; ifmap the interface map migrate.run() used (None: the
interfaces kept their names). Flows are written in source terms (source interface names); "after" is decided with the
mapped interfaces. Flows come from both rule bases: the first and last address of every address object (and the
addresses just outside it, plus four interior ones: first+1, last-1 and the two middle addresses), each port range edge, every interface a rule names (zones expand to their members, "any"
to every mapped interface). The source's routes then fix the interfaces as real traffic would use them: the
destination interface by longest-prefix match over connected networks and static routes (for a DNAT/VIP address on its
own protocol/ports: the real server's), the source interface too when a specific (non-default) route covers the source
address. A destination with no route is not checked when the source cannot learn routes at run time (the device drops
it before any rule); for 'any' a host of the sampled interface's connected network is used instead. Neither is traffic
to the firewall's own interface addresses (unless port-forwarded): local-in / management access decides it, not the
forwarding rules. IPv4 and IPv6 flows never mix families, and a rule with "family" 4/6 matches only that family; an FQDN/geo destination matches 'any', an object with the
same name, or an IP range holding the internet stand-in (OUTSIDE), and leaves where that stand-in routes.
Each side is evaluated first-match over enabled rules (negation honoured), no match = implicit deny. deny and reject
count as the same verdict. A rule marked "guessed" (its destination interface was derived from routes, e.g. an ASA ACL)
matches on any destination interface, as the device does, except back out of its own interface or to an equal security
level when its reader left that interface out (no same-security-traffic); a model with "same_security" (ASA) drops
those flows before any rule unless the option is listed. Not simulated: NAT, users, schedules, routing, intra-zone
defaults, source ports (each noted in "skipped" when the rule base uses it).
Speed: flows are bit positions in Python ints, so a rule matches all flows with a few ANDs (5000 flows x 2000 rules
in well under the 10 s budget).
"""
import bisect, ipaddress, random, re
import model
from model import ANY

LABEL = "sampled, not exhaustive"
OUTSIDE = ((4, int(ipaddress.ip_address("203.0.113.7"))), (6, int(ipaddress.ip_address("2001:db8:ffff::7"))))  # RFC 5737/3849
TOP = {4: 2 ** 32 - 1, 6: 2 ** 128 - 1}
NUM = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}
ANY_SVC = (("tcp", 443), ("udp", 53), ("icmp", 8))
IMPLICIT = {"rule": "(implicit deny)", "id": "", "action": "deny"}
FQDN_NOTE = ("FQDN / geo flows match only 'any' or an object with the same name or country: a difference on one may "
             "come from a rule written with IP ranges instead (check it by hand).")
# PAN-OS App-IDs Ark's own writer uses for ICMP / IP protocols -> (proto, lo, hi); other App-IDs are not simulated
APPS = {"ping": (("icmp", 0, 0), ("icmp", 8, 8), ("icmp6", 128, 129)), "icmp": (("icmp", 0, 255),),
        "ipv6-icmp": (("icmp6", 0, 255),), "gre": (("ip", 47, 47),), "ipsec-esp": (("ip", 50, 50),),
        "ipsec-ah": (("ip", 51, 51),), "ospf": (("ip", 89, 89),), "vrrp": (("ip", 112, 112),), "igmp": (("ip", 2, 2),),
        "pim": (("ip", 103, 103),), "ip-in-ip": (("ip", 4, 4),)}


class _Axis:
    """One flow field: its sorted distinct values and the flows holding each; any value range -> flow mask in O(1)
    (sparse table: OR is idempotent, so two overlapping power-of-two blocks cover the range)."""
    def __init__(self, masks):
        self.v = sorted(masks)
        self.t = [[masks[x] for x in self.v]]
        k = 1
        while 2 * k <= len(self.v):
            p = self.t[-1]
            self.t.append([p[i] | p[i + k] for i in range(len(p) - k)])
            k *= 2

    def query(self, lo, hi):
        i, j = bisect.bisect_left(self.v, lo), bisect.bisect_right(self.v, hi)
        if i >= j:
            return 0
        k = (j - i).bit_length() - 1
        row = self.t[k]
        return row[i] | row[j - (1 << k)]


def _span(a):
    """Address -> None (any), (family, lo, hi) as ints, ("fqdn"|"geo", value) or False (unreadable)."""
    t, v = a.get("type"), str(a.get("value") or "").strip()
    if t == "any" or v.lower() == ANY:
        return None
    if t in ("fqdn", "geo"):
        return t, v.lower()
    try:
        if "-" in v and "/" not in v:
            lo, hi = (ipaddress.ip_address(x.strip()) for x in v.split("-", 1))
        else:
            n = ipaddress.ip_network(v, strict=False)
            lo, hi = n.network_address, n.broadcast_address
        return (lo.version, int(lo), int(hi)) if lo.version == hi.version and lo <= hi else False
    except ValueError:
        return False


def _svc_of(name, S):
    s = S.get(name)
    if s is None and str(name).upper() in model.WELL_KNOWN:            # a built-in the file only names
        p, port = model.WELL_KNOWN[str(name).upper()]
        s = model.svc(name, p, [[port, port]])
    return s


class _Side:
    """One rule base: its objects, interface names and rules, ready to match flows."""
    def __init__(self, m, skipped, tag):
        self.m, self.skipped, self.tag = m, skipped, tag
        self.A = {x["name"]: x for x in m.get("addresses") or []}
        self.S = {x["name"]: x for x in m.get("services") or []}
        self.AG = {g["name"]: g["members"] for g in m.get("addr_groups") or []}
        self.SG = {g["name"]: g["members"] for g in m.get("svc_groups") or []}
        self.zones = {z["name"]: list(z.get("interfaces") or []) for z in m.get("zones") or []}
        self.ifs = {i["name"]: i for i in m.get("interfaces") or []}
        for i in self.ifs.values():                       # some readers only set the interface's zone
            if i.get("zone") and i["name"] not in self.zones.setdefault(i["zone"], []):
                self.zones[i["zone"]].append(i["name"])
        self.rules = list(m.get("rules") or [])
        self._sp = {}

    def span(self, name):
        if name not in self._sp:
            a = self.A.get(name)
            self._sp[name] = None if name == ANY else _span(a) if a else False
        return self._sp[name]

    def tokens(self, name):
        """Every name a rule may use for interface `name`: itself, its zone, the zones that list it."""
        return {name} | {z for z, mem in self.zones.items() if name in mem}

    def leaves(self, names, groups, seen=None):
        out = []
        for x in names or []:
            if x in groups:
                seen = seen if seen is not None else set()
                if x not in seen:
                    seen.add(x)
                    out += self.leaves(groups[x], groups, seen)
            else:
                out.append(x)
        return out

    def note(self, msg):
        if msg not in self.skipped:
            self.skipped.append(msg)


# ---- sampling ----------------------------------------------------------------------------------------------------
def _addr_points(side, names):
    if not names or ANY in names:
        return list(OUTSIDE)
    pts = []
    for y in side.leaves(names, side.AG):
        sp = side.span(y)
        if sp is None:
            pts += OUTSIDE
        elif sp and sp[0] in ("fqdn", "geo"):
            pts.append(sp)
        elif sp:
            f, lo, hi = sp
            pts += [(f, lo), (f, hi)] + ([(f, lo - 1)] if lo > 0 else []) + ([(f, hi + 1)] if hi < TOP[f] else [])
            if hi - lo > 2:                              # interior hosts too: the two middle addresses and lo+1 / hi-1
                mid = (lo + hi) // 2
                pts += [(f, lo + 1), (f, mid), (f, mid + 1), (f, hi - 1)]
    return list(dict.fromkeys(pts))


def _svc_points(side, names):
    if not names or ANY in names:
        return list(ANY_SVC)
    pts = []
    for y in side.leaves(names, side.SG):
        s = _svc_of(y, side.S)
        if s is None:
            continue
        p = s["proto"]
        if p == "ip" and s.get("ipproto") in NUM:
            p = NUM[s["ipproto"]]
            s = dict(s, dst=[], icmp_type=None)
        if p == "any" or (p == "ip" and s.get("ipproto") is None):
            pts += ANY_SVC
        elif p == "ip":
            pts.append(("ip", int(s["ipproto"])))
        elif p in ("icmp", "icmp6"):
            pts.append((p, 8 if s.get("icmp_type") is None else int(s["icmp_type"])))
        else:
            for q in (("tcp", "udp") if p == "tcp-udp" else (p,)):
                for r in s.get("dst") or [[1, 65535]]:
                    pts += [(q, int(r[0])), (q, int(r[-1]))]
    return list(dict.fromkeys(pts))


def _fam(p):
    return p[0] if p[0] in (4, 6) else 0


def _egress(side):
    """Longest-prefix match over the side's connected networks and enabled static routes: point -> (prefix length,
    interface) or None. Lower distance wins between equal prefixes."""
    tab, bits = {4: {}, 6: {}}, {4: 32, 6: 128}

    def add(net, dist, ifn):
        t = tab[net.version].setdefault(net.prefixlen, {})
        k = int(net.network_address) >> (bits[net.version] - net.prefixlen)
        if ifn and (k not in t or dist < t[k][0]):
            t[k] = (dist, ifn)

    def look(fam, v):
        for plen in sorted(tab[fam], reverse=True):
            hit = tab[fam][plen].get(v >> (bits[fam] - plen))
            if hit:
                return plen, hit[1]
        return None

    own, ifip = set(), {}                                 # the firewall's own addresses; interface -> its address
    for i in side.m.get("interfaces") or []:
        for k in ("ip", "ip6", "net6"):                   # net6: a connected network whose address is not fixed (ASA EUI-64)
            try:
                if "/" in str(i.get(k) or ""):
                    a = ipaddress.ip_interface(i[k])
                    add(a.network, -1, i["name"])
                    own.add((a.version, int(a.ip)))
                    ifip.setdefault(i["name"], str(a.ip))
            except ValueError:
                pass
    for r in side.m.get("routes") or []:
        if not r.get("enabled", True):
            continue
        dst, a = str(r.get("dst") or ""), side.A.get(r.get("dst"))
        if a and a.get("type") in ("host", "subnet"):     # a route may name an address object
            dst = a["value"]
        try:
            net = ipaddress.ip_network(dst, strict=False)
        except ValueError:
            continue
        ifn = r.get("interface") or ""
        if not ifn and r.get("gateway"):
            try:
                g = ipaddress.ip_address(r["gateway"])
                ifn = (look(g.version, int(g)) or (0, ""))[1]
            except ValueError:
                pass
        add(net, int(r.get("distance") or 0), ifn)
    vips = []                                             # DNAT: the real server's route decides the egress
    for n in side.m.get("nat") or []:
        if n.get("kind") in ("dnat", "static") and n.get("enabled", True):
            od = ifip.get(n.get("in_if"), "") if n.get("orig_dst") == "interface" else n.get("orig_dst")   # model.py
            o, t = (side.span(x) if x in side.A else _span({"value": x}) for x in (od, n.get("trans_dst")))
            if o and t and o[0] in (4, 6) and t[0] in (4, 6):
                vips.append((o, t, _nat_svc(n)))
    memo = {}

    def egress(p, sv=None):
        """sv = the flow's (proto, port): a port forward translates only its own protocol and ports (FortiGate VIP
        extport, Huawei nat server, SonicWall/Sophos NAT service); other traffic to the public address is not
        translated and goes where the public address routes. False = a destination (sv given) that is the firewall
        itself, not forwarded."""
        if p[0] not in (4, 6):
            return None
        if (p, sv) not in memo:
            q = next(((t[0], min(t[1] + p[1] - o[1], t[2])) for o, t, ns in vips if o[0] == p[0] and o[1] <= p[1] <= o[2]
                      and (sv is None or ns is None or sv[0] in ns[0] and ns[1] <= sv[1] <= ns[2])), None)
            memo[(p, sv)] = look(q[0], q[1]) if q else False if sv and p in own else look(p[0], p[1])
        return memo[(p, sv)]
    return egress


def _nat_svc(n):
    """A DNAT's original service -> ({protocols}, lo, hi), or None = every protocol and port."""
    p, port = str(n.get("proto") or "").lower(), str(n.get("orig_port") or "").strip()
    if p in ("", "any", "ip") and not port:
        return None
    protos = {"tcp", "udp"} if p in ("tcp-udp", "tcp/udp", "", "any", "ip") else {p}
    try:
        lo, _, hi = port.replace(":", "-").partition("-")
        return (protos, int(lo), int(hi or lo)) if port else (protos, -1, 1 << 17)
    except ValueError:
        return None


def _flows(src, out, ifmap, samples):
    """-> ([flow tuples (si, di, s, d, proto, port)], {source iface: out tokens or None})"""
    out_by = {}
    for i in out.m.get("interfaces") or []:
        out_by.setdefault(i["name"], i["name"])
        if i.get("physical_port"):
            out_by.setdefault(i["physical_port"], i["name"])
        if i.get("kind") == "vlan" and i.get("parent") and i.get("vlan") is not None:
            out_by.setdefault(f"{i['parent']}.{i['vlan']}", i["name"])   # the map's "parent.vlan" port (migrate.py)
    otok = {}

    def mapped(n):                                       # source iface -> out tokens, None = not mapped
        if n in otok:
            return otok[n]
        row = {"port": n} if ifmap is None or n == "" else (ifmap.get(n) or {})
        port = row.get("port") or ""
        if not port and (n in out_by or n in out.zones):  # not in the map but kept its name (VPN tunnels)
            port = n
        if n == "":
            t = set()
        elif not port:
            t = None
        else:
            oi = out_by.get(port) or out_by.get(row.get("nameif") or "")
            t = out.tokens(oi) | {port} if oi else {port, row.get("zone") or "", row.get("nameif") or ""} - {""}
            if oi and not (out.tokens(oi) - {oi}) and row.get("zone"):
                t.add(row["zone"])
        otok[n] = t
        return t

    # a fragment without interfaces: its member-less zones stand for themselves (as src_ifs reads them); [""]: no zones
    names = [i["name"] for i in src.m.get("interfaces") or []] or [z for z, mem in src.zones.items() if not mem]
    every = [n for n in names if mapped(n) is not None] if names else [""]
    rev = {}
    for n in every:
        for t in mapped(n) or ():
            rev.setdefault(t, []).append(n)

    def src_ifs(lst):
        if not lst or ANY in lst:
            return every
        return list(dict.fromkeys(y for x in lst for y in (src.zones.get(x) or [x])))

    def out_ifs(lst):
        if not lst or ANY in lst:
            return every
        return list(dict.fromkeys(y for x in lst for y in rev.get(x, [])))

    cands = []
    for side, ifs in ((src, src_ifs), (out, out_ifs)):
        for r in side.rules:
            S, D = _addr_points(side, r["src"]), _addr_points(side, r["dst"])
            if r.get("src_negate"):
                S += OUTSIDE
            if r.get("dst_negate"):
                D += OUTSIDE
            P, SI, DI = _svc_points(side, r["services"]), ifs(r["src_if"]), ifs(r["dst_if"])
            P += [(p, lo) for a in r.get("applications") or [] for p, lo, _ in APPS.get(str(a).lower(), ())]
            by = {f: [d for d in D if _fam(d) == f] for f in (0, 4, 6)}
            D = {0: D, 4: by[4] + by[0], 6: by[6] + by[0]}       # destinations a source of each family can pair with
            P = {0: P, 4: [p for p in P if p[0] != "icmp6"], 6: [p for p in P if p[0] != "icmp"]}   # no ICMPv6 over IPv4
            S = [s for s in S if D[_fam(s)] and P[_fam(s)]]
            if S and SI and DI:
                cands.append((S, D, P, SI, DI))
    eg = _egress(src)
    notes = " ".join(str(x.get("msg") or "") for x in src.m.get("notes") or [])
    learns = bool(re.search(r"Dynamic routing[^.;]*(not converted|is in use)|polic(y|y-based) routes|SD-WAN|dynamic neighbors|"
                            r"use BGP/OSPF", notes, re.I) or src.m.get("bgp") or src.m.get("ospf")
                  or any(i.get("mode") in ("dhcp", "pppoe") for i in src.m.get("interfaces") or [])    # = asa.py dyn
                  or not src.m.get("interfaces"))        # a fragment without interfaces: its routing is not known
    near = {}                                # (interface, family) -> a host of its connected network, not its own address
    for i in src.m.get("interfaces") or []:
        for k in ("ip", "ip6"):
            try:
                a = ipaddress.ip_interface(i[k]) if "/" in str(i.get(k) or "") else None
            except ValueError:
                a = None
            h = a and int(a.network.network_address) + 1
            h = h and h + (h == int(a.ip))
            if h and h < int(a.network.broadcast_address):
                near.setdefault((i["name"], a.version), (a.version, h))
    rng, flows, seen, dry = random.Random(1), [], set(), 0
    first = True
    while cands and len(flows) < samples and dry < 3:
        order = list(range(len(cands)))
        rng.shuffle(order)
        before = len(flows)
        for k in order:
            S, D, P, SI, DI = cands[k]
            s = S[0] if first else rng.choice(S)
            dd = D[_fam(s)]
            d = dd[0] if first else rng.choice(dd)
            pp = P[_fam(s) or _fam(d)] or P[0]
            p = pp[0] if first else rng.choice(pp)
            si, di = (SI[0], DI[0]) if first else (rng.choice(SI), rng.choice(DI))
            hop, back = eg(d if _fam(d) else OUTSIDE[_fam(s) == 6], p), eg(s)   # FQDN / geo: taken as an internet host
            if hop is False:                             # local-in / management access decides it, not these rules
                src.note("Flows to the firewall's own interface addresses (not port-forwarded) were not checked: "
                         "traffic to the firewall itself is not decided by the forwarding rules.")
                continue
            if not hop and _fam(d) and not learns:       # the device drops it before any rule (route lookup first)...
                d = near.get((di, _fam(d))) if d in OUTSIDE else None    # ...but 'any' also holds the networks behind di
                hop = d and eg(d, p)
                if not hop:
                    src.note("Flows to destinations the source has no route for were not checked: the firewall drops "
                             "them before any rule, and it cannot learn a route at run time (no DHCP/PPPoE or dynamic "
                             "routing).")
                    continue
            di = hop[1] if hop else di                   # real traffic leaves where the routes send it
            si = back[1] if back and back[0] else si     # and arrives where a specific route (not the default) points
            f = (si, di, s, d) + p
            if f in seen:
                continue
            seen.add(f)
            if mapped(si) is None or mapped(di) is None:
                src.note(f"Interface {si if mapped(si) is None else di} is not mapped: flows through it were not checked.")
                continue
            flows.append(f)
            if len(flows) >= samples:
                break
        dry = dry + 1 if len(flows) == before else 0
        first = False
    return flows, mapped


# ---- evaluation --------------------------------------------------------------------------------------------------
def _decide(side, flows, iftok):
    """First-match decision per flow: list of rule index (or None = implicit deny)."""
    n = len(flows)
    ALL = (1 << n) - 1
    addr = [{}, {}]                                       # [src, dst]: family or symbolic key -> {value: mask}
    sym = [{}, {}]
    ports, tok = [{}, {}], {}
    hair = same = six = 0                                 # flows back out their own interface / to an equal ASA level / IPv6
    own = lambda name: next((t for t in sorted(iftok(name)) if t in side.ifs), None)
    for i, (si, di, s, d, proto, port) in enumerate(flows):
        bit = 1 << i
        six |= bit if (_fam(s) or _fam(d)) == 6 else 0
        for k, p in ((0, s), (1, d)):
            if p[0] not in (4, 6):
                sym[k][p] = sym[k].get(p, 0) | bit
                if k == 0:
                    continue
                p = OUTSIDE[_fam(s) == 6]                 # an FQDN / geo destination is also the internet stand-in
            addr[k].setdefault(p[0], {}).setdefault(p[1], 0)
            addr[k][p[0]][p[1]] |= bit
        ports[0].setdefault(proto, {}).setdefault(port, 0)
        ports[0][proto][port] |= bit
        for k, name in ((0, si), (1, di)):
            for t in iftok(name):
                tok[(k, t)] = tok.get((k, t), 0) | bit
        a, b = own(si), own(di)
        if a and a == b:
            hair |= bit
        elif a and b and side.ifs[a].get("level") is not None and side.ifs[a]["level"] == side.ifs[b].get("level"):
            same |= bit
    ax = [{f: _Axis(v) for f, v in addr[k].items()} for k in (0, 1)]
    px = {p: _Axis(v) for p, v in ports[0].items()}
    memo = [{}, {}, {}]
    fwd = {}                    # model.py: a rule names a DNAT's public address; it stands for the translated traffic
    for x in side.m.get("nat") or []:
        if x.get("kind") in ("dnat", "static") and x.get("enabled", True) and x.get("orig_dst") in side.A:
            ns = _nat_svc(x)
            fwd[x["orig_dst"]] = fwd.get(x["orig_dst"], 0) | (ALL if ns is None else
                                                               sum(px[q].query(ns[1], ns[2]) for q in ns[0] if q in px))

    def amask(k, name, stack=()):
        if name == ANY:
            return ALL
        c = memo[k].get(name)
        if c is not None:
            return c
        if name in side.AG:
            r = 0
            for x in side.AG[name]:
                if x not in stack:
                    r |= amask(k, x, stack + (name,))
        elif name in side.A:
            sp = side.span(name)
            if sp is None:
                r = ALL
            elif sp is False:
                side.note(f"{side.tag}: address {name} ({side.A[name].get('value')}) could not be read; it matches nothing.")
                r = 0
            elif sp[0] in ("fqdn", "geo"):
                r = sym[k].get(sp, 0)
            else:
                a = ax[k].get(sp[0])
                r = (a.query(sp[1], sp[2]) if a else 0) & (fwd.get(name, ALL) if k else ALL)   # port forward: its ports only
        else:
            side.note(f"{side.tag}: unknown address {name}; it matches nothing.")
            r = 0
        memo[k][name] = r
        return r

    def smask(name, stack=()):
        if name == ANY:
            return ALL
        c = memo[2].get(name)
        if c is not None:
            return c
        r = 0
        if name in side.SG:
            for x in side.SG[name]:
                if x not in stack:
                    r |= smask(x, stack + (name,))
        else:
            s = _svc_of(name, side.S)
            if s is None:
                side.note(f"{side.tag}: unknown service {name}; it matches nothing.")
            else:
                p, ipp = s["proto"], s.get("ipproto")
                if s.get("src"):
                    side.note(f"{side.tag}: source ports of service {name} are not simulated (any source port).")
                if p == "any" or (p == "ip" and ipp is None):
                    r = ALL
                elif p == "ip":
                    a = px.get(NUM.get(ipp))
                    r = (a.query(-1, 1 << 17) if a else 0) | (px["ip"].query(ipp, ipp) if "ip" in px else 0)
                elif p in ("icmp", "icmp6"):
                    t = s.get("icmp_type")
                    a = px.get(p)
                    r = (a.query(-1, 1 << 17) if t is None else a.query(t, t)) if a else 0
                else:
                    for q in (("tcp", "udp") if p == "tcp-udp" else (p,)):
                        a = px.get(q)
                        for rg in (s.get("dst") or [[0, 65535]]) if a else ():
                            r |= a.query(int(rg[0]), int(rg[-1]))
        memo[2][name] = r
        return r

    def ifmask(k, lst):
        if not lst or ANY in lst:
            return ALL
        r = 0
        for x in lst:
            r |= tok.get((k, x), 0)
        return r

    def lmask(k, lst, f):
        if not lst or ANY in lst:
            return ALL
        r = 0
        for x in lst:
            r |= f(k, x) if k is not None else f(x)
        return r

    dec, rem = [None] * n, ALL
    ss = side.m.get("same_security")                      # ASA: dropped whatever the ACL says unless the option is on
    if ss is not None:
        rem &= ~((0 if "intra-interface" in ss else hair) | (0 if "inter-interface" in ss else same))
    odd = 0
    for idx, r in enumerate(side.rules):
        if not rem:
            break
        if not r.get("enabled", True):
            continue
        if r.get("users") or (r.get("schedule") or "always").lower() not in ("always", ""):
            odd += 1
        dm = ifmask(1, r["dst_if"])
        # an ASA ACE matches any egress, except the ones its reader left out for same-security-traffic (asa.py keep)
        m = rem & ifmask(0, r["src_if"]) & ((ALL ^ (hair | same)) | dm if r.get("guessed") else dm)
        if m and r.get("family") in (4, 6):               # model.py: the device rule matches only that IP family
            m &= six if r["family"] == 6 else ALL ^ six
        if m:
            sm = lmask(0, r["src"], amask)
            m &= (ALL ^ sm) if r.get("src_negate") else sm
        if m:
            dm = lmask(1, r["dst"], amask)
            m &= (ALL ^ dm) if r.get("dst_negate") else dm
        if m:
            m &= lmask(None, r["services"], smask)
        apps = [str(a).lower() for a in r.get("applications") or []]
        if m and apps and ANY not in apps:
            if all(a in APPS for a in apps):
                am = 0
                for p, lo, hi in (x for a in apps for x in APPS[a]):
                    am |= px[p].query(lo, hi) if p in px else 0
                m &= am
            else:
                side.note(f"{side.tag}: rule {r.get('name') or r['id']} matches by application "
                          f"({', '.join(a for a in apps if a not in APPS)}); it was evaluated by its services only.")
        if m:
            rem &= ~m
            while m:
                low = m & -m
                dec[low.bit_length() - 1] = idx
                m ^= low
    if odd:
        side.note(f"{side.tag}: {odd} rules use users or schedules; they were evaluated as always matching.")
    return dec


def _show(p):
    if p[0] in (4, 6):
        return str((ipaddress.IPv6Address if p[0] == 6 else ipaddress.IPv4Address)(p[1]))   # ip_address(0) is IPv4
    return p[1]


def _verdict(side, idx):
    if idx is None:
        return dict(IMPLICIT)
    r = side.rules[idx]
    return {"rule": r.get("name") or f"#{r['id']}", "id": str(r["id"]), "action": r.get("action") or "deny"}


def equivalence(src_model, out_model, samples=5000, ifmap=None):
    skipped = []
    src, out = _Side(src_model, skipped, "source"), _Side(out_model, skipped, "output")
    if src_model.get("nat") or out_model.get("nat"):
        skipped.append("NAT is not simulated: flows are checked against the rules only.")
    flows, mapped = _flows(src, out, ifmap, max(0, int(samples)))
    before = _decide(src, flows, src.tokens)
    after = _decide(out, flows, lambda n: mapped(n) or set())
    diffs = []
    for i, f in enumerate(flows):
        b, a = _verdict(src, before[i]), _verdict(out, after[i])
        if (b["action"] == "accept") != (a["action"] == "accept"):
            si, di, s, d, proto, port = f
            diffs.append({"flow": {"src": _show(s), "dst": _show(d), "proto": proto, "port": port, "src_if": si,
                                   "dst_if": di}, "before": b, "after": a})
            if 0 in (_fam(s), _fam(d)) and FQDN_NOTE not in skipped:
                skipped.append(FQDN_NOTE)
    return {"checked": len(flows), "differences": diffs, "skipped": skipped, "label": LABEL}
