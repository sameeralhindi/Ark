"""Analysis on the vendor-neutral Model (so it serves every source vendor):
unreferenced objects (F7), duplicate objects and merge with undo (F8), rule findings (F9), model diff and delta (F15).
Report only: nothing here deletes or changes a Model except merge()/undo(), which the engineer asks for.
"""
import copy, datetime, difflib, time
import model
from model import ANY

LISTS = {"address": "addresses", "addr_group": "addr_groups", "service": "services", "svc_group": "svc_groups"}
NAT_ADDR = ("orig_src", "orig_dst", "trans_src", "trans_dst")
RULE_CAP = 20000            # analysis limited to the first 20,000 rules
TIME_BUDGET = 30            # seconds for the pairwise rule check; never block the page longer
# FortiOS / Sophos factory objects: count as referenced, never merged away
FACTORY = {"all", "none", "always", "fabric_device", "firewall_auth_portal_address", "firewall_auth_portal_address6",
           "sslvpn_tunnel_addr1", "sslvpn_tunnel_ipv6_addr1", "login.microsoftonline.com", "login.microsoft.com",
           "login.windows.net", "gmail.com", "wildcard.google.com", "wildcard.dropbox.com", "g suite",
           "microsoft office 365", "email access", "web access", "windows ad", "exchange server"}


def _builtins():
    names = set(FACTORY) | {n.lower() for n in model.WELL_KNOWN}
    try:
        import fortigate_ir
        names |= {n.lower() for n in fortigate_ir.PRE}
    except Exception:                                   # writer module missing or mid-edit: factory list still applies
        pass
    try:
        import sophos
        names |= set(sophos.RESERVED_SVC) | set(sophos.RESERVED_NET)
    except Exception:
        pass
    return names


BUILTIN = _builtins()


def is_builtin(name):
    return str(name).lower() in BUILTIN


def _groups(m):
    return {g["name"]: g for g in m["addr_groups"]}, {g["name"]: g for g in m["svc_groups"]}


def _addr_roots(m):
    for r in m["rules"]:
        yield from r["src"] + r["dst"] + ([r["pool"]] if r.get("pool") else [])
    for n in m["nat"]:
        yield from (n.get(k) for k in NAT_ADDR)
    for v in m["vpns"]:
        yield from (v.get("local") or []) + (v.get("remote") or [])
    for r in m["routes"]:
        yield from (r.get("dst"), r.get("gateway"))


# ---- F7 unreferenced --------------------------------------------------------------------------------
def ref_counts(m):
    """({address or group name: uses}, {service or group name: uses}) over rules, NAT, groups, VPN selectors, routes."""
    a, s = {}, {}
    for x in list(_addr_roots(m)) + [y for g in m["addr_groups"] for y in g["members"]]:
        if x and x != ANY:
            a[x] = a.get(x, 0) + 1
    for x in [y for r in m["rules"] for y in r["services"]] + [y for g in m["svc_groups"] for y in g["members"]]:
        if x and x != ANY:
            s[x] = s.get(x, 0) + 1
    return a, s


def _closure(roots, groups):
    used, todo = set(), [x for x in roots if x]
    while todo:
        x = todo.pop()
        if x in used:
            continue
        used.add(x)
        todo += groups[x]["members"] if x in groups else []
    return used


def unreferenced(m):
    """Objects no rule, NAT, route or VPN uses, directly or through a group that is itself used (transitive)."""
    ag, sg = _groups(m)
    ua = _closure(_addr_roots(m), ag)
    us = _closure([y for r in m["rules"] for y in r["services"]], sg)
    out = []
    for kind, used in (("address", ua), ("addr_group", ua), ("service", us), ("svc_group", us)):
        out += [{"kind": kind, "name": o["name"]} for o in m[LISTS[kind]]
                if o["name"] not in used and not is_builtin(o["name"]) and o.get("type") != "any"]
    return out


def discard(m, items, reason="not referenced"):
    """Drop the listed objects from m (a copy the caller owns) and add ledger rows 'skipped'."""
    drop = {(x["kind"], x["name"]) for x in items}
    for kind, lst in LISTS.items():
        m[lst] = [o for o in m[lst] if (kind, o["name"]) not in drop]
    for kind, name in sorted(drop):
        model.ledger(m, kind, name, "skipped", reason, "Move it to carried if it is needed.")


# ---- F8 duplicates ----------------------------------------------------------------------------------
def _addr_key(a, vips):
    if a["type"] == "any" or a["name"] in vips:
        return None                                     # a VIP's public address belongs to its NAT entry
    t, v = a["type"], str(a.get("value") or "").strip()
    if t in ("host", "subnet", "range"):
        t, v = model.classify(v)
        if t == "range":
            v = "-".join(x.strip() for x in v.split("-"))
    elif t == "fqdn":
        v = v.lower().rstrip(".")
    elif t == "geo":
        v = v.upper()
    return t, v, str(a.get("pool") or "")


def _svc_key(s):
    if s["proto"] == "any":
        return None
    rng = lambda lst: tuple(sorted((int(x[0]), int(x[-1])) for x in lst or []))
    return s["proto"], rng(s.get("dst")), rng(s.get("src")), s.get("icmp_type"), s.get("icmp_code"), s.get("ipproto")


def _value(kind, o, groups):
    if kind == "address":
        return f"{o['type']} {o.get('value', '')}".strip()
    if kind == "service":
        ports = ",".join(f"{x[0]}" if x[0] == x[-1] else f"{x[0]}-{x[-1]}" for x in o.get("dst") or [])
        return f"{o['proto']} {ports}".strip()
    return ", ".join(sorted(set(model.flatten(o["name"], groups))))[:300]


def duplicates(m, by_name=False):
    """Sets of objects with the same content (or the same name ignoring case). keep = most used, then shortest, then A-Z."""
    ra, rs = ref_counts(m)
    ag, sg = _groups(m)
    vips = {n["name"] for n in m["nat"]}
    keyf = {"address": lambda o: _addr_key(o, vips), "service": _svc_key,
            "addr_group": lambda o: frozenset(model.flatten(o["name"], ag)) or None,
            "svc_group": lambda o: frozenset(model.flatten(o["name"], sg)) or None}
    out = []
    for kind, lst in LISTS.items():
        refs, groups, sets = (ra, ag, {}) if kind in ("address", "addr_group") else (rs, sg, {})
        for o in m[lst]:
            k = o["name"].lower() if by_name else keyf[kind](o)
            if k is not None:
                sets.setdefault(k, []).append(o)
        for objs in sets.values():
            names = [o["name"] for o in objs]
            built = [n for n in names if is_builtin(n)]
            names = [n for n in names if n not in built[1:]]          # at most one built-in per set, and it is kept
            if len(names) < 2:
                continue
            keep = built[0] if built else min(names, key=lambda n: (-refs.get(n, 0), len(n), n))
            out.append({"kind": kind, "value": _value(kind, objs[0], groups), "names": names, "keep": keep,
                        "refs": {n: refs.get(n, 0) for n in names}})
    return out


def _inside(groups, g, x, seen=None):
    """True if group g holds x at any depth."""
    seen = seen if seen is not None else set()
    if g in seen or g not in groups:
        return False
    seen.add(g)
    return any(y == x or _inside(groups, y, x, seen) for y in groups[g]["members"])


def _rewrite(m, kind, gone, keep):
    n = 0

    def fix(lst):
        nonlocal n
        out = []
        for x in lst or []:
            if x in gone:
                x, n = keep, n + 1
            if x not in out:
                out.append(x)
        return out

    def one(d, k):
        nonlocal n
        if d.get(k) in gone:
            d[k], n = keep, n + 1
    if kind in ("address", "addr_group"):
        for r in m["rules"]:
            r["src"], r["dst"] = fix(r["src"]), fix(r["dst"])
            one(r, "pool")
        for x in m["nat"]:
            for k in NAT_ADDR:
                one(x, k)
        for g in m["addr_groups"]:
            g["members"] = fix(g["members"])
        for v in m["vpns"]:
            v["local"], v["remote"] = fix(v.get("local")), fix(v.get("remote"))
        for r in m["routes"]:
            one(r, "dst")
            one(r, "gateway")
    else:
        for r in m["rules"]:
            r["services"] = fix(r["services"])
        for g in m["svc_groups"]:
            g["members"] = fix(g["members"])
    return n


def merge(m, sets, history):
    """Merge each {kind, keep, remove} in place, rewriting every reference. One history entry per call (undo())."""
    vips = {n["name"] for n in m["nat"]}
    plan = []
    for st in sets or []:
        kind, keep = st.get("kind"), str(st.get("keep") or "")
        gone = list(dict.fromkeys(str(x) for x in st.get("remove") or [] if str(x) != keep))   # a repeated name counts once
        if kind not in LISTS:
            raise ValueError(f"Cannot merge objects of kind {kind!r}.")
        names = {o["name"] for o in m[LISTS[kind]]}
        miss = [x for x in [keep] + gone if x not in names]
        if miss:
            raise ValueError(f"Not a {kind}: {', '.join(miss)}.")
        bad = [x for x in gone if is_builtin(x) or x in vips]
        if bad:
            raise ValueError(f"Built-in or VIP objects are never merged away: {', '.join(bad)}.")
        if gone:
            plan.append((kind, keep, gone))
    snap, done, skipped = copy.deepcopy(m), [], []
    for kind, keep, gone in plan:
        now = {o["name"] for o in m[LISTS[kind]]}
        gone = [x for x in gone if x in now]           # a name listed in two sets is merged once
        if keep not in now or not gone:
            skipped.append(f"{keep}: already merged")
            continue
        groups = _groups(m)[0 if kind in ("address", "addr_group") else 1]
        if any(_inside(groups, keep, x) for x in gone):
            skipped.append(f"{keep}: merging {', '.join(gone)} would put the group inside itself")
            continue
        n = _rewrite(m, kind, set(gone), keep)
        m[LISTS[kind]] = [o for o in m[LISTS[kind]] if o["name"] not in gone]
        for x in gone:
            model.ledger(m, kind, x, "skipped", f"merged into {keep}", target=keep)
        done.append({"kind": kind, "keep": keep, "removed": gone, "refs": n})
    if done:
        history.append({"snapshot": snap, "merged": done})
    return done, skipped


def undo(m, history):
    """Put the Model back as it was before the last merge batch (in place, so holders of m see it)."""
    if not history:
        raise ValueError("Nothing to undo.")
    h = history.pop()
    m.clear()
    m.update(h["snapshot"])
    return h["merged"]


def merged(history):
    return [x for h in history for x in h["merged"]]


# ---- F9 rule analysis -------------------------------------------------------------------------------
def aset(names, A, groups, vips=()):
    """Addresses -> None (any) or (leaf names, {leaf: (lo, hi) or None}, [(lo, hi) of host/subnet leaves]).
    A VIP leaf gets no range: VIPs on one external IP differ by port / protocol, so only the same VIP covers it."""
    if not names or ANY in names:
        return None
    leaves, rng = {y for x in names for y in model.flatten(x, groups)}, {}
    for y in leaves:
        a = A.get(y)
        if y == ANY or (a and a["type"] == "any"):
            return None
        n = model.network_of(a) if a else None            # a range becomes its covering net: safe for the covered side
        rng[y] = (int(n.network_address), int(n.broadcast_address)) if n and y not in vips else None
    return leaves, rng, [rng[y] for y in leaves if rng[y] and A[y]["type"] in ("host", "subnet")]


def acov(A, B):
    """True if address set A covers all of B."""
    if A is None:
        return True
    if B is None:
        return False
    for y in B[0]:
        r = B[1][y]
        if y not in A[0] and not (r and any(lo <= r[0] and r[1] <= hi for lo, hi in A[2])):
            return False
    return True


def sset(names, S, groups):
    """Services -> None (any) or (leaf names, [leaf service dicts])."""
    if not names or ANY in names:
        return None
    leaves = {y for x in names for y in model.flatten(x, groups)}
    objs = [S[y] for y in leaves if y in S]
    if ANY in leaves or any(s["proto"] == "any" or (s["proto"] == "ip" and not s.get("ipproto")) for s in objs):
        return None
    return leaves, objs


def _svc_in(b, a):
    pa = {"tcp", "udp"} if a["proto"] == "tcp-udp" else {a["proto"]}
    pb = {"tcp", "udp"} if b["proto"] == "tcp-udp" else {b["proto"]}
    if not pb <= pa:
        return False
    if b["proto"] in ("tcp", "udp", "tcp-udp", "sctp"):
        ra, rb = a.get("dst") or [[1, 65535]], b.get("dst") or [[1, 65535]]
        return (not a.get("src") or a.get("src") == b.get("src")) and \
            all(any(x[0] <= y[0] and y[-1] <= x[-1] for x in ra) for y in rb)
    if b["proto"] in ("icmp", "icmp6"):
        return a.get("icmp_type") is None or (a["icmp_type"] == b.get("icmp_type") and
                                               (a.get("icmp_code") is None or a["icmp_code"] == b.get("icmp_code")))
    return a.get("ipproto") == b.get("ipproto")


def scov(A, B):
    """True if service set A covers all of B."""
    if A is None:
        return True
    if B is None:
        return False
    by = {s["name"]: s for s in B[1]}
    return all(y in A[0] or (y in by and any(_svc_in(by[y], a) for a in A[1])) for y in B[0])


def _ifset(names, zones):
    if not names or ANY in names:
        return None
    return frozenset(y for x in names for y in (zones.get(x) or [x]))


def rules(m, today=None, schedules=None, cap=RULE_CAP, budget=TIME_BUDGET):
    """-> (findings, info). Finding = {type, rule, rule_name, base, why}; types shadowed, redundant, disabled, expired,
    overlap, mergeable, empty, never_hit (rule hits == 0 from pasted hit counts: ASA, FortiGate, PAN-OS)."""
    today = (today or datetime.date.today()).isoformat()
    sched = schedules if schedules is not None else (m.get("schedules") or {})
    A, S = {a["name"]: a for a in m["addresses"]}, {s["name"]: s for s in m["services"]}
    ag, sg = _groups(m)
    zones = {z["name"]: z["interfaces"] for z in m["zones"]}
    vips = {n["name"] for n in m["nat"]}
    R, out = m["rules"][:cap], []

    def add(t, r, why, base=None):
        out.append({"type": t, "rule": str(r["id"]), "rule_name": r.get("name") or "",
                    "base": str(base["id"]) if base else "", "why": why})

    for r in R:
        if not r.get("enabled", True):
            add("disabled", r, "disabled in the source")
        elif r.get("hits") == 0:
            add("never_hit", r, "0 hits in the pasted hit counts (counters reset on reboot or clear)")
        end = (sched.get(r.get("schedule") or "") or {}).get("end") or ""
        if end and end[:10] < today:
            add("expired", r, f"one-time schedule {r['schedule']} ended {end[:10]}")
        for x in r["src"] + r["dst"]:
            if x in ag and not model.flatten(x, ag):
                add("empty", r, f"address group {x} has no members")
        for x in r["services"]:
            if x in sg and not model.flatten(x, sg):
                add("empty", r, f"service group {x} has no members")
        for lst, one, cov, what in ((r["src"], lambda x: aset([x], A, ag, vips), acov, "source"),
                                    (r["dst"], lambda x: aset([x], A, ag, vips), acov, "destination"),
                                    (r["services"], lambda x: sset([x], S, sg), scov, "service")):
            items = [x for x in lst if x != ANY][:50]
            if len(items) < 2:
                continue
            sets = [one(x) for x in items]
            for i, x in enumerate(items):
                hit = next((y for j, y in enumerate(items) if j != i and cov(sets[j], sets[i])
                            and not (cov(sets[i], sets[j]) and j > i)), None)
                if hit:
                    add("overlap", r, f"{what} {x} is already covered by {hit}")
    E = []
    for r in R:
        if r.get("enabled", True) and not r.get("src_negate") and not r.get("dst_negate"):
            E.append((r, _ifset(r["src_if"], zones), _ifset(r["dst_if"], zones), aset(r["src"], A, ag, vips),
                      aset(r["dst"], A, ag, vips), sset(r["services"], S, sg),
                      bool(r.get("users") or r.get("schedule")), r["action"] != "accept"))
    within = lambda a, b: a is None or (b is not None and b <= a)
    t0, done = time.monotonic(), len(E)
    for j, b in enumerate(E):
        if time.monotonic() - t0 > budget:
            done = j
            break
        for i in range(j):
            a = E[i]
            if a[6] or not (within(a[1], b[1]) and within(a[2], b[2])):
                continue                                # a rule limited by users/schedule does not hide everything
            if acov(a[3], b[3]) and acov(a[4], b[4]) and scov(a[5], b[5]):
                same = a[7] == b[7]
                add("redundant" if same else "shadowed", b[0],
                    f"rule {a[0]['id']} ({'same' if same else 'opposite'} action) comes first and matches all its traffic",
                    base=a[0])
                break
    for a, b in zip(R, R[1:]):
        if not (a.get("enabled", True) and b.get("enabled", True)) or a["action"] != b["action"]:
            continue
        same = lambda k: sorted(a.get(k) or []) == sorted(b.get(k) or [])
        if all(same(k) for k in ("src_if", "dst_if", "src", "users")) and a.get("schedule") == b.get("schedule") \
                and a.get("nat") == b.get("nat") and same("dst") != same("services"):
            add("mergeable", b, f"same as rule {a['id']} except its {'services' if same('dst') else 'destinations'}", base=a)
    info = {"rules_total": len(m["rules"]), "rules_analyzed": len(R), "rules_compared": done,
            "limited": len(m["rules"]) > cap or done < len(E)}
    return out, info


def analyze(m, by_name=False, today=None, schedules=None):
    """The /api/analyze payload."""
    dups, unref = duplicates(m, by_name), unreferenced(m)
    found, info = rules(m, today, schedules)
    counts = dict(info, duplicates=len(dups), unreferenced=len(unref))
    for f in found:
        counts[f["type"]] = counts.get(f["type"], 0) + 1
    return {"duplicates": dups, "rules": found, "unreferenced": unref, "counts": counts}


# ---- F15 compare two source models ------------------------------------------------------------------
def _objs(m):
    out = {}
    for lst, kind in model.LISTS.items():
        for o in m.get(lst) or []:
            out[(kind, model.key_of(kind, o))] = o
    for u in m.get("users") or []:
        out[("user", u)] = u
    return out


def _s(v):
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return ", ".join(_s(x) for x in v)
    if isinstance(v, dict):
        return "; ".join(f"{k}={_s(x)}" for k, x in v.items())
    return "" if v is None else str(v)


def diff(a, b):
    """Item-by-item changes from model a (earlier) to b (newer): added | deleted | changed (with fields) | moved (rules)."""
    A, B = _objs(a), _objs(b)
    ra = [str(r["id"]) for r in a["rules"] if ("rule", str(r["id"])) in B]
    rb = [str(r["id"]) for r in b["rules"] if ("rule", str(r["id"])) in A]
    stay = {x for blk in difflib.SequenceMatcher(None, ra, rb, autojunk=False).get_matching_blocks()
            for x in ra[blk.a:blk.a + blk.size]}
    out = [{"kind": k, "key": key, "status": "deleted", "fields": []} for (k, key) in A if (k, key) not in B]
    for (k, key), o in B.items():
        if (k, key) not in A:
            out.append({"kind": k, "key": key, "status": "added", "fields": []})
            continue
        p = A[(k, key)]
        if isinstance(o, str):
            continue
        fields = [{"field": f, "was": _s(p.get(f)), "now": _s(o.get(f))} for f in sorted((set(p) | set(o)) - {"line"})
                  if p.get(f) != o.get(f)]
        if fields:
            out.append({"kind": k, "key": key, "status": "changed", "fields": fields})
        elif k == "rule" and key not in stay:
            out.append({"kind": k, "key": key, "status": "moved", "fields": []})
    counts = {}
    for x in out:
        c = counts.setdefault(x["kind"], {"added": 0, "deleted": 0, "changed": 0, "moved": 0})
        c[x["status"]] += 1
    return out, counts


def delta(a, b, keys=None):
    """Sub-model of b with the chosen added/changed items plus what they need (dependencies get exists=True),
    and the chosen deleted items. keys: [[kind, key], ...]; empty = all."""
    d, _ = diff(a, b)
    want = {(k, str(key)) for k, key in keys} if keys else None
    pick = [x for x in d if want is None or (x["kind"], x["key"]) in want]
    chosen = {(x["kind"], x["key"]) for x in pick if x["status"] in ("added", "changed")}
    B = _objs(b)
    ag, sg = _groups(b)
    na, ns = [], []
    for (k, key) in chosen:
        o = B[(k, key)]
        if k == "rule":
            na += o["src"] + o["dst"] + [o.get("pool")]
            ns += o["services"]
        elif k == "nat":
            na += [o.get(f) for f in NAT_ADDR]
        elif k == "addr_group":
            na += o["members"]
        elif k == "svc_group":
            ns += o["members"]
        elif k == "vpn":
            na += (o.get("local") or []) + (o.get("remote") or [])
    na, ns = _closure(na, ag), _closure(ns, sg)
    sub = model.empty(b["vendor"], model=b.get("model", ""), version=b.get("version", ""), hostname=b.get("hostname", ""))
    for lst, kind in model.LISTS.items():
        for o in b[lst]:
            k = (kind, model.key_of(kind, o))
            if k in chosen:
                sub[lst].append(copy.deepcopy(o))
            elif kind in ("interface", "zone") or (kind in ("address", "addr_group", "nat") and o["name"] in na) \
                    or (kind in ("service", "svc_group") and o["name"] in ns):
                sub[lst].append(dict(copy.deepcopy(o), exists=True))
    sub["users"] = [u for u in b.get("users") or [] if ("user", u) in chosen]
    return sub, [x for x in pick if x["status"] == "deleted"]


FGT_TABLE = {"address": "firewall address", "addr_group": "firewall addrgrp", "service": "firewall service custom",
             "svc_group": "firewall service group", "vpn": "vpn ipsec phase1-interface", "zone": "system zone",
             "nat": "firewall vip"}


def deletions_text(dels, vendor, host="", changed=()):
    """deletions.txt: listed, never applied by Ark. Names are the source names (check renames on the target).
    changed: rules the delta writes again; their old copy from the earlier run is still on the target."""
    head = [f"# Ark: items deleted on the source {host} since the earlier run. Ark never applies deletes.",
            "# Check each one on the target (names may have been changed by Ark), then remove it by hand.", ""]
    how = {"asa": "find its old ACE by its remark (show running-config access-list | include _#{k}|rule {k}) and remove "
                  "it with 'no access-list <acl> extended <the old ACE>'",
           "fortigate": "delete the old policy (its name ends in _id{k}; check 'show firewall policy')",
           "sophos": "delete the old rule (its name ends in _{k})"}.get(vendor, "delete the old copy by hand")
    head += [f"# rule {x['key']} changed: the delta adds the new version and the old one from the earlier run is still "
             f"there: {how.format(k=x['key'])}" for x in changed] + ([""] if changed else [])
    if vendor != "fortigate":
        return "\n".join(head + [f"{x['kind']}\t{x['key']}" for x in dels]) + "\n"
    body, by = [], {}
    for x in dels:
        if x["kind"] in FGT_TABLE:
            by.setdefault(FGT_TABLE[x["kind"]], []).append(x["key"])
        else:
            body.append(f"# {x['kind']} {x['key']}: find it on the target and delete it")
    for t, names in by.items():
        body += [f"config {t}"] + [f'    delete "{n}"' for n in names] + ["end"]
    return "\n".join(head + body) + "\n"


# ---- feature 7: merge suggestions and rule before/after -----------------------------------------------
DIMS = {"src": "sources", "dst": "destinations", "services": "services"}
SAME = ("src_if", "dst_if", "action", "nat", "pool", "users", "schedule", "profiles", "log", "src_negate", "dst_negate",
        "applications")                                 # must be equal for two rules to become one
OUTCOME = ("action", "nat", "pool", "profiles")         # a rule in between with other values decides differently


def _norm(v):
    v = v or None                                       # [], {}, "", False and a missing key are the same
    if isinstance(v, list):
        return tuple(sorted(map(str, v)))
    if isinstance(v, dict):
        return tuple(sorted((str(k), str(x)) for k, x in v.items()))
    return v


def _a_meet(a, b):
    """Address sets (aset()) may share an address; a name without a known range (FQDN, geo, VIP, unknown) may."""
    if a is None or b is None or a[0] & b[0]:
        return True
    ra, rb = list(a[1].values()), list(b[1].values())
    return None in ra or None in rb or any(x[0] <= y[1] and y[0] <= x[1] for x in ra for y in rb)


def _ports_meet(p, q):
    p, q = p or [[0, 65535]], q or [[0, 65535]]
    return any(x[0] <= y[-1] and y[0] <= x[-1] for x in p for y in q)


def _svc_meet(a, b):
    pa = {"tcp", "udp"} if a["proto"] == "tcp-udp" else {a["proto"]}
    pb = {"tcp", "udp"} if b["proto"] == "tcp-udp" else {b["proto"]}
    if "ip" in pa | pb:                                 # an IP protocol number may be tcp/udp/icmp
        return True
    if not pa & pb:
        return False
    if pa & {"tcp", "udp", "sctp"}:
        return _ports_meet(a.get("dst"), b.get("dst")) and _ports_meet(a.get("src"), b.get("src"))
    if pa & {"icmp", "icmp6"}:
        return a.get("icmp_type") is None or b.get("icmp_type") is None or a["icmp_type"] == b["icmp_type"]
    return True


def _s_meet(a, b):
    if a is None or b is None or a[0] & b[0]:
        return True
    if len(a[1]) < len(a[0]) or len(b[1]) < len(b[0]):  # a name the model does not define
        return True
    return any(_svc_meet(x, y) for x in a[1] for y in b[1])


def merge_suggestions(m, cap=RULE_CAP, budget=TIME_BUDGET):
    """Rules that can become one rule: enabled, equal in every SAME field, equal in two of sources / destinations /
    services and different in the third (not negated). Next to each other, or apart when no enabled rule between them
    decides differently (OUTCOME) and may match the traffic that moves: the merged rule takes the first member's place
    when the later members' traffic can move up, else the last member's place when the earlier members' can move down.
    -> (suggestions, {"limited": bool}); suggestion = {"rules": [ids], "field": "src"|"dst"|"services",
    "at": id of the rule whose place the merged rule takes, "merged": that rule with the field's values joined, "why"}."""
    A, S = {a["name"]: a for a in m["addresses"]}, {s["name"]: s for s in m["services"]}
    ag, sg = _groups(m)
    zones = {z["name"]: z["interfaces"] for z in m["zones"]}
    vips = {n["name"] for n in m["nat"]}
    R = m["rules"][:cap]
    on = [r.get("enabled", True) for r in R]
    oc = [tuple(_norm(r.get(k)) for k in OUTCOME) for r in R]
    memo = {}

    def P(i):
        if i not in memo:
            r = R[i]
            memo[i] = (_ifset(r["src_if"], zones), _ifset(r["dst_if"], zones), aset(r["src"], A, ag, vips),
                       aset(r["dst"], A, ag, vips), sset(r["services"], S, sg), r.get("src_negate"), r.get("dst_negate"))
        return memo[i]

    def meet(i, j):
        p, q = P(i), P(j)
        im = lambda a, b: a is None or b is None or bool(a & b)
        return im(p[0], q[0]) and im(p[1], q[1]) and (p[5] or q[5] or _a_meet(p[2], q[2])) \
            and (p[6] or q[6] or _a_meet(p[3], q[3])) and _s_meet(p[4], q[4])

    t0, out, groups_of = time.monotonic(), [], []        # groups_of: (field, [{"at", "m"}])

    def blocked(i, lo, hi):
        """Rule i's traffic cannot move from lo to hi (or hi to lo): a rule between decides it differently."""
        return any(on[c] and oc[c] != oc[i] and meet(i, c) for c in range(min(lo, hi) + 1, max(lo, hi)))

    def scan():
        """Fill groups_of; True when the time budget ran out."""
        for d in DIMS:
            others = [k for k in DIMS if k != d]
            buckets = {}
            for i, r in enumerate(R):
                if on[i] and not r.get(d + "_negate"):
                    key = tuple(_norm(r.get(k)) for k in SAME) + tuple(frozenset(r[k]) for k in others)
                    buckets.setdefault(key, []).append(i)
            for idx in (x for x in buckets.values() if len(x) > 1):
                groups = []                              # {"at": index of the merged rule's place, "m": member indexes}
                groups_of.append((d, groups))
                for j in idx:
                    if time.monotonic() - t0 > budget:
                        return True
                    for g in groups:
                        if frozenset(R[j][d]) in {frozenset(R[x][d]) for x in g["m"]}:
                            continue                     # the same rule again: 'redundant' in rules(), not a merge
                        if not blocked(j, g["at"], j):   # j's traffic moves up to the merged rule
                            g["m"].append(j)
                            break
                        if not any(blocked(x, g["at"], j) for x in g["m"]):    # the merged rule moves down to j
                            g["m"].append(j)
                            g["at"] = j
                            break
                    else:
                        groups.append({"at": j, "m": [j]})
        return False

    limited = scan()
    for d, groups in groups_of:
        for g in groups:
            if len(g["m"]) < 2:
                continue
            ids = [str(R[x]["id"]) for x in g["m"]]
            vals = list(dict.fromkeys(y for x in g["m"] for y in R[x][d]))
            apart = g["m"][-1] - g["m"][0] + 1 > len(g["m"])
            out.append((g["m"][0], {"rules": ids, "field": d, "at": str(R[g["at"]]["id"]),
                                    "merged": dict(copy.deepcopy(R[g["at"]]), **{d: [ANY] if ANY in vals else vals}),
                                    "why": f"rules {', '.join(ids)} differ only in {DIMS[d]}"
                                           + ("; no rule between them decides their traffic differently" if apart else "")}))
    return [x for _, x in sorted(out, key=lambda x: x[0])], {"limited": limited or len(m["rules"]) > cap}


RULE_DIFF = ("name", "src_if", "dst_if", "src", "dst", "services", "action", "enabled")
NOT_WRITTEN = ("skipped", "manual", "unsupported", "ignored")


def rule_diff(src_model, out, ifmap=None, tgt_vendor=""):
    """Per source rule: the source's fields vs what the writer emitted, for a before/after table.
    out: the migrate.run() result (its ledger and renames); ifmap: the map that run used (None: interfaces as in the
    source); tgt_vendor: zone-based targets show the zone, ASA the nameif, others the port. 'after' is rebuilt from the
    ledger, renames and ifmap, not read back from the files; None when the rule was not written. after["also"]: further
    names when one rule was written as several (FortiGate policy + its _nat policy). A source zone shows only its mapped
    members (the writers drop the others), or "<zone> (not mapped)" when none is.
    -> [{"id", "before": {RULE_DIFF}, "after": {RULE_DIFF} | None, "changed": [fields], "status", "reason", "todo"}]"""
    import migrate                                       # lazy: migrate imports this module
    led = {x["name"]: x for x in out.get("ledger") or [] if x["kind"] == "rule"}
    rn = out.get("renames") or {}
    ren = lambda kinds: lambda x: next((rn[k][x] for k in kinds if x in (rn.get(k) or {})), x)
    addr, svc = ren(("address", "addr_group", "object")), ren(("service", "svc_group", "object"))
    zones = {z["name"]: z["interfaces"] for z in src_model["zones"]}
    ifm, zoned = ifmap or {}, tgt_vendor in migrate.ZONES

    def port(x):
        row = ifm.get(x) or {}
        if not row.get("port"):
            return f"{x} (not mapped)"
        return row.get("zone") or row["port"] if zoned else row.get("nameif") or row["port"] if tgt_vendor == "asa" \
            else row["port"]

    def ifs(names):
        if ifmap is None:
            return list(names)
        res = []
        for x in names:
            if x == ANY:
                v = [ANY]
            elif x in zones and x not in ifm:            # a source zone: kept on FortiGate, its members' mapping elsewhere
                mapped = [port(y) for y in zones[x] if (ifm.get(y) or {}).get("port")]   # writers drop unmapped members
                v = [(rn.get("zone") or {}).get(x, x)] if tgt_vendor == "fortigate" else mapped or [f"{x} (not mapped)"]
            else:
                v = [port(x)]
            res += [y for y in dict.fromkeys(v) if y not in res]
        return res

    rows = []
    for r in src_model["rules"]:
        rid = str(r["id"])
        lr = led.get(rid) or {}
        before = {"name": r.get("name") or "", "src_if": list(r["src_if"]), "dst_if": list(r["dst_if"]),
                  "src": list(r["src"]), "dst": list(r["dst"]), "services": list(r["services"]), "action": r["action"],
                  "enabled": r.get("enabled", True)}
        after = None
        if lr and lr["status"] not in NOT_WRITTEN:
            names = (lr.get("target") or (rn.get("rule") or {}).get(r.get("name"), r.get("name") or "")).split(", ")
            after = {"name": names[0], "also": names[1:],    # one rule written as several (FortiGate: policy + _nat)
                     "src_if": ifs(r["src_if"]), "dst_if": ifs(r["dst_if"]), "src": [addr(x) for x in r["src"]],
                     "dst": [addr(x) for x in r["dst"]], "services": [svc(x) for x in r["services"]],
                     "action": r["action"], "enabled": lr["status"] != "disabled" and r.get("enabled", True)}
        rows.append({"id": rid, "before": before, "after": after,
                     "changed": [k for k in RULE_DIFF if after and before[k] != after[k]],
                     "status": lr.get("status", ""), "reason": lr.get("reason", ""), "todo": lr.get("action", "")})
    return rows
