"""Name and limit hygiene (F3): one place that knows each vendor's name length and character rules.

fit(vendor, kind, name, taken) -> (new_name, reason or None)
  1) forbidden characters -> "_"; 2) too long -> truncate (keep the last 4 characters when the name ends in a digit, so
  Server-Group-12 and Server-Group-13 stay distinct, else keep the head); 3) case-insensitive clash with `taken` ->
  "_2", "_3"... within the limit; 4) deterministic: same input, same order, same output. `taken` (lower-case names) is
  updated. With `m`, the rename also goes into m["renames"] and the ledger (status "changed").
"""
import re
import model

POLICY_NAME = 35          # FortiOS 7.x policy name limit: the one constant to change if Fortinet changes it

LIMITS = {
    "fortigate": {"interface": 15, "address": 79, "addr_group": 79, "service": 79, "svc_group": 79, "schedule": 79,
                  "vip": 79, "ippool": 79, "rule": POLICY_NAME, "zone": 35, "vpn": 35, "default": 79},
    # services 50 (not 60): sophos.py writes services with 50, the limit SFOS import enforces
    "sophos": {"service": 50, "svc_group": 50, "default": 60},
    "asa": {"nameif": 48, "zone": 48, "default": 64},
}
# Never laxer than the writers today: FortiOS rejects these in names ('?' opens CLI help); Sophos allows only these.
BAD = {"fortigate": r"[\"'<>()#?\\\x00-\x1f\x7f]", "sophos": r"[^\w.\- :@()+]", "asa": r"[\s\"'\x00-\x1f\x7f]"}


def limit(vendor, kind):
    t = LIMITS.get(vendor, {})
    return t.get(kind, t.get("default", 64))


def fit(vendor, kind, name, taken=None, m=None):
    lim, why = limit(vendor, kind), []
    old = str(name or "")
    n = re.sub(BAD.get(vendor, r"[\x00-\x1f\x7f]"), "_", old).strip() or "obj"
    if n != old:
        why.append("forbidden characters")
    if len(n) > lim:
        why.append(f"too long ({len(n)} > {lim})")
        n = n[:lim - 4] + n[-4:] if n[-1].isdigit() else n[:lim]
    if taken is not None:
        base, i = n, 2
        while n.lower() in taken:
            suf = f"_{i}"
            n = base[:lim - len(suf)] + suf
            i += 1
        if i > 2:
            why.append("name clash")
        taken.add(n.lower())
    if n == old:
        return n, None
    reason = f"renamed {old} to {n}: " + ", ".join(why)
    if m is not None:
        model.rename(m, kind, old, n)
        model.ledger(m, kind, old, "changed", reason, target=n)
    return n, reason

# Huawei USG (huawei.py): the command reference limits could not be confirmed (docs/research/huawei.md), so every name
# Ark writes is kept to 31 characters and plain ASCII letters, digits, '_', '.', '-' (no quoting needed in VRP).
LIMITS["huawei"] = {"default": 31}
BAD["huawei"] = r"[^A-Za-z0-9_.\-]"

# SonicWall SonicOS 7 (sonicwall.py). Name lengths are not documented by SonicWall: conservative values (UNCONFIRMED,
# docs/research/sonicwall.md). '#' and '?' are refused because SonicOS has no documented comment/escape rules.
LIMITS["sonicwall"] = {"zone": 31, "default": 63}
BAD["sonicwall"] = r"[\"\\?#\x00-\x1f\x7f]"

# PAN-OS (paloalto.py): objects and rules 63, zones 31 (docs: letters, digits, space, - _ .); IKE gateway / IPsec tunnel,
# profile and route names kept to 31 (older releases allow no more). Rule names also lose '.' in paloalto.py.
LIMITS["paloalto"] = {"zone": 31, "vpn": 31, "profile": 31, "route": 31, "default": 63}
BAD["paloalto"] = r"[^A-Za-z0-9 ._\-]"


# ---- bulk rename (trust features, 2026-12-05) -------------------------------------------------------------------------
RENAME_LISTS = {"address": "addresses", "addr_group": "addr_groups", "service": "services", "svc_group": "svc_groups",
                "rule": "rules"}
RENAME_MODES = ("prefix", "suffix", "replace", "regex", "upper", "lower")


def _rewrite_map(m, kind, mp):
    """analyze._rewrite for many names at once (one pass; old -> new). Also rewrites VPN 'pairs' selectors."""
    import analyze
    fix = lambda lst: [mp.get(x, x) for x in lst or []]

    def one(d, k):
        if d.get(k) in mp:
            d[k] = mp[d[k]]
    if kind in ("address", "addr_group"):
        for r in m["rules"]:
            r["src"], r["dst"] = fix(r["src"]), fix(r["dst"])
            one(r, "pool")
        for x in m["nat"]:
            for k in analyze.NAT_ADDR:
                one(x, k)
        for g in m["addr_groups"]:
            g["members"] = fix(g["members"])
        for v in m["vpns"]:
            v["local"], v["remote"] = fix(v.get("local")), fix(v.get("remote"))
            if v.get("pairs"):
                v["pairs"] = [fix(p) for p in v["pairs"]]
        for r in m["routes"]:
            one(r, "dst")
            one(r, "gateway")
    elif kind in ("service", "svc_group"):
        for r in m["rules"]:
            r["services"] = fix(r["services"])
        for g in m["svc_groups"]:
            g["members"] = fix(g["members"])


def bulk_rename(m, kind, mode, a="", b="", vendor=None, only=None, history=None):
    """Rename many objects of one kind, rewriting every reference (rules, NAT, groups, VPN selectors, routes).
    mode: prefix (a + name), suffix (name + a), replace (text a -> b), regex (re.sub(a, b, name)), upper, lower.
    only: the names to touch (None = every object of that kind). Built-in objects and VIPs are never renamed.
    Each new name goes through fit() for `vendor` (default: the model's vendor): length, characters, and no clash
    (case-insensitive; addresses share one namespace with address groups, services with service groups).
    history: analyze's merge history list; the batch is pushed like a merge, so analyze.undo(m, history) reverts it.
    -> {old: new} for the names that changed. m["renames"][kind] and the ledger rows follow the new names."""
    import copy, collections
    import analyze
    lst = RENAME_LISTS.get(kind)
    if lst is None:
        raise ValueError(f"Cannot rename objects of kind {kind!r}.")
    if mode not in RENAME_MODES:
        raise ValueError(f"Unknown rename mode {mode!r}: use one of {', '.join(RENAME_MODES)}.")
    a, b = str(a or ""), str(b or "")
    if mode in ("prefix", "suffix", "replace", "regex") and not a:
        raise ValueError("Enter the text to add or to look for.")
    try:
        rx = re.compile(a) if mode == "regex" else None
    except re.error as e:
        raise ValueError(f"Not a valid regular expression: {e}.") from None
    make = {"prefix": lambda n: a + n, "suffix": lambda n: n + a, "replace": lambda n: n.replace(a, b),
            "regex": lambda n: rx.sub(b, n), "upper": str.upper, "lower": str.lower}[mode]
    want = None if only is None else {str(x) for x in only}
    vips = {n.get("name") for n in m.get("nat") or []}
    space = {"address": ("addresses", "addr_groups"), "addr_group": ("addresses", "addr_groups"),
             "service": ("services", "svc_groups"), "svc_group": ("services", "svc_groups")}.get(kind, (lst,))
    names = [str(o.get("name") or "") for k in space for o in m.get(k) or []]
    taken, cnt = {n.lower() for n in names}, collections.Counter(n.lower() for n in names)
    vendor, mp = vendor or m.get("vendor") or "", {}
    for o in m[lst]:
        old = str(o.get("name") or "")
        if not old or old == model.ANY or (want is not None and old not in want) \
                or (kind != "rule" and (analyze.is_builtin(old) or old in vips)):
            continue
        new = make(old)
        if new == old:
            continue
        cnt[old.lower()] -= 1
        if not cnt[old.lower()]:                       # free the old name (upper/lower would clash with itself)
            taken.discard(old.lower())
        new = fit(vendor, kind, new, taken)[0]
        if new == old:
            taken.add(old.lower())
            continue
        mp[old] = new
    if not mp:
        return {}
    snap = copy.deepcopy(m) if history is not None else None
    for o in m[lst]:
        o["name"] = mp.get(o.get("name"), o.get("name"))
    _rewrite_map(m, kind, mp)
    rn = m.setdefault("renames", {}).setdefault(kind, {})
    for k, v in list(rn.items()):                      # an earlier rename X -> old now ends at the new name
        rn[k] = mp.get(v, v)
    for old, new in mp.items():
        model.rename(m, kind, old, new)
    for row in m.get("ledger") or []:
        if row.get("kind") == kind and kind != "rule" and row.get("name") in mp:
            row["name"] = mp[row["name"]]
    if history is not None:
        history.append({"snapshot": snap, "merged": [], "renamed": {"kind": kind, "mode": mode, "map": dict(mp)}})
    return mp
