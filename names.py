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
