"""Every Summary row of each given file -> is its own CLI found? Also: an edit round trip and admin-password strip.
Usage: python tools/snip_sweep.py <file> [file...]   (prints misses per table)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app, snippet

FGT_TABLES = {"if": "interfaces", "zn": "zones", "rt": "routes", "pol": "policies", "ad": "addresses", "ag": "addrgrps",
              "sv": "services", "sg": "svcgrps", "vip": "vips", "ipp": "ippools", "us": "users", "ug": "groups", "adm": "admins",
              "ips": "ipsec", "dh": "dhcp", "pr": "policy_routes", "lip": "local_in", "shp": "shaping_policies"}
M_TABLES = {"mi": "rows", "mr": "rules", "ma": "addresses", "mag": "addr_groups", "ms": "services", "msg": "svc_groups", "mv": "vpns", "mz": "zones"}


def key(tid, r):
    return r.get("id") if tid in ("pol", "rt", "dh", "pr", "lip", "shp", "mr") and r.get("id") not in (None, "") else r.get("name")


def terms(tid, r):
    """What the page sends when an object has no definition of its own (same rule as cliTerms in index.html)."""
    if tid == "ma":
        return [str(r.get("value") or "").split("/")[0].split("-")[0]]
    if tid == "ms":
        d = (r.get("dst") or [[None]])[0]
        return [x for x in (r.get("proto") if r.get("proto") not in ("ip", "") else "", str(d[0]) if d and d[0] is not None else
                            (str(r.get("icmp_type")) if r.get("icmp_type") is not None else str(r.get("ipproto") or ""))) if x]
    return []


def request(tid, r):
    """The /api/snippet body the page sends for a row (index.html: model rules by name with the id as alt, no line)."""
    if tid == "mr":
        return {"hint": "mr", "name": str(r.get("name") or ""), "alt": str(r.get("id") if r.get("id") is not None else "")}
    return {"hint": tid, "name": key(tid, r), "alt": r.get("port") or "", "terms": terms(tid, r)}


def sweep(path):
    data = open(path, "rb").read()
    app.reset()
    out = app.load_src(data, os.path.basename(path))
    tot = miss = 0
    tables, src = (FGT_TABLES, out["summary"]) if "summary" in out else (M_TABLES, out["msummary"])
    if "addresses6" in src:
        src = dict(src, addresses=src["addresses"] + src["addresses6"])
    bad = {}
    for tid, k in tables.items():
        for r in src.get(k) or []:
            tot += 1
            body = request(tid, r)
            j = app.edit_src("/api/snippet", body)
            if not j["text"].strip():
                miss += 1
                bad.setdefault(tid, []).append(str(body["name"] or body["alt"]))
    print(f"{os.path.basename(path)[:60]:60} {app.STATE['src_vendor']:9} rows {tot:5}  not found {miss}")
    for t, v in bad.items():
        print(f"    {t}: {len(v)}  e.g. {v[:6]}")
    # round trip: save the first address unchanged and changed
    first = next(iter(src.get("addresses") or []), None)
    if first:
        j = app.edit_src("/api/snippet", {"hint": "ad" if "summary" in out else "ma", "name": first["name"]})
        if j["text"]:
            r = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
            assert r["edits"] == 1, r.get("edits")
            assert app.STATE["src_raw"] == data or app.STATE["src_vendor"] in ("sophos", "huawei", "sonicwall"), "unchanged save changed the file"
    if app.STATE["src_vendor"] == "fortigate":
        try:
            r = app.edit_src("/api/source/admin-pw", {})
            print(f"    admin passwords removed from {r['removed']} admins")
        except ValueError as e:
            print("    admin-pw:", e)
    return miss


if __name__ == "__main__":
    sys.exit(1 if sum(sweep(p) for p in sys.argv[1:] if os.path.isfile(p)) else 0)
