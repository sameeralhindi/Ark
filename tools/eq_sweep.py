"""Equivalence sweep: every public fixture (each FortiGate VDOM) x every target, batch's default map.
Usage: python tools/eq_sweep.py [--one] [--f=<path part>] [targets...]
  --one: one zone per source interface (nothing collapsed by the map); --f: only fixtures whose path contains it.
Prints rows with differences, grouped by (before rule -> after rule) so a widening shows once."""
import sys, os, re, glob, collections
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import migrate, batch

ONE = "--one" in sys.argv
only = [a for a in sys.argv[1:] if not a.startswith("--")]
files = [f for f in glob.glob(os.path.join(ROOT, "fixtures", "**", "*"), recursive=True)
         if os.path.isfile(f) and not f.lower().endswith(".md")
         and all(a[4:].lower() in f.lower() for a in sys.argv[1:] if a.startswith("--f="))]
tot = collections.Counter()
for f in sorted(files):
    data = open(f, "rb").read()
    v = migrate.detect(data)
    if not v:
        continue
    src = data if v in migrate.BYTES_IN else batch.decode(data)
    vds = [""]
    if v == "fortigate":
        try:
            vds = migrate.module("fortigate").vdoms(data) or [""]
        except Exception:
            pass
    for vd in vds:
        try:
            m = migrate.read(v, src, os.path.basename(f), {"vdom": vd} if vd else None)
        except Exception:
            continue
        for t in migrate.VENDORS:
            if only and t not in only:
                continue
            try:
                ifmap = batch.ifmap_for(m, t, {})
                if ONE:                                   # source zone, else one zone per interface
                    zof = migrate._zones_of(m)
                    for k, row in ifmap.items():
                        if row.get("port"):
                            row["zone"] = re.sub(r"[^A-Za-z0-9_-]", "_", zof.get(k) or k)[:15]
                r = migrate.run(m, t, ifmap, {})
                if not r["files"] or not r["files"][0].get("content"):
                    continue
                q = migrate.equivalence(m, t, r["files"], ifmap, 2000, vdom=m.get("vdom") or "")
            except Exception as e:
                print("EXC", os.path.relpath(f, ROOT), vd, t, type(e).__name__, str(e)[:120])
                tot["exc"] += 1
                continue
            d = q["differences"]
            tot["runs"] += 1
            if d:
                tot["bad"] += 1
                g = collections.Counter((x["before"]["rule"], x["before"]["action"], x["after"]["rule"], x["after"]["action"])
                                        for x in d)
                print(f"{len(d):4d} {os.path.relpath(f, ROOT)}{'@' + vd if vd else ''} -> {t}: " +
                      "; ".join(f"{n}x {a}/{b} => {c}/{e}" for (a, b, c, e), n in g.most_common(3)))
print(dict(tot))
