import sys, json, collections
sys.path.insert(0, "."); sys.path.insert(0, "tools")
import fgt, make_schema as m
S = m._load()
import glob
for f, ver in (("samples/Baseline*", "v7.4.11"), ("samples/Backup*", "v7.0.19")):
    fn = glob.glob(f)[0]
    root = fgt.parse(open(fn, encoding="utf-8", errors="replace").read())
    bad, newer, unk_path, unk_key = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    n = 0
    for nd in root.walk():
        if nd.kind != "line" or nd.cmd not in ("set", "unset", "append"): continue
        n += 1
        p = nd.path()
        if p.startswith("vdom"): p = p
        r = m.valid(p, nd.key, ver, S)
        if r is False: bad[(p, nd.key)] += 1
        elif r is None:
            (unk_key if p in S["paths"] else unk_path)[(p, nd.key)] += 1
        if ver == "v7.0.19" and r is True and m.valid(p, nd.key, "v7.4.11", S) is False: newer[(p, nd.key)] += 1
    print("==", f, ver, "lines", n)
    print("invalid for this version:", len(bad)); [print("  ", k, c) for k, c in sorted(bad.items())[:80]]
    if newer: print("valid 7.0.19 but not 7.4.11:", len(newer)); [print("  ", k, c) for k, c in sorted(newer.items())]
    print("unknown path:", len({k[0] for k in unk_path}), "paths,", sum(unk_path.values()), "lines"); 
    for p in sorted({k[0] for k in unk_path})[:60]: print("   P", p)
    print("unknown key in known path:", len(unk_key)); [print("  ", k, c) for k, c in sorted(unk_key.items())[:100]]
