"""Batch migration (feature 6): many source files to one target vendor, one zip back.

Per input file a folder with the writer's output files, report.html (post-migration report) and report.json; plus
summary.csv for the whole batch. Each file goes through migrate.detect / read / default_ifmap(suggest=True) / run like a
single migration with no backup of the new box. An optional ark-ifmap.txt applies to every file; interfaces it does not
name get Ark's suggestion. A file that fails is listed in summary.csv and the rest still run.

CLI: python batch.py <target> <files...> [--map ark-ifmap.txt] [-o out.zip]
"""
import argparse, io, os, re, sys, zipfile
import analyze, convert, migrate, model, report, support

SUMMARY = ("file", "vendor", "rules", "converted", "changed", "disabled", "manual", "skipped", "errors", "notes", "differences")
SAMPLES = 1000           # equivalence flows per file (the single-file Review check samples 5000)
GROUP = {"partial": "changed", "unsupported": "manual"}          # summary columns per rule ledger status
UNSAFE = re.compile(r'[\\/:*?"<>|\x00-\x1f\x7f]')
RESERVED = re.compile(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?")      # Windows device names, any extension
UNUSED = "map-unused.txt"                                        # zip entry: map lines no file had an interface for


def safe(name, default="file"):
    """A zip entry name part: no folders, no '..', no characters or device names Windows refuses (names come from
    uploads and hostnames); trailing dots and spaces dropped, as Windows would."""
    n = re.sub(r"^\.+", "_", UNSAFE.sub("_", str(name)).strip())[:120].rstrip(". ")
    return ("_" + n if RESERVED.fullmatch(n) else n) or default


def decode(data):
    """Same as app.decode: UTF-8 (BOM dropped), else Latin-1."""
    data = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def parse_ifmap(text):
    """ark-ifmap.txt (report.ifmap_txt, the Map page's Export) -> {source: {port, zone?, nameif?, level?}}.
    Same rules as the page's parseIfmap: '#' comments, '-' = leave out. ValueError lists the lines it cannot use."""
    out, bad = {}, []
    for n, ln in enumerate((text or "").splitlines(), 1):
        s = ln.split("#", 1)[0].strip()
        if not s:
            continue
        x = re.match(r"^(.+?)\s*->\s*(.*)$", s)
        parts = x.group(2).split() if x else []
        port = parts.pop(0) if parts and "=" not in parts[0] else ""
        kv = {k.lower(): v for k, _, v in (p.partition("=") for p in parts)}
        if not x or re.search(r"[\x00-\x1f\x7f]", port + kv.get("nameif", "")):   # a control character would add a command
            bad.append(f"line {n}: {s[:80]}")
            continue
        row = {"port": "" if port == "-" else port[:60]}
        if kv.get("zone"):
            row["zone"] = re.sub(r"[^A-Za-z0-9_]", "_", kv["zone"])[:60]
        if kv.get("nameif"):
            row["nameif"] = kv["nameif"][:48]
        if kv.get("level", "").isdigit():
            row["level"] = min(100, int(kv["level"]))
        out[x.group(1).strip()] = row
    if bad:
        raise ValueError("Interface map: cannot use " + "; ".join(bad[:10]) + (" ..." if len(bad) > 10 else ""))
    return out


def ifmap_for(m, tgt, fixed):
    """The map file's rows for this source's interfaces; every other used interface gets Ark's suggestion (ports the
    map file takes are not suggested again; VLANs the file does not name follow their parent's new port)."""
    by = {i["name"]: i for i in m["interfaces"]}
    mine = {k: v for k, v in (fixed or {}).items() if k in by}
    taken = {v["port"] for v in mine.values() if v["port"]}
    out = migrate.default_ifmap(m, tgt, [p for p in migrate.DEFAULT_PORTS.get(tgt, []) if p not in taken], suggest=True)
    for k, v in mine.items():
        base = out.get(k) or {"port": "", "zone": migrate.target_zone(by[k], tgt, m.get("vendor", "")), "level": None,
                              "nameif": ""}
        out[k] = dict(base, **v)
    taken = {v["port"].lower() for k, v in out.items() if v.get("port") and not (k not in mine and by[k]["kind"] == "vlan"
                                                                                  and by[k].get("parent") in mine)}
    for k, row in out.items():
        i = by[k]
        if k not in mine and i["kind"] == "vlan" and i.get("parent") in mine:
            p = mine[i["parent"]]["port"]
            row["port"] = migrate.vlan_port(i, p, tgt, taken) if p and (i.get("vlan") or tgt == "fortigate") else ""
    return out


def _version():
    try:
        import app                                       # lazy: app may import this module
        return app.VERSION
    except Exception:
        return ""


def _ctx(name, v, tgt, m, text, ifmap, r):
    """The post-migration report context (what app.report_ctx builds for one loaded file)."""
    counts, conf = support.model_counts(m), None
    if v == "fortigate" and text.lstrip("﻿").startswith("#config-version="):
        try:
            conf = convert.load(text, name)
            counts = {**support.fgt_counts(conf), **counts}
        except ValueError:
            conf = None
    elif v == "asa":
        counts = {**counts, **support.asa_counts(text)}
    enc, plain = set(), set()
    for e in conf.entries("vpn ipsec phase1-interface") if conf is not None else []:
        k = e.get("psksecret") or []
        if k:                                            # which tunnels hold a key, never the key
            (enc if k[0] == "ENC" else plain).add(e.name)
    names = migrate.VENDORS
    return {"kind": "post", "meta": {"ark": _version(), "src_vendor": v, "tgt_vendor": tgt, "src_label": names[v][1],
                                     "tgt_label": names[tgt][1], "hostname": m.get("hostname") or "",
                                     "model": m.get("model") or "", "version": m.get("version") or "", "file": name,
                                     "tgt_file": ""},
            "counts": model.counts(m), "counts_extra": counts, "stats": r.get("stats") or {},
            "support": support.rows(v, tgt, counts) if (v, tgt) in support.SUPPORT else [],
            "options": r.get("options") or {}, "ifmap": ifmap, "ledger": r["ledger"], "renames": r.get("renames") or {},
            "merged": [], "decisions": {}, "notes": r["notes"], "analysis": analyze.analyze(m),
            "unparsed": r.get("unparsed") or [],
            "hits": {str(x["id"]): x["hits"] for x in m["rules"] if x.get("hits") is not None},
            "vpns": report.vpn_rows(m, {}, enc, plain), "review": None,
            "secrets": [x for x in convert.secret_list(conf) if x["field"] != "psksecret"][:500]
            if conf is not None and tgt != "fortigate" else [], "diff": []}


def _notes(r, ifmap):
    """What the rule counts do not show: VDOMs / contexts not read, interfaces with no port (their rules are written
    disabled), other items left to do by hand."""
    left = [x["name"] for x in r["ledger"] if x["kind"] == "other" and re.match(r"(VDOM|context) ", x["name"])]
    un = sorted(k for k, x in (ifmap or {}).items() if not x.get("port"))
    hand = sum(1 for x in r["ledger"] if x["kind"] != "rule" and x["name"] not in left
               and x["status"] in ("manual", "unsupported"))
    return "; ".join(([f"not read: {', '.join(left)}"] if left else []) +
                     ([f"{len(un)} interface(s) not mapped (rules on them disabled): {', '.join(un[:8])}" +
                       (" ..." if len(un) > 8 else "")] if un else []) +
                     ([f"{hand} other item(s) manual/unsupported"] if hand else []))


def _equiv(m, tgt, r, ifmap):
    """simulate.equivalence of one file against its re-read output; None when the check itself fails (never the file)."""
    try:
        return migrate.equivalence(m, tgt, r["files"], ifmap, SAMPLES, vdom=m.get("vdom") or "", ledger=r["ledger"])
    except Exception:
        return None


def _row(name, v, m, r, ifmap=None, eq=None):
    st = {}
    for x in r["ledger"]:
        if x["kind"] == "rule":
            k = GROUP.get(x["status"], x["status"])
            st[k] = st.get(k, 0) + 1
    return [name, v, len(m["rules"])] + [st.get(k, 0) for k in SUMMARY[3:8]] + \
        [sum(1 for n in r["notes"] if n.get("level") == "error"), _notes(r, ifmap),
         "" if eq is None else f"{len(eq['differences'])} of {eq['checked']} sampled flows" + report.cause_text(eq)]


def run(files, target_vendor, ifmap_text=None, opts=None):
    """files: [path] or [(name, bytes)]. -> zip bytes: <file>/<outputs>, <file>/report.html, <file>/report.json,
    summary.csv (rule counts per ledger status; partial counts as changed, unsupported as manual; errors = error notes,
    or why the file failed; notes = VDOMs/contexts not read, unmapped interfaces, other manual items; differences =
    the equivalence check, sampled, not exhaustive, with how many are unexplained / shared zone / in the ledger) and, when map
    lines named no interface of any file, map-unused.txt. ValueError for an unknown target, bad options or an unusable
    map line."""
    if target_vendor not in migrate.VENDORS:
        raise ValueError(f"Unknown target {target_vendor!r}: one of {', '.join(migrate.VENDORS)}.")
    opts = dict(opts or {})
    migrate.check(opts)
    fixed = parse_ifmap(ifmap_text) if ifmap_text else {}
    buf, rows, used, hit = io.BytesIO(), [], set(), set()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            name = os.path.basename((f if isinstance(f, str) else str(f[0])).replace("\\", "/"))
            d = base = safe(os.path.splitext(name)[0])
            i = 2
            while d.lower() in used:                     # two inputs with one name: fw, fw_2
                d, i = f"{base}_{i}", i + 1
            used.add(d.lower())
            v = ""
            try:
                if isinstance(f, str):
                    with open(f, "rb") as fh:
                        data = fh.read()
                else:
                    data = f[1]
                v = migrate.detect(data)
                if not v:
                    raise ValueError("not recognised as a firewall configuration")
                text = "" if v in migrate.BYTES_IN else decode(data)
                m = migrate.read(v, data if v in migrate.BYTES_IN else text, name, opts)
                ifmap = ifmap_for(m, target_vendor, fixed)
                hit |= {i["name"] for i in m["interfaces"]} & set(fixed)
                r = migrate.run(m, target_vendor, ifmap, opts)
                c = _ctx(name, v, target_vendor, m, text, ifmap, r)
                c["equivalence"] = eq = _equiv(m, target_vendor, r, ifmap)
                for o in r["files"]:
                    z.writestr(f"{d}/{safe(o['name'])}", o["content"])
                z.writestr(f"{d}/report.html", report.mig_html(c))
                z.writestr(f"{d}/report.json", report.report_json(c))
                rows.append(_row(name, v, m, r, ifmap, eq))
            except Exception as e:                       # one bad file never stops the batch; its row says why
                rows.append([name, v, "", "", "", "", "", "", f"failed: {type(e).__name__}: {e}"[:300], "", ""])
        z.writestr("summary.csv", report.csv_text(SUMMARY, rows))
        if set(fixed) - hit:                             # a map line no file has the interface for: say so
            z.writestr(UNUSED, "Map lines that matched no interface in any file (not applied):\n" +
                       "".join(f"{k}\n" for k in sorted(set(fixed) - hit)))
    return buf.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(prog="batch.py", description="Migrate many firewall files to one target vendor.")
    p.add_argument("target", choices=list(migrate.VENDORS))
    p.add_argument("files", nargs="+")
    p.add_argument("--map", help="ark-ifmap.txt for every file (other interfaces: Ark's suggestion)")
    p.add_argument("-o", "--out", default="ark-batch.zip")
    a = p.parse_args(argv)
    try:
        text = None
        if a.map:
            with open(a.map, encoding="utf-8-sig") as f:
                text = f.read()
        z = run(a.files, a.target, text)
    except (OSError, ValueError) as e:
        print(f"batch.py: {e}", file=sys.stderr)
        return 2
    with open(a.out, "wb") as f:
        f.write(z)
    zf = zipfile.ZipFile(io.BytesIO(z))
    print(zf.read("summary.csv").decode("utf-8").rstrip())
    if UNUSED in zf.namelist():
        print(zf.read(UNUSED).decode("utf-8").rstrip(), file=sys.stderr)
    print(f"-> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
