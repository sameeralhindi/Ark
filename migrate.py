"""Cross-vendor migrations: pick the right reader/writer, build the default interface map, run the conversion.

FortiGate -> FortiGate keeps the dedicated engine in convert.py (full config, hardware-aware). Every other pair goes
through model.py: source module read() -> Model -> target module write().
"""
import copy, html, importlib, re
import model
from model import ANY

VENDORS = {"fortigate": ("fortigate_ir", "FortiGate"), "sophos": ("sophos", "Sophos Firewall"), "asa": ("asa", "Cisco ASA")}

# Port names to offer when no backup of the new box was loaded (the engineer can also type any name).
DEFAULT_PORTS = {
    "fortigate": ["port1", "port2", "port3", "port4", "port5", "port6", "port7", "port8", "port9", "port10", "port11", "port12",
                  "port13", "port14", "port15", "port16", "wan1", "wan2", "dmz", "internal", "mgmt", "x1", "x2"],
    "sophos": [f"Port{i}" for i in range(1, 17)] + ["PortA", "PortB", "PortC", "PortD", "PortE", "PortF"],
    "asa": [f"GigabitEthernet0/{i}" for i in range(8)] + ["Management0/0", "TenGigabitEthernet0/0", "TenGigabitEthernet0/1"],
}
SOPHOS_ZONES = ["LAN", "WAN", "DMZ", "VPN", "WiFi"]


def module(vendor):
    """The vendor module, or None while it is not installed yet."""
    name = VENDORS.get(vendor, (None,))[0]
    if not name:
        return None
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def detect(data):
    """Vendor of an uploaded file: 'fortigate' | 'sophos' | 'asa' | ''."""
    if isinstance(data, bytes):
        if data[257:262] == b"ustar":
            return "sophos"
        text = data[:20000].decode("utf-8", "replace")
    else:
        text = data[:20000]
    t = text.lstrip("﻿ \r\n\t")
    if t.startswith("#config-version=") or t.startswith("config system ") or "\nconfig system global" in t[:5000]:
        return "fortigate"
    if t.startswith("<?xml") or "<Configuration" in t[:2000]:
        return "sophos"
    if re.search(r"^(: Saved|:\s*Hardware:|ASA Version|hostname \S+|interface (GigabitEthernet|Management|Ethernet|Port-channel|TenGigabitEthernet))",
                 t, re.M) or re.search(r"^access-list \S+ (extended|line|remark)", t, re.M):
        return "asa"
    return ""


LATER = {"asa"}          # vendors switched off until their converter is verified (Cisco ASA: later version)


def read(vendor, data, name=""):
    if vendor in LATER:
        raise ValueError(f"{VENDORS[vendor][1]} support comes in a later version of Ark.")
    mod = module(vendor)
    if mod is None:
        raise ValueError(f"{VENDORS[vendor][1]} files are not supported in this version yet.")
    return mod.read(data, name)


def guess_zone(i):
    """Sophos zone for a source interface: from its role / security level / name."""
    r, n, lvl = (i.get("role") or "").lower(), i["name"].lower(), i.get("level")
    if r == "wan" or lvl == 0 or re.search(r"wan|outside|internet|isp", n):
        return "WAN"
    if r == "dmz" or re.search(r"dmz", n) or (lvl is not None and 0 < lvl < 100):
        return "DMZ"
    if i.get("kind") == "tunnel" or re.search(r"vpn|ipsec|ssl", n):
        return "VPN"
    return "LAN"


def guess_level(i):
    z = guess_zone(i)
    return {"WAN": 0, "DMZ": 50, "VPN": 0}.get(z, 100)


def guess_nameif(i, taken):
    z = guess_zone(i)
    base = {"WAN": "outside", "DMZ": "dmz", "LAN": "inside"}.get(z, i["name"])
    n = re.sub(r"[^A-Za-z0-9_-]", "_", base)[:48] or "if"
    k, j = n, 2
    while k.lower() in taken:
        k = f"{n}{j}"
        j += 1
    taken.add(k.lower())
    return k


def used_interfaces(m):
    """Interfaces that carry configuration (an address, or used by a rule/route/NAT/zone/VPN)."""
    used = set()
    zones = {z["name"]: z["interfaces"] for z in m["zones"]}
    for r in m["rules"]:
        for x in r["src_if"] + r["dst_if"]:
            used |= set(zones.get(x, [x]))
    for r in m["routes"]:
        used.add(r["interface"])
    for n in m["nat"]:
        used |= {n["in_if"], n["out_if"]}
    for v in m["vpns"]:
        used.add(v["interface"])
    for z in m["zones"]:
        used |= set(z["interfaces"])
    return {i["name"] for i in m["interfaces"] if i["ip"] or i["mode"] != "static" or i["name"] in used}


def default_ifmap(src, tgt_vendor, tgt_ports):
    """First guess of where each source interface goes on the new box (the engineer reviews every row)."""
    out, taken_ports, taken_if = {}, set(), set()
    used = used_interfaces(src)
    names = list(tgt_ports or DEFAULT_PORTS.get(tgt_vendor, []))
    for i in src["interfaces"]:
        if i["kind"] in ("tunnel",) or i["name"] not in used:
            continue
        port = ""
        if i["kind"] == "physical":
            cand = i.get("physical_port") or i["name"]
            if cand in names and cand not in taken_ports:
                port = cand
        elif i["kind"] == "vlan" and i.get("parent"):
            port = ""                                    # filled from the parent below
        row = {"port": port, "zone": guess_zone(i), "level": guess_level(i), "nameif": guess_nameif(i, taken_if) if tgt_vendor == "asa" else ""}
        if port:
            taken_ports.add(port)
        out[i["name"]] = row
    by = {i["name"]: i for i in src["interfaces"]}
    for name, row in out.items():                        # VLAN: parent's new port + .vlan (FortiGate keeps its own name)
        i = by[name]
        if i["kind"] == "vlan" and not row["port"]:
            parent = out.get(i.get("parent"), {}).get("port")
            if parent:
                row["port"] = name if tgt_vendor == "fortigate" else f"{parent}.{i.get('vlan')}"
    return out


def interface_rows(m):
    used = used_interfaces(m)
    refs = {}
    zones = {z["name"]: z["interfaces"] for z in m["zones"]}
    for r in m["rules"]:
        for x in r["src_if"] + r["dst_if"]:
            for y in zones.get(x, [x]):
                refs[y] = refs.get(y, 0) + 1
    for r in m["routes"]:
        refs[r["interface"]] = refs.get(r["interface"], 0) + 1
    return [{"name": i["name"], "kind": i["kind"], "ip": i["ip"] or (i["mode"] if i["mode"] != "static" else ""),
             "zone": i.get("zone") or next((z["name"] for z in m["zones"] if i["name"] in z["interfaces"]), ""),
             "role": i.get("role", ""), "level": i.get("level"), "port": i.get("physical_port", ""), "vlan": i.get("vlan"),
             "parent": i.get("parent", ""), "description": i.get("description", ""), "refs": refs.get(i["name"], 0),
             "used": i["name"] in used, "enabled": i.get("enabled", True)} for i in m["interfaces"]]


SECTIONS = ("interfaces", "routes", "objects", "rules", "nat", "vpn", "users", "dhcp")


def options(src_vendor, tgt_vendor, opts=None):
    """Conversion options (docs/features-api.md) with the pair's defaults for missing keys; unknown keys dropped."""
    o, ff = dict(opts or {}), src_vendor == tgt_vendor == "fortigate"
    flag = lambda k, d: d if o.get(k) is None else bool(o[k])
    try:
        start = max(1, int(o.get("policy_index_start") or 1))
    except (TypeError, ValueError):
        start = 1
    sk = o.get("skip_sections") if isinstance(o.get("skip_sections"), list) else []
    return {"skip_sections": [x for x in dict.fromkeys(map(str, sk)) if x in SECTIONS],
            "discard_unref": flag("discard_unref", not ff), "iface_disabled": flag("iface_disabled", not ff),
            "keep_names": flag("keep_names", False),
            "nat_mode": o.get("nat_mode") if o.get("nat_mode") in ("safe", "linked") else ("linked" if tgt_vendor == "sophos" else "safe"),
            "policy_index_start": start, "fallback_iface": str(o.get("fallback_iface") or "")[:60].strip(),
            "hairpin_discard": flag("hairpin_discard", False)}


OPTION_KEYS = set(options("", ""))
LIVE = {"skip_sections", "discard_unref", "fallback_iface", "hairpin_discard"}   # prepare() / run() apply these for any writer
LIVE_SECTIONS = ("routes", "rules", "nat", "vpn", "users")                     # sections prepare() can leave out


def live(src_vendor, tgt_vendor):
    """(option keys, sections) that change the output today. A writer adds its own with a module-level
    OPTIONS = {"keep_names", "skip:interfaces", ...}. FortiGate -> FortiGate: convert.py honours only the CLI section skip."""
    if src_vendor == tgt_vendor == "fortigate":
        return {"skip_sections"}, list(SECTIONS)
    w = set(getattr(module(tgt_vendor), "OPTIONS", ()) or ())
    return LIVE | (w & OPTION_KEYS), [x for x in SECTIONS if x in LIVE_SECTIONS or "skip:" + x in w]


def applied(src_vendor, tgt_vendor, opts):
    """-> (options that take effect, warn notes for the ones set away from their default that cannot apply yet)."""
    o, d = options(src_vendor, tgt_vendor, opts), options(src_vendor, tgt_vendor)
    keys, secs = live(src_vendor, tgt_vendor)
    off = [k for k in o if k not in keys and o[k] != d[k]] + [f"skip {x}" for x in o["skip_sections"] if x not in secs]
    o = {k: v for k, v in o.items() if k in keys}
    if "skip_sections" in o:
        o["skip_sections"] = [x for x in o["skip_sections"] if x in secs]
    return o, [{"level": "warn", "area": "options", "msg": f"Option {k} is not applied for this pair yet; the output is as "
                "without it."} for k in off]


def check(opts):
    """ValueError for an unknown option or a value of the wrong type (the API answers 400; options() itself is lenient)."""
    if not isinstance(opts, dict):
        raise ValueError("opts must be an object.")
    for k, v in opts.items():
        bad = k not in OPTION_KEYS or v is not None and (
            (k == "skip_sections" and (not isinstance(v, list) or any(x not in SECTIONS for x in v))) or
            (k in ("discard_unref", "iface_disabled", "keep_names", "hairpin_discard") and not isinstance(v, bool)) or
            (k == "nat_mode" and v not in ("safe", "linked")) or
            (k == "policy_index_start" and (type(v) is not int or v < 1)) or (k == "fallback_iface" and not isinstance(v, str)))
        if bad:
            raise ValueError(f"Option {k}: " + ("unknown option." if k not in OPTION_KEYS else "wrong value."))


def prepare(src_model, o, decisions=None):
    """A COPY of the source with the engineer's choices applied (rule decisions, sections not carried, hairpins,
    unreferenced objects), so they work before the writers learn the options. Every drop gets a ledger row."""
    import analyze
    m = copy.deepcopy(src_model)
    m["ledger"], skip, dec = [], set(o["skip_sections"]), {str(k): v for k, v in (decisions or {}).items()}
    keep = []
    for r in m["rules"]:
        d, rid = dec.get(str(r["id"])), str(r["id"])
        if "rules" in skip:
            model.ledger(m, "rule", rid, "skipped", "not selected (firewall rules unticked)")
        elif d == "skip":
            model.ledger(m, "rule", rid, "skipped", "engineer chose: do not migrate")
        elif o["hairpin_discard"] and len(r["src_if"]) == 1 and r["src_if"] == r["dst_if"] and r["src_if"][0] != ANY:
            model.ledger(m, "rule", rid, "skipped", f"hairpin rule ({r['src_if'][0]} to itself) discarded by option")
        else:
            if d == "disabled" and r.get("enabled", True):
                r["enabled"] = False
                model.ledger(m, "rule", rid, "disabled", "engineer chose: migrate disabled", "Enable it on the target when checked.")
            keep.append(r)
    m["rules"] = keep
    for sec, lst, kind, why in (("routes", "routes", "route", "static routes"), ("nat", "nat", "nat", "NAT"),
                                ("vpn", "vpns", "vpn", "VPN")):
        if sec in skip:
            for x in m[lst]:
                model.ledger(m, kind, model.key_of(kind, x), "skipped", f"not selected ({why} unticked)")
            m[lst] = []
    if "nat" in skip:
        for r in m["rules"]:
            r["nat"], r["pool"] = False, ""
    if "users" in skip:
        for u in m["users"]:
            model.ledger(m, "user", u, "skipped", "not selected (users unticked)")
        m["users"] = []
    if o["discard_unref"]:
        analyze.discard(m, analyze.unreferenced(m), "not referenced")
    return m


def _mentions(notes, names):
    """name -> [notes that mention it] (token match; names with spaces by substring)."""
    names = set(names)
    spaced = [n for n in names if re.search(r"\s", n)]
    out = {}
    for n in notes:
        msg = n.get("msg") or ""
        toks = set(re.split(r"[\s,;:()'\"]+", msg))
        toks |= {t.rstrip(".") for t in toks}
        for t in (toks & names) | {x for x in spaced if x in msg}:
            out.setdefault(t, []).append(n)
    return out


GONE = re.compile(r"not written|not converted|not created|cannot be written|could not be written|left out|was not applied", re.I)
NO_EQUIV = re.compile(r"no equivalent|not supported|has no \S+ equivalent|IPv6", re.I)
READER_TAG = re.compile(r"^(Policy|Rule|Address|Address group|Service|Service group|Interface|IPsec tunnel|IPsec connection|"
                        r"Central SNAT rule|NAT rule|Route|IPv6 route|Blackhole route|VIP)\s+'?([^'\s:]+)'?")
AREA_KIND = {"policy": "rule", "rules": "rule", "rule": "rule", "address": "address", "addresses": "address",
             "service": "service", "services": "service", "interface": "interface", "interfaces": "interface",
             "vpn": "vpn", "nat": "nat", "route": "route", "routes": "route", "zone": "zone", "zones": "zone",
             "schedule": "schedule", "user": "user"}


def _emitted(files, tgt_vendor):
    text = "".join(f["content"] for f in files if isinstance(f.get("content"), str))
    if tgt_vendor == "sophos":
        return lambda n: f"<Name>{html.escape(n, quote=False)}</Name>" in text
    return lambda n: f'edit "{n}"' in text or f"edit {n}\n" in text


def infer_ledger(m, out, tgt_vendor, ifmap):
    """Ledger rows for objects the writer did not report itself (until writers add rows): from the output text, the
    writer's notes and the model. Stays honest: an object the output does not hold is never called converted."""
    rows, wn = [], out.get("notes") or []
    has = _emitted(out.get("files") or [], tgt_vendor)
    rule_tag = lambda r: (f"Rule {r['id']} ", f"Rule {r['id']}:", f"Rule '{r.get('name') or 'rule ' + str(r['id'])}'")
    by = _mentions(wn, [o["name"] for k in ("addresses", "addr_groups", "services", "svc_groups", "nat", "vpns", "zones",
                                            "interfaces") for o in m[k]] + [r["dst"] for r in m["routes"]])
    todo = lambda msg: "Map its interfaces, or create it by hand." if "not mapped" in msg else "Create it on the target by hand."
    renamed = dict(p for n in wn if n.get("area") == "names" for p in _pairs(n["msg"]))

    def row(kind, name, status, reason="", action="", target=""):
        rows.append({"kind": kind, "name": str(name), "status": status, "reason": reason, "action": action,
                     "target": target, "line": None})
        return rows[-1]

    def from_notes(kind, name, notes, written, target=""):
        bad = [n for n in notes if GONE.search(n["msg"])]
        if any("DISABLED" in n["msg"] for n in notes):
            return row(kind, name, "disabled", next(n["msg"] for n in notes if "DISABLED" in n["msg"]), "Fix, then enable it.", target)
        if "RANDOM" in " ".join(n["msg"] for n in notes):
            return row(kind, name, "partial", "written with a random pre-shared key", "Enter the real key on the target.", target)
        if written:
            new = renamed.get(name, "")
            return row(kind, name, "changed" if new else "converted", f"renamed to {new}" if new else "", "", new or target)
        if any("no written rule uses" in n["msg"] for n in notes):
            return row(kind, name, "skipped", "not used by any written rule")
        if bad:
            st = "unsupported" if NO_EQUIV.search(bad[0]["msg"]) else "manual"
            return row(kind, name, st, bad[0]["msg"], todo(bad[0]["msg"]))
        return None

    for r in m["rules"]:
        notes = [n for n in wn if any(t in n["msg"] for t in rule_tag(r))]
        gone = [n for n in notes if GONE.search(n["msg"]) and "left out of" not in n["msg"]]
        if any("DISABLED" in n["msg"] for n in notes):
            from_notes("rule", r["id"], notes, True)
        elif gone:
            row("rule", r["id"], "unsupported" if NO_EQUIV.search(gone[0]["msg"]) else "manual", gone[0]["msg"],
                todo(gone[0]["msg"]))
        elif r.get("profiles"):
            row("rule", r["id"], "partial", "security profiles not carried: " + ", ".join(r["profiles"].values()),
                "Add the profiles on the target.")
        else:
            row("rule", r["id"], "converted" if r.get("enabled", True) else "disabled",
                "" if r.get("enabled", True) else "disabled in the source")
    for kind, lst in (("address", "addresses"), ("addr_group", "addr_groups"), ("service", "services"),
                      ("svc_group", "svc_groups"), ("nat", "nat"), ("vpn", "vpns")):
        for o in m[lst]:
            nm = o["name"]
            if from_notes(kind, nm, by.get(nm, []), has(nm) or has(renamed.get(nm, "\0"))) is None:
                if tgt_vendor == "fortigate" and kind not in ("vpn",):
                    row(kind, nm, "skipped", "not used by any written rule (FortiGate output carries only what rules use)")
                else:
                    row(kind, nm, "manual", "not in the output; see the notes", "Create it on the target if needed.")
    for i in m["interfaces"]:
        port = (ifmap.get(i["name"]) or {}).get("port", "")
        if not port:
            row("interface", i["name"], "skipped", "left out in the port map")
            continue
        bad = [n for n in by.get(i["name"], []) if n.get("area") in ("interface", "interfaces")
               and (GONE.search(n["msg"]) or "by hand" in n["msg"])]
        if bad:
            row("interface", i["name"], "manual", bad[0]["msg"], "Create it on the target by hand.", port)
        else:
            row("interface", i["name"], "changed" if port != i["name"] else "converted",
                f"mapped to {port}" if port != i["name"] else "", "", port)
    for z in m["zones"]:
        if tgt_vendor == "sophos":
            row("zone", z["name"], "changed", "rules use the zone chosen per interface in the map")
        else:
            gone = [n for n in by.get(z["name"], []) if n.get("area") in ("zone", "zones") and "not written" in n["msg"]]
            row("zone", z["name"], "skipped" if gone else "converted", gone[0]["msg"] if gone else "")
    for r in m["routes"]:
        bad = [n for n in by.get(r["dst"], []) if n.get("area") in ("route", "routes") and GONE.search(n["msg"])]
        k = model.key_of("route", r)
        row("route", k, "manual" if bad else "converted", bad[0]["msg"] if bad else "", "Add it on the target." if bad else "")
    for u in m.get("users") or []:
        row("user", u, "manual", "users and groups are not migrated (names only)", "Create them on the target.")
    for n in m.get("notes") or []:                       # what the reader dropped before the model (no object to list)
        if n.get("level") in ("error", "warn") and re.search(r"not converted|not read", n.get("msg", ""), re.I):
            t = READER_TAG.match(n["msg"])
            row(AREA_KIND.get(n.get("area"), "other"), t.group(2) if t else n.get("area", ""),
                "unsupported" if NO_EQUIV.search(n["msg"]) else "manual", n["msg"], "Recreate it on the target if needed.")
    return rows


RANK = {s: i for i, s in enumerate(("ignored", "converted", "changed", "partial", "disabled", "manual", "unsupported", "skipped"))}


def merge_ledger(*sources):
    """One row per (kind, name): later sources win (prepare > writer > reader > inferred); within one source the more
    serious status wins. Rows without a name (reader 'ignored' lines) are all kept."""
    best, order, loose = {}, [], []
    for pri, rows in enumerate(sources):
        for r in rows or []:
            if not r.get("name"):
                loose.append(r)
                continue
            k = (r["kind"], str(r["name"]))
            cur = best.get(k)
            if cur is None:
                order.append(k)
            if cur is None or (pri, RANK.get(r["status"], 0)) >= (cur[0], RANK.get(cur[1]["status"], 0)):
                best[k] = (pri, dict(r, name=str(r["name"])))
    return [best[k][1] for k in order] + loose


def _pairs(msg):
    """'Renamed ...: a -> b, c -> d ...' (FortiGate) or '...: a -> b; c -> d.' (Sophos) -> [(a, b)]."""
    text = re.sub(r"(\s*\.\.\.)?\.?\s*$", "", msg.split("): ", 1)[-1])
    return [tuple(p.split(" -> ", 1)) for p in re.split(r"; |, ", text) if " -> " in p]


def renames_from(m, out):
    rn = {}
    for src in (m.get("renames") or {}, out.get("renames") or {}):
        for k, d in src.items():
            rn.setdefault(k, {}).update(d)
    for n in out.get("notes") or []:
        if n.get("area") == "names":
            for a, b in _pairs(n["msg"]):
                rn.setdefault("object", {}).setdefault(a, b)
    return rn


def run(src_model, tgt_vendor, ifmap, opts=None, vpn_keys=None, decisions=None):
    """-> {"files", "notes", "stats", "problems", "ledger", "renames", "options", "unparsed", "report_ready"}"""
    if tgt_vendor in LATER:
        raise ValueError(f"{VENDORS[tgt_vendor][1]} support comes in a later version of Ark.")
    mod = module(tgt_vendor)
    if mod is None:
        raise ValueError(f"Writing {VENDORS[tgt_vendor][1]} files is not supported in this version yet.")
    raw = dict(opts or {})
    opt = options(src_model.get("vendor", ""), tgt_vendor, raw)
    use, extra = applied(src_model.get("vendor", ""), tgt_vendor, raw)
    opt["skip_sections"] = use.get("skip_sections", [])
    m = prepare(src_model, opt, decisions)
    o = dict(raw, **opt)
    o["ifmap"] = {k: v for k, v in (ifmap or {}).items() if v and v.get("port")}
    if opt["fallback_iface"]:                            # unmapped interfaces go to the fallback port, each one logged
        for i in m["interfaces"]:
            if i["name"] in used_interfaces(m) and i["name"] not in o["ifmap"] and i["kind"] != "tunnel":
                o["ifmap"][i["name"]] = {"port": opt["fallback_iface"], "zone": guess_zone(i), "level": guess_level(i), "nameif": ""}
                extra.append({"level": "warn", "area": "interfaces", "msg": f"{i['name']} was not mapped and goes to the "
                              f"fallback port {opt['fallback_iface']}; check every rule and route on it."})
    if vpn_keys:
        o["vpn_keys"] = dict(vpn_keys)                   # into the writer only; never into notes, ledger or report
    out = mod.write(m, o)
    written = keys_written(out, vpn_keys)
    notes = list(src_model.get("notes", [])) + list(m.get("notes", [])[len(src_model.get("notes", [])):]) \
        + extra + list(out.get("notes", []))
    order = {"error": 0, "warn": 1, "info": 2}
    seen, uniq = set(), []
    for n in notes:
        k = (n.get("level"), n.get("msg"))
        if k not in seen:
            seen.add(k)
            uniq.append(n)
    uniq.sort(key=lambda n: order.get(n.get("level"), 3))
    led = merge_ledger(infer_ledger(m, out, tgt_vendor, o["ifmap"]), src_model.get("ledger"), out.get("ledger"),
                       m["ledger"])
    dis = [x for x in led if x["kind"] == "rule" and x["status"] == "disabled"
           and x["reason"] not in ("disabled in the source", "engineer chose: migrate disabled")]
    if dis:                                              # F5: once per run
        uniq.insert(0, {"level": "warn", "area": "rules", "msg": f"{len(dis)} rules were written disabled because they use "
                        "features this target cannot express. Until you handle them, traffic they would have allowed or "
                        "blocked is not covered. Add an explicit deny where the source relied on one."})
    return {"files": out.get("files", []), "notes": uniq, "stats": out.get("stats", {}), "problems": model.validate(src_model),
            "ledger": led, "renames": renames_from(m, out), "options": use, "unparsed": list(src_model.get("unparsed") or []),
            "vpn_keys": written, "report_ready": True}


def keys_written(out, keys):
    """{tunnel: True if the output holds its typed key}. The writer may say so itself (out["vpn_keys"]: names written);
    else the files are searched. Only names leave this function."""
    if not keys:
        return {}
    if isinstance(out.get("vpn_keys"), (list, set, dict)):
        return {t: t in out["vpn_keys"] for t in keys}
    blobs = [c if isinstance(c, bytes) else str(c).encode("utf-8") for c in (f.get("content") for f in out.get("files") or [])]
    return {t: any(v in b for b in blobs for v in {k.encode("utf-8"), html.escape(k).encode("utf-8")}) for t, k in keys.items()}
