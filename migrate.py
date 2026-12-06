"""Cross-vendor migrations: pick the right reader/writer, build the default interface map, run the conversion.

FortiGate -> FortiGate keeps the dedicated engine in convert.py (full config, hardware-aware). Every other pair goes
through model.py: source module read() -> Model -> target module write().
"""
import copy, html, importlib, io, ipaddress, re, tarfile
import model, names
from model import ANY

VENDORS = {"fortigate": ("fortigate_ir", "FortiGate"), "sophos": ("sophos", "Sophos Firewall"), "asa": ("asa", "Cisco ASA"),
           "paloalto": ("paloalto", "Palo Alto PAN-OS"), "huawei": ("huawei", "Huawei USG"), "sonicwall": ("sonicwall", "SonicWall")}
# detect(): a module's own detect() in this order. FortiGate first; PAN-OS before Sophos (both XML); SonicWall and Huawei
# before ASA, whose loose fallback below ('hostname x', 'interface GigabitEthernet...') would otherwise take their text.
DETECT_ORDER = ("fortigate", "paloalto", "sophos", "sonicwall", "huawei", "asa")
BYTES_IN = ("sophos", "huawei")      # read() takes the raw upload: Sophos .tar, Huawei vrpcfg.zip

# Port names to offer when no backup of the new box was loaded (the engineer can also type any name).
DEFAULT_PORTS = {
    "fortigate": ["port1", "port2", "port3", "port4", "port5", "port6", "port7", "port8", "port9", "port10", "port11", "port12",
                  "port13", "port14", "port15", "port16", "wan1", "wan2", "dmz", "internal", "mgmt", "x1", "x2"],
    "sophos": [f"Port{i}" for i in range(1, 17)] + ["PortA", "PortB", "PortC", "PortD", "PortE", "PortF"],
    "asa": [f"GigabitEthernet0/{i}" for i in range(8)] + ["Management0/0", "TenGigabitEthernet0/0", "TenGigabitEthernet0/1"],
    "paloalto": [f"ethernet1/{i}" for i in range(1, 17)],
    "huawei": ["GigabitEthernet0/0/0"] + [f"GigabitEthernet1/0/{i}" for i in range(16)],
    "sonicwall": [f"X{i}" for i in range(16)] + ["MGMT"],
}
# The port a new box ships with for the internet link and for the inside network: (WAN, LAN).
USUAL_PORTS = {"fortigate": ("wan1", "internal"), "sophos": ("Port2", "Port1"), "asa": ("GigabitEthernet0/0", "GigabitEthernet0/1"),
               "paloalto": ("ethernet1/1", "ethernet1/2"), "huawei": ("GigabitEthernet1/0/0", "GigabitEthernet1/0/1"),
               "sonicwall": ("X1", "X0")}
# A source loopback becomes a new loopback on targets that have them (Sophos and SonicWall have none).
LOOPBACK = {"fortigate": "{name}", "paloalto": "loopback.{n1}", "huawei": "LoopBack{n}", "asa": "Loopback{n}"}
NO_LOOPBACK = {"sophos": "Sophos Firewall", "sonicwall": "SonicWall"}
MGMT = re.compile(r"(?i)^(mgmt\d*|management\d*(/\d+)*|ha-?mgmt\d*|GigabitEthernet0/0/0)$")   # never suggested for traffic
SOPHOS_ZONES = ["LAN", "WAN", "DMZ", "VPN", "WiFi"]
ZONES = {"sophos": SOPHOS_ZONES, "paloalto": ["trust", "untrust", "dmz"], "huawei": ["trust", "untrust", "dmz"],
         "sonicwall": ["LAN", "WAN", "DMZ", "WLAN"]}     # zone choices on the Map page; targets without zones: none
_TRUST = {"LAN": "trust", "WAN": "untrust", "DMZ": "dmz"}      # PAN-OS / Huawei names for guess_zone's answer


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
    """Vendor of an uploaded file: a VENDORS key or ''. Each module's own detect() first (DETECT_ORDER), then loose
    fallbacks for odd FortiGate / Sophos / ASA files."""
    if isinstance(data, bytes):
        if data[257:262] == b"ustar":
            return "sophos"
        if data[:4] == b"PK\x03\x04":                    # Huawei vrpcfg.zip (the module looks inside)
            return "huawei" if _detect("huawei", data) else ""
        data = data[:300000].decode("utf-8", "replace")
    for v in DETECT_ORDER:
        if _detect(v, data[:300000]):
            return v
    t = data[:20000].lstrip("﻿ \r\n\t")
    if t.startswith("#config-version=") or t.startswith("config system ") or "\nconfig system global" in t[:5000]:
        return "fortigate"
    if t.startswith("<?xml") or "<Configuration" in t[:2000]:
        return "sophos"
    if re.search(r"^\s*sysname \S", t, re.M):          # Huawei VRP (a router or switch config): never an ASA
        return ""
    if re.search(r"^(: Saved|:\s*Hardware:|ASA Version|hostname \S+|interface (GigabitEthernet|Management|Ethernet|Port-channel|TenGigabitEthernet))",
                 t, re.M) or re.search(r"^access-list \S+ (extended|line|remark)", t, re.M):
        return "asa"
    return ""


def _detect(vendor, data):
    """The vendor module's own detect(); False when it is missing or fails on odd input."""
    try:
        return bool(module(vendor).detect(data))
    except Exception:                                    # a detector must never stop the upload
        return False


LATER = set()            # vendors switched off until their converter is verified

# ASA reader options (docs/features-api.md "Cisco ASA stage"): a change re-reads the source (app.reread)
READ_OPTS = {"asa_default_allow": False, "asa_unref_acls": False, "asa_inline_groups": True, "extra_routes": []}
MAX_ROUTES = 1000


def read(vendor, data, name="", opts=None):
    """Source/target file -> Model. ASA: read with the reader options (defaults filled), kept as m["read_opts"].
    FortiGate: opts["vdom"] picks the VDOM of a multi-VDOM backup ("" = the reader's default)."""
    if vendor in LATER:
        raise ValueError(f"{VENDORS[vendor][1]} support comes in a later version of Ark.")
    mod = module(vendor)
    if mod is None:
        raise ValueError(f"{VENDORS[vendor][1]} files are not supported in this version yet.")
    if vendor == "fortigate":
        return mod.read(data, name, {"vdom": str((opts or {}).get("vdom") or "")})
    if vendor != "asa":
        return mod.read(data, name)
    ro = read_opts(opts)
    m = mod.read(data, name, copy.deepcopy(ro))
    m["read_opts"] = ro
    return m


def read_opts(opts=None):
    o = options("asa", "", opts)
    return {k: o[k] for k in READ_OPTS}


def check_routes(v, ifaces=None):
    """extra_routes -> [{dst, gateway, interface}] normalised; ValueError naming the bad row. ifaces: allowed names."""
    if not isinstance(v, list) or len(v) > MAX_ROUTES:
        raise ValueError(f"extra_routes must be a list of at most {MAX_ROUTES} routes.")
    out = []
    for n, r in enumerate(v, 1):
        try:
            if not isinstance(r, dict) or set(r) - {"dst", "gateway", "interface"} or "/" not in str(r.get("dst")):
                raise ValueError
            dst = str(ipaddress.IPv4Network(str(r["dst"]), strict=False))
            gw = str(r.get("gateway") or "").strip()
            gw = gw and str(ipaddress.IPv4Address(gw))
            ifn = r.get("interface")
            if not isinstance(ifn, str) or not 0 < len(ifn) <= 60 or (ifaces is not None and ifn not in ifaces):
                raise ValueError
        except ValueError:
            raise ValueError(f"Route {n}: needs dst a.b.c.d/nn, an optional IPv4 gateway and a source interface.") from None
        out.append({"dst": dst, "gateway": gw, "interface": ifn})
    return out


def guess_zone(i, zone=""):
    """LAN / WAN / DMZ / VPN for a source interface: from its role / security level / name / source zone (Huawei
    trust/untrust/dmz, SonicWall LAN/WAN/DMZ, PAN-OS zone names such as untrust or Internet)."""
    r, n, lvl = (i.get("role") or "").lower(), f"{i['name']} {zone or i.get('zone') or ''}".lower(), i.get("level")
    if r == "wan" or lvl == 0 or re.search(r"wan|outside|internet|isp|untrust|external", n):
        return "WAN"
    if r == "dmz" or re.search(r"dmz", n) or (lvl is not None and 0 < lvl < 100):
        return "DMZ"
    if i.get("kind") == "tunnel" or re.search(r"vpn|ipsec|ssl", n):
        return "VPN"
    return "LAN"


def guess_level(i, zone=""):
    z = guess_zone(i, zone)
    return {"WAN": 0, "DMZ": 50, "VPN": 0}.get(z, 100)


def target_zone(i, tgt_vendor, src_vendor="", zone=""):
    """Zone suggested on the target. PAN-OS keeps the source zone name; Huawei / SonicWall keep their own zones when the
    source is the same vendor; otherwise the guess in the target's words (trust/untrust/dmz on PAN-OS and Huawei)."""
    if zone and (tgt_vendor == "paloalto" or tgt_vendor == src_vendor in ("huawei", "sonicwall")):
        return zone
    z = guess_zone(i, zone)
    return _TRUST.get(z, z.lower()) if tgt_vendor in ("paloalto", "huawei") else z


def _zones_of(m):
    """Source interface -> its zone name (Iface "zone", else the zone that lists it)."""
    out = {x: z["name"] for z in m["zones"] for x in z["interfaces"]}
    return {i["name"]: i.get("zone") or out.get(i["name"], "") for i in m["interfaces"]}


def guess_nameif(i, taken, keep=False, zone=""):
    """keep: the source is an ASA, its interface name is already a nameif."""
    z = guess_zone(i, zone)
    base = i["name"] if keep else {"WAN": "outside", "DMZ": "dmz", "LAN": "inside"}.get(z, i["name"])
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
    bgp, ospf = m.get("bgp") or {}, m.get("ospf") or {}               # dynamic routing peers and areas use interfaces too
    used |= {n.get("update_source") for n in bgp.get("neighbors") or []} | set(ospf.get("passive") or [])
    used |= {x for a in ospf.get("areas") or [] for x in a.get("interfaces") or []}
    return {i["name"] for i in m["interfaces"] if i["ip"] or i.get("ip6") or i["mode"] != "static" or i["name"] in used}


def default_ifmap(src, tgt_vendor, tgt_ports, suggest=False):
    """First guess of where each source interface goes on the new box (the engineer reviews every row).
    suggest: no backup of the new box was loaded, so the used physical ports that keep no same-named port get the
    vendor's usual ports: WAN-like first to its WAN port (USUAL_PORTS), LAN-like to its LAN port, the rest in list order
    (management ports never); VLANs follow their parent."""
    out, taken_ports, taken_if = {}, set(), set()
    used, zof = used_interfaces(src), _zones_of(src)
    if suggest:                                          # a used VLAN needs its parent port, even one with no address
        used |= {i["parent"] for i in src["interfaces"] if i["kind"] == "vlan" and i["name"] in used and i.get("parent")}
    names = list(tgt_ports or DEFAULT_PORTS.get(tgt_vendor, []))
    by0 = {i["name"]: i for i in src["interfaces"]}
    for i in src["interfaces"]:
        if i["kind"] in ("tunnel",) or i["name"] not in used:
            continue
        port, z = "", zof.get(i["name"], "")
        if i["kind"] == "physical":
            cand = i.get("physical_port") or i["name"]
            if cand in names and cand not in taken_ports:
                port = cand
        elif i["kind"] == "vlan" and i.get("parent"):
            port = ""                                    # filled from the parent below
        elif i["kind"] == "loopback" and tgt_vendor in LOOPBACK:     # BGP update-source / router-id: keep it
            n = sum(1 for x in out if by0[x]["kind"] == "loopback")
            port = LOOPBACK[tgt_vendor].format(name=i["name"], n=n, n1=n + 1)
        row = {"port": port, "zone": "" if i["kind"] == "loopback" and port and not (z or i.get("zone")) else  # own zone
               target_zone(i, tgt_vendor, src.get("vendor", ""), z),
               "level": guess_level(i, z) if i.get("level") is None else i["level"],
               "nameif": guess_nameif(i, taken_if, src.get("vendor") == "asa", z) if tgt_vendor == "asa" else ""}
        if port:
            taken_ports.add(port)
        out[i["name"]] = row
    by = {i["name"]: i for i in src["interfaces"]}
    if suggest:
        wan, lan = USUAL_PORTS.get(tgt_vendor, ("", ""))
        free = [p for p in names if p not in (wan, lan) and not MGMT.match(p)] + [p for p in (wan, lan) if p in names]
        todo = [n for n, row in out.items() if not row["port"] and by[n]["kind"] == "physical" and not MGMT.match(n)]
        kind = {n: guess_zone(by[n], zof.get(n, "")) for n in todo}
        for n in sorted(todo, key=lambda n: {"WAN": 0, "LAN": 1}.get(kind[n], 2)):      # sorted() is stable: source order
            want = {"WAN": wan, "LAN": lan}.get(kind[n], "")
            port = want if want in names and want not in taken_ports else next((p for p in free if p not in taken_ports), "")
            if port:
                out[n]["port"] = port
                taken_ports.add(port)
    taken = {row["port"].lower() for row in out.values() if row["port"]}
    for name, row in out.items():                        # VLAN: parent's new port + .vlan (FortiGate names it itself)
        i = by[name]
        if i["kind"] == "vlan" and not row["port"]:
            parent = out.get(i.get("parent"), {}).get("port")
            if parent and (i.get("vlan") or tgt_vendor == "fortigate"):     # untagged subinterface: no ".None" port
                row["port"] = vlan_port(i, parent, tgt_vendor, taken)
    return out


def vlan_port(i, parent, tgt_vendor, taken):
    """A source VLAN's port on the target: the parent's new port + .vlan; on FortiGate its own name, cut to FortiOS's
    15 characters (a Huawei GigabitEthernet1/0/1.10 would be refused, docs/research/12-open-source-designs.md:191).
    taken: lower-case ports already used (updated)."""
    if tgt_vendor == "fortigate":
        return names.fit("fortigate", "interface", i["name"], taken)[0]
    return f"{parent}.{i.get('vlan')}"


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
    return [{"name": i["name"], "kind": i["kind"], "ip": i["ip"] or (i["mode"] if i["mode"] != "static" else ""), "ip6": i.get("ip6") or "",
             "zone": i.get("zone") or next((z["name"] for z in m["zones"] if i["name"] in z["interfaces"]), ""),
             "role": i.get("role", ""), "level": i.get("level"), "port": i.get("physical_port", ""), "vlan": i.get("vlan"),
             "parent": i.get("parent", ""), "description": i.get("description", ""), "refs": refs.get(i["name"], 0),
             "used": i["name"] in used, "enabled": i.get("enabled", True)} for i in m["interfaces"]]


SECTIONS = ("interfaces", "routes", "objects", "rules", "nat", "vpn", "users", "dhcp")


def _engine(src_vendor, tgt_vendor, engine):
    """True when convert.py's FortiGate -> FortiGate engine runs (both backups loaded); the model path otherwise."""
    return src_vendor == tgt_vendor == "fortigate" if engine is None else bool(engine)


def options(src_vendor, tgt_vendor, opts=None, engine=None):
    """Conversion options (docs/features-api.md) with the pair's defaults for missing keys; unknown keys dropped.
    engine: see _engine (a FortiGate target chosen by vendor only goes through the model like any other pair)."""
    o, ff = dict(opts or {}), _engine(src_vendor, tgt_vendor, engine)
    flag = lambda k, d: d if o.get(k) is None else bool(o[k])
    try:
        start = max(1, int(o.get("policy_index_start") or 1))
    except (TypeError, ValueError):
        start = 1
    sk = o.get("skip_sections") if isinstance(o.get("skip_sections"), list) else []
    fk = o.get("force_keep") if isinstance(o.get("force_keep"), list) else []
    return {"skip_sections": [x for x in dict.fromkeys(map(str, sk)) if x in SECTIONS],
            "discard_unref": flag("discard_unref", not ff), "iface_disabled": flag("iface_disabled", not ff),
            "keep_names": flag("keep_names", False),
            "nat_mode": o.get("nat_mode") if o.get("nat_mode") in ("safe", "linked") else ("linked" if tgt_vendor == "sophos" else "safe"),
            "policy_index_start": start, "fallback_iface": str(o.get("fallback_iface") or "")[:60].strip(),
            "hairpin_discard": flag("hairpin_discard", False),
            "asa_default_allow": flag("asa_default_allow", False), "asa_unref_acls": flag("asa_unref_acls", False),
            "asa_inline_groups": flag("asa_inline_groups", True), "asa_route_ifs": flag("asa_route_ifs", True),
            "extra_routes": [r for r in o.get("extra_routes") or [] if isinstance(r, dict)] if isinstance(o.get("extra_routes"), list) else [],
            "force_keep": [list(x) for x in dict.fromkeys(tuple(map(str, x)) for x in fk if isinstance(x, list) and len(x) == 2)]}


OPTION_KEYS = set(options("", ""))
FORCE_KINDS = ("address", "addr_group", "service", "svc_group", "schedule")      # "Move to carried" (F7)
LIVE = {"skip_sections", "discard_unref", "fallback_iface", "hairpin_discard", "force_keep"}   # prepare() / run() apply these
LIVE_SECTIONS = ("routes", "objects", "rules", "nat", "vpn", "users")          # sections prepare() applies for every writer
SKIP_OBJ = "uses objects that are not written (objects unticked)"
FGT_LIVE = {"skip_sections", "discard_unref", "policy_index_start", "force_keep"}   # convert.apply_options
ASA_LIVE = set(READ_OPTS) | {"asa_route_ifs"}                                  # ASA source: reader options, prepare()
BOOLS = ("discard_unref", "iface_disabled", "keep_names", "hairpin_discard", "asa_default_allow", "asa_unref_acls",
         "asa_inline_groups", "asa_route_ifs")


def live(src_vendor, tgt_vendor, engine=None):
    """(option keys, sections) that change the output today. A writer adds its own with a module-level
    OPTIONS = {"keep_names", "skip:interfaces", ...}. FortiGate -> FortiGate engine: convert.apply_options (interfaces
    are never left out of files A and B, and everything uses them)."""
    if _engine(src_vendor, tgt_vendor, engine):
        return set(FGT_LIVE), [x for x in SECTIONS if x != "interfaces"]
    w = set(getattr(module(tgt_vendor), "OPTIONS", ()) or ())
    return LIVE | (w & OPTION_KEYS) | (ASA_LIVE if src_vendor == "asa" else set()),         [x for x in SECTIONS if x in LIVE_SECTIONS or "skip:" + x in w]


def applied(src_vendor, tgt_vendor, opts, engine=None):
    """-> (options that take effect, warn notes for the ones set away from their default that cannot apply yet)."""
    o, d = options(src_vendor, tgt_vendor, opts, engine), options(src_vendor, tgt_vendor, None, engine)
    keys, secs = live(src_vendor, tgt_vendor, engine)
    if _engine(src_vendor, tgt_vendor, engine):
        keys.add("keep_names")                           # always true there: the file keeps every name
        o["keep_names"] = d["keep_names"] = True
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
            (k in BOOLS and not isinstance(v, bool)) or (k == "extra_routes" and not _routes_ok(v)) or
            (k == "nat_mode" and v not in ("safe", "linked")) or
            (k == "policy_index_start" and (type(v) is not int or not 1 <= v <= 4294967294)) or (k == "fallback_iface" and not isinstance(v, str)) or
            (k == "force_keep" and (not isinstance(v, list) or len(v) > 5000 or any(
                not isinstance(x, list) or len(x) != 2 or x[0] not in FORCE_KINDS or not isinstance(x[1], str) or not 0 < len(x[1]) <= 200
                for x in v))))
        if bad:
            raise ValueError(f"Option {k}: " + ("unknown option." if k not in OPTION_KEYS else "wrong value."))


def _routes_ok(v):
    try:
        check_routes(v)
        return True
    except ValueError:
        return False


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
    kept = {id(r) for r in keep}                         # by identity: 'r not in keep' compared dicts, O(n^2)
    left, m["rules"] = [r for r in m["rules"] if id(r) not in kept], keep
    if not o.get("asa_route_ifs", True):              # ASA: interfaces the reader derived from routes -> any
        moved = [r for r in keep if r.get("guessed")]
        for r in moved:
            r["dst_if"], r["guessed"] = [ANY], False
        if moved:
            model.note(m, "warn", "rules", f"{len(moved)} rule(s) had their destination interface derived from routes; "
                       "with that option off they use any destination interface (wider than on the ASA): "
                       + ", ".join(str(r["id"]) for r in moved[:15]) + (" ..." if len(moved) > 15 else ""))
    for x in [r for r in m["routes"] if r.get("extra")]:     # ASA: typed on the Map page only to find rule interfaces
        model.ledger(m, "route", model.key_of("route", x), "skipped", "added on the Map page to find rule interfaces; "
                     "never written")
    m["routes"] = [r for r in m["routes"] if not r.get("extra")]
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
    if "objects" in skip:              # writers leave the objects out; a rule that uses one is never on trusting it exists
        objs = {x["name"] for k in ("addresses", "addr_groups", "services", "svc_groups") for x in m[k]}
        off = []
        for r in m["rules"]:
            need = [x for x in dict.fromkeys(r["src"] + r["dst"] + r["services"] + [r.get("pool") or ""]) if x in objs]
            if need and r.get("enabled", True):
                why = f"{SKIP_OBJ}: {', '.join(need[:8])}{' ...' if len(need) > 8 else ''}"
                r["enabled"], r["disabled_why"] = False, why
                model.ledger(m, "rule", str(r["id"]), "disabled", why, "Create them on the target (or tick Addresses & "
                             "services), then enable the rule.")
                off.append(str(r["id"]))
        if off:
            model.note(m, "warn", "rules", f"{len(off)} rule(s) use addresses or services that are not written (objects "
                       "unticked) and are written DISABLED: " + ", ".join(off[:15]) + (" ..." if len(off) > 15 else "")
                       + ". Enable each once its objects exist on the target.")
    if o["discard_unref"]:                               # force_keep: moved to carried, with every member it needs
        ag, sg = analyze._groups(m)
        fk = o.get("force_keep") or []
        keep = {"a": analyze._closure([n for k, n in fk if k in ("address", "addr_group")], ag),
                "s": analyze._closure([n for k, n in fk if k in ("service", "svc_group")], sg)}
        users = {}                                       # object -> ids of the rules left out above that used it
        for r in left:
            for x in analyze._closure(r["src"] + r["dst"] + [r.get("pool")], ag) | analyze._closure(r["services"], sg):
                users.setdefault(x, []).append(str(r["id"]))
        for x in analyze.unreferenced(m):
            if x["name"] not in keep["a" if x["kind"].startswith("addr") else "s"]:
                ids = users.get(x["name"])               # the reason starts 'not referenced': Review offers 'Move to carried'
                analyze.discard(m, [x], f"not referenced: only used by rule{'s' if len(ids) > 1 else ''} "
                                f"{', '.join(ids[:10])}, which {'are' if len(ids) > 1 else 'is'} not carried" if ids else "not referenced")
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
READER_TAG = re.compile(r"^(Policy|Rule|Address group|Address|Service group|Service|Interface|IPsec tunnel|IPsec connection|"
                        r"Central SNAT rule|NAT rule|Route|IPv6 route|Blackhole route|VIP group|VIP)\s+(?:'([^']*)'|([^'\s:]+))")
AREA_KIND = {"policy": "rule", "rules": "rule", "rule": "rule", "address": "address", "addresses": "address",
             "service": "service", "services": "service", "interface": "interface", "interfaces": "interface",
             "vpn": "vpn", "nat": "nat", "route": "route", "routes": "route", "zone": "zone", "zones": "zone",
             "schedule": "schedule", "user": "user"}


def _emitted(files, tgt_vendor):
    """name -> is it written in the output? One scan of the text into a set (a substring search per object was
    quadratic on large rule bases)."""
    text = "".join(f["content"] for f in files if isinstance(f.get("content"), str))
    if tgt_vendor == "sophos":
        got = set(re.findall(r"<Name>(.*?)</Name>", text))
        return lambda n: html.escape(n, quote=False) in got
    if tgt_vendor == "asa":
        got = set(re.findall(r"^object(?:-group)? \S+ (\S+)", text, re.M))
        return lambda n: n in got
    rx = {"paloalto": r"^set (?:address|address-group|service|service-group) ",
          "huawei": r"^\s*(?:ip (?:address-set|service-set)|nat address-group|nat server) ",
          "sonicwall": r"^\s*(?:address-object (?:ipv4|fqdn)|address-group ipv4|service-object|service-group) "}.get(tgt_vendor)
    if rx:
        got = {a or b for a, b in re.findall(rx + r'(?:"((?:[^"\\]|\\.)*)"|(\S+))', text, re.M)}
        return lambda n: n in got
    got = set(re.findall(r'^[ \t]*edit (?:"((?:[^"\\]|\\.)*)"|(\S+))[ \t]*$', text, re.M))
    got = {a or b for a, b in got}
    return lambda n: n in got


def infer_ledger(m, out, tgt_vendor, ifmap, src=None):
    """Ledger rows for objects the writer did not report itself (until writers add rows): from the output text, the
    writer's notes and the model. Stays honest: an object the output does not hold is never called converted.
    src: the source model (its reader's own rows and rules), so reader notes are not turned into rows twice."""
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
                "" if r.get("enabled", True) else r.get("disabled_why") or "disabled in the source")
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
            row("interface", i["name"], "skipped", f"loopback: {NO_LOOPBACK[tgt_vendor]} has no loopback interface, so it "
                "was left out of the port map (BGP sessions sourced from it need another interface)"
                if i["kind"] == "loopback" and tgt_vendor in NO_LOOPBACK else "left out in the port map")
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
    src = src or m
    done = {x["reason"] for x in src.get("ledger") or []}          # the reader gave these drops their own row
    rnames = {str(r.get(k)) for r in src["rules"] for k in ("id", "name") if r.get(k)}
    for n in m.get("notes") or []:                       # what the reader dropped before the model (no object to list)
        if n.get("level") in ("error", "warn") and re.search(r"not converted|not read", n.get("msg", ""), re.I) \
                and n["msg"] not in done:
            t = READER_TAG.match(n["msg"])
            if t and t.group(1) in ("Rule", "Policy") and (t.group(2) or t.group(3)) in rnames:
                continue                                 # a rule the model holds: it has its own row, keyed by id
            kind = {"Address group": "addr_group", "VIP group": "addr_group", "Service group": "svc_group"}.get(
                t.group(1) if t else "", AREA_KIND.get(n.get("area"), "other"))
            row(kind, (t.group(2) or t.group(3)) if t else n.get("area", ""),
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
    opt = options(src_model.get("vendor", ""), tgt_vendor, raw, engine=False)     # run() is the model path, always
    use, extra = applied(src_model.get("vendor", ""), tgt_vendor, raw, engine=False)
    opt["skip_sections"] = use.get("skip_sections", [])
    m = prepare(src_model, opt, decisions)
    o = dict(raw, **opt)
    o["ifmap"] = {k: v for k, v in (ifmap or {}).items() if v and v.get("port")}
    if opt["fallback_iface"]:                            # unmapped interfaces go to the fallback port, each one logged
        used, zof = used_interfaces(m), _zones_of(m)
        for i in m["interfaces"]:
            if i["name"] in used and i["name"] not in o["ifmap"] and i["kind"] != "tunnel":
                z = zof.get(i["name"], "")
                o["ifmap"][i["name"]] = {"port": opt["fallback_iface"], "zone": target_zone(i, tgt_vendor, m.get("vendor", ""), z),
                                         "level": guess_level(i, z), "nameif": ""}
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
    led = merge_ledger(infer_ledger(m, out, tgt_vendor, o["ifmap"], src_model), src_model.get("ledger"), out.get("ledger"),
                       m["ledger"])
    lost = {(k, str(x[f])): x["lost"] for k, lst, f in (("rule", "rules", "id"), ("addr_group", "addr_groups", "name"),
                                                         ("svc_group", "svc_groups", "name"))
            for x in m[lst] if x.get("lost")}
    for p in ("bgp", "ospf"):                            # routing: the AS / OSPF rows (not the per-neighbor / area rows)
        if (m.get(p) or {}).get("lost"):
            lost.update({(p, x["name"]): f"left out by the reader: {m[p]['lost']}" for x in led if x["kind"] == p
                         and not x["name"].startswith(("neighbor ", "area "))})
    for x in led:                                        # the reader left part of it out: never 'converted'
        why = lost.get((x["kind"], x["name"]))
        if why and x["status"] in ("converted", "changed"):
            x.update(status="partial", reason="; ".join(y for y in (x["reason"], why) if y),
                     action=x.get("action") or "Check that what was left out is not needed.")
        elif why and x["status"] == "partial" and x["kind"] in ("bgp", "ospf") and m[x["kind"]]["lost"] not in x["reason"]:
            x["reason"] = "; ".join(y for y in (x["reason"], why) if y)       # the writer's own reason + the reader's
    opt_off = {str(r["id"]) for r in m["rules"] if r.get("unbound")}     # switched off by a reader option, not the target
    dis = [x for x in led if x["kind"] == "rule" and x["status"] == "disabled" and x["name"] not in opt_off
           and x["reason"] not in ("disabled in the source", "engineer chose: migrate disabled")
           and not x["reason"].startswith(SKIP_OBJ)]
    if dis:                                              # F5: once per run
        uniq.insert(0, {"level": "warn", "area": "rules", "msg": f"{len(dis)} rules were written disabled because they use "
                        "features this target cannot express. Until you handle them, traffic they would have allowed or "
                        "blocked is not covered. Add an explicit deny where the source relied on one."})
    return {"files": out.get("files", []), "notes": uniq, "stats": out.get("stats", {}), "problems": model.validate(src_model),
            "ledger": led, "renames": renames_from(m, out), "options": use, "unparsed": list(src_model.get("unparsed") or []),
            "vpn_keys": written, "report_ready": True, "marks": out.get("marks") or marks(out.get("files") or [])}


def equivalence(src_model, tgt_vendor, files, ifmap=None, samples=5000, vdom="", ledger=None):
    """simulate.equivalence of the source model against the target reader's read() of Ark's own output.
    files: run()["files"] (or the FortiGate to FortiGate file B); the first file is the whole configuration.
    ifmap: the map run() used ({src: {port}}); vdom: the VDOM a FortiGate output is read in (FortiGate target).
    ledger: run()["ledger"]; each difference then gets "cause" {kind, text} (see causes()), unexplained ones first, and
    the result "causes" {kind: count}."""
    import simulate
    if not files:
        raise ValueError("There is no output to check: convert first.")
    if not files[0].get("content"):
        raise ValueError("The output is empty (nothing could be written, e.g. no interface is mapped), so there is "
                         "nothing to compare. Map at least one interface and convert again.")
    f, up = files[0], ""
    content = f["content"]
    if tgt_vendor == "asa" and isinstance(content, str) and re.search(r"(?m)^ shutdown\r?$", content):
        # interfaces written shut down (option): the ASA reader routes rules by connected networks of interfaces that
        # are up, so check the cut-over state instead of reporting every rule into them as lost
        content, up = re.sub(r"(?m)^ shutdown\r?\n", "", content), ("Interfaces written shut down were taken as up "
                                                                     "(the check assumes the cut-over state).")
    out = read(tgt_vendor, content, f["name"], {"vdom": vdom} if tgt_vendor == "fortigate" else None)
    res = simulate.equivalence(src_model, out, samples, ifmap)
    if up:
        res["skipped"].append(up)
    causes(res, src_model, out, tgt_vendor, ifmap, ledger)
    return res


CAUSE_ORDER = {"": 0, "shared": 1, "ledger": 2}       # unexplained first: those are the ones to check by hand
NOT_CLEAN = ("disabled", "partial", "manual", "unsupported", "skipped")


def causes(res, src_model, out_model, tgt_vendor, ifmap, ledger):
    """Label each equivalence difference with why it is there (in place; differences sorted unexplained first):
    "shared": a flow interface the deciding source rule does not name shares a target zone / port with one it names
    (the rule behind the output rule that decided it after); "ledger": that rule, or the source rule that decided
    before, has a ledger row that is not clean (already in the review); "": no known cause. A before rule not active
    on the target (disabled / manual / unsupported / skipped) explains the difference ahead of a shared zone; a
    'partial' row never explains a flow the output allows and the source denied (its reason may be about something
    else, e.g. profiles)."""
    led = {str(x["name"]): x for x in ledger or [] if x.get("kind") == "rule"}
    by_id = {str(r["id"]): r for r in src_model.get("rules") or []}
    by_name = {}
    for r in src_model.get("rules") or []:
        by_name.setdefault(r.get("name") or "", []).append(r)
    target = {}                                          # output rule name -> source rule id (the writer's ledger target)
    for x in led.values():
        for t in set(str(x.get("target") or "").split(", ")) - {""}:
            target[t] = x["name"] if t not in target else None    # None: several rules share it (ASA ACL names)
    outs = {str(r["id"]): r for r in out_model.get("rules") or []}
    zones = {z["name"]: set(z.get("interfaces") or []) for z in src_model.get("zones") or []}
    for i in src_model.get("interfaces") or []:
        if i.get("zone"):
            zones.setdefault(i["zone"], set()).add(i["name"])

    def origin(o):
        """The source rule an output rule was written from, or None."""
        n = o.get("name") or ""
        k = target.get(n)
        if k is None:                                    # the writer's comment: 'Ark from h v rule 9 line 252', ASA
            c = re.search(r"^(?:Ark from .*? )?rule (\S+?)(?: line \d+|:)?(?: |$)|_#(\S+?)(?: /|$)",   # 'rule X' / 'Name_#9'
                          o.get("comment") or "")
            k = c and (c.group(1) or c.group(2))
        if k not in by_id:                               # split per zone pair: Deny_All_id9_2
            k = next((target[t] for t in sorted(target, key=len, reverse=True)
                      if target[t] and n.startswith((t + "_", t + "-"))), None)
        if k in by_id:
            return by_id[k]
        return by_name[n][0] if len(by_name.get(n, ())) == 1 else None   # FortiGate to FortiGate keeps the names

    def where(n):                                        # where the map sends source interface n
        row = (ifmap or {}).get(n) or {}
        w = {("port", row["port"])} if row.get("port") else set()
        return w | {("zone", row["zone"])} if tgt_vendor in ZONES and row.get("zone") else w

    def shared(r, key, n):
        lst = r.get(key) or []
        if not n or not lst or ANY in lst or n in lst or any(n in zones.get(x, ()) for x in lst):
            return None
        for x in dict.fromkeys(y for x in lst for y in sorted(zones.get(x) or [x])):
            hit = sorted(where(x) & where(n))
            if hit:
                return (f"{n} and {x} share {hit[0][0]} {hit[0][1]} on the target: rule {r.get('name') or r['id']}, "
                        f"written for {x}, now also matches {n}. Give them separate {hit[0][0]}s in the map to keep "
                        "them apart.")
        return None

    for d in res["differences"]:
        o = outs.get(d["after"]["id"])
        src, f, b = origin(o) if o else None, d["flow"], led.get(d["before"]["id"])
        sh = src is not None and (shared(src, "src_if", f["src_if"]) or (not src.get("guessed") and shared(src, "dst_if", f["dst_if"])))
        rows = [(d["before"]["rule"], b)] + ([(src.get("name") or str(src["id"]), led.get(str(src["id"])))] if src is not None else [])
        widen = d["after"]["action"] == "accept"         # allowed now, denied before: 'partial' never explains that
        bad = next(((n, x) for n, x in rows if x and x["status"] in NOT_CLEAN and not (widen and x["status"] == "partial")), None)
        if sh and not (b and b["status"] in NOT_CLEAN and b["status"] != "partial"):  # a before rule not active wins
            d["cause"] = {"kind": "shared", "text": sh}
        elif bad:
            d["cause"] = {"kind": "ledger", "text": f"{bad[0]}: {bad[1]['status']}" + (f": {bad[1]['reason']}" if bad[1].get("reason") else "")}
        else:
            d["cause"] = {"kind": "", "text": "No known cause: check this rule by hand."}
    res["differences"].sort(key=lambda d: CAUSE_ORDER[d["cause"]["kind"]])
    res["causes"] = {k: sum(d["cause"]["kind"] == k for d in res["differences"]) for k in CAUSE_ORDER}
    return res


MARK = re.compile(r"^[ \t]*[#!][ \t]*(?:Ark:[ \t]*)?(Error|Warning):[ \t]*(.*?)[ \t]*$"
                  r"|<!--[ \t]*Ark:[ \t]*(Error|Warning):[ \t]*(.*?)[ \t]*-->", re.M | re.I)


def marks(files):
    """F12 lines the writer marked: '# Error:' / '! Warning:' in scripts, '<!-- Ark: Warning: -->' in XML (also inside
    the Sophos .tar). -> [{file, line, level, text}]; the copy of a mark in a later file (the per-section copy of a combined
    script, the tar's copy of Entities.xml) is listed once, at its first file; within one file every marked line is listed."""
    out, seen = [], set()
    for f in files:
        c, texts = f.get("content"), []
        if isinstance(c, str):
            texts = [(f["name"], c)]
        elif isinstance(c, bytes) and c[257:262] == b"ustar":
            try:
                with tarfile.open(fileobj=io.BytesIO(c)) as t:
                    texts = [(f"{f['name']}/{i.name}", t.extractfile(i).read().decode("utf-8", "replace"))
                             for i in t.getmembers() if i.isfile() and i.name.lower().endswith((".xml", ".txt"))]
            except (tarfile.TarError, OSError):
                pass
        for name, text in texts:
            pos, line, nth = 0, 1, {}
            for x in MARK.finditer(text):
                line += text.count("\n", pos, x.start())
                pos = x.start()
                k = ((x.group(1) or x.group(3)).lower(), x.group(2) or x.group(4))
                nth[k] = nth.get(k, 0) + 1
                k += (nth[k],)                           # the n-th line with this text: a copy only of an earlier n-th
                if k not in seen:
                    seen.add(k)
                    out.append({"file": name, "line": line, "level": k[0], "text": k[1]})
    return out


def keys_written(out, keys):
    """{tunnel: True if the output holds its typed key}. The writer may say so itself (out["vpn_keys"]: names written);
    else the files are searched. Only names leave this function."""
    if not keys:
        return {}
    if isinstance(out.get("vpn_keys"), (list, set, dict)):
        return {t: t in out["vpn_keys"] for t in keys}
    blobs = [c if isinstance(c, bytes) else str(c).encode("utf-8") for c in (f.get("content") for f in out.get("files") or [])]
    return {t: any(v in b for b in blobs for v in {k.encode("utf-8"), html.escape(k).encode("utf-8")}) for t, k in keys.items()}
