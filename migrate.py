"""Cross-vendor migrations: pick the right reader/writer, build the default interface map, run the conversion.

FortiGate -> FortiGate keeps the dedicated engine in convert.py (full config, hardware-aware). Every other pair goes
through model.py: source module read() -> Model -> target module write().
"""
import importlib, re
import model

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


def read(vendor, data, name=""):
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


def run(src_model, tgt_vendor, ifmap, opts=None):
    """-> {"files": [...], "notes": [...], "stats": {...}, "problems": [...]}"""
    mod = module(tgt_vendor)
    if mod is None:
        raise ValueError(f"Writing {VENDORS[tgt_vendor][1]} files is not supported in this version yet.")
    o = dict(opts or {})
    o["ifmap"] = {k: v for k, v in (ifmap or {}).items() if v and v.get("port")}
    out = mod.write(src_model, o)
    notes = list(src_model.get("notes", [])) + list(out.get("notes", []))
    order = {"error": 0, "warn": 1, "info": 2}
    seen, uniq = set(), []
    for n in notes:
        k = (n.get("level"), n.get("msg"))
        if k not in seen:
            seen.add(k)
            uniq.append(n)
    uniq.sort(key=lambda n: order.get(n.get("level"), 3))
    return {"files": out.get("files", []), "notes": uniq, "stats": out.get("stats", {}), "problems": model.validate(src_model)}
