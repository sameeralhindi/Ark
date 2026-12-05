"""Per-model capacity limits of the target box (trust feature): will the migrated config fit the new firewall?

LIMITS[vendor][pattern] = {item: int, ..., "source": str}. `pattern` is a regex searched in the model name upper-cased with
everything but letters and digits removed ("FortiGate-100F" -> "FORTIGATE100F", "TZ 470" -> "TZ470"); the first
pattern that matches wins, "*" is the vendor default used for an unknown model. Every number comes from the vendor's
datasheet or documentation named in "source" (details and links: docs/research/limits.md). A limit the vendor does not
publish for that model is simply absent: it is not checked (never guessed).

check(m, vendor, model_name) -> [{"item", "count", "limit", "level", "note"}]
  item: a LIMITS key (policies, addresses, ...) or "model" for the information row; level: "error" (over a published
  limit of that model), "warn" (90 % of it or more, or over a vendor default because the model is unknown), "ok",
  "info" (unknown model / nothing published). note: where the limit comes from.
"""
import re

ITEMS = {                                        # item -> how it is counted in a Model
    "policies": lambda m: len(m.get("rules") or []),
    "addresses": lambda m: len(m.get("addresses") or []),
    "addr_groups": lambda m: len(m.get("addr_groups") or []),
    "services": lambda m: len(m.get("services") or []),
    "svc_groups": lambda m: len(m.get("svc_groups") or []),
    "nat_rules": lambda m: len(m.get("nat") or []),
    "ipsec_tunnels": lambda m: len(m.get("vpns") or []),
    "routes": lambda m: len(m.get("routes") or []),
    "zones": lambda m: len(m.get("zones") or []),
    "vlans": lambda m: sum(1 for i in m.get("interfaces") or [] if i.get("kind") == "vlan"),
    "vlans_tunnels": lambda m: sum(1 for i in m.get("interfaces") or [] if i.get("kind") in ("vlan", "tunnel")),
}
LABEL = {"policies": "firewall rules", "addresses": "address objects", "addr_groups": "address groups",
         "services": "service objects", "svc_groups": "service groups", "nat_rules": "NAT rules",
         "ipsec_tunnels": "site-to-site IPsec tunnels", "routes": "static routes", "zones": "zones",
         "vlans": "VLAN interfaces", "vlans_tunnels": "VLAN and tunnel interfaces"}
NEAR = 0.9

_FGT = "Fortinet datasheet {}"
_PAN_VM = ("PAN-OS 11.1 VM-Series 'Maximum Limits Based on Memory', Tier 1 (4.5-8 GB)")
_CISCO_FP1K = "Cisco Firepower 1000 Series datasheet c78-742469 (ASA table, 'Maximum VPN Peers'), updated 2023-10-23"
_SW_TZ = "SonicWall TZ Series (Gen 7) datasheet, FY26 Q3 update"
_SW_NSA = "SonicWall Gen 7 NSa Series datasheet (0815)"

LIMITS = {
    # Firewall policies, gateway-to-gateway IPsec tunnels. FortiOS object tables (firewall.address, addrgrp, service,
    # vip, router.static) are per model in the Maximum Values Table / 'print tablesize' only: not published as text.
    "fortigate": {
        r"(?<!\d)6[01]F(?!\d)": {"policies": 2000, "ipsec_tunnels": 200, "source": _FGT.format("FG-60F-DAT-R51-20261001")},
        r"(?<!\d)10[01]F(?!\d)": {"policies": 10000, "ipsec_tunnels": 2000, "source": _FGT.format("FG-100F-DAT-R44-20260414")},
        r"(?<!\d)100EF?(?!\d)": {"policies": 10000, "ipsec_tunnels": 2000, "source": _FGT.format("FG-100E-DAT-R29-20210715")},
        r"(?<!\d)12[01]G(?!\d)": {"policies": 10000, "ipsec_tunnels": 2000, "source": _FGT.format("FG-120G-DAT-R19-20260929")},
        r"(?<!\d)20[01]F(?!\d)": {"policies": 10000, "ipsec_tunnels": 2000,
                                  "source": _FGT.format("FortiGate 200F Series (distributor copy, 2023)")},
        "*": {"policies": 2000, "ipsec_tunnels": 200, "source": "smallest documented model (FortiGate 60F, FG-60F-DAT-R51)"},
    },
    "paloalto": {
        r"PA14[12]0": {"policies": 10000, "zones": 1000,
                       "source": "PAN-OS new features, March 2025: 'Increased Maximum Security Policies and Zones for the "
                                 "PA-1400 and PA-3400 Series'"},
        r"VM": {"policies": 1500, "nat_rules": 3000, "addresses": 10000, "addr_groups": 1000, "services": 2000,
                "svc_groups": 500, "ipsec_tunnels": 1000, "routes": 5000, "zones": 40, "source": _PAN_VM},
        "*": {"policies": 1500, "nat_rules": 3000, "addresses": 10000, "addr_groups": 1000, "services": 2000,
              "svc_groups": 500, "ipsec_tunnels": 1000, "routes": 5000, "zones": 40,
              "source": "smallest documented platform (" + _PAN_VM + ")"},
    },
    "asa": {                                     # ASA access lists have no fixed maximum (memory); VPN peers do
        r"(?:FPR|FIREPOWER)1010": {"ipsec_tunnels": 75, "source": _CISCO_FP1K},
        r"(?:FPR|FIREPOWER)1120": {"ipsec_tunnels": 150, "source": _CISCO_FP1K},
        r"(?:FPR|FIREPOWER)1140": {"ipsec_tunnels": 400, "source": _CISCO_FP1K},
        r"(?:FPR|FIREPOWER)1150": {"ipsec_tunnels": 800, "source": _CISCO_FP1K},
        "*": {"ipsec_tunnels": 75, "source": "smallest documented model (Firepower 1010, " + _CISCO_FP1K + ")"},
    },
    "sonicwall": {
        r"TZ270": {"ipsec_tunnels": 50, "vlans": 64, "source": _SW_TZ},
        r"TZ370": {"ipsec_tunnels": 100, "vlans": 128, "source": _SW_TZ},
        r"TZ470": {"ipsec_tunnels": 150, "vlans": 128, "source": _SW_TZ},
        r"TZ570": {"ipsec_tunnels": 200, "vlans": 256, "source": _SW_TZ},
        r"TZ670": {"ipsec_tunnels": 250, "vlans": 256, "source": _SW_TZ},
        r"NSA2700": {"ipsec_tunnels": 2000, "vlans_tunnels": 256, "source": _SW_NSA},
        r"NSA3700": {"ipsec_tunnels": 3000, "vlans_tunnels": 256, "source": _SW_NSA},
        r"NSA4700": {"ipsec_tunnels": 4000, "vlans_tunnels": 512, "source": _SW_NSA},
        r"NSA[56]700": {"ipsec_tunnels": 6000, "vlans_tunnels": 512, "source": _SW_NSA},
        "*": {"ipsec_tunnels": 50, "vlans": 64, "source": "smallest documented model (TZ270, " + _SW_TZ + ")"},
    },
    # No per-model object or rule maxima in Sophos' or Huawei's public datasheets (docs/research/limits.md).
    "sophos": {"*": {"source": "Sophos publishes no rule or object maxima for XGS / SFOS"}},
    "huawei": {"*": {"source": "Huawei USG6000E / USG6500E public specifications list no rule or object maxima"}},
}


def norm(name):
    return re.sub(r"[^A-Z0-9]", "", str(name or "").upper())


def lookup(vendor, model_name):
    """-> (pattern or "*", limits dict) for that model; ("*", vendor default) when no pattern matches."""
    table = LIMITS.get(vendor) or {"*": {"source": f"no limits known for {vendor or 'this vendor'}"}}
    n = norm(model_name)
    for pat, row in table.items():
        if pat != "*" and n and re.search(pat, n):
            return pat, row
    return "*", table.get("*", {})


def check(m, vendor, model_name=""):
    pat, row = lookup(vendor, model_name)
    src, out = row.get("source", ""), []
    if pat == "*":
        what = f"unknown model {model_name!r}" if str(model_name or "").strip() else "no model given"
        nums = any(isinstance(v, int) for v in row.values())
        out.append({"item": "model", "count": 0, "limit": 0, "level": "info",
                    "note": f"{what}: " + (f"checked against vendor defaults ({src}); limits of the real box may be higher."
                                           if nums else f"{src}; nothing to check.")})
    for item, lim in row.items():
        if item not in ITEMS or not isinstance(lim, int):
            continue
        n = ITEMS[item](m)
        if n > lim:
            level = "warn" if pat == "*" else "error"
        elif n >= NEAR * lim:
            level = "warn"
        else:
            level = "ok"
        out.append({"item": item, "count": n, "limit": lim, "level": level,
                    "note": f"{n} {LABEL[item]} of {lim} allowed ({src})"})
    return out
