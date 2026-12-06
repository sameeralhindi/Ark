"""SonicWall side of cross-vendor migrations: SonicOS 6.5 / 7.x configuration <-> vendor-neutral Model (model.py).

read(data)     -> Model, from one of:
  .exp settings export   base64 of URL-encoded key=value pairs joined by '&' (7.x adds '&&' at the end); the same
                         text already decoded (one pair per line or '&'-joined) is read too. Encrypted 8.x exports
                         (AES-256-GCM) cannot be read.
  SonicOS 7 E-CLI text   `show current-config` / `export current-config cli` output and Ark's own scripts: a top-level
                         command, its sub-commands indented below it, `exit`. One-line commands work as well.
write(m, opts) -> SonicOS 7 E-CLI script: numbered section files, the combined script and README-load-order.txt.
                  Never an .exp: that format is undocumented and tied to the box it came from.
How SonicOS objects land in the model:
  zones       zone names; interfaces carry their zone (Iface "zone") and the zone lists its interfaces.
  rules       one source zone, one destination zone, one source/destination/service each (empty = any). Action Allow
              -> accept, Deny (sends a TCP reset) -> reject, Discard (silent) -> deny. Rule id = the policy index.
              Built-in default rules (.exp policyDefaultRule=2) are not carried (ledger skipped).
  NAT         translated destination only -> dnat (reflexive -> static), translated source only -> snat ("<if> IP" of
              the outbound interface -> "interface"), nothing translated -> identity; both translated -> not carried.
  addresses   Addr gets an extra key "zone" (the SonicOS zone assignment of the object).
  routes      .exp route keys are not publicly documented: pbrObj* and routePol* families are read and noted.
  IPsec       site-to-site tunnels with a pre-shared key, a fixed peer, a mapped WAN port and real remote networks are
              written as 'vpn policy site-to-site' (one IKE and one IPsec proposal, the first SonicOS takes); the key typed
              on Review, else a RANDOM one and the policy left disabled (Error mark). Support row "IPsec site-to-site",
              SonicWall as target: Partial - "site-to-site VPN policy, one proposal per phase; key typed on Review, else
              RANDOM and disabled (any remote / route-based by hand)".
  IPv6        address-object/-group ipv6, access-rule ipv6, 'interface ipv6 X0' (ip6 + its gateway = the ::/0 route) and
              route-policy ipv6 are read and written; a group holding both families is split (<name>_v6), a rule with both
              families becomes an IPv4 and an IPv6 rule (<name>_v6). nat-policy ipv6 (NAT66/NAT64): note + ledger only.
              .exp: IPv6 objects and rules only (interface/route keys are not documented).
  BGP / OSPF  SonicOS Advanced Routing (ZebOS): 'routing' / 'mode advanced' / 'bgp' | 'ospf' opens the ZebOS shell; Ark
              reads and writes router bgp (AS, router ID, neighbors, IPv4 + IPv6 networks, redistribute) and router ospf
              (OSPFv2: router ID, network/area, stub/nssa, passive, redistribute). Passwords and keys are never read;
              route-maps, prefix-lists, communities, VRFs, OSPFv3, RIP: notes.
Sources, syntax tables and open questions: docs/research/sonicwall.md, docs/research/ipsec-sophos-sonicwall.md.
"""
import base64, binascii, ipaddress, re, secrets, shlex, sys, urllib.parse
import fortigate_ir, model
import names as _names
from model import ANY, note

VENDOR = "sonicwall"
BUILTIN_ZONES = ("LAN", "WAN", "DMZ", "VPN", "SSLVPN", "MULTICAST", "WLAN", "MGMT")
ZONE_TYPE = {"0": "wan", "1": "lan", "2": "dmz"}            # zoneObjZoneType (0 untrusted, 1 trusted, 2 public)
SEC_ROLE = {"trusted": "lan", "untrusted": "wan", "public": "dmz"}
ROLE_SEC = {"lan": "trusted", "wan": "untrusted", "dmz": "public"}
ACTION_IN = {"2": "accept", "1": "deny", "0": "reject"}     # .exp policyAction: Allow, Discard, Deny
CLI_ACTION = {"allow": "accept", "discard": "deny", "deny": "reject"}
ACTION_OUT = {v: k for k, v in CLI_ACTION.items()}
ENC = {"0": "des", "2": "3des", "4": "aes-128", "5": "aes-192", "6": "aes-256"}   # ipsecPh*CryptAlg (3 unverified: left out)
HASH = {"1": "md5", "2": "sha1", "4": "sha384", "5": "sha512"}                    # ipsecPh*AuthAlg (3 unverified: left out)
ICMP = {0: "echo-reply", 3: "destination-unreachable", 4: "source-quench", 5: "redirect", 6: "alternative-host",
        8: "echo-request", 9: "router-advertise", 10: "router-solicit", 11: "time-exceeded", 12: "parameter-problem",
        13: "timestamp", 14: "timestamp-reply", 15: "info-request", 16: "info-reply", 17: "address-mask-request",
        18: "address-mask-reply", 30: "traceroute", 31: "datagram-error", 32: "mobile-host-redirect",
        35: "mobile-registration-request", 36: "mobile-registration-reply", 37: "domain-name", 38: "domain-name-reply"}
ICMP_BY_NAME = {v: k for k, v in ICMP.items()}
# SonicOS 7 'service-object NAME icmpv6 <sub-type>' names (E-CLI guide) by ICMPv6 type number (IANA); spelling as SonicOS
ICMP6 = {1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem", 128: "echo-request",
         129: "echo-reply", 130: "multicast-listener-query", 131: "multicast-listener-report", 132: "multicast-listener-done",
         133: "router-solicitation", 134: "router-advertisement", 135: "neighbour-solicitation",
         136: "neighbour-advertisement", 137: "redirect", 138: "router-renumbering", 139: "node-query",
         140: "node-response", 141: "inverse-nd-solicitation", 142: "inverse-nd-advertisement",
         143: "v2-multicast-listerner-report", 144: "home-discover-request", 145: "home-discover-reply",
         146: "mobile-prefix-solicitation", 147: "mobile-prefix-advertisement", 148: "certification-path-solicitation",
         149: "certification-path-advertisement", 151: "multicast-router-advertisement",
         152: "multicast-router-solicitation", 153: "multicast-router-termination", 154: "fmipv6", 155: "rpl-control"}
ICMP6_BY_NAME = {v: k for k, v in ICMP6.items()}
# SonicOS 7 E-CLI proposal values (guide: 'proposal ike' / 'proposal ipsec'); keys are fortigate_ir._prop spellings
VPN_ENC1 = {"des": "des", "3des": "triple-des", "aes128": "aes-128", "aes192": "aes-192", "aes256": "aes-256"}
VPN_ENC2 = dict(VPN_ENC1, aes128gcm="aes-gcm16-128", aes256gcm="aes-gcm16-256")
VPN_HASH = {"md5": "md5", "sha1": "sha-1", "sha256": "sha-256", "sha384": "sha-384", "sha512": "sha-512"}
VPN_DH = (1, 2, 5, 14, 19, 20, 21, 25, 26)
IP_KW = {47: "gre", 50: "esp", 51: "ah", 88: "eigrp"}       # keyword services without a sub-type; others: custom <n>
IP_BY_KW = dict({v: k for k, v in IP_KW.items()}, ipcomp=108, l2tp=115, **{"6over4": 41})


def _on(v):
    return str(v).strip().lower() in ("1", "on", "true", "yes", "enable", "enabled")


def _ip(v):
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except ValueError:
        return ""


def _ip6(v):
    try:
        return str(ipaddress.IPv6Address(str(v).strip()))
    except ValueError:
        return ""


def _classify(v):
    """model.classify plus IPv6 literals (host, prefix, 'a-b' range)."""
    s = str(v).strip()
    lo, _, hi = s.partition("-")
    try:
        if hi:
            a, b = ipaddress.IPv6Address(lo.strip()), ipaddress.IPv6Address(hi.strip())
            return ("host", str(a)) if a == b else ("range", f"{a}-{b}")
        n = ipaddress.IPv6Network(s, strict=False)
        return ("host", str(n.network_address)) if n.prefixlen == 128 else ("subnet", str(n))
    except ValueError:
        return model.classify(s)


def _net(a):
    """model.network_of for both families (IPv6 range -> smallest covering prefix), or None."""
    if not a or model.family(a) != 6:
        return model.network_of(a) if a else None
    try:
        if a["type"] == "range":
            lo, hi = (ipaddress.IPv6Address(x.strip()) for x in a["value"].split("-"))
            n = ipaddress.IPv6Network(f"{lo}/128")
            while hi not in n and n.prefixlen > 0:
                n = n.supernet()
            return n
        return ipaddress.IPv6Network(a["value"], strict=False)
    except ValueError:
        return None


def _gone(m, level, area, kind, name, msg, status="unsupported"):
    """A source object the reader does not carry: its note and its ledger row (reason = the note)."""
    note(m, level, area, msg)
    model.ledger(m, kind, name, status, msg, "Recreate it on the target if needed.")


# ---- detect ----------------------------------------------------------------------------------------------------
_PAIRS = re.compile(r"^&?[A-Za-z][\w.\-]*=[^&\n]*[&\n][A-Za-z][\w.\-]*=")
_KEYS = re.compile(r"(?:^|[&\n])(?:buildNum|shortProdName|addrObjId_\d+|svcObjId_\d+|policyAction_\d+|zoneObjId_\d+|"
                   r"iface_name_\d+|natPolicyOrigSrc_\d+)=")
_CLI = re.compile(r"^(?:address-object (?:ipv4|ipv6|fqdn)|address-group ipv[46]|service-object|service-group|"
                  r"access-rule ipv[46]|nat-policy ipv[46]|route-policy ipv[46]) ", re.M)


def _b64(t):
    b = re.sub(r"\s+", "", t.strip().rstrip("&"))
    return base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-8", "replace")


def _kind(t):
    """-> ("exp" | "kv" | "cli" | "", text). For "exp" only a prefix is decoded (detect); read() decodes all."""
    t = t.lstrip("\ufeff \r\n\t")
    head = t[:4000]
    if re.fullmatch(r"[A-Za-z0-9+/=\r\n]+&*\s*", head) and len(head) >= 16:
        b = re.sub(r"\s+", "", head).rstrip("&")
        try:
            if _PAIRS.match(_b64(b[:len(b) // 4 * 4])):
                return "exp", t
        except (binascii.Error, ValueError):
            pass
    if _KEYS.search(t[:200000]) and len(re.findall(r"(?:^|[&\n])[A-Za-z]\w*_\d+=", t[:200000])) >= 3:
        return "kv", t
    hits = len(_CLI.findall(t[:200000])) + len(re.findall(r"^\s+ip-assignment \S+ (?:static|dhcp|pppoe)", t[:200000], re.M))
    if hits >= 2 or re.match(r"# Ark .*SonicWall E-CLI script", t):
        return "cli", t
    return "", t


def detect(text):
    try:
        return bool(_kind(text.decode("utf-8", "replace") if isinstance(text, bytes) else text)[0])
    except Exception:
        return False


# ---- read --------------------------------------------------------------------------------------------------------
def read(data, name=""):
    m = model.empty(VENDOR, bgp=None, ospf=None)
    try:
        text = data.decode("utf-8-sig", "replace") if isinstance(data, bytes) else str(data)
        kind, text = _kind(text)
        if kind == "exp":
            try:
                text = _b64(text)
            except (binascii.Error, ValueError) as e:
                note(m, "error", "file", f"The .exp file is not valid base64 ({e}); nothing was read.")
                return m
        if kind in ("exp", "kv"):
            _read_kv(m, _pairs(text))
        elif kind == "cli":
            _read_cli(m, text)
        else:
            note(m, "error", "file", "This is not a SonicWall settings export (.exp) or SonicOS CLI text. Encrypted "
                 "exports (SonicOS 8 can encrypt them) cannot be read: export the settings unencrypted.")
        _finish(m)
    except Exception as e:                               # contract: never raise on odd input
        note(m, "error", "file", f"The file could not be read completely ({type(e).__name__}: {e}); the result is "
             "incomplete.")
    return m


def _pairs(text):
    """key=value pairs (split on '&' and line breaks), values URL-decoded. Later duplicates win."""
    kv = {}
    for p in re.split(r"[&\r\n]", text):
        k, sep, v = p.partition("=")
        if sep and re.fullmatch(r"[A-Za-z][\w.\-]*", k.strip()):
            kv[k.strip()] = urllib.parse.unquote_plus(v)
    return kv


def _idx(kv, prefix):
    n = len(prefix)
    return sorted({int(k[n:]) for k in kv if k.startswith(prefix) and k[n:].isdigit()})


def _well_known(m, name):
    """A SonicOS built-in service the export only names (e.g. HTTP): defined from model.WELL_KNOWN."""
    wk = model.WELL_KNOWN.get(str(name).upper())
    if not wk:
        return False
    if any(s["name"] == name for s in m["services"]):
        return True
    m["services"].append(model.svc(name, wk[0], [[wk[1], wk[1]]], comment="SonicOS built-in"))
    model.ledger(m, "service", name, "changed", f"built-in service {name} is not in the file; defined as {wk[0]}/{wk[1]}")
    return True


def _read_kv(m, kv):
    g = lambda k, i, d="": kv.get(f"{k}_{i}", d)
    m["model"], m["version"] = kv.get("shortProdName", ""), kv.get("buildNum", "")
    m["hostname"] = kv.get("firewallName", "") or kv.get("firewallDnsName", "")
    if m["version"] and not re.match(r"[67]\.", m["version"]):
        note(m, "warn", "file", f"SonicOS {m['version']}: Ark reads 6.5 and 7.x exports; other versions are read on the "
             "same keys but are not verified.")
    # zones
    ztype = {}
    for i in _idx(kv, "zoneObjId_"):
        z = g("zoneObjId", i).strip()
        if z and z not in ztype:
            ztype[z] = ZONE_TYPE.get(g("zoneObjZoneType", i), "")
            m["zones"].append({"name": z, "interfaces": []})
            if _on(g("zoneObjIntraZoneCom", i)):
                m["zones"][-1]["intrazone"] = "allow"
    # interfaces
    byifnum, rows = {}, []
    for i in _idx(kv, "iface_name_"):
        n = g("iface_name", i).strip()
        if n:
            byifnum[g("iface_ifnum", i, str(i)).strip()] = n
            rows.append((i, n))
    seen = set()
    for i, n in rows:
        if n in seen:
            continue
        seen.add(n)
        zone = g("interface_Zone", i).strip()
        role = ztype.get(zone, "")
        cand = [("iface_lan_ip", "iface_lan_mask"), ("iface_static_ip", "iface_static_mask"),
                ("iface_mgmt_ip", "iface_mgmt_netmask")]
        if role == "wan":
            cand = cand[1:2] + cand[:1] + cand[2:]
        ip = next((model.to_cidr(_ip(g(a, i)), g(b, i).strip() or "255.255.255.255") for a, b in cand
                   if _ip(g(a, i)) not in ("", "0.0.0.0")), "")
        tag = int(g("iface_vlan_tag", i, "0") or 0) if g("iface_vlan_tag", i, "0").strip().isdigit() else 0
        it = model.iface(n, kind="vlan" if tag else "physical", ip=ip, mode="dhcp" if _on(g("iface_dhcp_enable", i)) else "static",
                         vlan=tag or None, parent=(byifnum.get(g("iface_vlan_parent", i).strip()) or n.split(":V")[0]) if tag else "",
                         zone=zone, description=g("iface_comment", i), role=role,
                         enabled=not (_on(g("iface_port_disabled", i)) or _on(g("portShutdown", i))),
                         access=[a for a in ("https", "http", "ssh", "ping", "snmp") if _on(g(f"iface_{a}_mgmt", i))])
        m["interfaces"].append(it)
        if zone:
            z = next((z for z in m["zones"] if z["name"] == zone), None)
            if z is None:
                z = {"name": zone, "interfaces": []}
                m["zones"].append(z)
            z["interfaces"].append(n)
        gw = _ip(g("iface_static_gateway", i))
        if role == "wan" and gw not in ("", "0.0.0.0"):
            m["routes"].append(model.route("0.0.0.0/0", gw, n, 1, True, f"default gateway of {n}"))
    ifname = lambda v: ANY if str(v).strip() in ("", "-1") else byifnum.get(str(v).strip(), str(v).strip())
    # addresses
    defined = set()
    for i in _idx(kv, "addrObjId_"):
        n, t = g("addrObjId", i), g("addrObjType", i).strip()
        if not n or n in defined:
            continue
        defined.add(n)
        ip1, ip2 = _ip(g("addrObjIp1", i)), _ip(g("addrObjIp2", i))
        if t == "8":
            m["addr_groups"].append({"name": n, "members": [], "comment": ""})
            continue
        if t == "1" and ip1:
            a = model.addr(n, "host", ip1)
        elif t == "2" and ip1 and ip2:
            a = model.addr(n, "range", f"{ip1}-{ip2}")
        elif t == "4" and ip1 and ip2:
            a = model.addr(n, *model.classify(model.to_cidr(ip1, ip2)))
        else:
            _gone(m, "warn", "address", "address", n, f"Address object {n}: type {t or '?'} ({g('addrObjIp1', i)} "
                  f"{g('addrObjIp2', i)}) is not a host, range, network or group; not carried.")
            continue
        a["zone"] = g("addrObjZone", i)
        m["addresses"].append(a)
    for i in _idx(kv, "addrObjFqdnId_"):
        n = g("addrObjFqdnId", i)
        if n and n not in defined:
            defined.add(n)
            m["addresses"].append(dict(model.addr(n, "fqdn", g("addrObjFqdn", i).strip()), zone=g("addrObjFqdnZone", i)))
    gone = {}
    for i in _idx(kv, "addrObjMacId_"):
        n = kv[f"addrObjMacId_{i}"]
        if n and n not in defined:
            gone[n] = "MAC address object"
            _gone(m, "info", "address", "address", n, f"MAC address object {n} is not carried (no other vendor matches "
                  "firewall rules on MAC addresses the same way).")
    for i in _idx(kv, "addrObjV6Id_"):                  # IPv6 keys: faridlav/SonicWallParser only (UNCONFIRMED)
        n, t = g("addrObjV6Id", i), g("addrObjV6Type", i).strip()
        if not n or n in defined:
            continue
        defined.add(n)
        ip1, ip2, pl = _ip6(g("addrObjV6Ip1", i)), _ip6(g("addrObjV6Ip2", i)), g("addrObjV6PrefixLen", i).strip()
        if t == "8":
            m["addr_groups"].append({"name": n, "members": [], "comment": ""})
            continue
        if t == "1" and ip1:
            a = model.addr(n, "host", ip1)
        elif t == "2" and ip1 and ip2:
            a = model.addr(n, *_classify(f"{ip1}-{ip2}"))
        elif t == "4" and ip1 and pl.isdigit() and int(pl) <= 128:
            a = model.addr(n, *_classify(f"{ip1}/{pl}"))
        else:
            gone[n] = "IPv6 address object of an unknown kind"
            _gone(m, "warn", "address", "address", n, f"IPv6 address object {n}: type {t or '?'} ({g('addrObjV6Ip1', i)} "
                  f"{g('addrObjV6Ip2', i)} /{pl}) is not a host, range, network or group; not carried.")
            continue
        a["zone"] = g("addrObjV6Zone", i)
        m["addresses"].append(a)
    _members(m, kv, "addro_atomToGrp_", "addro_grpToGrp_", m["addr_groups"], {a["name"] for a in m["addresses"]}, gone, "address")
    # services
    sdef = set()
    for i in _idx(kv, "svcObjId_"):
        n, t = g("svcObjId", i), g("svcObjType", i).strip()
        if not n or n in sdef:
            continue
        sdef.add(n)
        if t == "2":
            m["svc_groups"].append({"name": n, "members": [], "comment": ""})
            continue
        s = _svc_from_exp(n, g("svcObjIpType", i).strip(), g("svcObjPort1", i).strip(), g("svcObjPort2", i).strip())
        if t != "1" or s is None:
            gone[n] = "service object of an unknown kind"
            _gone(m, "warn", "service", "service", n, f"Service object {n}: type {t or '?'} / IP type "
                  f"{g('svcObjIpType', i) or '?'} is not carried.")
            continue
        m["services"].append(s)
    _members(m, kv, "so_atomToGrp_", "so_grpToGrp_", m["svc_groups"], {s["name"] for s in m["services"]}, gone, "service")
    # rules, IPv4 then IPv6 (keys ...V6_N, faridlav only: UNCONFIRMED); order: zone pair as first seen, then
    # policyPriority (7.x) / index inside the pair
    have, defaults = _have(m), 0
    for sfx, pre in (("", ""), ("V6", "v6-")):
        G = lambda k, i: g(k + sfx, i)
        idx = _idx(kv, f"policyAction{sfx}_")
        pair_at = {}
        for i in idx:
            pair_at.setdefault((G("policySrcZone", i), G("policyDstZone", i)), len(pair_at))
        prio = lambda i: int(G("policyPriority", i)) if G("policyPriority", i).strip().isdigit() else 0
        for i in sorted(idx, key=lambda i: (pair_at[(G("policySrcZone", i), G("policyDstZone", i))], prio(i), i)):
            act, why = G("policyAction", i).strip(), []
            if act not in ACTION_IN:
                why.append(f"SonicOS action value {act or '?'} is not known")
            r = model.rule(pre + str(i), name=G("policyName", i), enabled=G("policyEnabled", i).strip() == "1",
                           src_if=[G("policySrcZone", i) or ANY], dst_if=[G("policyDstZone", i) or ANY],
                           src=[G("policySrcNet", i) or ANY], dst=[G("policyDstNet", i) or ANY],
                           services=[G("policyDstSvc", i) or ANY], action=ACTION_IN.get(act, "deny"),
                           log=_on(G("policyLog", i)), schedule=G("policyTime", i).strip(),
                           comment=G("policyComment", i), line=i)
            whom = G("policyWhom", i).strip()
            if whom not in ("", "0"):
                r["users"] = [whom]
            if G("policySrcSvc", i).strip():
                why.append(f"source port service {G('policySrcSvc', i)} is not carried")
            if G("policyDefaultRule", i).strip() == "2":     # 7.x built-in default rule: the new box has its own
                model.ledger(m, "rule", r["id"], "skipped", "built-in SonicOS default access rule: not carried (the "
                             "target has its own defaults)", "If it was changed on the old box, change it on the new one "
                             "by hand.")
                defaults += 1
                continue
            _rule_refs(m, r, why, gone, have)
            r["family"] = 6 if sfx else 4                # an access rule is IPv4 or IPv6, never both
            if sfx:
                _pin6(m, r, have)
            m["rules"].append(r)
    if defaults:
        note(m, "info", "rule", f"{defaults} built-in default access rules (policyDefaultRule=2) were not carried: the new "
             "box has its own. If any was changed on the old box, change it on the new one by hand.")
    if _idx(kv, "addrObjV6Id_") or _idx(kv, "policyActionV6_"):
        note(m, "info", "interface", "IPv6 objects and rules were read; IPv6 interface addresses and IPv6 routes are not "
             "read from a .exp (their keys are not documented): set them on the target, or load the E-CLI text "
             "(show current-config) instead.")
    # NAT
    for i in _idx(kv, "natPolicyOrigSrc_"):
        _nat(m, g("natPolicyName", i) or f"nat-{i}", ifname(g("natPolicySrcIface", i)), ifname(g("natPolicyDstIface", i)),
             g("natPolicyOrigSrc", i), g("natPolicyOrigDst", i), g("natPolicyOrigSvc", i), g("natPolicyTransSrc", i),
             g("natPolicyTransDst", i), g("natPolicyTransSvc", i), g("natPolicyEnabled", i).strip() == "1",
             _on(g("natPolicyReflexive", i)), g("natPolicyComment", i), g("natPolicyNonDeletable", i).strip() == "1")
    # routes: undocumented keys; both families seen in public tools are read
    fams = {}
    for k, v in kv.items():
        x = re.fullmatch(r"(pbrObj|routePol)([A-Za-z]+)_(\d+)", k)
        if x:
            fams.setdefault((x.group(1), int(x.group(3))), {})[x.group(2).lower()] = v.strip()
    for (fam, i), f in sorted(fams.items()):
        _route(m, f"{fam}{i}", f.get("src", ""), f.get("dst", ""), f.get("svc", ""), f.get("gw") or f.get("gateway", ""),
               ifname(f.get("ifacename") or f.get("iface") or f.get("interface") or ""), f.get("metric", ""),
               f.get("comment", ""))
    if fams:
        note(m, "info", "route", "Static routes were read from keys that SonicWall does not document (pbrObj*/routePol*): "
             "check every route against the box.")
    # VPN (summary; secrets are never read)
    for i in _idx(kv, "ipsecName_"):
        n = g("ipsecName", i)
        if g("vpnPolicyType", i, "0").strip() not in ("0", ""):
            _gone(m, "info", "vpn", "vpn", n, f"VPN policy {n} is a GroupVPN / remote-access policy: not carried.", "manual")
            continue
        ex = g("ipsecP1Exch", i).strip()
        p1 = [f"{ENC[e]}-{HASH[h]}" for e, h in [(g("ipsecPh1CryptAlg", i).strip(), g("ipsecPh1AuthAlg", i).strip())]
              if e in ENC and h in HASH]
        p2 = [f"{ENC[e]}-{HASH[h]}" for e, h in [(g("ipsecPh2CryptAlg", i).strip(), g("ipsecPh2AuthAlg", i).strip())]
              if e in ENC and h in HASH]
        bound = g("ipsecBoundToIfnumOrZone", i).strip()
        v = {"name": n, "interface": byifnum.get(bound, bound), "peer": g("ipsecGwAddr", i).strip(),
             "ike": {"1": 1, "2": 1, "3": 2}.get(ex, 0), "p1": p1, "p2": p2,
             "dh": [x for x in (g("ipsecP1DHGrp", i).strip(),) if x.isdigit() and x != "0"],
             "local": _nets(m, g("ipsecLocalNetwork", i)), "remote": _nets(m, g("ipsecRemoteNetwork", i)), "psk": False,
             "comment": "disabled on the source" if _on(g("ipsecSaDisabled", i)) else ""}
        m["vpns"].append(v)
        if not (p1 and p2) or not v["ike"]:
            note(m, "info", "vpn", f"VPN policy {n}: proposals / IKE version use SonicOS codes Ark cannot map with certainty "
                 "(left empty); rebuild it from the box.")
    if m["vpns"]:
        note(m, "info", "vpn", f"{len(m['vpns'])} site-to-site VPN policies read as a summary (peer, networks, proposals "
             "where certain). The authentication method and keys are not read: re-enter them on the target.")
    for i in _idx(kv, "natPolicyOrigSrcV6_"):
        _gone(m, "info", "nat", "nat", f"nat6-{i}", f"IPv6 NAT policy nat6-{i} (NAT66 / NAT64) is not carried: Ark notes "
              "IPv6 NAT only.", "manual")
    for fam, what in (("userObjId_", "local users"), ("userGroupObjId_", "user groups"), ("schedObjId_", "schedules"),
                      ("prefs_dhdynstart_", "DHCP scopes")):
        k = _idx(kv, fam)
        if k:
            note(m, "info", "file", f"{len(k)} {what} are not converted (only rules that use them say so).")
    m["users"] = [g("userObjId", i) for i in _idx(kv, "userObjId_")] + [g("userGroupObjId", i) for i in _idx(kv, "userGroupObjId_")]


def _svc_from_exp(n, ipt, p1, p2):
    try:
        ipt, a, b = int(ipt or 0), int(p1 or 0), int(p2 or 0)
    except ValueError:
        return None
    if ipt in (6, 17):
        a, b = (b, b) if a == 0 and b else (a, b or a)
        return model.svc(n, "tcp" if ipt == 6 else "udp", [] if a == b == 0 else [[min(a, b), max(a, b)]])
    if ipt in (1, 58):                                   # shortcut: ICMP type read from Port1 when Port1 == Port2 (unverified)
        return model.svc(n, "icmp" if ipt == 1 else "icmp6", icmp_type=a if a == b and 0 <= a <= 255 else None)
    if 0 < ipt <= 255:
        return model.svc(n, "ip", ipproto=ipt)
    return None


def _members(m, kv, mk, gk, groups, leaves, gone, what):
    by = {x["name"]: x for x in groups}
    for i in _idx(kv, mk):
        mem, grp = kv.get(f"{mk}{i}", ""), kv.get(f"{gk}{i}", "")
        if not mem or not grp:
            continue
        if grp not in by:
            by[grp] = {"name": grp, "members": [], "comment": ""}
            groups.append(by[grp])
        if mem in gone:
            model.ledger(m, "addr_group" if what == "address" else "svc_group", grp, "partial",
                         f"member {mem} ({gone[mem]}) left out")
        elif mem not in by[grp]["members"]:
            by[grp]["members"].append(mem)
    names_ = set(by)
    for x in groups:                                     # a member that is neither an object nor a group: drop it
        bad = [y for y in x["members"] if y not in leaves and y not in names_]
        if bad:
            x["members"] = [y for y in x["members"] if y not in bad]
            model.ledger(m, "addr_group" if what == "address" else "svc_group", x["name"], "partial",
                         f"members {', '.join(bad)} are not defined in the file and were left out")


def _have(m):
    """(address and address group names, service and service group names) of the model, for fast lookups."""
    return ({x["name"] for x in m["addresses"] + m["addr_groups"]}, {x["name"] for x in m["services"] + m["svc_groups"]})


def _rule_refs(m, r, why, gone, have):
    """Unknown names in a rule: a built-in service is defined, anything else makes the rule DISABLED (F5)."""
    for key, tbl in (("src", have[0]), ("dst", have[0]), ("services", have[1])):
        out = []
        for x in r[key]:
            if x == ANY or x in tbl or key == "services" and _well_known(m, x):
                out.append(x)
                tbl.add(x)
            else:
                why.append(f"{x} ({gone.get(x, 'not defined in the file')}) is not carried")
        r[key] = out or [ANY]
    if why:
        r["disabled_why"] = "; ".join(why)
        if r["enabled"]:
            model.ledger(m, "rule", r["id"], "disabled", f"written disabled: {r['disabled_why']}", "Fix it, then enable it.")


def _pin6(m, r, have):
    """An IPv6 rule with any/any addresses gets destination '::/0' (IPv6 any), so no writer turns it into an IPv4 rule."""
    if r["src"] == [ANY] and r["dst"] == [ANY]:
        r["dst"] = [_addr_ref(m, "::/0")]
        have[0].add("::/0")


def _addr_ref(m, x):
    """Address name or literal (host/network/range, IPv4 or IPv6) -> model name (literals become objects), ANY, or None."""
    x = str(x or "").strip()
    if x in ("", "any", "Any") or x.lower() == "any":
        return ANY
    if any(a["name"] == x for a in m["addresses"]) or any(g_["name"] == x for g_ in m["addr_groups"]):
        return x
    t, v = _classify(x)
    if t in ("host", "subnet", "range"):
        if not any(a["name"] == x for a in m["addresses"]):
            m["addresses"].append(model.addr(x, t, v))
        return x
    return None


def _svc_parts(m, name):
    """Service name -> (proto, 'lo-hi' or 'lo') for a single tcp/udp range, ('', '') for any, None otherwise."""
    if name in ("", ANY) or str(name).lower() == "any":
        return "", ""
    s = next((s for s in m["services"] if s["name"] == name), None)
    if s is None and _well_known(m, name):
        s = m["services"][-1]
    if s is None or s["proto"] not in ("tcp", "udp") or len(s["dst"]) > 1:
        return None
    if not s["dst"]:
        return s["proto"], ""
    lo, hi = s["dst"][0]
    return s["proto"], str(lo) if lo == hi else f"{lo}-{hi}"


def _nat(m, n, in_if, out_if, os_, od, osv, ts, td, tsv, enabled, reflexive, comment, builtin=False):
    lk = n
    if builtin:
        model.ledger(m, "nat", lk, "skipped", "built-in SonicOS NAT policy (cannot be deleted on the box): not carried")
        return
    orig = lambda x: str(x or "").strip().lower() in ("", "original")
    src = _addr_ref(m, os_)
    dst = "interface" if in_if not in (ANY, "") and str(od).strip() == f"{in_if} IP" else _addr_ref(m, od)
    tsrc = "" if orig(ts) else ("interface" if out_if not in (ANY, "") and ts.strip() == f"{out_if} IP" else _addr_ref(m, ts))
    tdst = "" if orig(td) else _addr_ref(m, td)
    bad = [x for x, y in ((os_, src), (od, dst), (ts, tsrc), (td, tdst)) if y is None]
    if bad:
        return _gone(m, "warn", "nat", "nat", lk, f"NAT policy {n}: {', '.join(bad)} cannot be carried (not defined in "
                     "the file, or not an IPv4 object); the NAT policy is not carried.")
    if tsrc and tdst:
        return _gone(m, "warn", "nat", "nat", lk, f"NAT policy {n} translates both source and destination (loopback / "
                     "hairpin NAT); the model holds one direction per entry, so it is not carried. Rebuild it by hand.")
    sp = _svc_parts(m, osv)
    tp = ("", "") if orig(tsv) else _svc_parts(m, tsv)
    if sp is None or tp is None or (tp[0] and sp[0] and tp[0] != sp[0]):
        return _gone(m, "warn", "nat", "nat", lk, f"NAT policy {n}: service {osv or 'any'} -> {tsv or 'original'} is not "
                     "one TCP/UDP port range; not carried.")
    kw = dict(enabled=enabled, in_if=in_if, out_if=out_if, orig_src=src, orig_dst=dst, comment=comment,
              proto=sp[0] or tp[0], orig_port=sp[1], trans_port=tp[1] if tp[1] != sp[1] else "")
    if tdst:
        if dst == ANY:
            return _gone(m, "warn", "nat", "nat", lk, f"NAT policy {n} translates the destination of any traffic; not carried.")
        m["nat"].append(model.nat(n, "static" if reflexive and not (sp[0] or tp[0]) else "dnat", trans_dst=tdst, **kw))
        if reflexive and (sp[0] or tp[0]):
            model.ledger(m, "nat", lk, "changed", "reflexive port forward carried one way (the reverse policy is not carried)")
    elif tsrc:
        m["nat"].append(model.nat(n, "snat", trans_src=tsrc, **kw))
    else:
        m["nat"].append(model.nat(n, "identity", **kw))


def _route(m, key, src, dst, svc, gw, iface, metric, comment, six=False):
    if str(src).strip().lower() not in ("", "any") or str(svc).strip().lower() not in ("", "any"):
        return _gone(m, "warn", "route", "route", key, f"Route {key} matches on source or service (policy-based routing); "
                     "not carried.")
    d = _addr_ref(m, dst)
    a = next((a for a in m["addresses"] if a["name"] == d), None) if d not in (None, ANY) else None
    net = ("::/0" if six else "0.0.0.0/0") if d == ANY else (_net(a) if a and a["type"] in ("host", "subnet") else None)
    g = _ip(gw) or _ip6(gw) or next((a["value"] for a in m["addresses"] if a["name"] == gw and a["type"] == "host"), "")
    if net is None or (gw and not g and str(gw).strip().lower() not in ("default", "0.0.0.0", "::")):
        return _gone(m, "warn", "route", "route", key, f"Route {key}: destination {dst or 'any'} / gateway {gw or '-'} is "
                     "not a plain network and host; not carried.")
    met = int(metric) if str(metric).strip().isdigit() else 1
    m["routes"].append(model.route(str(net), "" if g in ("0.0.0.0", "::") else g, "" if iface == ANY else iface, met, True,
                                   comment))


def _nets(m, name):
    """Address name -> list of CIDRs (groups flattened), [] when any or not plain."""
    if not name or name.lower() == "any":
        return []
    A, _ = model.index(m)
    out = []
    for y in model.flatten(name, {g_["name"]: g_ for g_ in m["addr_groups"]}):
        a = A.get(y)
        n = model.network_of(a) if a and a["type"] in ("host", "subnet") else None
        if n is None:
            return []
        out.append(str(n))
    return out


def _finish(m):
    """Zones rules name that are not defined (SonicOS built-ins), and a check that every reference resolves."""
    have = _have(m)
    for groups, kind, tbl in ((m["svc_groups"], "svc_group", have[1]), (m["addr_groups"], "addr_group", have[0])):
        for g_ in groups:                                # members the file only names: built-in service, else left out
            bad = [x for x in g_["members"] if x not in tbl and not (kind == "svc_group" and _well_known(m, x))]
            tbl.update(x for x in g_["members"] if x not in bad)
            if bad:
                g_["members"] = [x for x in g_["members"] if x not in bad]
                model.ledger(m, kind, g_["name"], "partial", f"members {', '.join(bad)} are not defined in the file and "
                             "were left out", "Add them on the target if needed.")
    have = {z["name"] for z in m["zones"]} | {i["name"] for i in m["interfaces"]}
    for r in m["rules"]:
        for z in r["src_if"] + r["dst_if"]:
            if z != ANY and z not in have:
                have.add(z)
                m["zones"].append({"name": z, "interfaces": []})
                if z not in BUILTIN_ZONES:
                    note(m, "warn", "zone", f"Zone {z} is used by rules but not defined in the file.")
    for p in model.validate(m):
        note(m, "warn", "file", f"Reference problem in the file: {p}.")


# ---- read: SonicOS 7 E-CLI ------------------------------------------------------------------------------------------
SUB = {   # sub-commands that may follow their block at column 0 (flat scripts) instead of indented below it
    "address-object": {"name", "uuid", "host", "network", "range", "zone", "domain", "dns-ttl"},
    "address-group": {"name", "uuid", "address-object", "address-group"},
    "service-object": {"name", "uuid", "tcp", "udp", "icmp", "custom", "gre", "esp", "ah", "eigrp", "l2tp", "ipcomp"},
    "service-group": {"name", "uuid", "service-object", "service-group"},
    "access-rule": {"name", "uuid", "comment", "enable", "logging", "priority", "from", "to", "action", "source",
                    "destination", "service", "schedule", "users"},
    "nat-policy": {"name", "uuid", "comment", "enable", "priority", "reflexive", "inbound", "outbound", "source",
                   "destination", "service", "translated-source", "translated-destination", "translated-service"},
    "route-policy": {"name", "uuid", "comment", "metric", "distance", "interface", "source", "destination", "service",
                     "gateway"},
    "routing": {"mode", "bgp", "ospf", "ospfv3", "rip", "ripng", "nsm", "policy"},
    "router": {"bgp", "neighbor", "network", "redistribute", "ospf", "router-id", "passive-interface", "area",
               "address-family", "exit-address-family", "default-information", "summary-address", "timers", "distance",
               "maximum-paths", "auto-summary", "synchronization", "aggregate-address"},
}
SKIP = re.compile(r"^(configure( terminal)?|commit( best-effort)?|commit-with-exit|end|cancel|cli .*|show .*|% .*|"
                  r"write( file| memory| terminal)?|ARS \S+>.*)$", re.I)


def _tok(s):
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()


def _blocks(text):
    """[(line number, tokens of the block's first line, [(line, tokens) of its sub-commands])]."""
    out, cur, flat = [], None, True
    for k, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#!" or SKIP.match(s):
            continue
        ind = len(raw) - len(raw.lstrip())
        if s == "exit":
            if ind == 0:
                cur = None                               # flat script: exit at column 0 ends the block
            continue                                     # indented exits end sub-modes; indentation ends blocks
        t = _tok(s)
        if not t:
            continue
        head = t[0] if t[0] != "no" or len(t) < 2 else t[1]
        if cur is not None and (ind > 0 or flat and head in SUB.get(cur[1][0], ())):
            cur[2].append((k, t))
            flat = flat and ind == 0                     # an indented block ends at the next column-0 line
        elif ind == 0:
            cur, flat = (k, t, []), True
            out.append(cur)
    return out


def _spec(t, i, kinds=("any", "name", "group", "fqdn", "host", "network", "range", "original", "mac", "protocol",
                       "icmp-udp-tcp", "default", "embedded-ipv4-address")):
    """Address/service spec at t[i] -> (kind, value, next index). value: name, 'ip', 'ip/mask', 'a-b', (p, b, e)."""
    k = t[i] if i < len(t) else ""
    if k not in kinds:
        return None, None, i
    if k in ("any", "original", "icmp-udp-tcp", "default", "embedded-ipv4-address"):
        return k, None, i + 1
    if k == "network" and i + 2 < len(t):
        return k, model.to_cidr(t[i + 1], t[i + 2].lstrip("/")), i + 3
    if k == "range" and i + 2 < len(t):
        return k, f"{t[i + 1]}-{t[i + 2]}", i + 3
    if k == "protocol" and i + 3 < len(t):
        return k, (t[i + 1].lower(), t[i + 2], t[i + 3]), i + 4
    return (k, t[i + 1], i + 2) if i + 1 < len(t) else (None, None, i + 1)


def _kw(t, i, out):
    """Generic 'key value' parsing of a rule/NAT/route line into out (spec keys become (kind, value))."""
    neg = False
    while i < len(t):
        w = t[i]
        if w == "no":
            neg, i = True, i + 1
            continue
        if w in ("source", "destination") and i + 1 < len(t) and t[i + 1] in ("address", "port"):
            k, v, j = _spec(t, i + 2)
            out[f"{w}-{t[i + 1]}"] = (k, v)
            i = j
        elif w in ("source", "destination", "service", "translated-source", "translated-destination", "translated-service",
                   "gateway"):
            k, v, j = _spec(t, i + 1)
            out[w] = (k, v)
            i = j
        elif w in ("enable", "logging", "reflexive", "primitive"):
            out[w] = not neg
            i += 1
        elif w == "distance" and i + 1 < len(t):
            out[w] = t[i + 2] if t[i + 1] == "value" and i + 2 < len(t) else ""
            i += 3 if t[i + 1] == "value" else 2
        elif w == "priority" and i + 1 < len(t):
            out[w] = t[i + 2] if t[i + 1] == "manual" and i + 2 < len(t) else t[i + 1]
            i += 3 if t[i + 1] == "manual" else 2
        elif w == "schedule" and i + 1 < len(t):
            out[w] = "" if t[i + 1] == "always-on" else t[i + 2] if t[i + 1] == "name" and i + 2 < len(t) else t[i + 1]
            i = len(t) if t[i + 1] == "days" else i + (3 if t[i + 1] == "name" else 2)
        elif w == "users" and i + 1 < len(t):
            out.setdefault("users", []).append(" ".join(t[i + 1:]))
            i = len(t)
        elif i + 1 < len(t) and w in ("from", "to", "action", "name", "comment", "inbound", "outbound", "interface",
                                      "metric", "uuid"):
            out[w] = t[i + 1]
            i += 2
        else:
            i += 1
        neg = False
    return out


def _read_cli(m, text):
    hn = re.search(r'^\s*firewall-name\s+"?([^"\n]+?)"?\s*$', text, re.M)
    m["hostname"] = hn.group(1) if hn else ""
    blocks, nat_n, rule_n, other = _blocks(text), 0, 0, {}
    ifs, v6, zs = {}, {}, {"policy": {}, "bgp": [], "ospf": []}
    for ln, t, sub in blocks:
        cmd = t[0]
        try:
            if cmd == "zone" and len(t) > 1:
                sec = next((x[1][1] for x in sub if x[1][0] == "security-type" and len(x[1]) > 1), "")
                if not any(z["name"] == t[1] for z in m["zones"]):
                    m["zones"].append({"name": t[1], "interfaces": [], "role": SEC_ROLE.get(sec, "")})
            elif cmd == "interface" and len(t) > 2 and t[1] == "ipv6":
                v6[f"{t[2]}:V{t[4]}" if len(t) > 4 and t[3] == "vlan" else t[2]] = [x for _, x in sub]
            elif cmd == "interface" and any(x[:2] in (["ip", "ospf"], ["ipv6", "ospf"], ["ip", "rip"]) for _, x in sub):
                note(m, "info", "routing", f"OSPF/RIP settings of interface {t[1]} (cost, priority, timers, authentication) "
                     "are not carried: set them on the target by hand.")       # ZebOS 'show routing ospf' interface block
            elif cmd == "interface" and len(t) > 1:
                _cli_iface(m, t, sub, ifs)
            elif cmd == "address-object" and len(t) > 2 and t[1] in ("ipv4", "ipv6", "fqdn"):
                _cli_addr(m, t, sub, ln)
            elif cmd == "address-object" and len(t) > 2:
                _gone(m, "info", "address", "address", t[2], f"{t[1].upper()} address object {t[2]} is not carried (no "
                      "other vendor matches firewall rules on it the same way).")
            elif cmd == "address-group" and len(t) > 2 and t[1] in ("ipv4", "ipv6"):
                mem = [x[2] for _, x in sub if len(x) > 2 and x[0] in ("address-object", "address-group")
                       and x[1] in ("ipv4", "ipv6", "fqdn")]       # SonicOS 7 groups of either kind take both families
                m["addr_groups"].append({"name": t[2], "members": mem, "comment": ""})
            elif cmd == "service-object" and len(t) > 1:
                _cli_svc(m, t, sub, ln)
            elif cmd == "service-group" and len(t) > 1:
                mem = [x[1] for _, x in sub if len(x) > 1 and x[0] in ("service-object", "service-group")]
                m["svc_groups"].append({"name": t[1], "members": mem, "comment": ""})
            elif cmd == "access-rule" and len(t) > 1:                       # 'ipv4' is left out in SonicOS 6.5
                rule_n += 1
                _cli_rule(m, t if t[1] in ("ipv4", "ipv6") else t[:1] + ["ipv4"] + t[1:], sub, ln, rule_n)
            elif cmd == "nat-policy" and len(t) > 1 and t[1] == "ipv6":
                nat_n += 1
                n = next((x[1] for _, x in sub if x[0] == "name" and len(x) > 1), "") or f"nat-{nat_n}"
                _gone(m, "info", "nat", "nat", n, f"IPv6 NAT policy {n} (NAT66 / NAT64) is not carried: Ark notes IPv6 NAT "
                      "only.", "manual")
            elif cmd == "nat-policy" and len(t) > 1:
                nat_n += 1
                _cli_nat(m, t if t[1] == "ipv4" else t[:1] + ["ipv4"] + t[1:], sub, nat_n)
            elif cmd == "route-policy" and len(t) > 1 and t[1] in ("ipv4", "ipv6") or cmd == "routing":
                specs = [(ln, t[2:], [x for _, x in sub], t[1] == "ipv6")] if cmd == "route-policy" else \
                    [(k, x[2 if x[1:2] in (["ipv4"], ["ipv6"]) else 1:], [], x[1:2] == ["ipv6"])
                     for k, x in sub if x[0] == "policy"]                  # 6.5: routing / policy
                if cmd == "routing":                     # 7.x: mode advanced, then the ZebOS shells (bgp, ospf)
                    _zebos(m, [(k, x) for k, x in sub if x[0] != "policy"], zs)
                for k, head, more, six in specs:
                    o = _kw(head, 0, {})
                    for x in more:
                        _kw(x, 0, o)
                    val = lambda key: (lambda kv: "" if kv[0] in (None, "any", "default") or not isinstance(kv[1], str)
                                       else kv[1])(o.get(key, (None, None)))
                    _route(m, o.get("name") or f"route-{k}", val("source"), val("destination"), val("service"), val("gateway"),
                           o.get("interface", ""), o.get("distance") or o.get("metric", ""), o.get("comment", ""), six)
            elif cmd == "router" or cmd in ("route-map", "access-list") or cmd in ("ip", "ipv6") and len(t) > 1 and \
                    t[1] in ("prefix-list", "community-list", "as-path", "extcommunity-list", "access-list"):
                _zebos(m, [(ln, t)] + sub, zs)         # ZebOS text ('show routing bgp|ospf' output)
            elif cmd == "vpn" or (cmd == "policy" and ("site-to-site" in t or "tunnel-interface" in t)):
                _cli_vpn(m, t, sub)
            elif cmd in ("administration", "firewall-name"):
                pass
            else:
                other[cmd] = other.get(cmd, 0) + 1
                model.unparsed(m, ln, " ".join(t), "not read: Ark converts zones, interfaces, objects, rules, NAT, "
                               "routes, BGP/OSPF and a VPN summary")
        except (IndexError, ValueError) as e:
            model.unparsed(m, ln, " ".join(t), f"could not be read ({type(e).__name__})")
    if other:
        note(m, "info", "file", "CLI sections not converted: " + ", ".join(f"{k} ({v})" for k, v in sorted(other.items())) + ".")
    for name, sub in v6.items():                         # 'interface ipv6 X0': the IPv6 side of an interface
        it = ifs.get(name)
        if it is None:
            base, _, tag = name.partition(":V")
            it = ifs[name] = model.iface(name, kind="vlan" if tag else "physical", vlan=int(tag) if tag.isdigit() else None,
                                         parent=base if tag else "")
            m["interfaces"].append(it)
        ip = next((x[1] for x in sub if x[0] == "ip" and len(x) > 1), "")
        pl = next((x[1] for x in sub if x[0] == "prefix-length" and len(x) > 1), "")
        gw = next((_ip6(x[1]) for x in sub if x[0] == "gateway" and len(x) > 1), "")
        try:
            it["ip6"] = str(ipaddress.IPv6Interface(ip if "/" in ip else f"{ip}/{pl or 64}")) if ip else ""
        except ValueError:
            it["ip6"] = ""
            note(m, "warn", "interface", f"{name}: IPv6 address {ip}/{pl} is not valid and was left out.")
        if gw:
            m["routes"].append(model.route("::/0", gw, name, 1, True, f"IPv6 default gateway of {name}"))
    for p, what in (("bgp", "BGP"), ("ospf", "OSPF")):
        lst = list(dict.fromkeys(zs[p]))
        if m.get(p) is not None and lst:
            msg = f"{what}: not carried (rebuild by hand): " + "; ".join(lst[:20]) + (" ..." if len(lst) > 20 else "") + "."
            note(m, "info", "routing", msg)
            model.ledger(m, p, p, "partial", msg, "Rebuild these settings on the target by hand.")
            m[p]["lost"] = "; ".join(lst)[:1500]
    if zs["policy"]:
        note(m, "info", "routing", "Routing policy objects are not carried (rebuild them by hand and attach them where "
             "the notes say): " + ", ".join(f"{k} ({v})" for k, v in sorted(zs["policy"].items())) + ".")
    for v in m["vpns"]:                                  # 'bound-to zone WAN': the zone's first interface in the file
        z = v.pop("_zone", "")
        if z:
            v["interface"] = next((i["name"] for i in m["interfaces"] if i["zone"] == z), "")
            v["comment"] = "; ".join(x for x in (v["comment"], f"bound to zone {z}" + (
                "" if v["interface"] else " (no interface of that zone in the file)")) if x)
    have = _have(m)
    for r in m["rules"]:
        _rule_refs(m, r, r.pop("_why", []), {}, have)
        r["family"] = r.pop("_fam", 4)                   # an access rule is IPv4 or IPv6, never both
        if r["family"] == 6:
            _pin6(m, r, have)
    for z in m["zones"]:
        role = z.pop("role", "")
        for i in m["interfaces"]:
            if i["zone"] == z["name"]:
                z["interfaces"].append(i["name"])
                i["role"] = i["role"] or role or {"LAN": "lan", "WAN": "wan", "DMZ": "dmz"}.get(z["name"], "")


def _cli_iface(m, t, sub, ifs):
    name = f"{t[1]}:V{t[3]}" if len(t) > 3 and t[2] == "vlan" else t[1]
    if name in ifs and not sub:                          # a bare 'interface X0' repeated (e.g. ZebOS output): nothing new
        return
    it = model.iface(name, kind="vlan" if name != t[1] else "physical", vlan=int(t[3]) if name != t[1] and t[3].isdigit() else None,
                     parent=t[1] if name != t[1] else "")
    ip = mask = gw = ""
    for _, x in sub:
        if x[0] == "ip-assignment" and len(x) > 2:
            it["zone"] = x[1]
            mode = x[-1]
            it["mode"] = mode if mode in ("dhcp", "pppoe") else "static"
        elif x[0] == "ip" and len(x) > 1:
            ip = x[1]
            if len(x) > 3 and x[2] == "netmask":
                mask = x[3]
        elif x[0] == "netmask" and len(x) > 1:
            mask = x[1]
        elif x[0] == "gateway" and len(x) > 1:
            gw = x[1]
        elif x[0] == "comment" and len(x) > 1:
            it["description"] = x[1]
        elif x[0] == "management" and len(x) > 1:
            it["access"].append(x[1])
        elif x[0] == "shutdown-port":
            it["enabled"] = False
    if _ip(ip):
        it["ip"] = model.to_cidr(_ip(ip), mask.lstrip("/") or "255.255.255.255")
    if _ip(gw) not in ("", "0.0.0.0"):
        m["routes"].append(model.route("0.0.0.0/0", _ip(gw), name, 1, True, f"default gateway of {name}"))
    if it["zone"] and not any(z["name"] == it["zone"] for z in m["zones"]):
        m["zones"].append({"name": it["zone"], "interfaces": []})
    m["interfaces"].append(it)
    ifs[name] = it


def _cli_addr(m, t, sub, ln):
    name, a = t[2], {"zone": ""}
    for x in [t[3:]] + [x for _, x in sub]:
        i = 0
        while i < len(x):
            if x[i] in ("host", "domain", "zone") and i + 1 < len(x):
                a[x[i]] = x[i + 1]
                i += 2
            elif x[i] in ("network", "range") and i + 2 < len(x):
                a[x[i]] = (x[i + 1], x[i + 2].lstrip("/"))
                i += 3
            else:
                i += 1
    if any(o["name"] == name for o in m["addresses"]):
        return
    ip = _ip6 if t[1] == "ipv6" else _ip
    if t[1] == "fqdn" and a.get("domain"):
        o = model.addr(name, "fqdn", a["domain"])
    elif "host" in a and ip(a["host"]):
        o = model.addr(name, "host", ip(a["host"]))
    elif "network" in a and ip(a["network"][0]) and (t[1] == "ipv4" or a["network"][1].isdigit()):
        o = model.addr(name, *_classify(model.to_cidr(ip(a["network"][0]), a["network"][1]) if t[1] == "ipv4" else
                                        f"{ip(a['network'][0])}/{a['network'][1]}"))
    elif "range" in a and ip(a["range"][0]) and ip(a["range"][1]):
        o = model.addr(name, *_classify(f"{ip(a['range'][0])}-{ip(a['range'][1])}"))
    else:
        model.unparsed(m, ln, " ".join(t), "address object without a host, network, range or domain")
        return _gone(m, "warn", "address", "address", name, f"Address object {name} has no usable value; not carried.")
    o["zone"] = a["zone"]
    m["addresses"].append(o)


def _cli_svc(m, t, sub, ln):
    name, s = t[1], None
    for x in [t[2:]] + [x for _, x in sub]:
        if not x:
            continue
        k = x[0].lower()
        if k in ("tcp", "udp") and len(x) > 2 and x[1].isdigit() and x[2].isdigit():
            lo, hi = sorted((int(x[1]), int(x[2])))
            s = model.svc(name, k, [[lo, hi]])
        elif k == "icmp":
            s = model.svc(name, "icmp", icmp_type=ICMP_BY_NAME.get(x[1]) if len(x) > 1 else None)
        elif k == "icmpv6" and len(x) > 1 and x[1] in ICMP6_BY_NAME:
            s = model.svc(name, "icmp6", icmp_type=ICMP6_BY_NAME[x[1]])
        elif k == "custom" and len(x) > 1 and x[1].isdigit():
            n = int(x[1])
            s = model.svc(name, "icmp") if n == 1 else model.svc(name, "icmp6") if n == 58 else model.svc(name, "ip", ipproto=n)
        elif k in IP_BY_KW:
            s = model.svc(name, "ip", ipproto=IP_BY_KW[k])
    if s is None:
        model.unparsed(m, ln, " ".join(t), "service object of a kind Ark does not convert")
        return _gone(m, "warn", "service", "service", name, f"Service object {name}: protocol not converted; not carried.")
    m["services"].append(s)


def _cli_ref(m, kv, kind):
    """(spec kind, value) of a rule/NAT/route line -> model name / ANY / None."""
    k, v = kv
    if k in (None, "any", "original", "icmp-udp-tcp"):
        return ANY
    if k == "protocol":
        p, b, e = v
        p = p.lower()
        if p not in ("tcp", "udp") or not (b.isdigit() and e.isdigit()):
            return None
        n = f"{p}_{b}" if b == e else f"{p}_{b}-{e}"
        if not any(s["name"] == n for s in m["services"]):
            m["services"].append(model.svc(n, p, [[int(b), int(e)]]))
        return n
    if kind == "addr" and k in ("host", "network", "range"):
        return _addr_ref(m, v)
    return v if k in ("name", "group", "fqdn") else None


def _cli_rule(m, t, sub, ln, k):
    o = _kw(t, 2, {})
    for _, x in sub:
        _kw(x, 0, o)
    why = []
    refs = {}
    for key, kind, spec in (("src", "addr", "source-address"), ("dst", "addr", "destination-address"),
                            ("services", "svc", "service")):
        v = _cli_ref(m, o.get(spec, ("any", None)), kind)
        if v is None:
            why.append(f"{key} {o.get(spec)} is not carried")
        refs[key] = [v or ANY]
    if o.get("source-port", ("any", None))[0] not in (None, "any"):
        why.append("a source port is not carried")
    act = o.get("action", "")
    if act not in CLI_ACTION:
        why.append(f"action {act or '?'} is not known")
    r = model.rule(str(k), name=o.get("name", ""), enabled=o.get("enable", True), src_if=[o.get("from") or ANY],
                   dst_if=[o.get("to") or ANY], action=CLI_ACTION.get(act, "deny"), log=o.get("logging", False),
                   schedule=o.get("schedule", ""), users=[u for u in o.get("users", []) if not u.startswith("excluded none")
                                                          and not u.startswith("included all")],
                   comment=o.get("comment", ""), line=ln, **refs)
    r["_why"], r["_fam"] = why, 6 if t[1] == "ipv6" else 4
    m["rules"].append(r)


def _cli_nat(m, t, sub, k):
    o = _kw(t, 2, {})
    for _, x in sub:
        _kw(x, 0, o)
    def nm(key, kind):
        kv = o.get(key, ("any", None))
        if kv[0] == "original":
            return ""
        if kind == "addr" and kv[0] in ("host", "network", "range"):
            return kv[1]
        if kind == "svc" and kv[0] == "protocol":
            return _cli_ref(m, kv, "svc") or "?"
        return "" if kv[0] in (None, "any") else kv[1] or "?"
    io = lambda x: ANY if str(x or "any").lower() == "any" else x
    _nat(m, o.get("name") or f"nat-{k}", io(o.get("inbound")), io(o.get("outbound")), nm("source", "addr"),
         nm("destination", "addr"), nm("service", "svc"), nm("translated-source", "addr"), nm("translated-destination", "addr"),
         nm("translated-service", "svc"), o.get("enable", True), o.get("reflexive", False), o.get("comment", ""))


def _cli_vpn(m, t, sub):
    lines = [t] + [x for _, x in sub]
    cur = None
    for x in lines:
        kind = next((k for k in ("site-to-site", "tunnel-interface") if k in x), None)
        if kind:                                         # tunnel-interface: route-based, its networks are any/any
            n = x[x.index(kind) + 1] if x.index(kind) + 1 < len(x) else "vpn"
            net = [] if kind == "site-to-site" else ["0.0.0.0/0"]
            cur = {"name": n, "interface": "", "peer": "", "ike": 1, "p1": [], "p2": [], "dh": [], "local": list(net),
                   "remote": list(net), "psk": False, "comment": "", "_p": {}}
            m["vpns"].append(cur)
        elif cur is None:
            continue
        elif x[:2] == ["gateway", "primary"] and len(x) > 2:
            cur["peer"] = x[2]
        elif x[:2] == ["auth-method", "shared-secret"]:
            cur["psk"] = True
        elif x[0] == "proposal" and len(x) > 3:
            cur["_p"][(x[1], x[2])] = x[-1]              # 'perfect-forward-secrecy dh-group 14' -> 14
        elif x[:4] == ["no", "proposal", "ipsec", "perfect-forward-secrecy"]:
            cur["_p"][("ipsec", "perfect-forward-secrecy")] = ""
        elif x[0] == "network" and len(x) > 2:
            nm_ = x[-1] if x[-2] in ("name", "group") else ""
            cur["local" if x[1] == "local" else "remote"] = _nets(m, nm_)
        elif x[0] == "bound-to" and len(x) > 2:
            cur["interface" if x[1] != "zone" else "_zone"] = x[2]
        elif x == ["no", "enable"]:
            cur["comment"] = "disabled on the source"
    for v in m["vpns"]:
        p = v.pop("_p", {})
        if not p:
            continue
        v["ike"] = 2 if p.get(("ike", "exchange")) == "ikev2" else 1
        if p.get(("ike", "exchange")) in ("main", "aggressive"):
            v["mode"] = p[("ike", "exchange")]
        h = lambda x: {"sha-1": "sha1", "sha1": "sha1", "md5": "md5", "sha-256": "sha256", "sha256": "sha256",
                       "sha-384": "sha384", "sha-512": "sha512"}.get(str(x).lower())
        for ph, key in (("ike", "p1"), ("ipsec", "p2")):
            e, a = p.get((ph, "encryption"), ""), h(p.get((ph, "authentication")))
            e = "3des" if e == "triple-des" else e
            if e.startswith("aes-gcm16-") and ph == "ipsec":
                v[key] = [f"aes{e[10:]}gcm"]             # AEAD: no authentication part (model spelling)
            elif e and a:
                v[key] = [f"{e}-{a}"]
        d = p.get(("ike", "dh-group"), "")
        v["dh"] = [d] if d.isdigit() else []
        if ("ipsec", "perfect-forward-secrecy") in p:
            v["pfs"] = p[("ipsec", "perfect-forward-secrecy")]
        for k, ph in (("life1", "ike"), ("life2", "ipsec")):
            if str(p.get((ph, "lifetime"), "")).isdigit():
                v[k] = int(p[(ph, "lifetime")])


REDIST = {"bgp": ("connected", "static", "ospf"), "ospf": ("connected", "static", "bgp")}
SECRET = re.compile(r"(?i)password|.*key$|secret")


def _safe(x):
    """Tokens of a ZebOS line for a note, cut before any password/key word (its value is never shown)."""
    k = next((i for i, w in enumerate(x) if SECRET.fullmatch(w)), len(x))
    return " ".join(x[:k + 1]) + (" (value not read)" if k < len(x) else "")


def _zebos(m, rows, zs):
    """ZebOS lines (SonicOS Advanced Routing: 'router bgp|ospf' sections, from 'show routing bgp|ospf' output or Ark's
    script) -> m["bgp"] / m["ospf"]. Passwords and keys are never read; what the model cannot hold goes to zs[protocol]
    (one note and ledger row per protocol, by _read_cli); route-maps, prefix-lists and community lists to zs["policy"]."""
    cur, af = None, ""
    for k, x in rows:
        w, n = x[0], len(x)
        lst = zs.get(cur) if cur in ("bgp", "ospf") else None
        if w in ("route-map", "access-list") or w in ("ip", "ipv6") and n > 1 and x[1] in (
                "prefix-list", "community-list", "as-path", "extcommunity-list", "access-list"):
            key = w if w in ("route-map", "access-list") else f"{w} {x[1]}"
            zs["policy"][key] = zs["policy"].get(key, 0) + 1
            cur = "policy"
        elif w == "router":
            p = x[1] if n > 1 else ""
            if p == "bgp" and n > 2 and x[2].isdigit():
                cur, af = "bgp", ""
                m["bgp"] = m.get("bgp") or {"asn": int(x[2]), "router_id": "", "neighbors": [], "networks": [],
                                            "redistribute": []}
            elif p == "ospf" and n <= 3:                 # router ospf [process]; 'router ipv6 ospf' / ospf6 = OSPFv3
                cur, af = "ospf", ""
                m["ospf"] = m.get("ospf") or {"router_id": "", "areas": [], "passive": [], "redistribute": []}
            else:
                cur = "other"
                msg = f"'{' '.join(x)}' is not carried (Ark carries basic BGP and OSPFv2): rebuild it by hand."
                note(m, "info", "routing", msg)
                model.ledger(m, "routing", " ".join(x), "unsupported", msg, "Rebuild it on the target by hand.")
        elif n == 1 and w in ("bgp", "ospf", "ospfv3", "rip", "ripng", "nsm") or w == "mode" or x[:2] == ["no", "bgp"]:
            cur = None                                   # routing-mode commands (enter a ZebOS shell, set the mode)
        elif x[:2] == ["bgp", "extended-asn-cap"]:       # 4-byte AS support (SonicWall KB), set before 'router bgp'
            continue
        elif cur in ("policy", "other"):
            continue                                     # lines of a route-map / other protocol: counted above
        elif lst is None:
            model.unparsed(m, k, _safe(x), "routing: not inside a 'router bgp' or 'router ospf' section")
        elif w == "exit-address-family":
            af = ""
        elif w == "address-family":
            af = " ".join(x[1:])
            if "vrf" in x or (n > 1 and x[1] not in ("ipv4", "ipv6")):
                lst.append(f"address-family {af} (VRF / VPN routes)")
                af = "skip"
        elif af == "skip" or x in (["no", "synchronization"], ["no", "auto-summary"]):
            continue
        elif w == "redistribute" and n > 1:
            if x[1] in REDIST[cur] and "route-map" in x:     # without its filter it would redistribute every route
                lst.append(f"{_safe(x)} (not carried: written without its route-map it would redistribute every "
                           f"{x[1]} route)")
            elif x[1] in REDIST[cur]:
                if x[1] not in m[cur]["redistribute"]:
                    m[cur]["redistribute"].append(x[1])
                if n > 2:
                    lst.append(f"{_safe(x)} (metric left out)")
            else:
                lst.append(_safe(x))
        elif cur == "bgp":
            _zebos_bgp(m["bgp"], x, lst)
        else:
            _zebos_ospf(m["ospf"], x, lst)


def _cidr(s, mask=None):
    """'10.0.0.0/24', ('10.0.0.0', '255.255.255.0' | '0.0.0.255') or an IPv6 prefix -> normalised CIDR, or None."""
    try:
        return str(ipaddress.ip_network(model.to_cidr(s, mask) if mask else s, strict=False))
    except ValueError:
        return None


def _zebos_bgp(b, x, lst):
    w, n = x[0], len(x)
    if x[:2] == ["bgp", "router-id"] and n > 2 and _ip(x[2]):
        b["router_id"] = _ip(x[2])
    elif w == "neighbor" and n > 2:
        ip, key = _ip(x[1]) or _ip6(x[1]), x[2]
        nb = next((y for y in b["neighbors"] if y["ip"] == ip), None) if ip else None
        if key == "remote-as" and n > 3 and x[3].isdigit() and ip:
            if nb is None:
                b["neighbors"].append({"ip": ip, "remote_as": int(x[3]), "description": "", "update_source": "",
                                       "shutdown": False, "ebgp_multihop": 0})
            else:
                nb["remote_as"] = int(x[3])
        elif nb is None:
            lst.append(f"neighbor {x[1]} {key}" + ("" if ip else " (peer group: members not expanded)"))
        elif key == "description":
            nb["description"] = " ".join(x[3:])
        elif key == "update-source" and n > 3:
            nb["update_source"] = x[3]
        elif key == "shutdown":
            nb["shutdown"] = True
        elif key == "ebgp-multihop":
            nb["ebgp_multihop"] = int(x[3]) if n > 3 and x[3].isdigit() else 255
        elif key != "activate":
            lst.append(_safe(x) if SECRET.fullmatch(key) else f"neighbor {ip} {' '.join(x[2:4])}")
    elif w == "network" and n > 1:
        net = _cidr(x[1]) if "/" in x[1] else _cidr(x[1], x[3]) if n > 3 and x[2] == "mask" else None
        if net is None:
            lst.append(f"network {' '.join(x[1:])} (classful, no mask)")
            return
        if net not in b["networks"]:
            b["networks"].append(net)
        if "route-map" in x or "backdoor" in x:
            lst.append(f"network {net} {' '.join(x[2:])}")
    else:
        lst.append(_safe(x))


def _ospf_area(o, aid):
    a = next((a for a in o["areas"] if a["id"] == aid), None)
    if a is None:
        a = {"id": aid, "networks": [], "interfaces": []}
        o["areas"].append(a)
    return a


def _zebos_ospf(o, x, lst):
    w, n = x[0], len(x)
    if (x[:2] == ["ospf", "router-id"] and n > 2 or w == "router-id" and n > 1) and _ip(x[-1]):
        o["router_id"] = _ip(x[-1])
    elif w == "network" and "area" in x[2:4] and x.index("area") + 1 < n:
        i = x.index("area")
        net = _cidr(x[1]) if i == 2 and "/" in x[1] else _cidr(x[1], x[2]) if i == 3 else None
        area = x[i + 1]
        if net is None or model.family(net) != 4 or not re.fullmatch(r"\d+(\.\d+\.\d+\.\d+)?", area):
            lst.append(_safe(x))
            return
        a = _ospf_area(o, area)
        if net not in a["networks"]:
            a["networks"].append(net)
    elif w == "area" and n == 3 and x[2] in ("stub", "nssa") and re.fullmatch(r"\d+(\.\d+\.\d+\.\d+)?", x[1]):
        _ospf_area(o, x[1])["type"] = x[2]               # optional area key (as the PAN-OS reader): normal|stub|nssa
    elif w == "passive-interface" and n == 2 and x[1] != "default":
        if x[1] not in o["passive"]:
            o["passive"].append(x[1])
    elif w == "area":
        lst.append(" ".join(x[:3]) + (" ..." if n > 3 else ""))    # stub/nssa/range/authentication: keys never shown
    else:
        lst.append(_safe(x))


def check(text, known=()):
    """Closed-world check of a SonicOS CLI script: every object or zone a rule, group, NAT or route policy names is
    defined in the script, is a SonicOS built-in zone, or is in `known` (trusted to exist). -> [problems]"""
    have, used = {"addr": set(), "svc": set(), "zone": set(BUILTIN_ZONES)}, []
    for ln, t, sub in _blocks(text):
        c = t[0]
        if c in ("address-object", "address-group") and len(t) > 2:
            have["addr"].add(t[2])
            used += [("addr", x[2], ln) for _, x in sub if c == "address-group" and len(x) > 2
                     and x[0] in ("address-object", "address-group")]
        elif c in ("service-object", "service-group") and len(t) > 1:
            have["svc"].add(t[1])
            used += [("svc", x[1], ln) for _, x in sub if c == "service-group" and len(x) > 1
                     and x[0] in ("service-object", "service-group")]
        elif c == "zone" and len(t) > 1:
            have["zone"].add(t[1])
        elif c == "interface" and t[1:2] != ["ipv6"]:
            used += [("zone", x[1], ln) for _, x in sub if x[0] == "ip-assignment" and len(x) > 1]
        elif c in ("access-rule", "nat-policy", "route-policy"):
            o = _kw(t, 2, {})
            for _, x in sub:
                _kw(x, 0, o)
            used += [("svc" if "service" in k else "addr", v[1], ln) for k, v in o.items()
                     if isinstance(v, tuple) and v[0] in ("name", "group", "fqdn")]
            used += [("zone", o[k], ln) for k in ("from", "to") if c == "access-rule" and k in o]
        elif c == "vpn":
            used += [("addr", x[-1], ln) for _, x in sub if x[0] == "network" and len(x) > 3 and x[-2] in ("name", "group")]
    return [f"line {ln}: {what} {n} is not defined in the script" for what, n, ln in used
            if n not in have[what] and n not in known]


# ---- write --------------------------------------------------------------------------------------------------------
OPTIONS ={"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"}   # what write() honours (migrate.live)
SEV = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "skipped")   # most serious last
NAMES = {"fortigate": "FortiGate", "sophos": "Sophos", "asa": "ASA", "sonicwall": "SonicWall"}
PARTS = (("01-zones", "zones"), ("02-interfaces", "interfaces"), ("03-address-objects", "addresses"),
         ("04-address-groups", "addr_groups"), ("05-service-objects", "services"), ("06-service-groups", "svc_groups"),
         ("07-access-rules", "rules"), ("08-nat-policies", "nat"), ("09-route-policies", "routes"), ("10-vpn", "vpn"),
         ("11-dynamic-routing", "dynamic"))
OBJ = ("addresses", "addr_groups", "services", "svc_groups")
PORT = re.compile(r"([A-Za-z][A-Za-z0-9]*)(?:(?::V|\.)(\d{1,4}))?")
# SonicOS ships default objects under these names; the script never redefines them (a clash gets "_2").
# shortcut: patterns from SonicOS default object naming, not a verified list; extend when a box refuses a name.
BUILTIN_ADDR = re.compile(r"(?i)(([XUW]\d+(:V\d+)?|MGMT) (IP|Subnet|Management IP|Default Gateway)|"
                          r"All ([XUW]\d+(:V\d+)?|MGMT) (IP|Management IP)|All (Interface IP|SonicPoints)|"
                          r"(LAN|WAN|DMZ|WLAN|VPN|SSLVPN|MULTICAST) (Subnets|Interface IP|Management IP|Primary IP|"
                          r"Primary Subnet|Default Gateway)|Firewalled Subnets|Default (Gateway|Active WAN IP))")
# Built-in services the SonicOS documentation itself names (KB port-forward example, E-CLI guide examples): reused.
BUILTIN_SVC = {"http": ("HTTP", "tcp", 80), "https": ("HTTPS", "tcp", 443), "bgp": ("BGP", "tcp", 179)}
RESERVED_SVC = {x.lower() for x in model.WELL_KNOWN} | {"telnet", "ping", "icmp", "any", "ftp", "ike", "dns (name service)",
                                                        "ntp", "snmp", "syslog", "http management", "https management"}


def _q(s):
    """A name as SonicOS prints it: bare when it is one plain word, else in double quotes."""
    return str(s) if re.fullmatch(r"[\w.:/\-]+", str(s)) else '"' + str(s) + '"'


def _txt(s, n):
    """Free text for a quoted CLI value: no quotes, backslashes, '?' (CLI help) or '#'; one line; at most n chars."""
    return re.sub(r"\s+", " ", re.sub(r"[\"\\?#\x00-\x1f\x7f]", " ", str(s or ""))).strip()[:n]


def _lit(t, v):
    """host/subnet/range value -> SonicOS literal spec ('host A', 'network A M', 'range A B'; IPv6 'network A /L'),
    or None."""
    try:
        if t == "range":
            lo, hi = (ipaddress.ip_address(p.strip()) for p in str(v).split("-"))
            return f"range {lo} {hi}" if lo.version == hi.version and lo <= hi else None
        if t in ("host", "subnet"):
            n = ipaddress.ip_network(v, strict=False)
            return f"host {n.network_address}" if n.prefixlen == n.max_prefixlen else \
                f"network {n.network_address} {n.netmask if n.version == 4 else '/' + str(n.prefixlen)}"
    except ValueError:
        pass
    return None


def _vpn_prop(x, phase):
    """A model proposal -> (SonicOS encryption, authentication) or None. GCM: phase 2 only, without authentication."""
    p = fortigate_ir._prop(x, phase)
    enc, _, h = (p or "").partition("-")
    e, a = (VPN_ENC2 if phase == 2 else VPN_ENC1).get(enc), VPN_HASH.get(h, "")
    return None if not e or "gcm" not in e and not a else (e, "" if "gcm" in e else a)


def _vpn_nets(m, sel):
    """Tunnel selectors (CIDRs, IPs or model address/group names) -> [IPv4Network], None if one is no IPv4 host/subnet."""
    a, _ = model.index(m)
    groups, out = {g["name"]: g for g in m["addr_groups"]}, []
    for x in sel:
        for leaf in model.flatten(x, groups):
            o = a.get(leaf)
            val = "0.0.0.0/0" if leaf == ANY or o and o["type"] == "any" else \
                o["value"] if o and o["type"] in ("host", "subnet") else leaf if o is None else ""
            try:
                out.append(ipaddress.IPv4Network(val, strict=False))
            except ValueError:
                return None
    return list(dict.fromkeys(out))


def _version():
    main = sys.modules.get("__main__")
    if getattr(main, "APP", "") == "Ark":
        return main.VERSION
    try:
        import app
        return app.VERSION
    except Exception:
        return ""


def write(m, opts=None):
    """-> {"files": [combined script, NN-section files..., README-load-order.txt] (kind "script"), "notes", "stats",
    "ledger" (one row per source object), "renames" {kind: {old: new}}, "vpn_keys": [tunnels whose typed key is in the
    output]}."""
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "sonicwall.txt", "content": "", "kind": "script"}], "stats": {}, "ledger": [],
                "renames": {}, "vpn_keys": [], "notes": [{"level": "error", "area": "output", "msg": "The SonicWall script "
                f"could not be written ({type(e).__name__}: {e}). Nothing was produced; report this file."}]}


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts, self.notes = m, opts, []
        self.L, self.rows, self.omitted, self.known = {"ledger": []}, {}, set(), set()
        self.skip, self.keep = set(opts.get("skip_sections") or ()), bool(opts.get("keep_names"))
        self.exists = {(k, model.key_of(k, o)) for lst, k in model.LISTS.items() for o in m.get(lst) or [] if o.get("exists")}
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port") or "").strip()}
        self.A, self.S = model.index(m)
        self.ag = {g["name"]: g for g in m["addr_groups"]}
        self.sg = {g["name"]: g for g in m["svc_groups"]}
        self.zones = {z["name"]: z for z in m["zones"]}
        self.sec = {k: [] for _, k in PARTS}
        self.taken = {k: set() for k in ("addr", "svc", "rule", "nat", "route", "vpn")}
        self.taken["zone"] = {z.lower() for z in BUILTIN_ZONES}
        self.taken["svc"] |= RESERVED_SVC
        self.aname, self.sname, self.port_of, self.zone_of, self.new_zones = {}, {}, {}, {}, {}
        self.used_dst, self.gw_done, self.pnat = set(), set(), []
        self.tunnels, self.keyed = {}, []                # IPsec: source tunnel -> (policy name, remote networks); typed keys
        self.unmapped = {"rules": 0, "NAT policies": 0, "routes": 0}   # left out for want of a port map row
        self.v6 = False                                  # something IPv6 was written (one note at the end)

    # -- bookkeeping (as fortigate_ir) --
    def say(self, level, area, msg, lk=None, status="", action="", target=""):
        self.notes.append({"level": level, "area": area, "msg": msg})
        if lk and status:
            self.add(lk, status, msg, action, target)

    def add(self, lk, status, reason="", action="", target="", line=None):
        row = model.ledger(self.L, lk[0], lk[1], status, reason, action, target, line)
        self.rows.setdefault((lk[0], row["name"]), []).append(row)

    def fit(self, kind, ns, name, lk=None):
        if ns == "addr" and BUILTIN_ADDR.fullmatch(str(name)):
            self.taken[ns].add(str(name).lower())        # a SonicOS default object name: never overwrite it
        n, why = _names.fit(VENDOR, kind, str(name), self.taken[ns])
        if n != str(name) and lk:
            model.rename(self.m, lk[0], str(name), n)
            self.add(lk, "changed", why, target=n)
        return n

    def omit(self, part, lk):
        if part in ("zones", "interfaces") and "interfaces" in self.skip:
            return "not selected (interfaces unticked): it must exist on the SonicWall as named"
        if part in OBJ and "objects" in self.skip:
            return "not selected (objects unticked): it must exist on the SonicWall with this name"
        return "already on the target (compare delta): not written" if lk in self.exists else ""

    def put(self, part, lines, lk, name=""):
        """Queue one object block, unless an option or the delta leaves it out (its name must then exist)."""
        why = self.omit(part, lk) if lk else ""
        if why and not (part in OBJ and lk and name and name != lk[1] and lk not in self.exists):
            self.known.add(name)
            self.omitted.add(lk)
            self.add(lk, "skipped", why)
            lines = None
        self.sec[part].append((lines, lk))

    def run(self):
        self.interfaces()
        self.vpns()                                      # before objects and rules: zones of tunnel networks and interfaces
        self.carry()
        self.rules()
        self.nats()
        for nm, line, on, comment in self.pnat:
            self.put_nat(nm, None, line, on, comment, fit=False)
        self.routes()
        self.bgp()
        self.ospf()
        if self.v6:                                      # the guide spells this command two ways: not written, noted
            self.say("info", "ipv6", "IPv6 objects, rules, interface addresses or routes were written: check that the "
                     "SonicWall does not drop all IPv6 traffic (firewall IPv6 setting, E-CLI 'no ipv6 drop all-traffic'). "
                     "IPv6 NAT (NAT66 / NPTv6 / NAT64) is never written: Ark notes it only.")
        lost =[f"{v} {k}" for k, v in self.unmapped.items() if v]
        if lost:
            self.notes.insert(0, {"level": "error", "area": "interface", "msg": f"{', '.join(lost)} were not written "
                                  "because their interfaces are not mapped to SonicWall ports" + ("" if self.ifmap else
                                  " (the port map is empty)") + ": fill in a SonicWall port for every interface in the port "
                                  "map, then write again. Each one has its own note."})
        self.fill()
        stats = {k: sum(1 for e in self.sec[k] if e[0]) for _, k in PARTS}
        stats = {k: v for k, v in stats.items() if v}
        stats["rules_disabled"] = sum(1 for e in self.sec["rules"] if e[0] and "    no enable" in e[0])
        host = re.sub(r"[^\w.-]", "_", self.m.get("hostname") or "") or self.m.get("vendor") or "source"
        files = self.files(host, stats)
        self.check(files[0]["content"])
        led = []
        for rs in self.rows.values():
            r = max(rs, key=lambda x: SEV.index(x["status"]))
            led.append(dict(r, target=r["target"] or next((x["target"] for x in rs if x["target"]), ""),
                            line=r["line"] if r["line"] is not None else next((x["line"] for x in rs if x["line"] is not None), None)))
        return {"files": files, "notes": self.notes, "stats": stats, "ledger": led, "renames": self.m.get("renames") or {},
                "vpn_keys": list(self.keyed)}

    def fill(self):
        """A ledger row for every source object no step reported on (F1)."""
        for lst, kind in model.LISTS.items():
            for o in self.m.get(lst) or []:
                lk = (kind, model.key_of(kind, o))
                if lk in self.rows:
                    continue
                if kind == "interface":
                    self.add(lk, "skipped", "loopback: SonicWall has no loopback interface, so it was left out of the port "
                             "map (BGP sessions sourced from it need another interface)" if o.get("kind") == "loopback"
                             else "left out in the port map")
                elif kind in ("address", "addr_group", "service", "svc_group", "zone"):
                    self.add(lk, "skipped", "not used by any written rule (the script carries only what written rules use)")
                else:
                    self.add(lk, "manual", "not in the output; see the notes", "Create it on the target if needed.")

    def marks(self, lk, seen):
        if lk is None or lk in seen or lk in self.omitted:
            return []
        seen.add(lk)
        out = []
        for r in self.rows.get(lk, []):
            if r["status"] not in ("converted", "skipped"):
                warn = r["status"] in ("changed", "partial") or r["reason"] == "disabled in the source"
                msg = re.sub(r"[\"\\?\x00-\x1f\x7f]", " ", f"{lk[0]} {lk[1]}: {r['reason']}")   # '#' kept: '#Port2' is a name
                out.append(f"# {'Warning' if warn else 'Error'}: " + re.sub(r"\s+", " ", msg).strip()[:1000])
        return list(dict.fromkeys(out))

    def header(self, stats, err, warn):
        s, o = self.m, self.opts
        src = " ".join(str(x) for x in (s.get("hostname"), NAMES.get(s.get("vendor"), s.get("vendor")), s.get("version")) if x)
        val = lambda v: "/".join(map(str, v)) or "none" if isinstance(v, list) else {True: "on", False: "off"}.get(v, v)
        opt = [f"{k}={val(o[k])}" for k in ("skip_sections", "keep_names", "iface_disabled") if k in o]
        lines = [f"Ark {_version()} - SonicWall E-CLI script (SonicOS 7.x)", f"Source: {src or 'unknown'}"] + \
                ([f"Date: {o['date']}"] if o.get("date") else []) + (["Options: " + ", ".join(opt)] if opt else []) + \
                ["Contents: " + ", ".join(f"{k} {v}" for k, v in stats.items() if v),
                 f"{err} errors and {warn} warnings are marked in the files.",
                 "Lines starting with # are Ark notes, not SonicOS commands: read them, then remove them before pasting",
                 "(see README-load-order.txt)."]
        return "".join("# " + re.sub(r"\s+", " ", l).strip()[:1000] + "\n" for l in lines) + "\n"

    def files(self, host, stats):
        parts = []
        for n, k in PARTS:
            seen, body = set(), []
            for lines, lk in self.sec[k]:
                body += self.marks(lk, seen) + (lines or [])
            if body:
                cnt = sum(1 for e in self.sec[k] if e[0])
                parts.append((n, "\n".join(body) + "\n" + ("commit\n" if cnt else ""), cnt))
        text, main = "\n".join(b for _, b, _ in parts), f"{host}-to-sonicwall.txt"
        if not text:
            return [{"name": main, "content": "", "kind": "script"}]
        head = self.header(stats, len(re.findall(r"^# Error:", text, re.M)), len(re.findall(r"^# Warning:", text, re.M)))
        readme = [f"Ark {_version()} - SonicWall script for {host}".replace("Ark  ", "Ark "), "",
                  "1. Read every line starting with # Error: or # Warning: and fix or accept it.",
                  "2. Remove all lines starting with # (they are Ark notes; SonicOS has no documented comment syntax).",
                  "   Windows: findstr /v /b \"#\" " + main + " > paste.txt",
                  "3. Log in by SSH or console, type configure, then paste paste.txt in one go, or the parts below one by",
                  "   one in this order, also without their # lines (each part ends with commit; go on only when it",
                  "   committed without errors):"] + \
                 [f"  {k}. {n}.txt ({c} entries)" for k, (n, _, c) in enumerate(parts, 1)] + [
                  "", "Interfaces: set a PortShielded port to Unassigned before the script changes it,",
                  "and paste from a port the script does not change (X0 is the default LAN).",
                  "Alternative: import cli ftp ftp://user:password@server/paste.txt merge best-effort"] + \
                 (["", "11-dynamic-routing (BGP/OSPF) types into the ZebOS shell (ARS BGP> / ARS OSPF>): paste it by SSH",
                   "or console and check 'show running-config' there; a CLI file import may not drive that shell."]
                  if any(n == "11-dynamic-routing" for n, _, _ in parts) else [])
        return [{"name": main, "content": head + text, "kind": "script"}] + \
            [{"name": f"{n}.txt", "content": head + f"# Part {n}: load the parts in the order of README-load-order.txt.\n\n" + b,
              "kind": "script"} for n, b, _ in parts] + \
            [{"name": "README-load-order.txt", "content": "\n".join(readme) + "\n", "kind": "script"}]

    def check(self, text):
        for p in check(text, self.known):
            self.say("error", "check", "Internal reference check failed (please report): " + p)

    # -- interfaces and zones --
    def target_zone(self, i, row):
        z = str(row.get("zone") or "").strip()
        if not z:
            z = next((b for b in BUILTIN_ZONES if b.lower() == (i.get("zone") or "").lower()), "") or \
                {"lan": "LAN", "wan": "WAN", "dmz": "DMZ"}.get(i.get("role") or "", "")
        return z

    def interfaces(self):
        by, owner, shown = {i["name"]: i for i in self.m["interfaces"]}, {}, []
        for name, row in self.ifmap.items():
            i, lk = by.get(name), ("interface", name)
            port = str(row["port"]).strip()
            if i is None:
                self.say("warn", "interface", f"The interface map names {name}, which is not in the source config; ignored.")
                continue
            pm = PORT.fullmatch(port)
            zone = self.target_zone(i, row)
            if not pm or not zone or len(zone) > _names.limit(VENDOR, "zone"):
                self.say("error", "interface", f"{name}: " + (f"target port {port} is not a SonicOS interface name (X0, X2:V10)"
                         if not pm else f"no zone (or zone {zone} is too long) for port {port}") + "; the interface and "
                         "everything on it are left out.", lk, "manual", "Fix this row of the interface map.", port)
                self.sec["interfaces"].append((None, lk))
                continue
            canon = next((z for z in list(BUILTIN_ZONES) + list(self.new_zones) if z.lower() == zone.lower()), None)
            if canon is None:
                canon = _names.fit(VENDOR, "zone", zone, self.taken["zone"])[0]
                self.new_zones[canon] = i.get("role") or ""
            zone = self.zone_of[name] = canon
            phys, tag = pm.group(1), pm.group(2)
            tport = f"{phys}:V{tag}" if tag else phys
            self.port_of[name] = tport
            if i["kind"] == "tunnel":
                self.add(lk, "changed", f"uses the target's existing interface {tport} (not created)", target=tport)
                continue
            if tport.lower() in owner:
                self.say("warn", "interface", f"{name} and {owner[tport.lower()]} both map to {tport}: only "
                         f"{owner[tport.lower()]}'s address is written.", lk, "partial", target=tport)
                continue
            owner[tport.lower()] = name
            lines = [f"interface {phys}" + (f" vlan {tag}" if tag else "")]
            if i["kind"] == "vlan" and not tag:
                self.add(lk, "changed", f"VLAN {i.get('vlan')} of the source is written onto port {tport} (no tag)", target=tport)
            if i["kind"] in ("aggregate", "switch"):
                self.add(lk, "changed", f"{i['kind']} written onto {tport} as one interface; its member ports are not "
                         "recreated", target=tport)
            mode, n = i["mode"], None
            try:
                n = ipaddress.IPv4Interface(i["ip"]) if i["ip"] else None
            except ValueError:
                self.say("warn", "interface", f"{name}: address {i['ip']} is not valid and was left out.", lk, "partial",
                         "Set the address on the target.", tport)
            if mode in ("dhcp", "pppoe"):
                lines += [f"    ip-assignment {_q(zone)} {mode}", "        exit"]
                if mode == "pppoe":
                    self.add(lk, "partial", f"{tport}: PPPoE account must be entered on the target",
                             "Enter the PPPoE user name and password on the target.", tport)
            elif n:
                gw = next((r for r in self.m["routes"] if r["dst"] == "0.0.0.0/0" and r.get("enabled", True)
                           and r.get("interface") in (name, "") and _ip(r.get("gateway")) and
                           ipaddress.IPv4Address(r["gateway"]) in n.network and model.key_of("route", r) not in self.gw_done), None)
                lines += [f"    ip-assignment {_q(zone)} static", f"        ip {n.ip} netmask {n.netmask}"] + \
                    ([f"        gateway {gw['gateway']}"] if gw else []) + ["        exit"]
                if gw:                                   # SonicOS keeps the default route on the interface
                    self.gw_done.add(model.key_of("route", gw))
                    self.add(("route", model.key_of("route", gw)), "converted", f"written as the gateway of {tport}",
                             target=tport)
            else:
                lines += [f"    ip-assignment {_q(zone)} static", "        exit"]
                if not i.get("ip6"):
                    self.add(lk, "partial", f"{tport} has no IP address in the source; only its zone is set", target=tport)
            if i.get("description"):
                lines.append(f"    comment {_q(_txt(i['description'], 63))}")
            acc = [a for a in dict.fromkeys(x.lower() for x in i.get("access") or [])]
            ok = [a for a in acc if a in ("https", "http", "ping", "snmp", "ssh")]
            if set(acc) - set(ok):
                self.add(lk, "partial", f"management access {', '.join(sorted(set(acc) - set(ok)))} has no SonicOS "
                         "equivalent (telnet is never enabled)", target=tport)
            lines += [f"    management {a}" for a in ok]
            down = self.opts.get("iface_disabled") and not re.match(r"mgmt|management", tport, re.I)
            if not i.get("enabled", True) or down:
                lines.append("    shutdown-port")
            if down and i.get("enabled", True) and not self.omit("interfaces", lk):
                self.add(lk, "changed", f"{tport} is written shut down (shutdown-port): option 'import interfaces switched "
                         "off'.", "Bring it up at cutover (no shutdown-port).", tport)
            self.add(lk, "converted", target=tport)
            if not self.omit("interfaces", lk):
                shown.append(tport)
            self.put("interfaces", lines + ["    exit"] + self.iface6(i, phys, tag, lk, tport), lk, tport)
        self.sec["interfaces"].sort(key=lambda e: bool(e[0] and " vlan " in e[0][0]))       # VLANs after their parents
        for z, role in self.new_zones.items():
            if "interfaces" in self.skip:
                self.known.add(z)                        # unticked: the zone must exist on the box
            else:
                self.sec["zones"].append(([f"zone {_q(z)}", f"    security-type {ROLE_SEC.get(role, 'trusted')}", "    exit"],
                                          None))
        for z in self.m["zones"]:
            got = sorted({self.zone_of[x] for x in z["interfaces"] if x in self.zone_of})
            if got:
                self.add(("zone", z["name"]), "converted" if got == [z["name"]] else "changed",
                         "" if got == [z["name"]] else f"its interfaces are in zone(s) {', '.join(got)} on the SonicWall",
                         target=", ".join(got))
            else:
                self.add(("zone", z["name"]), "skipped", "none of its interfaces is mapped")
        if shown:
            self.say("warn", "interface", "The script changes interfaces " + ", ".join(shown) + ". Paste it from the "
                     "console or a port it does not change; take these ports out of PortShield first.")

    def iface6(self, i, phys, tag, lk, tport):
        """'interface ipv6 X0 [vlan N]' block for the interface's static IPv6 address (SonicOS keeps it apart from the
        IPv4 side), or []."""
        v = str(i.get("ip6") or "").strip()
        if not v:
            return []
        try:
            n = ipaddress.IPv6Interface(v)
        except ValueError:
            self.say("warn", "interface", f"{i['name']}: IPv6 address {v} is not valid and was left out.", lk, "partial",
                     "Set the IPv6 address on the target.", tport)
            return []
        self.v6 = True
        gw = next((r for r in self.m["routes"] if r["dst"] == "::/0" and r.get("enabled", True) and _ip6(r.get("gateway"))
                   and (r.get("interface") == i["name"] or not r.get("interface") and
                        ipaddress.IPv6Address(r["gateway"]) in n.network)
                   and model.key_of("route", r) not in self.gw_done), None)   # by interface: link-local gateways too
        if gw:                                           # like IPv4: the default route is the interface's gateway
            self.gw_done.add(model.key_of("route", gw))
            self.add(("route", model.key_of("route", gw)), "converted", f"written as the IPv6 gateway of {tport}",
                     target=tport)
        return [f"interface ipv6 {phys}" + (f" vlan {tag}" if tag else ""), "    ipv6-traffic", "    ip-assignment static",
                f"        ip {n.ip}", f"        prefix-length {n.network.prefixlen}"] + \
            ([f"        gateway {_ip6(gw['gateway'])}"] if gw else []) + ["        exit", "    exit"]

    # -- IPsec --
    def vpns(self):
        """Site-to-site tunnels -> 'vpn policy site-to-site' (SonicOS 7 E-CLI guide). Written only for a pre-shared key, a
        fixed peer, a mapped port and real remote networks; one IKE and one IPsec proposal and one DH group (the first
        SonicOS takes). Networks become address objects (remote ones in zone VPN; several: a group). The key typed on
        Review goes in; else a RANDOM one, the policy is left disabled and marked Error."""
        keys = self.opts.get("vpn_keys") if isinstance(self.opts.get("vpn_keys"), dict) else {}
        for v in self.m["vpns"]:
            nm, peer = str(v.get("name") or ""), str(v.get("peer") or "").strip()
            lk, tag = ("vpn", nm), f"IPsec tunnel {nm} (peer {peer or '?'})"
            why, refused, chg, part, props = [], False, [], [], []
            port = self.port_of.get(v.get("interface"))
            if not port:
                why.append(f"its interface {v.get('interface') or '(none)'} is not mapped to a SonicWall port")
            if peer in ("dynamic", "0.0.0.0") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]*", peer):
                why.append("the peer is not a fixed address or name (dial-up)")
            if v.get("ike") not in (1, 2) or not v.get("psk"):
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
            for k in (1, 2):
                src = v.get(f"p{k}") or []
                got = list(dict.fromkeys(x for x in (_vpn_prop(y, k) for y in src) if x))
                if not src:
                    why.append(f"its phase {k} proposals are not set")
                elif not got:
                    refused = True
                    why.append(f"none of its phase {k} proposals ({', '.join(src)}) is one SonicOS takes (DES, 3DES, AES"
                               + (" or AES-GCM" if k == 2 else "") + " with MD5/SHA-1/SHA-2)")
                elif len(src) > 1:
                    chg.append(f"phase {k}: SonicOS takes one proposal; {' '.join(x for x in got[0] if x)} written, "
                               f"{len(src) - 1} other(s) left out")
                props.append(got[0] if got else None)
            dh = list(dict.fromkeys(int(g.group()) for g in (re.match(r"\d+", str(x).replace("group", ""))
                                                             for x in v.get("dh") or []) if g))
            groups = [g for g in dh if g in VPN_DH]
            if dh and not groups:
                refused = True
                why.append(f"its DH group(s) {', '.join(map(str, dh))} are not SonicOS groups (1 2 5 14 19 20 21 25 26)")
            elif len(dh) > 1:
                chg.append(f"SonicOS takes one DH group: {groups[0]} written, {', '.join(str(g) for g in dh if g != groups[0])} "
                           "left out")
            if not dh:
                groups = [14]
                part.append("the source names no DH group: group 14 written; check it against the peer")
            L, R = _vpn_nets(self.m, v.get("local") or []), _vpn_nets(self.m, v.get("remote") or [])
            if L is None or R is None:
                why.append("its protected networks are not plain IPv4 hosts or subnets")
            elif not R or any(n.prefixlen == 0 for n in R):
                why.append("its remote networks are any (route-based): build it as a tunnel-interface VPN policy with "
                           "routes by hand")
            elif v.get("pairs"):
                have = {(a, b) for x, y in v["pairs"] for a in _vpn_nets(self.m, [x]) or [] for b in _vpn_nets(self.m, [y]) or []}
                extra = sum((a, b) not in have for a in L or [ipaddress.IPv4Network("0.0.0.0/0")] for b in R)
                if extra:
                    chg.append(f"SonicOS joins every local with every remote network: {extra} pair(s) the source did not "
                               "encrypt now use the tunnel too")
            if why:
                self.say("warn", "vpn", f"{tag} not written: {'; '.join(dict.fromkeys(why))}. Build the VPN policy on the "
                         "SonicWall by hand.", lk, "unsupported" if refused else "manual",
                         "Build this VPN policy on the SonicWall by hand.")
                self.sec["vpn"].append((None, lk))
                continue
            if lk in self.exists:                        # compare delta: on the box already, nothing (objects too) written
                self.put("vpn", [], lk, nm)
                self.tunnels[nm] = (nm, R)
                continue
            pfs = re.sub(r"\D", "", str(v.get("pfs") or ""))
            if "pfs" not in v:
                chg.append("PFS is not known from the source: written off; check it against the peer")
            elif pfs and int(pfs) not in VPN_DH:
                part.append(f"PFS group {pfs} is not a SonicOS group: written off; set one both ends take")
                pfs = ""
            key = keys.get(nm)
            if key is not None and not (isinstance(key, str) and re.fullmatch(r"[!-~]{5,128}", key) and
                                        not re.search(r"[\"\\?#]", key)):
                self.say("warn", "vpn", f"{tag}: the typed key holds a space, quote, backslash, '?', '#', a control or "
                         "non-ASCII character, or is not 5 to 128 characters, which a pasted script cannot carry, so it was "
                         "not written. Enter it on the SonicWall by hand.")
                key = None
            name = self.fit("vpn", "vpn", nm, lk)
            life = [str(x) if isinstance(x, int) and not isinstance(x, bool) and x >= 120 else "28800"
                    for x in (v.get("life1"), v.get("life2"))]
            (e1, a1), (e2, a2) = props
            ike = "ikev2" if v["ike"] == 2 else "aggressive" if v.get("mode") == "aggressive" else "main"
            on = bool(key) and "disabled on the source" not in (v.get("comment") or "")
            if key and not on:
                chg.append("disabled on the source: written disabled")
            lines = [f"vpn policy site-to-site {_q(name)}", "    enable" if on else "    no enable",
                     f"    gateway primary {peer}", "    auth-method shared-secret"] + \
                ([] if key else ["# Error: vpn " + re.sub(r"[\"\\?]", " ", nm) + ": RANDOM shared secret (no key was typed "
                                 "for this tunnel) and the policy is written disabled: enter the peer's key, then enable it"]) + \
                [f"        shared-secret {key or secrets.token_urlsafe(24)}", "        exit",
                 f"    network local {self.vpn_side(name, 'local', L)}", f"    network remote {self.vpn_side(name, 'remote', R)}",
                 f"    proposal ike exchange {ike}", f"    proposal ike encryption {e1}", f"    proposal ike authentication {a1}",
                 f"    proposal ike dh-group {groups[0]}", f"    proposal ike lifetime {life[0]}", "    proposal ipsec protocol esp",
                 f"    proposal ipsec encryption {e2}"] + ([f"    proposal ipsec authentication {a2}"] if a2 else []) + \
                [f"    proposal ipsec perfect-forward-secrecy dh-group {pfs}" if pfs else
                 "    no proposal ipsec perfect-forward-secrecy", f"    proposal ipsec lifetime {life[1]}",
                 # SonicOS E-CLI guide and KB site-to-site examples bind to the WAN port's zone, not to the port
                 f"    bound-to zone {_q(self.zone_of.get(v.get('interface')) or 'WAN')}", "    exit"]
            if not key:
                part.insert(0, "RANDOM shared secret written and the policy left disabled: enter the peer's key, then enable it")
            self.put("vpn", lines, lk, name)
            self.add(lk, "partial" if part else "changed" if chg else "converted", "; ".join(part + chg),
                     "Enter the real shared secret on the SonicWall, then enable the policy." if not key else "", name)
            self.tunnels[nm] = (name, R)
            if key and lk not in self.omitted:
                self.keyed.append(nm)                    # F13: the typed key is in the output, never in notes
        if any(lines for lines, _ in self.sec["vpn"]):
            self.say("info", "vpn", "Site-to-site VPN policies were written (10-vpn): their remote networks are address "
                     "objects in zone VPN, so access rules between VPN and your zones decide what passes (rules on the "
                     "source's tunnel interfaces were written with zone VPN).")

    def vpn_side(self, base, side, nets):
        """Tunnel networks -> 'any' | 'name X' | 'group G' for 'network local|remote'; the objects go to 03/04."""
        if not nets or any(n.prefixlen == 0 for n in nets):
            return "any"
        objs = []
        for k, n in enumerate(nets, 1):
            o = _names.fit(VENDOR, "address", f"{base} {side}" + (f" {k}" if len(nets) > 1 else ""), self.taken["addr"])[0]
            z = "VPN" if side == "remote" else self.azone(model.addr(o, "subnet", str(n)))
            self.put("addresses", [f"address-object ipv4 {_q(o)}", f"    {_lit('subnet', str(n))}", f"    zone {_q(z)}",
                                   "    exit"], None)
            objs.append(o)
        if len(objs) == 1:
            return f"name {_q(objs[0])}"
        g = _names.fit(VENDOR, "addr_group", f"{base} {side}", self.taken["addr"])[0]
        self.group(g, [("name", x) for x in objs], None)
        return f"group {_q(g)}"

    # -- objects --
    def azone(self, a):
        """Zone for an address object: its own SonicOS zone when that exists on the target, else the zone of the mapped
        interface whose network holds it, else WAN for public and LAN for private addresses."""
        z = a.get("zone") or ""
        moved = {self.zone_of[i["name"]] for i in self.m["interfaces"] if z and i.get("zone") == z and i["name"] in self.zone_of}
        if len(moved) == 1:                              # the source zone's ports went to one target zone (renamed in the map)
            return moved.pop()
        if z in BUILTIN_ZONES or z in self.new_zones:
            return z
        net = _net(a)
        if net is not None and net.version == 4 and any(net.subnet_of(r) for t in self.tunnels.values() for r in t[1]):
            return "VPN"                                 # behind a written site-to-site policy: SonicOS's VPN zone
        for i in self.m["interfaces"]:
            for key in ("ip", "ip6"):                    # the mapped interface whose network (either family) holds it
                if i["name"] in self.zone_of and i.get(key) and net is not None:
                    try:
                        if net.subnet_of(ipaddress.ip_interface(i[key]).network):
                            return self.zone_of[i["name"]]
                    except (ValueError, TypeError):
                        pass
        return "LAN" if net is not None and net.is_private else "WAN"

    def aref(self, x):
        """Model address/group name -> ("any", "") | ("name"|"fqdn"|"group", target name) | None (cannot be written)."""
        if x == ANY:
            return ("any", "")
        if x in self.aname:
            return self.aname[x]
        self.aname[x] = None                             # cycle guard
        a = self.A.get(x)
        if a is None:
            return None
        r = None
        if a["type"] == "any":
            r = ("any", "")
            self.add(("address", x), "converted", "SonicOS any", target="any")
        elif a["type"] == "group":
            lk, mem, drop = ("addr_group", x), [], []
            for y in self.ag[x]["members"]:
                t = self.aref(y)
                (mem if t else drop).append(t if t else y)
            if drop:
                self.say("warn", "address", f"Address group {x}: members {', '.join(drop)} could not be written and were "
                         "left out (rules using it match less; for deny rules that means more traffic is allowed).", lk,
                         "partial", "Create the missing members on the target and add them to the group.")
            m4, m6 = self.split(mem)
            if any(t[0] == "any" for t in mem):
                r = ("any", "")
                self.add(lk, "changed", "it holds all addresses: rules use any instead", target="any")
            elif mem:                                    # one group per IP family (IPv4 side keeps the name)
                r4 = ("group", self.fit("addr_group", "addr", x, lk)) if m4 else None
                r6 = ("any6", "") if ("any", "") in m6 else None
                if m6 and not r6:
                    r6 = ("group6", self.fit("addr_group", "addr", x, lk) if not m4 else
                          _names.fit(VENDOR, "addr_group", f"{x}_v6", self.taken["addr"])[0])
                for ref, ms, f in ((r4, m4, 4), (r6, m6, 6)):
                    if ref and ref[0] != "any6":
                        self.group(ref[1], ms, lk, f)
                r = ("both", (r4, r6)) if r4 and r6 else r4 or r6
                if r4 and r6:
                    self.add(lk, "changed", f"split per IP family: IPv4 group {r4[1]} and IPv6 " +
                             (f"group {r6[1]}" if r6[0] == "group6" else "any"), target=r4[1])
            else:
                self.say("warn", "address", f"Address group {x} not written: none of its members can be written.", lk,
                         "unsupported", "Create it on the target by hand.")
                self.sec["addr_groups"].append((None, lk))
        else:
            lk, t, v = ("address", x), a["type"], a.get("value", "")
            body = _lit(t, v)
            if t == "fqdn" and re.fullmatch(r"(\*\.)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+\.?", v or ""):
                body = f"domain {v}"
            six = model.family(a) == 6
            if six and t == "subnet" and v.endswith("/0"):
                r = ("any6", "")                         # '::/0': any, in IPv6 rules only
                self.add(lk, "converted", "SonicOS any (IPv6 rules)", target="any")
            elif body:
                kw = "fqdn" if t == "fqdn" else "name6" if six else "name"
                n = self.fit("address", "addr", x, lk)
                r = (kw, n)
                self.add(lk, "converted", target=n)
                zone = self.azone(a) if t != "fqdn" else (a.get("zone") if a.get("zone") in BUILTIN_ZONES else "WAN")
                self.v6 = self.v6 or six
                self.put("addresses", [f"address-object {'fqdn' if t == 'fqdn' else 'ipv6' if six else 'ipv4'} {_q(n)}",
                                       f"    {body}", f"    zone {_q(zone)}", "    exit"], lk, n)
            else:
                self.say("warn", "address", f"Address {x} ({t} '{v}') cannot be written on SonicWall.", lk, "unsupported",
                         "Create it on the target by hand, or change the rules that use it.")
                self.sec["addresses"].append((None, lk))
        self.aname[x] = r
        return r

    GKW = {"group": "address-group ipv4", "fqdn": "address-object fqdn", "name": "address-object ipv4",
           "name6": "address-object ipv6", "group6": "address-group ipv6"}

    def group(self, n, mem, lk, fam=4):
        lines = [f"address-group ipv{fam} {_q(n)}"] + [f"    {self.GKW[k]} {_q(t)}" for k, t in dict.fromkeys(mem)] +             ["    exit"]
        self.put("addr_groups", lines, lk, n)

    @staticmethod
    def split(refs):
        """Address refs -> (IPv4 refs, IPv6 refs); 'any' goes to both, FQDNs to IPv4, a split group gives each side its
        half, IPv6 any ('any6') is plain any on the IPv6 side."""
        v4, v6 = [], []
        for r in refs:
            if r[0] == "both":
                v4.append(r[1][0])
                v6.append(("any", "") if r[1][1][0] == "any6" else r[1][1])
            elif r[0] == "any":
                v4.append(r)
                v6.append(r)
            elif r[0] == "any6":
                v6.append(("any", ""))
            else:
                (v6 if r[0] in ("name6", "group6") else v4).append(r)
        return v4, v6

    def svc_atoms(self, s):
        """Model service -> [service-object argument strings] or None; with a reason when partial."""
        p = s["proto"]
        if p in ("tcp", "udp", "tcp-udp"):
            if s.get("src"):
                return None, "source ports cannot be expressed in a SonicOS service object"
            rng = s["dst"] or [[1, 65535]]
            if not all(isinstance(r, (list, tuple)) and len(r) == 2 and 0 <= r[0] <= r[1] <= 65535 for r in rng):
                return None, "port range out of bounds"
            return [f"{q} {lo} {hi}" for q in (("tcp", "udp") if p == "tcp-udp" else (p,)) for lo, hi in rng], ""
        if p == "icmp":
            t = s.get("icmp_type")
            if t is None:
                return ["custom 1"], ""
            if t not in ICMP:
                return None, f"ICMP type {t} has no SonicOS name"
            return [f"icmp {ICMP[t]}"], ("ICMP code not carried (all codes of the type match)" if s.get("icmp_code") is not None else "")
        if p == "icmp6":                                 # 'icmpv6 <sub-type>' (E-CLI guide); any type = IP protocol 58
            t = s.get("icmp_type")
            if t is None:
                return ["custom 58"], ""
            if t not in ICMP6:
                return None, f"ICMPv6 type {t} has no SonicOS name"
            return [f"icmpv6 {ICMP6[t]}"], ("ICMPv6 code not carried (all codes of the type match)"
                                            if s.get("icmp_code") is not None else "")
        if p == "ip" and isinstance(s.get("ipproto"), int) and 0 < s["ipproto"] <= 255:
            n = s["ipproto"]
            return ([IP_KW[n]] if n in IP_KW else ["custom 1"] if n == 1 else [f"custom {n}"]), ""
        return None, f"protocol {p} has no SonicOS service form"

    def sref(self, x):
        """Model service/group name -> ("any", "") | ("name"|"group", target) | None."""
        if x == ANY:
            return ("any", "")
        if x in self.sname:
            return self.sname[x]
        self.sname[x] = None
        s = self.S.get(x)
        if s is None:
            return None
        r = None
        if s["proto"] == "group":
            lk, mem, drop = ("svc_group", x), [], []
            for y in self.sg[x]["members"]:
                t = self.sref(y)
                (mem if t else drop).append(t if t else y)
            if drop:
                self.say("warn", "service", f"Service group {x}: members {', '.join(drop)} could not be written and were "
                         "left out.", lk, "partial", "Create the missing members on the target and add them to the group.")
            if any(t[0] == "any" for t in mem):
                r = ("any", "")
                self.add(lk, "changed", "it holds all services: rules use any instead", target="any")
            elif mem:
                r = ("group", self.fit("svc_group", "svc", x, lk))
                self.sgroup(r[1], mem, lk)
            else:
                self.say("warn", "service", f"Service group {x} not written: none of its members can be written.", lk,
                         "unsupported", "Create it on the target by hand.")
                self.sec["svc_groups"].append((None, lk))
        elif s["proto"] == "any":
            r = ("any", "")
            self.add(("service", x), "converted", "SonicOS any", target="any")
        elif x.lower() in BUILTIN_SVC and [s["proto"], s["dst"], s.get("src") or []] == \
                [BUILTIN_SVC[x.lower()][1], [[BUILTIN_SVC[x.lower()][2]] * 2], []]:
            r = ("name", BUILTIN_SVC[x.lower()][0])     # the box's own built-in, same definition
            self.known.add(r[1])
            self.add(("service", x), "converted", "the SonicOS built-in service", target=r[1])
        else:
            lk = ("service", x)
            atoms, why = self.svc_atoms(s)
            if atoms is None:
                self.say("warn", "service", f"Service {x} ({s['proto']}) cannot be written on SonicWall: {why}.", lk,
                         "unsupported", "Create it on the target by hand, or change the rules that use it.")
                self.sec["services"].append((None, lk))
            else:
                n = self.fit("service", "svc", x, lk)
                if why:
                    self.add(lk, "partial", why, target=n)
                if len(atoms) == 1:
                    self.put("services", [f"service-object {_q(n)} {atoms[0]}", "    exit"], lk, n)
                    r = ("name", n)
                else:                                    # one SonicOS object per protocol/range, grouped under the name
                    parts = []
                    for k, a in enumerate(atoms, 1):
                        pn = _names.fit(VENDOR, "service", f"{n}_{k}", self.taken["svc"])[0]
                        parts.append(("name", pn))
                        self.put("services", [f"service-object {_q(pn)} {a}", "    exit"], None, pn)
                    self.add(lk, "changed", f"written as service group {n} of {len(atoms)} service objects "
                             "(a SonicOS service object holds one protocol and one port range)", target=n)
                    self.sgroup(n, parts, lk)
                    r = ("group", n)
                self.add(lk, "converted", target=n)
        self.sname[x] = r
        return r

    def sgroup(self, n, mem, lk):
        lines = [f"service-group {_q(n)}"] + [f"    {'service-group' if k == 'group' else 'service-object'} {_q(t)}"
                                               for k, t in dict.fromkeys(mem)] + ["    exit"]
        self.put("svc_groups", lines, lk, n)

    def carry(self):
        """Objects no rule uses, written all the same when unreferenced objects are kept (discard_unref false; also the
        compare delta) or the engineer moved them to carried (force_keep)."""
        fk = {tuple(x) for x in self.opts.get("force_keep") or []}
        every = self.opts.get("discard_unref") is False
        for kind, lst, f in (("address", "addresses", self.aref), ("addr_group", "addr_groups", self.aref),
                             ("service", "services", self.sref), ("svc_group", "svc_groups", self.sref)):
            for o in self.m[lst]:
                if (every or (kind, o["name"]) in fk) and (kind, o["name"]) not in self.exists:
                    f(o["name"])

    def spec(self, ref):
        return "any" if ref[0] in ("any", "any6") else f"{ref[0].rstrip('6')} {_q(ref[1])}"

    def many(self, refs, kind, base, fam=4):
        """Several sources/destinations/services -> one group named after the rule (SonicOS rules take one each)."""
        refs = list(dict.fromkeys(refs))
        if any(r[0] == "any" for r in refs):
            return ("any", ""), ""
        if len(refs) == 1:
            return refs[0], ""
        if kind == "svc":
            n = _names.fit(VENDOR, "svc_group", f"{base}_svc", self.taken["svc"])[0]
            self.sgroup(n, refs, None)
        else:
            n = _names.fit(VENDOR, "addr_group", f"{base}_{kind}", self.taken["addr"])[0]
            self.group(n, refs, None, fam)
        return ("group6" if fam == 6 else "group", n), n

    # -- rules --
    def zones_for(self, ifs):
        """-> (sorted target zones | None for any, unmapped source names)."""
        if not ifs or ANY in ifs:
            return None, []
        zs, miss = set(), []
        for x in ifs:
            mem = self.zones[x]["interfaces"] if x in self.zones and x not in self.zone_of else [x]
            got = [self.zone_of[y] if y in self.zone_of else "VPN" for y in mem if y in self.zone_of or y in self.tunnels]
            if not got and x.upper() in BUILTIN_ZONES and not (self.zones.get(x) or {}).get("interfaces"):
                got = [x.upper()]                        # an interface-less built-in zone (VPN, SSLVPN...): same on the box
            zs.update(got)
            if not got:
                miss.append(x)
        return sorted(zs), miss

    def real_pubs(self, r):
        """ASA-style rules name the real server; SonicOS rules match the public (pre-NAT) address: add it."""
        leaves = {y for x in r["dst"] if x != ANY for y in model.flatten(x, self.ag)}
        srcs = {y for x in r["src_if"] for y in (self.zones[x]["interfaces"] if x in self.zones else [x])}
        return [n["orig_dst"] for n in self.m["nat"] if n["kind"] in ("dnat", "static") and n.get("enabled", True)
                and n["trans_dst"] in leaves and n["orig_dst"] not in (ANY, "interface", "")
                and (n["in_if"] in (ANY, "") or ANY in r["src_if"] or n["in_if"] in srcs)]

    def rules(self):
        allz = sorted(set(self.zone_of.values()) |    # 'any' = every mapped zone + interface-less built-in zones
                      {z.upper() for z, v in self.zones.items() if z.upper() in BUILTIN_ZONES and not v["interfaces"]})
        prio, profiled = {}, []
        vendor = NAMES.get(self.m.get("vendor"), self.m.get("vendor") or "")
        for r in self.m["rules"]:
            rid, lk = str(r.get("id")), ("rule", str(r.get("id")))
            tag = f"Rule {rid}" + (f" ({r['name']})" if r.get("name") else "")
            deny = r["action"] != "accept"
            lose = " It was a deny rule: traffic it blocked may now be allowed by a later rule." if deny else ""
            fz, mf = self.zones_for(r["src_if"])
            tz, mt = self.zones_for(r["dst_if"])
            if fz == [] or tz == [] or (fz is None or tz is None) and not allz:
                self.say("error" if deny else "warn", "rule", f"{tag} not written: interfaces {', '.join(mf + mt) or 'any'} "
                         f"are not mapped to SonicWall ports, so it has no zone.{lose}", lk, "manual",
                         "Map its interfaces, or create it on the target by hand.")
                self.sec["rules"].append((None, lk))
                self.unmapped["rules"] += 1
                continue
            if mf or mt:
                self.add(lk, "partial", f"unmapped interfaces {', '.join(mf + mt)} left out of it")
            off, chg = [], []
            if fz is None or tz is None:
                chg.append(f"{'source' if fz is None else 'destination'} zone any expanded to {', '.join(allz)}")
            fz, tz = fz or allz, tz or allz
            refs, fail = {}, []
            for key, f in (("src", self.aref), ("dst", self.aref), ("services", self.sref)):
                got = [f(x) for x in r[key]]
                fail += [x for x, g_ in zip(r[key], got) if g_ is None]
                refs[key] = [g_ for g_ in got if g_] or [("any", "")]
                if r[key] and not any(got):
                    off.append(f"no {key} left (written as any)")
            if fail:
                off.insert(0, f"{', '.join(fail)} could not be written on SonicWall and were left out")
            leaves = {y for x in r["dst"] for y in model.flatten(x, self.ag)}
            add = [] if ("any", "") in refs["dst"] else list(dict.fromkeys(p for p in self.real_pubs(r) if p not in leaves))
            if add and self.m.get("vendor") == "asa":    # ASA ACLs match the real address: same meaning on SonicOS
                refs["dst"] += [self.aref(p) for p in add if self.aref(p)]
                chg.append(f"NAT public addresses {', '.join(add)} added as destinations (SonicOS rules match the "
                           "pre-NAT address)")
            elif add:                                    # other sources also match the public address: flag, never widen
                self.say("error", "rule", f"{tag}: its destination is the real server of a port forward whose public "
                         f"address is {', '.join(add)}. SonicOS access rules match the public (pre-NAT) address, so on the "
                         f"SonicWall this rule does not pass that port forward. If it should, add {', '.join(add)} to its "
                         "destination.", lk, "manual", "Add the public address to the rule's destination if it should pass "
                         "the port forward.")
            for side, key in (("source", "src_negate"), ("destination", "dst_negate")):
                if r.get(key):                           # the plain object would pass exactly what the source excluded
                    off.append(f"negated {side} ({', '.join(r[key[:3]])}) has no SonicOS equivalent: written as any")
                    refs[key[:3]] = [("any", "")]
            sch = r.get("schedule") or ""
            if sch and sch.lower() not in ("always", "always-on", "none"):
                off.append(f"schedule {sch} not recreated")
            if r.get("users"):
                off.append(f"users/groups {', '.join(r['users'])} not migrated")
            if r.get("disabled_why"):
                off.insert(0, r["disabled_why"])
            if r.get("profiles"):
                profiled.append(rid)
                self.add(lk, "partial", "security profiles not carried: " + ", ".join(map(str, r["profiles"].values())),
                         "Set security services on the SonicWall zones/rule.")
            if r.get("guessed"):
                chg.append("an interface was derived from routes; check it")
            kinds = [x[0] for x in refs["src"] + refs["dst"]]
            has6 = any(k in ("name6", "group6", "any6", "both") for k in kinds)
            has4 = any(k in ("name", "fqdn", "group", "both") for k in kinds)
            (s4, s6), (d4, d6) = self.split(refs["src"]), self.split(refs["dst"])
            rf = r.get("family")                         # the source rule matches only this IP family
            fams = [f for f, a, b in ((4, s4, d4), (6, s6, d6)) if a and b and
                    (f == rf if rf in (4, 6) else has6 if f == 6 else has4 or not has6)]
            if not fams:
                fq = [x[1] for x in refs["src"] + refs["dst"] if x[0] == "fqdn"]
                deny = r["action"] != "accept" and r.get("enabled", True)
                self.say("error" if deny else "warn", "rule", f"{tag} not written: its source and destination have no IP "
                         "family in common (" + (f"FQDN {', '.join(map(str, fq))} is an IPv4 object on the SonicWall, the "
                         "other side is IPv6 only" if fq else "IPv4 only on one side, IPv6 only on the other") +
                         "), so it matches no traffic." + (" This was a deny/reject rule: traffic it blocked may now pass "
                                                           "through later allow rules." if deny else ""), lk, "manual",
                         "Check the rule; recreate it by hand if it should match something.")
                self.sec["rules"].append((None, lk))
                continue
            name = self.rule_name(r, lk)
            svc, gv = self.many(refs["services"], "svc", name)
            per = []                                     # SonicOS access rules are per IP family: one rule each
            for f in fams:
                base = name if f == fams[0] else _names.fit(VENDOR, "rule", f"{name}_v6", self.taken["rule"])[0]
                src, gs = self.many(s4 if f == 4 else s6, "src", base, f)
                dst, gd = self.many(d4 if f == 4 else d6, "dst", base, f)
                per.append((f, base, src, dst))
                chg += [f"{what} written as group {g_}" for what, g_ in (("sources", gs), ("destinations", gd)) if g_]
            if gv:
                chg.append(f"services written as group {gv}")
            if len(per) > 1:
                chg.append(f"written as an IPv4 rule and an IPv6 rule {per[1][1]} (SonicOS access rules are per IP family)")
            self.v6 = self.v6 or 6 in fams
            self.used_dst.update(refs["dst"])
            on = r.get("enabled", True) and not off
            if off:
                self.say("error" if deny else "warn", "rule", f"{tag} written DISABLED: {'; '.join(off)}.{lose}", lk,
                         "disabled", "Fix it, then enable it.")
            elif not r.get("enabled", True):
                self.add(lk, "disabled", "disabled in the source")
            pairs = [(a, b) for a in fz for b in tz]
            if len(pairs) > 1:
                chg.append(f"written as {len(pairs)} rules, one per zone pair ({', '.join(f'{a}->{b}' for a, b in pairs)})")
            for c in chg:
                self.add(lk, "changed", c)
            comment = self.rule_comment(r, off, vendor)
            for f, base, src, dst in per:
                for k, (a, b) in enumerate(pairs):
                    nm = base if k == 0 else _names.fit(VENDOR, "rule", base, self.taken["rule"])[0]
                    prio[(f, a, b)] = prio.get((f, a, b), 0) + 1
                    self.sec["rules"].append(([
                        f"access-rule ipv{f} from {_q(a)} to {_q(b)} action {ACTION_OUT.get(r['action'], 'discard')} "
                        f"source address {self.spec(src)} service {self.spec(svc)} destination address {self.spec(dst)}",
                        f"    name {_q(nm)}", f"    priority manual {prio[(f, a, b)]}", f"    comment {_q(comment)}",
                        "    logging" if r.get("log") else "    no logging", "    enable" if on else "    no enable",
                        "    exit"], lk if k == 0 and f == fams[0] else None))
            self.add(lk, "converted", target=name, line=r.get("line"))
            if r.get("nat") and r["action"] == "accept":
                if 4 in fams:
                    self.policy_nat(r, lk, name, per[0][2], per[0][3], svc, on)
                if 6 in fams:
                    self.add(lk, "partial", "its source NAT on the IPv6 side (NAT66) was not written: Ark notes IPv6 NAT "
                             "only", "Add an IPv6 NAT policy by hand if it is needed.")
        if profiled:
            self.say("warn", "rule", f"Security profiles (antivirus, web filter, IPS, app control) are not carried over: "
                     f"rules {', '.join(profiled[:20])}{' ...' if len(profiled) > 20 else ''} had them.")

    def rule_name(self, r, lk):
        lim, base = _names.limit(VENDOR, "rule"), r.get("name") or ""
        suf = "" if self.keep else f"_id{r['id']}"
        want = base or ("rule" if suf else f"rule-{r['id']}")
        n = _names.fit(VENDOR, "rule", want[:max(1, lim - len(suf))] + suf, self.taken["rule"])[0]
        if n != want + suf:
            model.rename(self.m, "rule", want, n)
            self.add(lk, "changed", f"renamed {want + suf} to {n}: " + (f"too long ({len(want + suf)} > {lim})"
                     if len(want + suf) > lim else "forbidden characters or a name clash"), target=n)
        return n

    def rule_comment(self, r, off, vendor):
        who = " ".join(str(x) for x in (self.m.get("hostname"), vendor) if x)
        head = _txt(f"Ark from {who} rule {r['id']}" + (f" line {r['line']}" if r.get("line") else ""), 255)
        why = _txt("Ark: " + "; ".join(off), max(0, 252 - len(head))) if off else ""
        text = f"{why} | {head}" if why else head
        orig = _txt(r.get("comment"), max(0, 253 - len(text)))
        return f"{text}: {orig}" if orig else text

    # -- NAT --
    def nat_port(self, x):
        """NAT interface: model interface/zone -> target port, 'any', or None (zone of several ports / unmapped)."""
        if x in (ANY, "", None):
            return "any"
        mem = self.zones[x]["interfaces"] if x in self.zones and x not in self.port_of else [x]
        ports = list(dict.fromkeys(self.port_of[y] for y in mem if y in self.port_of))
        return ports[0] if len(ports) == 1 else None

    def nat_addr(self, x, port, what):
        if x in ("", None):
            return "original"
        if x == "interface":
            if port in (None, "any"):
                return None
            self.known.add(f"{port} IP")
            return f"name {_q(port + ' IP')}"
        ref = self.aref(x)
        if ref is None and x not in self.A:              # a literal IP (FortiGate VIP mapped IP): written inline
            return _lit(*model.classify(str(x)))
        if ref and what == "translated" and ref[0] == "fqdn":
            return None
        return self.spec(ref) if ref and ref[0] in ("any", "name", "group", "fqdn") else None   # IPv4 only

    def fams(self, *names):
        """IP families (4, 6, 0) of the address leaves behind model names / literals."""
        out = set()
        for x in names:
            if x not in (None, "", ANY, "interface", "original"):
                out.update(model.family(self.A[y]) if y in self.A else model.family(y) for y in model.flatten(x, self.ag))
        return out

    def put_nat(self, name, lk, line, enabled, comment, reflexive=False, fit=True):
        nm = _names.fit(VENDOR, "nat", name, self.taken["nat"])[0] if fit else name
        self.prio_nat = getattr(self, "prio_nat", 0) + 1
        self.sec["nat"].append(([line, f"    name {_q(nm)}", f"    priority manual {self.prio_nat}",
                                 f"    comment {_q(_txt(comment, 255))}"] + (["    reflexive"] if reflexive else []) +
                                ["    enable" if enabled else "    no enable", "    exit"], lk))
        return nm

    def nats(self):
        for n in self.m["nat"]:
            lk, tag = ("nat", n["name"]), f"NAT {n['name']}"
            kind = n["kind"]
            if 6 in self.fams(n.get("orig_src"), n.get("orig_dst"), n.get("trans_src"), n.get("trans_dst")):
                self.say("warn", "nat", f"{tag} not written: it translates IPv6 addresses (NAT66 / NPTv6 / NAT64), which "
                         "Ark notes only.", lk, "manual", "Create the IPv6 NAT policy on the SonicWall by hand.")
                self.sec["nat"].append((None, lk))
                continue
            inp, outp = self.nat_port(n.get("in_if")), self.nat_port(n.get("out_if"))
            if kind == "snat":
                inp = inp or "any"                       # the inbound side of a source NAT may stay open
            elif kind != "identity":
                outp = "any"
            why = "" if inp and outp else "its interface is not mapped to one SonicWall port"
            if not why:                                  # objects only for a NAT that is written
                src = self.nat_addr(n.get("orig_src") or ANY, inp, "orig")
                dst = self.nat_addr(n.get("orig_dst") or ANY, inp, "orig")
                ts = self.nat_addr(n.get("trans_src") or "", outp, "translated") if kind == "snat" else "original"
                td = self.nat_addr(n.get("trans_dst") or "", inp, "translated") if kind in ("dnat", "static") else "original"
            if not why and None in (src, dst, ts, td):
                why = "an address it uses cannot be written on SonicWall (or 'interface' with no single port)"
            pr = str(n.get("proto") or "").lower()
            sv, tsv = "any", "original"
            if not why and (pr or n.get("orig_port")):
                op, tp = str(n.get("orig_port") or ""), str(n.get("trans_port") or "")
                rng = lambda s: re.fullmatch(r"(\d+)(?:-(\d+))?", s)
                a, b = rng(op), rng(tp) if tp else None
                if pr not in ("tcp", "udp") or not a or (tp and not b):
                    why = f"protocol/port '{n.get('proto')} {op}' is not one TCP or UDP port range (write tcp-udp as two policies by hand)"
                else:
                    sv = f"protocol {pr.upper()} {a.group(1)} {a.group(2) or a.group(1)}"
                    tsv = f"protocol {pr.upper()} {b.group(1)} {b.group(2) or b.group(1)}" if b else "original"
            if why:
                self.unmapped["NAT policies"] += why.startswith("its interface is not mapped")
                self.say("warn", "nat", f"{tag} not written: {why}.", lk, "manual", "Create it on the target by hand.")
                self.sec["nat"].append((None, lk))
                continue
            line = (f"nat-policy ipv4 inbound {inp} outbound {outp} source {src} translated-source {ts} destination {dst} "
                    f"translated-destination {td} service {sv} translated-service {tsv}")
            nm = self.put_nat(n["name"], lk, line, n.get("enabled", True), n.get("comment") or f"Ark from {n['name']}",
                              kind == "static")
            self.add(lk, "converted" if n.get("enabled", True) else "disabled", "" if n.get("enabled", True) else
                     "disabled in the source", target=nm)
            if "IP\"" in line:
                self.add(lk, "changed", "uses the SonicOS built-in address object '<port> IP' for the interface address")
            if n.get("trans_port") and not (pr or n.get("orig_port")):
                self.say("warn", "nat", f"{tag}: its port translation to {n['trans_port']} was left out: SonicOS "
                         "translates a port only together with one original TCP/UDP service.", lk, "partial",
                         "Set the service and translated service by hand.")
            if kind in ("dnat", "static"):
                ref = self.aref(n["orig_dst"]) if n["orig_dst"] not in ("interface", ANY) else None
                if ref and ref not in self.used_dst:
                    self.say("warn", "nat", f"{tag}: no written access rule allows traffic to its public address "
                             f"{n['orig_dst']}; the port forward passes nothing until a rule (to the server's zone, "
                             "destination = the public address) allows it.", lk, "partial", "Add an access rule for it.")

    def policy_nat(self, r, lk, name, src, dst, svc, on):
        """A rule with policy source NAT: one NAT policy per outgoing port (pool, or the port's own address)."""
        ports = [p for p in dict.fromkeys(self.nat_port(x) for x in r["dst_if"]) if p not in (None, "any")]
        if not ports:
            return self.add(lk, "partial", "its source NAT was not written: no single outgoing port",
                            "Add a NAT policy for it by hand.")
        made = []
        for p in ports:
            ts = self.nat_addr(r.get("pool") or "interface", p, "translated")
            if ts is None:
                return self.add(lk, "partial", f"its NAT pool {r.get('pool')} could not be written",
                                "Add a NAT policy for it by hand.")
            line = (f"nat-policy ipv4 inbound any outbound {p} source {self.spec(src)} translated-source {ts} destination "
                    f"{self.spec(dst)} translated-destination original service {self.spec(svc)} translated-service original")
            nm = _names.fit(VENDOR, "nat", f"{name}_nat", self.taken["nat"])[0]
            self.pnat.append((nm, line, on, f"Ark: source NAT of rule {r['id']}"))   # written after the NAT list
            made.append(nm)
        self.add(lk, "changed", f"policy source NAT written as NAT policies {', '.join(made)}")

    # -- routes --
    def routes(self):
        for r in self.m["routes"]:
            lk = ("route", model.key_of("route", r))
            if lk[1] in self.gw_done:
                continue
            tag = f"Route {r['dst']}" + (f" via {r['gateway']}" if r.get("gateway") else "")
            try:
                dst = ipaddress.ip_network(r["dst"], strict=False)
                gw = ipaddress.ip_address(r["gateway"]) if r.get("gateway") else None
                if gw and gw.version != dst.version:
                    raise ValueError("families differ")
            except ValueError:
                self.say("warn", "route", f"{tag} not written: it is not a plain IPv4 or IPv6 route.", lk, "unsupported",
                         "Add it on the target by hand.")
                self.sec["routes"].append((None, lk))
                continue
            if not r.get("enabled", True):
                self.add(lk, "skipped", "disabled in the source: not written (SonicOS route policies have no off switch)")
                self.sec["routes"].append((None, lk))
                continue
            t = self.tunnels.get(r.get("interface"))
            if t and dst.version == 4 and any(dst.subnet_of(x) for x in t[1]):
                self.add(lk, "converted", f"carried by VPN policy {t[0]} (SonicOS routes the remote networks of a "
                         "site-to-site policy itself)", target=t[0])
                self.sec["routes"].append((None, lk))
                continue
            port = self.nat_port(r["interface"]) if r.get("interface") else None
            if not r.get("interface") and gw:
                key = "ip" if gw.version == 4 else "ip6"
                port = next((self.port_of[i["name"]] for i in self.m["interfaces"] if i["name"] in self.port_of and
                             i.get(key) and gw in ipaddress.ip_interface(i[key]).network), None)
            if port in (None, "any"):
                self.say("warn", "route", f"{tag} not written: its interface {r.get('interface') or '(none)'} is not mapped "
                         "to one SonicWall port.", lk, "manual", "Map its interface, or add it on the target by hand.")
                self.sec["routes"].append((None, lk))
                self.unmapped["routes"] += 1
                continue
            d = "any" if dst.prefixlen == 0 else _lit("subnet", str(dst))
            dist = r.get("distance")
            nm = _names.fit(VENDOR, "route", f"Ark {dst}" + (f" via {gw}" if gw else ""), self.taken["route"])[0]
            self.v6 = self.v6 or dst.version == 6
            self.sec["routes"].append(([
                f"route-policy ipv{dst.version} interface {port} metric 1 source any destination {d} service any gateway "
                f"{f'host {gw}' if gw else 'default'} distance " + (f"value {max(1, min(255, dist))}" if isinstance(dist, int)
                                                                    else "auto"),
                f"    name {_q(nm)}"] + ([f"    comment {_q(_txt(r['comment'], 255))}"] if _txt(r.get("comment"), 255) else [])
                + ["    exit"], lk))
            self.add(lk, "converted", target=port)

    # -- dynamic routing: SonicOS Advanced Routing, typed into the ZebOS shell that 'routing' / 'bgp' / 'ospf' opens --
    def zebos(self, proto, body, lk, marks):
        """One 'routing' block: advanced routing mode, the ZebOS shell of proto, body in 'configure terminal', saved with
        'write' (SonicWall KB: without it the routing config is lost on reboot), back to the E-CLI."""
        self.sec["dynamic"] += [(None, x) for x in marks] + [(["routing", "    mode advanced", f"    {proto}",
                                "        configure terminal"] + [f"        {x}" for x in body] +
                               ["        end", "        write", "        exit", "    exit"], lk)]
        if not getattr(self, "said_zebos", False):
            self.said_zebos = True
            self.say("info", "routing", "BGP/OSPF are written for SonicOS Advanced Routing (routing / mode advanced, then the "
                     "ZebOS shell): paste part 11-dynamic-routing by SSH or console (a CLI file import may not drive the "
                     "ZebOS shell). Switching to advanced routing replaces simple RIP advertisement; BGP may need a "
                     "license on some models. Neighbor passwords and OSPF keys are never carried: set them on the target.")

    def bgp(self):
        b = self.m.get("bgp")
        if not b:
            return
        asn, left, marks = fortigate_ir._asplain(b.get("asn")), [], []
        lk = ("bgp", f"AS {b.get('asn')}")
        if not asn:
            self.say("error", "routing", f"BGP not written: AS '{b.get('asn')}' is not a valid AS number.", lk, "manual",
                     "Configure BGP on the target by hand.")
            return self.sec["dynamic"].append((None, lk))
        body, v4, v6, big = [], [], [], int(asn) > 65535
        rid = _ip(b.get("router_id"))
        if rid and rid != "0.0.0.0":
            body.append(f" bgp router-id {rid}")
        else:
            left.append("router ID (none in the source; SonicOS picks one)")
        for n in b.get("neighbors") or []:
            ip, ra = _ip(n.get("ip")) or _ip6(n.get("ip")), fortigate_ir._asplain(n.get("remote_as"))
            nlk, why = ("bgp", f"neighbor {n.get('ip')}"), []
            if not ip or not ra:
                self.say("warn", "routing", f"BGP neighbor {n.get('ip') or '?'} not written: " + ("not an IP address"
                         if not ip else f"remote AS '{n.get('remote_as')}' is not valid") + ".", nlk, "manual",
                         "Add it on the target by hand.")
                marks.append(nlk)
                continue
            big = big or int(ra) > 65535
            nl = [f"remote-as {ra}"] + ([f"description {_txt(n['description'], 80)}"] if _txt(n.get("description"), 80) else [])
            us, port = n.get("update_source") or "", self.port_of.get(n.get("update_source") or "")
            if port and ":V" not in port:
                nl.append(f"update-source {port}")
            elif us:
                why.append(f"update source {us} " + ("is a VLAN sub-interface (its ZebOS name is not documented)" if port
                                                     else "is not mapped"))
            mh = n.get("ebgp_multihop")
            ttl = 255 if mh is True else mh if type(mh) is int else 0
            nl += [f"ebgp-multihop {max(1, min(255, ttl))}"] if ttl > 0 else []
            nl += ["shutdown"] if n.get("shutdown") else []
            body += [f" neighbor {ip} {x}" for x in nl]
            (v6 if ":" in ip else v4).append(ip)
            self.add(nlk, "partial" if why else "converted", "; ".join(why), "Set it on the target." if why else "", ip)
            left += [f"neighbor {ip}: {w}" for w in why]
            marks.append(nlk)
        nets6 = []
        for c in b.get("networks") or []:
            n = _cidr(str(c)) if "/" in str(c) else None
            if n is None:
                left.append(f"network '{c}' (not a prefix)")
            elif model.family(n) == 6:
                nets6.append(n)
            else:
                body.append(f" network {n}")
        for x in dict.fromkeys(b.get("redistribute") or []):
            if x in REDIST["bgp"]:
                body.append(f" redistribute {x}")
            else:
                left.append(f"redistribute {x} (SonicOS BGP takes connected, static, ospf)")
        if v6 or nets6:                                  # MP-BGP: IPv6 peers and prefixes in their own address family
            body += [" address-family ipv6 unicast"] + [f"  neighbor {x} activate" for x in v6] + \
                [f"  network {x}" for x in nets6] + [" exit-address-family"]
            if b.get("redistribute"):
                left.append("redistribution into IPv6 BGP (written for IPv4 only)")
        if not v4 + v6:
            left.append("no neighbor written: BGP peers with nobody")
        body = (["bgp extended-asn-cap"] if big else []) + [f"router bgp {asn}"] + body + [" exit"]
        if big:                                          # SonicWall KB: 4-byte AS numbers need this first
            left.append("4-byte AS numbers: 'bgp extended-asn-cap' is written first (SonicWall KB); check the box takes it")
        if left:
            self.say("warn", "routing", f"BGP AS {asn} written with parts left out: {'; '.join(left)}.", lk, "partial",
                     "Complete it on the target.", f"AS {asn}")
        else:
            self.add(lk, "converted", target=f"AS {asn}")
        self.zebos("bgp", body, lk, marks)

    def ospf(self):
        o = self.m.get("ospf")
        if not o:
            return
        lk, left, marks, body, nets, types = ("ospf", "OSPF"), [], [], [], [], []
        rid = _ip(o.get("router_id"))
        if rid and rid != "0.0.0.0":
            body.append(f" ospf router-id {rid}")
        else:
            left.append("router ID (none in the source; SonicOS picks one, usually an interface address)")
        ifs = {i["name"]: i for i in self.m["interfaces"]}
        for a in o.get("areas") or []:
            aid, why, got = str(a.get("id") if a.get("id") is not None else "").strip(), [], []
            if not fortigate_ir._area(aid):              # ZebOS takes A.B.C.D or a number: the source's own form is kept
                left.append(f"area '{a.get('id')}' (not an area ID)")
                continue
            for c in a.get("networks") or []:
                n = _cidr(str(c))
                (got.append(n) if n and model.family(n) == 4 else why.append(
                    f"IPv6 network {c} (OSPFv3 is not written)" if n else f"network '{c}' (not a prefix)"))
            for x in a.get("interfaces") or []:          # areas by interface (other vendors): the interface's subnet
                ip = (ifs.get(x) or {}).get("ip")
                if x not in self.port_of or not ip:
                    why.append(f"interface {x} ({'not mapped' if x not in self.port_of else 'no IPv4 address'})")
                else:
                    got.append(str(ipaddress.IPv4Interface(ip).network))
            nets += [f" network {n} area {aid}" for n in dict.fromkeys(got)]
            typ = str(a.get("type") or "normal").lower()
            if typ in ("stub", "nssa"):                  # neighbours must agree on it, or no adjacency forms
                types.append(f" area {aid} {typ}")
            elif typ != "normal":
                why.append(f"area type {typ}")
            alk = ("ospf", f"area {aid}")
            self.add(alk, "partial" if why else "converted", "; ".join(why), target=aid)
            marks.append(alk)
            left += [f"area {aid}: {w}" for w in why]
        body += list(dict.fromkeys(nets)) + types
        if not nets:
            left.append("no network: OSPF runs on no interface")
        for x in o.get("passive") or []:
            p = self.port_of.get(x)
            if p and ":V" not in p:
                body.append(f" passive-interface {p}")
            else:
                left.append(f"passive interface {x} (" + ("a VLAN sub-interface: its ZebOS name is not documented)" if p
                                                          else "not mapped)"))
        for x in dict.fromkeys(o.get("redistribute") or []):
            if x in REDIST["ospf"]:
                body.append(f" redistribute {x}")
            else:
                left.append(f"redistribute {x} (SonicOS OSPF takes connected, static, bgp)")
        if left:
            self.say("warn", "routing", f"OSPF written with parts left out: {'; '.join(left)}.", lk, "partial",
                     "Complete it on the target.", "OSPF")
        else:
            self.add(lk, "converted", target="OSPF")
        self.zebos("ospf", ["router ospf"] + body + [" exit"], lk, marks)
