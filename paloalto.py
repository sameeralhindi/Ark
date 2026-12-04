"""Palo Alto Networks PAN-OS (firewalls, 10.x-11.x) reader and writer for the vendor-neutral model (model.py).

Reads (one vsys; vsys1 or the first one, others get a note):
  - running-config.xml / an exported named configuration snapshot (Device > Setup > Operations), also the XML API
    <response><result><config> form;
  - 'show' output in set format ('set cli config-output-format set'), with or without 'set vsys vsys1' / 'set config
    devices localhost.localdomain' prefixes;
  - the default brace format of 'show config running'.
  All three become one tree first, {token: subtree}: an XML <entry name="x">, a <member>x</member>, element text and a
  set/brace token are all keys, a value is a key with an empty subtree. One reader walks that tree.
Writes: PAN-OS set commands to paste in configure mode (single vsys, virtual router 'default'): the combined script with
  Ark's '# Error:' / '# Warning:' marks, the numbered section files with commands only (PAN-OS has no comment syntax: the
  CLI rejects '#' lines), and README-load-order.txt.
Same contract as fortigate_ir.py / sophos.py (see model.py).
parse_hitcounts(text) -> {rule name: hits} from 'show rule-hit-count ... rule-base security rules all' (CLI or XML API).
"""
import ipaddress, re, secrets, sys
import xml.etree.ElementTree as ET
import fortigate_ir, model, names
from model import ANY, note

# ---- shared tables ---------------------------------------------------------------------------------------------
PREDEF_SVC = {"service-http": ("tcp", [[80, 80], [8080, 8080]]), "service-https": ("tcp", [[443, 443]])}
ACCESS = ("ping", "https", "http", "ssh", "telnet", "snmp")           # interface management profile flags Ark carries
PROFILE_KIND = {"virus": "av", "spyware": "spyware", "vulnerability": "ips", "url-filtering": "web",
                "file-blocking": "file-blocking", "wildfire-analysis": "wildfire", "data-filtering": "data-filtering"}
ACTION = {"allow": "accept", "deny": "deny", "drop": "deny", "reset-client": "reject", "reset-server": "reject",
          "reset-both": "reject"}
# PAN-OS matches ICMP and non-TCP/UDP protocols by App-ID, not by service objects
IP_APPS = {47: "gre", 50: "ipsec-esp", 51: "ipsec-ah", 89: "ospf", 112: "vrrp", 2: "igmp", 103: "pim", 4: "ip-in-ip"}
ENC_IN = {"des": "des", "3des": "3des", "aes128": "aes128", "aes192": "aes192", "aes256": "aes256", "aes-128-cbc": "aes128",
          "aes-192-cbc": "aes192", "aes-256-cbc": "aes256", "aes-128-gcm": "aes128gcm", "aes-256-gcm": "aes256gcm"}
ENC_OUT = {"des": "des", "3des": "3des", "aes128": "aes-128-cbc", "aes192": "aes-192-cbc", "aes256": "aes-256-cbc",
           "aes128gcm": "aes-128-gcm", "aes256gcm": "aes-256-gcm"}
HASHES = ("md5", "sha1", "sha256", "sha384", "sha512")
DH_OK = {1, 2, 5, 14, 15, 16, 19, 20, 21}
DH_NEW = {15, 16, 21}                    # PAN-OS 10.2.0 and later, IKEv2 only (IKE/IPsec crypto profile docs)


# =====================================================================================================================
# tree helpers
# =====================================================================================================================
def _get(n, *path):
    for p in path:
        n = n.get(p) if isinstance(n, dict) else None
        if n is None:
            return {}
    return n


def _vals(n, *path):
    return list(_get(n, *path))


def _val(n, *path):
    v = _vals(n, *path)
    return v[-1] if v else ""                    # a value set twice in a set file: the last one counts


def _merge(a, b):
    """b into a (a changes); later keys keep their order."""
    for k, v in b.items():
        if isinstance(a.get(k), dict) and a[k] and v:
            _merge(a[k], v)
        else:
            a[k] = v
    return a


def _xml_tree(el):
    d = {}
    for c in el:
        if c.tag == "member":
            d.setdefault((c.text or "").strip(), {})
            continue
        k = c.get("name") if c.tag == "entry" and c.get("name") is not None else c.tag
        sub = _xml_tree(c) if len(c) else ({(c.text or "").strip(): {}} if (c.text or "").strip() else {})
        _merge(d.setdefault(k, {}), sub)
    return d


_TOK = re.compile(r'"([^"]*)"|([\[\]{};])|([^\s\[\]{};"]+)')


def _tokens(s):
    """-> [(text, punctuation?)]; double quotes group words (PAN-OS never uses single quotes for that)."""
    return [(g.group(1), False) if g.group(1) is not None else (g.group(2), True) if g.group(2) else (g.group(3), False)
            for g in _TOK.finditer(s)]


def _put(root, toks):
    """One statement: every word is a key below the one before; '[ a b ]' items are siblings at the end."""
    path, items, inlist = [], [], False
    for t, p in toks:
        if p:
            inlist = t == "[" or (inlist and t != "]")
        elif inlist:
            items.append(t)
        else:
            path.append(t)
    n = root
    for k in path:
        n = n.setdefault(k, {})
    for k in items:
        n.setdefault(k, {})
    return bool(path)


def _set_tree(text, m):
    root = {}
    for k, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#!":
            continue
        if s.startswith("set "):
            _put(root, _tokens(s[4:]))
        elif s.startswith("delete "):
            model.unparsed(m, k, s, "delete lines are not applied: export the configuration after the change")
        elif not re.fullmatch(r"\[edit.*\]|\S+@\S+[#>].*|(show|configure|exit|quit)\b.*", s):
            model.unparsed(m, k, s, "not a set command")
    return root


def _brace_tree(text, m):
    root, cur, depth = {}, [], 0
    stack = [root]
    for k, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#!":
            continue
        for t, p in _tokens(s):
            if p and t == "{":
                n = stack[-1]
                for w in [x for x, q in cur if not q]:
                    n = n.setdefault(w, {})
                stack.append(n)
                cur = []
            elif p and t in (";", "}"):
                if cur:
                    _put(stack[-1], cur)
                cur = []
                if t == "}" and len(stack) > 1:
                    stack.pop()
            else:
                cur.append((t, p))
                depth += 1 if (p and t == "[") else -1 if (p and t == "]") else 0
        if cur and not depth:                     # a line that is not a statement ('show config running', a prompt)
            model.unparsed(m, k, s, "not part of the configuration tree")
            cur = []
    return root


# =====================================================================================================================
# detect / read
# =====================================================================================================================
_SET = re.compile(r"^set (deviceconfig |network (interface|virtual-router|logical-router|ike|tunnel|profiles) |rulebase "
                  r"(security|nat|default-security-rules) |zone \S+ network|vsys vsys\d+ |shared |config (devices|shared) |"
                  r"address \S+ (ip-netmask|ip-range|fqdn)|service \S+ protocol)", re.M)
_BRACE = re.compile(r"^\s*(deviceconfig|rulebase|vsys|network|config|devices|mgt-config)\s*\{\s*$", re.M)


def detect(text):
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text[:300000]).decode("utf-8", "replace")
    t = text[:300000].lstrip("﻿ \r\n\t")
    if t.startswith("<"):
        return bool(re.search(r"<config[\s>]", t[:5000])) and bool(re.search(r"<(devices|mgt-config|shared|vsys)\b", t))
    return bool(_SET.search(t) or _BRACE.search(t))


def read(data, name=""):
    m = model.empty("paloalto", model="Palo Alto Networks firewall")
    try:
        text = bytes(data).decode("utf-8-sig", "replace") if isinstance(data, (bytes, bytearray)) else str(data).lstrip("﻿")
        t = text.lstrip(" \r\n\t")
        if t.startswith("<"):
            if re.search(r"<!\s*(DOCTYPE|ENTITY)", t, re.I):
                note(m, "error", "file", "Refused: the XML has a DOCTYPE/ENTITY declaration. PAN-OS exports never do; it "
                                         "can be used to read local files (XXE).")
                return m
            try:
                root = ET.fromstring(t)
            except ET.ParseError as e:
                note(m, "error", "file", f"Not valid XML ({e}). Load running-config.xml or an exported configuration snapshot.")
                return m
            if root.tag == "response":                     # XML API: <response><result><config>
                root = root.find(".//config")
            if root is None or root.tag != "config":
                note(m, "error", "file", "The XML root is not <config>: not a PAN-OS configuration file.")
                return m
            m["version"] = root.get("detail-version") or root.get("version") or ""
            tree, fmt = {"config": _xml_tree(root)}, "xml"
        elif _BRACE.search(t) and not re.search(r"^set ", t, re.M):
            tree, fmt = _brace_tree(t, m), "brace"
        else:
            tree, fmt = _set_tree(t, m), "set"
        m["format"] = fmt
        _Reader(m, tree).run()
    except Exception as e:                                 # contract: read() never raises
        note(m, "error", "file", f"Unexpected problem while reading the PAN-OS file: {type(e).__name__}: {e}")
    return m


def parse_hitcounts(text):
    """PAN-OS security rule hit counts -> {rule name: hits} (rule ids are positions: match rules by name). Takes the CLI
    table of 'show rule-hit-count vsys vsys-name vsys1 rule-base security rules all' (columns Rule Name, Hit Count, Last
    Hit Timestamp, ...; names may hold spaces, so the Hit Count column is placed from the header line) and the XML API
    answer to the same op command (<rule-base><entry name="security"><rules><entry name="X"><hit-count>N</hit-count>;
    only the security rule base when the answer names one). docs/research/hitcounts.md."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8-sig", "replace")
    t, out = str(text or "").lstrip("\ufeff").strip(), {}
    if t.startswith("<"):
        if re.search(r"<!\s*(DOCTYPE|ENTITY)", t, re.I):       # never in PAN-OS answers (XXE, see read)
            return out
        try:
            root = ET.fromstring(t)
        except ET.ParseError:
            return out
        for base in [e for rb in root.iter("rule-base") for e in rb.findall("entry") if e.get("name") == "security"] or [root]:
            for e in base.iter("entry"):
                h = (e.findtext("hit-count") or "").strip()
                if e.get("name") and h.isdigit():
                    out[e.get("name")] = int(h)
        return out
    col = None
    for line in t.splitlines():
        if "Rule Name" in line and "Hit Count" in line:
            col = line.index("Hit Count")
        elif col is not None:
            name, rest = line[:col].strip(), line[col:].split()
            if name and rest and rest[0].isdigit():
                out[name] = int(rest[0])
    return out


def _gone(m, level, area, kind, name, msg, status="unsupported"):
    """A source object the reader does not carry: its note and its ledger row (F1)."""
    note(m, level, area, msg)
    model.ledger(m, kind, name, status, msg, "Recreate it on the target if needed.")


def _ports(s):
    """'80,443,1000-2000' -> [[80, 80], [443, 443], [1000, 2000]], or None."""
    out = []
    for p in [x.strip() for x in str(s).split(",") if x.strip()]:
        g = re.fullmatch(r"(\d+)(?:-(\d+))?", p)
        if not g or not 0 <= int(g.group(1)) <= int(g.group(2) or g.group(1)) <= 65535:
            return None
        out.append([int(g.group(1)), int(g.group(2) or g.group(1))])
    return out


class _Reader:
    def __init__(self, m, tree):
        self.m, self.tree = m, tree
        self.unsup, self.tainted, self.ifs, self.alias = {}, set(), {}, {}

    def note(self, level, area, msg):
        note(self.m, level, area, msg)

    def run(self):
        t = self.tree
        cfg = t["config"] if isinstance(t.get("config"), dict) and t["config"] else t
        devs = _get(cfg, "devices")
        dev = next(iter(devs.values())) if devs else cfg
        if any(k in dev for k in ("device-group", "template", "template-stack")) or "device-group" in cfg:
            self.note("error", "file", "This is a Panorama configuration (device groups/templates). Export the firewall's "
                                       "own running configuration (Device > Setup > Operations) and load that.")
            return
        vsys = _get(dev, "vsys")
        vname = "vsys1" if "vsys1" in vsys else next(iter(vsys), "")
        if len(vsys) > 1:
            self.note("warn", "file", f"Multi-vsys firewall: only {vname} is read; {', '.join(x for x in vsys if x != vname)} "
                                      "are not converted (one model holds one virtual system).")
        self.dev = dev
        self.vs = _merge({k: v for k, v in dev.items() if k != "vsys"}, vsys.get(vname) or {})
        sh = _get(cfg, "shared")
        self.addrs = {**_get(sh, "address"), **_get(self.vs, "address")}
        self.agrps = {**_get(sh, "address-group"), **_get(self.vs, "address-group")}
        self.svcs = {**_get(sh, "service"), **_get(self.vs, "service")}
        self.sgrps = {**_get(sh, "service-group"), **_get(self.vs, "service-group")}
        self.m["hostname"] = _val(dev, "deviceconfig", "system", "hostname")
        if any("pre-rulebase" in x or "post-rulebase" in x for x in (_get(cfg, "panorama"), _get(t, "panorama"), self.vs)):
            self.note("warn", "rules", "Rules pushed from Panorama (pre/post rulebase) are not converted; export them from "
                                       "Panorama or convert the merged configuration.")
        self.tunnel_names()
        self.interfaces()
        self.zones()
        self.addresses()
        self.services()
        self.rules()
        self.nats()
        self.routes()
        self.vpns()
        self.left_out()

    # ---- interfaces and zones ----
    def ifn(self, x):
        return self.alias.get(x, x)

    def value(self, x):
        """An address object name -> its ip-netmask/ip-range value; a literal stays as it is."""
        e = self.addrs.get(x)
        return (_val(e, "ip-netmask") or _val(e, "ip-range") or x) if e else x

    def tunnel_names(self):
        """A tunnel interface used by exactly one IPsec tunnel takes the tunnel's name (as FortiGate models them)."""
        use, gws = {}, _get(self.dev, "network", "ike", "gateway")
        for tn, e in _get(self.dev, "network", "tunnel", "ipsec").items():
            use.setdefault(_val(e, "tunnel-interface"), []).append(tn if _val(e, "auto-key", "ike-gateway") in gws else "")
        self.alias = {k: v[0] for k, v in use.items() if k and len(v) == 1 and v[0]}

    def interfaces(self):
        net = _get(self.dev, "network")
        prof = _get(net, "profiles", "interface-management-profile")
        other, second, ae = [], [], {}

        def add(name, e, kind, comment="", **kw):
            ips = [self.value(x) for x in _get(e, "ip")]
            ip = ""
            if ips:
                try:
                    ip = str(ipaddress.IPv4Interface(ips[0] if "/" in ips[0] else ips[0] + "/32"))
                except ValueError:
                    self.note("warn", "interfaces", f"Interface {name}: address {ips[0]} is not IPv4; read without an address.")
                if len(ips) > 1:
                    second.append(f"{name}: {', '.join(ips[1:])}")
            pn = _val(e, "interface-management-profile")
            acc = [a for a in ACCESS if _val(prof, pn, a) == "yes"] if pn else []
            mode = "dhcp" if "dhcp-client" in e else "pppoe" if "pppoe" in e else "static"
            i = model.iface(self.ifn(name), kind=kind, ip=ip, mode=mode, access=acc, description=comment, **kw)
            if i["name"] != name:
                i["alias"] = name
            self.m["interfaces"].append(i)
            self.ifs[i["name"]] = i

        def units(parent, l3):
            for un, u in _get(l3, "units").items():
                tag = _val(u, "tag")
                add(un, u, "vlan", _val(u, "comment"), vlan=int(tag) if tag.isdigit() else None, parent=parent)

        eth = _get(net, "interface", "ethernet")
        for n, e in eth.items():
            if "aggregate-group" in e:
                ae.setdefault(_val(e, "aggregate-group"), []).append(n)
        for n, e in eth.items():
            mode = next((k for k in ("layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror", "aggregate-group")
                         if k in e), "")
            down = _val(e, "link-state") == "down"
            if mode == "layer3":
                add(n, e["layer3"], "physical", _val(e, "comment"), enabled=not down, physical_port=n)
                units(n, e["layer3"])
            elif mode == "aggregate-group":
                self.m["interfaces"].append(model.iface(n, description=f"member of {_val(e, 'aggregate-group')}",
                                                        enabled=not down, physical_port=n))
            else:
                self.m["interfaces"].append(model.iface(n, kind="other", description=f"{mode or 'no mode'} interface",
                                                        enabled=not down, physical_port=n))
                other.append(f"{n} ({mode or 'no mode'})")
        for n, e in _get(net, "interface", "aggregate-ethernet").items():
            if "layer3" in e:
                add(n, e["layer3"], "aggregate", _val(e, "comment"), members=ae.get(n, []))
                units(n, e["layer3"])
            else:
                self.m["interfaces"].append(model.iface(n, kind="other", members=ae.get(n, []), description="not layer 3"))
                other.append(f"{n} (not layer 3)")
        lo = _get(net, "interface", "loopback")
        if _get(lo, "ip"):
            add("loopback", lo, "loopback", _val(lo, "comment"))
        for kind, key in (("loopback", "loopback"), ("tunnel", "tunnel"), ("other", "vlan")):
            for un, u in _get(net, "interface", key, "units").items():
                add(un, u, kind, _val(u, "comment"))
                if kind == "other":
                    other.append(f"{un} (VLAN interface of a layer 2 VLAN)")
        if other:
            self.note("warn", "interfaces", "Interfaces that are not layer 3 are listed but not converted (no layer 2, "
                                            "virtual wire or tap on the other vendors): " + ", ".join(other) + ".")
        if second:
            self.note("info", "interfaces", "Only the first address of each interface is read; add these secondary "
                                            "addresses on the target by hand: " + "; ".join(second) + ".")

    def zones(self):
        intra = _val(self.vs, "rulebase", "default-security-rules", "rules", "intrazone-default", "action") or "allow"
        inter = _val(self.vs, "rulebase", "default-security-rules", "rules", "interzone-default", "action") or "deny"
        if inter == "allow" or intra not in ("allow", "drop", "deny"):
            self.note("warn", "rules", f"The default rules are changed on the source (intrazone {intra}, interzone {inter}). "
                                       "Recreate that with an explicit last rule on the target.")
        odd = []
        for zn, z in _get(self.vs, "zone").items():
            net = _get(z, "network")
            mem = [self.ifn(x) for t in ("layer3", "tunnel") for x in _get(net, t)]
            odd += [f"{zn} ({t})" for t in ("layer2", "virtual-wire", "tap", "external") if t in net]
            zone = {"name": zn, "interfaces": [x for x in mem if x in self.ifs]}
            if intra == "allow":
                zone["intrazone"] = "allow"            # PAN-OS intrazone-default: same-zone traffic passes without a rule
            self.m["zones"].append(zone)
            role = "wan" if re.search(r"untrust|outside|wan|internet|isp", zn, re.I) else "dmz" if re.search("dmz", zn, re.I) \
                else "lan" if re.search(r"trust|inside|lan", zn, re.I) else ""
            for x in zone["interfaces"]:
                self.ifs[x]["zone"] = zn
                self.ifs[x]["role"] = self.ifs[x]["role"] or role
        if odd:
            self.note("warn", "zones", "Zones of a type other than layer 3 keep no interfaces: " + ", ".join(odd) + ".")

    def zone(self, z):
        if z == "any":
            return ANY
        if not any(x["name"] == z for x in self.m["zones"]):
            self.m["zones"].append({"name": z, "interfaces": []})
        return z

    # ---- addresses ----
    def addresses(self):
        m = self.m
        for n, e in self.addrs.items():
            desc = _val(e, "description")
            kind = next((k for k in ("ip-netmask", "ip-range", "fqdn", "ip-wildcard") if k in e), "")
            v = _val(e, kind) if kind else ""
            why = ""
            if kind == "fqdn" and v:
                m["addresses"].append(model.addr(n, "fqdn", v, desc))
                continue
            if kind in ("ip-netmask", "ip-range") and ":" in v:
                why = f"IPv6 address {v} (Ark converts IPv4 only)"
            elif kind == "ip-netmask":
                try:
                    net = ipaddress.IPv4Network(v if "/" in v else v + "/32", strict=False)
                    t, v = model.classify(str(net) if net.prefixlen < 32 else str(net.network_address))
                    m["addresses"].append(model.addr(n, t, v, desc))
                    continue
                except ValueError:
                    why = f"unreadable value '{v}'"
            elif kind == "ip-range":
                t, v2 = model.classify(v)
                try:
                    lo, hi = (ipaddress.IPv4Address(x) for x in v2.split("-"))
                    if t == "range" and lo <= hi:
                        m["addresses"].append(model.addr(n, "range", f"{lo}-{hi}", desc))
                        continue
                except ValueError:
                    pass
                why = f"unreadable range '{v}'"
            elif kind == "ip-wildcard":
                why = f"wildcard mask address {v} (no equivalent on the other vendors)"
            else:
                why = "it has no value"
            self.unsup[n] = why
            _gone(m, "warn", "addresses", "address", n, f"Address {n} not converted: {why}.")
        for n, e in self.agrps.items():
            if "dynamic" in e:
                why = f"dynamic address group (members chosen at run time by tags: {_val(e, 'dynamic', 'filter')})"
                self.unsup[n] = why
                _gone(m, "warn", "addresses", "addr_group", n, f"Address group {n} not converted: {why}.", "manual")
                continue
            m["addr_groups"].append({"name": n, "members": _vals(e, "static"), "comment": _val(e, "description")})
        known = {a["name"] for a in m["addresses"]} | {g["name"] for g in m["addr_groups"]}
        for g in m["addr_groups"]:
            keep = [x for x in g["members"] if x in known]
            for x in g["members"]:
                if x not in known:
                    self.tainted.add(g["name"])
                    self.note("warn", "addresses", f"Address group {g['name']}: member {x} left out: {self.why(x)}.")
            g["members"] = keep

    def why(self, x):
        return self.unsup.get(x) or "not defined in the export (an external dynamic list, region or predefined object?)"

    def net(self, x):
        """Model address name for a rule/NAT address entry, or None. Literals and country codes become objects."""
        if x.lower() == "any":
            return ANY
        if any(a["name"] == x for a in self.m["addresses"]) or any(g["name"] == x for g in self.m["addr_groups"]):
            return x
        if x in self.unsup or x in self.addrs or x in self.agrps:
            return None
        t, v = model.classify(x)
        if t in ("host", "subnet", "range") or re.fullmatch(r"[A-Z]{2}", x):
            self.m["addresses"].append(model.addr(x, t if t != "fqdn" else "geo", v, "address written in a PAN-OS rule"
                                                  if t != "fqdn" else "country (region) code"))
            return x
        return None

    # ---- services ----
    def services(self):
        m = self.m
        for n, e in self.svcs.items():
            pr = next((k for k in ("tcp", "udp", "sctp") if k in _get(e, "protocol")), "")
            p = _get(e, "protocol", pr)
            dst, src = _ports(_val(p, "port")), _ports(_val(p, "source-port") or "")
            if not pr or not dst or src is None:
                self.unsup[n] = f"service with protocol/ports Ark cannot read ({pr or 'no protocol'} {_val(p, 'port')})"
                _gone(m, "warn", "services", "service", n, f"Service {n} not converted: {self.unsup[n]}.")
                continue
            m["services"].append(model.svc(n, pr, dst=dst, src=src, comment=_val(e, "description")))
        for n, e in self.sgrps.items():
            m["svc_groups"].append({"name": n, "members": _vals(e, "members"), "comment": ""})
        for g in m["svc_groups"]:
            keep = []
            for x in g["members"]:
                y = self.svc(x)
                if y and y != ANY:
                    keep.append(y)
                else:
                    self.tainted.add(g["name"])
                    self.note("warn", "services", f"Service group {g['name']}: member {x} left out: "
                                                  f"{self.unsup.get(x, 'not defined in the export')}.")
            g["members"] = keep

    def svc(self, x):
        if x == "any":
            return ANY
        if any(s["name"] == x for s in self.m["services"]) or any(g["name"] == x for g in self.m["svc_groups"]):
            return x
        if x in PREDEF_SVC:
            p, d = PREDEF_SVC[x]
            self.m["services"].append(model.svc(x, p, dst=d, comment="PAN-OS predefined service"))
            return x
        return None

    # ---- security rules ----
    def rules(self):
        m = self.m
        appd, apps, prof = [], [], []
        for pos, (n, e) in enumerate(_get(self.vs, "rulebase", "security", "rules").items(), 1):
            r = model.rule(str(pos), name=n, comment=_val(e, "description"), enabled=_val(e, "disabled") != "yes", line=pos)
            act = _val(e, "action") or "allow"
            r["action"] = ACTION.get(act, "deny")
            if act not in ACTION:
                self.note("warn", "rules", f"Rule {pos} ({n}): action '{act}' read as deny.")
            r["log"] = _val(e, "log-end") != "no" or _val(e, "log-start") == "yes"
            why, pan, pw = [], {}, []           # pan/pw: match criteria only PAN-OS has, and why other vendors lose them
            r["src_if"] = [ANY] if "any" in _get(e, "from") or not _get(e, "from") else [self.zone(z) for z in _get(e, "from")]
            r["dst_if"] = [ANY] if "any" in _get(e, "to") or not _get(e, "to") else [self.zone(z) for z in _get(e, "to")]
            rt = _val(e, "rule-type")
            if rt == "intrazone":
                r["dst_if"] = list(r["src_if"])
                if r["src_if"] == [ANY] or len(r["src_if"]) > 1:   # one zone: from z to z is the same thing
                    pan["rule-type"] = rt
                    pw.append(f"intrazone only (traffic within each of the zones {', '.join(r['src_if'])}), which one "
                              "rule on another vendor cannot express")
            elif rt == "interzone" and (ANY in r["src_if"] + r["dst_if"] or set(r["src_if"]) & set(r["dst_if"])):
                pan["rule-type"] = rt
                pw.append("interzone only (never within one zone), which one rule on another vendor cannot express")
            for key, res in (("src", self.net), ("dst", self.net)):
                vals = _vals(e, "source" if key == "src" else "destination") or ["any"]
                got, miss, edl = [], [], []
                for x in vals:
                    if re.fullmatch(r"panw-[\w-]+-list", x):   # predefined lists: on every PAN-OS device, never exported
                        edl.append(x)
                        continue
                    y = res(x)
                    (got if y else miss).append(y or x)
                    if y in self.tainted:
                        why.append(f"group {y} lost members")
                if edl:
                    pan["source" if key == "src" else "destination"] = edl
                    pw.append(f"predefined PAN-OS list {', '.join(edl)} (exists on PAN-OS only)")
                if miss:
                    why.append("unknown " + ", ".join(f"{x} ({self.why(x)})" for x in miss) +
                               ("" if got else f"; nothing was left in its {key} list, so it is read as any"))
                r[key] = [ANY] if not got or ANY in got else got
            r["src_negate"], r["dst_negate"] = _val(e, "negate-source") == "yes", _val(e, "negate-destination") == "yes"
            users = [u for u in _vals(e, "source-user") if u != "any"]
            if users:
                r["users"] = users
                m["users"] += [u for u in users if u not in m["users"]]
            a = [x for x in _vals(e, "application") if x != "any"]
            sv = _vals(e, "service") or ["any"]
            if a:
                r["applications"] = a
                r["profiles"]["app"] = ", ".join(a)
                apps.append(n)
            if "application-default" in sv:
                r["app_default"] = True
                appd.append(n)
                sv = [x for x in sv if x != "application-default"] or ["any"]
            got, miss = [], []
            for x in sv:
                y = self.svc(x)
                (got if y else miss).append(y or x)
                if y in self.tainted:
                    why.append(f"group {y} lost members")
            if miss:
                why.append("unknown service " + ", ".join(f"{x} ({self.unsup.get(x, 'not defined in the export')})" for x in miss))
            r["services"] = [ANY] if not got or ANY in got else got
            cat = [x for x in _vals(e, "category") if x != "any"]
            if cat:                                       # match criteria, not profiles: leaving them out widens the rule
                pan["category"] = cat
                pw.append(f"URL category match {', '.join(cat)} (PAN-OS only)")
            for k, old in (("source-hip", "hip-profiles"), ("destination-hip", "")):   # hip-profiles: before PAN-OS 10.0
                hip = [x for x in _vals(e, k) + (_vals(e, old) if old else []) if x != "any"]
                if hip:
                    pan[k] = hip
                    pw.append(f"{k} match {', '.join(hip)} (PAN-OS only)")
            if pan:
                r["panos_match"] = pan
            if pw and r["enabled"]:
                r["panos_why"] = "; ".join(pw)
            why += pw
            ps = _get(e, "profile-setting")
            if _vals(ps, "group"):
                r["profiles"]["group"] = _val(ps, "group")
            for k, v in _get(ps, "profiles").items():
                if v:
                    r["profiles"][PROFILE_KIND.get(k, k)] = ", ".join(v)
            if r["profiles"]:
                prof.append(n)
            sch = _val(e, "schedule")
            if sch:
                r["schedule"] = sch
            if why:
                if r["enabled"]:
                    r["disabled_why"] = "; ".join(why)
                r["enabled"] = False
                self.note("error", "rules", f"Rule {pos} ({n}) read DISABLED: " + "; ".join(why) + ".")
            m["rules"].append(r)
        if apps:
            self.note("warn", "rules", f"{len(apps)} rule(s) match applications (App-ID), which other vendors cannot "
                                       f"express: {', '.join(apps[:20])}{' ...' if len(apps) > 20 else ''}. They are read "
                                       "with their services only and match more on a port-based target; the application "
                                       "names are kept as a profile note.")
        if appd:
            self.note("warn", "rules", f"{len(appd)} rule(s) use service application-default (each application's own "
                                       f"ports): {', '.join(appd[:20])}{' ...' if len(appd) > 20 else ''}. Read as any "
                                       "service: add the right ports on the target.")
        if prof:
            self.note("info", "rules", f"Security profiles are kept as names only on {len(prof)} rule(s).")

    # ---- NAT ----
    def nat_ports(self, x):
        """NAT service -> ([(proto, 'port' | 'lo-hi')], why)."""
        if x in ("", "any"):
            return [("", "")], ""
        y = self.svc(x)
        if not y:
            return [], f"unknown service {x}"
        groups = {g["name"]: g for g in self.m["svc_groups"]}
        out = []
        for leaf in model.flatten(y, groups):
            s = next((z for z in self.m["services"] if z["name"] == leaf), None)
            if not s or s["proto"] not in ("tcp", "udp") or s["src"]:
                return [], f"service {leaf} is not a plain TCP/UDP port service"
            out += [(s["proto"], f"{lo}" if lo == hi else f"{lo}-{hi}") for lo, hi in s["dst"]]
        return out, ""

    def nats(self):
        m = self.m
        for n, e in _get(self.vs, "rulebase", "nat", "rules").items():
            tag = f"NAT rule {n}"
            if _val(e, "nat-type") in ("nat64", "nptv6"):
                _gone(m, "warn", "nat", "nat", n, f"{tag} not converted: {_val(e, 'nat-type')} has no equivalent.")
                continue
            if "dynamic-destination-translation" in e:
                _gone(m, "warn", "nat", "nat", n, f"{tag} not converted: dynamic destination translation (FQDN / session "
                                                  "distribution) has no equivalent.")
                continue
            lists, bad = {}, []
            for key in ("source", "destination"):
                got = [self.net(x) or "?" + x for x in _vals(e, key) or ["any"]]
                bad += [x[1:] for x in got if x.startswith("?")]
                lists[key] = [ANY] if ANY in got else got
            st, dt = _get(e, "source-translation"), _get(e, "destination-translation")
            ts, kind, bidir, extra, ifa = "", "", False, [], ""
            if st:
                typ = next(iter(st))
                b = st[typ]
                if typ == "static-ip":
                    ts, bidir = self.net(_val(b, "translated-address")) or "?" + _val(b, "translated-address"), \
                        _val(b, "bi-directional") == "yes"
                elif "interface-address" in b:
                    ts, ifa = "interface", self.ifn(_val(b, "interface-address", "interface"))
                    extra += ["it uses a chosen address of the interface"] if _val(b, "interface-address", "ip") else []
                else:
                    tas = _vals(b, "translated-address")
                    ts = (self.net(tas[0]) or "?" + tas[0]) if tas else "?(none)"
                    if len(tas) > 1:
                        extra.append(f"only the first of its translated addresses ({', '.join(tas)}) is carried")
                    if typ == "dynamic-ip":
                        extra.append("dynamic IP (no port translation) is read as a translation with ports")
                if "fallback" in b:
                    extra.append("its fallback addresses are not carried")
            td = (self.net(_val(dt, "translated-address")) or "?" + _val(dt, "translated-address")) if dt else ""
            bad += [x[1:] for x in (ts, td) if x.startswith("?")]
            if bad:
                _gone(m, "error", "nat", "nat", n, f"{tag} not converted: unknown object(s) {', '.join(bad)}.", "manual")
                continue
            ports, why = self.nat_ports(_val(e, "service"))
            if why:
                _gone(m, "error", "nat", "nat", n, f"{tag} not converted: {why}.", "manual")
                continue
            tport = _val(dt, "translated-port")
            ins = [self.zone(z) for z in _vals(e, "from") if z != "any"] or [ANY]
            to = [self.zone(z) for z in _vals(e, "to") if z != "any"] or [ANY]
            toi = self.ifn(_val(e, "to-interface"))
            out = next((x for x in (ifa, toi) if x and x != "any" and x in self.ifs), to[0])   # the egress interface if known
            en, desc = _val(e, "disabled") != "yes", _val(e, "description")
            if bidir:                                   # 1:1 both ways: model "static" holds the public side as dnat fields
                kind = "static"
            else:
                kind = "dnat" if td else "snat" if ts else "identity"
            combos = [(s, d, p, i) for s in lists["source"] for d in lists["destination"] for p in ports for i in ins]
            for k, (s, d, (pr, pt), i) in enumerate(combos, 1):
                nm = n if len(combos) == 1 else f"{n}_{k}"
                if kind == "static":
                    x = model.nat(nm, "static", enabled=en, in_if=out, out_if=i, orig_dst=ts, trans_dst=s, comment=desc)
                    if d != ANY or pr:
                        extra.append("its destination/service restriction is not carried by a 1:1 static NAT")
                else:
                    x = model.nat(nm, kind, enabled=en, in_if=to[0] if kind == "dnat" and i == ANY else i, out_if=out, orig_src=s, orig_dst=d, proto=pr, orig_port=pt,
                                  trans_src=ts, trans_dst=td, trans_port=tport if td else "", comment=desc)
                if kind in ("dnat", "static"):
                    x["panos_zones"] = [i, to[0]]       # the rule's own from/to, for a PAN-OS target
                m["nat"].append(x)
            if len(combos) > 1:
                self.note("info", "nat", f"{tag} lists several addresses/zones/ports; read as {len(combos)} NAT entries.")
            if kind == "dnat" and ts:
                self.note("warn", "nat", f"{tag} translates source and destination at once; check the target applies both.")
            if extra:
                self.note("warn", "nat", f"{tag}: " + "; ".join(dict.fromkeys(extra)) + ".")

    # ---- routes ----
    def routes(self):
        net = _get(self.dev, "network")
        tables = [(f"virtual router {vr}", e) for vr, e in _get(net, "virtual-router").items()]
        lrs = [(f"logical router {lr} vrf {vn}", v) for lr, e in _get(net, "logical-router").items()
               for vn, v in _get(e, "vrf").items()]
        if lrs:
            self.note("info", "routes", "Advanced Routing (logical routers) is on; its static routes are read like virtual "
                                        "router routes.")
        if len([x for x in tables + lrs if _get(x[1], "routing-table", "ip", "static-route")]) > 1:
            self.note("warn", "routes", "Static routes of several virtual/logical routers are read into one routing table: "
                                        "check overlapping destinations.")
        v6 = 0
        for where, e in tables + lrs:
            v6 += len(_get(e, "routing-table", "ipv6", "static-route"))
            for rn, r in _get(e, "routing-table", "ip", "static-route").items():
                d = self.value(_val(r, "destination"))
                nh = _get(r, "nexthop")
                gw = self.value(_val(nh, "ip-address"))
                ifc = self.ifn(_val(r, "interface"))
                key = model.key_of("route", {"dst": d, "gateway": gw, "interface": ifc})
                odd = next((k for k in ("next-vr", "next-lr", "discard", "fqdn") if k in nh), "")
                try:
                    dst = str(ipaddress.IPv4Network(d, strict=False))
                    if gw:
                        gw = str(ipaddress.IPv4Interface(gw).ip)
                except ValueError:
                    odd = odd or f"destination/next hop {d} {gw}"
                if odd or not (gw or ifc):
                    _gone(self.m, "warn", "routes", "route", key, f"Route {rn} ({where}) to {d} not converted: next hop "
                          f"{odd or 'missing'} cannot be carried.", "manual")
                    continue
                ad = _val(r, "admin-dist")
                met = _val(r, "metric")
                self.m["routes"].append(model.route(dst, gw, ifc, int(ad) if ad.isdigit() else 10, True,
                                                    " ".join(x for x in (rn, f"metric {met}" if met and met != "10" else "") if x)))
        if v6:
            self.note("warn", "routes", f"{v6} IPv6 static route(s) not converted (Ark converts IPv4 only).")

    # ---- IPsec (summary) ----
    def vpns(self):
        net = _get(self.dev, "network")
        ikep, ipsp = _get(net, "ike", "crypto-profiles", "ike-crypto-profiles"), _get(net, "ike", "crypto-profiles",
                                                                                     "ipsec-crypto-profiles")
        gws = _get(net, "ike", "gateway")
        for tn, t in _get(net, "tunnel", "ipsec").items():
            ak = _get(t, "auto-key")
            g = gws.get(_val(ak, "ike-gateway"))
            if not ak or g is None:
                _gone(self.m, "warn", "vpn", "vpn", tn, f"IPsec tunnel {tn} not converted: "
                      + ("manual-key or GlobalProtect satellite tunnels have no equivalent." if not ak else
                         f"its IKE gateway {_val(ak, 'ike-gateway') or '(none)'} is not in the export."), "manual")
                continue
            pv = _get(g, "protocol")
            ver = _val(pv, "version") or ("ikev2" if "ikev2" in pv and "ikev1" not in pv else "ikev1")
            ike = 2 if ver.startswith("ikev2") else 1
            p = ikep.get(_val(pv, f"ikev{ike}", "ike-crypto-profile") or "default", {})
            q = ipsp.get(_val(ak, "ipsec-crypto-profile") or "default", {})
            enc = lambda xs: [ENC_IN.get(x, x) for x in xs]
            p1 = [f"{x}-prf{h}" if "gcm" in x else f"{x}-{h}" for x in enc(_vals(p, "encryption")) for h in _vals(p, "hash")]
            p2 = [x if "gcm" in x else f"{x}-{h}" for x in enc(_vals(q, "esp", "encryption"))
                  for h in (_vals(q, "esp", "authentication") or [""])]
            pa = _get(g, "peer-address")
            peer = self.value(_val(pa, "ip")) or ("dynamic" if "dynamic" in pa else _val(pa, "fqdn"))
            pids = _get(ak, "proxy-id").values()
            self.m["vpns"].append({
                "name": tn, "interface": self.ifn(_val(g, "local-address", "interface")), "peer": peer.split("/")[0],
                "ike": ike, "p1": list(dict.fromkeys(p1)), "p2": list(dict.fromkeys(p2)),
                "dh": [x.replace("group", "") for x in _vals(p, "dh-group")],
                "local": [self.value(_val(x, "local")) for x in pids if _val(x, "local")],
                "remote": [self.value(_val(x, "remote")) for x in pids if _val(x, "remote")],
                "psk": "pre-shared-key" in _get(g, "authentication"),
                "comment": " ".join(x for x in (f"PAN-OS tunnel {tn} via {_val(t, 'tunnel-interface')}, IKE gateway "
                                                f"{_val(ak, 'ike-gateway')}", _val(t, "comment"),
                                                "(disabled on the source)" if _val(t, "disabled") == "yes" else "") if x)})
            self.note("info", "vpn", f"IPsec tunnel {tn} read as a summary (pre-shared keys and certificates are never "
                                     "taken from the export).")

    def left_out(self):
        rb = _get(self.vs, "rulebase")
        other = [f"{k} x{len(_get(v, 'rules'))}" for k, v in rb.items()
                 if k not in ("security", "nat", "default-security-rules") and _get(v, "rules")]
        if other:
            self.note("warn", "rules", "Other rulebases not converted: " + ", ".join(other) + ".")
        net, ps = _get(self.dev, "network"), ("bgp", "ospf", "ospfv3", "rip")
        dyn = [f"{p} ({vr})" for vr, e in _get(net, "virtual-router").items() for p in ps
               if _val(e, "protocol", p, "enable") == "yes"]
        dyn += [f"{p} ({lr})" for lr, e in _get(net, "logical-router").items() for v in _get(e, "vrf").values() for p in ps
                if _val(v, p, "enable") == "yes"]
        if dyn:
            self.note("warn", "routes", "Dynamic routing is not converted: " + ", ".join(dyn) + ".")
        for k, what in (("dhcp", "DHCP servers/relays"), ("dns-proxy", "DNS proxy"), ("global-protect", "GlobalProtect")):
            if _get(net, k):
                self.note("info", "other", f"{what} settings are not converted.")


# =====================================================================================================================
# write
# =====================================================================================================================
OPTIONS = {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"}   # what write() honours (migrate.live)
VENDOR = {"fortigate": "FortiGate", "sophos": "Sophos", "asa": "ASA", "paloalto": "PAN-OS"}
SEV = ("converted", "changed", "partial", "disabled", "manual", "unsupported", "skipped")   # ledger: most serious last
# Paste order: VPN before zones and routes (they use its tunnel interfaces), objects before the rules that use them.
PARTS = (("01-interfaces", "interfaces"), ("02-vpn-ipsec", "vpn"), ("03-zones", "zones"), ("04-addresses", "address"),
         ("05-address-groups", "addr_group"), ("06-services", "service"), ("07-service-groups", "svc_group"),
         ("08-routing", "routing"), ("09-security-rules", "rules"), ("10-nat-rules", "nat"))
OMIT = {"interfaces": ("interfaces", "zones"), "objects": ("address", "addr_group", "service", "svc_group")}
PORT = re.compile(r"(ethernet\d+/\d+|ae\d+)(\.\d{1,4})?|loopback\.\d+|tunnel\.\d+")
EXISTS = "already on the target (delta export): not written"


def _q(v):
    v = str(v)
    return v if re.fullmatch(r"[\w./:\-]+", v) else '"' + v.replace('"', "'") + '"'


def _lst(xs):
    xs = list(dict.fromkeys(xs))
    return _q(xs[0]) if len(xs) == 1 else "[ " + " ".join(map(_q, xs)) + " ]"


def _txt(s, n):
    """Free text for a set command: one line, no double quotes, no '?' (the CLI reads it as help)."""
    return re.sub(r"\s+", " ", str(s or "").replace('"', "'").replace("?", "")).strip()[:n]


def _rng(lo, hi):
    return str(lo) if lo == hi else f"{lo}-{hi}"


def write(m, opts=None):
    """-> {"files": [combined script, NN-section files..., README-load-order.txt] (all kind "script"), "notes", "stats",
    "ledger": one row per source object, "renames": {kind: {old: new}}, "vpn_keys": [tunnels whose typed key is in the
    output]}."""
    try:
        return _Writer(m, opts or {}).run()
    except Exception as e:                               # contract: odd input gives a note, not a crash
        return {"files": [{"name": "paloalto.txt", "content": "", "kind": "script"}], "stats": {}, "ledger": [],
                "notes": [{"level": "error", "area": "output", "msg": f"The PAN-OS script could not be written "
                           f"({type(e).__name__}: {e}). Nothing was produced; report this file."}]}


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts, self.notes, self.rows, self.rn, self.keyed = m, opts, [], {}, {}, []
        self.L = {"ledger": []}
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port") or "").strip()}
        self.skip, self.keys = set(opts.get("skip_sections") or ()), opts.get("vpn_keys") or {}
        self.exists = {(k, model.key_of(k, o)) for lst, k in model.LISTS.items() for o in m.get(lst) or [] if o.get("exists")}
        self.A, self.S = model.index(m)
        self.agroups = {g["name"]: g for g in m["addr_groups"]}
        self.sgroups = {g["name"]: g for g in m["svc_groups"]}
        self.zones = {z["name"]: z for z in m["zones"]}
        self.by_if = {i["name"]: i for i in m["interfaces"]}
        self.sec = {k: [] for _, k in PARTS}             # section -> [(lines or None, ledger key or None)]
        self.taken = {k: set() for k in ("a", "s", "zone", "rule", "nat", "vpn", "prof", "route")}
        self.taken["a"].add("any")
        self.taken["s"].update({"any", "application-default", "service-http", "service-https"})
        self.if_port, self.if_zone, self.zname, self.zmem, self.port_ip = {}, {}, {}, {}, {}
        self.aname, self.sname, self.natsvc, self.tainted, self.done, self.geo = {}, {}, {}, set(), {}, {}
        self.lmark, self.random = {}, []                 # command line -> marks right above it; tunnels with a random key
        self.extra_routes, self.vendor = [], m.get("vendor", "")
        self.who = " ".join(x for x in (m.get("hostname"), VENDOR.get(self.vendor, self.vendor)) if x)

    # ---- ledger / notes ----
    def say(self, level, area, msg, lk=None, status="", action="", target=""):
        self.notes.append({"level": level, "area": area, "msg": msg})
        if lk and status:
            self.add(lk, status, msg, action, target)

    def add(self, lk, status, reason="", action="", target="", line=None):
        row = model.ledger(self.L, lk[0], lk[1], status, reason, action, target, line)
        self.rows.setdefault((lk[0], row["name"]), []).append(row)

    def fit(self, kind, name, ns, lk=None, pre=None):
        """PAN-OS name (F3): names start with a letter or digit; a change is recorded in renames and the ledger."""
        src = str(name)
        want = re.sub(pre, "_", src) if pre else src
        want = want if re.match(r"\s*[A-Za-z0-9]", want) else "x" + want
        n, why = names.fit("paloalto", kind, want, self.taken[ns])
        if n != src:
            self.rn.setdefault(lk[0] if lk else kind, {})[src] = n
            if lk:
                self.add(lk, "changed", f"renamed {src} to {n}: " + (why.split(": ", 1)[1] if why else "forbidden characters"),
                         target=n)
        return n

    def run(self):
        self.interfaces()
        self.vpns()
        self.zones_()
        self.objects()
        self.rules()
        self.nats()
        self.routes()
        if self.rn:
            self.say("info", "names", "Renamed for PAN-OS (length, characters or clashes): " +
                     ", ".join(f"{a} -> {b}" for d in self.rn.values() for a, b in list(d.items())[:30]) + ".")
        self.fill()
        renamed = []
        for sec, body in self.sec.items():               # left out by an option or the delta export: a row each
            for j, (lines, lk) in enumerate(body):
                why = lines and self.omit(sec, lk)
                if why and lk and lk not in self.exists and lk[1] in self.rn.get(lk[0], {}):
                    renamed.append(f"{lk[1]} -> {self.rn[lk[0]][lk[1]]}")
                    continue                             # a new name cannot be on the target yet: written anyway
                if why:
                    body[j] = (None, lk)
                    if lk:
                        self.add(lk, "skipped", why)
        if renamed:
            self.say("warn", "objects", f"Objects or interfaces are unticked, but {len(renamed)} get a new name on PAN-OS, so "
                     f"the target cannot have them yet: they are written anyway ({', '.join(renamed[:20])}).")
        stats = {sec: sum(1 for l, lk in body if l) for sec, body in self.sec.items()}
        stats = {k: v for k, v in stats.items() if v}
        stats["rules_disabled"] = sum(1 for l, _ in self.sec["rules"] if l for x in l if x.endswith(" disabled yes"))
        if not any(l for body in self.sec.values() for l, _ in body):
            self.say("error", "output", "Nothing could be written: map at least one interface.")
        led = []
        for rs in self.rows.values():
            r = max(rs, key=lambda x: SEV.index(x["status"]))
            led.append(dict(r, target=r["target"] or next((x["target"] for x in rs if x["target"]), ""),
                            line=r["line"] if r["line"] is not None else next((x["line"] for x in rs if x["line"] is not None), None)))
        host = re.sub(r"[^\w.-]", "_", self.m.get("hostname") or "") or self.vendor or "source"
        return {"files": self.files(host, stats), "notes": self.notes, "stats": stats, "ledger": led, "renames": self.rn,
                "vpn_keys": list(self.keyed)}

    def omit(self, sec, lk):
        """Why an entry that could be written is left out (options, delta export), or ''."""
        if lk is None and sec not in OMIT["interfaces"]:
            return ""                                    # Ark-made services for NAT have new names: always written
        for opt, secs in OMIT.items():
            if opt in self.skip and sec in secs:
                return f"not selected ({opt} unticked): it must already exist on the target with this name"
        return EXISTS if lk in self.exists else ""

    def fill(self):
        """A row for every source object no step reported on (F1: nothing is dropped silently)."""
        for lst, kind in model.LISTS.items():
            for o in self.m.get(lst) or []:
                lk = (kind, model.key_of(kind, o))
                if lk in self.rows:
                    continue
                if kind == "interface":
                    self.add(lk, "skipped", "tunnel interface of an IPsec tunnel that was not written" if o.get("kind") == "tunnel"
                             else "left out in the port map")
                elif kind == "zone":
                    got = sorted({self.if_zone[x] for x in o["interfaces"] if x in self.if_zone})
                    self.add(lk, "converted" if got == [o["name"]] else "changed" if got else "skipped",
                             f"rules use PAN-OS zone {', '.join(got)} (chosen per interface in the map)" if got else
                             "no member interface is mapped", target=", ".join(got))
                else:
                    self.add(lk, "manual", "not in the output; see the notes", "Create it on the target if needed.")

    # ---- files ----
    def marks(self, lk, seen):
        if lk is None or lk in seen:
            return []
        seen.add(lk)
        out = []
        for r in self.rows.get(lk, []):
            if r["status"] not in ("converted", "skipped"):
                warn = r["status"] in ("changed", "partial") or r["reason"] == "disabled in the source"
                out.append(f"# {'Warning' if warn else 'Error'}: " + _txt(r["reason"], 2000))
        return list(dict.fromkeys(out))

    def files(self, host, stats):
        seen, text, parts = set(), "", []
        for fn, sec in PARTS:
            body = self.sec[sec]
            cmds = [l for lines, _ in body if lines for l in lines]
            block = [x for lines, lk in body for x in self.marks(lk, seen) + [y for l in lines or [] for y in
                                                                              self.lmark.get(l, []) + [l]]]
            if not cmds and not block:
                continue
            text += f"# ---- {fn} ----\n" + "".join(x + "\n" for x in block) + "\n"
            if cmds:
                parts.append((fn, cmds))
        main = f"{host}-to-paloalto.txt"
        if not parts:
            return [{"name": main, "content": "", "kind": "script"}]
        err, warn = len(re.findall(r"^# Error:", text, re.M)), len(re.findall(r"^# Warning:", text, re.M))
        o = self.opts
        val = lambda v: "/".join(map(str, v)) or "none" if isinstance(v, list) else {True: "on", False: "off"}.get(v, v)
        opt = [f"{k}={val(o[k])}" for k in ("skip_sections", "keep_names", "iface_disabled") if k in o]
        src = " ".join(str(x) for x in (self.m.get("hostname"), VENDOR.get(self.vendor, self.vendor), self.m.get("version")) if x)
        head = [f"Ark {fortigate_ir._version()} - PAN-OS set commands (PAN-OS 10.x/11.x, single vsys, virtual router default)",
                f"Source: {src or 'unknown'}"] + ([f"Date: {o['date']}"] if o.get("date") else []) + \
               (["Options: " + ", ".join(opt)] if opt else []) + \
               ["Contents: " + ", ".join(f"{k} {v}" for k, v in stats.items() if v),
                f"{err} errors and {warn} warnings are marked in this file (lines starting with # Error: and # Warning:).",
                "PAN-OS has no comment lines: paste the numbered files (commands only), see README-load-order.txt."]
        readme = [f"Ark {fortigate_ir._version()} - PAN-OS set commands for {host}".replace("Ark  ", "Ark "), "",
                  f"Read {main} first: it holds every command plus Ark's notes (# Error: / # Warning: lines).",
                  "PAN-OS has no comment syntax, so paste the numbered parts, which hold commands only.", "",
                  "1. Operational mode: set cli scripting-mode on   (else the CLI takes only about 20 pasted lines)",
                  "2. configure",
                  "3. Paste the parts in this order, each only after the one before loaded without errors:"] + \
                 [f"     {k}. {n}.txt ({len(c)} commands)" for k, (n, c) in enumerate(parts, 1)] + \
                 ([f"   Before pasting 02-vpn-ipsec.txt replace the RANDOM pre-shared keys of: {', '.join(self.random)}."]
                  if self.random else []) + \
                 ["4. validate full, fix what it reports, then commit.", "",
                  "Written for a single-vsys firewall (no 'vsys' prefix) using virtual router 'default'. With Advanced",
                  "Routing (logical routers) on the target, put the interfaces and static routes into a logical router instead."]
        return [{"name": main, "content": "".join(f"# {_txt(l, 1000)}\n" for l in head) + "\n" + text, "kind": "script"}] + \
            [{"name": f"{n}.txt", "content": "".join(x + "\n" for x in c), "kind": "script"} for n, c in parts] + \
            [{"name": "README-load-order.txt", "content": "\n".join(readme) + "\n", "kind": "script"}]

    # ---- interfaces, zones ----
    def zone_name(self, z):
        z = str(z).strip()
        if z not in self.zname:
            self.zname[z] = self.fit("zone", z, "zone")
        return self.zname[z]

    def interfaces(self):
        out, owner, prof = self.sec["interfaces"], {}, {}
        lag = {x: str(self.ifmap[i["name"]]["port"]).strip() for i in self.m["interfaces"] if i["kind"] == "aggregate"
               and re.fullmatch(r"ae\d+", str((self.ifmap.get(i["name"]) or {}).get("port", "")).strip()) for x in i["members"]}
        for name, row in self.ifmap.items():
            i, port, lk = self.by_if.get(name), str(row["port"]).strip(), ("interface", name)
            if i is None:
                self.say("warn", "interfaces", f"The interface map names {name}, which is not in the source config; ignored.")
                continue
            if name in lag:                              # an aggregate member: written by its aeN (aggregate-group)
                self.add(lk, "converted", f"member of {lag[name]} (aggregate-group)", target=port)
                continue
            if not PORT.fullmatch(port):
                self.say("error", "interfaces", f"{name}: target port {port} is not a PAN-OS layer 3 interface name "
                         "(ethernetN/N, aeN, a .tag subinterface of those, loopback.N, tunnel.N); it and everything on it "
                         "are left out.", lk, "manual", "Fix this row of the interface map.", port)
                out.append((None, lk))
                continue
            src_zone = i.get("zone") or next((z["name"] for z in self.m["zones"] if name in z["interfaces"]), "")
            zone = self.zone_name(row.get("zone") or src_zone or name)
            self.if_port[name], self.if_zone[name] = port, zone
            if port in owner:
                self.say("warn", "interfaces", f"{name} and {owner[port]} both map to {port}: only {owner[port]}'s address "
                         f"is written and rules of both use zone {self.if_zone[owner[port]]}.", lk, "partial", target=port)
                self.if_zone[name] = self.if_zone[owner[port]]
                continue
            owner[port] = name
            lines = self.iface_lines(i, port, lk, prof)
            out.append((lines, lk))
            if lines is None:
                del self.if_port[name], self.if_zone[name]
                continue
            self.zmem.setdefault(zone, []).append(port)
            self.add(lk, "converted", f"mapped to {port}, zone {zone}" if port != name or zone != src_zone else "", target=port)
        out[:0] = [([f"set network profiles interface-management-profile {_q(p)} {a} yes" for a in acc], None)
                   for p, acc in prof.items()]
        if any(l for l, _ in out):
            self.say("warn", "interfaces", "The script changes interfaces " + ", ".join(owner) + ". Paste it from the "
                     "management port or the console, and check that none of these ports is in use on the target.")

    def iface_lines(self, i, port, lk, prof):
        g = re.fullmatch(r"(ethernet\d+/\d+|ae\d+)\.(\d+)", port)
        typ = lambda p: "aggregate-ethernet" if p.startswith("ae") else "ethernet"
        kind, lines, part = i["kind"], [], []
        if port.startswith(("loopback.", "tunnel.")):
            pre = f"set network interface {port.split('.')[0]} units {port}"
        elif g:
            pre = f"set network interface {typ(g.group(1))} {g.group(1)} layer3 units {port}"
            tag = i["vlan"] if kind == "vlan" and i.get("vlan") else int(g.group(2))
            if not 1 <= int(tag) <= 4094:
                self.say("error", "interfaces", f"{i['name']}: VLAN tag {tag} is not 1-4094; not written.", lk, "manual",
                         "Create it on the target by hand.", port)
                return None
            if kind == "vlan" and i.get("vlan") and int(i["vlan"]) != int(g.group(2)):
                part.append(f"VLAN tag {i['vlan']} kept on {port}")
            lines.append(f"{pre} tag {tag}")
        else:
            pre = f"set network interface {typ(port)} {port} layer3"
            if kind == "vlan":
                part.append(f"VLAN (tag {i.get('vlan')}) written onto the untagged port {port}")
            if kind in ("aggregate", "switch") and not port.startswith("ae"):
                part.append(f"{kind} written onto the single port {port}; its members are not recreated")
        if kind == "aggregate" and port.startswith("ae") and not g:
            mem = [str(self.ifmap[x]["port"]).strip() for x in i["members"] if x in self.ifmap]
            lines += [f"set network interface ethernet {p} aggregate-group {port}" for p in mem
                      if re.fullmatch(r"ethernet\d+/\d+", p)]
        if kind in ("loopback", "tunnel", "other") and not port.startswith(("loopback.", "tunnel.")):
            part.append(f"{kind} interface on the source, written as {port}")
        if i["mode"] == "dhcp" and not port.startswith(("loopback.", "tunnel.")):
            lines.append(f"{pre} dhcp-client enable yes")
        elif i["mode"] == "pppoe":
            part.append("PPPoE not carried (the account is not in backups): set it up by hand")
        elif i["ip"]:
            try:
                n = ipaddress.IPv4Interface(i["ip"])
                lines.append(f"{pre} ip {n.ip}/32" if port.startswith("loopback.") else f"{pre} ip {n.with_prefixlen}")
                self.port_ip[port] = n
            except ValueError:
                part.append(f"address {i['ip']} is not IPv4: written without it")
        acc = [a for a in dict.fromkeys(x.lower() for x in i["access"]) if a in ACCESS]
        if "telnet" in acc and self.vendor != "paloalto":
            acc.remove("telnet")
            part.append("telnet management access (cleartext) not enabled")
        drop = [a for a in i["access"] if a.lower() not in ACCESS]
        if drop:
            part.append(f"management access {', '.join(drop)} has no PAN-OS equivalent")
        if acc:
            pn = next((p for p, a in prof.items() if a == acc), None) or self.fit("profile", "ark-" + "-".join(acc), "prof")
            prof[pn] = acc
            lines.append(f"{pre} interface-management-profile {_q(pn)}")
        desc = i.get("description") or (f"was {i['name']}" if i["name"] != port else "")
        if desc:
            cpre = pre if g or port.startswith(("loopback.", "tunnel.")) else f"set network interface {typ(port)} {port}"
            lines.append(f"{cpre} comment {_q(_txt(desc, 1023))}")
        down = (self.opts.get("iface_disabled") or not i.get("enabled", True)) and re.fullmatch(r"ethernet\d+/\d+", port)
        if down:
            lines.append(f"set network interface ethernet {port} link-state down")
            if i.get("enabled", True):
                self.add(lk, "changed", f"{port} is written with link-state down: option 'import interfaces switched off'.",
                         "Set link-state auto at cutover.", port)
        if not any(l.startswith(pre) for l in lines):    # an empty layer 3 port (a zone member without an address):
            lines.insert(0, f"{pre} mtu 1500")           # a leaf makes the container (1500 = the default); no bare line
        if part:
            self.say("warn", "interfaces", f"{i['name']} ({port}): " + "; ".join(part) + ".", lk, "partial",
                     "Check it on the target.", port)
        return lines

    def zones_(self):
        for z, ports in self.zmem.items():
            self.sec["zones"].append(([f"set zone {_q(z)} network layer3 {_lst(ports)}"], None))
        if self.zmem and not any(z.get("intrazone") == "allow" for z in self.m["zones"]):
            self.say("info", "zones", "PAN-OS allows traffic within one zone by default (rule intrazone-default); the "
                     "source did not. Add a deny rule per zone, or override intrazone-default, if that matters.")
        merged = [f"{z} ({', '.join(x for x, y in self.if_zone.items() if y == z)})" for z in self.zmem
                  if sum(1 for y in self.if_zone.values() if y == z) > 1]
        if merged:
            self.say("warn", "zones", "These PAN-OS zones hold interfaces that were separate on the source: " + "; ".join(merged)
                     + ". Rules match per zone, so a rule written for one of them now also matches the others.")

    def members(self, x):
        return list(self.zones[x]["interfaces"]) if x in self.zones and x not in self.by_if else [x]

    def zones_for(self, ifs):
        """-> (PAN-OS zones, or None for any; unmapped source interfaces)."""
        if not ifs or ANY in ifs:
            return None, []
        zs, miss = [], []
        for x in ifs:
            for i in self.members(x) or [x]:
                (zs.append(self.if_zone[i]) if i in self.if_zone else miss.append(i))
        return list(dict.fromkeys(zs)), miss

    def ports_for(self, x):
        return [] if x in (ANY, "") else list(dict.fromkeys(self.if_port[i] for i in self.members(x) if i in self.if_port))

    def value(self, x):
        a = self.A.get(x)
        return (a["type"], a.get("value", "")) if a else model.classify(x)

    def zone_by_ip(self, x):
        """Zone of the written interface whose subnet holds address x, or None."""
        t, v = self.value(x)
        try:
            ip = ipaddress.IPv4Address(str(v).split("-")[0].split("/")[0])
        except ValueError:
            return None
        for i, p in self.if_port.items():
            n = self.port_ip.get(p)
            if n and ip in n.network:
                return self.if_zone.get(i)
        return None

    # ---- objects ----
    def objects(self):
        for a in self.m["addresses"]:
            self.aref(a["name"])
        for g in self.m["addr_groups"]:
            self.aref(g["name"])
        for s in self.m["services"] + self.m["svc_groups"]:
            self.sref(s["name"])

    def aref(self, x):
        """Target names for a model address/group (or a literal in a rule), or None if it cannot be written."""
        if x == ANY:
            return ["any"]
        if x in self.aname:
            return self.aname[x]
        self.aname[x] = None                             # cycle guard
        a = self.A.get(x)
        if a is None:                                    # PAN-OS takes IPs, subnets and ranges in rules as they are
            t, v = model.classify(x)
            self.aname[x] = [v] if t in ("host", "subnet", "range") and fortigate_ir._span(v) else None
            return self.aname[x]
        lk, t, v = ("addr_group" if a["type"] == "group" else "address", x), a["type"], a.get("value", "")
        r = None
        if t == "any":
            r = ["any"]
            self.add(lk, "converted", target="any")
        elif t == "geo" and re.fullmatch(r"[A-Za-z]{2}", v):
            r = [v.upper()]
            self.add(lk, "changed", f"rules use the PAN-OS region {v.upper()} (country code) instead of an object", target=v.upper())
        elif t == "group":
            mem, geo, drop = [], [], []
            for y in self.agroups[x]["members"]:
                tr, ty = self.aref(y), (self.A.get(y) or {}).get("type")
                if not tr or ty not in ("host", "subnet", "range", "fqdn", "group", "any", "geo"):
                    drop.append(y)
                    continue
                g = self.geo.get(y, tr if ty == "geo" else [])   # region codes go into the rules, not into a group
                geo += g
                mem += tr[:len(tr) - len(g)]
            geo = list(dict.fromkeys(geo))
            if "any" in mem:
                r = ["any"]
                self.add(lk, "changed", "it holds all addresses: rules use any instead", target="any")
            elif mem or geo:
                r = []
                if mem:
                    n = self.fit("addr_group", x, "a", lk)
                    c = _txt(self.agroups[x].get("comment"), 1023)
                    self.sec["addr_group"].append(([f"set address-group {_q(n)} static {_lst(mem)}"] +
                                                   ([f"set address-group {_q(n)} description {_q(c)}"] if c else []), lk))
                    r = [n]
                self.geo[x] = geo
                r += geo
                self.add(lk, "changed" if geo else "converted", f"rules that use it name the regions {', '.join(geo)} "
                         "directly (a PAN-OS address group holds address objects only)" if geo else "", target=", ".join(r))
                if drop:
                    self.tainted.add(x)
                    self.say("warn", "address", f"Address group {x}: members {', '.join(drop)} could not be written and were "
                             "left out (a PAN-OS address group holds address objects only).", lk, "partial",
                             "Create the missing members on the target and add them to the group.")
            else:
                self.say("warn", "address", f"Address group {x} not written: none of its members can be written on PAN-OS.",
                         lk, "unsupported", "Create it on the target by hand.")
                self.sec["addr_group"].append((None, lk))
        else:
            kv = {"host": ("ip-netmask", f"{v}/32"), "subnet": ("ip-netmask", v), "range": ("ip-range", v)}.get(t)
            if kv and not fortigate_ir._span(v):
                kv = None
            if t == "fqdn" and re.fullmatch(r"[A-Za-z0-9][\w.-]*", v or ""):
                kv = ("fqdn", v)
            if kv:
                n = self.fit("address", x, "a", lk)
                c = _txt(a.get("comment"), 1023)
                self.sec["address"].append(([f"set address {_q(n)} {kv[0]} {_q(kv[1])}"] +
                                            ([f"set address {_q(n)} description {_q(c)}"] if c else []), lk))
                r = [n]
                self.add(lk, "converted", target=n)
            else:
                self.say("warn", "address", f"Address {x} ({t} '{v}') cannot be written on PAN-OS.", lk, "unsupported",
                         "Create it on the target by hand, or change the rules that use it.")
                self.sec["address"].append((None, lk))
        self.aname[x] = r
        return r

    def sref(self, x):
        """Model service/group -> {"svc": [PAN-OS service names], "apps": [applications]}, or None.
        PAN-OS service objects are TCP/UDP/SCTP only; ICMP and IP protocols are matched by App-ID."""
        if x == ANY:
            return {"svc": ["any"], "apps": []}
        if x in self.sname:
            return self.sname[x]
        self.sname[x] = None
        s = self.S.get(x)
        if s is None:
            return None
        lk, p, r = ("svc_group" if s["proto"] == "group" else "service", x), s["proto"], None
        if p == "group":
            mem = self.sgroups[x]["members"]
            parts = [self.sref(y) for y in mem]
            drop = [y for y, q in zip(mem, parts) if q is None]
            if any(q and q["svc"] == ["any"] for q in parts):
                r = {"svc": ["any"], "apps": []}
                self.add(lk, "changed", "it holds all services: rules use any instead", target="any")
            else:
                svcs = list(dict.fromkeys(n for q in parts if q for n in q["svc"]))
                apps = list(dict.fromkeys(n for q in parts if q for n in q["apps"]))
                if svcs:
                    n = self.fit("svc_group", x, "s", lk)
                    self.sec["svc_group"].append(([f"set service-group {_q(n)} members {_lst(svcs)}"], lk))
                    r = {"svc": [n], "apps": apps}
                    self.add(lk, "changed" if apps else "converted", f"its ICMP/IP-protocol members are matched by "
                             f"application ({', '.join(apps)}) on the rules that use it" if apps else "", target=n)
                elif apps:
                    r = {"svc": [], "apps": apps}
                    self.add(lk, "changed", f"written as application(s) {', '.join(apps)} on the rules that use it (PAN-OS "
                             "matches ICMP and IP protocols by App-ID)", target=", ".join(apps))
                if drop:
                    self.tainted.add(x)
                    self.say("warn", "service", f"Service group {x}: members {', '.join(drop)} could not be written and were "
                             "left out.", lk, "partial", "Create the missing members on the target and add them to the group.")
                if r is None:
                    self.say("warn", "service", f"Service group {x} not written: none of its members can be written on PAN-OS.",
                             lk, "unsupported", "Create it on the target by hand.")
                    self.sec["svc_group"].append((None, lk))
        elif p == "any":
            r = {"svc": ["any"], "apps": []}
            self.add(lk, "converted", target="any")
        elif PREDEF_SVC.get(x) == (p, s["dst"]) and not s["src"]:
            r = {"svc": [x], "apps": []}
            self.add(lk, "converted", "the PAN-OS predefined service", target=x)
        elif p in ("tcp", "udp", "sctp", "tcp-udp"):
            ok = lambda q: isinstance(q, (list, tuple)) and len(q) == 2 and 0 <= q[0] <= q[1] <= 65535
            if all(ok(q) for q in s["dst"] + s["src"]):
                dst = ",".join(_rng(*q) for q in s["dst"]) or "1-65535"
                src = ",".join(_rng(*q) for q in s["src"])
                n = self.fit("service", x, "s", lk)
                c = _txt(s.get("comment"), 1023)
                if p == "tcp-udp":
                    sub = [self.fit("service", f"{n}-{pp}", "s") for pp in ("tcp", "udp")]
                    lines = [l for sn, pp in zip(sub, ("tcp", "udp")) for l in self.svc_lines(sn, pp, dst, src, c)]
                    lines.append(f"set service-group {_q(n)} members {_lst(sub)}")
                    self.add(lk, "changed", f"written as service group {n} of {sub[0]} and {sub[1]} (a PAN-OS service has "
                             "one protocol)", target=n)
                else:
                    lines = self.svc_lines(n, p, dst, src, c)
                    self.add(lk, "converted", target=n)
                self.sec["service"].append((lines, lk))
                r = {"svc": [n], "apps": []}
        elif p in ("icmp", "icmp6") or p == "ip" and s.get("ipproto") in IP_APPS:
            t = s.get("icmp_type")
            # App-ID: 'ping' is echo request/reply, 'icmp' the other ICMP types, so all of ICMP needs both
            apps = ["ipv6-icmp"] if p == "icmp6" else [IP_APPS[s["ipproto"]]] if p == "ip" else ["ping"] if t in (0, 8) \
                else ["ping", "icmp"] if t is None else ["icmp"]
            r = {"svc": [], "apps": apps}
            wider = p == "icmp" and (t not in (None, 8) or s.get("icmp_code") is not None)
            self.add(lk, "changed", f"PAN-OS matches it by application {', '.join(apps)} (no service object)" +
                     ("; that matches more ICMP types/codes" if wider else ""), target=", ".join(apps))
        if r is None and p != "group":
            self.say("warn", "service", f"Service {x} ({p}) cannot be written on PAN-OS.", lk, "unsupported",
                     "Create it on the target by hand, or change the rules that use it.")
            self.sec["service"].append((None, lk))
        self.sname[x] = r
        return r

    @staticmethod
    def svc_lines(n, p, dst, src, c):
        b = f"set service {_q(n)} protocol {p}"
        return [f"{b} port {dst}"] + ([f"{b} source-port {src}"] if src else []) + \
            ([f"set service {_q(n)} description {_q(c)}"] if c else [])

    # ---- rules ----
    def refs(self, lst, f):
        """-> (target names, names that cannot be written)."""
        got, miss = [], []
        for x in lst or [ANY]:
            t = f(x)
            (got.extend(t) if t else miss.append(x))
        return (["any"] if "any" in got else list(dict.fromkeys(got))), miss

    def rules(self):
        prof, guessed = [], []
        for r in self.m["rules"]:
            lk = ("rule", str(r.get("id")))
            try:
                lines = self.rule(r, lk, prof, guessed)
            except Exception as e:                       # one odd rule must not stop the whole script
                lines = None
                self.say("error", "rule", f"Rule {r.get('id')} not written: it could not be converted ({type(e).__name__}).",
                         lk, "unsupported", "Create it on the target by hand.")
            self.sec["rules"].append((lines, lk))
        if prof:
            self.say("warn", "rule", f"Security profiles (antivirus, web filter, IPS, app control...) are not carried over: "
                     f"rules {', '.join(prof[:20])}{' ...' if len(prof) > 20 else ''} had them. Add profiles on the target.")
        if guessed:
            self.say("info", "rule", f"Rules {', '.join(guessed[:20])}: an interface was guessed from routes; check them.")
        if self.m["rules"] and self.vendor != "paloalto":
            self.say("info", "rule", "Rules are written with application any and port-based services (no App-ID); "
                     "narrow them with applications on the target when you can.")

    def rule(self, r, lk, prof, guessed):
        tag = f"Rule {r['id']}" + (f" ({r['name']})" if r["name"] else "")
        lose = " It was a deny rule: traffic it blocked may now be allowed by a later rule." if r["action"] != "accept" else ""
        off, part, chg = [], [], []
        zs, ms = self.zones_for(r["src_if"])
        zd, md = self.zones_for(r["dst_if"])
        for side, z, miss in (("source", zs, ms), ("destination", zd, md)):
            if z == []:
                off.append(f"none of its {side} interfaces ({', '.join(miss)}) is mapped (zone written as any)")
            elif miss:
                part.append(f"unmapped {side} interfaces {', '.join(miss)} left out")
        src, m1 = self.refs(r["src"], self.aref)
        dst, m2 = self.refs(r["dst"], self.aref)
        if self.vendor == "asa" and dst != ["any"]:      # ASA rules name the real address; PAN-OS matches the public one
            leaves = {y for x in r["dst"] if x != ANY for y in model.flatten(x, self.agroups)}
            pub = [p for n in self.m["nat"] if n["kind"] in ("dnat", "static") and n["trans_dst"] in leaves
                   and n["orig_dst"] not in ("interface", ANY) for p in self.aref(n["orig_dst"]) or []]
            pub = [p for p in dict.fromkeys(pub) if p not in dst]
            if pub:
                dst += pub
                chg.append(f"NAT public addresses {', '.join(pub)} added as destinations (PAN-OS rules match the pre-NAT address)")
        svc, apps, m3 = [], [], []
        for x in r["services"] or [ANY]:
            q = self.sref(x)
            if q is None:
                m3.append(x)
                continue
            svc += q["svc"]
            apps += q["apps"]
        svc = ["any"] if "any" in svc else list(dict.fromkeys(svc))
        apps = [] if svc == ["any"] else list(dict.fromkeys(apps))
        bad = [x for x in r["src"] + r["dst"] + r["services"] if x in self.tainted]
        if bad:
            off.append("groups written without some members: " + ", ".join(dict.fromkeys(bad)))
        if m1 or m2 or m3:
            off.append("objects not written: " + ", ".join(m1 + m2 + m3))
            for what, got, mm in (("source", src, m1), ("destination", dst, m2), ("service", svc + apps, m3)):
                if mm and not got:
                    off.append(f"no {what} left (written as any)")
            src, dst = src or ["any"], dst or ["any"]
            if not svc and not apps:
                svc = ["any"]
        for key, val in (("src_negate", src), ("dst_negate", dst)):
            if r.get(key) and val == ["any"]:
                off.append("a negated any matches nothing")
        if r.get("schedule") and str(r["schedule"]).lower() not in ("always", "none", ""):
            off.append(f"schedule {r['schedule']} not recreated")
        if r.get("users") and self.vendor != "paloalto":
            off.append(f"users/groups {', '.join(r['users'])} not migrated")
        pr = {k: v for k, v in r["profiles"].items() if not (k == "app" and r.get("applications"))}
        if pr:
            prof.append(str(r["id"]))
            part.append("security profiles not carried: " + ", ".join(map(str, pr.values())))
        if r.get("guessed"):
            guessed.append(str(r["id"]))
            chg.append("an interface was derived from routes; check it")
        dw, pm = r.get("disabled_why") or "", (r.get("panos_match") or {}) if self.vendor == "paloalto" else {}
        src_on = bool(r["enabled"] or dw)
        pw = r.get("panos_why") or ""
        if pm and pw and dw.endswith(pw):                # PAN-OS to PAN-OS: these criteria are written back below
            dw = dw[:-len(pw)].rstrip("; ")
        if pm:
            for key, val in (("source", src), ("destination", dst)):
                if pm.get(key):
                    val[:] = [x for x in val if x != "any"] + pm[key]
            if {"category", "source-hip", "destination-hip"} & set(pm):
                chg.append("URL categories / HIP profiles written as on the source: custom ones must exist on the target")
        if dw:
            off.insert(0, dw)
        on = src_on and not off
        nm = self.rule_name(r, lk)
        if r.get("applications"):                        # PAN-OS source: App-ID as it was
            body = [(nm, r["applications"], ["application-default"] if r.get("app_default") else svc)]
            if self.vendor == "paloalto":
                chg.append("applications written as on the source: custom applications, groups and filters must exist")
        elif apps and svc:                               # ports and ICMP/IP protocols cannot share one rule: split it
            an = self.fit("rule", f"{nm[:58]}-app", "rule", pre=r"[.]")
            body = [(nm, ["any"], svc), (an, apps, ["any"])]
            chg.append(f"split in two: ICMP/IP-protocol services written as application(s) {', '.join(apps)} in rule {an}")
        elif apps:
            body = [(nm, apps, ["any"])]
            chg.append(f"services written as application(s) {', '.join(apps)}")
        else:
            body = [(nm, ["any"], svc)]
        act = {"accept": "allow", "reject": "reset-both"}.get(r["action"], "deny")
        users = r["users"] if r.get("users") and self.vendor == "paloalto" else ["any"]
        lines = []
        for n, ap, sv in body:
            b = f"set rulebase security rules {_q(n)}"
            lines += [f"{b} from {_lst(zs or ['any'])}", f"{b} to {_lst(zd or ['any'])}", f"{b} source {_lst(src)}",
                      f"{b} destination {_lst(dst)}", f"{b} source-user {_lst(users)}", f"{b} application {_lst(ap)}",
                      f"{b} service {_lst(sv)}", f"{b} action {act}"]
            lines += [f"{b} negate-source yes"] if r.get("src_negate") else []
            lines += [f"{b} negate-destination yes"] if r.get("dst_negate") else []
            lines += [f"{b} {k} {_lst(pm[k])}" for k in ("category", "source-hip", "destination-hip") if pm.get(k)]
            lines += [f"{b} rule-type {pm['rule-type']}"] if pm.get("rule-type") else []
            lines += [f"{b} log-end {'yes' if r['log'] else 'no'}"] + ([] if on else [f"{b} disabled yes"])
            lines.append(f"{b} description {_q(self.desc(r, off, src_on))}")
        self.done[str(r["id"])] = {"name": nm, "on": on, "zs": zs, "src": src, "dst": dst, "svc": svc}
        if off and src_on:
            self.say("error" if lose else "warn", "rule", f"{tag} written DISABLED: " + "; ".join(off) + "." + lose)
        if part:
            self.say("info", "rule", f"{tag}: " + "; ".join(part) + ".")
        st = "disabled" if off or not src_on else "partial" if part else "changed" if chg else "converted"
        reason = "disabled in the source" if not src_on else "; ".join(off + part + chg)
        self.add(lk, st, reason, ("Fix it, then enable it." if off else "Check it on the target.") if off or part else "",
                 ", ".join(n for n, _, _ in body), r.get("line"))
        return lines

    def rule_name(self, r, lk):
        """'<name>_<id>' (F5: PAN-OS rule names take letters, digits, space, - and _ only, so not '#'); keep_names keeps
        the source name. Truncation keeps the id."""
        lim, base, rid = names.limit("paloalto", "rule"), r["name"] or "", str(r["id"])
        keep = self.opts.get("keep_names") or base.endswith(f"_{rid}")
        want = (base or f"rule {rid}") if keep else (base or "rule")[:max(1, lim - len(rid) - 1)] + f"_{rid}"
        return self.fit("rule", want, "rule", lk, pre=r"[.]")

    def desc(self, r, off, src_on):
        """'[Ark: <why> | ]Ark from <host> <vendor> rule <id>[: <source comment>]' in 1023 characters; the source comment
        is cut first, then the reason, never the reference (F5)."""
        head = _txt(f"Ark from {self.who} rule {r['id']}" + (f" line {r['line']}" if r.get("line") and str(r["line"]) != str(r["id"])
                                                              else ""), 1023)
        why = _txt(("Ark: written disabled: " if src_on else "Ark: disabled in the source; before enabling: ") + "; ".join(off),
                   max(0, 1020 - len(head))) if off else ""
        text = f"{why} | {head}" if why else head
        orig = _txt(r.get("comment"), max(0, 1021 - len(text)))
        return f"{text}: {orig}" if orig else text

    # ---- NAT ----
    def nat_svc(self, proto, port):
        """Service names for a NAT's protocol/port (['any'] when none); Ark makes one service per protocol and port."""
        if not proto and not port:
            return ["any"]
        if proto not in ("tcp", "udp", "tcp-udp") or not re.fullmatch(r"\d+(-\d+)?", port or "1-65535"):
            return None
        out = []
        for p in (("tcp", "udp") if proto == "tcp-udp" else (proto,)):
            if (p, port) not in self.natsvc:
                n = self.fit("service", f"{p}-{port or 'all'}", "s")
                self.natsvc[(p, port)] = n
                self.sec["service"].append((self.svc_lines(n, p, port or "1-65535", "", "Ark: made for a NAT rule"), None))
            out.append(self.natsvc[(p, port)])
        return out

    def nat_rule(self, name, frm, to, toi, src, dst, svc, trans, en, desc):
        b = f"set rulebase nat rules {_q(name)}"
        return [f"{b} from {_lst(frm or ['any'])}", f"{b} to {_q(to)}"] + ([f"{b} to-interface {toi}"] if toi else []) + \
            [f"{b} source {_lst(src)}", f"{b} destination {_lst(dst)}", f"{b} service {_q(svc)}"] + \
            [f"{b} {t}" for t in trans] + ([] if en else [f"{b} disabled yes"]) + [f"{b} description {_q(_txt(desc, 1023))}"]

    def nats(self):
        for n in self.m["nat"]:
            lk = ("nat", n["name"])
            try:
                lines = self.nat(n, lk)
            except Exception as e:
                lines = None
                self.say("error", "nat", f"NAT {n['name']} not written: it could not be converted ({type(e).__name__}).",
                         lk, "unsupported", "Create it on the target by hand.")
            self.sec["nat"].append((lines, lk))
        for r in self.m["rules"]:
            if r.get("nat") and str(r["id"]) in self.done:
                self.sec["nat"].append((self.rule_nat(r), ("rule", str(r["id"]))))
        if any(l for l, _ in self.sec["nat"]):
            self.say("info", "nat", "NAT rules are added at the bottom of the PAN-OS NAT rulebase in this order: the source's "
                     "NAT entries, then the source NAT of single rules. Move them above any broad NAT rule already there.")

    def nat(self, n, lk):
        tag, kind, en = f"NAT {n['name']}", n["kind"], n.get("enabled", True)

        def manual(why):
            self.say("warn", "nat", f"{tag} not written: {why}.", lk, "manual", "Create it on the target by hand.")
        frm, miss = self.zones_for([n["in_if"]])
        if frm == [] or miss and kind != "static":
            return manual(f"its interface {n['in_if']} is not mapped")
        src = self.aref(n["orig_src"])
        if n["orig_dst"] == "interface":                 # ASA port forward on the interface address
            ip = next((self.port_ip[p] for p in self.ports_for(n["in_if"]) if p in self.port_ip), None)
            dst = [str(ip.ip)] if ip else None
        else:
            dst = self.aref(n["orig_dst"])
        svc = self.nat_svc(str(n.get("proto") or "").lower(), str(n.get("orig_port") or ""))
        if not src or not dst or not svc:
            return manual("its addresses or protocol/port cannot be written (" + ", ".join(
                x for x, y in ((n["orig_src"], src), (n["orig_dst"], dst), (f"{n['proto']} {n['orig_port']}", svc)) if not y) + ")")
        desc = f"Ark from {self.who} NAT {n['name']}" + (f": {n['comment']}" if n.get("comment") else "")
        rules = []                                       # (name, from, to, to-interface, source, destination, service, translation)
        if kind in ("dnat", "static"):
            pub_zone = frm[0] if frm and len(frm) == 1 else self.zone_by_ip(n["orig_dst"])
            rz = self.zone_by_ip(n["trans_dst"]) if kind == "static" else None
            sfrom = [rz] if rz else ["any"]              # static: the real (inside) side
            pz = n.get("panos_zones") if self.vendor == "paloalto" else None
            if pz and pz[1] != ANY:                      # PAN-OS to PAN-OS: the rule's own from/to, not a guess
                (fz, mf), (tz, mt) = self.zones_for([pz[0]]), self.zones_for([pz[1]])
                if fz == [] or mf or mt or len(tz or []) != 1:
                    return manual(f"its zones {pz[0]} -> {pz[1]} are not both mapped to one PAN-OS zone each")
                pub_zone, frm, sfrom = tz[0], fz, fz or ["any"]
            real = self.aref(n["trans_dst"])
            if not pub_zone:
                return manual("the zone of its public address cannot be found (map its interface)")
            if not real or len(real) != 1:
                return manual(f"its real address {n['trans_dst']} cannot be written as one address")
            if kind == "static":
                if len(dst) != 1:
                    return manual(f"its public address {n['orig_dst']} cannot be written as one address")
                rules.append((n["name"], sfrom, pub_zone, "", real, ["any"], "any",
                              [f"source-translation static-ip translated-address {_q(dst[0])}",
                               "source-translation static-ip bi-directional yes"]))
            else:
                op, tp = str(n.get("orig_port") or ""), str(n.get("trans_port") or "")
                trans = [f"destination-translation translated-address {_q(real[0])}"]
                if tp and tp != op:
                    if not re.fullmatch(r"\d+", tp) or op and not re.fullmatch(r"\d+", op):
                        return manual(f"port {op} -> {tp}: PAN-OS translates one port (or all ports) to one port only")
                    trans.append(f"destination-translation translated-port {tp}")
                    if self.vendor != "paloalto":        # PAN-OS to PAN-OS: rule and NAT are carried as they were
                        self.say("warn", "nat", f"{tag}: {'port ' + op if op else 'every port'} is forwarded to port {tp}. "
                                 "The security rule that allows it may need the original or the translated port; "
                                 "confirm in the traffic log.", lk, "partial")
                ts = n.get("trans_src") or ""
                if ts and ts != "interface":
                    pool = self.aref(ts)
                    if not pool:
                        return manual(f"its source translation {ts} cannot be written")
                    trans.append(f"source-translation dynamic-ip-and-port translated-address {_lst(pool)}")
                elif ts == "interface":
                    eg = self.ports_for(n["out_if"])
                    if len(eg) == 1:
                        trans.append(f"source-translation dynamic-ip-and-port interface-address interface {eg[0]}")
                    else:
                        self.say("warn", "nat", f"{tag}: its source translation to the egress interface address is not "
                                 "written (the egress interface is not mapped to one port); add it on the target.", lk, "partial")
                rules += [(n["name"] if len(svc) == 1 else f"{n['name']}-{s}", frm or ["any"], pub_zone, "", src, dst, s, trans)
                          for s in svc]
        else:                                            # snat / identity: one rule per egress zone (interface NAT: per port)
            ts = n.get("trans_src") or ""
            if kind == "snat" and ts in ("interface", ""):
                outs = [(self.if_port[x], self.if_zone[x]) for x in self.members(n["out_if"]) if x in self.if_port] \
                    if n["out_if"] not in (ANY, "") else []
                if not outs:
                    return manual("its egress interface is not mapped (interface NAT needs one)")
                tr = lambda p: [f"source-translation dynamic-ip-and-port interface-address interface {p}"]
            else:
                outs = [(None, z) for z in (self.zones_for([n["out_if"]])[0] or [self.zone_by_ip(n["orig_dst"])]) if z]
                if not outs:
                    return manual("its egress zone cannot be found (map its interface)")
                pool = self.aref(ts) if ts else []
                if kind == "snat" and not pool:
                    return manual(f"its translated address {ts} cannot be written")
                typ = "dynamic-ip" if (self.A.get(ts) or {}).get("pool") == "one-to-one" else "dynamic-ip-and-port"
                tr = lambda p: [f"source-translation {typ} translated-address {_lst(pool)}"] if pool else []
            combos = [(p, z, s) for p, z in outs for s in svc]
            rules += [(n["name"] if len(combos) == 1 else f"{n['name']}-{k}", frm or ["any"], z, p or "", src, dst, s, tr(p))
                      for k, (p, z, s) in enumerate(combos, 1)]
        out, made = [], []
        for nm, f, to, toi, s, d, sv, t in rules:
            nn = self.fit("nat", nm, "nat", lk if len(rules) == 1 else None)
            made.append(nn)
            out += self.nat_rule(nn, f, to, toi, s, d, sv, t, en, desc)
        self.add(lk, "converted" if en else "disabled", "" if en else "disabled in the source", target=", ".join(made))
        if kind in ("dnat", "static") and self.vendor != "paloalto" and n["orig_dst"] not in ("interface", ANY) \
                and not self.reached(n["orig_dst"], n["trans_dst"]):
            self.say("warn", "nat", f"{tag}: no written security rule allows traffic to its public address {n['orig_dst']}; "
                     "PAN-OS rules match the pre-NAT (public) address, so the forward passes nothing until one does.", lk,
                     "partial", "Add a security rule with the public address as destination.")
        if len(made) > 1:
            self.add(lk, "changed", f"written as {len(made)} NAT rules ({', '.join(made)}): one per egress zone, port or "
                     "protocol", target=", ".join(made))
        return out

    def reached(self, pub, real):
        """True when a written allow rule towards the real server's zone matches public address `pub` (any, the object,
        or a group or subnet holding it)."""
        a, rz = self.A.get(pub) or {}, self.zone_by_ip(real)
        for r in self.m["rules"]:
            d, zd = self.done.get(str(r["id"])), self.zones_for(r["dst_if"])[0]
            if not d or r["action"] != "accept" or rz and zd is not None and rz not in zd:
                continue
            leaves = {y for x in r["dst"] if x != ANY for y in model.flatten(x, self.agroups)}
            if "any" in d["dst"] or set(self.aref(pub) or []) & set(d["dst"]) or pub in leaves or a.get("type") == "host" \
                    and any(model.addr_contains(self.A[y], a["value"]) for y in leaves if y in self.A):
                return True
        return False

    def rule_nat(self, r):
        """FortiGate-style policy NAT (rule nat=True): PAN-OS keeps NAT in its own rulebase, so the rule gets a NAT rule
        with its own match, one per egress port (interface NAT) or zone (pool)."""
        d, lk, tag = self.done[str(r["id"])], ("rule", str(r["id"])), f"Rule {r['id']}"
        why = "a NAT rule cannot negate addresses" if r.get("src_negate") or r.get("dst_negate") else ""
        pool = self.aref(r["pool"]) if r.get("pool") and not why else None
        if r.get("pool") and not pool and not why:
            why = f"its source NAT pool {r['pool']} cannot be written"
        if pool:
            outs = [(None, z) for z in (self.zones_for(r["dst_if"])[0] or [])]
            tr = lambda p: [f"source-translation dynamic-ip-and-port translated-address {_lst(pool)}"]
        else:
            outs = [(self.if_port[x], self.if_zone[x]) for y in r["dst_if"] if y != ANY for x in self.members(y)
                    if x in self.if_port]
            tr = lambda p: [f"source-translation dynamic-ip-and-port interface-address interface {p}"]
        if why or not outs:
            self.say("warn", "nat", f"{tag}: its source NAT is not written: {why or 'no mapped egress interface/zone'}.", lk,
                     "partial", "Add the NAT rule on the target by hand.")
            return None
        svc = d["svc"][0] if len(d["svc"]) == 1 else "any"
        if len(d["svc"]) > 1:
            self.add(lk, "partial", "its NAT rule matches all services (a PAN-OS NAT rule takes one service)")
        out, made = [], []
        for k, (p, z) in enumerate(outs, 1):
            nn = self.fit("nat", f"{d['name'][:55]}-nat" + (f"{k}" if len(outs) > 1 else ""), "nat")
            made.append(nn)
            out += self.nat_rule(nn, d["zs"], z, p or "", d["src"], d["dst"], svc, tr(p), d["on"],
                                 f"Ark: source NAT of {self.who} rule {r['id']}")
        self.add(lk, "changed", f"its source NAT is written as NAT rule(s) {', '.join(made)}")
        return out

    # ---- routes ----
    def routes(self):
        out = self.sec["routing"]
        vr = sorted({p for l, lk in self.sec["interfaces"] if l and lk for p in [self.if_port.get(lk[1])] if p}
                    | {p for l, _ in self.sec["vpn"] if l for x in l for p in re.findall(r"tunnel-interface (\S+)", x)})
        if vr and "interfaces" not in self.skip:
            out.append(([f"set network virtual-router default interface {_lst(vr)}"], None))
        for k, r in enumerate(self.m["routes"] + self.extra_routes, 1):
            tag = f"Route {r['dst']}" + (f" via {r['gateway']}" if r.get("gateway") else "")
            lk = None if r.get("added") else ("route", model.key_of("route", r))
            try:
                dst = ipaddress.IPv4Network(r["dst"], strict=False)
                gw = ipaddress.IPv4Address(r["gateway"]) if r.get("gateway") else None
            except ValueError:
                self.say("warn", "route", f"{tag} not written: it is not a plain IPv4 route.", lk, "unsupported",
                         "Add it on the target by hand.")
                out.append((None, lk))
                continue
            ports = self.ports_for(r["interface"]) if r.get("interface") else []
            why = "it is disabled in the source and PAN-OS static routes cannot be switched off" if not r.get("enabled", True) \
                else f"its interface {r['interface']} is not mapped to one port" if r.get("interface") and len(ports) != 1 \
                else "it has no gateway or interface" if not gw and not ports else ""
            if why:
                self.say("warn", "route", f"{tag} not written: {why}.", lk, "manual", "Add it on the target by hand if needed.")
                out.append((None, lk))
                continue
            dist = r["distance"] if isinstance(r.get("distance"), int) else 10
            nm = self.fit("route", f"r{k}-{dst.network_address}-{dst.prefixlen}", "route")
            b = f"set network virtual-router default routing-table ip static-route {_q(nm)}"
            lines = [f"{b} destination {dst}"] + ([f"{b} nexthop ip-address {gw}"] if gw else []) + \
                    ([f"{b} interface {ports[0]}"] if ports else [])
            if dist != 10:
                lines.append(f"{b} admin-dist {min(240, max(10, dist))}")
                if not 10 <= dist <= 240 and lk:
                    self.add(lk, "changed", f"distance {dist} written as {min(240, max(10, dist))} (PAN-OS takes 10-240)")
            out.append((lines, lk))
            if lk:
                self.add(lk, "converted", target=nm)

    # ---- IPsec ----
    def vpns(self):
        used = {p for p in self.if_port.values() if p.startswith("tunnel.")}
        for v in self.m["vpns"]:
            lk, why, pairs = ("vpn", v["name"]), [], []
            ports = self.ports_for(v["interface"])
            peer = str(v.get("peer") or "")
            try:
                pa = f"peer-address ip {ipaddress.IPv4Address(peer)}"
            except ValueError:
                pa = "peer-address dynamic" if peer == "dynamic" else f"peer-address fqdn {peer}" \
                    if re.fullmatch(r"[A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}", peer) else ""
                why += [] if pa else ["the peer is not an IPv4 address, 'dynamic' or an FQDN"]
            if len(ports) != 1:
                why.append(f"its interface {v['interface'] or '(none)'} is not mapped to one port")
            if v["ike"] not in (1, 2) or not v["psk"]:
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
            ph = [[fortigate_ir._prop(x, k) for x in v[f"p{k}"]] for k in (1, 2)]
            if not v["p1"] or not v["p2"]:
                why.append("its proposals are not set")
            elif None in ph[0] + ph[1]:
                why.append("proposals " + ", ".join(x for x, y in zip(v["p1"] + v["p2"], ph[0] + ph[1]) if y is None) +
                           " have no PAN-OS form")
            sets = []
            for k, props in ((1, ph[0]), (2, ph[1])):
                enc, hs = [], []
                if None not in props and len({"gcm" in x for x in props}) > 1:   # GCM and CBC proposals do not mix in one profile
                    keep = [x for x in props if ("gcm" in x) == ("gcm" in props[0])]
                    self.add(lk, "changed", f"phase {k}: only the proposals {', '.join(keep)} are written (PAN-OS profiles "
                             "do not mix GCM and CBC ciphers)")
                    props = keep
                for x in props if None not in props else []:
                    e, _, h = x.partition("-")
                    enc.append(ENC_OUT.get(e))
                    hs.append(h.replace("prf", "") if h else "none" if k == 2 else "")
                if None in enc or any(h not in HASHES + (("none",) if k == 2 else ()) for h in hs):
                    why.append(f"phase {k} ciphers have no PAN-OS form")
                sets.append((list(dict.fromkeys(enc)), list(dict.fromkeys(hs))))
            dhs = [int(g.group()) for g in (re.match(r"\d+", str(x)) for x in v["dh"]) if g]
            if len(dhs) != len(v["dh"]) or any(d not in DH_OK for d in dhs):
                why.append(f"its DH groups {', '.join(map(str, v['dh']))} are not all PAN-OS groups")
            new = [d for d in dhs if d in DH_NEW]
            if new and v["ike"] != 2:
                why.append(f"DH group {', '.join(map(str, new))} works with IKEv2 only on PAN-OS")
            try:
                pairs = [(str(ipaddress.IPv4Network(a, strict=False)), str(ipaddress.IPv4Network(b, strict=False)))
                         for a in v["local"] or ["0.0.0.0/0"] for b in v["remote"] or ["0.0.0.0/0"]]
            except ValueError:
                why.append("its protected networks are not plain subnets")
            if why:
                self.say("warn", "vpn", f"IPsec tunnel {v['name']} (peer {peer or '?'}) not written: {'; '.join(why)}. Create "
                         "it on the target by hand, then put its tunnel interface in a zone.", lk,
                         "unsupported" if any("form" in w or "pre-shared" in w for w in why) else "manual",
                         "Create it on the target by hand.")
                self.sec["vpn"].append((None, lk))
                continue
            g = self.fit("vpn", v["name"], "vpn", lk)
            p1n, p2n = self.fit("profile", f"{g[:26]}-ike", "prof"), self.fit("profile", f"{g[:26]}-esp", "prof")
            src_t = v["name"] if self.by_if.get(v["name"], {}).get("kind") == "tunnel" else None
            tun = self.if_port.get(src_t) if str(self.if_port.get(src_t, "")).startswith("tunnel.") else None
            lines = []
            if not tun:                                  # the tunnel interface was not mapped: Ark makes one, zone VPN
                tun = next(f"tunnel.{k}" for k in range(1, 10000) if f"tunnel.{k}" not in used)
                lines.append(f"set network interface tunnel units {tun} comment {_q(_txt(f'Ark: IPsec {g}', 1023))}")
                zone = self.zone_name("VPN")
                self.zmem.setdefault(zone, []).append(tun)
                self.if_port[src_t or v["name"]], self.if_zone[src_t or v["name"]] = tun, zone
                if src_t:
                    self.add(("interface", src_t), "changed", f"created as {tun} (zone {zone}) by its IPsec tunnel", target=tun)
            used.add(tun)
            key = self.keys.get(v["name"])
            if key and (not isinstance(key, str) or not re.fullmatch(r"[ -~]+", key) or '"' in key or "?" in key):
                self.say("warn", "vpn", f"IPsec tunnel {g}: the typed key holds a double quote, '?', a control or non-ASCII "
                         "character, which a pasted script cannot carry, so it was not written. Enter it on the target by hand.")
                key = None
            (e1, h1), (e2, h2) = sets
            ip, ver = self.port_ip.get(ports[0]), f"ikev{v['ike']}"
            b, t, pp = f"set network ike gateway {_q(g)}", f"set network tunnel ipsec {_q(g)}", "set network ike crypto-profiles"
            lines += [f"{pp} ike-crypto-profiles {_q(p1n)} encryption {_lst(e1)}",
                      f"{pp} ike-crypto-profiles {_q(p1n)} hash {_lst(h1)}",
                      f"{pp} ike-crypto-profiles {_q(p1n)} dh-group {_lst([f'group{d}' for d in dhs] or ['group14'])}",
                      f"{pp} ipsec-crypto-profiles {_q(p2n)} esp encryption {_lst(e2)}",
                      f"{pp} ipsec-crypto-profiles {_q(p2n)} esp authentication {_lst(h2)}",
                      f"{pp} ipsec-crypto-profiles {_q(p2n)} dh-group {f'group{dhs[0]}' if dhs else 'no-pfs'}",
                      f"{b} protocol version {ver}", f"{b} protocol {ver} ike-crypto-profile {_q(p1n)}",
                      f"{b} local-address interface {ports[0]}"] + \
                     ([f"{b} local-address ip {ip.with_prefixlen}"] if ip else []) + \
                     [f"{b} {pa}", f'{b} authentication pre-shared-key key "{key or secrets.token_urlsafe(24)}"',
                      f"{t} auto-key ike-gateway {_q(g)}", f"{t} auto-key ipsec-crypto-profile {_q(p2n)}",
                      f"{t} tunnel-interface {tun}"]
            if pairs != [("0.0.0.0/0", "0.0.0.0/0")]:     # policy-based peers (ASA, Sophos) need matching proxy IDs
                lines += [f"{t} auto-key proxy-id pid{k} {x}" for k, (a, c) in enumerate(pairs, 1)
                          for x in (f"local {a}", f"remote {c}", "protocol any")]
            lines += [f"{t} comment {_q(_txt(v['comment'], 1023))}"] if v.get("comment") else []
            self.sec["vpn"].append((lines, lk))
            for a, c in pairs:
                if c != "0.0.0.0/0" and not any(r["interface"] in (v["name"], src_t) and r["dst"] == c for r in self.m["routes"]):
                    self.extra_routes.append(dict(model.route(c, "", src_t or v["name"], 10, True, f"to {g}"), added=True))
            if new:
                self.say("warn", "vpn", f"IPsec tunnel {g}: DH group {', '.join(map(str, new))} needs PAN-OS 10.2 or later "
                         "(older releases reject the dh-group line).", lk, "partial", "Check the target's PAN-OS version.", g)
            if key:                                      # F13: the typed key goes into the output, never into notes
                self.keyed.append(v["name"])
                self.add(lk, "converted", target=g)
            else:
                self.random.append(g)
                self.lmark.setdefault(next(l for l in lines if " pre-shared-key key " in l), []).append(
                    "# Error: RANDOM pre-shared key (no key was typed for this tunnel): replace it with the peer's key, "
                    "also in 02-vpn-ipsec.txt, or the tunnel will not come up")
                self.say("warn", "vpn", f"IPsec tunnel {g} written with a RANDOM pre-shared key: set the real key (set network "
                         f"ike gateway {g} authentication pre-shared-key key ...) and check proposals and PFS against the "
                         "peer.", lk, "partial", "Enter the real key on the target.", g)
            self.say("info", "vpn", f"IPsec tunnel {g} uses {tun} in zone {self.if_zone.get(src_t or v['name'])}: add security "
                     "rules between it and your zones if the source let VPN traffic pass without rules.")
