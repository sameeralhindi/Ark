"""Sophos Firewall (SFOS v18+) reader and writer for the vendor-neutral model (model.py).

read():  Entities.xml (str/bytes) or the export .tar (bytes) -> Model.
write(): Model -> Entities.xml + an import .tar holding exactly one member, 'Entities.xml'.

Strings and element shapes come from Sophos's own migration tool, github.com/sophos/Sophos-Migration-Utility-CLI
(read as text, not run): Protocols.pm (IP protocol names, ICMP/ICMPv6 type+code strings, typos on purpose: "these
are the exact strings SFOS is expecting for import"), tmpl/*.tmpl (Interface, VLAN, Alias, Host, IPHostGroup,
FQDNHostGroup, Services, ServiceGroup, FirewallRule, NAT, UnicastRoute) and migrate.pl (entity order, Top/After rule
positions, 'Any code' fallback, tar layout). Where the research notes disagree, docs/research/13 wins.
"""
import io, ipaddress, re, tarfile, time
import xml.etree.ElementTree as ET
import model
from model import ANY

API_VERSION = "2105.1"          # what Sophos's tool emits (migrate.pl $CONTRACT_BASELINE); imports into later firmware

# ---- tables derived from Sophos-Migration-Utility-CLI/Protocols.pm ---------------------------------------------
_PROTOS = """0 HOPOPT 1 ICMP 2 IGMP 3 GGP 4 IP 5 ST 6 TCP 7 CBT 8 EGP 9 IGP 10 BBN-RCC-MON 11 NVP-II 12 PUP 13 ARGUS
14 EMCON 15 XNET 16 CHAOS 17 UDP 18 MUX 19 DCN-MEAS 20 HMP 21 PRM 22 XNS-IDP 23 TRUNK-1 24 TRUNK-2 25 LEAF-1 26 LEAF-2
27 RDP 28 IRTP 29 ISO-TP4 30 NETBLT 31 MFE-NSP 32 MERIT-INP 33 DCCP 34 3PC 35 IDPR 36 XTP 37 DDP 38 IDPR-CMTP 39 TP++
40 IL 41 IPv6 42 SDRP 43 IPv6-Route 44 IPv6-Frag 45 IDRP 46 RSVP 47 GRE 48 DSR 49 BNA 50 ESP 51 AH 52 I-NLSP 53 SWIPE
54 NARP 55 MOBILE 56 TLSP 57 SKIP 58 ICMPv6 59 IPv6-NoNxt 60 IPv6-Opts 62 CFTP 64 SAT-EXPAK 65 KRYPTOLAN 66 RVD 67 IPPC
69 SAT-MON 70 VISA 71 IPCV 72 CPNX 73 CPHB 74 WSN 75 PVP 76 BR-SAT-MON 77 SUN-ND 78 WB-MON 79 WB-EXPAK 80 ISO-IP 81 VMTP
82 SECURE-VMTP 83 VINES 84 TTP 85 NSFNET-IGP 86 DGP 87 TCF 88 EIGRP 89 OSPFIGP 90 Sprite-RPC 91 LARP 92 MTP 93 AX
94 IPIP 95 MICP 96 SCC-SP 97 ETHERIP 98 ENCAP 100 GMTP 101 IFMP 102 PNNI 103 PIM 104 ARIS 105 SCPS 106 QNX 107 A/N
108 IPComp 109 SNP 110 Compaq-Peer 111 IPX-in-IP 112 VRRP 113 PGM 115 L2TP 116 DDX 117 IATP 118 STP 119 SRP 120 UTI
121 SMP 122 SM 123 PTP 124 ISIS 125 FIRE 126 CRTP 127 CRUDP 128 SSCOPMCE 129 IPLT 130 SPS 131 PIPE 132 SCTP 133 FC
134 RSVP-E2E-IGNORE 136 UDPLite 137 MPLS-in-IP 138 manet 139 HIP 140 Shim6 141 WESP 142 ROHC""".split()
IP_PROTOS = {int(_PROTOS[i]): _PROTOS[i + 1] for i in range(0, len(_PROTOS), 2)}
for _i in range(256):
    IP_PROTOS.setdefault(_i, f"IPProto{_i}")     # Protocols.pm: numbers without a name are "IPProto<N>"
IP_BY_NAME = {v.lower(): k for k, v in IP_PROTOS.items()}

ICMP4 = {   # type: (name, {code: name}); "Any code" entries are Sophos's own "no direct mapping" fallbacks
    0: ("Echo Reply", {0: "No Code"}),
    3: ("Destination Unreachable", {
        0: "Hop Limit Exceeded In Transit", 1: "Host Unreachable", 2: "Protocol Unreachable", 3: "Port Unreachable",
        4: "Fragmentation Needed and Don't Fragment was Set", 5: "Source Route Failed", 6: "Destination Network Unknown",
        7: "Destination Host Unknown", 8: "Source Host Isolated",
        9: "Communication with Destination Network is Administratively Prohibited",
        10: "Communication with Destination Host is Administratively Prohibited",
        11: "Destination Network Unreachable for Type of Service", 12: "Destination Host Unreachable for Type ofService",
        13: "Communication Administratively Prohibited", 14: "Host Precedence Violation", 15: "Precedence cutoff in effect"}),
    4: ("Source Quench", {0: "Erroneous Header Field Encountered"}),
    5: ("Redirect", {0: "Redirect Datagram for the Network (or subnet)", 1: "Redirect Datagram for the Host",
                     2: "Redirect Datagram for the Type of Service and Network",
                     3: "Redirect Datagram for the Type of Service and Host"}),
    6: ("Alternate Host Address", {0: "Alternate Address for Host"}),
    8: ("Echo", {0: "No Code"}),
    9: ("Router Advertisement", {0: "No Code", 16: "Any code"}),
    10: ("Router Selection", {0: "No Code"}),
    11: ("Time Exceeded", {0: "Time to Live exceeded in Transit", 1: "Fragement Reassembly Time Exceeded"}),
    12: ("Parameter Problem", {0: "Pointer indicates the error", 1: "Missing a Required Option", 2: "Bad Length"}),
    13: ("Timestamp", {0: "No Code"}), 14: ("Timestamp Reply", {0: "No Code"}),
    15: ("Information Request", {0: "No Code"}), 16: ("Information Reply", {0: "No Code"}),
    17: ("Address Mask Request", {0: "No Code"}), 18: ("Address Mask Reply", {0: "No Code"}),
    30: ("Traceroute", {0: "No Code"}), 31: ("Datagram Conversion Error", {0: "No Code"}),
    32: ("Mobile Host Redirect", {0: "No Code"}), 33: ("IPv6 Where-Are-You", {0: "No Code"}),
    34: ("IPv6 I-Am-Here", {0: "No Code"}), 35: ("Mobile Registration Request", {0: "No Code"}),
    36: ("Mobile Registration Reply", {0: "No Code"}), 39: ("SKIP", {0: "No Code"}),
    40: ("Photuris", {c: "Any code" for c in range(6)}),
}
ICMP6 = {
    1: ("Destination Unreachable", {
        0: "No Route To Destination", 1: "Communication With Destination Administratively Prohibited",
        2: "Beyond Scope Of Source Address", 3: "Address Unreachable", 4: "Port Unreachable",
        5: "Source Address Failed Ingress/Egress Policy", 6: "Reject Route To Destination"}),
    2: ("Packet Too Big", {0: "No Code"}),
    3: ("Time Exceeded", {0: "Hop Limit Exceeded In Transit", 1: "Host Unreachable"}),
    4: ("Parameter Problem", {0: "Erroneous Header Field Encountered", 1: "Unrecognized Next Header Type Encountered",
                              2: "Unrecognized IPv6 Option Encountered"}),
    128: ("Echo Request", {0: "No Code"}), 129: ("Echo Reply", {0: "No Code"}),
    130: ("Multicast Listener Query", {0: "No Code"}), 131: ("Multicast Listener Report", {0: "No Code"}),
    132: ("Multicast Listener Done", {0: "No Code"}), 133: ("Router Solicitation", {0: "No Code"}),
    134: ("Router Advertisement", {0: "No Code"}), 135: ("Neighbor Solicitation", {0: "No Code"}),
    136: ("Neighbor Advertisement", {0: "No Code"}), 137: ("Redirect Message", {0: "No Code"}),
    138: ("Router Renumbering", {0: "Router Renumbering Command", 1: "Router Renumbering Result",
                                 255: "Sequence Number Reset"}),
    139: ("ICMP Node Information Query", {
        0: "The Data Field Contains An IPv6 Address Which Is The Subject Of This Query.",
        1: "The Data Field Contains A Name Which Is The Subject Of This Query, Or Is Empty, As In The Case Of A NOOP.",
        2: "The Data Field Contains An IPv4 Address Which Is The Subject Of This Query."}),
    140: ("ICMP Node Information Response", {
        0: "A Successful Reply.  The Reply Data Field May Or May Not Be Empty.",
        1: "The Responder Refuses To Supply The Answer.  The Reply Data Field Will Be Empty.",
        2: "The Qtype Of The Query Is Unknown To The Responder.  The Reply Data Field Will Be Empty."}),
    141: ("Inverse Neighbour Discovery Solicitation Message", {0: "No Code"}),
    142: ("Inverse Neighbour Discovery Advertisement Message", {0: "No Code"}),
    143: ("Version 2 Multicast Listener Report", {}),
    144: ("Home Agent Address Discovery Request Message", {0: "No Code"}),
    145: ("Home Agent Address Discovery Reply Message", {0: "No Code"}),
    146: ("Mobile Prefix Solicitation", {0: "No Code"}), 147: ("Mobile Prefix Advertisement", {0: "Any code"}),
    151: ("Multicast Router Advertisement", {}), 152: ("Multicast Router Solicitation", {}),
    153: ("Multicast Router Termination", {}), 154: ("FMIPv6 Messages", {}),
}
ANY_CODE = "Any code"            # migrate.pl: `|| 'Any code'` when the code is not specific

# Entity order (migrate.pl @ORDER, plus Zone first since interfaces reference zones; research note 10 s1).
ORDER = ["Zone", "Interface", "VLAN", "IPHost", "FQDNHost", "Services", "UnicastRoute", "IPHostGroup", "FQDNHostGroup",
         "ServiceGroup", "FirewallRule", "NATRule"]
BUILTIN_ZONES = {"lan": "LAN", "wan": "WAN", "dmz": "DMZ", "vpn": "VPN", "wifi": "WiFi"}
# Built-in service names on SFOS (full list not published, note 10 s4). Reserved so we never overwrite a read-only
# built-in; on READ the ones in model.WELL_KNOWN + these are assumed to mean the usual ports (with a note).
BUILTIN_SVC_EXTRA = {"PING": ("icmp", 8), "ICMP": ("icmp", None), "GRE": ("ip", 47), "ESP": ("ip", 50), "AH": ("ip", 51),
                     "IKE": ("udp", 500)}
RESERVED_SVC = {x.lower() for x in list(model.WELL_KNOWN) + list(BUILTIN_SVC_EXTRA) + [
    "Any", "AOL", "DHCP", "H323", "IRC", "NNTP", "OSPF", "RIP", "VNC", "SIP", "L2TP", "PPTP", "ICMPv6", "SSL VPN"]}
RESERVED_NET = {"any", "any ipv4", "any ipv6", "internet ipv4 group", "internet ipv6 group"}
_BAD = r"[^\w.\- :@()+]"        # Sophos names: no commas, '#', quotes, '<>', '/', '%', '\' (Interface Name rule, applied to all)
_NULL = {"", "null", "none", "disable", "disabled", "off", "original", "0", "no"}


def _on(v):
    return str(v or "").strip().lower() in ("enable", "enabled", "on", "1", "yes", "true", "active")


def _txt(el, path, default=""):
    x = el.find(path) if el is not None else None
    return (x.text or "").strip() if x is not None and x.text else default


def _items(el, container, item):
    c = el.find(container) if el is not None else None
    return [(x.text or "").strip() for x in c.findall(item) if (x.text or "").strip()] if c is not None else []


def _block(r):
    return "" if r.get("action") == "accept" else " This is a BLOCK rule: traffic it stopped may now be allowed by later rules."


_LABEL = re.compile(r"[A-Za-z0-9_]+(?:-+[A-Za-z0-9_]+)*")   # same language as migrate.pl's label, without its backtracking


def sfos_fqdn(v):
    """Sophos migrate.pl is_valid_sfos_fqdn: at least one dot, first label <= 63, an optional leading '*.'."""
    labels = (v[2:] if v.startswith("*.") else v).split(".")
    return len(labels) > 1 and len(labels[0]) <= 63 and all(_LABEL.fullmatch(x) for x in labels)


def _rng(s):
    """'80' / '1:65535' / '80-90' -> (lo, hi) or None."""
    m = re.fullmatch(r"\s*(\d+)\s*(?:[:\-]\s*(\d+))?\s*", str(s or ""))
    if not m:
        return None
    lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
    return (lo, hi) if 0 <= lo <= hi <= 65535 else None


# =====================================================================================================================
# detect / read
# =====================================================================================================================
def detect(text):
    if isinstance(text, (bytes, bytearray)):
        if bytes(text[257:262]) == b"ustar":
            return _entities_from_tar(bytes(text)) is not None
        text = bytes(text[:200000]).decode("utf-8", "replace")
    t = text[:5000].lstrip("﻿ \r\n\t")
    return "<Configuration" in t and bool(re.search(r"APIVersion|<(IPHost|FirewallRule|Interface|Services|NATRule)\b", text[:200000]))


def _entities_from_tar(data):
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            for mem in t.getmembers():
                if mem.isfile() and mem.name.replace("\\", "/").rsplit("/", 1)[-1].lower() == "entities.xml":
                    if mem.size > 512 * 1024 * 1024:
                        return None
                    return t.extractfile(mem).read()       # read in memory only, never extracted to disk
    except (tarfile.TarError, OSError, EOFError):
        return None
    return None


def read(data, name=""):
    m = model.empty("sophos")
    try:
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data)
            if data[257:262] == b"ustar" or name.lower().endswith((".tar", ".tgz", ".gz")):
                x = _entities_from_tar(data)
                if x is None:
                    model.note(m, "error", "file", "This .tar holds no Entities.xml. Export it from Sophos with "
                                                   "Backup & firmware > Import export > Export.")
                    return m
                data = x
            text = data.decode("utf-8-sig", "replace")
        else:
            text = str(data).lstrip("﻿")
        if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
            model.note(m, "error", "file", "Refused: the XML has a DOCTYPE/ENTITY declaration. Sophos exports never do; "
                                           "it can be used to read local files (XXE).")
            return m
        try:
            root = ET.fromstring(text)
        except ET.ParseError as e:
            model.note(m, "error", "file", f"Not valid XML ({e}). Load Entities.xml or the export .tar from Sophos.")
            return m
        if root.tag != "Configuration":
            model.note(m, "error", "file", f"Root element is <{root.tag}>, not <Configuration>: not a Sophos Entities.xml.")
            return m
        _Reader(m, root).run()
    except Exception as e:                                 # contract: read() never raises
        model.note(m, "error", "file", f"Unexpected problem while reading the Sophos file: {type(e).__name__}: {e}")
    return m


class _Reader:
    HANDLED = {"Zone", "Interface", "VLAN", "LAG", "Alias", "IPHost", "FQDNHost", "IPHostGroup", "FQDNHostGroup",
               "MACHost", "CountryGroup", "Services", "ServiceGroup", "FirewallRule", "NATRule", "UnicastRoute",
               "VPNIPSecConnection", "VPNProfile"}

    def __init__(self, m, root):
        self.m, self.root = m, root
        self.ifname = {}            # Name or Hardware -> model interface name (Hardware)
        self.unsup = {}             # object name -> why it is not in the model
        self.tainted = set()        # groups that lost members

    def all(self, tag):
        return [e for e in self.root if e.tag == tag]

    def note(self, level, area, msg):
        model.note(self.m, level, area, msg)

    def run(self):
        m, root = self.m, self.root
        m["version"] = root.get("APIVersion", "")
        m["model"] = "Sophos Firewall"
        hn = root.find(".//HostName")
        m["hostname"] = (hn.text or "").strip() if hn is not None and hn.text else ""
        self.interfaces()
        self.hosts()
        self.services()
        self.rules()
        self.nats()
        self.routes()
        self.vpns()
        other = {}
        for e in root:
            if e.tag not in self.HANDLED:
                other[e.tag] = other.get(e.tag, 0) + 1
        if other:
            self.note("info", "other", "Not converted (no equivalent in Ark yet): " +
                      ", ".join(f"{k} x{v}" for k, v in sorted(other.items())) + ".")

    # ---- interfaces and zones ----
    def interfaces(self):
        m = self.m
        ztype = {_txt(z, "Name"): _txt(z, "Type") for z in self.all("Zone") if _txt(z, "Name")}
        order = list(ztype)

        def role(z):
            t = (ztype.get(z) or z).upper()
            return {"LAN": "lan", "WAN": "wan", "DMZ": "dmz"}.get(t, "")

        def ip4(e, ipel="IPAddress", asg="IPv4Assignment"):
            mode = _txt(e, asg).lower()
            mode = "dhcp" if mode == "dhcp" else "pppoe" if mode == "pppoe" else "static"
            ip = _txt(e, ipel)
            if mode != "static" or not ip or _txt(e, "IPv4Configuration").lower() in ("disable", "0"):
                return "", mode
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                return "", mode
            return model.to_cidr(ip, _txt(e, "Netmask") or "32"), mode

        def add(i):
            if i["zone"] and i["zone"] not in order:
                order.append(i["zone"])
            m["interfaces"].append(i)
            self.ifname[i["name"]] = i["name"]
            if i["description"]:
                self.ifname.setdefault(i["description"], i["name"])

        for e in self.all("Interface"):
            hw = _txt(e, "Hardware") or _txt(e, "Name")
            if not hw:
                continue
            ip, mode = ip4(e)
            z = _txt(e, "NetworkZone")
            nm = _txt(e, "Name")
            add(model.iface(hw, ip=ip, mode=mode, zone=z, role=role(z), enabled=_on(_txt(e, "InterfaceStatus", "ON")),
                            description=nm if nm and nm != hw else "", physical_port=hw))
        for e in self.all("LAG"):
            hw = _txt(e, "Hardware") or _txt(e, "Name")
            if not hw:
                continue
            ip, mode = ip4(e, "IPv4Address", "IPAssignment")
            z = _txt(e, "NetworkZone")
            add(model.iface(hw, kind="aggregate", ip=ip, mode=mode, zone=z, role=role(z),
                            members=_items(e, "MemberInterface", "Interface"),
                            enabled=_on(_txt(e, "InterfaceStatus", "ON")), description=_txt(e, "Name") if _txt(e, "Name") != hw else ""))
        for e in self.all("VLAN"):
            hw = _txt(e, "Hardware") or _txt(e, "Name")
            if not hw:
                continue
            ip, mode = ip4(e)
            z = _txt(e, "Zone")
            vid = _txt(e, "VLANID")
            add(model.iface(hw, kind="vlan", ip=ip, mode=mode, zone=z, role=role(z), vlan=int(vid) if vid.isdigit() else None,
                            parent=self.ifname.get(_txt(e, "Interface"), _txt(e, "Interface")),
                            enabled=_on(_txt(e, "InterfaceStatus", "ON")), description=_txt(e, "Name") if _txt(e, "Name") != hw else ""))
        by = {i["name"]: i for i in m["interfaces"]}
        aliases = []
        for e in self.all("Alias"):
            nm, parent = _txt(e, "Name"), self.ifname.get(_txt(e, "Interface"), _txt(e, "Interface"))
            if not nm or _txt(e, "IPFamily").lower() == "ipv6":
                continue
            ip = _txt(e, "IPAddress")
            z = by.get(parent, {}).get("zone", "")
            m["interfaces"].append(model.iface(nm, kind="other", parent=parent, zone=z, role=role(z),
                                               ip=model.to_cidr(ip, _txt(e, "Netmask") or "32") if ip else "",
                                               description=f"alias (secondary IP) of {parent}"))
            self.ifname[nm] = nm
            aliases.append(f"{nm} {ip} on {parent}")
        if aliases:
            self.note("info", "interfaces", "Alias (secondary) addresses are listed as extra interfaces; add them as "
                                            "secondary IPs on the new box: " + "; ".join(aliases) + ".")
        zones = {z: [] for z in order}
        for i in m["interfaces"]:
            if i["zone"] and i["kind"] != "other":
                zones.setdefault(i["zone"], []).append(i["name"])
        m["zones"] = [{"name": z, "interfaces": v} for z, v in zones.items()]

    def zone(self, z):
        """Model zone name for a rule zone (creates an empty zone for built-ins with no interfaces)."""
        if z.lower() == "any":
            return ANY
        if not any(x["name"] == z for x in self.m["zones"]):
            self.m["zones"].append({"name": z, "interfaces": []})
        return z

    # ---- hosts ----
    def hosts(self):
        m = self.m
        names = set()

        def dup(n):
            if n in names:
                self.note("warn", "addresses", f"Two objects are named '{n}'; only the first was kept.")
                return True
            names.add(n)
            return False

        for e in self.all("IPHost"):
            n = _txt(e, "Name")
            if not n or dup(n):
                continue
            if _txt(e, "IPFamily").lower() == "ipv6":
                self.unsup[n] = "IPv6 host (Ark converts IPv4 only)"
                continue
            ht = _txt(e, "HostType").lower()
            desc = _txt(e, "Description")
            try:
                if ht == "ip":
                    ipaddress.IPv4Address(_txt(e, "IPAddress"))
                    m["addresses"].append(model.addr(n, "host", _txt(e, "IPAddress"), desc))
                elif ht == "network":
                    v = str(ipaddress.IPv4Network(model.to_cidr(_txt(e, "IPAddress"), _txt(e, "Subnet") or "32"), strict=False))
                    t, v = model.classify(v)
                    m["addresses"].append(model.addr(n, t, v, desc))
                elif ht == "iprange":
                    lo, hi = ipaddress.IPv4Address(_txt(e, "StartIPAddress")), ipaddress.IPv4Address(_txt(e, "EndIPAddress"))
                    if lo > hi:
                        raise ValueError("start after end")
                    m["addresses"].append(model.addr(n, "range", f"{lo}-{hi}", desc))
                elif ht == "iplist":
                    mem = []
                    for k, ip in enumerate([x.strip() for x in _txt(e, "ListOfIPAddresses").split(",") if x.strip()], 1):
                        t, v = model.classify(ip)
                        if t not in ("host", "subnet", "range"):
                            raise ValueError(f"list entry {ip}")
                        m["addresses"].append(model.addr(f"{n}_{k}", t, v, f"entry {k} of IP list {n}"))
                        mem.append(f"{n}_{k}")
                    m["addr_groups"].append({"name": n, "members": mem, "comment": desc})
                else:
                    raise ValueError(f"HostType '{ht}'")
            except ValueError as ex:
                self.unsup[n] = f"IPHost with values Ark cannot read ({ex})"
                self.note("warn", "addresses", f"Host '{n}' not converted: unreadable value ({ex}).")
        for e in self.all("FQDNHost"):
            n = _txt(e, "Name")
            if n and not dup(n):
                m["addresses"].append(model.addr(n, "fqdn", _txt(e, "FQDN"), _txt(e, "Description")))
        for tag, why in (("MACHost", "MAC address object (no equivalent)"), ("CountryGroup", "country group (country names differ per vendor)")):
            for e in self.all(tag):
                if _txt(e, "Name"):
                    self.unsup[_txt(e, "Name")] = why
        groups = [(e, "HostList", "Host") for e in self.all("IPHostGroup")] + \
                 [(e, "FQDNHostList", "FQDNHost") for e in self.all("FQDNHostGroup")]
        for e, c, it in groups:
            n = _txt(e, "Name")
            if not n or dup(n):
                continue
            m["addr_groups"].append({"name": n, "members": _items(e, c, it), "comment": _txt(e, "Description")})
        for g in m["addr_groups"]:
            keep = []
            for x in g["members"]:
                r = self.net(x)
                if r and r != ANY:
                    keep.append(r)
                else:
                    self.tainted.add(g["name"])
                    self.note("warn", "addresses", f"Group '{g['name']}': member '{x}' left out: {self.why(x)}.")
            g["members"] = keep

    def net(self, n):
        """Model address name for a Sophos network reference, or None."""
        if n.lower() in ("any", "any ipv4"):
            return ANY
        if any(a["name"] == n for a in self.m["addresses"]) or any(g["name"] == n for g in self.m["addr_groups"]):
            return n
        if n.startswith("#") and self.ifname.get(n[1:]):
            i = next(x for x in self.m["interfaces"] if x["name"] == self.ifname[n[1:]])
            if i["ip"]:
                self.m["addresses"].append(model.addr(n, "host", i["ip"].split("/")[0], f"address of interface {i['name']}"))
                self.note("info", "addresses", f"'{n}' (Sophos interface host) read as {i['ip'].split('/')[0]}, the address of {i['name']}.")
                return n
        return None

    def why(self, n):
        return self.unsup.get(n) or ("a Sophos built-in object that is not in the export" if n.startswith("#") or
                                     n.lower().startswith("internet ipv") else "not defined in the export")

    # ---- services ----
    def services(self):
        m = self.m
        for e in self.all("Services"):
            n, typ = _txt(e, "Name"), _txt(e, "Type").lower()
            dets = e.findall("ServiceDetails/ServiceDetail")
            out = []                                          # model services for this entity
            bad = None
            if typ == "tcporudp":
                by = {}
                for d in dets:
                    pr = _txt(d, "Protocol").lower()
                    sp, dp = _rng(_txt(d, "SourcePort") or "1:65535"), _rng(_txt(d, "DestinationPort") or "1:65535")
                    if pr not in ("tcp", "udp") or not sp or not dp:
                        bad = f"detail {pr} {_txt(d, 'SourcePort')}>{_txt(d, 'DestinationPort')}"
                        break
                    sp = None if sp[0] <= 1 and sp[1] == 65535 else sp
                    by.setdefault((pr, sp), []).append(list(dp))
                keys = list(by)
                if not bad and len(keys) == 2 and keys[0][1] == keys[1][1] and {k[0] for k in keys} == {"tcp", "udp"} \
                        and sorted(by[keys[0]]) == sorted(by[keys[1]]):
                    out = [("tcp-udp", by[keys[0]], keys[0][1])]
                elif not bad:
                    out = [(k[0], v, k[1]) for k, v in by.items()]
                out = [model.svc("", p, dst=d, src=[list(s)] if s else []) for p, d, s in out]
            elif typ == "ip":
                for d in dets:
                    pn = _txt(d, "ProtocolName")
                    num = IP_BY_NAME.get(pn.lower())
                    if num is None and re.fullmatch(r"(?i)ipproto(\d+)", pn):
                        num = int(pn[7:])
                    if num is None or num > 255:
                        bad = f"protocol '{pn}'"
                        break
                    out.append(model.svc("", "icmp" if num == 1 else "icmp6" if num == 58 else "ip",
                                         ipproto=None if num in (1, 58) else num))
            elif typ in ("icmp", "icmpv6"):
                v6 = typ == "icmpv6"
                for d in dets:
                    t, c = self.icmp(v6, _txt(d, "ICMPv6Type" if v6 else "ICMPType"), _txt(d, "ICMPv6Code" if v6 else "ICMPCode"))
                    if t is False:
                        bad = f"ICMP type/code '{_txt(d, 'ICMPv6Type' if v6 else 'ICMPType')}'/'{_txt(d, 'ICMPv6Code' if v6 else 'ICMPCode')}'"
                        break
                    out.append(model.svc("", "icmp6" if v6 else "icmp", icmp_type=t, icmp_code=c))
            else:
                bad = f"Type '{_txt(e, 'Type')}'"
            if not n:
                continue
            if bad or not out:
                self.unsup[n] = f"service Ark cannot read ({bad or 'no details'})"
                self.note("warn", "services", f"Service '{n}' not converted: {bad or 'it has no details'}.")
                continue
            if len(out) == 1:
                out[0]["name"] = n
                m["services"].append(out[0])
            else:                                             # one Sophos service with several shapes -> group
                for k, s in enumerate(out, 1):
                    s["name"], s["comment"] = f"{n}_{k}", f"part {k} of Sophos service {n}"
                    m["services"].append(s)
                m["svc_groups"].append({"name": n, "members": [s["name"] for s in out], "comment": ""})
        for e in self.all("ServiceGroup"):
            n = _txt(e, "Name")
            if not n:
                continue
            keep = []
            for x in _items(e, "ServiceList", "Service"):
                r = self.svc(x)
                if r and r != ANY:
                    keep.append(r)
                else:
                    self.tainted.add(n)
                    self.note("warn", "services", f"Service group '{n}': member '{x}' left out: {self.unsup.get(x, 'not defined in the export')}.")
            m["svc_groups"].append({"name": n, "members": keep, "comment": _txt(e, "Description")})

    @staticmethod
    def icmp(v6, tname, cname):
        """Sophos ICMP strings -> (type, code); None = any; (False, None) when unknown."""
        table = ICMP6 if v6 else ICMP4
        tl, cl = tname.strip().lower(), cname.strip().lower()
        if tl in ("any type", "any", "", "-1"):
            return None, None
        t = int(tl) if tl.isdigit() else next((k for k, (nm, _) in table.items() if nm.lower() == tl), None)
        if t is None:
            return False, None
        if cl in ("any code", "any", "", "-1"):
            return t, None
        if cl.isdigit():
            return t, int(cl)
        codes = table.get(t, ("", {}))[1]
        c = next((k for k, nm in codes.items() if nm.lower() == cl), None)
        return (False, None) if c is None else (t, c)

    def svc(self, n):
        if n.lower() == "any":
            return ANY
        if any(s["name"] == n for s in self.m["services"]) or any(g["name"] == n for g in self.m["svc_groups"]):
            return n
        if n in self.unsup:
            return None
        known = {k.lower(): v for k, v in list(model.WELL_KNOWN.items()) + list(BUILTIN_SVC_EXTRA.items())}
        if n.lower() in known:
            p, port = known[n.lower()]
            if p == "ip":
                s = model.svc(n, "ip", ipproto=port)
            elif p == "icmp":
                s = model.svc(n, "icmp", icmp_type=port, icmp_code=None)
            else:
                s = model.svc(n, p, dst=[[port, port]])
            s["comment"] = "Sophos built-in (assumed definition)"
            self.m["services"].append(s)
            what = f"ip protocol {port}" if p == "ip" else ("icmp" + (f" type {port}" if port is not None else "")) if p == "icmp" else f"{p}/{port}"
            self.note("warn", "services", f"'{n}' is a Sophos built-in service that is not in the export; assumed {what}. "
                                          "Check it on the old box.")
            return n
        return None

    # ---- rules ----
    def rules(self):
        m = self.m
        system, profiled = [], []
        for pos, e in enumerate(self.all("FirewallRule"), 1):
            n = _txt(e, "Name") or f"rule {pos}"
            if n.startswith("#"):
                system.append(n)
                continue
            pol = e.find("NetworkPolicy")
            if pol is None:
                pol = e.find("UserPolicy")
            pt = _txt(e, "PolicyType") or ("User" if e.find("UserPolicy") is not None else "Network")
            if pol is None or pt.lower() not in ("network", "user"):
                self.note("error", "rules", f"Rule '{n}' (type {pt}) is a web-server/business-application rule (reverse "
                                            "proxy or pre-v18 DNAT): not converted, recreate it by hand.")
                continue
            r = model.rule(str(pos), name=n, comment=_txt(e, "Description"), enabled=_on(_txt(e, "Status", "Enable")), line=pos)
            act = _txt(pol, "Action", "Drop").lower()
            r["action"] = {"accept": "accept", "drop": "deny", "reject": "reject"}.get(act, "deny")
            if act not in ("accept", "drop", "reject"):
                self.note("warn", "rules", f"Rule '{n}': unknown action '{act}', read as drop.")
            r["log"] = _on(_txt(pol, "LogTraffic"))
            why = []
            r["src_if"] = [self.zone(z) for z in _items(pol, "SourceZones", "Zone")] or [ANY]
            r["dst_if"] = [self.zone(z) for z in _items(pol, "DestinationZones", "Zone")] or [ANY]
            if ANY in r["src_if"]:
                r["src_if"] = [ANY]
            if ANY in r["dst_if"]:
                r["dst_if"] = [ANY]
            if "LOCAL" in [z.upper() for z in r["dst_if"]]:
                why.append("its destination zone is LOCAL (traffic to the firewall itself; use the target's device-access "
                           "settings instead)")
            for key, cont, item, res in (("src", "SourceNetworks", "Network", self.net), ("dst", "DestinationNetworks", "Network", self.net),
                                         ("services", "Services", "Service", self.svc)):
                vals = _items(pol, cont, item)
                got, miss = [], []
                for x in vals:
                    y = res(x)
                    (got if y else miss).append(y or x)
                    if y in self.tainted:
                        why.append(f"group '{y}' lost members")
                if miss:
                    why.append("unknown " + ", ".join(f"'{x}' ({self.unsup.get(x) or self.why(x)})" for x in miss))
                    if not got:
                        r = None
                        self.note("error", "rules", f"Rule '{n}' not converted: every {key} entry is unknown: "
                                                    + ", ".join(miss) + "." + _block({"action": act}))
                        break
                r[key] = [ANY] if not got or ANY in got else got
            if r is None:
                continue
            ex = pol.find("Exclusions")
            if ex is not None:
                for key, cont in (("src", "SourceNetworks"), ("dst", "DestinationNetworks")):
                    xs = [self.net(x) for x in _items(ex, cont, "Network")]
                    if not xs:
                        continue
                    if r[key] == [ANY] and all(x and x != ANY for x in xs):
                        r[key], r[key + "_negate"] = xs, True
                    else:
                        why.append(f"{cont} exclusions on top of a {cont} list cannot be expressed")
                if _items(ex, "Services", "Service") or _items(ex, "SourceZones", "Zone") or _items(ex, "DestinationZones", "Zone"):
                    why.append("zone/service exclusions cannot be expressed")
            sch = _txt(pol, "Schedule")
            if sch and sch.lower() not in ("all the time", "null", "none"):
                r["schedule"] = sch
                self.note("warn", "rules", f"Rule '{n}' uses schedule '{sch}', which is not converted; check how the target handles it.")
            if e.find("UserPolicy") is not None:
                r["users"] = _items(pol, "Identity", "Member")
                for u in r["users"]:
                    if u not in m["users"]:
                        m["users"].append(u)
                self.note("warn", "rules", f"Rule '{n}' is a user rule (identities: {', '.join(r['users']) or 'none listed'}); "
                                           "users and groups are not migrated.")
            for x in pol:
                if x.tag in ("WebFilter", "ApplicationControl", "IntrusionPrevention", "TrafficShapingPolicy",
                             "TrafficShappingPolicy", "ScanVirus", "ZeroDayProtection", "DecryptHTTPS", "ProxyMode",
                             "WebCategoryBaseQoSPolicy", "ApplicationBaseQoSPolicy") and (x.text or "").strip().lower() not in _NULL:
                    r["profiles"][x.tag] = x.text.strip()
            if r["profiles"]:
                profiled.append(n)
            legacy = [f"{x.tag}={(x.text or '').strip()}" for x in pol.iter() if x is not pol and
                      re.search(r"(?i)nat|masq|rewrite|translat|mappedip", x.tag) and (x.text or "").strip().lower() not in _NULL]
            if legacy:
                self.note("error", "nat", f"Rule '{n}' carries pre-v18 NAT settings ({', '.join(legacy)}): that NAT is not "
                                          "converted. Re-export from SFOS v18 or later, or add the NAT by hand.")
            if why:
                r["enabled"] = False
                self.note("error", "rules", f"Rule '{n}' read DISABLED: " + "; ".join(why) + "." + _block(r))
            m["rules"].append(r)
        if system:
            self.note("info", "rules", "System rules left out: " + ", ".join(system) + ".")
        if profiled:
            self.note("info", "rules", f"Security profiles (web filter, IPS, app control...) are kept as names only on {len(profiled)} "
                                       "rule(s): " + ", ".join(profiled[:20]) + ("..." if len(profiled) > 20 else "") + ".")

    # ---- NAT ----
    def nat_ports(self, osv, groups):
        """OriginalServices -> ([(proto, port)], why): the model holds one plain TCP/UDP port (or range) per NAT entry."""
        if not osv or "any" in [x.lower() for x in osv]:
            return [("", "")], ""
        ports = []
        for x in osv:
            if not self.svc(x):
                return [], f"unknown service '{x}'"
            for leaf in model.flatten(x, groups):
                s = next((y for y in self.m["services"] if y["name"] == leaf), None)
                if not s or s["proto"] not in ("tcp", "udp", "tcp-udp") or s["src"] or not s["dst"]:
                    return [], f"service '{leaf}' is not a plain TCP/UDP port service"
                for p in (("tcp", "udp") if s["proto"] == "tcp-udp" else (s["proto"],)):
                    ports += [(p, f"{lo}" if lo == hi else f"{lo}-{hi}") for lo, hi in s["dst"]]
        return ports, ""

    def nats(self):
        m = self.m
        rules = {r["name"]: r for r in m["rules"]}
        groups = {g["name"]: g for g in m["svc_groups"]}
        for e in self.all("NATRule"):
            n = _txt(e, "Name")
            if not n or n.startswith("#"):
                continue
            en = _on(_txt(e, "Status", "Enable"))
            ts, td, tsv = (_txt(e, k, "Original") for k in ("TranslatedSource", "TranslatedDestination", "TranslatedService"))
            lists = {}
            bad = []
            for key, cont in (("src", "OriginalSourceNetworks"), ("dst", "OriginalDestinationNetworks")):
                got = [self.net(x) or "?" + x for x in _items(e, cont, "Network")]
                bad += [x[1:] for x in got if x.startswith("?")]
                lists[key] = [ANY] if not got or ANY in got else got
            tsn = "" if ts.lower() == "original" else "interface" if ts.upper() == "MASQ" else (self.net(ts) or "?" + ts)
            tdn = "" if td.lower() == "original" else (self.net(td) or "?" + td)
            bad += [x[1:] for x in (tsn, tdn) if x.startswith("?")]
            if bad:
                self.note("error", "nat", f"NAT rule '{n}' not converted: unknown object(s) {', '.join(bad)}.")
                continue
            ports, why = self.nat_ports(_items(e, "OriginalServices", "Service"), groups)
            tport = ""
            if tsv.lower() != "original" and not why:
                t = self.svc(tsv)
                s = next((y for y in m["services"] if y["name"] == t), None)
                if not s or s["proto"] not in ("tcp", "udp", "tcp-udp") or len(s["dst"]) != 1 or len(ports) != 1 or not ports[0][0]:
                    why = f"translated service '{tsv}' cannot be expressed as one port change"
                else:
                    lo, hi = s["dst"][0]
                    tport = f"{lo}" if lo == hi else f"{lo}-{hi}"
            if why:
                self.note("error", "nat", f"NAT rule '{n}' not converted: {why}.")
                continue
            link = _txt(e, "LinkedFirewallrule")
            if link and link.lower() != "none" and link in rules and not tdn and tsn and ports == [("", "")]:
                r = rules[link]                                 # linked SNAT: matching criteria come from the rule
                if en:
                    r["nat"], r["pool"] = True, "" if tsn == "interface" else tsn
                else:
                    self.note("warn", "nat", f"NAT rule '{n}' (source NAT linked to rule '{link}') is disabled: not "
                                             f"carried over, rule '{link}' is read without NAT. Recreate it by hand if needed.")
                continue
            ins = [self.ifname.get(x, x) for x in _items(e, "InboundInterfaces", "Interface")] or [ANY]
            outs = [self.ifname.get(x, x) for x in _items(e, "OutboundInterfaces", "Interface")] or [ANY]
            for x in ins + outs:
                if x != ANY and x not in self.ifname.values():
                    self.note("warn", "nat", f"NAT rule '{n}' names interface '{x}', which is not in the export.")
            kind = "dnat" if tdn else "snat" if tsn else "identity"
            combos = [(s, d, p, i, o) for s in lists["src"] for d in lists["dst"] for p in ports for i in ins for o in outs]
            for k, (s, d, (pr, pt), i, o) in enumerate(combos, 1):
                m["nat"].append(model.nat(n if len(combos) == 1 else f"{n}_{k}", kind, enabled=en, in_if=i, out_if=o,
                                          orig_src=s, orig_dst=d, proto=pr, orig_port=pt, trans_src=tsn, trans_dst=tdn,
                                          trans_port=tport, comment=_txt(e, "Description")))
            if len(combos) > 1:
                self.note("info", "nat", f"NAT rule '{n}' lists several networks/services/interfaces; read as {len(combos)} NAT entries.")
            if kind == "dnat" and tsn:
                self.note("warn", "nat", f"NAT rule '{n}' translates source and destination at once; check the target "
                                         "applies both.")

    # ---- routes / VPN ----
    def routes(self):
        for e in self.all("UnicastRoute"):
            d, msk = _txt(e, "DestinationIP"), _txt(e, "Netmask")
            if _txt(e, "IPFamily").lower() == "ipv6" or ":" in d:
                self.note("warn", "routes", f"IPv6 route {d}/{msk} not converted (Ark converts IPv4 only).")
                continue
            if _on(_txt(e, "Blackhole")):
                self.note("warn", "routes", f"Blackhole route {d}/{msk} not converted; add it by hand.")
                continue
            try:
                dst = str(ipaddress.IPv4Network(model.to_cidr(d, msk or "32"), strict=False))
            except ValueError:
                self.note("warn", "routes", f"Route {d}/{msk} not converted: bad destination.")
                continue
            ad = _txt(e, "AdministrativeDistance") or _txt(e, "Distance") or "1"
            gw = _txt(e, "Gateway")
            ifc = _txt(e, "Interface")
            self.m["routes"].append(model.route(dst, gateway=gw, interface=self.ifname.get(ifc, ifc),
                                                distance=int(ad) if ad.isdigit() else 1,
                                                enabled=_on(_txt(e, "Status", "ON")), comment=_txt(e, "Description")))

    def vpns(self):
        prof = {_txt(p, "Name"): p for p in self.all("VPNProfile")}
        val = {a["name"]: a["value"] for a in self.m["addresses"]}
        for e in self.all("VPNIPSecConnection"):
            for c in e.findall("Configuration") or [e]:
                n = _txt(c, "Name")
                if not n:
                    continue
                p = prof.get(_txt(c, "Policy"))

                def algs(ph):
                    x = p.find(ph) if p is not None else None
                    return [f"{_txt(x, f'EncryptionAlgorithm{k}')}-{_txt(x, f'AuthenticationAlgorithm{k}')}"
                            for k in (1, 2, 3) if _txt(x, f"EncryptionAlgorithm{k}")] if x is not None else []
                ike = 1 if p is not None and _txt(p, "keyexchange").lower() == "ikev1" else 2
                self.m["vpns"].append({
                    "name": n, "interface": self.ifname.get(_txt(c, "LocalWANPort"), _txt(c, "LocalWANPort")),
                    "peer": _txt(c, "RemoteHost"), "ike": ike, "p1": algs("Phase1"), "p2": algs("Phase2"),
                    "dh": [x.text.strip() for x in p.findall("Phase1/SupportedDHGroups/DHGroup") if x.text] if p is not None else [],
                    "local": [val.get(x, x) for x in [(y.text or "").strip() for y in c.findall("LocalSubnet")] if x],
                    "remote": [val.get(x, x) for x in _items(c, "RemoteNetwork", "Network")],
                    "psk": _txt(c, "AuthenticationType").lower() == "presharedkey",
                    "comment": " ".join(x for x in (_txt(c, "ConnectionType"), _txt(c, "Description")) if x)})
                self.note("info", "vpn", f"IPsec connection '{n}' read as a summary only (pre-shared keys and "
                                         "certificates are never taken from the export).")


# =====================================================================================================================
# write
# =====================================================================================================================
def E(tag, *kids, **attrs):
    """Element builder: str -> text, Element/list -> children, None -> skipped."""
    e = ET.Element(tag, attrs)
    for k in kids:
        if k is None:
            continue
        if isinstance(k, ET.Element):
            e.append(k)
        elif isinstance(k, (list, tuple)):
            e.extend(x for x in k if x is not None)
        else:
            e.text = str(k)
    return e


def _lst(container, item, names):
    return E(container, [E(item, x) for x in names]) if names else None


def write(m, opts=None):
    return _Writer(m, opts or {}).run()


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts = m, opts
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port") or "").strip()}
        self.notes, self.renames = [], []
        self.out = {t: [] for t in ORDER}
        self.taken = {"net": set(RESERVED_NET), "svc": set(RESERVED_SVC), "rule": set(), "nat": set(), "zone": set()}
        self.host_type = {}           # Sophos network name -> IP | Network | IPRange | FQDN | group
        self.by_ip = {}               # "10.0.0.1" -> existing IPHost name of HostType IP
        self.net, self.svc = {}, {}   # model name -> [Sophos names] | ANY | None
        self.tainted = set()
        self.vip = {}                 # NAT name -> (public Sophos names, NAT rule name, port info) (FortiGate-style rules)
        self.real = {}                # real address model name -> [(public names, in_if, NAT rule name, port info)] (ASA)
        self.fwd_warned = set()
        self.dnat_used, self.dnats = set(), []
        self.emitted, self.synth = [], {}
        self.stats = {}

    def note(self, level, area, msg):
        self.notes.append({"level": level, "area": area, "msg": msg})

    def name(self, ns, name, limit):
        n = model.safe_name(str(name or "").strip().lstrip("#(,") or "obj", limit, self.taken[ns], bad=_BAD)
        if n != name:
            self.renames.append(f"{name} -> {n}")
        return n

    def run(self):
        self.interfaces()
        self.addresses()
        self.services()
        self.nat()
        self.rules()
        for n in self.dnats:
            if n not in self.dnat_used:
                self.note("warn", "nat", f"No firewall rule allows traffic to the public address of DNAT '{n}': the "
                                         "port forward will not pass traffic until a rule allows it (destination = the "
                                         "public address, destination zone = the server's zone).")
        if self.out["NATRule"]:
            self.note("info", "nat", "NAT rules are added at the bottom of the Sophos NAT list in source order. If the box "
                                     "already has masquerade rules (e.g. 'Default SNAT IPv4'), move the imported rules above them.")
        self.routes()
        for v in self.m.get("vpns", []):
            self.note("warn", "vpn", f"IPsec VPN '{v['name']}' (peer {v.get('peer') or '?'}) was not converted: create it on "
                                     "the Sophos box by hand (pre-shared keys and certificates are never in backups).")
        self.shadow()
        if self.renames:
            self.note("info", "names", f"Renamed {len(self.renames)} object(s) to fit Sophos name rules (no commas, "
                                       "'#', '/', quotes; 50 chars for services, 60 for others; built-in names avoided): "
                                       + "; ".join(self.renames) + ".")
        root = E("Configuration", APIVersion=str(self.opts.get("api_version") or API_VERSION), IPS_CAT_VER="0")
        for t in ORDER:
            root.extend(self.out[t])
        ET.indent(root, "  ")
        xml = '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
        for p in check(xml, self.ext_ports):
            self.note("error", "check", "Internal reference check failed (please report): " + p)
        data = xml.encode("utf-8")
        st = {t: len(v) for t, v in self.out.items()}
        st.update(self.stats)
        return {"files": [{"name": "Entities.xml", "content": xml, "kind": "import"},
                          {"name": "sophos-import.tar", "content": tar_bytes(data), "kind": "import"}],
                "notes": self.notes, "stats": st}

    # ---- interfaces and zones ----
    def zone_name(self, z):
        z = str(z or "").strip()
        if z.lower() in BUILTIN_ZONES:
            return BUILTIN_ZONES[z.lower()]
        if z.lower() in ("local", "any"):
            return None
        n = re.sub(r"[^A-Za-z0-9_]", "_", z)[:60]
        if not re.match(r"[A-Za-z1-9]", n):
            n = ("Z" + n)[:60]
        return n

    def interfaces(self):
        by = {i["name"]: i for i in self.m["interfaces"]}
        self.if_zone, self.if_port, owner, zone_type, zmembers, access = {}, {}, {}, {}, {}, []
        renamed, manual, written, vlan_on = set(), {}, set(), {}     # manual: port -> source iface not created here
        n_if = 0
        for name, row in self.ifmap.items():
            i = by.get(name)
            port = str(row["port"]).strip()
            if i is None:
                self.note("warn", "interfaces", f"The interface map names '{name}', which is not in the source config; ignored.")
                continue
            if re.search(r"['\"<>#%/\\,]", port) or len(port) > 58:
                self.note("error", "interfaces", f"Target port name '{port}' (for {name}) is not a valid Sophos interface "
                                                 "name; the interface and everything on it are left out.")
                continue
            if not str(row.get("zone") or "").strip():
                self.note("error", "interfaces", f"No Sophos zone given for '{name}' (port {port}); the interface and "
                                                 "everything on it are left out. Pick a zone in the interface map.")
                continue
            zone = self.zone_name(row.get("zone"))
            if zone is None:
                self.note("error", "interfaces", f"'{row.get('zone')}' cannot be an interface zone on Sophos ({name}); "
                                                 "the interface and everything on it are left out.")
                continue
            if zone not in BUILTIN_ZONES.values() and zone != str(row.get("zone")).strip() and zone not in renamed:
                renamed.add(zone)
                self.note("info", "zones", f"Zone '{row.get('zone')}' renamed '{zone}' (Sophos zone names: letters, digits, _).")
            if port.lower() in owner:
                first = owner[port.lower()]
                if self.if_zone[first] != zone:
                    self.note("error", "interfaces", f"Port {port} is mapped from both '{first}' and '{name}' with different "
                                                     f"zones; '{name}' uses zone {self.if_zone[first]}.")
                    zone = self.if_zone[first]
                self.note("warn", "interfaces", f"Port {port} is mapped from both '{first}' and '{name}'; only the "
                                                f"address of '{first}' is written.")
                self.if_zone[name], self.if_port[name] = zone, port
                zmembers.setdefault(zone, []).append(name)
                continue
            owner[port.lower()] = name
            self.if_zone[name], self.if_port[name] = zone, port
            zmembers.setdefault(zone, []).append(name)
            if zone not in BUILTIN_ZONES.values():
                zone_type.setdefault(zone, "DMZ" if (i.get("role") or "").lower() == "dmz" else "LAN")
            if i.get("access"):
                access.append(f"{name}: {' '.join(i['access'])}")
            vm = re.fullmatch(r"(.+)\.(\d{1,4})", port)
            kind = i.get("kind", "physical")
            if kind in ("aggregate", "tunnel", "loopback", "other"):
                self.note("warn", "interfaces", f"'{name}' ({i.get('description') or kind}) is not created on Sophos: create {port} by hand"
                          + (f" (members {', '.join(i.get('members') or [])})" if kind == "aggregate" else "")
                          + (f" with {i['ip']}" if i.get("ip") else "") + f". Rules still use its zone {zone}.")
                manual[port] = f"'{name}' is a {kind} on the source"
                continue
            ipv4 = self.ipv4(i)
            if vm or kind == "vlan":
                parent, vid = (vm.group(1), int(vm.group(2))) if vm else (self.if_port.get(i.get("parent"), ""), i.get("vlan"))
                if not parent or not vid or not 1 <= int(vid) <= 4094:
                    self.note("error", "interfaces", f"VLAN '{name}': no parent port or VLAN id for {port}; left out.")
                    del self.if_port[name], owner[port.lower()]     # routes/NAT on it then get their own note
                    continue
                hw = f"{parent}.{vid}"
                if kind == "vlan" and i.get("vlan") and int(i["vlan"]) != int(vid):
                    self.note("warn", "interfaces", f"VLAN '{name}' had tag {i['vlan']} on the source; it becomes tag {vid} ({hw}).")
                self.out["VLAN"].append(E("VLAN", E("Zone", zone), E("Interface", parent), E("Hardware", hw), E("Name", hw),
                                          E("InterfaceStatus", "OFF"), E("VLANID", str(vid)), ipv4,
                                          E("IPv6Configuration", "Disable"), E("IPv6Assignment", "Static"),
                                          E("Status", "Disabled"), transactionid=""))
                self.if_port[name] = hw
                vlan_on.setdefault(parent, []).append(hw)
            else:
                if kind == "vlan":
                    self.note("warn", "interfaces", f"VLAN '{name}' (tag {i.get('vlan')}) is mapped to untagged port {port}.")
                self.out["Interface"].append(E(
                    "Interface", E("Hardware", port), E("Name", port), E("InterfaceStatus", "OFF"), E("NetworkZone", zone),
                    ipv4, E("IPv6Configuration", "Disable"), E("IPv6Assignment", "Static"),
                    E("InterfaceSpeed", "Auto Negotiate"), E("AutoNegotiation", "Enable"), E("FEC", "Off"),
                    E("BreakoutMembers", "0"), E("BreakoutSource", ""), E("MTU", "1500"),
                    E("MSS", E("OverrideMSS", "Disable"), E("MSSValue", "1460")), E("Status", "Disabled"),
                    E("MACAddress", "Default"), transactionid=""))
                written.add(port)
            n_if += 1
        self.ext_ports = set(manual)              # ports this file uses but does not create (check() trusts them)
        for parent, vl in vlan_on.items():
            if parent in written:
                continue
            self.ext_ports.add(parent)
            self.note("warn", "interfaces", f"VLAN(s) {', '.join(vl)} sit on {parent}, which this import does not create"
                      + (f" ({manual[parent]}): create {parent} on Sophos BEFORE the import" if parent in manual else
                         ": it must already exist on the Sophos box") +
                      ", or these VLANs and every route and NAT rule on them fail to import.")
        for z, t in zone_type.items():
            self.out["Zone"].append(E("Zone", E("Name", z), E("Type", t), E("Description", "Created by Ark migration"),
                                      E("ApplianceAccess", E("AdminServices", E("HTTPS", "Disable"), E("SSH", "Disable")),
                                        E("NetworkServices", E("DNS", "Enable"), E("Ping", "Enable"))), transactionid=""))
            self.note("info", "zones", f"Custom zone '{z}' (type {t}) created with device access limited to ping and DNS; "
                                       "review it under Network > Zones.")
        if "WiFi" in zmembers:
            self.note("warn", "zones", "Zone 'WiFi' is assumed to be the built-in wireless zone; its exact name is not "
                                       "confirmed by Sophos documentation. Check it exists on the target before import.")
        if n_if:
            self.note("warn", "interfaces", f"{n_if} interface(s)/VLAN(s) are imported switched OFF (as Sophos's own "
                                            "migration tool does). Check address and zone, then turn each one on in "
                                            "Network > Interfaces. Changing the port that carries management can lock you out.")
        for z, mem in zmembers.items():
            if len(mem) > 1:
                self.note("warn", "zones", f"Sophos zone {z} holds {', '.join(mem)}, which were separate interfaces on the "
                                           "source. Rules match per zone, so a rule written for one of them now also "
                                           "matches the others (and traffic between them).")
        if access:
            self.note("info", "interfaces", "Device access (ping/https/ssh...) is set per zone on Sophos and was not "
                                            "converted: " + "; ".join(access) + ".")
        self.zmembers = zmembers

    def ipv4(self, i):
        mode = i.get("mode", "static")
        if mode == "dhcp":
            return [E("IPv4Configuration", "Enable"), E("IPv4Assignment", "DHCP")]
        if mode == "pppoe":
            self.note("warn", "interfaces", f"'{i['name']}' uses PPPoE: set it up by hand (credentials are not in backups).")
            return [E("IPv4Configuration", "Disable")]
        if i.get("ip"):
            try:
                ip = ipaddress.IPv4Interface(i["ip"])
                return [E("IPv4Configuration", "Enable"), E("IPv4Assignment", "Static"), E("IPAddress", str(ip.ip)),
                        E("Netmask", str(ip.netmask))]
            except ValueError:
                self.note("warn", "interfaces", f"'{i['name']}': address '{i['ip']}' is not IPv4; written without an address.")
        return [E("IPv4Configuration", "Disable")]

    # ---- addresses ----
    def addresses(self):
        self.addr = {a["name"]: a for a in self.m["addresses"]}
        self.agroups = {g["name"]: g for g in self.m["addr_groups"]}
        for a in self.m["addresses"]:
            self.net[a["name"]] = self.host(a)
        for g in self.m["addr_groups"]:
            self.net[g["name"]] = self.addr_group(g)

    def host(self, a):
        t, v = a.get("type"), str(a.get("value") or "").strip()
        nm, desc = a["name"], (a.get("comment") or "")[:255]
        try:
            if t == "any":
                return ANY
            if t in ("host", "subnet", "range") and ":" in v:
                raise ValueError("IPv6 (Ark writes IPv4 only)")
            if t == "subnet":
                net = ipaddress.IPv4Network(v, strict=False)
                if net.prefixlen == 0:
                    return ANY
                if net.prefixlen == 32:
                    t, v = "host", str(net.network_address)
            if t == "host":
                ip = str(ipaddress.IPv4Address(v.split("/")[0]))
                s = self.name("net", nm, 60)
                self.out["IPHost"].append(E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", "IPv4"),
                                            E("IPAddress", ip), E("HostType", "IP"), transactionid=""))
                self.host_type[s] = "IP"
                self.by_ip.setdefault(ip, s)
            elif t == "subnet":
                s = self.name("net", nm, 60)
                self.out["IPHost"].append(E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", "IPv4"),
                                            E("IPAddress", str(net.network_address)), E("Subnet", str(net.netmask)),
                                            E("HostType", "Network"), transactionid=""))
                self.host_type[s] = "Network"
            elif t == "range":
                lo, hi = [ipaddress.IPv4Address(x.strip()) for x in v.split("-")]
                if lo > hi:
                    raise ValueError("start after end")
                s = self.name("net", nm, 60)
                self.out["IPHost"].append(E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", "IPv4"),
                                            E("StartIPAddress", str(lo)), E("EndIPAddress", str(hi)), E("HostType", "IPRange"),
                                            transactionid=""))
                self.host_type[s] = "IPRange"
            elif t == "fqdn":
                if not sfos_fqdn(v):
                    raise ValueError("Sophos accepts only names with at least one dot, labels of letters, digits, '_' "
                                     "and inner '-', and an optional leading '*.'")
                s = self.name("net", nm, 60)
                self.out["FQDNHost"].append(E("FQDNHost", E("Name", s), E("Description", desc), E("FQDN", v), transactionid=""))
                self.host_type[s] = "FQDN"
            elif t == "geo":
                raise ValueError("country object (Sophos country groups use their own country names)")
            else:
                raise ValueError(f"type '{t}' has no Sophos equivalent")
            return [s]
        except (ValueError, IndexError) as ex:
            self.note("warn", "addresses", f"Address '{nm}' ({t} {v}) not converted: {ex}.")
            return None

    def addr_group(self, g):
        ip, fq, miss = [], [], []
        for leaf in model.flatten(g["name"], self.agroups):
            if leaf == ANY:
                return ANY
            r = self.net.get(leaf) if leaf in self.addr else None
            if r == ANY:
                return ANY
            if not r:
                miss.append(leaf)
                continue
            for s in r:
                (fq if self.host_type.get(s) == "FQDN" else ip).append(s)
        ip, fq = list(dict.fromkeys(ip)), list(dict.fromkeys(fq))
        if miss:
            self.tainted.add(g["name"])
            self.note("warn", "addresses", f"Group '{g['name']}': member(s) {', '.join(miss)} not converted, written without them.")
        if not ip and not fq:
            self.note("warn", "addresses", f"Group '{g['name']}' not written: no member could be converted (Sophos "
                                           "groups cannot be empty).")
            return None
        out, desc = [], (g.get("comment") or "")[:255]
        if ip:
            s = self.name("net", g["name"], 60)
            self.out["IPHostGroup"].append(E("IPHostGroup", E("Name", s), E("Description", desc), E("IPFamily", "IPv4"),
                                             _lst("HostList", "Host", ip), transactionid=""))
            self.host_type[s] = "group"
            out.append(s)
        if fq:
            s = self.name("net", g["name"] + ("_fqdn" if ip else ""), 60)
            self.out["FQDNHostGroup"].append(E("FQDNHostGroup", E("Name", s), E("Description", desc),
                                               _lst("FQDNHostList", "FQDNHost", fq), transactionid=""))
            self.host_type[s] = "group"
            out.append(s)
            if ip:
                self.note("info", "addresses", f"Group '{g['name']}' mixes IP and FQDN members: written as IP group "
                                               f"'{out[0]}' and FQDN group '{s}' (Sophos keeps them apart).")
        return out

    # ---- services ----
    def services(self):
        self.svcs = {s["name"]: s for s in self.m["services"]}
        self.sgroups = {g["name"]: g for g in self.m["svc_groups"]}
        for s in self.m["services"]:
            self.svc[s["name"]] = self.service(s)
        for g in self.m["svc_groups"]:
            self.svc[g["name"]] = self.svc_group(g)

    def service(self, s):
        p, nm = s.get("proto"), s["name"]
        try:
            if p == "any" or (p == "ip" and not s.get("ipproto")):
                return ANY
            if p in ("tcp", "udp", "tcp-udp"):
                def rngs(lst, what):
                    out = []
                    for x in lst or [[1, 65535]]:
                        lo, hi = int(x[0]), int(x[-1])
                        lo = max(lo, 1)                      # port 0 is not valid on Sophos and carries no traffic
                        if not 1 <= lo <= hi <= 65535:
                            raise ValueError(f"{what} port range {x}")
                        out.append(f"{lo}" if lo == hi else f"{lo}:{hi}")
                    return out
                dst, src = rngs(s.get("dst"), "destination"), rngs(s.get("src"), "source")
                protos = ["TCP", "UDP"] if p == "tcp-udp" else [p.upper()]
                det = [E("ServiceDetail", E("SourcePort", sp), E("DestinationPort", dp), E("Protocol", pr))
                       for pr in protos for dp in dst for sp in src]
                typ = "TCPorUDP"
            elif p in ("icmp", "icmp6"):
                v6 = p == "icmp6"
                t, c = s.get("icmp_type"), s.get("icmp_code")
                if t is None or t == -1:
                    det, typ = [E("ServiceDetail", E("ProtocolName", IP_PROTOS[58 if v6 else 1]))], "IP"
                else:
                    tn, codes = (ICMP6 if v6 else ICMP4).get(int(t), (None, {}))
                    cn = ANY_CODE if c is None or c == -1 else codes.get(int(c))
                    if not tn or not cn or (cn == ANY_CODE and c not in (None, -1)):
                        raise ValueError(f"ICMP{'v6' if v6 else ''} type {t} code {c} has no Sophos name")
                    k = "ICMPv6" if v6 else "ICMP"
                    det, typ = [E("ServiceDetail", E(k + "Type", tn), E(k + "Code", cn))], k
            elif p == "ip":
                n = int(s["ipproto"])
                if not 0 < n <= 255:
                    raise ValueError(f"protocol number {n}")
                det, typ = [E("ServiceDetail", E("ProtocolName", IP_PROTOS[n]))], "IP"
            else:
                raise ValueError(f"protocol '{p}' has no Sophos service type")
        except (ValueError, TypeError, KeyError) as ex:
            self.note("warn", "services", f"Service '{nm}' not converted: {ex}.")
            return None
        n = self.name("svc", nm, 50)
        self.out["Services"].append(E("Services", E("Name", n), E("Type", typ), E("ServiceDetails", det), transactionid=""))
        return [n]

    def svc_group(self, g):
        mem, miss = [], []
        for leaf in model.flatten(g["name"], self.sgroups):
            r = ANY if leaf == ANY else self.svc.get(leaf) if leaf in self.svcs else None
            if r == ANY:
                return ANY
            (mem.extend(r) if r else miss.append(leaf))
        mem = list(dict.fromkeys(mem))
        if miss:
            self.tainted.add(g["name"])
            self.note("warn", "services", f"Service group '{g['name']}': member(s) {', '.join(miss)} not converted, "
                                          "written without them.")
        if not mem:
            self.note("warn", "services", f"Service group '{g['name']}' not written: no member could be converted.")
            return None
        n = self.name("svc", g["name"], 50)
        self.out["ServiceGroup"].append(E("ServiceGroup", E("Name", n), E("Description", (g.get("comment") or "")[:255]),
                                          _lst("ServiceList", "Service", mem), transactionid=""))
        return [n]

    # ---- shared lookups ----
    def members(self, x):
        """Source interfaces behind an interface/zone name."""
        if x in self.if_zone or any(i["name"] == x for i in self.m["interfaces"]):
            return [x]
        z = next((z for z in self.m["zones"] if z["name"] == x), None)
        return list(z["interfaces"]) if z else [x]

    def zones_for(self, ifs):
        """-> (Sophos zones | None for any, source interfaces | None, unmapped names)."""
        if not ifs or ANY in ifs:
            return None, None, []
        mem, zs, miss = [], set(), []
        for x in ifs:
            got = self.members(x)
            if not got:
                miss.append(x)
            mem += got
        for i in mem:
            (zs.add(self.if_zone[i]) if i in self.if_zone else miss.append(i))
        return zs, set(mem), miss

    def ports_for(self, x):
        """Sophos ports for a NAT/route interface: None = any, [] = not mapped."""
        if not x or x == ANY:
            return None
        return list(dict.fromkeys(self.if_port[i] for i in self.members(x) if i in self.if_port))

    def net_ref(self, v, iface=""):
        """Model address name / literal IP / 'interface' -> Sophos names, ANY or None."""
        v = str(v or "").strip()
        if v in ("", ANY):
            return ANY
        if v in self.net:
            return self.net[v]
        if v == "interface":
            src = next((i for i in self.members(iface) if i in self.if_port), None) if iface and iface != ANY else None
            i = next((x for x in self.m["interfaces"] if x["name"] == src), None)
            if not i or not i.get("ip"):
                return None
            v = i["ip"].split("/")[0]
            if v in self.by_ip:
                return [self.by_ip[v]]
            return self.host({"name": f"{self.if_port[src]}_address", "type": "host", "value": v,
                              "comment": f"address of {src} (interface NAT)"})
        t, val = model.classify(v)
        if t not in ("host", "subnet", "range"):
            return None
        if t == "host" and val in self.by_ip:
            return [self.by_ip[val]]
        if val not in self.synth:
            self.synth[val] = self.host({"name": re.sub(_BAD, "_", f"ip_{val}"), "type": t, "value": val,
                                         "comment": "created for NAT"})
        return self.synth[val]

    def one(self, v, kinds, iface=""):
        r = self.net_ref(v, iface)
        return r[0] if isinstance(r, list) and len(r) == 1 and self.host_type.get(r[0]) in kinds else None

    def nat_svc(self, proto, port):
        """NAT service for (proto, '80' | '80-90'): [name], ANY or None."""
        proto, port = str(proto or "").lower(), str(port or "").strip()
        if not proto and not port:
            return ANY
        r = _rng(port or "1-65535")
        if proto not in ("tcp", "udp", "tcp-udp") or not r:
            return None
        lo, hi = max(r[0], 1), r[1]
        key = f"NAT_{proto.upper().replace('-', '')}_{lo}" + (f"-{hi}" if hi != lo else "")
        if key in self.svc:
            return self.svc[key]
        for s in self.m["services"]:                 # reuse an identical service that is already written
            if s["proto"] == proto and not s.get("src") and [list(x) for x in s.get("dst") or []] == [[lo, hi]] \
                    and isinstance(self.svc.get(s["name"]), list):
                return self.svc[s["name"]]
        self.svc[key] = self.service(model.svc(key, proto, dst=[[lo, hi]], comment="created for NAT"))
        return self.svc[key]

    # ---- NAT ----
    def natrule(self, name, enabled, comment, src=ANY, dst=ANY, svcs=ANY, ins=None, outs=None, ts="Original",
                td="Original", tsv="Original", link="None"):
        n = self.name("nat", name, 60)
        lst = lambda c, i, v: None if v in (ANY, None) else _lst(c, i, v)
        self.out["NATRule"].append(E(
            "NATRule", E("Name", n), E("Description", (comment or "")[:255]), E("IPFamily", "IPv4"),
            E("Status", "Enable" if enabled else "Disable"), E("Position", "Bottom"), E("LinkedFirewallrule", link),
            lst("OriginalSourceNetworks", "Network", src), lst("OriginalDestinationNetworks", "Network", dst),
            lst("OriginalServices", "Service", svcs), lst("InboundInterfaces", "Interface", ins),
            lst("OutboundInterfaces", "Interface", outs), E("TranslatedSource", ts), E("TranslatedDestination", td),
            E("TranslatedService", tsv), E("OverrideInterfaceNATPolicy", "Disable"), transactionid=""))
        return n

    def nat(self):
        vendor = self.m.get("vendor", "")
        for n in self.m.get("nat", []):
            kind, nm = n.get("kind"), n.get("name") or "nat"
            tag = f"NAT '{nm}'"
            ins, outs = self.ports_for(n.get("in_if")), self.ports_for(n.get("out_if"))
            if ins == [] or outs == []:
                self.note("warn", "nat", f"{tag} not converted: its interface ({n.get('in_if') if ins == [] else n.get('out_if')}) "
                                         "is not mapped to a Sophos port.")
                continue
            if kind == "static":
                if n.get("orig_src") not in ("", ANY, None) and n.get("trans_src") not in ("", None):
                    real, pub, real_if, pub_if = n["orig_src"], n["trans_src"], n.get("in_if"), n.get("out_if")
                    rport, pport = n.get("orig_port"), n.get("trans_port")
                elif n.get("orig_dst") not in ("", ANY, None) and n.get("trans_dst") not in ("", None):
                    pub, real, pub_if, real_if = n["orig_dst"], n["trans_dst"], n.get("in_if"), n.get("out_if")
                    pport, rport = n.get("orig_port"), n.get("trans_port")
                else:
                    self.note("error", "nat", f"{tag} (static) not converted: cannot tell the real and public address apart.")
                    continue
                pubn, realn = self.one(pub, ("IP",), pub_if), self.one(real, ("IP",), real_if)
                if not pubn or not realn:
                    self.note("error", "nat", f"{tag} (static) not converted: Sophos 1:1 NAT here needs single IP hosts "
                                              f"({pub} -> {real}); ranges and networks would load-balance instead.")
                    continue
                osv, tsv = self.nat_svc(n.get("proto"), pport), self.nat_svc(n.get("proto"), rport) if rport else ANY
                if osv is None or tsv is None:
                    self.note("error", "nat", f"{tag} (static) not converted: port mapping {n.get('proto')} {pport}->{rport} "
                                              "cannot be expressed.")
                    continue
                pin = self.ports_for(pub_if)
                dn = self.natrule(f"{nm}_in", n.get("enabled", True), n.get("comment"), dst=[pubn], svcs=osv, ins=pin,
                                  td=realn, tsv="Original" if tsv == ANY or tsv == osv else tsv[0])
                self.dnats.append(dn)
                if rport:
                    self.note("info", "nat", f"{tag} (static with ports) written as a port forward only; the reverse "
                                             "source NAT for that port is not created.")
                else:
                    sn = self.natrule(f"{nm}_out", n.get("enabled", True), n.get("comment"), src=[realn], outs=pin, ts=pubn)
                    self.note("info", "nat", f"{tag} (1:1 static) written as two Sophos NAT rules: '{dn}' (DNAT) and "
                                             f"'{sn}' (SNAT for traffic the server starts).")
                self.remember(nm, n, [pubn], real, pub_if, vendor, pport, rport)
            elif kind == "dnat":
                pubr = self.net_ref(n.get("orig_dst"), n.get("in_if"))
                realn = self.one(n.get("trans_dst"), ("IP",), n.get("out_if"))
                if not pubr or pubr == ANY or not realn:
                    self.note("error", "nat", f"{tag} (DNAT) not converted: it needs a public address and ONE internal "
                                              f"IP host ({n.get('orig_dst')} -> {n.get('trans_dst')}).")
                    continue
                osv = self.nat_svc(n.get("proto"), n.get("orig_port"))
                tsv = self.nat_svc(n.get("proto"), n.get("trans_port")) if n.get("trans_port") and n.get("trans_port") != n.get("orig_port") else ANY
                src = self.net_ref(n.get("orig_src"))
                ts = "Original" if not n.get("trans_src") else "MASQ" if n["trans_src"] == "interface" else self.one(n["trans_src"], ("IP", "IPRange"))
                if osv is None or tsv is None or src is None or ts is None:
                    self.note("error", "nat", f"{tag} (DNAT) not converted: service/source/translated-source cannot be expressed.")
                    continue
                # no OutboundInterfaces on a DNAT: Sophos's own NAT template sets it only for source NAT
                self.dnats.append(self.natrule(nm, n.get("enabled", True), n.get("comment"), src=src, dst=pubr, svcs=osv,
                                               ins=ins, ts=ts, td=realn, tsv="Original" if tsv == ANY else tsv[0]))
                self.remember(nm, n, pubr, n.get("trans_dst"), n.get("in_if"), vendor, n.get("orig_port"), n.get("trans_port"))
            elif kind in ("snat", "identity"):
                src, dst = self.net_ref(n.get("orig_src")), self.net_ref(n.get("orig_dst"))
                svcs = self.nat_svc(n.get("proto"), n.get("orig_port"))
                if kind == "snat":
                    t = n.get("trans_src") or ""
                    ts = "MASQ" if t == "interface" else self.one(t, ("IP", "IPRange"), n.get("out_if")) if t else None
                else:
                    ts = "Original"
                if src is None or dst is None or svcs is None or ts is None:
                    self.note("error", "nat", f"{tag} ({kind}) not converted: an address/service/pool cannot be expressed "
                                              f"(source {n.get('orig_src')}, translated {n.get('trans_src') or '-'}).")
                    continue
                if kind == "snat" and n.get("trans_port"):
                    self.note("warn", "nat", f"{tag}: source port translation ({n['trans_port']}) is not converted.")
                self.natrule(nm, n.get("enabled", True), n.get("comment"), src=src, dst=dst, svcs=svcs, ins=ins, outs=outs, ts=ts)
                if kind == "identity":
                    self.note("warn", "nat", f"{tag} (no-NAT / exemption) written as a rule that translates nothing. "
                                             "Sophos applies the first matching NAT rule: keep it above masquerade rules.")
            else:
                self.note("warn", "nat", f"{tag}: NAT kind '{kind}' is not supported; not converted.")

    def remember(self, nm, n, pub, real, in_if, vendor, pport="", rport=""):
        info = (str(n.get("proto") or "tcp").lower(), str(pport), str(rport or pport)) if pport else None
        self.vip[nm] = (pub, self.dnats[-1], info)
        if vendor == "asa" and real:                   # ASA ACLs name the real address, by object or by 'host IP'
            for k in (real, self.host_key(real)):
                if k:
                    self.real.setdefault(k, []).append((pub, in_if, self.dnats[-1], info))

    def fwd(self, rule, dn, pub, info):
        """Does the rule pass port forward `dn` on Sophos, which matches the PUBLIC address and port? -> 'ok', 'no' (the
        rule is about other ports) or 'bad' (it names the server port of a forward that changes the port: warned)."""
        if not info or rule["svc"] == ANY:
            return "ok"
        have = self.sset(rule["services"])

        def cov(port):
            r = _rng(port)
            return bool(r) and self.scov(have, ({"_p"}, [model.svc("_p", info[0], dst=[list(r)])]))
        if cov(info[1]):
            return "ok"
        if info[2] == info[1] or not cov(info[2]):
            return "no"
        if (rule["tag"], dn) not in self.fwd_warned:
            self.fwd_warned.add((rule["tag"], dn))
            self.note("warn", "rules", f"{rule['tag']} allows port forward '{dn}' ({info[0]} {info[1]} on {', '.join(pub)} -> "
                                       f"{info[2]} on the server) but names the server port. Sophos matches rules on the "
                                       f"public address and port, so this rule does not pass the forwarded traffic: add "
                                       f"a rule for destination {', '.join(pub)} with {info[0]} {info[1]} by hand.")
        return "bad"

    def host_key(self, name):
        a = self.addr.get(name)
        if a is not None and a.get("type") == "host":
            return "ip:" + str(a.get("value"))
        return "ip:" + name if model.classify(str(name))[0] == "host" else ""

    # ---- rules ----
    def refs(self, names, table, rule=None):
        """-> (Sophos names or ANY, missing names, tainted names)."""
        out, miss, bad = [], [], []
        for x in names or [ANY]:
            if x == ANY:
                return ANY, [], []
            r = table.get(x)
            if r is None and rule is not None and x in self.vip:     # FortiGate-style: policy names the VIP
                r = self.vip[x][0]
            if r == ANY:
                return ANY, [], []
            if not r:
                miss.append(x)
                continue
            if x in self.tainted:
                bad.append(x)
            out += r
            if rule is not None:
                hits = self.real.get(x) or self.real.get(self.host_key(x)) or []
                for pub, in_if, dn, info in hits:                        # ASA-style: ACL names the real address
                    zs = rule["zs"]
                    zin = {self.if_zone[i] for i in self.members(in_if) if i in self.if_zone} if in_if and in_if != ANY else None
                    if (zs is None or zin is None or zin & zs) and self.fwd(rule, dn, pub, info) == "ok":
                        out += pub
        if rule is not None:                                             # rule names the public address
            for pub, label, info in self.vip.values():
                if any(p in out for p in pub) and self.fwd(rule, label, pub, info) == "ok":
                    self.dnat_used.add(label)
        return list(dict.fromkeys(out)), miss, bad

    def rules(self):
        prev, skipped, profiled, dis, guessed = None, 0, [], 0, []
        vendor = self.m.get("vendor", "")
        for r in self.m["rules"]:
            label = r.get("name") or f"rule {r.get('id')}"
            tag = f"Rule '{label}'" + (f" (id {r.get('id')})" if r.get("name") and r.get("id") else "")
            zs, os_, ms = self.zones_for(r.get("src_if"))
            zd, od, md = self.zones_for(r.get("dst_if"))
            if zs == set() or zd == set():
                self.note("warn", "rules", f"{tag} not converted: none of its {'source' if zs == set() else 'destination'} "
                                           f"interfaces ({', '.join(ms if zs == set() else md)}) are mapped to a Sophos port."
                                           + _block(r))
                skipped += 1
                continue
            if ms or md:
                self.note("info", "rules", f"{tag}: unmapped interface(s) {', '.join(ms + md)} left out of the rule.")
            src, m1, b1 = self.refs(r.get("src"), self.net)
            svc, m3, b3 = self.refs(r.get("services"), self.svc)
            dst, m2, b2 = self.refs(r.get("dst"), self.net, {"zs": zs, "svc": svc, "tag": tag, "services": r.get("services")})
            why = []
            if m1 or m2 or m3:
                if (m1 and src == []) or (m2 and dst == []) or (m3 and svc == []):
                    self.note("error", "rules", f"{tag} not converted: every entry of a source/destination/service list is "
                                                f"missing on the target ({', '.join(m1 + m2 + m3)})." + _block(r))
                    skipped += 1
                    continue
                why.append("objects not converted: " + ", ".join(m1 + m2 + m3))
            if b1 or b2 or b3:
                why.append("groups written without some members: " + ", ".join(b1 + b2 + b3))
            excl = []
            for key, val, cont, item in (("src_negate", src, "SourceNetworks", "Network"), ("dst_negate", dst, "DestinationNetworks", "Network")):
                if r.get(key):
                    if val == ANY:
                        why.append(f"negated '{cont}' of any matches nothing")
                    else:
                        excl.append(_lst(cont, item, val))
            if r.get("src_negate"):
                src = ANY
            if r.get("dst_negate"):
                dst = ANY
            if r.get("schedule") and str(r["schedule"]).lower() not in ("always", "all the time", "none", ""):
                why.append(f"schedule '{r['schedule']}' is not converted")
            if r.get("users"):
                why.append(f"user/group matching ({', '.join(r['users'])}) is not converted; recreate as a Sophos user rule")
            if r.get("guessed"):
                guessed.append(label)
            if r.get("profiles"):
                profiled.append(label)
            enabled = bool(r.get("enabled", True))
            if why and enabled:
                enabled = False
                dis += 1
                self.note("error", "rules", f"{tag} written DISABLED: " + "; ".join(why) + ". Fix it, then enable it." + _block(r))
            n = self.name("rule", label, 60)
            desc = " ".join(x for x in (f"[{vendor} {r.get('id')}]" if r.get("id") else "", r.get("comment") or "") if x)[:255]
            act = {"accept": "Accept", "reject": "Reject"}.get(r.get("action"), "Drop")
            self.out["FirewallRule"].append(E(
                "FirewallRule", E("Name", n), E("Description", desc), E("Status", "Enable" if enabled else "Disable"),
                E("Position", "After" if prev else "Top"), E("PolicyType", "Network"),
                E("After", E("Name", prev)) if prev else None,
                E("NetworkPolicy", E("Action", act), E("LogTraffic", "Enable" if r.get("log") else "Disable"),
                  _lst("SourceZones", "Zone", sorted(zs or [])), _lst("DestinationZones", "Zone", sorted(zd or [])),
                  None if src == ANY else _lst("SourceNetworks", "Network", src),
                  None if dst == ANY else _lst("DestinationNetworks", "Network", dst),
                  None if svc == ANY else _lst("Services", "Service", svc),
                  E("Exclusions", excl) if excl else None), transactionid=""))
            prev = n
            self.emitted.append({"name": n, "rule": r, "enabled": enabled, "zs": zs, "zd": zd, "os": os_, "od": od,
                                 "neg": bool(excl), "block": act != "Accept"})
            if r.get("nat"):
                self.linked_nat(r, n, enabled, src, dst, svc, bool(excl), tag)
        if guessed:
            self.note("warn", "rules", f"{len(guessed)} rule(s) got their destination zone from the routing table, not from "
                                       "the source config (ASA ACLs have no destination interface): " + ", ".join(guessed[:30])
                                       + ("..." if len(guessed) > 30 else "") + ". Check each destination zone.")
        if profiled:
            self.note("warn", "rules", f"Security profiles (antivirus, web filter, IPS, app control) were not carried over "
                                       f"for {len(profiled)} rule(s): " + ", ".join(profiled[:30])
                                       + ("..." if len(profiled) > 30 else "") + ". Set inspection on the Sophos rules.")
        self.stats.update(rules_skipped=skipped, rules_disabled=dis)

    def linked_nat(self, r, rname, enabled, src, dst, svc, neg, tag):
        pool = r.get("pool") or ""
        ts = "MASQ" if not pool else self.one(pool, ("IP", "IPRange"))
        if ts is None:
            self.note("error", "nat", f"{tag}: source NAT pool '{pool}' cannot be written as one Sophos IP host or range; "
                                      "the rule is written WITHOUT its NAT.")
            return
        outs = None
        if r.get("dst_if") and ANY not in r["dst_if"]:
            outs = list(dict.fromkeys(p for x in r["dst_if"] for p in (self.ports_for(x) or [])))
        self.natrule(f"{rname}_NAT", enabled, f"source NAT of rule {rname}", src=ANY if neg else src, dst=ANY if neg else dst,
                     svcs=ANY if neg else svc, outs=outs or None, ts=ts, link=rname)

    def shadow(self):
        """Warn when merging interfaces into one zone lets an earlier rule hide a later one with the other action."""
        R = [x for x in self.emitted if x["enabled"] and not x["neg"]]
        for x in R:                                   # leaf sets once per rule; pair checks are then set/int work
            r = x["rule"]
            x["a"] = (self.aset(r.get("src")), self.aset(r.get("dst")))
            x["s"] = self.sset(r.get("services"))
        cov = lambda a, b: a is None or (b is not None and b <= a)
        hits = 0
        for j, b in enumerate(R):
            for a in R[:j]:
                if a["block"] == b["block"] or not (cov(a["zs"], b["zs"]) and cov(a["zd"], b["zd"])):
                    continue
                if cov(a["os"], b["os"]) and cov(a["od"], b["od"]):
                    continue                                   # same on the source: not caused by the migration
                if self.acov(a["a"][0], b["a"][0]) and self.acov(a["a"][1], b["a"][1]) and self.scov(a["s"], b["s"]):
                    hits += 1
                    self.note("warn", "rules", f"Rule '{a['name']}' now hides rule '{b['name']}': on the source they were "
                                               "on different interfaces, on Sophos they share zones "
                                               f"({', '.join(sorted(b['zs'] or ['Any']))} -> {', '.join(sorted(b['zd'] or ['Any']))}) "
                                               f"and '{a['name']}' ({'drop' if a['block'] else 'accept'}) comes first and "
                                               f"matches all of '{b['name']}' ({'drop' if b['block'] else 'accept'}) traffic. "
                                               "Reorder the rules or use separate zones.")
                    break
        self.stats["shadowed_rules"] = hits

    def aset(self, names):
        """Addresses -> None (any) or (leaf names, {leaf: (lo, hi) int range or None}, [(lo, hi) of host/subnet leaves])."""
        if not names or ANY in names:
            return None
        leaves, rng = {y for x in names for y in model.flatten(x, self.agroups)}, {}
        for y in leaves:
            a = self.addr.get(y)
            if y == ANY or (a and a["type"] == "any"):
                return None
            n = model.network_of(a) if a else None       # a range becomes its covering network: safe for the hidden rule
            rng[y] = (int(n.network_address), int(n.broadcast_address)) if n else None
        return leaves, rng, [rng[y] for y in leaves if rng[y] and self.addr[y]["type"] in ("host", "subnet")]

    @staticmethod
    def acov(A, B):
        if A is None:
            return True
        if B is None:
            return False
        for y in B[0]:
            r = B[1][y]
            if y not in A[0] and not (r and any(lo <= r[0] and r[1] <= hi for lo, hi in A[2])):
                return False
        return True

    def sset(self, names):
        """Services -> None (any) or (leaf names, [leaf service dicts])."""
        if not names or ANY in names:
            return None
        leaves = {y for x in names for y in model.flatten(x, self.sgroups)}
        objs = [self.svcs[y] for y in leaves if y in self.svcs]
        if ANY in leaves or any(s["proto"] == "any" or (s["proto"] == "ip" and not s.get("ipproto")) for s in objs):
            return None
        return leaves, objs

    @staticmethod
    def scov(A, B):
        if A is None:
            return True
        if B is None:
            return False

        def inside(b, a):
            pa = {"tcp", "udp"} if a["proto"] == "tcp-udp" else {a["proto"]}
            pb = {"tcp", "udp"} if b["proto"] == "tcp-udp" else {b["proto"]}
            if not pb <= pa:
                return False
            if b["proto"] in ("tcp", "udp", "tcp-udp"):
                ra, rb = a.get("dst") or [[1, 65535]], b.get("dst") or [[1, 65535]]
                return (not a.get("src") or a.get("src") == b.get("src")) and                     all(any(x[0] <= y[0] and y[-1] <= x[-1] for x in ra) for y in rb)
            if b["proto"] in ("icmp", "icmp6"):
                return a.get("icmp_type") is None or (a["icmp_type"] == b.get("icmp_type") and
                                                       (a.get("icmp_code") is None or a["icmp_code"] == b.get("icmp_code")))
            return a.get("ipproto") == b.get("ipproto")
        by = {s["name"]: s for s in B[1]}
        for y in B[0]:
            if y not in A[0] and not (y in by and any(inside(by[y], a) for a in A[1])):
                return False
        return True

    # ---- routes ----
    def routes(self):
        n = 0
        for r in self.m.get("routes", []):
            tag = f"Route {r.get('dst')}"
            try:
                net = ipaddress.IPv4Network(str(r.get("dst")), strict=False)
            except ValueError:
                self.note("warn", "routes", f"{tag} not converted: not an IPv4 destination.")
                continue
            gw = str(r.get("gateway") or "").strip()
            if gw in ("0.0.0.0",):
                gw = ""
            if gw:
                try:
                    ipaddress.IPv4Address(gw)
                except ValueError:
                    self.note("warn", "routes", f"{tag} not converted: gateway '{gw}' is not an IPv4 address.")
                    continue
            ports = self.ports_for(r.get("interface"))
            if ports == []:
                self.note("warn", "routes", f"{tag} via {r.get('interface')} not converted: that interface is not mapped "
                                            "to a Sophos port.")
                continue
            if not gw and (not ports or len(ports) != 1):
                self.note("warn", "routes", f"{tag} not converted: it has no gateway and no single mapped interface.")
                continue
            dist = r.get("distance")
            self.out["UnicastRoute"].append(E(
                "UnicastRoute", E("IPFamily", "IPv4"), E("DestinationIP", str(net.network_address)), E("Netmask", str(net.netmask)),
                E("Gateway", gw), E("Interface", "" if gw else ports[0]), E("Distance", "0"),
                E("AdministrativeDistance", str(dist if isinstance(dist, int) and 0 <= dist <= 255 else 1)),
                E("Description", (r.get("comment") or "")[:255]), E("Status", "ON" if r.get("enabled", True) else "OFF"),
                E("Blackhole", "Disable"), transactionid=""))
            n += 1
        if n:
            self.note("info", "routes", f"{n} static route(s) are imported switched on; a default route takes effect as soon "
                                        "as its interface is up.")


# =====================================================================================================================
# helpers used by write() and the tests
# =====================================================================================================================
def tar_bytes(xml_bytes):
    """Import .tar with exactly one member, 'Entities.xml' (Sophos tool: Archive::Tar add_data('Entities.xml'))."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        ti = tarfile.TarInfo("Entities.xml")
        ti.size, ti.mode, ti.mtime = len(xml_bytes), 0o644, int(time.time())
        t.addfile(ti, io.BytesIO(xml_bytes))
    return buf.getvalue()


def check(xml_text, ports=()):
    """Closed-world check of a written Entities.xml: every name an entity uses is defined earlier in the file or is a
    verified built-in. `ports`: interfaces used but not created by the file (they must exist on the box beforehand).
    Also name limits. Returns a list of problems (empty = fine)."""
    root = ET.fromstring(xml_text)
    nets, svcs, zones, rules, prob = set(), set(), {"LAN", "WAN", "DMZ", "VPN", "WiFi"}, set(), []
    ports = set(ports)
    hosts_ip, hosts_fq, plain_svcs = set(), set(), set()

    def need(kind, have, names, who):
        prob.extend(f"{who}: unknown {kind} '{x}'" for x in names if x not in have)

    for e in root:
        n = _txt(e, "Name")
        who = f"{e.tag} '{n}'"
        if e.tag in ("Interface", "VLAN"):
            need("zone", zones, [_txt(e, "NetworkZone" if e.tag == "Interface" else "Zone")], who)
            if e.tag == "VLAN":
                need("parent port", ports, [_txt(e, "Interface")], who)
            ports.add(_txt(e, "Hardware"))
            continue
        if e.tag == "UnicastRoute":
            if _txt(e, "Interface"):
                need("port", ports, [_txt(e, "Interface")], "UnicastRoute")
            continue
        lim = 50 if e.tag in ("Services", "ServiceGroup") else 60
        if not n or len(n) > lim or "," in n or n[0] in "#(":
            prob.append(f"{who}: bad name (max {lim}, no commas, no leading # or ()")
        if e.tag == "Zone":
            if not re.fullmatch(r"[A-Za-z1-9][A-Za-z0-9_]{0,59}", n):
                prob.append(f"{who}: bad zone name")
            zones.add(n)
        elif e.tag in ("IPHost", "FQDNHost"):
            (hosts_fq if e.tag == "FQDNHost" else hosts_ip).add(n)
            nets.add(n)
        elif e.tag == "IPHostGroup":
            need("IP host", hosts_ip, _items(e, "HostList", "Host"), who)
            nets.add(n)
        elif e.tag == "FQDNHostGroup":
            need("FQDN host", hosts_fq, _items(e, "FQDNHostList", "FQDNHost"), who)
            nets.add(n)
        elif e.tag == "Services":
            svcs.add(n)
            plain_svcs.add(n)
        elif e.tag == "ServiceGroup":
            need("service (groups cannot nest)", plain_svcs, _items(e, "ServiceList", "Service"), who)
            svcs.add(n)
        elif e.tag == "FirewallRule":
            p = e.find("NetworkPolicy")
            if _txt(e, "Position") == "After":
                need("rule", rules, [_txt(e, "After/Name")], who)
            for base in (p, p.find("Exclusions") if p is not None else None):
                if base is None:
                    continue
                need("zone", zones | {"LOCAL"}, _items(base, "SourceZones", "Zone") + _items(base, "DestinationZones", "Zone"), who)
                need("network", nets, _items(base, "SourceNetworks", "Network") + _items(base, "DestinationNetworks", "Network"), who)
                need("service", svcs, _items(base, "Services", "Service"), who)
            rules.add(n)
        elif e.tag == "NATRule":
            if _txt(e, "LinkedFirewallrule") != "None":
                need("rule", rules, [_txt(e, "LinkedFirewallrule")], who)
            need("network", nets, _items(e, "OriginalSourceNetworks", "Network") + _items(e, "OriginalDestinationNetworks", "Network"), who)
            need("service", svcs, _items(e, "OriginalServices", "Service"), who)
            need("port", ports, _items(e, "InboundInterfaces", "Interface") + _items(e, "OutboundInterfaces", "Interface"), who)
            need("network", nets | {"Original", "MASQ"}, [_txt(e, "TranslatedSource")], who)
            need("network", nets | {"Original"}, [_txt(e, "TranslatedDestination")], who)
            need("service", svcs | {"Original"}, [_txt(e, "TranslatedService")], who)
            if e.find("NATMethod") is not None or e.find("HealthCheck") is not None:
                prob.append(f"{who}: NATMethod/HealthCheck must be left out on plain rules")
    return prob
