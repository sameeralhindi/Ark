"""Sophos Firewall (SFOS v18+) reader and writer for the vendor-neutral model (model.py).

read():  Entities.xml (str/bytes) or the export .tar (bytes) -> Model.
write(): Model -> Entities.xml + an import .tar holding exactly one member, 'Entities.xml'.

Strings and element shapes come from Sophos's own migration tool, github.com/sophos/Sophos-Migration-Utility-CLI
(read as text, not run): Protocols.pm (IP protocol names, ICMP/ICMPv6 type+code strings, typos on purpose: "these
are the exact strings SFOS is expecting for import"), tmpl/*.tmpl (Interface, VLAN, Alias, Host, IPHostGroup,
FQDNHostGroup, Services, ServiceGroup, FirewallRule, NAT, UnicastRoute) and migrate.pl (entity order, Top/After rule
positions, 'Any code' fallback, tar layout). Where the research notes disagree, docs/research/13 wins.

IPsec (docs/research/ipsec-sophos-sonicwall.md): site-to-site tunnels are written as VPNProfile + VPNIPSecConnection
(SiteToSite, policy-based, Status Inactive), key from opts["vpn_keys"] else a placeholder (Error mark, ledger partial).
Support row "IPsec site-to-site", Sophos as target: Partial - "policy-based site-to-site, imported inactive; key typed
on Review, else placeholder (any/any route-based by hand)".

IPv6 and dynamic routing (docs/research/sophos.md): IPv6 hosts/groups/rules/routes/interface addresses are read and
written (IPFamily IPv6; IPv6 Subnet / Netmask = prefix length; a group or rule holds one family, so mixed ones are split
'<name>_v6', ledger 'changed'); NAT66/NPTv6/NAT64 and DHCPv6/SLAAC addresses: note only. Entities.xml has no OSPF/BGP
(no such API entity): the reader leaves m["bgp"]/m["ospf"] None with a note, the writer puts a basic OSPF/BGP block in
sophos-routing.txt (console commands, kind "script", ledger 'partial': "OSPF" / "AS <asn>").
"""
import io, ipaddress, re, secrets, tarfile, time
import xml.etree.ElementTree as ET
import analyze, fortigate_ir, model, names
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
         "ServiceGroup", "VPNProfile", "VPNIPSecConnection", "FirewallRule", "NATRule"]
# IPsec values from the SFOS API (VPNProfile / VPNIPSecConnection pages, v21) and the Sophos tool's VPNProfile mapping
VPN_ENC = {"des": "DES", "3des": "3DES", "aes128": "AES128", "aes192": "AES192", "aes256": "AES256",
           "aes128gcm": "AES128GCM16", "aes256gcm": "AES256GCM16"}
VPN_HASH = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA2_256", "sha384": "SHA2_384", "sha512": "SHA2_512"}
DH = {1: "1(DH768)", 2: "2(DH1024)", 5: "5(DH1536)", 14: "14(DH2048)", 15: "15(DH3072)", 16: "16(DH4096)",
      17: "17(DH6144)", 18: "18(DH8192)", 19: "19(ecp256)", 20: "20(ecp384)", 21: "21(ecp521)", 25: "25(ecp192)",
      26: "26(ecp224)", 27: "27(ecp224bp)", 28: "28(ecp256bp)", 29: "29(ecp384bp)", 30: "30(ecp512bp)", 31: "31(curve25519)"}
VPN_POLICIES = {"Default Policy", "DefaultHeadOffice", "DefaultRemoteAccess", "AES128_MD5", "DefaultBranchOffice",
                "DefaultL2TP"}                    # built-in IPsec policies (API doc)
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


def _ipcls(v):
    """IPv4 / IPv6 host, network or range literal -> (type, value); ValueError for anything else."""
    v = v.strip()
    if ":" not in v:
        return model.classify(v)
    if "-" in v:
        lo, hi = (ipaddress.IPv6Address(x.strip()) for x in v.split("-", 1))
        if lo > hi:
            raise ValueError("start after end")
        return ("host", str(lo)) if lo == hi else ("range", f"{lo}-{hi}")
    n = ipaddress.IPv6Network(v, strict=False)
    return ("host", str(n.network_address)) if n.prefixlen == 128 else ("subnet", str(n))


def _vpn_prop(x, phase, ike):
    """A model proposal -> (Sophos encryption, authentication) or None when Sophos cannot take it. GCM: phase 1 only with
    IKEv2 and its PRF as authentication; phase 2 with SHA2_256: the API makes AuthenticationAlgorithm mandatory (MD5,
    SHA1, SHA2_*), and AES-GCM carries its own integrity, so the value is not used (the reader drops it again)."""
    p = fortigate_ir._prop(x, phase)
    if not p:
        return None
    enc, _, h = p.partition("-")
    e, a = VPN_ENC.get(enc), VPN_HASH.get(h.replace("prf", ""), "")
    gcm = "GCM" in (e or "")
    if not e or gcm and phase == 1 and (ike == 1 or not a) or not gcm and not a:
        return None
    return e, "SHA2_256" if gcm and phase == 2 else a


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
        m["bgp"] = m["ospf"] = None              # not in Entities.xml (no OSPF/BGP/RIP entity in the API): routing console only
        used = any((x.text or "").strip().upper() in ("BGP", "OSPF") for x in root.iter("Service"))
        self.note("warn" if used else "info", "routes", ("Rules here use BGP/OSPF, but t" if used else "T") +
                  "he Sophos export holds no dynamic routing (OSPF, BGP, RIP live in the routing console): if the box runs "
                  "any, copy it from the console (Route configuration, 'show running-config') and set it up by hand.")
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

        v6dyn, v6bad = [], []

        def ip6(e, hw):
            """Static IPv6 'addr/prefix' or "" (API: IPv6Address + Prefix on Interface, IPv6Prefix on VLAN)."""
            if _txt(e, "IPv6Configuration").lower() not in ("enable", "1"):
                return ""
            asg = _txt(e, "IPv6Assignment") or "Static"
            if asg.lower() != "static":
                v6dyn.append(f"{hw} ({asg})")
                return ""
            try:
                return str(ipaddress.IPv6Interface(f"{_txt(e, 'IPv6Address') or _txt(e, 'IPv6')}/"
                                                   f"{_txt(e, 'Prefix') or _txt(e, 'IPv6Prefix')}"))
            except ValueError:
                v6bad.append(hw)
                return ""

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
            add(model.iface(hw, ip=ip, ip6=ip6(e, hw), mode=mode, zone=z, role=role(z), enabled=_on(_txt(e, "InterfaceStatus", "ON")),
                            description=nm if nm and nm != hw else "", physical_port=hw))
        for e in self.all("LAG"):
            hw = _txt(e, "Hardware") or _txt(e, "Name")
            if not hw:
                continue
            ip, mode = ip4(e, "IPv4Address", "IPAssignment")
            z = _txt(e, "NetworkZone")
            add(model.iface(hw, kind="aggregate", ip=ip, ip6=ip6(e, hw), mode=mode, zone=z, role=role(z),
                            members=_items(e, "MemberInterface", "Interface"),
                            enabled=_on(_txt(e, "InterfaceStatus", "ON")), description=_txt(e, "Name") if _txt(e, "Name") != hw else ""))
        for e in self.all("VLAN"):
            hw = _txt(e, "Hardware") or _txt(e, "Name")
            if not hw:
                continue
            ip, mode = ip4(e)
            z = _txt(e, "Zone")
            vid = _txt(e, "VLANID")
            add(model.iface(hw, kind="vlan", ip=ip, ip6=ip6(e, hw), mode=mode, zone=z, role=role(z), vlan=int(vid) if vid.isdigit() else None,
                            parent=self.ifname.get(_txt(e, "Interface"), _txt(e, "Interface")),
                            enabled=_on(_txt(e, "InterfaceStatus", "ON")), description=_txt(e, "Name") if _txt(e, "Name") != hw else ""))
        by = {i["name"]: i for i in m["interfaces"]}
        aliases = []
        for e in self.all("Alias"):
            nm, parent = _txt(e, "Name"), self.ifname.get(_txt(e, "Interface"), _txt(e, "Interface"))
            if not nm:
                continue
            v6 = _txt(e, "IPFamily").lower() == "ipv6"           # API: IPv6 alias = IPv6 + Prefix
            ip = (_txt(e, "IPv6") or _txt(e, "IPAddress")) if v6 else _txt(e, "IPAddress")
            try:
                ip6 = str(ipaddress.IPv6Interface(f"{ip}/{_txt(e, 'Prefix') or '128'}")) if v6 else ""
            except ValueError:
                v6bad.append(nm)
                continue
            old = next((x for x in m["interfaces"] if x["name"] == nm), None)
            if old is not None:                                  # an IPv4 and an IPv6 alias with one name: one entry
                old["ip6"] = old.get("ip6") or ip6
                aliases.append(f"{nm} {ip6 or ip} on {parent}")
                continue
            z = by.get(parent, {}).get("zone", "")
            m["interfaces"].append(model.iface(nm, kind="other", parent=parent, zone=z, role=role(z), ip6=ip6,
                                               ip=model.to_cidr(ip, _txt(e, "Netmask") or "32") if ip and not v6 else "",
                                               description=f"alias (secondary IP) of {parent}"))
            self.ifname[nm] = nm
            aliases.append(f"{nm} {ip6 or ip} on {parent}")
        if aliases:
            self.note("info", "interfaces", "Alias (secondary) addresses are listed as extra interfaces; add them as "
                                            "secondary IPs on the new box: " + "; ".join(aliases) + ".")
        if v6dyn:
            self.note("warn", "interfaces", "IPv6 by DHCPv6 / autoconfiguration / prefix delegation is not carried "
                                            "(only static IPv6 addresses are): set it by hand on " + ", ".join(v6dyn) + ".")
        if v6bad:
            self.note("warn", "interfaces", "IPv6 address not readable, left out on: " + ", ".join(v6bad) + ".")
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
            v6 = _txt(e, "IPFamily").lower() == "ipv6"      # IPv6: Subnet holds the prefix length (Sophos tool, Host.tmpl)
            IP = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
            ht = _txt(e, "HostType").lower()
            desc = _txt(e, "Description")
            try:
                if ht == "ip":
                    m["addresses"].append(model.addr(n, "host", str(IP(_txt(e, "IPAddress"))), desc))
                elif ht == "network":
                    t, v = _ipcls(f"{_txt(e, 'IPAddress')}/{_txt(e, 'Subnet') or '128'}") if v6 else model.classify(str(
                        ipaddress.IPv4Network(model.to_cidr(_txt(e, "IPAddress"), _txt(e, "Subnet") or "32"), strict=False)))
                    m["addresses"].append(model.addr(n, t, v, desc))
                elif ht == "iprange":
                    lo, hi = IP(_txt(e, "StartIPAddress")), IP(_txt(e, "EndIPAddress"))
                    if lo > hi:
                        raise ValueError("start after end")
                    m["addresses"].append(model.addr(n, "range", f"{lo}-{hi}", desc))
                elif ht == "iplist":
                    mem = []
                    for k, ip in enumerate([x.strip() for x in _txt(e, "ListOfIPAddresses").split(",") if x.strip()], 1):
                        t, v = _ipcls(ip)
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
        if n.lower() == "any ipv6":                      # kept as ::/0 so the rule stays IPv6 in the model
            if not any(a["name"] == "Any IPv6" for a in self.m["addresses"]):
                self.m["addresses"].append(model.addr("Any IPv6", "subnet", "::/0", "Sophos built-in Any IPv6"))
            return "Any IPv6"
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
                if miss:                                 # F5: kept disabled; a list with nothing left is written as any
                    why.append("unknown " + ", ".join(f"'{x}' ({self.unsup.get(x) or self.why(x)})" for x in miss)
                               + ("" if got else f"; nothing was left in its {key} list, so it is read as any"))
                r[key] = [ANY] if not got or ANY in got else got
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
            r["family"] = 6 if _txt(e, "IPFamily").lower() == "ipv6" else 4    # a rule holds one family (default IPv4)
            if r["family"] == 6 and r["src"] == r["dst"] == [ANY]:
                r["src"] = [self.net("Any IPv6")]         # an IPv6 any/any rule must not become an IPv4 one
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
                if r["enabled"]:                         # writers say why, not "disabled in the source"
                    r["disabled_why"] = "; ".join(why)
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
            if _txt(e, "IPFamily").lower() == "ipv6":
                self.note("warn", "nat", f"NAT rule '{n}' is an IPv6 NAT rule (NAT66): not converted (IPv6 NAT is noted "
                                         "only). Recreate it by hand if the target needs it.")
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
            v6 = _txt(e, "IPFamily").lower() == "ipv6" or ":" in d     # IPv6: Netmask holds the prefix length
            if _on(_txt(e, "Blackhole")):
                self.note("warn", "routes", f"Blackhole route {d}/{msk} not converted; add it by hand.")
                continue
            try:
                dst = str(ipaddress.IPv6Network(f"{d}/{msk or '128'}", strict=False) if v6 else
                          ipaddress.IPv4Network(model.to_cidr(d, msk or "32"), strict=False))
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
        hsh = {v: k for k, v in VPN_HASH.items()}
        for e in self.all("VPNIPSecConnection"):
            for c in e.findall("Configuration") or [e]:
                n = _txt(c, "Name")
                if not n:
                    continue
                p = prof.get(_txt(c, "Policy"))

                def algs(ph):
                    x, out = p.find(ph) if p is not None else None, []
                    for k in (1, 2, 3) if x is not None else ():
                        e, a = _txt(x, f"EncryptionAlgorithm{k}"), _txt(x, f"AuthenticationAlgorithm{k}")
                        g = re.fullmatch(r"AES(\d+)GCM16", e, re.I)      # GCM: model spelling, phase 1 names its PRF
                        h = hsh.get(a.upper(), "")
                        if e:
                            out.append(f"aes{g[1]}gcm" + (f"-prf{h}" if ph == "Phase1" and h else "") if g else f"{e}-{a}")
                    return out
                ike = 1 if p is not None and _txt(p, "keyexchange").lower() == "ikev1" else 2
                dh = [x.text.strip() for x in p.findall("Phase1/SupportedDHGroups/DHGroup") if x.text] if p is not None else []
                v = {"name": n, "interface": self.ifname.get(_txt(c, "LocalWANPort"), _txt(c, "LocalWANPort")),
                     "peer": _txt(c, "RemoteHost"), "ike": ike, "p1": algs("Phase1"), "p2": algs("Phase2"), "dh": dh,
                     "local": [val.get(x, x) for x in [(y.text or "").strip() for y in c.findall("LocalSubnet")] if x],
                     "remote": [val.get(x, x) for x in _items(c, "RemoteNetwork", "Network")],
                     "psk": _txt(c, "AuthenticationType").lower() == "presharedkey",
                     "comment": " ".join(x for x in (_txt(c, "ConnectionType"), _txt(c, "Description")) if x)}
                if p is not None:                        # the Huawei keys (model.py): PFS group, lifetimes, IKEv1 mode
                    pg = _txt(p, "Phase2/PFSGroup")
                    v["pfs"] = "" if pg.lower() in ("", "none") else re.sub(r"\D.*", "", dh[0] if pg.lower().startswith(
                        "sameas") and dh else pg)
                    for k, ph in (("life1", "Phase1"), ("life2", "Phase2")):
                        v[k] = int(_txt(p, f"{ph}/KeyLife")) if _txt(p, f"{ph}/KeyLife").isdigit() else None
                    if ike == 1:
                        v["mode"] = "aggressive" if _txt(p, "AuthenticationMode") == "AggressiveMode" else "main"
                self.m["vpns"].append(v)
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


ROUTING_FILE = "sophos-routing.txt"     # OSPF / BGP as console commands: Entities.xml has no dynamic routing
OPTIONS = {"iface_disabled", "keep_names", "nat_mode", "skip:interfaces", "skip:objects"}   # what write() honours (migrate.live)
LEVEL = {"manual": "Error", "unsupported": "Error", "disabled": "Error", "partial": "Warning", "changed": "Warning"}
EXISTS = "already on the target (compare delta): not written again"


def write(m, opts=None):
    return _Writer(m, opts or {}).run()


def _comment(level, text):
    """F12 '<!-- Ark: Error: ... -->' (an XML comment may not hold '--' or end in '-'; the importer ignores comments)."""
    return ET.Comment(" " + re.sub(r"-(?=-)", "- ", f"Ark: {level}: {text}".replace("\n", " ")) + " ")


def _desc(ref, why, comment):
    """Rule Description, max 255: the source rule reference is never cut; the source comment is trimmed first."""
    head = f"Ark: {why} [from {ref}]" if why else f"Ark from {ref}"
    if len(head) > 255:
        head = f"Ark: {why[:max(0, 239 - len(ref))]}... [from {ref}]"
    return (head + (f": {comment}" if comment else ""))[:255]


class _Writer:
    def __init__(self, m, opts):
        self.m, self.opts = m, opts
        self.ifmap = {k: v for k, v in (opts.get("ifmap") or {}).items() if v and str(v.get("port") or "").strip()}
        self.notes, self.renames, self.rn, self.ledger = [], [], {}, []   # rn: F3 {kind: {old: new}}; ledger: F1 rows
        self.out = {t: [] for t in ORDER}
        self.taken = {"net": set(RESERVED_NET), "svc": set(RESERVED_SVC), "rule": set(), "nat": set(), "zone": set(),
                      "vpn": set(), "vpnprof": {x.lower() for x in VPN_POLICIES}}
        self.tunnels, self.keyed = {}, []   # IPsec: source tunnel -> (connection, remote networks); tunnels with a typed key
        self.host_type = {}           # Sophos network name -> IP | Network | IPRange | FQDN | group
        self.fam = {}                 # Sophos network name -> 4 | 6 | 0 (FQDN): a Sophos rule/group holds one family
        self.by_ip = {}               # "10.0.0.1" -> existing IPHost name of HostType IP
        self.net, self.svc = {}, {}   # model name -> [Sophos names] | ANY | None
        self.tainted = set()
        self.vip = {}                 # NAT name -> (public Sophos names, NAT rule name, port info) (FortiGate-style rules)
        self.real = {}                # real address model name -> [(public names, in_if, NAT rule name, port info)] (ASA)
        self.fwd_warned, self.vpn_if = set(), set()
        self.dnat_used, self.dnats, self.dnat_el = set(), [], {}
        self.emitted, self.synth = [], {}
        self.stats = {}
        self.skip = set(opts.get("skip_sections") or [])
        self.off = opts.get("iface_disabled") is not False      # F11: imported switched off unless the option says no
        self.keep = bool(opts.get("keep_names"))
        self.linked = opts.get("nat_mode") != "safe"
        self.hush = ""                # why the object in hand is not written (delta: on the box already; section unticked)
        self.known = set()            # names used but not written: they must exist on the box (check() trusts them)
        self.gone = {}                # model object -> why it was not written (rule reasons)
        self.pending = []             # port forwards the rule in hand names by the server port

    def note(self, level, area, msg):
        self.notes.append({"level": level, "area": area, "msg": msg})

    def name(self, ns, kind, name):
        """names.fit for Sophos (also no leading '#', '(' or ','); every rename is recorded -> (name, reason or None)."""
        old = str(name or "")
        n, why = names.fit("sophos", kind, old.strip().lstrip("#(,"), self.taken[ns])
        if n == old:
            return n, None
        self.renames.append(f"{old} -> {n}")
        self.rn.setdefault(kind, {})[old] = n
        return n, f"renamed {old} to {n}: " + (why.split(": ", 1)[1] if why else "leading character or space not allowed")

    def put(self, tag, el):
        """Add an entity, unless the object in hand is not to be written (its name is then trusted to exist)."""
        if self.hush:
            self.known.add(el.findtext("Name") or "")
        else:
            self.out[tag].append(el)
        return el

    def mark(self, tag, level, text, el=None):
        """F12: an Ark comment just before `el` in its entity list, else where the item would have been."""
        lst = self.out[tag]
        k = len(lst) if el is None else len(lst) - 1 if lst and lst[-1] is el else \
            next((j for j, x in enumerate(lst) if x is el), len(lst))
        lst.insert(k, _comment(level, text))

    def row(self, kind, name, status, reason="", action="", target="", line=None, tag=None, el=None, who=None, mark=True):
        """F1 ledger row; with `tag` also the F12 comment. A written object in hand while self.hush is 'skipped'."""
        if self.hush and status in ("converted", "changed", "partial"):
            status, reason, action = "skipped", "; ".join(x for x in (self.hush, reason) if x), ""
        r = {"kind": kind, "name": str(name), "status": status, "reason": reason, "action": action, "target": target,
             "line": line}
        self.ledger.append(r)
        if tag and mark and status in LEVEL:            # a note text used as reason already names the object
            self.mark(tag, LEVEL[status], reason if f"'{name}'" in reason else f"{kind} {who or repr(str(name))}: "
                      f"{reason or status}", el)
        return r

    def lost(self, kind, name, area, level, msg, status="manual", action="Create it on the Sophos box by hand if it is "
             "still needed.", tag=None, target="", line=None):
        """An object that is not written: note + ledger row + a comment where it would have been."""
        self.note(level, area, msg)
        return self.row(kind, name, status, msg, action, target, line, tag)

    def anyobj(self, src, kind, name):
        if src:
            self.row(kind, name, "converted", "the Sophos built-in Any", target="Any")
        return ANY

    def run(self):
        self.interfaces()
        self.addresses()
        self.services()
        self.vpns()                   # before rules and routes: they refer to the tunnels written
        self.nat()
        self.rules()
        for n in self.dnats:
            if n not in self.dnat_used:
                self.note("warn", "nat", f"No firewall rule allows traffic to the public address of DNAT '{n}': the "
                                         "port forward will not pass traffic until a rule allows it (destination = the "
                                         "public address, destination zone = the server's zone).")
                self.mark("NATRule", "Warning", f"nat '{n}': no firewall rule allows traffic to its public address",
                          self.dnat_el[n])
        if self.out["NATRule"]:
            self.note("info", "nat", "NAT rules are added at the bottom of the Sophos NAT list in source order. If the box "
                                     "already has masquerade rules (e.g. 'Default SNAT IPv4'), move the imported rules above them.")
        if self.dnats and not self.linked:
            self.note("info", "nat", "NAT strategy 'safe': only NAT rules were written. Ark adds no firewall rule for a "
                                     "port forward; each one passes traffic only where a rule allows its public address and port.")
        self.routes()
        self.shadow()
        dyn = self.routing()
        if self.renames:
            self.note("info", "names", f"Renamed {len(self.renames)} object(s) to fit Sophos name rules (no commas, "
                                       "'#', '/', quotes; 50 chars for services, 60 for others; built-in names avoided): "
                                       + "; ".join(self.renames) + ".")
        root = E("Configuration", APIVersion=str(self.opts.get("api_version") or API_VERSION), IPS_CAT_VER="0")
        for t in ORDER:
            root.extend(self.out[t])
        ET.indent(root, "  ")
        xml = '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
        for p in check(xml, self.ext_ports | self.known, self.known):
            self.note("error", "check", "Internal reference check failed (please report): " + p)
        data = xml.encode("utf-8")
        st = {t: sum(1 for e in v if e.tag == t) for t, v in self.out.items()}
        st.update(self.stats)
        marks = [{"file": "Entities.xml", "line": k, "level": g.group(1).lower(), "text": g.group(2)}
                 for k, ln in enumerate(xml.split("\n"), 1) for g in [re.match(r"\s*<!-- Ark: (Error|Warning): (.*) -->$", ln)] if g]
        marks += [{"file": ROUTING_FILE, "line": k, "level": "warning", "text": ln[11:]}
                  for k, ln in enumerate(dyn.split("\n"), 1) if ln.startswith("! Warning: ")]
        return {"files": [{"name": "Entities.xml", "content": xml, "kind": "import"},
                          {"name": "sophos-import.tar", "content": tar_bytes(data), "kind": "import"}] +
                         ([{"name": ROUTING_FILE, "content": dyn, "kind": "script"}] if dyn else []),
                "notes": self.notes, "stats": st, "ledger": self.ledger, "renames": self.rn, "marks": marks,
                "vpn_keys": list(self.keyed)}            # tunnels whose typed key is in the output (names only)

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
        renamed, manual, written, vlan_on, new_zone = set(), {}, set(), {}, set()     # manual: port -> source iface not created here
        sel = "not selected (interfaces unticked): it must already exist on the Sophos box" if "interfaces" in self.skip else ""
        n_on = n_off = 0
        for name, row in self.ifmap.items():
            i = by.get(name)
            port = str(row["port"]).strip()
            if i is None:
                self.note("warn", "interfaces", f"The interface map names '{name}', which is not in the source config; ignored.")
                continue
            self.hush = sel or (EXISTS if i.get("exists") else "")
            bad = lambda msg: self.lost("interface", name, "interfaces", "error", msg, action="Fix this row of the "
                                        "interface map.", tag="Interface", target=port)
            if re.search(r"['\"<>#%/\\,]", port) or len(port) > 58:
                bad(f"Target port name '{port}' (for {name}) is not a valid Sophos interface name; the interface and "
                    "everything on it are left out.")
                continue
            if not str(row.get("zone") or "").strip():
                bad(f"No Sophos zone given for '{name}' (port {port}); the interface and everything on it are left out. "
                    "Pick a zone in the interface map.")
                continue
            zone = self.zone_name(row.get("zone"))
            if zone is None:
                bad(f"'{row.get('zone')}' cannot be an interface zone on Sophos ({name}); the interface and everything on "
                    "it are left out.")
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
                msg = f"Port {port} is mapped from both '{first}' and '{name}'; only the address of '{first}' is written."
                self.note("warn", "interfaces", msg)
                self.row("interface", name, "partial", msg, "Give it its own port, or add its address on the Sophos box.",
                         port, tag="Interface")
                self.if_zone[name], self.if_port[name] = zone, port
                zmembers.setdefault(zone, []).append(name)
                continue
            owner[port.lower()] = name
            self.if_zone[name], self.if_port[name] = zone, port
            zmembers.setdefault(zone, []).append(name)
            if zone not in BUILTIN_ZONES.values():
                zone_type.setdefault(zone, "DMZ" if (i.get("role") or "").lower() == "dmz" else "LAN")
                if not self.hush:
                    new_zone.add(zone)
            if i.get("access"):
                access.append(f"{name}: {' '.join(i['access'])}")
            vm = re.fullmatch(r"(.+)\.(\d{1,4})", port)
            kind = i.get("kind", "physical")
            if kind in ("aggregate", "tunnel", "loopback", "other"):
                manual[port] = f"'{name}' is a {kind} on the source"
                if i.get("fortilink"):                   # FortiSwitch control link: nothing to build on Sophos
                    msg = f"'{name}' is the FortiSwitch link (FortiLink); Sophos has no equivalent, so it is not created."
                    self.note("info", "interfaces", msg)
                    self.row("interface", name, "skipped", msg, target=port)
                elif kind == "loopback":
                    self.lost("interface", name, "interfaces", "warn", f"'{name}' (loopback) is not created: Sophos has no "
                              "loopback interface" + (f"; put {i['ip']} on an alias of a port, or use a host object for it"
                                                      if i.get("ip") else "") + f". Rules still use its zone {zone}.",
                              tag="Interface", target=port)
                else:
                    self.lost("interface", name, "interfaces", "warn", f"'{name}' ({i.get('description') or kind}) is not created "
                              f"on Sophos: create {port} by hand"
                              + (f" (members {', '.join(i['members'])})" if kind == "aggregate" and i.get("members") else "")
                              + (f" with {' and '.join(x for x in (i.get('ip'), i.get('ip6')) if x)}" if i.get("ip") or
                                 i.get("ip6") else "") + f". Rules still use its zone {zone}.",
                              tag="Interface", target=port)
                continue
            down = not self.off and not i.get("enabled", True)      # never switch on what the source had down
            state = "OFF" if self.off or down else "ON"
            ipv4, part = self.ipv4(i)
            chg = []
            if vm or kind == "vlan":
                parent, vid = (vm.group(1), int(vm.group(2))) if vm else (self.if_port.get(i.get("parent"), ""), i.get("vlan"))
                if not parent or not vid or not 1 <= int(vid) <= 4094:
                    bad(f"VLAN '{name}': no parent port or VLAN id for {port}; left out.")
                    del self.if_port[name], owner[port.lower()]     # routes/NAT on it then get their own note
                    continue
                hw = f"{parent}.{vid}"
                if kind == "vlan" and i.get("vlan") and int(i["vlan"]) != int(vid):
                    self.note("warn", "interfaces", f"VLAN '{name}' had tag {i['vlan']} on the source; it becomes tag {vid} ({hw}).")
                    chg.append(f"VLAN tag {i['vlan']} becomes {vid}")
                tag, el = "VLAN", self.put("VLAN", E(
                    "VLAN", E("Zone", zone), E("Interface", parent), E("Hardware", hw), E("Name", hw),
                    E("InterfaceStatus", state), E("VLANID", str(vid)), ipv4, self.ipv6(i, "IPv6Prefix", part),
                    E("Status", "Disabled"), transactionid=""))
                self.if_port[name] = hw
                if not self.hush:
                    vlan_on.setdefault(parent, []).append(hw)
            else:
                if kind == "vlan":
                    self.note("warn", "interfaces", f"VLAN '{name}' (tag {i.get('vlan')}) is mapped to untagged port {port}.")
                    chg.append(f"VLAN (tag {i.get('vlan')}) on untagged port {port}")
                tag, el = "Interface", self.put("Interface", E(
                    "Interface", E("Hardware", port), E("Name", port), E("InterfaceStatus", state), E("NetworkZone", zone),
                    ipv4, self.ipv6(i, "Prefix", part), E("InterfaceSpeed", "Auto Negotiate"), E("AutoNegotiation", "Enable"), E("FEC", "Off"),
                    E("BreakoutMembers", "0"), E("BreakoutSource", ""), E("MTU", "1500"),
                    E("MSS", E("OverrideMSS", "Disable"), E("MSSValue", "1460")), E("Status", "Disabled"),
                    E("MACAddress", "Default"), transactionid=""))
                if not self.hush:
                    written.add(port)
            if not self.hush:
                n_on, n_off = n_on + (state == "ON"), n_off + (state == "OFF")
            tgt = self.if_port[name]
            self.row("interface", name, "partial" if part else "changed" if chg or tgt != name or self.off else "converted",
                     "; ".join([f"mapped to {tgt}, zone {zone}"] + part + chg + (["imported switched off"] if self.off else [])
                               + (["down in the source (written OFF)"] if down else [])),
                     "Check it, then turn it on in Network > Interfaces." if self.off else "Check it on the Sophos box." if part else "",
                     tgt, tag=tag, el=el, mark=bool(part or chg))
        self.hush = ""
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
            if z not in new_zone:                 # every member is on the box already / interfaces not selected
                self.known.add(z)
                continue
            self.out["Zone"].append(E("Zone", E("Name", z), E("Type", t), E("Description", "Created by Ark migration"),
                                      E("ApplianceAccess", E("AdminServices", E("HTTPS", "Disable"), E("SSH", "Disable")),
                                        E("NetworkServices", E("DNS", "Enable"), E("Ping", "Enable"))), transactionid=""))
            self.note("info", "zones", f"Custom zone '{z}' (type {t}) created with device access limited to ping and DNS; "
                                       "review it under Network > Zones.")
        if "WiFi" in zmembers:
            self.note("warn", "zones", "Zone 'WiFi' is assumed to be the built-in wireless zone; its exact name is not "
                                       "confirmed by Sophos documentation. Check it exists on the target before import.")
        if n_off and self.off:
            self.note("warn", "interfaces", f"{n_off} interface(s)/VLAN(s) are imported switched OFF (as Sophos's own "
                                            "migration tool does). Check address and zone, then turn each one on in "
                                            "Network > Interfaces. Changing the port that carries management can lock you out.")
        elif n_on:
            self.note("warn", "interfaces", f"{n_on} interface(s)/VLAN(s) are imported switched ON (option): each takes its "
                                            "address at import. Changing the port that carries management can lock you out."
                                            + (f" {n_off} that were down on the source stay OFF." if n_off else ""))
        for z, mem in zmembers.items():
            if len(mem) > 1:
                self.note("warn", "zones", f"Sophos zone {z} holds {', '.join(mem)}, which were separate interfaces on the "
                                           "source. Rules match per zone, so a rule written for one of them now also "
                                           "matches the others (and traffic between them).")
        if access:
            self.note("info", "interfaces", "Device access (ping/https/ssh...) is set per zone on Sophos and was not "
                                            "converted: " + "; ".join(access) + ".")
        self.zmembers = zmembers
        for i in self.m["interfaces"]:
            if i["name"] not in self.ifmap:
                self.row("interface", i["name"], "skipped", "loopback: Sophos has no loopback interface, so it was left "
                         "out of the port map (BGP sessions sourced from it need another interface)"
                         if i["kind"] == "loopback" else "left out in the port map")
        for z in self.m["zones"]:
            got = sorted({self.if_zone[x] for x in z["interfaces"] if x in self.if_zone})
            self.hush = sel
            self.row("zone", z["name"], "converted" if got == [z["name"]] else "changed" if got else "skipped",
                     f"rules use Sophos zone {', '.join(got)} (chosen per interface in the map)" if got else
                     "no member interface is mapped", target=", ".join(got))
        self.hush = ""

    def ipv4(self, i):
        """-> (IPv4 elements, [what could not be carried])"""
        mode = i.get("mode", "static")
        if mode == "dhcp":
            return [E("IPv4Configuration", "Enable"), E("IPv4Assignment", "DHCP")], []
        if mode == "pppoe":
            self.note("warn", "interfaces", f"'{i['name']}' uses PPPoE: set it up by hand (credentials are not in backups).")
            return [E("IPv4Configuration", "Disable")], ["PPPoE not carried: set it up by hand"]
        if i.get("ip"):
            try:
                ip = ipaddress.IPv4Interface(i["ip"])
                return [E("IPv4Configuration", "Enable"), E("IPv4Assignment", "Static"), E("IPAddress", str(ip.ip)),
                        E("Netmask", str(ip.netmask))], []
            except ValueError:
                self.note("warn", "interfaces", f"'{i['name']}': address '{i['ip']}' is not IPv4; written without an address.")
                return [E("IPv4Configuration", "Disable")], [f"address {i['ip']} is not IPv4: written without it"]
        return [E("IPv4Configuration", "Disable")], []

    def ipv6(self, i, prefix_tag, part):
        """Static IPv6 from the model's ip6 -> IPv6 elements (API: IPv6Address + Prefix on Interface, IPv6Prefix on VLAN),
        else IPv6 off. Addresses Sophos refuses (link-local, multicast, the subnet's own address) are left out."""
        v = str(i.get("ip6") or "").strip()
        if v:
            try:
                x = ipaddress.IPv6Interface(v)
                if x.ip.is_link_local or x.ip.is_multicast or x.ip.is_unspecified or x.ip.is_loopback or \
                        x.ip == x.network.network_address and x.network.prefixlen < 127:
                    raise ValueError("not a usable interface address")
                return [E("IPv6Configuration", "Enable"), E("IPv6Assignment", "Static"), E("IPv6Address", str(x.ip)),
                        E(prefix_tag, str(x.network.prefixlen))]
            except ValueError as ex:
                self.note("warn", "interfaces", f"'{i['name']}': IPv6 address {v} not written ({ex}); add it by hand.")
                part.append(f"IPv6 address {v} not written ({ex})")
        return [E("IPv6Configuration", "Disable"), E("IPv6Assignment", "Static")]

    # ---- addresses and services ----
    def objects(self, kind, lst, table, fn):
        """Write every model object of one kind; F7 'objects' unticked: none (dependants are written disabled);
        delta: objects already on the box are not written again."""
        for o in lst:
            if "objects" in self.skip:
                table[o["name"]] = None
                self.gone[o["name"]] = "not selected"
                self.row(kind, o["name"], "skipped", "not selected (objects unticked)")
                continue
            self.hush = EXISTS if o.get("exists") else ""
            table[o["name"]] = fn(o)
        self.hush = ""

    def addresses(self):
        self.addr = {a["name"]: a for a in self.m["addresses"]}
        self.agroups = {g["name"]: g for g in self.m["addr_groups"]}
        self.objects("address", self.m["addresses"], self.net, lambda a: self.host(a, True))
        self.objects("addr_group", self.m["addr_groups"], self.net, self.addr_group)

    def host(self, a, src=False):
        """Model address -> [Sophos name], ANY or None. src: a source object (ledger row); else made for NAT."""
        t, v = a.get("type"), str(a.get("value") or "").strip()
        nm, desc = a["name"], (a.get("comment") or "")[:255]
        tag = "FQDNHost" if t == "fqdn" else "IPHost"
        try:
            if t == "any":
                return self.anyobj(src, "address", nm)
            f = 6 if t in ("host", "subnet", "range") and ":" in v else 4      # IPv6: Subnet = prefix length (Host.tmpl)
            IP, NET = (ipaddress.IPv6Address, ipaddress.IPv6Network) if f == 6 else (ipaddress.IPv4Address, ipaddress.IPv4Network)
            if t == "subnet":
                net = NET(v, strict=False)
                if net.prefixlen == 0:
                    return self.anyobj(src, "address", nm)
                if net.prefixlen == net.max_prefixlen:
                    t, v = "host", str(net.network_address)
            if t == "host":
                ip = str(IP(v.split("/")[0]))
                s, rn = self.name("net", "address", nm)
                el = E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", f"IPv{f}"), E("IPAddress", ip),
                       E("HostType", "IP"), transactionid="")
                self.host_type[s] = "IP"
                self.by_ip.setdefault(ip, s)
            elif t == "subnet":
                s, rn = self.name("net", "address", nm)
                el = E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", f"IPv{f}"),
                       E("IPAddress", str(net.network_address)), E("Subnet", str(net.netmask if f == 4 else net.prefixlen)),
                       E("HostType", "Network"), transactionid="")
                self.host_type[s] = "Network"
            elif t == "range":
                lo, hi = [IP(x.strip()) for x in v.split("-")]
                if lo > hi:
                    raise ValueError("start after end")
                s, rn = self.name("net", "address", nm)
                el = E("IPHost", E("Name", s), E("Description", desc), E("IPFamily", f"IPv{f}"), E("StartIPAddress", str(lo)),
                       E("EndIPAddress", str(hi)), E("HostType", "IPRange"), transactionid="")
                self.host_type[s] = "IPRange"
            elif t == "fqdn":
                if not sfos_fqdn(v):
                    raise ValueError("Sophos accepts only names with at least one dot, labels of letters, digits, '_' "
                                     "and inner '-', and an optional leading '*.'")
                s, rn = self.name("net", "address", nm)
                el = E("FQDNHost", E("Name", s), E("Description", desc), E("FQDN", v), transactionid="")
                self.host_type[s] = "FQDN"
            elif t == "geo":
                raise ValueError("country object (Sophos country groups use their own country names)")
            else:
                raise ValueError(f"type '{t}' has no Sophos equivalent")
        except (ValueError, IndexError) as ex:
            msg = f"Address '{nm}' ({t} {v}) not converted: {ex}."
            if not src:
                self.note("warn", "addresses", msg)
                return None
            self.gone[nm] = str(ex)
            self.lost("address", nm, "addresses", "warn", msg, "unsupported", "Recreate it by hand if it is still needed.",
                      tag, line=a.get("line"))
            return None
        self.put(tag, el)
        self.fam[s] = f if tag == "IPHost" else 0
        if src:
            self.row("address", nm, "changed" if rn else "converted", rn or "", "", s, a.get("line"), tag, el)
        return [s]

    def addr_group(self, g):
        nm, by, miss, fa = g["name"], {4: [], 6: [], 0: []}, [], []
        leaves = model.flatten(nm, self.agroups)
        for leaf in leaves:
            r = ANY if leaf == ANY else self.net.get(leaf) if leaf in self.addr else None
            if r == ANY and len(self.fany(leaf)) == 1 and not all(self.fany(x) for x in leaves):
                fa.append(leaf)                    # 0.0.0.0/0 or ::/0 beside real members: rules get that family's Any
                continue
            if r == ANY:
                return self.anyobj(True, "addr_group", nm)
            if not r:
                miss.append(leaf)
                continue
            for s in r:
                by[0 if self.host_type.get(s) == "FQDN" else self.fam.get(s, 4)].append(s)
        if miss:
            self.tainted.add(nm)
            self.note("warn", "addresses", f"Group '{nm}': member(s) {', '.join(miss)} not converted, written without them.")
        if not any(by.values()):
            self.gone[nm] = "no member could be converted"
            self.lost("addr_group", nm, "addresses", "warn", f"Group '{nm}' not written: no member could be converted "
                      "(Sophos groups cannot be empty).", action="Create its members on the Sophos box, then the group.",
                      tag="IPHostGroup", line=g.get("line"))
            return None
        out, said, els, why, desc = [], [], [], [], (g.get("comment") or "")[:255]
        for f, what, suffix in ((4, "IPv4", ""), (6, "IPv6", "_v6"), (0, "FQDN", "_fqdn")):   # one family per Sophos group
            mem = list(dict.fromkeys(by[f]))
            if not mem:
                continue
            s, rn = self.name("net", "addr_group", nm + (suffix if out else ""))
            els.append(("IPHostGroup", E("IPHostGroup", E("Name", s), E("Description", desc), E("IPFamily", what),
                                         _lst("HostList", "Host", mem), transactionid="")) if f else
                       ("FQDNHostGroup", E("FQDNHostGroup", E("Name", s), E("Description", desc),
                                           _lst("FQDNHostList", "FQDNHost", mem), transactionid="")))
            self.host_type[s], self.fam[s] = "group", f
            out.append(s)
            said.append(f"{what} group {s}")
            why += [rn] if rn else []
        if len(out) > 1:
            self.note("info", "addresses", f"Group '{nm}' mixes IPv4, IPv6 and FQDN members: written as "
                                           f"{' and '.join(said)} (a Sophos group holds one kind).")
            why.append(f"split into {' and '.join(said)}")
        if any(x in self.agroups for x in g["members"]):
            why.append("nested groups flattened (Sophos groups cannot nest)")
        if fa:
            why.append(f"member(s) {', '.join(fa)} (every address of one IP family) not kept in the group: rules that "
                       "use it match that family's Any instead")
        for t, e in els:
            self.put(t, e)
        self.row("addr_group", nm, "partial" if miss else "changed" if why else "converted",
                 "; ".join(([f"written without member(s) {', '.join(miss)}, which were not converted"] if miss else []) + why),
                 "Add the missing members on the Sophos box." if miss else "", ", ".join(out), g.get("line"), *els[0])
        return out

    def services(self):
        self.svcs = {s["name"]: s for s in self.m["services"]}
        self.sgroups = {g["name"]: g for g in self.m["svc_groups"]}
        self.objects("service", self.m["services"], self.svc, lambda s: self.service(s, True))
        self.objects("svc_group", self.m["svc_groups"], self.svc, self.svc_group)

    def service(self, s, src=False):
        p, nm = s.get("proto"), s["name"]
        try:
            if p == "any" or (p == "ip" and not s.get("ipproto")):
                return self.anyobj(src, "service", nm)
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
                dst, src_p = rngs(s.get("dst"), "destination"), rngs(s.get("src"), "source")
                protos = ["TCP", "UDP"] if p == "tcp-udp" else [p.upper()]
                det = [E("ServiceDetail", E("SourcePort", sp), E("DestinationPort", dp), E("Protocol", pr))
                       for pr in protos for dp in dst for sp in src_p]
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
            msg = f"Service '{nm}' not converted: {ex}."
            if not src:
                self.note("warn", "services", msg)
                return None
            self.gone[nm] = str(ex)
            self.lost("service", nm, "services", "warn", msg, "unsupported", "Recreate it by hand if it is still needed.",
                      "Services", line=s.get("line"))
            return None
        n, rn = self.name("svc", "service", nm)
        el = self.put("Services", E("Services", E("Name", n), E("Type", typ), E("ServiceDetails", det), transactionid=""))
        if src:
            self.row("service", nm, "changed" if rn else "converted", rn or "", "", n, s.get("line"), "Services", el)
        return [n]

    def svc_group(self, g):
        nm, mem, miss = g["name"], [], []
        for leaf in model.flatten(nm, self.sgroups):
            r = ANY if leaf == ANY else self.svc.get(leaf) if leaf in self.svcs else None
            if r == ANY:
                return self.anyobj(True, "svc_group", nm)
            (mem.extend(r) if r else miss.append(leaf))
        mem = list(dict.fromkeys(mem))
        if miss:
            self.tainted.add(nm)
            self.note("warn", "services", f"Service group '{nm}': member(s) {', '.join(miss)} not converted, "
                                          "written without them.")
        if not mem:
            self.gone[nm] = "no member could be converted"
            self.lost("svc_group", nm, "services", "warn", f"Service group '{nm}' not written: no member could be converted.",
                      action="Create its members on the Sophos box, then the group.", tag="ServiceGroup", line=g.get("line"))
            return None
        n, rn = self.name("svc", "svc_group", nm)
        el = self.put("ServiceGroup", E("ServiceGroup", E("Name", n), E("Description", (g.get("comment") or "")[:255]),
                                        _lst("ServiceList", "Service", mem), transactionid=""))
        why = ([f"written without member(s) {', '.join(miss)}, which were not converted"] if miss else []) + \
            ([rn] if rn else []) + (["nested groups flattened (Sophos groups cannot nest)"]
                                    if any(x in self.sgroups for x in g["members"]) else [])
        self.row("svc_group", nm, "partial" if miss else "changed" if why else "converted", "; ".join(why),
                 "Add the missing members on the Sophos box." if miss else "", n, g.get("line"), "ServiceGroup", el)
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
        tun = {i["name"] for i in self.m["interfaces"] if i["kind"] == "tunnel"}
        for i in mem:
            if i in self.if_zone:
                zs.add(self.if_zone[i])
            elif i in tun:                               # IPsec and SSL VPN traffic arrives in Sophos's VPN zone
                zs.add("VPN")
                if i not in self.vpn_if:
                    self.vpn_if.add(i)
                    t = self.tunnels.get(i)
                    self.note("info", "rules", f"Rules on tunnel interface {i} use the Sophos VPN zone" +
                              (f" (IPsec connection {t[0]})." if t else "; build that tunnel (or SSL VPN) on the Sophos box."))
            else:
                miss.append(i)
        return zs, set(mem), miss

    def ports_for(self, x):
        """Sophos ports for a NAT/route interface: None = any, [] = not mapped."""
        if not x or x == ANY:
            return None
        return list(dict.fromkeys(self.if_port[i] for i in self.members(x) if i in self.if_port))

    def net_ref(self, v, iface="", why="NAT"):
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
                                         "comment": f"created for {why}"})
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

    # ---- IPsec ----
    def vpns(self):
        """Site-to-site tunnels -> VPNProfile + VPNIPSecConnection (SiteToSite, policy-based), imported Inactive. Written
        only where Sophos takes every part: one mapped port, a fixed peer (IPv4 or name), a pre-shared key, real local and
        remote IPv4 networks (Sophos's own tool refuses Any), a proposal and DH group of Sophos's lists. The key typed on
        Review goes in, else a placeholder (Error mark, ledger partial)."""
        keys = self.opts.get("vpn_keys") if isinstance(self.opts.get("vpn_keys"), dict) else {}
        by, n_ok = {i["name"]: i for i in self.m["interfaces"]}, 0
        for v in self.m.get("vpns") or []:
            nm, peer = str(v.get("name") or ""), str(v.get("peer") or "").strip()
            tag = f"IPsec VPN '{nm}' (peer {peer or '?'})"
            self.hush = EXISTS if v.get("exists") else ""
            why, refused, chg, part = [], False, [], []
            ports = self.ports_for(v.get("interface")) or []
            if len(ports) != 1:
                why.append(f"its interface {v.get('interface') or '(none)'} is not mapped to one Sophos port")
            try:
                peer_ip = str(ipaddress.IPv4Address(peer))
            except ValueError:
                peer_ip = ""
                if not sfos_fqdn(peer):
                    why.append("the peer is not a fixed IPv4 address or name (dial-up)")
            if v.get("ike") not in (1, 2) or not v.get("psk"):
                why.append("only IKEv1/IKEv2 with a pre-shared key is written")
            ike = v["ike"] if v.get("ike") in (1, 2) else 2
            ph, top = [], 1 if ike == 1 and v.get("mode") == "aggressive" else 3   # aggressive mode: one pair per phase
            for k in (1, 2):
                src = v.get(f"p{k}") or []
                got = list(dict.fromkeys(x for x in (_vpn_prop(y, k, ike) for y in src) if x))
                if not src:
                    why.append(f"its phase {k} proposals are not set")
                elif not got:
                    refused = True
                    why.append(f"none of its phase {k} proposals ({', '.join(src)}) is one Sophos takes (DES, 3DES, AES or "
                               "AES-GCM with MD5/SHA1/SHA2; GCM in phase 1 only with IKEv2)")
                elif len(got) < len(src):
                    chg.append(f"phase {k} proposals Sophos does not take were left out")
                if len(got) > top:
                    chg.append(f"phase {k}: Sophos takes {top} proposal(s)" + (" in aggressive mode" if top == 1 else "") +
                               f", {len(got) - top} left out")
                if k == 2 and any("GCM" in e for e, _ in got[:top]):
                    chg.append("phase 2 AES-GCM written with authentication SHA2_256, which Sophos's API requires and "
                               "AES-GCM does not use")
                ph.append(got[:top])
            dh = list(dict.fromkeys(int(g.group()) for g in (re.match(r"\d+", str(x).replace("group", ""))
                                                             for x in v.get("dh") or []) if g))
            groups = [g for g in dh if g in DH]
            if dh and not groups:
                refused = True
                why.append(f"its DH group(s) {', '.join(map(str, dh))} are not Sophos groups")
            elif len(groups) < len(dh):
                chg.append(f"DH group(s) {', '.join(str(g) for g in dh if g not in DH)} left out (not Sophos groups)")
            if not dh:
                groups = [14]
                part.append("the source names no DH group: group 14 written; check it against the peer")
            L, R = _vpn_nets(self.m, v.get("local") or []), _vpn_nets(self.m, v.get("remote") or [])
            if L is None or R is None:
                why.append("its protected networks are not plain IPv4 hosts or subnets")
            elif not L or not R or any(n.prefixlen == 0 for n in L + R):
                why.append("its protected networks are any (route-based): a Sophos site-to-site connection needs the real "
                           "local and remote networks; build it as a route-based (tunnel interface) connection by hand")
            elif v.get("pairs"):
                have = {(a, b) for x, y in v["pairs"] for a in _vpn_nets(self.m, [x]) or [] for b in _vpn_nets(self.m, [y]) or []}
                extra = sum((a, b) not in have for a in L for b in R)
                if extra:
                    chg.append(f"Sophos joins every local with every remote network: {extra} pair(s) the source did not "
                               "encrypt now use the tunnel too")
            if why:
                self.lost("vpn", nm, "vpn", "warn", f"{tag} not converted: {'; '.join(dict.fromkeys(why))}. Create it on "
                          "the Sophos box by hand.", "unsupported" if refused else "manual",
                          "Build this IPsec connection on the Sophos box by hand.", "VPNIPSecConnection", line=v.get("line"))
                continue
            if "pfs" in v:
                p = re.sub(r"\D", "", str(v["pfs"] or ""))
                pfs = DH.get(int(p), "") if p else "None"
                if not pfs:
                    pfs = "None"
                    part.append(f"PFS group {p} is not a Sophos group: written without PFS; set one both ends take")
            else:
                pfs = "None"
                chg.append("PFS is not known from the source: written without PFS; check it against the peer")
            life = []
            for key, dflt in (("life1", 28800), ("life2", 3600)):
                x = v.get(key)
                ok = isinstance(x, int) and not isinstance(x, bool)
                life.append(str(min(86400, max(120, x)) if ok else dflt))
                if ok and life[-1] != str(x):
                    chg.append(f"{'IKE' if key == 'life1' else 'IPsec'} lifetime {x} s written as {life[-1]} s (Sophos: 120-86400)")
            i = by.get(v.get("interface")) or {}
            lid = str(v.get("local_ip") or "").strip() or ((i.get("ip") or "").split("/")[0] if i.get("mode", "static") ==
                                                           "static" else "")
            try:
                lid = str(ipaddress.IPv4Address(lid))
            except ValueError:
                lid = ""
                part.append("local ID not written (no static address on its interface): set it if the peer checks it")
            if not peer_ip:
                part.append("remote ID not written (the peer is a name): set it if the peer sends one")
            key = keys.get(nm)
            if key is not None and not (isinstance(key, str) and re.fullmatch(r"[ -~]{5,64}", key)):
                self.note("warn", "vpn", f"{tag}: the typed key is not 5 to 64 printable ASCII characters, as Sophos needs, "
                                         "so it was not written. Enter it on the Sophos box.")
                key = None
            if not key:
                part.insert(0, "pre-shared key not entered: a PLACEHOLDER key was written; enter the real key before "
                               "activating the connection")
            conn = self.vpn_name(nm)
            prof = names.fit("sophos", "vpn", f"{conn[:53]}_policy", self.taken["vpnprof"])[0]
            lnames = [x for n in L for x in self.net_ref(str(n), why="IPsec") or []]
            rnames = [x for n in R for x in self.net_ref(str(n), why="IPsec") or []]
            algs = lambda got: [E(f"{w}Algorithm{k}", p[j] if p else "") for k, p in enumerate(got + [None] * (3 - len(got)), 1)
                                for j, w in enumerate(("Encryption", "Authentication"))]
            self.put("VPNProfile", E(
                "VPNProfile", E("Name", prof), E("Description", f"Ark: IPsec policy of {conn}"), E("KeyingMethod", "Automatic"),
                E("AllowReKeying", "Enable"), E("KeyNegotiationTries", "5"),
                E("AuthenticationMode", "AggressiveMode" if ike == 1 and v.get("mode") == "aggressive" else "MainMode"),
                E("PassDataInCompressedFormat", "Disable"),
                E("Phase1", algs(ph[0]), E("SupportedDHGroups", [E("DHGroup", DH[g]) for g in groups]), E("KeyLife", life[0]),
                  E("ReKeyMargin", "90"), E("RandomizeRe-KeyingMarginBy", "100"), E("DeadPeerDetection", "Enable"),
                  E("CheckPeerAfterEvery", "30"), E("WaitForResponseUpto", "120"), E("ActionWhenPeerUnreachable", "Disconnect")),
                E("Phase2", algs(ph[1]), E("PFSGroup", pfs), E("KeyLife", life[1])), E("sha2_96_truncate", "no"),
                E("keyexchange", f"ikev{ike}"), transactionid=""))
            el = self.put("VPNIPSecConnection", E("VPNIPSecConnection", E(
                "Configuration", E("Name", conn), E("Description", (f"Ark from {nm}" + (f": {v['comment']}" if v.get("comment")
                                                                                        else ""))[:255]),
                E("ConnectionType", "SiteToSite"), E("Policy", prof), E("ActionOnVPNRestart", "RespondOnly"),
                E("AuthenticationType", "PresharedKey"), E("SubnetFamily", "IPv4"), E("EndpointFamily", "IPv4"),
                E("LocalWANPort", ports[0]), E("AliasLocalWANPort", ports[0]), E("RemoteHost", peer_ip or peer),
                E("NATedLAN"), [E("LocalIDType", "IP Address"), E("LocalID", lid)] if lid else None,
                E("RemoteNetwork", [E("Network", x) for x in rnames]),
                [E("RemoteIDType", "IP Address"), E("RemoteID", peer_ip)] if peer_ip else None,
                E("UserAuthenticationMode", "Disable"), E("AllowedUser", E("User")), E("Protocol", "ALL"), E("LocalPort"),
                E("RemotePort"), E("DisconnectOnIdleInterval"), E("Status", "Inactive"),
                E("PresharedKey", key or f"CHANGE_ME_{secrets.token_hex(8)}"), E("Username"), E("Password"),
                [E("LocalSubnet", x) for x in lnames]), transactionid=""))
            reason = "; ".join(part + chg + ["imported Inactive: activate it at cutover"])
            self.row("vpn", nm, "partial" if part else "changed", reason, ("Enter the real pre-shared key, c" if not key else
                     "C") + "heck it, then activate it in VPN > IPsec connections.", conn, v.get("line"), "VPNIPSecConnection",
                     el, mark=bool(key and (part or chg)))
            self.tunnels[nm] = (conn, R)
            if not self.hush:
                n_ok += 1
                if key:
                    self.keyed.append(nm)               # F13: the typed key is in the output, never in notes
                else:
                    self.mark("VPNIPSecConnection", "Error", f"vpn '{nm}': {reason}", el)
                    self.note("warn", "vpn", f"IPsec connection {conn} written with a PLACEHOLDER pre-shared key: enter the "
                                             "real key on the Sophos box before activating it.")
        self.hush = ""
        if n_ok:
            self.note("info", "vpn", f"{n_ok} IPsec tunnel(s) written as policy-based site-to-site connections, imported "
                                     "Inactive (activate them at cutover; the old firewall still holds these tunnels). Their "
                                     "traffic is in the VPN zone: Sophos needs firewall rules between VPN and your zones "
                                     "(rules on the source's tunnel interfaces were written with the VPN zone).")

    def vpn_name(self, old):
        """IPsec connection name: a letter first, then letters, digits, '_' (API); renames are recorded."""
        n = re.sub(r"[^A-Za-z0-9_]", "_", old)
        n = names.fit("sophos", "vpn", n if re.match(r"[A-Za-z]", n) else "VPN_" + n, self.taken["vpn"])[0]
        if n != old:
            self.renames.append(f"{old} -> {n}")
            self.rn.setdefault("vpn", {})[old] = n
        return n

    # ---- NAT ----
    def natrule(self, name, enabled, comment, src=ANY, dst=ANY, svcs=ANY, ins=None, outs=None, ts="Original",
                td="Original", tsv="Original", link="None"):
        n, _ = self.name("nat", "nat", name)
        lst = lambda c, i, v: None if v in (ANY, None) else _lst(c, i, v)
        self.nat_el = self.put("NATRule", E(
            "NATRule", E("Name", n), E("Description", (comment or "")[:255]), E("IPFamily", "IPv4"),
            E("Status", "Enable" if enabled else "Disable"), E("Position", "Bottom"), E("LinkedFirewallrule", link),
            lst("OriginalSourceNetworks", "Network", src), lst("OriginalDestinationNetworks", "Network", dst),
            lst("OriginalServices", "Service", svcs), lst("InboundInterfaces", "Interface", ins),
            lst("OutboundInterfaces", "Interface", outs), E("TranslatedSource", ts), E("TranslatedDestination", td),
            E("TranslatedService", tsv), E("OverrideInterfaceNATPolicy", "Disable"), transactionid=""))
        return n

    def dnat(self, dn):
        if not self.hush:                          # a DNAT already on the box is not checked for its allowing rule
            self.dnats.append(dn)
            self.dnat_el[dn] = self.nat_el

    def nat(self):
        vendor = self.m.get("vendor", "")
        for n in self.m.get("nat", []):
            kind, nm = n.get("kind"), n.get("name") or "nat"
            tag = f"NAT '{nm}'"
            self.hush = EXISTS if n.get("exists") else ""
            gone = [f"{x} ({self.gone[x]})" for x in map(n.get, ("orig_src", "orig_dst", "trans_src", "trans_dst")) if x in self.gone]
            fail = lambda msg, level="error", st="unsupported": self.lost(
                "nat", nm, "nat", level, msg + (f" Not carried: {', '.join(gone)}." if gone else ""), "manual" if gone else st,
                "Create this NAT rule on the Sophos box by hand.", "NATRule", line=n.get("line"))
            v6 = [x for x in map(n.get, ("orig_src", "orig_dst", "trans_src", "trans_dst"))
                  if x not in ("", None, ANY, "interface") and 6 in (self.families([x]) or ())]
            if v6:
                fail(f"{tag} is IPv6 NAT (NAT66 / NPTv6 / NAT64; {', '.join(v6)}): not converted, IPv6 NAT is noted only.",
                     "warn", "manual")
                continue
            ins, outs = self.ports_for(n.get("in_if")), self.ports_for(n.get("out_if"))
            if ins == [] or outs == []:
                fail(f"{tag} not converted: its interface ({n.get('in_if') if ins == [] else n.get('out_if')}) is not "
                     "mapped to a Sophos port.", "warn", "manual")
                continue
            if kind == "static":
                if n.get("orig_src") not in ("", ANY, None) and n.get("trans_src") not in ("", None):
                    real, pub, real_if, pub_if = n["orig_src"], n["trans_src"], n.get("in_if"), n.get("out_if")
                    rport, pport = n.get("orig_port"), n.get("trans_port")
                elif n.get("orig_dst") not in ("", ANY, None) and n.get("trans_dst") not in ("", None):
                    pub, real, pub_if, real_if = n["orig_dst"], n["trans_dst"], n.get("in_if"), n.get("out_if")
                    pport, rport = n.get("orig_port"), n.get("trans_port")
                else:
                    fail(f"{tag} (static) not converted: cannot tell the real and public address apart.", st="manual")
                    continue
                pubn, realn = self.one(pub, ("IP",), pub_if), self.one(real, ("IP",), real_if)
                if not pubn or not realn:
                    fail(f"{tag} (static) not converted: Sophos 1:1 NAT here needs single IP hosts ({pub} -> {real}); "
                         "ranges and networks would load-balance instead.")
                    continue
                osv, tsv = self.nat_svc(n.get("proto"), pport), self.nat_svc(n.get("proto"), rport) if rport else ANY
                if osv is None or tsv is None:
                    fail(f"{tag} (static) not converted: port mapping {n.get('proto')} {pport}->{rport} cannot be expressed.")
                    continue
                pin = self.ports_for(pub_if)
                dn = self.natrule(f"{nm}_in", n.get("enabled", True), n.get("comment"), dst=[pubn], svcs=osv, ins=pin,
                                  td=realn, tsv="Original" if tsv == ANY or tsv == osv else tsv[0])
                first = self.nat_el
                self.dnat(dn)
                if rport:
                    self.note("info", "nat", f"{tag} (static with ports) written as a port forward only; the reverse "
                                             "source NAT for that port is not created.")
                    st, why, tgt = "partial", "written as a port forward only; the reverse source NAT for that port is not created", dn
                else:
                    sn = self.natrule(f"{nm}_out", n.get("enabled", True), n.get("comment"), src=[realn], outs=pin, ts=pubn)
                    self.note("info", "nat", f"{tag} (1:1 static) written as two Sophos NAT rules: '{dn}' (DNAT) and "
                                             f"'{sn}' (SNAT for traffic the server starts).")
                    st, why, tgt = "changed", f"written as two NAT rules: {dn} (DNAT) and {sn} (SNAT)", f"{dn}, {sn}"
                self.remember(nm, n, [pubn], real, pub_if, vendor, dn, pport, rport)
                self.row("nat", nm, st, why, "Add the reverse source NAT by hand if the server starts connections." if
                         st == "partial" else "", tgt, n.get("line"), "NATRule", first)
            elif kind == "dnat":
                pubr = self.net_ref(n.get("orig_dst"), n.get("in_if"))
                realn = self.one(n.get("trans_dst"), ("IP",), n.get("out_if"))
                if not pubr or pubr == ANY or not realn:
                    fail(f"{tag} (DNAT) not converted: it needs a public address and ONE internal IP host "
                         f"({n.get('orig_dst')} -> {n.get('trans_dst')}).")
                    continue
                osv = self.nat_svc(n.get("proto"), n.get("orig_port"))
                tsv = self.nat_svc(n.get("proto"), n.get("trans_port")) if n.get("trans_port") and n.get("trans_port") != n.get("orig_port") else ANY
                src = self.net_ref(n.get("orig_src"))
                ts = "Original" if not n.get("trans_src") else "MASQ" if n["trans_src"] == "interface" else self.one(n["trans_src"], ("IP", "IPRange"))
                if osv is None or tsv is None or src is None or ts is None:
                    fail(f"{tag} (DNAT) not converted: service/source/translated-source cannot be expressed.")
                    continue
                # no OutboundInterfaces on a DNAT: Sophos's own NAT template sets it only for source NAT
                dn = self.natrule(nm, n.get("enabled", True), n.get("comment"), src=src, dst=pubr, svcs=osv, ins=ins, ts=ts,
                                  td=realn, tsv="Original" if tsv == ANY else tsv[0])
                self.dnat(dn)
                self.remember(nm, n, pubr, n.get("trans_dst"), n.get("in_if"), vendor, dn, n.get("orig_port"), n.get("trans_port"))
                self.row("nat", nm, "converted" if dn == nm else "changed", "" if dn == nm else f"renamed {nm} to {dn}",
                         "", dn, n.get("line"), "NATRule", self.nat_el)
            elif kind in ("snat", "identity"):
                src, dst = self.net_ref(n.get("orig_src")), self.net_ref(n.get("orig_dst"))
                svcs = self.nat_svc(n.get("proto"), n.get("orig_port"))
                if kind == "snat":
                    t = n.get("trans_src") or ""
                    ts = "MASQ" if t == "interface" else self.one(t, ("IP", "IPRange"), n.get("out_if")) if t else None
                else:
                    ts = "Original"
                if src is None or dst is None or svcs is None or ts is None:
                    fail(f"{tag} ({kind}) not converted: an address/service/pool cannot be expressed "
                         f"(source {n.get('orig_src')}, translated {n.get('trans_src') or '-'}).")
                    continue
                part = kind == "snat" and bool(n.get("trans_port"))
                if part:
                    self.note("warn", "nat", f"{tag}: source port translation ({n['trans_port']}) is not converted.")
                x = self.natrule(nm, n.get("enabled", True), n.get("comment"), src=src, dst=dst, svcs=svcs, ins=ins,
                                 outs=outs, ts=ts)
                if kind == "identity":
                    self.note("warn", "nat", f"{tag} (no-NAT / exemption) written as a rule that translates nothing. "
                                             "Sophos applies the first matching NAT rule: keep it above masquerade rules.")
                why = ([f"source port translation ({n['trans_port']}) not carried"] if part else []) + \
                    ([f"renamed {nm} to {x}"] if x != nm else [])
                self.row("nat", nm, "partial" if part else "changed" if why else "converted", "; ".join(why),
                         "Set the port translation on the Sophos box by hand." if part else "", x, n.get("line"),
                         "NATRule", self.nat_el)
            else:
                fail(f"{tag}: NAT kind '{kind}' is not supported; not converted.", "warn")
        self.hush = ""

    def remember(self, nm, n, pub, real, in_if, vendor, dn, pport="", rport=""):
        info = (str(n.get("proto") or "tcp").lower(), str(pport), str(rport or pport)) if pport else None
        self.vip[nm] = (pub, dn, info)
        if vendor == "asa" and real:                   # ASA ACLs name the real address, by object or by 'host IP'
            for k in (real, self.host_key(real)):
                if k:
                    self.real.setdefault(k, []).append((pub, in_if, dn, info))

    def fwd(self, rule, dn, pub, info):
        """Does the rule pass port forward `dn` on Sophos, which matches the PUBLIC address and port? -> 'ok', 'no' (the
        rule is about other ports) or 'bad' (a FortiGate/ASA-style rule names the server port of a forward that changes
        the port: the rules loop then adds an allowing rule (nat_mode linked) or warns)."""
        if not info or rule["svc"] == ANY:
            return "ok"
        have = analyze.sset(rule["services"], self.svcs, self.sgroups)

        def cov(port):
            r = _rng(port)
            return bool(r) and analyze.scov(have, ({"_p"}, [model.svc("_p", info[0], dst=[list(r)])]))
        if cov(info[1]):
            return "ok"
        # SonicWall and Sophos rules match the public port too: one naming only the server port never passed this forward
        if info[2] == info[1] or not cov(info[2]) or self.m.get("vendor") in ("sonicwall", "sophos"):
            return "no"
        if (rule["tag"], dn) not in self.fwd_warned:
            self.fwd_warned.add((rule["tag"], dn))
            self.pending.append((dn, pub, info))
        return "bad"

    def host_key(self, name):
        a = self.addr.get(name)
        if a is not None and a.get("type") == "host":
            return "ip:" + str(a.get("value"))
        return "ip:" + name if model.classify(str(name))[0] == "host" else ""

    # ---- rules ----
    def fany(self, name):
        """IP families whose every address a name covers (0.0.0.0/0 -> {4}, ::/0 -> {6}; a group: of its leaves)."""
        return {model.family(a) for x in model.flatten(name, self.agroups) for a in [self.addr.get(x) or {}]
                if a.get("type") == "subnet" and str(a.get("value")).endswith("/0") and model.family(a)}

    def families(self, names):
        """IP families an address list matches: None = any; FQDN, geo and unknown names count as IPv4."""
        out = set()
        for x in names or [ANY]:
            for leaf in model.flatten(x, self.agroups):
                a = self.addr.get(leaf)
                if leaf == ANY or a is not None and a.get("type") == "any":
                    return None
                out.add(6 if model.family(a if a is not None else leaf) == 6 else 4)
        return out

    def refs(self, names, table, rule=None):
        """-> (Sophos names or ANY, missing names, tainted names)."""
        out, miss, bad = [], [], []
        for x in names or [ANY]:
            if x == ANY:
                return ANY, [], []
            r = table.get(x)
            if r is None and rule is not None and x in self.vip:     # FortiGate-style: policy names the VIP
                r = self.vip[x][0]
            if r == ANY and table is self.net and len(self.fany(x)) == 1 and all(
                    self.fany(y) for y in model.flatten(x, self.agroups)):
                continue                           # Any of ONE family: rules() gives only that family's rule Any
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
        prev, dis, profiled, guessed = None, 0, [], []
        vendor, host = self.m.get("vendor", ""), self.m.get("hostname", "")
        for r in self.m["rules"]:
            rid = str(r.get("id"))
            label = r.get("name") or f"rule {rid}"
            tag = f"Rule '{label}'" + (f" (id {rid})" if r.get("name") and r.get("id") else "")
            zs, os_, ms = self.zones_for(r.get("src_if"))
            zd, od, md = self.zones_for(r.get("dst_if"))
            why, part, chg = [], [], []
            for side, z, miss in (("source", zs, ms), ("destination", zd, md)):
                if z == set():                         # F5: written disabled, that side's zone left as Any
                    why.append(f"none of its {side} interfaces ({', '.join(miss)}) is mapped to a Sophos port (zone written as Any)")
            some = [x for z, miss in ((zs, ms), (zd, md)) if z for x in miss]
            zs, zd = zs or None, zd or None
            if some:
                self.note("info", "rules", f"{tag}: unmapped interface(s) {', '.join(some)} left out of the rule.")
                part.append(f"unmapped interface(s) {', '.join(some)} left out")
            self.pending = []
            src, m1, b1 = self.refs(r.get("src"), self.net)
            svc, m3, b3 = self.refs(r.get("services"), self.svc)
            dst, m2, b2 = self.refs(r.get("dst"), self.net, {"zs": zs, "svc": svc, "tag": tag, "services": r.get("services")})
            if m1 or m2 or m3:
                why.append("objects not converted: " + ", ".join(f"{x} ({self.gone[x]})" if x in self.gone else x
                                                                 for x in m1 + m2 + m3))
                for what, got, miss in (("source networks", src, m1), ("destination networks", dst, m2), ("services", svc, m3)):
                    if miss and got == []:
                        why.append(f"no {what} left (written as Any)")
                src, dst, svc = src or ANY, dst or ANY, svc or ANY
            if b1 or b2 or b3:
                why.append("groups written without some members: " + ", ".join(b1 + b2 + b3))
            sf, df = self.families(r.get("src")), self.families(r.get("dst"))
            rf = {r["family"]} if r.get("family") in (4, 6) else None    # the source rule matches only this family
            fams = sorted((sf & df if sf is not None and df is not None else sf or df or rf or {4}) & (rf or {4, 6}))
            fq = [x for k in ("src", "dst") for y in r.get(k) or [] for x in model.flatten(y, self.agroups)
                  if (self.addr.get(x) or {}).get("type") == "fqdn"]
            fq = f"Sophos FQDN hosts resolve IPv4 only, so IPv6 traffic for {', '.join(dict.fromkeys(fq))} is not " \
                 "matched" if fq and 6 in (sf or set()) | (df or set()) else ""
            if not fams:
                why.append(fq + ": nothing is left to match" if fq else
                           "its source and destination are of different IP families (IPv4 / IPv6): it matches nothing")
                fams = [4]
            elif fq:
                part.append(fq)
            neg = {}
            for key, val, cont in (("src_negate", src, "SourceNetworks"), ("dst_negate", dst, "DestinationNetworks")):
                if r.get(key):
                    if val == ANY:
                        why.append(f"negated '{cont}' of any matches nothing")
                    else:
                        neg[cont] = val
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
                chg.append("destination zone taken from the routing table")
            if r.get("profiles"):
                profiled.append(label)
                part.append("security profiles not carried: " + ", ".join(map(str, r["profiles"].values())))
            dw = r.get("disabled_why")                 # the reader switched it off: not "disabled in the source"
            if dw:
                why.insert(0, dw)
            src_on = bool(r.get("enabled", True) or dw)
            enabled = src_on and not why
            if why and src_on:
                dis += 1
                if why != [dw]:                        # the reader's own note already says it
                    self.note("error", "rules", f"{tag} written DISABLED: " + "; ".join(why) + ". Fix it, then enable it." + _block(r))
            base = r.get("name") or ""
            want = base or f"rule {rid}" if self.keep or base.endswith(f"_{rid}") else \
                (base or "rule")[:max(1, 60 - len(rid) - 1)] + f"_{rid}"     # F5: <name>_<id> ('#' is not a safe Sophos character)
            n, rn = self.name("rule", "rule", want)
            ref = " ".join(x for x in (host, vendor, f"rule {rid}") if x) + \
                (f" line {r['line']}" if r.get("line") and str(r["line"]) != rid else "")
            dwhy = ("written disabled: " if src_on else "disabled in the source; before enabling: ") + "; ".join(why) if why else ""
            act = {"accept": "Accept", "reject": "Reject"}.get(r.get("action"), "Drop")
            zones = (_lst("SourceZones", "Zone", sorted(zs or [])), _lst("DestinationZones", "Zone", sorted(zd or [])))
            first, made, v4 = len(self.emitted), [], None
            fa = {k: set().union(*(self.fany(x) for x in r.get(k) or [])) for k in ("src", "dst")}
            for f in fams:                             # a Sophos rule holds one IP family: <name>_v6 for the IPv6 half
                pick = lambda v, k="": ANY if v == ANY or f in fa.get(k, ()) else [x for x in v if (self.fam.get(x) or 4) == f]
                ps, pd = pick(src, "src") or ANY, pick(dst, "dst") or ANY
                excl = [_lst(c, "Network", x) for c, v in neg.items() for x in [pick(v)] if x]
                nn = n if not made else self.name("rule", "rule", f"{n[:57]}_v6")[0]
                el = self.put("FirewallRule", E(
                    "FirewallRule", E("Name", nn), E("Description", _desc(ref, dwhy, r.get("comment") or "")),
                    E("IPFamily", "IPv6") if f == 6 else None,
                    E("Status", "Enable" if enabled else "Disable"), E("Position", "After" if prev else "Top"),
                    E("PolicyType", "Network"), E("After", E("Name", prev)) if prev else None,
                    E("NetworkPolicy", E("Action", act), E("LogTraffic", "Enable" if r.get("log") else "Disable"), *zones,
                      None if ps == ANY else _lst("SourceNetworks", "Network", ps),
                      None if pd == ANY else _lst("DestinationNetworks", "Network", pd),
                      None if svc == ANY else _lst("Services", "Service", svc),
                      E("Exclusions", excl) if excl else None), transactionid=""))
                prev = nn
                made.append(nn)
                if f == 4:
                    v4 = (nn, ps, pd, bool(excl))
                for dn, pub, info in self.pending if f == 4 else ():   # rule names the server port of a port-changing forward
                    say = (f"{tag} allows port forward '{dn}' ({info[0]} {info[1]} on {', '.join(pub)} -> {info[2]} on the "
                           "server) but names the server port. Sophos matches rules on the public address and port")
                    fsvc = self.nat_svc(info[0], info[1]) if self.linked else None
                    if not fsvc or fsvc == ANY:
                        self.note("warn", "rules", say + f", so this rule does not pass the forwarded traffic: add a rule for "
                                                         f"destination {', '.join(pub)} with {info[0]} {info[1]} by hand.")
                        part.append(f"does not pass port forward {dn}: add a rule for {', '.join(pub)} {info[0]} {info[1]} by hand")
                        continue
                    fn, _ = self.name("rule", "rule", f"{nn[:54]}_fwd")
                    self.put("FirewallRule", E(
                        "FirewallRule", E("Name", fn), E("Description", _desc(ref, f"passes port forward {dn} (NAT strategy linked)", "")),
                        E("Status", "Enable" if enabled else "Disable"), E("Position", "After"), E("PolicyType", "Network"),
                        E("After", E("Name", prev)),
                        E("NetworkPolicy", E("Action", "Accept"), E("LogTraffic", "Enable" if r.get("log") else "Disable"),
                          *zones, None if ps == ANY else _lst("SourceNetworks", "Network", ps),
                          _lst("DestinationNetworks", "Network", pub), _lst("Services", "Service", fsvc)), transactionid=""))
                    prev = fn
                    self.dnat_used.add(dn)
                    self.note("info", "rules", say + f": Ark added rule '{fn}' right after it for destination {', '.join(pub)} "
                                                     f"with {info[0]} {info[1]} (NAT strategy linked).")
                    chg.append(f"rule {fn} added after it to pass port forward {dn}")
                self.emitted.append({"name": nn, "rule": r, "enabled": enabled, "zs": zs, "zd": zd, "os": os_, "od": od,
                                     "neg": bool(excl), "block": act != "Accept", "el": el, "who": f"{rid} '{label}'",
                                     "ref": ref, "fam": f})
            if len(made) > 1:
                chg.append(f"split into IPv4 rule {made[0]} and IPv6 rule {made[1]} (a Sophos rule holds one IP family)")
            if r.get("nat"):
                if v4 is None:
                    part.append("its source NAT is not written: it is an IPv6 rule (IPv6 NAT is noted only)")
                elif not self.linked_nat(r, v4[0], enabled, v4[1], v4[2], svc, v4[3], tag):
                    part.append(f"source NAT pool {r.get('pool')} not written")
                if v4 and len(made) > 1:
                    part.append(f"its IPv6 rule {made[1]} has no source NAT (IPv6 NAT is noted only)")
            st = "disabled" if why or not src_on else "partial" if part else "changed" if chg or rn else "converted"
            reason = "disabled in the source" if not src_on else "; ".join(why + part + chg + ([rn] if rn else []))
            row = self.row(
                "rule", rid, st, reason, ("Before enabling it: " + "; ".join(why) if not src_on else "Fix it, then enable it.")
                if why else "Check it on the Sophos box." if part else "", ", ".join(made), r.get("line"), "FirewallRule",
                self.emitted[first]["el"], f"{rid} '{label}'", mark=bool(why or part or chg or rn))
            for x in self.emitted[first:]:
                x["row"] = row
        if guessed:
            self.note("warn", "rules", f"{len(guessed)} rule(s) got their destination zone from the routing table, not from "
                                       "the source config (ASA ACLs have no destination interface): " + ", ".join(guessed[:30])
                                       + ("..." if len(guessed) > 30 else "") + ". Check each destination zone.")
        if profiled:
            self.note("warn", "rules", f"Security profiles (antivirus, web filter, IPS, app control) were not carried over "
                                       f"for {len(profiled)} rule(s): " + ", ".join(profiled[:30])
                                       + ("..." if len(profiled) > 30 else "") + ". Set inspection on the Sophos rules.")
        self.stats.update(rules_skipped=0, rules_disabled=dis)

    def linked_nat(self, r, rname, enabled, src, dst, svc, neg, tag):
        pool = r.get("pool") or ""
        ts = "MASQ" if not pool else self.one(pool, ("IP", "IPRange"))
        if ts is None:
            self.note("error", "nat", f"{tag}: source NAT pool '{pool}' cannot be written as one Sophos IP host or range; "
                                      "the rule is written WITHOUT its NAT.")
            return False
        outs = None
        if r.get("dst_if") and ANY not in r["dst_if"]:
            outs = list(dict.fromkeys(p for x in r["dst_if"] for p in (self.ports_for(x) or [])))
        self.natrule(f"{rname}_NAT", enabled, f"source NAT of rule {rname}", src=ANY if neg else src, dst=ANY if neg else dst,
                     svcs=ANY if neg else svc, outs=outs or None, ts=ts, link=rname)
        return True

    def shadow(self):
        """Warn when merging interfaces into one zone lets an earlier rule hide a later one with the other action
        (containment from analyze.py, the same test as the F9 rule analysis)."""
        R = [x for x in self.emitted if x["enabled"] and not x["neg"]]
        vips = {n.get("name") for n in self.m.get("nat", [])}
        for x in R:                                   # leaf sets once per rule; pair checks are then set/int work
            r = x["rule"]
            x["a"] = (analyze.aset(r.get("src"), self.addr, self.agroups, vips),
                      analyze.aset(r.get("dst"), self.addr, self.agroups, vips))
            x["s"] = analyze.sset(r.get("services"), self.svcs, self.sgroups)
        cov = lambda a, b: a is None or (b is not None and b <= a)
        hits, stop = 0, time.monotonic() + analyze.TIME_BUDGET / 3     # pairwise: never block the page on huge rule sets
        for j, b in enumerate(R):
            if time.monotonic() > stop:
                self.note("info", "rules", f"The check for rules hidden by zone merges stopped after {j} of {len(R)} rules "
                                           "(time limit); run the rule analysis on the Sophos side for the rest.")
                break
            for a in R[:j]:
                if a["block"] == b["block"] or a["fam"] != b["fam"] or not (cov(a["zs"], b["zs"]) and cov(a["zd"], b["zd"])):
                    continue
                if cov(a["os"], b["os"]) and cov(a["od"], b["od"]):
                    continue                                   # same on the source: not caused by the migration
                if analyze.acov(a["a"][0], b["a"][0]) and analyze.acov(a["a"][1], b["a"][1]) and analyze.scov(a["s"], b["s"]):
                    hits += 1
                    zones = f"{', '.join(sorted(b['zs'] or ['Any']))} -> {', '.join(sorted(b['zd'] or ['Any']))}"
                    self.note("warn", "rules", f"Rule '{a['name']}' now hides rule '{b['name']}': merging interfaces into "
                                               "zones caused this. On the source they were on different interfaces, on "
                                               f"Sophos they share zones ({zones}) and '{a['name']}' "
                                               f"({'drop' if a['block'] else 'accept'}) comes first and matches all of "
                                               f"'{b['name']}' ({'drop' if b['block'] else 'accept'}) traffic. "
                                               "Reorder the rules or use separate zones.")
                    why = f"now hidden by rule {a['name']} (merging interfaces into zones {zones} caused this)"
                    row = b["row"]
                    row["reason"] = "; ".join(x for x in (row["reason"], why) if x)
                    row["status"] = "partial" if row["status"] in ("converted", "changed") else row["status"]
                    row["action"] = row["action"] or "Reorder the rules or use separate zones."
                    b["el"].find("Description").text = _desc(b["ref"], why, b["rule"].get("comment") or "")
                    self.mark("FirewallRule", "Warning", f"rule {b['who']}: {why}", b["el"])
                    break
        self.stats["shadowed_rules"] = hits

    # ---- routes ----
    def routes(self):
        n = off = 0
        for r in self.m.get("routes", []):
            tag, key = f"Route {r.get('dst')}", model.key_of("route", r)
            fail = lambda msg: self.lost("route", key, "routes", "warn", msg, action="Add this route on the Sophos box by "
                                         "hand.", tag="UnicastRoute", line=r.get("line"))
            try:
                net = ipaddress.ip_network(str(r.get("dst")), strict=False)
            except ValueError:
                fail(f"{tag} not converted: not an IP destination.")
                continue
            gw = str(r.get("gateway") or "").strip()
            if gw in ("0.0.0.0", "::"):
                gw = ""
            if gw:
                try:
                    if ipaddress.ip_address(gw).version != net.version:
                        raise ValueError
                except ValueError:
                    fail(f"{tag} not converted: gateway '{gw}' is not an IPv{net.version} address.")
                    continue
            t = self.tunnels.get(r.get("interface"))
            if t and any(net.version == x.version and net.subnet_of(x) for x in t[1]):
                self.row("route", key, "converted", f"carried by IPsec connection {t[0]} (Sophos routes the remote networks "
                         "of a site-to-site connection itself)", target=t[0], line=r.get("line"))
                continue
            ports = self.ports_for(r.get("interface"))
            if ports == []:
                fail(f"{tag} via {r.get('interface')} not converted: that interface is not mapped to a Sophos port.")
                continue
            if not gw and (not ports or len(ports) != 1):
                fail(f"{tag} not converted: it has no gateway and no single mapped interface.")
                continue
            dist = r.get("distance")
            el = self.put("UnicastRoute", E(
                "UnicastRoute", E("IPFamily", f"IPv{net.version}"), E("DestinationIP", str(net.network_address)),
                E("Netmask", str(net.netmask if net.version == 4 else net.prefixlen)),      # IPv6: prefix (Sophos tool)
                E("Gateway", gw), E("Interface", "" if gw else ports[0]), E("Distance", "0"),
                E("AdministrativeDistance", str(dist if isinstance(dist, int) and 0 <= dist <= 255 else 1)),
                E("Description", (r.get("comment") or "")[:255]), E("Status", "ON" if r.get("enabled", True) else "OFF"),
                E("Blackhole", "Disable"), transactionid=""))
            self.row("route", key, "converted", "" if r.get("enabled", True) else "disabled in the source (written OFF)", "",
                     f"{net} via {gw or ports[0]}", r.get("line"), "UnicastRoute", el)
            n, off = n + bool(r.get("enabled", True)), off + (not r.get("enabled", True))
        if n:
            self.note("info", "routes", f"{n} static route(s) are imported switched on; a default route takes effect as soon "
                                        "as its interface is up." + (f" {off} disabled on the source are written OFF." if off else ""))


    # ---- dynamic routing ----
    def port(self, x):
        p = self.ports_for(x) or []
        return p[0] if len(p) == 1 else None

    def routing(self):
        """m["ospf"] / m["bgp"] -> console commands (ROUTING_FILE), or "". The XML API and Entities.xml have no OSPF/BGP
        entity (API index, v19-v22); SFOS takes them on its routing console: Route configuration > Configure unicast
        routing > OSPF / BGP, Cisco-style commands, saved by 'write' (Command line help > Route configuration)."""
        by, blocks = {i["name"]: i for i in self.m["interfaces"]}, []
        rid_ok = lambda x: model.family(str(x or "")) == 4 and str(x) != "0.0.0.0"
        o = self.m.get("ospf")
        if o:
            rid, lines, left = str(o.get("router_id") or ""), [], []
            if rid and rid_ok(rid):
                lines.append(f" ospf router-id {rid}")
            elif rid and rid != "0.0.0.0":               # 0.0.0.0 = not set (the box picks one)
                left.append(f"router-id {rid} (not an IPv4 address)")
            for a in o.get("areas") or []:
                aid = str(a.get("id", ""))
                if not (aid.isdigit() and int(aid) < 2 ** 32 or model.family(aid) == 4 and "/" not in aid):
                    left.append(f"area '{aid}' (not an area id)")
                    continue
                nets = list(a.get("networks") or [])
                for x in a.get("interfaces") or []:        # Sophos enables OSPF by network: the interface's subnet
                    try:
                        if not self.port(x):
                            raise ValueError
                        nets.append(str(ipaddress.IPv4Interface((by.get(x) or {}).get("ip") or "").network))
                    except ValueError:
                        left.append(f"interface {x} of area {aid} (not mapped to one Sophos port, or no IPv4 address)")
                for c in dict.fromkeys(nets):
                    try:
                        lines.append(f" network {ipaddress.IPv4Network(str(c), strict=False)} area {aid}")
                    except ValueError:
                        left.append(f"network {c} of area {aid} (OSPFv2 takes IPv4 networks; set OSPFv3 up by hand)")
                typ = str(a.get("type") or "normal").lower()      # optional area key (PAN-OS reader): normal|stub|nssa
                if typ in ("stub", "nssa"):                       # neighbours must agree on it, or no adjacency forms
                    lines.append(f" area {aid} {typ}")
                elif typ != "normal":
                    left.append(f"area {aid} type {typ}")
            for x in o.get("passive") or []:
                (lines.append(f" passive-interface {self.port(x)}") if self.port(x) else
                 left.append(f"passive interface {x} (not mapped to one Sophos port)"))
            for x in o.get("redistribute") or []:
                (lines.append(f" redistribute {x}") if x in ("connected", "static", "rip", "bgp") else
                 left.append(f"redistribute {x}"))
            blocks.append(self.dyn("ospf", "OSPF", "2", "router ospf", lines, left))
        b = self.m.get("bgp")
        if b:
            asn, lines, left, v6n, nets, ebgp = str(b.get("asn") or ""), [], [], [], {4: [], 6: []}, False
            asn_ok = lambda x: str(x).isdigit() and 1 <= int(x) <= 4294967295
            if not asn_ok(asn):
                self.lost("bgp", f"AS {asn}", "routes", "warn", f"BGP with AS '{asn}' not written: not an AS number "
                          "Sophos takes (1-4294967295).", action="Set BGP up on the Sophos console by hand.")
                b = None
        if b:
            rid = str(b.get("router_id") or "")
            if rid and rid_ok(rid):
                lines.append(f" bgp router-id {rid}")
            elif rid and rid != "0.0.0.0":
                left.append(f"router-id {rid} (not an IPv4 address)")
            for nb in b.get("neighbors") or []:
                ip, ra = str(nb.get("ip") or ""), str(nb.get("remote_as") or "")
                if not model.family(ip) or "/" in ip or not asn_ok(ra):
                    left.append(f"neighbor {ip or '?'} (remote AS '{ra}')")
                    continue
                lines.append(f" neighbor {ip} remote-as {ra}")
                d = re.sub(r"[^\w.\-:@()+/]+", "_", str(nb.get("description") or "")).strip("_")[:80]
                lines += [f" neighbor {ip} description {d}"] if d else []
                us = str(nb.get("update_source") or "")
                if us:
                    p = us if model.family(us) and "/" not in us else self.port(us)
                    (lines.append(f" neighbor {ip} update-source {p}") if p else
                     left.append(f"update-source {us} of neighbor {ip} (not mapped to one Sophos port)"))
                mh = nb.get("ebgp_multihop")
                if mh is True or isinstance(mh, int) and not isinstance(mh, bool) and 1 <= mh <= 255:
                    lines.append(f" neighbor {ip} ebgp-multihop" + ("" if mh is True else f" {mh}"))
                lines += [f" neighbor {ip} shutdown"] if nb.get("shutdown") else []
                v6n += [ip] if model.family(ip) == 6 else []
                ebgp = ebgp or ra != asn
            if ebgp:   # SFOS 22+ (FRR) sends nothing to an eBGP peer without a policy unless this is off (avanet KB)
                lines.insert(1 if lines[:1] and "router-id" in lines[0] else 0, " no bgp ebgp-requires-policy")
            for c in b.get("networks") or []:
                try:
                    n = ipaddress.ip_network(str(c), strict=False)
                    nets[n.version].append(str(n))
                except ValueError:
                    left.append(f"network {c}")
            red = [x for x in b.get("redistribute") or [] if x in ("connected", "static", "ospf", "rip")]
            left += [f"redistribute {x}" for x in b.get("redistribute") or [] if x not in red]
            # Sophos help, Configure BGP: networks per address family; an IPv6 neighbor is activated in ipv6 unicast only
            for af, body in (("ipv4", [f"  network {x}" for x in nets[4]] + [f"  redistribute {x}" for x in red] +
                                       [f"  no neighbor {x} activate" for x in v6n]),
                             ("ipv6", [f"  network {x}" for x in nets[6]] + [f"  neighbor {x} activate" for x in v6n])):
                lines += [f" address-family {af} unicast"] + body + [" exit"] if body else []
            if not any(" remote-as " in x for x in lines):
                left.append("no neighbor was written, so BGP peers with nobody")
            blocks.append(self.dyn("bgp", f"AS {asn}", "3", f"router bgp {asn}", lines, left))
        if not blocks:
            return ""
        self.note("warn", "routes", f"Dynamic routing is in {ROUTING_FILE}, not in the import: Sophos takes OSPF/BGP only on "
                                    "its console. Paste it there, set authentication keys by hand (never carried), and "
                                    "allow 'Dynamic routing' in Administration > Device access for the zones facing the peers.")
        return ("! Ark: Sophos Firewall dynamic routing. Entities.xml cannot hold OSPF or BGP: paste each block on the console\n"
                "! (SFOS 22 and older: menu 3 Route configuration > 1 Configure unicast routing > 2 OSPF / 3 BGP;\n"
                "! SFOS 23: menu 3 > 1 opens router# directly, skip 'enable'). Authentication keys are never carried: add\n"
                "! them by hand. Allow 'Dynamic routing' in Device access for the zones facing peers.\n"
                "! 'no bgp ebgp-requires-policy' is for SFOS 22+ (FRR); older firmware may call it unknown: ignore that.\n"
                + "".join(blocks))

    def dyn(self, kind, name, menu, head, lines, left):
        """One console block + its ledger row (partial: commands to paste, not part of the import) + a note for what is
        left out."""
        if left:
            label = name if name.upper().startswith(kind.upper()) else f"{kind.upper()} {name}"
            self.note("warn", "routes", f"{label}: not carried to Sophos: " + "; ".join(left) + ".")
        self.row(kind, name, "partial", f"written as console commands in {ROUTING_FILE} (the Sophos import cannot hold "
                 f"{kind.upper()})" + ("; left out: " + "; ".join(left) if left else ""),
                 f"Paste the {kind.upper()} block of {ROUTING_FILE} on the Sophos console (3 > 1 > {menu})"
                 + (" and add what was left out by hand." if left else "."), ROUTING_FILE)
        return (f"!\n! ---- {kind.upper()}: console menu 3 > 1 > {menu} ----\n" + "".join(
            "! Warning: not carried: " + x + "\n" for x in left) + "enable\nconfigure terminal\n" + head + "\n" +
            "".join(x + "\n" for x in lines) + "exit\nend\nwrite\n")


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


def check(xml_text, ports=(), known=()):
    """Closed-world check of a written Entities.xml: every name an entity uses is defined earlier in the file or is a
    verified built-in. `ports`: interfaces used but not created by the file (they must exist on the box beforehand);
    `known`: other names the file uses but does not create (delta / unticked sections: already on the box).
    Also name limits. Returns a list of problems (empty = fine). XML comments (Ark marks) are ignored."""
    root = ET.fromstring(xml_text)
    known = set(known)
    nets, svcs, zones, rules, prob = set(known), set(known), {"LAN", "WAN", "DMZ", "VPN", "WiFi"} | known, set(known), []
    ports = set(ports)
    hosts_ip, hosts_fq, plain_svcs, profs = set(known), set(known), set(known), set(known) | VPN_POLICIES

    def need(kind, have, names, who):
        prob.extend(f"{who}: unknown {kind} '{x}'" for x in names if x not in have)

    fam = {}                                             # IPHost / IPHostGroup -> IPv4 | IPv6: never mixed in one entity

    def mix(f, names, who):
        prob.extend(f"{who}: '{x}' is {fam[x]}, not {f}" for x in names if fam.get(x, f) != f)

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
        if e.tag == "VPNProfile":
            profs.add(n)
            continue
        if e.tag == "VPNIPSecConnection":
            c = e.find("Configuration")
            who = f"{e.tag} '{_txt(c, 'Name')}'"
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,99}", _txt(c, "Name")):
                prob.append(f"{who}: bad name (a letter, then letters, digits, _; max 100)")
            need("IPsec policy", profs, [_txt(c, "Policy")], who)
            need("port", ports, [_txt(c, "LocalWANPort")], who)
            need("IP host", hosts_ip, [(x.text or "").strip() for x in c.findall("LocalSubnet")] +
                 _items(c, "RemoteNetwork", "Network"), who)
            if not 5 <= len(_txt(c, "PresharedKey")) <= 64:
                prob.append(f"{who}: the pre-shared key must be 5 to 64 characters")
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
            if e.tag == "IPHost":
                fam[n] = _txt(e, "IPFamily") or "IPv4"
        elif e.tag == "IPHostGroup":
            need("IP host", hosts_ip, _items(e, "HostList", "Host"), who)
            mix(_txt(e, "IPFamily") or "IPv4", _items(e, "HostList", "Host"), who)
            fam[n] = _txt(e, "IPFamily") or "IPv4"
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
                mix(_txt(e, "IPFamily") or "IPv4", _items(base, "SourceNetworks", "Network") +
                    _items(base, "DestinationNetworks", "Network"), who)
                need("service", svcs, _items(base, "Services", "Service"), who)
            rules.add(n)
        elif e.tag == "NATRule":
            if _txt(e, "LinkedFirewallrule") != "None":
                need("rule", rules, [_txt(e, "LinkedFirewallrule")], who)
            need("network", nets, _items(e, "OriginalSourceNetworks", "Network") + _items(e, "OriginalDestinationNetworks", "Network"), who)
            mix(_txt(e, "IPFamily") or "IPv4", _items(e, "OriginalSourceNetworks", "Network") + _items(
                e, "OriginalDestinationNetworks", "Network") + [_txt(e, "TranslatedSource"), _txt(e, "TranslatedDestination")], who)
            need("service", svcs, _items(e, "OriginalServices", "Service"), who)
            need("port", ports, _items(e, "InboundInterfaces", "Interface") + _items(e, "OutboundInterfaces", "Interface"), who)
            need("network", nets | {"Original", "MASQ"}, [_txt(e, "TranslatedSource")], who)
            need("network", nets | {"Original"}, [_txt(e, "TranslatedDestination")], who)
            need("service", svcs | {"Original"}, [_txt(e, "TranslatedService")], who)
            if e.find("NATMethod") is not None or e.find("HealthCheck") is not None:
                prob.append(f"{who}: NATMethod/HealthCheck must be left out on plain rules")
    return prob
