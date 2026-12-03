"""Tests for sophos.py (Sophos Firewall reader/writer): python test_sophos.py
Fixtures in fixtures/sophos always run. ASA/FortiGate fixtures and the real backups in samples/ run through the writer
when asa.py / fortigate_ir.py and the files are present."""
import glob, io, os, re, sys, tarfile, unittest
import xml.etree.ElementTree as ET
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import model, sophos
from model import ANY

FIX = os.path.join(HERE, "fixtures", "sophos")
PROTOCOLS_PM = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp", "ark-sophos-util", "Protocols.pm")


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


def msgs(notes, level=None):
    return " | ".join(n["msg"] for n in notes if level is None or n["level"] == level)


def els(xml, tag):
    return ET.fromstring(xml).findall(tag)


def base():
    """Small FortiGate-like model: two LAN ports, one WAN port."""
    m = model.empty("fortigate")
    m["interfaces"] = [model.iface("port1", ip="10.1.0.1/24", role="lan", access=["ping", "https"]),
                       model.iface("port2", ip="10.2.0.1/24", role="lan"),
                       model.iface("wan1", ip="203.0.113.2/29", role="wan"),
                       model.iface("vlan10", kind="vlan", vlan=10, parent="port1", ip="10.10.0.1/24"),
                       model.iface("unused", ip="10.9.0.1/24")]
    m["addresses"] = [model.addr("net1", "subnet", "10.1.0.0/24"), model.addr("net2", "subnet", "10.2.0.0/24"),
                      model.addr("srv", "host", "10.2.0.10"), model.addr("pub", "host", "203.0.113.10"),
                      model.addr("rng", "range", "10.2.0.20-10.2.0.30"), model.addr("web", "fqdn", "www.example.com"),
                      model.addr("geo1", "geo", "SA")]
    return m


IFMAP = {"port1": {"port": "Port1", "zone": "LAN"}, "port2": {"port": "Port2", "zone": "LAN"},
         "wan1": {"port": "Port3", "zone": "WAN"}, "vlan10": {"port": "Port1.10", "zone": "DMZ"}}


def write(m, ifmap=IFMAP, **kw):
    out = sophos.write(m, dict(ifmap=ifmap, **kw))
    xml = out["files"][0]["content"]
    # write() runs check() on its own output, trusting only the ports it tells the engineer to create or check
    assert not any(n["area"] == "check" for n in out["notes"]), msgs(out["notes"])
    return out, xml


# =====================================================================================================================
class TestTables(unittest.TestCase):
    def test_protocol_trap_numbers(self):
        self.assertEqual(sophos.IP_PROTOS[4], "IP")         # Sophos 'IP' is IP-in-IP (4), not 'any'
        self.assertEqual(sophos.IP_PROTOS[94], "IPIP")
        self.assertEqual(sophos.IP_PROTOS[89], "OSPFIGP")
        self.assertEqual(sophos.IP_PROTOS[99], "IPProto99")
        self.assertEqual(len(sophos.IP_PROTOS), 256)

    def test_icmp_strings(self):
        self.assertEqual(sophos.ICMP4[8][0], "Echo")
        self.assertEqual(sophos.ICMP4[0][0], "Echo Reply")
        self.assertEqual(sophos.ICMP6[128][0], "Echo Request")
        self.assertEqual(sophos.ICMP4[11][1][1], "Fragement Reassembly Time Exceeded")   # Sophos typo, on purpose

    @unittest.skipUnless(os.path.exists(PROTOCOLS_PM), "Sophos-Migration-Utility-CLI clone not present")
    def test_tables_match_protocols_pm(self):
        with open(PROTOCOLS_PM, encoding="utf-8") as fh:
            src = fh.read()
        qw = re.search(r"\$IP_PROTOS = \{ qw\((.*?)\) \}", src, re.S).group(1).split()
        self.assertEqual({int(qw[i]): qw[i + 1] for i in range(0, len(qw), 2)},
                         {k: v for k, v in sophos.IP_PROTOS.items() if not v.startswith("IPProto")})
        for var, table in (("ICMP4", sophos.ICMP4), ("ICMP6", sophos.ICMP6)):
            block = re.search(r"our \$" + var + r" = \{(.*?)\n\};", src, re.S).group(1)
            for t, body in re.findall(r"(\d+)\s*=>\s*\{\s*name\s*=>\s*(.*?)\}", block, re.S):
                name = re.match(r'"([^"]*)"', body).group(1)
                codes = {int(c): s for c, s in re.findall(r'(\d+)\s*=>\s*"([^"]*)"', body)}
                self.assertEqual(table[int(t)], (name, codes), f"{var} type {t}")
            self.assertEqual(len(re.findall(r"name\s*=>", block)), len(table), var)


# =====================================================================================================================
class TestRead(unittest.TestCase):
    def test_every_fixture_reads_and_validates(self):
        files = sorted(glob.glob(os.path.join(FIX, "*.xml")))
        self.assertEqual(len(files), 5)
        for f in files:
            m = sophos.read(fixture(os.path.basename(f)), f)
            self.assertFalse([n for n in m["notes"] if n["area"] == "file"], f)
            self.assertEqual(model.validate(m), [], f)
            self.assertEqual(m["vendor"], "sophos")

    def test_detect(self):
        self.assertTrue(sophos.detect(fixture("sample1-objects-rules.xml")))
        self.assertFalse(sophos.detect("config system global\n    set hostname x\nend\n"))
        self.assertTrue(sophos.detect(sophos.tar_bytes(fixture("sample1-objects-rules.xml").encode())))

    def test_sample1_objects_rules(self):
        m = sophos.read(fixture("sample1-objects-rules.xml"))
        a = {x["name"]: x for x in m["addresses"]}
        g = {x["name"]: x for x in m["addr_groups"]}
        s = {x["name"]: x for x in m["services"]}
        sg = {x["name"]: x for x in m["svc_groups"]}
        self.assertEqual((a["LAN_Users"]["type"], a["LAN_Users"]["value"]), ("subnet", "10.10.0.0/16"))
        self.assertEqual(a["RNG_Dhcp"]["value"], "10.10.1.100-10.10.1.200")
        self.assertEqual(a["FQDN_Updates"]["type"], "fqdn")
        self.assertEqual(g["LST_Partners"]["members"], ["LST_Partners_1", "LST_Partners_2"])   # IPList -> group
        self.assertEqual(g["GRP_Servers"]["members"], ["SRV_Web01", "SRV_Db01"])
        self.assertEqual((s["TCP_8443"]["proto"], s["TCP_8443"]["dst"]), ("tcp", [[8443, 8443]]))
        self.assertEqual(sg["TCPUDP_5060"]["members"], ["TCPUDP_5060_1", "TCPUDP_5060_2"])     # mixed ports -> group
        self.assertEqual(s["TCPUDP_5060_2"]["dst"], [[5060, 5060], [10000, 20000]])
        self.assertEqual((s["IP_GRE"]["proto"], s["IP_GRE"]["ipproto"]), ("ip", 47))
        self.assertEqual((s["ICMP_Echo"]["icmp_type"], s["ICMP_Echo"]["icmp_code"]), (8, 0))
        self.assertEqual(s["HTTP"]["dst"], [[80, 80]])                                         # assumed built-in
        self.assertIn("'HTTP' is a Sophos built-in", msgs(m["notes"], "warn"))
        r = m["rules"]
        self.assertEqual([x["name"] for x in r], ["LAN_to_WAN_web", "LAN_to_SRV", "Deny_rest"])
        self.assertEqual((r[0]["src_if"], r[0]["dst_if"], r[0]["services"]), (["LAN"], ["WAN"], ["SG_Web"]))
        self.assertEqual((r[2]["action"], r[2]["src"], r[2]["dst_if"]), ("deny", [ANY], [ANY]))
        self.assertTrue(r[0]["nat"])                       # linked SNAT folds into its rule
        self.assertEqual(r[0]["pool"], "")
        self.assertEqual(m["nat"], [])
        self.assertEqual([x["dst"] for x in m["routes"]], ["0.0.0.0/0", "172.16.0.0/16"])
        self.assertEqual(m["routes"][1]["distance"], 10)

    def test_sample2_interfaces_vpn(self):
        m = sophos.read(fixture("sample2-interfaces-vpn.xml"))
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["Port2"]["ip"], i["Port2"]["zone"], i["Port2"]["enabled"]), ("10.10.0.1/16", "LAN", False))
        self.assertEqual(i["Port3"]["mode"], "dhcp")
        self.assertEqual((i["Port2.120"]["kind"], i["Port2.120"]["vlan"], i["Port2.120"]["parent"]), ("vlan", 120, "Port2"))
        self.assertEqual((i["Port2:1"]["kind"], i["Port2:1"]["parent"]), ("other", "Port2"))
        self.assertEqual({z["name"]: z["interfaces"] for z in m["zones"]}["DMZ"], ["Port2.120"])
        v = m["vpns"][0]
        self.assertEqual((v["name"], v["peer"], v["ike"], v["psk"], v["interface"]), ("to_HQ", "203.0.113.50", 2, True, "Port3"))
        self.assertEqual((v["local"], v["remote"]), (["10.10.0.0/16"], ["192.168.100.0/24"]))
        self.assertNotIn("CHANGE_ME", repr(m))             # pre-shared keys are never read
        self.assertEqual(m["routes"][0]["interface"], "Port2.120")

    def test_sample3_dnat_and_user_rule(self):
        m = sophos.read(fixture("sample3-dnat-user-rule.xml"))
        n = m["nat"][0]
        self.assertEqual((n["kind"], n["orig_dst"], n["trans_dst"], n["proto"], n["orig_port"], n["trans_port"], n["in_if"]),
                         ("dnat", "PUB_203_0_113_20", "SRV_Web01", "tcp", "443", "8443", "Port3"))
        u = m["rules"][1]
        self.assertEqual((u["users"], u["src_if"], u["dst_if"]), (["Open Group"], ["VPN"], ["LAN"]))
        self.assertEqual(m["users"], ["Open Group"])
        self.assertIn("user rule", msgs(m["notes"], "warn"))

    def test_synthetic_full(self):
        m = sophos.read(fixture("sfos-synthetic-full.xml"))
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual((s["ping"]["proto"], s["ping"]["icmp_type"], s["ping"]["icmp_code"]), ("icmp", 8, 0))
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual(a["#Port2"]["value"], "203.0.113.2")                          # interface host
        k = {x["name"]: x for x in m["nat"]}
        self.assertEqual((k["DNAT web"]["kind"], k["DNAT web"]["orig_dst"], k["DNAT web"]["trans_dst"]), ("dnat", "#Port2", "web-srv"))
        self.assertEqual((k["SNAT lan"]["kind"], k["SNAT lan"]["trans_src"], k["SNAT lan"]["out_if"]), ("snat", "interface", "Port2"))
        self.assertTrue(all(r["enabled"] for r in m["routes"]))

    def test_fixture_uses_sophos_icmp_strings(self):
        x = fixture("sfos-synthetic-full.xml")
        self.assertNotIn("<ICMPType>Echo Request</ICMPType>", x)   # 'Echo Request' is ICMPv6 only
        self.assertIn("<ICMPType>Echo</ICMPType><ICMPCode>No Code</ICMPCode>", x)

    def test_sfoslint_rules(self):
        m = sophos.read(fixture("sfos-sfoslint-rules.xml"))
        self.assertEqual(len(m["rules"]), 10)
        self.assertIn("Webcam da fuori", msgs(m["notes"], "error"))
        self.assertIn("GUEST", [z["name"] for z in m["zones"]])

    def test_xxe_refused(self):
        x = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]><Configuration><IPHost><Name>&x;</Name></IPHost></Configuration>'
        m = sophos.read(x)
        self.assertIn("XXE", msgs(m["notes"], "error"))
        self.assertEqual(m["addresses"], [])

    def test_tar_input_with_extra_members(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for nm, data in (("./hashFile.json", b"{}"), ("./Entities.xml", fixture("sample1-objects-rules.xml").encode())):
                ti = tarfile.TarInfo(nm)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
        m = sophos.read(buf.getvalue(), "Export.tar")
        self.assertEqual(len(m["rules"]), 3)

    def test_odd_input_never_raises(self):
        for bad in (b"\x00\x01garbage", "", "<foo/>", "<Configuration><IPHost><Name>x</Name><HostType>IP</HostType>"
                    "<IPAddress>999.1.1.1</IPAddress></IPHost><FirewallRule><Name>r</Name></FirewallRule></Configuration>",
                    b"\x00" * 600):
            m = sophos.read(bad)
            self.assertIsInstance(m["notes"], list)
        m = sophos.read("<foo/>")
        self.assertIn("not a Sophos", msgs(m["notes"], "error"))

    def test_icmp_wildcards(self):
        self.assertEqual(sophos._Reader.icmp(False, "Any Type", "Any code"), (None, None))
        self.assertEqual(sophos._Reader.icmp(False, "Echo", "any code"), (8, None))
        self.assertEqual(sophos._Reader.icmp(True, "Echo Request", "No Code"), (128, 0))
        self.assertEqual(sophos._Reader.icmp(False, "Echo Request", "No Code")[0], False)   # v6 name in v4 table

    def test_disabled_linked_nat_is_not_switched_on(self):
        x = """<Configuration><FirewallRule><Name>r1</Name><Status>Enable</Status><NetworkPolicy><Action>Accept</Action>
          </NetworkPolicy></FirewallRule><NATRule><Name>n1</Name><Status>Disable</Status><LinkedFirewallrule>r1</LinkedFirewallrule>
          <TranslatedSource>MASQ</TranslatedSource></NATRule></Configuration>"""
        m = sophos.read(x)
        self.assertEqual((m["rules"][0]["nat"], m["nat"]), (False, []))
        self.assertIn("'n1' (source NAT linked to rule 'r1') is disabled", msgs(m["notes"], "warn"))

    def test_legacy_and_business_rules(self):
        x = """<Configuration APIVersion="1702.1">
          <FirewallRule><Name>old</Name><Status>Enable</Status><PolicyType>Network</PolicyType>
            <NetworkPolicy><Action>Accept</Action><RewriteSourceAddress>Enable</RewriteSourceAddress><NATPolicy>MASQ</NATPolicy></NetworkPolicy></FirewallRule>
          <FirewallRule><Name>biz</Name><PolicyType>BusinessApplication</PolicyType><BusinessPolicy/></FirewallRule>
        </Configuration>"""
        m = sophos.read(x)
        e = msgs(m["notes"], "error")
        self.assertIn("pre-v18 NAT settings", e)
        self.assertIn("'biz'", e)
        self.assertEqual([r["name"] for r in m["rules"]], ["old"])

    def test_exclusion_becomes_negate(self):
        x = """<Configuration><IPHost><Name>bad</Name><IPFamily>IPv4</IPFamily><IPAddress>1.2.3.4</IPAddress><HostType>IP</HostType></IPHost>
          <FirewallRule><Name>r</Name><Status>Enable</Status><NetworkPolicy><Action>Accept</Action>
          <Exclusions><SourceNetworks><Network>bad</Network></SourceNetworks></Exclusions></NetworkPolicy></FirewallRule></Configuration>"""
        r = sophos.read(x)["rules"][0]
        self.assertEqual((r["src"], r.get("src_negate"), r["enabled"]), (["bad"], True, True))

    def test_unknown_object_disables_block_rule(self):
        x = """<Configuration><IPHost><Name>ok</Name><IPFamily>IPv4</IPFamily><IPAddress>1.2.3.4</IPAddress><HostType>IP</HostType></IPHost>
          <FirewallRule><Name>blk</Name><Status>Enable</Status><NetworkPolicy><Action>Drop</Action>
          <SourceNetworks><Network>ok</Network><Network>Internet IPv4 group</Network></SourceNetworks></NetworkPolicy></FirewallRule></Configuration>"""
        m = sophos.read(x)
        r = m["rules"][0]
        self.assertEqual((r["enabled"], r["src"]), (False, ["ok"]))
        self.assertIn("BLOCK rule", msgs(m["notes"], "error"))


# =====================================================================================================================
class TestWrite(unittest.TestCase):
    def test_icmp_and_protocol_services(self):
        m = base()
        m["services"] = [model.svc("echo", "icmp", icmp_type=8), model.svc("echo0", "icmp", icmp_type=8, icmp_code=0),
                         model.svc("portunr", "icmp", icmp_type=3, icmp_code=3), model.svc("v6echo", "icmp6", icmp_type=128),
                         model.svc("allicmp", "icmp"), model.svc("ipip", "ip", ipproto=4), model.svc("nos", "ip", ipproto=94),
                         model.svc("p99", "ip", ipproto=99), model.svc("weird", "icmp", icmp_type=200)]
        out, xml = write(m)
        d = {e.findtext("Name"): e for e in els(xml, "Services")}
        self.assertEqual((d["echo"].findtext("Type"), d["echo"].findtext(".//ICMPType"), d["echo"].findtext(".//ICMPCode")),
                         ("ICMP", "Echo", "Any code"))
        self.assertEqual(d["echo0"].findtext(".//ICMPCode"), "No Code")
        self.assertEqual((d["portunr"].findtext(".//ICMPType"), d["portunr"].findtext(".//ICMPCode")),
                         ("Destination Unreachable", "Port Unreachable"))
        self.assertEqual((d["v6echo"].findtext("Type"), d["v6echo"].findtext(".//ICMPv6Type")), ("ICMPv6", "Echo Request"))
        self.assertEqual((d["allicmp"].findtext("Type"), d["allicmp"].findtext(".//ProtocolName")), ("IP", "ICMP"))
        self.assertEqual(d["ipip"].findtext(".//ProtocolName"), "IP")
        self.assertEqual(d["nos"].findtext(".//ProtocolName"), "IPIP")
        self.assertEqual(d["p99"].findtext(".//ProtocolName"), "IPProto99")
        self.assertNotIn("weird", d)
        self.assertIn("Service 'weird' not converted", msgs(out["notes"], "warn"))

    def test_tcp_udp_ports(self):
        m = base()
        m["services"] = [model.svc("dns53", "tcp-udp", dst=[[53, 53]]), model.svc("hi", "tcp", dst=[[0, 1023]], src=[[1024, 65535]]),
                         model.svc("sctp", "sctp", dst=[[9, 9]])]
        out, xml = write(m)
        d = {e.findtext("Name"): e for e in els(xml, "Services")}
        self.assertEqual([x.findtext("Protocol") for x in d["dns53"].iter("ServiceDetail")], ["TCP", "UDP"])
        det = d["hi"].find(".//ServiceDetail")
        self.assertEqual((det.findtext("DestinationPort"), det.findtext("SourcePort")), ("1:1023", "1024:65535"))
        self.assertNotIn("sctp", d)

    def test_mixed_nested_and_empty_groups(self):
        m = base()
        m["services"] = [model.svc("t", "tcp", dst=[[80, 80]]), model.svc("u", "udp", dst=[[53, 53]]),
                         model.svc("i", "icmp", icmp_type=8), model.svc("s", "sctp", dst=[[1, 1]])]
        m["svc_groups"] = [{"name": "inner", "members": ["u", "i"], "comment": ""},
                           {"name": "outer", "members": ["t", "inner"], "comment": ""},
                           {"name": "empty", "members": ["s"], "comment": ""}]
        m["addr_groups"] = [{"name": "g1", "members": ["srv", "web"], "comment": ""},
                            {"name": "g2", "members": ["g1", "net1"], "comment": ""},
                            {"name": "gnone", "members": ["geo1"], "comment": ""}]
        out, xml = write(m)
        sg = {e.findtext("Name"): [x.text for x in e.iter("Service")] for e in els(xml, "ServiceGroup")}
        self.assertEqual(sg["outer"], ["t", "u", "i"])     # flattened, several Services of different Type
        self.assertNotIn("empty", sg)
        self.assertIn("'empty' not written", msgs(out["notes"]))
        ig = {e.findtext("Name"): [x.text for x in e.iter("Host")] for e in els(xml, "IPHostGroup")}
        fg = {e.findtext("Name"): [x.text for x in e.iter("FQDNHost")] for e in els(xml, "FQDNHostGroup")}
        self.assertEqual((ig["g2"], fg["g2_fqdn"]), (["srv", "net1"], ["web"]))
        self.assertNotIn("gnone", ig)

    def test_name_limits_and_reserved(self):
        m = base()
        m["services"] = [model.svc("S" * 70, "tcp", dst=[[1, 1]]), model.svc("HTTP", "tcp", dst=[[80, 80]])]
        m["addresses"].append(model.addr("a,b/c#d" + "x" * 80, "host", "10.0.0.9"))
        out, xml = write(m, dict(IFMAP, port2={"port": "Port2", "zone": "Guest-Net 1"}))
        names = [e.findtext("Name") for e in ET.fromstring(xml)]
        self.assertTrue(all("," not in n and len(n) <= 60 for n in names))
        svc = [e.findtext("Name") for e in els(xml, "Services")]
        self.assertTrue(all(len(n) <= 50 for n in svc))
        self.assertNotIn("HTTP", svc)                      # never overwrite a Sophos built-in
        self.assertEqual([e.findtext("Name") for e in els(xml, "Zone")], ["Guest_Net_1"])
        self.assertEqual(els(xml, "Zone")[0].findtext(".//HTTPS"), "Disable")
        self.assertIn("Renamed", msgs(out["notes"], "info"))

    def test_element_order_and_tar(self):
        m = base()
        m["services"] = [model.svc("t", "tcp", dst=[[80, 80]])]
        m["svc_groups"] = [{"name": "sg", "members": ["t"], "comment": ""}]
        m["addr_groups"] = [{"name": "g", "members": ["srv"], "comment": ""}]
        m["rules"] = [model.rule(1, name="r1", src_if=["port1"], dst_if=["wan1"], src=["g"], services=["sg"], action="accept",
                                 nat=True)]
        m["routes"] = [model.route("0.0.0.0/0", "203.0.113.1", "wan1")]
        out, xml = write(m, dict(IFMAP, port2={"port": "Port2", "zone": "Branch"}))
        tags = [e.tag for e in ET.fromstring(xml)]
        first = [tags.index(t) for t in ("Zone", "Interface", "VLAN", "IPHost", "Services", "UnicastRoute", "IPHostGroup",
                                         "ServiceGroup", "FirewallRule", "NATRule")]
        self.assertEqual(first, sorted(first))
        self.assertEqual(tags, sorted(tags, key=sophos.ORDER.index))
        f = {x["name"]: x for x in out["files"]}
        self.assertEqual({x["kind"] for x in out["files"]}, {"import"})
        with tarfile.open(fileobj=io.BytesIO(f["sophos-import.tar"]["content"])) as t:
            self.assertEqual(t.getnames(), ["Entities.xml"])
            self.assertEqual(t.extractfile("Entities.xml").read().decode("utf-8"), f["Entities.xml"]["content"])
        self.assertTrue(xml.startswith('<?xml version="1.0" encoding="UTF-8"?>\n<Configuration APIVersion="2105.1"'))
        self.assertEqual(sophos.read(f["sophos-import.tar"]["content"])["rules"][0]["name"], "r1")   # reads back

    def test_interfaces_only_mapped_and_off(self):
        out, xml = write(base())
        i = {e.findtext("Hardware"): e for e in els(xml, "Interface")}
        self.assertEqual(sorted(i), ["Port1", "Port2", "Port3"])           # 'unused' is not in the map
        self.assertTrue(all(e.findtext("InterfaceStatus") == "OFF" for e in i.values()))
        self.assertEqual((i["Port1"].findtext("IPAddress"), i["Port1"].findtext("Netmask")), ("10.1.0.1", "255.255.255.0"))
        self.assertEqual(i["Port3"].findtext("NetworkZone"), "WAN")
        v = els(xml, "VLAN")[0]
        self.assertEqual((v.findtext("Interface"), v.findtext("Hardware"), v.findtext("VLANID"), v.findtext("Zone")),
                         ("Port1", "Port1.10", "10", "DMZ"))
        w = msgs(out["notes"], "warn")
        self.assertIn("switched OFF", w)
        self.assertIn("zone LAN holds port1, port2", w)
        self.assertIn("port1: ping https", msgs(out["notes"], "info"))

    def test_rule_zones_negate_and_skips(self):
        m = base()
        m["zones"] = [{"name": "inside", "interfaces": ["port1", "port2"]}]
        m["rules"] = [model.rule(1, name="z", src_if=["inside"], dst_if=["wan1"], src=["net1"], action="accept", log=True),
                      model.rule(2, name="neg", src_if=["port1"], dst_if=["wan1"], dst=["net2"], dst_negate=True, action="accept"),
                      model.rule(3, name="gone", src_if=["unused"], dst_if=["wan1"], action="accept"),
                      model.rule(4, name="geo", src_if=["wan1"], dst_if=["port1"], src=["geo1"], action="deny"),
                      model.rule(5, name="sched", src_if=["port1"], dst_if=["wan1"], schedule="workhours", action="accept"),
                      model.rule(6, name="usr", src_if=["port1"], dst_if=["wan1"], users=["Eng"], action="accept"),
                      model.rule(7, name="part", src_if=["wan1"], dst_if=["port1"], src=["geo1", "pub"], action="deny")]
        out, xml = write(m)
        r = {e.findtext("Name"): e for e in els(xml, "FirewallRule")}
        self.assertEqual(list(r), ["z", "neg", "sched", "usr", "part"])
        self.assertEqual([x.text for x in r["z"].find(".//SourceZones")], ["LAN"])
        self.assertEqual(r["z"].findtext(".//LogTraffic"), "Enable")
        self.assertEqual((r["z"].findtext("Position"), r["neg"].findtext("Position"), r["neg"].findtext("After/Name")),
                         ("Top", "After", "z"))
        self.assertIsNone(r["neg"].find("NetworkPolicy/DestinationNetworks"))
        self.assertEqual(r["neg"].findtext("NetworkPolicy/Exclusions/DestinationNetworks/Network"), "net2")
        self.assertIsNone(r["z"].find(".//Services"))                    # any = element left out
        for n in ("sched", "usr", "part"):
            self.assertEqual(r[n].findtext("Status"), "Disable", n)
        self.assertEqual([x.text for x in r["part"].iter("Network")], ["pub"])
        e = msgs(out["notes"], "error")
        self.assertIn("'geo' (id 4) not converted", e)
        self.assertIn("BLOCK rule", e)
        self.assertIn("'gone' (id 3) not converted", msgs(out["notes"], "warn"))
        self.assertEqual(out["stats"]["rules_skipped"], 2)

    def test_shadow_after_zone_merge(self):
        m = base()
        m["rules"] = [model.rule(1, name="deny-p1", src_if=["port1"], dst_if=["wan1"], action="deny"),
                      model.rule(2, name="allow-p2", src_if=["port2"], dst_if=["wan1"], src=["net2"], action="accept"),
                      model.rule(3, name="allow-p1", src_if=["port1"], dst_if=["wan1"], src=["net1"], action="accept")]
        out, xml = write(m)
        w = msgs(out["notes"], "warn")
        self.assertIn("'deny-p1' now hides rule 'allow-p2'", w)
        self.assertNotIn("hides rule 'allow-p1'", w)                      # already shadowed on the source
        self.assertEqual(out["stats"]["shadowed_rules"], 1)
        out, xml = write(m, dict(IFMAP, port2={"port": "Port2", "zone": "LAN2"}))   # separate zones: no warning
        self.assertNotIn("hides", msgs(out["notes"]))

    def test_snat_masq_and_linked_nat(self):
        m = base()
        m["nat"] = [model.nat("out", "snat", in_if="port1", out_if="wan1", orig_src="net1", trans_src="interface"),
                    model.nat("pool", "snat", out_if="wan1", orig_src="net2", trans_src="rng")]
        m["rules"] = [model.rule(1, name="web", src_if=["port2"], dst_if=["wan1"], src=["net2"], action="accept", nat=True)]
        out, xml = write(m)
        n = {e.findtext("Name"): e for e in els(xml, "NATRule")}
        self.assertEqual((n["out"].findtext("TranslatedSource"), n["out"].findtext(".//OutboundInterfaces/Interface"),
                          n["out"].findtext(".//InboundInterfaces/Interface")), ("MASQ", "Port3", "Port1"))
        self.assertEqual(n["pool"].findtext("TranslatedSource"), "rng")
        self.assertEqual((n["web_NAT"].findtext("LinkedFirewallrule"), n["web_NAT"].findtext("TranslatedSource")), ("web", "MASQ"))
        for e in n.values():
            self.assertIsNone(e.find("NATMethod"))
            self.assertIsNone(e.find("HealthCheck"))
            self.assertEqual(e.findtext("Position"), "Bottom")

    def test_fortigate_vip_rewrites_rule_destination(self):
        m = base()
        m["services"] = [model.svc("web443", "tcp", dst=[[443, 443]])]
        m["nat"] = [model.nat("vip1", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp", orig_port="443",
                              trans_port="8443")]
        m["rules"] = [model.rule(1, name="in", src_if=["wan1"], dst_if=["port2"], dst=["vip1"], services=["web443"], action="accept")]
        out, xml = write(m)
        self.assertEqual([x.text for x in els(xml, "FirewallRule")[0].iter("Network")], ["pub"])
        n = els(xml, "NATRule")[0]
        self.assertEqual((n.findtext(".//OriginalDestinationNetworks/Network"), n.findtext("TranslatedDestination"),
                          n.findtext(".//OriginalServices/Service"), n.findtext("TranslatedService")),
                         ("pub", "srv", "web443", "NAT_TCP_8443"))
        self.assertNotIn("No firewall rule allows", msgs(out["notes"]))

    def test_asa_static_pair_and_real_address_rule(self):
        m = base()
        m["vendor"] = "asa"
        m["addresses"].append(model.addr("h_10.2.0.10", "host", "10.2.0.10"))
        m["nat"] = [model.nat("srv-nat", "static", in_if="wan1", out_if="port2", orig_dst="pub", trans_dst="srv")]
        m["rules"] = [model.rule("OUT:1", name="OUT-1", src_if=["wan1"], dst_if=["port2"], dst=["h_10.2.0.10"], action="accept")]
        out, xml = write(m)
        n = {e.findtext("Name"): e for e in els(xml, "NATRule")}
        self.assertEqual(sorted(n), ["srv-nat_in", "srv-nat_out"])
        self.assertEqual((n["srv-nat_in"].findtext("TranslatedDestination"), n["srv-nat_out"].findtext("TranslatedSource")),
                         ("srv", "pub"))
        self.assertEqual(n["srv-nat_out"].findtext(".//OriginalSourceNetworks/Network"), "srv")
        self.assertEqual([x.text for x in els(xml, "FirewallRule")[0].iter("Network")], ["h_10.2.0.10", "pub"])
        self.assertNotIn("No firewall rule allows", msgs(out["notes"]))

    def test_port_forward_rule_names_server_port(self):
        """ASA ACLs name the real address and port; Sophos rules match the public address and port."""
        m = base()
        m["vendor"] = "asa"
        m["addresses"].append(model.addr("h_10.2.0.10", "host", "10.2.0.10"))
        m["services"] = [model.svc("tcp_80", "tcp", dst=[[80, 80]])]
        m["nat"] = [model.nat("WEB-nat", "dnat", in_if="wan1", out_if="port2", orig_dst="pub", trans_dst="srv", proto="tcp",
                              orig_port="8080", trans_port="80")]
        rule = lambda dst, svc: [model.rule("OUT:1", name="OUT-1", src_if=["wan1"], dst_if=["port2"], dst=dst, services=svc,
                                            action="accept")]
        for dst in (["h_10.2.0.10"], ["h_10.2.0.10", "pub"]):          # writer adds pub / reader already added it
            m["rules"] = rule(dst, ["tcp_80"])
            out, xml = write(m)
            self.assertEqual([x.text for x in els(xml, "FirewallRule")[0].iter("Network")], dst)
            w = msgs(out["notes"], "warn")
            self.assertIn("'OUT-1' (id OUT:1) allows port forward 'WEB-nat' (tcp 8080 on pub -> 80 on the server)", w)
            self.assertIn("No firewall rule allows traffic to the public address of DNAT 'WEB-nat'", w)
        n = els(xml, "NATRule")[0]
        self.assertIsNone(n.find("OutboundInterfaces"))                  # DNAT: inbound only, as Sophos's NAT template
        self.assertEqual(n.findtext("InboundInterfaces/Interface"), "Port3")
        m["rules"] = rule(["h_10.2.0.10"], [ANY])                         # any service: the public port is covered
        out, xml = write(m)
        self.assertEqual([x.text for x in els(xml, "FirewallRule")[0].iter("Network")], ["h_10.2.0.10", "pub"])
        self.assertNotIn("port forward", msgs(out["notes"]))
        self.assertNotIn("No firewall rule allows", msgs(out["notes"]))
        m["services"].append(model.svc("tcp_443", "tcp", dst=[[443, 443]]))   # rule about another port: no warning
        m["rules"] = rule(["h_10.2.0.10", "pub"], ["tcp_443"])
        out, xml = write(m)
        self.assertNotIn("allows port forward", msgs(out["notes"]))
        self.assertIn("No firewall rule allows", msgs(out["notes"]))

    def test_vlan_on_parent_not_created(self):
        m = base()
        m["interfaces"] += [model.iface("LAG-CORE", kind="aggregate", members=["x1", "x2"]),
                            model.iface("VL10", kind="vlan", vlan=10, parent="LAG-CORE", ip="10.10.10.1/24"),
                            model.iface("VL20", kind="vlan", vlan=20, parent="x9", ip="10.10.20.1/24")]
        m["routes"] = [model.route("10.99.0.0/16", "", "VL10"), model.route("10.98.0.0/16", "", "vlan10")]
        ifmap = dict(IFMAP, **{"LAG-CORE": {"port": "Port5", "zone": "LAN"}, "VL10": {"port": "Port5.10", "zone": "LAN"},
                               "VL20": {"port": "Port7.20", "zone": "LAN"}, "vlan10": {"port": "Port9", "zone": "DMZ"}})
        del ifmap["port1"]                                               # vlan10's parent is not mapped: left out
        out, xml = write(m, ifmap)
        v = {e.findtext("Hardware"): e.findtext("Interface") for e in els(xml, "VLAN")}
        self.assertEqual(v, {"Port5.10": "Port5", "Port7.20": "Port7"})
        w = msgs(out["notes"], "warn")
        self.assertIn("VLAN(s) Port5.10 sit on Port5, which this import does not create ('LAG-CORE' is a aggregate on "
                      "the source): create Port5 on Sophos BEFORE the import", w)
        self.assertIn("VLAN(s) Port7.20 sit on Port7, which this import does not create: it must already exist", w)
        self.assertEqual([e.findtext("Interface") for e in els(xml, "UnicastRoute")], ["Port5.10"])
        self.assertIn("Route 10.98.0.0/16 via vlan10 not converted", w)  # never points at the left-out VLAN
        self.assertIn("unknown parent port 'Port7'", " ".join(sophos.check(xml, {"Port5"})))

    def test_fqdn_rules(self):
        ok = ["www.example.com", "*.absher.sa", "a_b.x-y.example.com", "x--y.example.com"]
        bad = ["mailserver", "example.com.", "-a.example.com", "a-.example.com", "*.com", "a.*.b.com", "a b.com", "", "a" * 64 + ".com"]
        self.assertEqual([v for v in ok + bad if sophos.sfos_fqdn(v)], ok)
        self.assertFalse(sophos.sfos_fqdn("a" + "-a" * 5000 + "!.com"))   # no catastrophic backtracking
        m = base()
        m["addresses"] = [model.addr(f"f{k}", "fqdn", v) for k, v in enumerate(ok + bad[:3])]
        m["rules"] = [model.rule(1, name="r", src_if=["port1"], dst_if=["wan1"], dst=["f1", "f4"], action="accept")]
        out, xml = write(m)
        self.assertEqual([e.findtext("FQDN") for e in els(xml, "FQDNHost")], ok)
        self.assertEqual(msgs(out["notes"], "warn").count("Sophos accepts only names with at least one dot"), 3)
        r = els(xml, "FirewallRule")[0]
        self.assertEqual((r.findtext("Status"), [x.text for x in r.iter("Network")]), ("Disable", ["f1"]))

    def test_ifmap_zone_rows(self):
        m = base()
        m["rules"] = [model.rule(1, name="blk", src_if=["unused"], dst_if=["wan1"], action="deny")]
        out, xml = write(m, dict(IFMAP, port1={"port": "Port1", "zone": "Guest Wifi"},
                                 port2={"port": "Port2", "zone": "Guest Wifi"}, wan1={"port": "Port3", "zone": ""}))
        self.assertNotIn("Port3", [e.findtext("Hardware") for e in els(xml, "Interface")])
        self.assertIn("No Sophos zone given for 'wan1' (port Port3)", msgs(out["notes"], "error"))
        self.assertEqual(msgs(out["notes"], "info").count("Zone 'Guest Wifi' renamed 'Guest_Wifi'"), 1)
        self.assertIn("'blk' (id 1) not converted: none of its source interfaces (unused) are mapped to a Sophos port. "
                      "This is a BLOCK rule", msgs(out["notes"], "warn"))

    def test_dnat_without_rule_and_refusals(self):
        m = base()
        m["nat"] = [model.nat("lonely", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv"),
                    model.nat("lb", "dnat", in_if="wan1", orig_dst="pub", trans_dst="rng"),
                    model.nat("net", "static", in_if="wan1", orig_dst="net1", trans_dst="net2"),
                    model.nat("ghost", "snat", out_if="unused", orig_src="net1", trans_src="interface"),
                    model.nat("lit", "dnat", in_if="wan1", orig_dst="interface", trans_dst="10.2.0.99")]
        out, xml = write(m)
        names = [e.findtext("Name") for e in els(xml, "NATRule")]
        self.assertEqual(names, ["lonely", "lit"])
        self.assertIn("Port3_address", [e.findtext("Name") for e in els(xml, "IPHost")])   # WAN interface IP host
        self.assertIn("ip_10.2.0.99", [e.findtext("Name") for e in els(xml, "IPHost")])
        w, e = msgs(out["notes"], "warn"), msgs(out["notes"], "error")
        self.assertIn("No firewall rule allows traffic to the public address of DNAT 'lonely'", w)
        self.assertIn("'lb' (DNAT) not converted", e)
        self.assertIn("'net' (static) not converted", e)
        self.assertIn("'ghost' not converted", w)

    def test_identity_nat(self):
        m = base()
        m["nat"] = [model.nat("vpn-exempt", "identity", in_if="port1", out_if="wan1", orig_src="net1", orig_dst="net2")]
        out, xml = write(m)
        n = els(xml, "NATRule")[0]
        self.assertEqual((n.findtext("TranslatedSource"), n.findtext("TranslatedDestination")), ("Original", "Original"))
        self.assertIn("keep it above masquerade rules", msgs(out["notes"], "warn"))

    def test_routes(self):
        m = base()
        m["routes"] = [model.route("0.0.0.0/0", "203.0.113.1", "wan1", distance=5),
                       model.route("10.50.0.0/16", "", "vlan10", enabled=False),
                       model.route("10.60.0.0/16", "10.9.0.254", "unused"),
                       model.route("2001:db8::/32", "", "wan1")]
        out, xml = write(m)
        r = els(xml, "UnicastRoute")
        self.assertEqual(len(r), 2)
        self.assertEqual((r[0].findtext("Gateway"), r[0].findtext("Interface"), r[0].findtext("AdministrativeDistance"),
                          r[0].findtext("Status")), ("203.0.113.1", "", "5", "ON"))
        self.assertEqual((r[1].findtext("Interface"), r[1].findtext("Netmask"), r[1].findtext("Status")),
                         ("Port1.10", "255.255.0.0", "OFF"))
        self.assertIn("via unused not converted", msgs(out["notes"], "warn"))

    def test_bad_ifmap_rows(self):
        out, xml = write(base(), {"port1": {"port": "Port/1", "zone": "LAN"}, "port2": {"port": "Port2", "zone": "LOCAL"},
                                  "wan1": {"port": "Port3", "zone": "WAN"}, "nope": {"port": "Port9", "zone": "LAN"}})
        self.assertEqual([e.findtext("Hardware") for e in els(xml, "Interface")], ["Port3"])
        self.assertIn("not a valid Sophos interface name", msgs(out["notes"], "error"))
        self.assertIn("cannot be an interface zone", msgs(out["notes"], "error"))

    def test_empty_model(self):
        out, xml = write(model.empty("asa"), {})
        self.assertEqual(len(ET.fromstring(xml)), 0)

    def test_vpn_note(self):
        m = base()
        m["vpns"] = [{"name": "t1", "interface": "wan1", "peer": "198.51.100.1", "ike": 2, "p1": [], "p2": [], "dh": [],
                      "local": [], "remote": [], "psk": True, "comment": ""}]
        out, _ = write(m)
        self.assertIn("IPsec VPN 't1'", msgs(out["notes"], "warn"))


# =====================================================================================================================
def _ifmap_for(m):
    """Map every used source interface to PortN (as an engineer would) for end-to-end runs."""
    import migrate
    rows = migrate.default_ifmap(m, "sophos", ["-"])
    by, k = {i["name"]: i for i in m["interfaces"]}, 0
    for n, r in rows.items():
        if by[n]["kind"] in ("physical", "aggregate", "switch"):
            k += 1
            r["port"] = f"Port{k}"
    for n, r in rows.items():
        if by[n]["kind"] == "vlan" and rows.get(by[n]["parent"], {}).get("port") and by[n].get("vlan"):
            r["port"] = f"{rows[by[n]['parent']]['port']}.{by[n]['vlan']}"
    return {n: r for n, r in rows.items() if r.get("port")}


class TestEndToEnd(unittest.TestCase):
    def run_file(self, path, vendor=None):
        import migrate
        with open(path, "rb") as f:
            data = f.read()
        vendor = vendor or migrate.detect(data)
        # module reader, not migrate.read: migrate switches ASA off in the app until it is verified
        m = migrate.module(vendor).read(data if vendor == "sophos" else data.decode("utf-8", "replace"), path)
        ifmap = _ifmap_for(m)
        out, xml = write(m, ifmap)
        for n in out["notes"]:
            self.assertIn(n["level"], ("error", "warn", "info"))
            self.assertTrue(n["area"] and n["msg"])
        return m, out, xml

    def test_sophos_round_trip(self):
        for f in sorted(glob.glob(os.path.join(FIX, "*.xml"))):
            m, out, xml = self.run_file(f, "sophos")
            back = sophos.read(xml)
            self.assertEqual(model.validate(back), [], f)

    def test_other_vendor_fixtures(self):
        import migrate
        done = 0
        for vendor, pat in (("asa", "asa/*"), ("fortigate", "fortigate/*")):
            if migrate.module(vendor) is None:
                continue
            for f in sorted(glob.glob(os.path.join(HERE, "fixtures", pat))):
                with self.subTest(f=f):
                    self.run_file(f, vendor)
                    done += 1
        if not done:
            self.skipTest("asa.py / fortigate_ir.py not installed")

    def test_real_samples(self):
        import migrate
        files = sorted(glob.glob(os.path.join(HERE, "samples", "*.conf")))
        if not files or migrate.module("fortigate") is None:
            self.skipTest("no samples/ backups or fortigate_ir.py")
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                m, out, xml = self.run_file(f, "fortigate")
                self.assertNotIn("ENC ", xml)                     # no secrets travel into the import file
                self.assertNotIn("PRIVATE KEY", xml)


if __name__ == "__main__":
    unittest.main(verbosity=1)
