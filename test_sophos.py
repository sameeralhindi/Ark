"""Tests for sophos.py (Sophos Firewall reader/writer): python test_sophos.py
Fixtures in fixtures/sophos always run. ASA/FortiGate fixtures and the real backups in samples/ run through the writer
when asa.py / fortigate_ir.py and the files are present."""
import glob, io, os, re, sys, tarfile, unittest
import xml.etree.ElementTree as ET
HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))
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
        files = fixture_files("sophos", "*.xml")
        self.assertGreaterEqual(len(files), 9)
        for f in files:
            m = sophos.read(fixture(os.path.relpath(f, FIX)), f)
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
        self.assertEqual(len(m["rules"]), 11)                # F5: the rule whose only destination is unknown stays, disabled
        r = next(x for x in m["rules"] if x["name"] == "Webcam da fuori")
        self.assertEqual((r["enabled"], r["dst"]), (False, [ANY]))
        self.assertIn("nothing was left in its dst list", r["disabled_why"])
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
        self.assertEqual(sophos.read(f["sophos-import.tar"]["content"])["rules"][0]["name"], "r1_1")   # reads back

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
        self.assertEqual(list(r), ["z_1", "neg_2", "gone_3", "geo_4", "sched_5", "usr_6", "part_7"])   # F5: <name>_<id>
        self.assertEqual([x.text for x in r["z_1"].find(".//SourceZones")], ["LAN"])
        self.assertEqual(r["z_1"].findtext(".//LogTraffic"), "Enable")
        self.assertEqual((r["z_1"].findtext("Position"), r["neg_2"].findtext("Position"), r["neg_2"].findtext("After/Name")),
                         ("Top", "After", "z_1"))
        self.assertIsNone(r["neg_2"].find("NetworkPolicy/DestinationNetworks"))
        self.assertEqual(r["neg_2"].findtext("NetworkPolicy/Exclusions/DestinationNetworks/Network"), "net2")
        self.assertIsNone(r["z_1"].find(".//Services"))                  # any = element left out
        for n in ("gone_3", "geo_4", "sched_5", "usr_6", "part_7"):       # F5: never dropped, written disabled
            self.assertEqual(r[n].findtext("Status"), "Disable", n)
            self.assertTrue(r[n].findtext("Description").startswith("Ark: written disabled: "), n)
        self.assertEqual([x.text for x in r["part_7"].iter("Network")], ["pub"])
        self.assertIsNone(r["gone_3"].find(".//SourceZones"))            # unmapped side: Any, rule disabled
        self.assertIsNone(r["geo_4"].find(".//SourceNetworks"))          # no source left: Any, rule disabled
        e = msgs(out["notes"], "error")
        self.assertIn("'geo' (id 4) written DISABLED: objects not converted: geo1 (country object", e)
        self.assertIn("BLOCK rule", e)
        self.assertIn("'gone' (id 3) written DISABLED: none of its source interfaces (unused)", e)
        self.assertEqual((out["stats"]["rules_skipped"], out["stats"]["rules_disabled"]), (0, 5))

    def test_shadow_after_zone_merge(self):
        m = base()
        m["rules"] = [model.rule(1, name="deny-p1", src_if=["port1"], dst_if=["wan1"], action="deny"),
                      model.rule(2, name="allow-p2", src_if=["port2"], dst_if=["wan1"], src=["net2"], action="accept"),
                      model.rule(3, name="allow-p1", src_if=["port1"], dst_if=["wan1"], src=["net1"], action="accept")]
        out, xml = write(m)
        w = msgs(out["notes"], "warn")
        self.assertIn("'deny-p1_1' now hides rule 'allow-p2_2': merging interfaces into zones caused this", w)
        self.assertNotIn("hides rule 'allow-p1_3'", w)                    # already shadowed on the source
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
        self.assertEqual((n["web_1_NAT"].findtext("LinkedFirewallrule"), n["web_1_NAT"].findtext("TranslatedSource")),
                         ("web_1", "MASQ"))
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
            out, xml = write(m, nat_mode="safe")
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
        e = msgs(out["notes"], "error")
        self.assertIn("'blk' (id 1) written DISABLED: none of its source interfaces (unused) is mapped to a Sophos port "
                      "(zone written as Any); none of its destination interfaces (wan1)", e)
        self.assertIn("This is a BLOCK rule", e)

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
        self.assertEqual(len(r), 3)
        self.assertEqual((r[0].findtext("Gateway"), r[0].findtext("Interface"), r[0].findtext("AdministrativeDistance"),
                          r[0].findtext("Status")), ("203.0.113.1", "", "5", "ON"))
        self.assertEqual((r[1].findtext("Interface"), r[1].findtext("Netmask"), r[1].findtext("Status")),
                         ("Port1.10", "255.255.0.0", "OFF"))
        self.assertEqual([r[2].findtext(k) for k in ("IPFamily", "DestinationIP", "Netmask", "Interface")],
                         ["IPv6", "2001:db8::", "32", "Port3"])      # IPv6: Netmask holds the prefix length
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
def full():
    """base() plus one object of every kind, some of them not expressible on Sophos."""
    m = base()
    m["hostname"] = "FW1"
    m["zones"] = [{"name": "inside", "interfaces": ["port1", "port2"]}, {"name": "old", "interfaces": ["unused"]}]
    m["services"] = [model.svc("t80", "tcp", dst=[[80, 80]]), model.svc("sc", "sctp", dst=[[9, 9]])]
    m["svc_groups"] = [{"name": "sg", "members": ["t80", "sc"], "comment": ""}]
    m["addr_groups"] = [{"name": "g", "members": ["srv", "geo1"], "comment": ""}]
    m["nat"] = [model.nat("vip", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv"),
                model.nat("lb", "dnat", in_if="wan1", orig_dst="pub", trans_dst="rng")]
    m["routes"] = [model.route("0.0.0.0/0", "203.0.113.1", "wan1"), model.route("10.60.0.0/16", "10.9.0.254", "unused")]
    m["vpns"] = [{"name": "t1", "interface": "wan1", "peer": "198.51.100.1", "ike": 2, "p1": [], "p2": [], "dh": [],
                  "local": [], "remote": [], "psk": True, "comment": ""}]
    m["rules"] = [model.rule(1, name="ok", src_if=["inside"], dst_if=["wan1"], src=["net1"], services=["t80"], action="accept"),
                  model.rule(2, name="geo", src_if=["wan1"], dst_if=["port1"], src=["geo1"], action="deny",
                             comment="block a country"),
                  model.rule(3, name="in", src_if=["wan1"], dst_if=["port2"], dst=["vip"], action="accept"),
                  model.rule(4, name="off", src_if=["port1"], dst_if=["wan1"], enabled=False, action="accept")]
    return m


class TestFeatures(unittest.TestCase):
    def test_ledger_has_one_row_per_object(self):
        """F1: write() returns a ledger row for every rule, address, group, service, NAT, interface, zone, route, VPN."""
        m = full()
        out, xml = write(m)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(len(led), len(out["ledger"]))
        for lst, kind in model.LISTS.items():
            for o in m[lst]:
                self.assertIn((kind, model.key_of(kind, o)), led, (kind, o))
        st = lambda k, n: led[(k, n)]["status"]
        self.assertEqual([st("rule", x) for x in "1234"], ["converted", "disabled", "converted", "disabled"])
        self.assertEqual(led[("rule", "4")]["reason"], "disabled in the source")
        self.assertEqual((st("address", "geo1"), st("address", "srv"), st("addr_group", "g")), ("unsupported", "converted", "partial"))
        self.assertEqual((st("service", "sc"), st("svc_group", "sg")), ("unsupported", "partial"))
        self.assertEqual((st("nat", "vip"), st("nat", "lb")), ("converted", "unsupported"))
        self.assertEqual((st("interface", "port1"), st("interface", "unused")), ("changed", "skipped"))
        self.assertIn("imported switched off", led[("interface", "port1")]["reason"])
        self.assertEqual((st("zone", "inside"), st("zone", "old")), ("changed", "skipped"))
        self.assertEqual(led[("zone", "inside")]["target"], "LAN")
        routes = {k[1]: v["status"] for k, v in led.items() if k[0] == "route"}
        self.assertEqual(sorted(routes.values()), ["converted", "manual"])
        self.assertEqual(st("vpn", "t1"), "manual")                       # no proposals in the source: not written
        self.assertEqual(led[("rule", "1")]["target"], "ok_1")

    def test_ipsec_is_partial_in_support_matrix(self):
        import support
        for pair in (("fortigate", "sophos"), ("sophos", "sophos"), ("asa", "sophos"), ("paloalto", "sophos")):
            row = next(x for x in support.SUPPORT[pair] if x[0] == "IPsec site-to-site")
            self.assertEqual(row[1], support.P, pair)
            self.assertIn("imported inactive", row[2], pair)

    def test_marks_are_comments_before_the_element(self):
        """F12: <!-- Ark: Error/Warning --> directly before the element; the tar and check() still hold."""
        m = full()
        m["addresses"].append(model.addr("x--y-", "host", "10.0.0.77", "dash--comment"))
        out, xml = write(m)
        lines = xml.split("\n")
        self.assertTrue(out["marks"])
        for k in out["marks"]:
            self.assertEqual(k["file"], "Entities.xml")
            self.assertIn(k["level"], ("error", "warning"))
            self.assertIn(f"Ark: {k['level'].capitalize()}: {k['text']}", lines[k["line"] - 1])
        geo = next(k for k in out["marks"] if k["text"].startswith("rule 2 'geo'"))
        self.assertEqual(geo["level"], "error")
        self.assertIn("<Name>geo_2</Name>", lines[geo["line"]] + lines[geo["line"] + 1])   # the very next element
        self.assertTrue(any(k["text"].startswith("Address 'geo1' (geo SA) not converted") for k in out["marks"]))  # where it would be
        self.assertTrue(any(k["text"].startswith("IPsec VPN 't1'") for k in out["marks"]))
        self.assertNotIn("<!-- Ark", "".join(lines[:2]))
        self.assertNotRegex(xml, r"<!--(?:(?!-->).)*--(?!>)")              # no '--' inside a comment
        self.assertEqual(sophos.check(xml), [])
        tar = next(f for f in out["files"] if f["name"] == "sophos-import.tar")["content"]
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            self.assertEqual(t.getnames(), ["Entities.xml"])
        back = sophos.read(tar)
        self.assertEqual(len(back["rules"]), 4)
        self.assertFalse(msgs(back["notes"], "error"))

    def test_disabled_rule_description(self):
        """F5: 'Ark: <reason> [from <host> <vendor> rule <id>]', max 255, the reference is never cut."""
        m = full()
        m["rules"][1]["comment"] = "c" * 400
        m["rules"][1]["users"] = ["u" * 30 + str(i) for i in range(12)]
        out, xml = write(m)
        r = {e.findtext("Name"): e for e in els(xml, "FirewallRule")}
        d = r["geo_2"].findtext("Description")
        self.assertLessEqual(len(d), 255)
        self.assertTrue(d.startswith("Ark: written disabled: objects not converted: geo1"))
        self.assertIn("[from FW1 fortigate rule 2]", d)
        self.assertEqual(r["ok_1"].findtext("Description"), "Ark from FW1 fortigate rule 1")
        self.assertEqual(r["geo_2"].findtext("Status"), "Disable")

    def test_names_fit_and_keep_names(self):
        """F3: every name goes through names.fit, renames come back in "renames"; F5 keep_names keeps rule names."""
        m = full()
        m["addresses"].append(model.addr("a,b/" + "x" * 70, "host", "10.0.0.9"))
        m["rules"][0]["name"] = "R" * 70
        out, xml = write(m)
        new = out["renames"]["address"]["a,b/" + "x" * 70]
        self.assertTrue(len(new) <= 60 and "," not in new and new in [e.findtext("Name") for e in els(xml, "IPHost")])
        rule = els(xml, "FirewallRule")[0].findtext("Name")
        self.assertTrue(len(rule) <= 60 and rule.endswith("_1"), rule)       # the id survives truncation
        out, xml = write(full(), keep_names=True)
        self.assertEqual([e.findtext("Name") for e in els(xml, "FirewallRule")], ["ok", "geo", "in", "off"])
        self.assertIn("rule 2", els(xml, "FirewallRule")[1].findtext("Description"))   # the id goes in the description

    def test_iface_disabled_option(self):
        out, xml = write(base(), iface_disabled=False)
        self.assertEqual({e.findtext("InterfaceStatus") for e in els(xml, "Interface") + els(xml, "VLAN")}, {"ON"})
        self.assertIn("switched ON", msgs(out["notes"], "warn"))
        out, xml = write(base())                                         # default: OFF
        self.assertEqual({e.findtext("InterfaceStatus") for e in els(xml, "Interface") + els(xml, "VLAN")}, {"OFF"})

    def test_nat_mode_linked_and_safe(self):
        """linked: a rule naming the server port of a port-changing forward gets a rule for the public address and port."""
        m = base()
        m["vendor"] = "asa"
        m["addresses"].append(model.addr("h_10.2.0.10", "host", "10.2.0.10"))
        m["services"] = [model.svc("tcp_80", "tcp", dst=[[80, 80]])]
        m["nat"] = [model.nat("WEB-nat", "dnat", in_if="wan1", out_if="port2", orig_dst="pub", trans_dst="srv", proto="tcp",
                              orig_port="8080", trans_port="80")]
        m["rules"] = [model.rule("OUT:1", name="OUT-1", src_if=["wan1"], dst_if=["port2"], dst=["h_10.2.0.10"],
                                 services=["tcp_80"], action="accept")]
        out, xml = write(m)
        r = els(xml, "FirewallRule")
        self.assertEqual([x.findtext("Name") for x in r], ["OUT-1_OUT:1", "OUT-1_OUT:1_fwd"])
        self.assertEqual((r[1].findtext("After/Name"), [x.text for x in r[1].iter("Network")],
                          [x.text for x in r[1].iter("Service")], r[1].findtext(".//Action")),
                         ("OUT-1_OUT:1", ["pub"], ["NAT_TCP_8080"], "Accept"))
        self.assertIn("Ark added rule 'OUT-1_OUT:1_fwd'", msgs(out["notes"], "info"))
        self.assertNotIn("No firewall rule allows", msgs(out["notes"]))
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("rule", "OUT:1")]["status"], "changed")
        out, xml = write(m, nat_mode="safe")
        self.assertEqual(len(els(xml, "FirewallRule")), 1)
        self.assertIn("NAT strategy 'safe'", msgs(out["notes"], "info"))
        self.assertIn("No firewall rule allows", msgs(out["notes"], "warn"))

    def test_public_port_source_adds_no_fwd_rule(self):
        """A SonicWall rule names the public port (KB 'Common mistakes with port forwarding': access rule before NAT), so
        one for public 80/443 never passed a 8080 -> 80 forward: no '_fwd' rule may open 8080 (found by the equivalence check)."""
        import batch, migrate
        f = os.path.join(HERE, "fixtures", "sonicwall", "ark-synthetic-sonicos7-decoded.txt")
        if migrate.module("sonicwall") is None or not os.path.exists(f):
            self.skipTest("sonicwall.py or its fixture not present")
        with open(f, "rb") as fh:
            m = migrate.read("sonicwall", batch.decode(fh.read()), os.path.basename(f))
        ifmap, zof = batch.ifmap_for(m, "sophos", {}), migrate._zones_of(m)
        for k, row in ifmap.items():                   # nothing collapsed by the map, as tools/eq_sweep.py --one
            if row.get("port"):
                row["zone"] = re.sub(r"[^A-Za-z0-9_-]", "_", zof.get(k) or k)[:15]
        r = migrate.run(m, "sophos", ifmap, {})
        names = [e.findtext("Name") for e in els(r["files"][0]["content"], "FirewallRule")]
        self.assertFalse([n for n in names if n.endswith("_fwd")], names)
        self.assertIn("No firewall rule allows traffic to the public address of DNAT", msgs(r["notes"], "warn"))
        q = migrate.equivalence(m, "sophos", r["files"], ifmap, 2000)
        self.assertFalse([d for d in q["differences"] if d["before"]["action"] != "accept" and d["after"]["action"] == "accept"])

    def test_skip_interfaces_and_objects(self):
        """F11 skip_sections: interfaces (ports and zones must exist on the box) / objects (rules that need them disabled)."""
        m = full()
        out, xml = write(m, dict(IFMAP, port2={"port": "Port2", "zone": "Branch"}), skip_sections=["interfaces"])
        self.assertEqual([e.tag for e in ET.fromstring(xml) if e.tag in ("Interface", "VLAN", "Zone")], [])
        self.assertTrue(sophos.check(xml))                               # the ports and the zone are not in the file...
        self.assertEqual(sophos.check(xml, {"Port1", "Port2", "Port3", "Port1.10"}, {"Branch"}), [])   # ...but on the box
        self.assertIn("Branch", [x.text for x in ET.fromstring(xml).iter("Zone")])     # rules still use the mapped zone
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("interface", "port1")]["status"], "skipped")
        self.assertTrue(led[("interface", "port1")]["reason"].startswith("not selected (interfaces unticked)"))
        out, xml = write(full(), skip_sections=["objects"])
        self.assertEqual([e.findtext("Name") for e in els(xml, "Services") + els(xml, "IPHostGroup")], [])
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("address", "net1")]["status"], led[("rule", "1")]["status"]), ("skipped", "disabled"))
        self.assertIn("net1 (not selected)", led[("rule", "1")]["reason"])
        self.assertEqual(led[("nat", "vip")]["status"], "manual")
        self.assertIn("Not carried: pub (not selected), srv (not selected).", led[("nat", "vip")]["reason"])

    def test_delta_objects_on_the_box_are_not_written(self):
        """Compare delta: objects marked exists are used by name but not written again."""
        m = full()
        for o in m["interfaces"] + m["addresses"] + m["services"] + m["nat"]:
            o["exists"] = True
        out, xml = write(m)
        self.assertEqual([e.tag for e in ET.fromstring(xml) if e.tag in ("Interface", "VLAN", "Zone", "Services")], [])
        self.assertEqual([e.findtext("Name") for e in els(xml, "IPHost")], [])
        self.assertEqual([e.findtext("Name") for e in els(xml, "NATRule")], [])
        r = {e.findtext("Name"): e for e in els(xml, "FirewallRule")}
        self.assertEqual([x.text for x in r["ok_1"].iter("Network")], ["net1"])        # still referenced by name
        self.assertEqual([x.text for x in r["in_3"].iter("Network")], ["pub"])
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("address", "srv")]["status"], "skipped")
        self.assertIn("already on the target", led[("nat", "vip")]["reason"])

    def test_options_declared_for_migrate(self):
        import migrate
        keys, secs = migrate.live("fortigate", "sophos")
        self.assertTrue({"iface_disabled", "keep_names", "nat_mode"} <= keys)
        self.assertTrue({"interfaces", "objects"} <= set(secs))
        self.assertNotIn("dhcp", secs)                                    # Sophos output carries no DHCP: nothing to skip
        use, warn = migrate.applied("fortigate", "sophos", {"keep_names": True, "iface_disabled": False, "nat_mode": "safe"})
        self.assertEqual((use["keep_names"], use["iface_disabled"], use["nat_mode"], warn), (True, False, "safe", []))
        r = migrate.run(full(), "sophos", IFMAP, {"discard_unref": False, "iface_disabled": False})
        x = ET.fromstring(r["files"][0]["content"])
        self.assertEqual({e.findtext("InterfaceStatus") for e in x.findall("Interface")}, {"ON"})
        led = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual((led[("rule", "2")]["status"], led[("vpn", "t1")]["status"]), ("disabled", "manual"))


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
        for f in fixture_files("sophos", "*.xml"):
            m, out, xml = self.run_file(f, "sophos")
            back = sophos.read(xml)
            self.assertEqual(model.validate(back), [], f)

    def test_other_vendor_fixtures(self):
        import migrate
        done = 0
        for vendor in ("asa", "fortigate"):
            if migrate.module(vendor) is None:
                continue
            for f in fixture_files(vendor):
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


# =====================================================================================================================
FGT_REVIEW = """#config-version=FG100F-7.2.10-FW-build1706-240808:opmode=0:vdom=0:user=admin
config system global
    set hostname "edge-fgt"
end
config system interface
    edit "port1"
        set ip 10.0.0.1 255.255.255.0
    next
    edit "wan1"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "lan"
        set ip 10.1.0.1 255.255.255.0
        set status down
    next
    edit "dmz"
        set ip 10.2.0.1 255.255.255.0
    next
    edit "lo0"
        set type loopback
        set ip 10.99.0.1 255.255.255.255
    next
    edit "fortilink"
        set fortilink enable
        set ip 169.254.1.1 255.255.255.0
        set type aggregate
    next
end
config firewall address
    edit "wild"
        set type wildcard
        set wildcard 10.0.0.0 255.0.255.0
    next
    edit "a"
        set subnet 10.0.0.0 255.255.255.0
    next
    edit "srv1"
        set subnet 10.2.0.5 255.255.255.255
    next
end
config firewall addrgrp
    edit "grp-ex"
        set member "a"
        set exclude enable
        set exclude-member "srv1"
    next
end
config firewall vip
    edit "vip-web"
        set extip 192.0.2.10
        set mappedip "10.2.0.10"
        set extintf "wan1"
        set portforward enable
        set extport 8443
        set mappedport 443
    next
end
config firewall service custom
    edit "SCTP1"
        set sctp-portrange 2905
    next
end
config router static
    edit 1
        set dst 10.50.0.0 255.255.0.0
        set gateway 192.0.2.254
        set device "wan1"
    next
    edit 3
        set dst 10.70.0.0 255.255.0.0
        set gateway 192.0.2.254
        set device "wan1"
        set status disable
    next
    edit 4
        set dst 10.200.0.0 255.255.0.0
        set blackhole enable
    next
end
config firewall policy
    edit 10
        set name "reject-it"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "wild" "a"
        set dstaddr "all"
        set action deny
        set service "ALL"
    next
    edit 6
        set name "excl"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "grp-ex"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 1
        set name "lan-out"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 2
        set name "dmz-deny"
        set srcintf "dmz"
        set dstintf "wan1"
        set srcaddr "srv1"
        set dstaddr "all"
        set action deny
        set service "ALL"
    next
    edit 3
        set name "web"
        set srcintf "wan1"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "vip-web"
        set action accept
        set service "HTTPS"
    next
    edit 7
        set name "sctp-only"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "SCTP1"
    next
end
"""
REVIEW_MAP = {"port1": {"port": "Port1", "zone": "LAN"}, "wan1": {"port": "Port2", "zone": "WAN"},
              "lan": {"port": "Port3", "zone": "LAN"}, "dmz": {"port": "Port4", "zone": "LAN"},
              "lo0": {"port": "Port7", "zone": "LAN"}, "fortilink": {"port": "Port9", "zone": "LAN"}}


class ReviewFixes(unittest.TestCase):
    """FortiGate -> Sophos reviewer findings (2026-12-03): one regression test each."""

    def run_(self, **opts):
        import fortigate_ir, migrate
        r = migrate.run(fortigate_ir.read(FGT_REVIEW), "sophos", REVIEW_MAP, dict({"iface_disabled": False}, **opts))
        xml = r["files"][0]["content"]
        self.assertFalse([n for n in r["notes"] if n["area"] == "check"], msgs(r["notes"]))
        rules = {e.findtext("Name"): e for e in ET.fromstring(xml).findall("FirewallRule")}
        return r, xml, {(x["kind"], x["name"]): x for x in r["ledger"]}, rules

    def test_rule_the_reader_disabled_says_why(self):
        r, xml, led, rules = self.run_()
        self.assertEqual(led[("rule", "10")]["status"], "disabled")
        self.assertIn("wild (wildcard masks have no equivalent)", led[("rule", "10")]["reason"])
        self.assertTrue(rules["reject-it_10"].findtext("Description").startswith("Ark: written disabled: it uses wild"))
        self.assertTrue(re.search(r"<!-- Ark: Error: [^\n]*wild[^\n]*-->\s*<FirewallRule[^>]*>\s*<Name>reject-it_10<", xml))
        self.assertTrue(any(n["msg"].startswith("3 rules were written disabled") for n in r["notes"]))   # 10, 6, 7

    def test_rule_with_nothing_left_is_written_disabled_not_dropped(self):
        r, xml, led, rules = self.run_()
        self.assertEqual(rules["excl_6"].findtext("Status"), "Disable")       # source list emptied: Any, disabled
        self.assertIsNone(rules["excl_6"].find("NetworkPolicy/SourceNetworks"))
        self.assertIn("written as any", led[("rule", "6")]["reason"])
        self.assertEqual(rules["sctp-only_7"].findtext("Status"), "Disable")

    def test_reader_drops_have_rows_with_the_real_kind(self):
        r, xml, led, rules = self.run_()
        for k in (("address", "wild"), ("addr_group", "grp-ex"), ("route", "10.200.0.0/16 via - on -")):
            self.assertIn(k, led)
        self.assertNotIn(("address", "group"), led)
        self.assertNotIn(("route", "route"), led)

    def test_interface_down_on_the_source_stays_off(self):
        r, xml, led, rules = self.run_()
        st = {e.findtext("Hardware"): e.findtext("InterfaceStatus") for e in ET.fromstring(xml).findall("Interface")}
        self.assertEqual((st["Port3"], st["Port1"]), ("OFF", "ON"))
        self.assertIn("down in the source (written OFF)", led[("interface", "lan")]["reason"])

    def test_route_note_counts_only_routes_switched_on(self):
        r, xml, led, rules = self.run_()
        self.assertIn("1 static route(s) are imported switched on", msgs(r["notes"]))
        self.assertIn("1 disabled on the source are written OFF", msgs(r["notes"]))

    def test_rule_hidden_by_zone_merge_is_partial(self):
        r, xml, led, rules = self.run_()
        self.assertEqual(led[("rule", "2")]["status"], "partial")
        self.assertIn("now hidden by rule lan-out_1", rules["dmz-deny_2"].findtext("Description"))

    def test_safe_nat_port_forward_rule_is_partial_and_marked(self):
        r, xml, led, rules = self.run_(nat_mode="safe")
        self.assertEqual(led[("rule", "3")]["status"], "partial")
        self.assertIn("does not pass port forward vip-web", led[("rule", "3")]["reason"])
        self.assertTrue(re.search(r"<!-- Ark: Warning: [^\n]*vip-web[^\n]*-->\s*<FirewallRule[^>]*>\s*<Name>web_3<", xml))

    def test_fortilink_and_loopback_notes(self):
        r, xml, led, rules = self.run_()
        self.assertNotIn("(members )", xml + msgs(r["notes"]))
        self.assertEqual(led[("interface", "fortilink")]["status"], "skipped")
        self.assertFalse([x for x in r["marks"] if "fortilink" in x["text"]])
        lo = led[("interface", "lo0")]["reason"]
        self.assertIn("Sophos has no loopback interface", lo)
        self.assertNotIn("Port7", lo)

    def test_no_typed_key_is_ever_reported_written(self):
        import fortigate_ir, migrate
        m = fortigate_ir.read(FGT_REVIEW)
        m["vpns"] = [{"name": "t1", "interface": "wan1", "peer": "198.51.100.7", "ike": 2, "p1": [], "p2": [], "dh": [],
                      "local": [], "remote": [], "psk": True, "comment": ""}]
        r = migrate.run(m, "sophos", REVIEW_MAP, {}, {"t1": "Interface"})     # a word that is in Entities.xml
        self.assertEqual(r["vpn_keys"], {"t1": False})

    def test_objects_only_left_out_rules_used_say_so(self):
        import fortigate_ir, migrate
        r = migrate.run(fortigate_ir.read(FGT_REVIEW), "sophos", REVIEW_MAP, {}, decisions={"7": "skip"})
        led = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual(led[("service", "SCTP1")]["reason"], "not referenced: only used by rule 7, which is not carried")


class SweepFindings(unittest.TestCase):
    def test_unmapped_tunnel_interface_uses_the_vpn_zone(self):
        import fortigate_ir
        with open(os.path.join(HERE, "fixtures", "fortigate", "extra", "lab-enterprise-hq-full.conf"), encoding="utf-8") as f:
            m = fortigate_ir.read(f.read())
        rid = next(r["id"] for r in m["rules"] if r["src_if"] == ["ssl.root"])
        ifmap = {i["name"]: {"port": f"Port{k}", "zone": "LAN"} for k, i in enumerate(
            [i for i in m["interfaces"] if i["kind"] == "physical"], 1)}
        out, xml = write(m, ifmap)
        self.assertTrue([n for n in out["notes"] if "tunnel interface ssl.root use the Sophos VPN zone" in n["msg"]])
        self.assertFalse([x for x in out["ledger"] if x["kind"] == "rule" and x["name"] == str(rid) and "ssl.root" in x["reason"]])


# =====================================================================================================================
def _src(vendor, name):
    """A fixture read by its own vendor module (None when that module is not importable: other agents edit them)."""
    try:
        mod = __import__({"fortigate": "fortigate_ir"}.get(vendor, vendor))
    except Exception:
        return None
    with open(os.path.join(HERE, "fixtures", vendor, name), encoding="utf-8") as f:
        return mod.read(f.read(), name) if vendor == "asa" else mod.read(f.read())


VPN_FIXTURES = [("fortigate", "fgt72-hq-vdom.conf", "VPN-DC"), ("fortigate", "extra/lab-waf-ipsec-hq.conf", "Site1-to-Site2"),
                ("asa", "asa922-lab-main.cfg", "outside_map-1"), ("paloalto", "panos-synthetic-11.1.xml", "to-branch"),
                ("huawei", "usg6650-synthetic-full.cfg", "map1")]


def _props(lst, ph):
    import fortigate_ir
    return [fortigate_ir._prop(x, ph) for x in lst]


def _dh(lst):
    return [int(re.match(r"\d+", str(x).replace("group", "")).group()) for x in lst]


class TestIPsec(unittest.TestCase):
    def tunnel(self, m, name, **kw):
        v = next(x for x in m["vpns"] if x["name"] == name)
        out, xml = write(m, {v["interface"]: {"port": "Port3", "zone": "WAN"}}, **kw)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        return v, out, xml, led[("vpn", name)]

    def test_fixture_tunnels_written_and_read_back(self):
        for vendor, f, name in VPN_FIXTURES:
            m = _src(vendor, f)
            if m is None:
                continue
            with self.subTest(f=f):
                v, out, xml, row = self.tunnel(m, name, vpn_keys={name: "Key-123!x"})
                self.assertIn(row["status"], ("changed", "partial"), row)
                self.assertIn("imported Inactive", row["reason"])
                self.assertEqual(out["vpn_keys"], [name])
                self.assertEqual(sophos.check(xml, ["Port3"]), [])
                conn = (out["renames"].get("vpn") or {}).get(name, name)
                c = next(e for e in ET.fromstring(xml).iter("Configuration") if e.findtext("Name") == conn)
                self.assertEqual((c.findtext("Status"), c.findtext("PresharedKey"), c.findtext("ConnectionType")),
                                 ("Inactive", "Key-123!x", "SiteToSite"))
                back = sophos.read(xml)
                b = next(x for x in back["vpns"] if x["name"] == conn)
                self.assertEqual((b["interface"], b["peer"], b["ike"], b["psk"]), ("Port3", v["peer"], v["ike"], True))
                for k in (1, 2):
                    got = _props(b[f"p{k}"], k)
                    self.assertTrue(got and set(got) <= set(_props(v[f"p{k}"], k)), (k, b[f"p{k}"], v[f"p{k}"]))
                self.assertEqual(_dh(b["dh"]), _dh(v["dh"]) or [14])
                for side in ("local", "remote"):
                    self.assertEqual(set(sophos._vpn_nets(back, b[side])), set(sophos._vpn_nets(m, v[side])), side)
                if "pfs" in v:
                    self.assertEqual(b["pfs"], v["pfs"])

    def test_no_key_placeholder_and_tunnels_left_out(self):
        m = _src("fortigate", "fgt72-hq-vdom.conf")
        v, out, xml, row = self.tunnel(m, "VPN-DC")
        self.assertEqual((row["status"], out["vpn_keys"]), ("partial", []))
        self.assertRegex(xml, r"<PresharedKey>CHANGE_ME_[0-9a-f]{16}</PresharedKey>")
        self.assertTrue(any(k["level"] == "error" and k["text"].startswith("vpn 'VPN-DC'") for k in out["marks"]))
        self.assertIn("PLACEHOLDER", msgs(out["notes"], "warn"))
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("vpn", "ADVPN-WAN1")]["status"], "manual")           # dial-up, any/any
        self.assertIn("dial-up", led[("vpn", "ADVPN-WAN1")]["reason"])
        self.assertEqual([e.findtext("Configuration/Name") for e in els(xml, "VPNIPSecConnection")], ["VPN_DC"])
        p = els(xml, "VPNProfile")[0]                                               # IKEv2 GCM: PRF as authentication
        self.assertEqual([p.findtext(f"Phase{k}/{w}Algorithm1") for k in (1, 2) for w in ("Encryption", "Authentication")],
                         ["AES256GCM16", "SHA2_384", "AES256GCM16", "SHA2_256"])     # phase 2: API-mandatory, unused
        self.assertEqual((p.findtext("Phase1/SupportedDHGroups/DHGroup"), p.findtext("Phase2/PFSGroup")),
                         ("20(ecp384)", "20(ecp384)"))

    def test_mapping_limits(self):
        m = base()
        t = {"interface": "wan1", "peer": "198.51.100.9", "ike": 1, "p1": ["aes256-sha256", "aes128-sha1"],
             "p2": ["aes256-sha256", "3des-md5"], "dh": ["14", "24"], "local": ["net1"], "remote": ["10.99.0.0/24"],
             "psk": True, "comment": "", "mode": "aggressive", "pfs": "", "life1": 100000}
        m["vpns"] = [dict(t, name="agg"), dict(t, name="gcm1", p1=["aes256gcm-prfsha256"]),
                     dict(t, name="anyr", remote=["0.0.0.0/0"]), dict(t, name="cert", psk=False),
                     dict(t, name="nodh", dh=["24"]), dict(t, name="1bad", peer="vpn.example.com", ike=2)]
        out, xml = write(m, vpn_keys={"agg": "abc", "1bad": "Key-1234"})
        led = {x["name"]: x for x in out["ledger"] if x["kind"] == "vpn"}
        self.assertEqual({k: x["status"] for k, x in led.items()},
                         {"agg": "partial", "gcm1": "unsupported", "anyr": "manual", "cert": "manual", "nodh": "unsupported",
                          "1bad": "partial"})
        self.assertIn("1 proposal(s) in aggressive mode", led["agg"]["reason"])
        self.assertIn("DH group(s) 24 left out", led["agg"]["reason"])
        self.assertIn("lifetime 100000 s written as 86400 s", led["agg"]["reason"])
        self.assertIn("not 5 to 64 printable", msgs(out["notes"], "warn"))           # typed key refused, placeholder used
        p = {e.findtext("Name"): e for e in els(xml, "VPNProfile")}["agg_policy"]
        self.assertEqual((p.findtext("AuthenticationMode"), p.findtext("Phase1/EncryptionAlgorithm2"),
                          p.findtext("Phase1/KeyLife"), p.findtext("Phase2/PFSGroup"), p.findtext("keyexchange")),
                         ("AggressiveMode", "", "86400", "None", "ikev1"))
        c = {e.findtext("Configuration/Name"): e.find("Configuration") for e in els(xml, "VPNIPSecConnection")}
        self.assertEqual(sorted(c), ["VPN_1bad", "agg"])
        self.assertEqual((c["VPN_1bad"].findtext("RemoteHost"), c["VPN_1bad"].find("RemoteID")),
                         ("vpn.example.com", None))
        self.assertEqual(out["vpn_keys"], ["1bad"])
        self.assertEqual(sophos.check(xml, ["Port3"]), [])

    def test_routes_and_rules_follow_the_tunnel(self):
        m = _src("paloalto", "panos-synthetic-11.1.xml")
        ifmap = {"ethernet1/1": {"port": "Port3", "zone": "WAN"}, "ae1": {"port": "Port4", "zone": "DMZ"}}
        out, xml = write(m, ifmap, vpn_keys={"to-branch": "Key-1234"})
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("route", "10.50.0.0/24 via - on to-branch")]["status"], "converted")
        self.assertIn("carried by IPsec connection to_branch", led[("route", "10.50.0.0/24 via - on to-branch")]["reason"])
        r7 = next(e for e in els(xml, "FirewallRule") if "rule 7" in (e.findtext("Description") or "") or
                  e.findtext("Name", "").endswith("_7"))
        self.assertEqual([z.text for z in r7.iter("Zone")], ["DMZ", "VPN"])
        self.assertIn("(IPsec connection to_branch)", msgs(out["notes"], "info"))


# =====================================================================================================================
# IPv6, BGP and OSPF (docs/features-api.md "IPv6, dynamic routing and trust features"; syntax: docs/research/sophos.md)
def _routing(out):
    return next((f["content"] for f in out["files"] if f["name"] == sophos.ROUTING_FILE), "")


def _led(out, kind, name):
    return next(x for x in out["ledger"] if x["kind"] == kind and x["name"] == name)


def dyn_model():
    """base() plus dual-stack interfaces, OSPF and BGP (shape of the spec, area "type" as the PAN-OS reader gives it)."""
    m = base()
    by = {i["name"]: i for i in m["interfaces"]}
    by["port1"]["ip6"], by["wan1"]["ip6"] = "2001:db8:1::1/64", "2001:db8:ff::2/64"
    m["interfaces"].append(model.iface("lo0", kind="loopback", ip="10.255.0.1/32"))
    m["ospf"] = {"router_id": "10.255.0.1", "passive": ["port1", "lo0"], "redistribute": ["connected", "isis"],
                 "areas": [{"id": "0.0.0.0", "networks": ["10.255.0.1/32", "2001:db8:1::/64"], "interfaces": ["port2"]},
                           {"id": "10", "networks": [], "interfaces": ["vlan10", "unused"], "type": "stub"},
                           {"id": "bad area", "networks": ["10.9.0.0/24"], "interfaces": []}]}
    m["bgp"] = {"asn": 65001, "router_id": "10.255.0.1", "redistribute": ["static", "isis"],
                "networks": ["10.1.0.0/24", "2001:db8:1::/64", "nonsense"],
                "neighbors": [{"ip": "203.0.113.1", "remote_as": 64500, "description": "ISP A, transit",
                               "update_source": "wan1", "shutdown": False, "ebgp_multihop": 0},
                              {"ip": "2001:db8:ff::1", "remote_as": 64500, "description": "", "update_source": "",
                               "shutdown": False, "ebgp_multihop": None},
                              {"ip": "10.255.0.2", "remote_as": 65001, "description": "", "update_source": "lo0",
                               "shutdown": True, "ebgp_multihop": 3},
                              {"ip": "10.0.0.9", "remote_as": "x", "description": "", "update_source": "",
                               "shutdown": False, "ebgp_multihop": 0}]}
    return m


class TestIPv6AndDynamicRouting(unittest.TestCase):
    def test_ipv6_fixture_round_trip(self):
        """Sophos read -> Sophos write -> Sophos read keeps IPv6 objects, rules, routes and interface addresses."""
        m = sophos.read(fixture("sfos-ipv6-synthetic.xml"))
        ifs = {i["name"]: i for i in m["interfaces"]}
        self.assertEqual((ifs["Port1"]["ip6"], ifs["Port1.20"]["ip6"], ifs["Port2"]["ip6"], ifs["Port1:6"]["ip6"]),
                         ("2001:db8:1::1/64", "2001:db8:20::1/64", "", "2001:db8:1::10/64"))
        self.assertIn("Port2 (DHCP)", msgs(m["notes"], "warn"))              # DHCPv6: noted, not carried
        a = {x["name"]: (x["type"], x["value"]) for x in m["addresses"]}
        self.assertEqual((a["LAN6"], a["WEB6"], a["POOL6"], a["LIST6_2"]),
                         (("subnet", "2001:db8:1::/64"), ("host", "2001:db8:20::80"),
                          ("range", "2001:db8:20::100-2001:db8:20::1ff"), ("subnet", "2001:db8:31::/48")))
        self.assertEqual([r["src"] for r in m["rules"]], [["LAN4"], ["LAN6", "POOL6"], ["Any IPv6"], ["LIST6"]])
        self.assertEqual([(r["dst"], r["gateway"]) for r in m["routes"]],
                         [("0.0.0.0/0", "203.0.113.1"), ("::/0", "2001:db8:ffff::1"), ("2001:db8:40::/48", "")])
        self.assertEqual(m["nat"], [])
        self.assertIn("'NPT6' is an IPv6 NAT rule (NAT66): not converted", msgs(m["notes"], "warn"))
        self.assertIsNone(m["bgp"])
        self.assertIsNone(m["ospf"])
        ifmap = {"Port1": {"port": "Port1", "zone": "LAN"}, "Port2": {"port": "Port2", "zone": "WAN"},
                 "Port1.20": {"port": "Port1.20", "zone": "DMZ"}}
        out, xml = write(m, ifmap)
        self.assertEqual(sophos.check(xml), [])
        h = {e.findtext("Name"): e for e in els(xml, "IPHost")}
        self.assertEqual([h["LAN6"].findtext(k) for k in ("IPFamily", "IPAddress", "Subnet", "HostType")],
                         ["IPv6", "2001:db8:1::", "64", "Network"])
        self.assertEqual(h["POOL6"].findtext("StartIPAddress"), "2001:db8:20::100")
        self.assertEqual({e.findtext("Name"): e.findtext("IPFamily") for e in els(xml, "IPHostGroup")},
                         {"LIST6": "IPv6", "SRV6": "IPv6"})
        fam = {e.findtext("Name"): e.findtext("IPFamily") or "IPv4" for e in els(xml, "FirewallRule")}
        self.assertEqual(sorted(fam.values()), ["IPv4", "IPv6", "IPv6", "IPv6"])
        p1 = next(e for e in els(xml, "Interface") if e.findtext("Hardware") == "Port1")
        self.assertEqual([p1.findtext(k) for k in ("IPv6Configuration", "IPv6Address", "Prefix")], ["Enable", "2001:db8:1::1", "64"])
        v = els(xml, "VLAN")[0]
        self.assertEqual((v.findtext("IPv6Address"), v.findtext("IPv6Prefix")), ("2001:db8:20::1", "64"))
        self.assertEqual([(e.findtext("IPFamily"), e.findtext("Netmask")) for e in els(xml, "UnicastRoute")],
                         [("IPv4", "0.0.0.0"), ("IPv6", "0"), ("IPv6", "48")])
        self.assertFalse([x for x in out["ledger"] if x["kind"] in ("address", "addr_group", "rule", "route")
                          and x["status"] not in ("converted", "changed")])
        back = sophos.read(xml)
        key = lambda mm, k: [{f: x.get(f) for f in ("name", "type", "value", "members", "dst", "gateway", "interface")}
                             for x in mm[k]]
        for k in ("addresses", "addr_groups", "routes"):
            self.assertEqual(key(back, k), key(m, k), k)
        self.assertEqual([(r["src"], r["dst"], r["services"]) for r in back["rules"]],
                         [(r["src"], r["dst"] if r["dst"] != ["Any IPv6"] else [ANY], r["services"]) for r in m["rules"]])
        self.assertEqual({i["name"]: i["ip6"] for i in back["interfaces"]},
                         {k: ifs[k]["ip6"] for k in ("Port1", "Port2", "Port1.20")})

    def test_dual_stack_group_and_rule_are_split(self):
        m = base()
        m["addresses"] += [model.addr("net6", "subnet", "2001:db8:1::/64"), model.addr("srv6", "host", "2001:db8:2::10")]
        m["addr_groups"] = [{"name": "dual", "members": ["net1", "net6"], "comment": ""}]
        m["rules"] = [model.rule(7, name="out", src_if=["port1"], dst_if=["wan1"], src=["dual"], dst=["srv", "srv6"],
                                 action="accept", nat=True)]
        out, xml = write(m)
        g = {e.findtext("Name"): (e.findtext("IPFamily"), [x.text for x in e.iter("Host")]) for e in els(xml, "IPHostGroup")}
        self.assertEqual(g, {"dual": ("IPv4", ["net1"]), "dual_v6": ("IPv6", ["net6"])})
        self.assertEqual(_led(out, "addr_group", "dual")["status"], "changed")
        r = {e.findtext("Name"): e for e in els(xml, "FirewallRule")}
        self.assertEqual(list(r), ["out_7", "out_7_v6"])
        self.assertEqual((r["out_7"].findtext("IPFamily"), r["out_7_v6"].findtext("IPFamily")), (None, "IPv6"))
        self.assertEqual([x.text for x in r["out_7_v6"].iter("Network")], ["dual_v6", "srv6"])
        self.assertEqual([x.findtext("IPFamily") for x in els(xml, "NATRule")], ["IPv4"])     # SNAT: IPv4 half only
        row = _led(out, "rule", "7")
        self.assertEqual(row["status"], "partial")
        self.assertIn("split into IPv4 rule out_7 and IPv6 rule out_7_v6", row["reason"])
        self.assertIn("IPv6 rule out_7_v6 has no source NAT", row["reason"])
        back = sophos.read(xml)
        self.assertEqual([(x["src"], x["dst"]) for x in back["rules"]], [(["dual"], ["srv"]), (["dual_v6"], ["srv6"])])

    def test_any_of_one_family_does_not_widen_the_other(self):
        """FortiGate 'all' reads as all_v4 0.0.0.0/0 + all_v6 ::/0: srcaddr LAN4 + srcaddr6 all must not become Any/Any."""
        m = base()
        m["addresses"] += [model.addr("all_v4", "subnet", "0.0.0.0/0"), model.addr("all_v6", "subnet", "::/0")]
        m["addr_groups"] = [{"name": "g", "members": ["net1", "all_v6"], "comment": ""}]
        m["rules"] = [model.rule(1, src_if=["port1"], dst_if=["wan1"], src=["net1", "all_v6"], dst=["all_v4", "all_v6"],
                                 action="accept"),
                      model.rule(2, src_if=["port1"], dst_if=["wan1"], src=["g"], action="accept"),
                      model.rule(3, src_if=["port1"], dst_if=["wan1"], src=["all_v6"], dst=["srv"], action="accept")]
        out, xml = write(m)
        r = {e.findtext("Name"): ([x.text for x in e.iter("Network")], e.findtext("IPFamily"), e.findtext("Status"))
             for e in els(xml, "FirewallRule")}
        self.assertEqual(r, {"rule_1": (["net1"], None, "Enable"), "rule_1_v6": ([], "IPv6", "Enable"),
                             "rule_2": (["g"], None, "Enable"), "rule_2_v6": ([], "IPv6", "Enable"),
                             "rule_3": (["srv"], None, "Disable")})
        self.assertIn("not kept in the group", _led(out, "addr_group", "g")["reason"])
        self.assertIn("different IP families", _led(out, "rule", "3")["reason"])

    def test_ipv6_rule_and_fqdn(self):
        m = base()
        m["addresses"] += [model.addr("srv6", "host", "2001:db8:2::10")]
        m["rules"] = [model.rule(1, src_if=["port1"], dst_if=["wan1"], src=["srv6"], dst=["web"], action="deny"),
                      model.rule(2, src_if=["port1"], dst_if=["wan1"], src=["srv6", "srv"], dst=["web"], action="accept")]
        out, xml = write(m)
        r1, r2 = _led(out, "rule", "1"), _led(out, "rule", "2")
        self.assertEqual(r1["status"], "disabled")
        self.assertIn("Sophos FQDN hosts resolve IPv4 only", r1["reason"])
        self.assertEqual(r2["status"], "partial")
        self.assertIn("IPv6 traffic for web is not matched", r2["reason"])

    def test_nat66_is_noted_not_written(self):
        m = base()
        m["addresses"] += [model.addr("pub6", "host", "2001:db8:ff::10"), model.addr("srv6", "host", "2001:db8:2::10")]
        m["nat"] = [model.nat("v6fwd", "dnat", in_if="wan1", orig_dst="pub6", trans_dst="srv6")]
        out, xml = write(m)
        self.assertEqual(els(xml, "NATRule"), [])
        row = _led(out, "nat", "v6fwd")
        self.assertEqual(row["status"], "manual")
        self.assertIn("NAT66 / NPTv6 / NAT64", row["reason"])
        self.assertIn("IPv6 NAT is noted only", msgs(out["notes"], "warn"))

    def test_bgp_and_ospf_console_file(self):
        """Entities.xml has no OSPF/BGP entity (API index): both go to sophos-routing.txt as console commands."""
        out, xml = write(dyn_model())
        self.assertNotIn("bgp", xml.lower())
        f = next(x for x in out["files"] if x["name"] == sophos.ROUTING_FILE)
        self.assertEqual(f["kind"], "script")
        t = f["content"]
        ospf, bgp = t.split("router ospf\n")[1].split("exit\nend\nwrite\n")[0], t.split("router bgp 65001\n")[1]
        self.assertEqual(ospf.splitlines(), [
            " ospf router-id 10.255.0.1", " network 10.255.0.1/32 area 0.0.0.0", " network 10.2.0.0/24 area 0.0.0.0",
            " network 10.10.0.0/24 area 10", " area 10 stub", " passive-interface Port1", " redistribute connected"])
        for ln in (" bgp router-id 10.255.0.1", " no bgp ebgp-requires-policy", " neighbor 203.0.113.1 remote-as 64500",
                   " neighbor 203.0.113.1 description ISP_A_transit", " neighbor 203.0.113.1 update-source Port3",
                   " neighbor 10.255.0.2 ebgp-multihop 3", " neighbor 10.255.0.2 shutdown",
                   " address-family ipv4 unicast\n  network 10.1.0.0/24\n  redistribute static\n"
                   "  no neighbor 2001:db8:ff::1 activate\n exit",
                   " address-family ipv6 unicast\n  network 2001:db8:1::/64\n  neighbor 2001:db8:ff::1 activate\n exit"):
            self.assertIn(ln + "\n", bgp)
        self.assertNotIn("10.0.0.9", bgp)                                    # remote AS 'x': left out, noted
        self.assertNotIn("ebgp-multihop 0", bgp)
        self.assertTrue(bgp.rstrip().endswith("exit\nend\nwrite"))
        o, b = _led(out, "ospf", "OSPF"), _led(out, "bgp", "AS 65001")
        self.assertEqual((o["status"], b["status"], o["target"]), ("partial", "partial", sophos.ROUTING_FILE))
        for x in ("interface unused of area 10", "area 'bad area'", "2001:db8:1::/64 of area 0.0.0.0 (OSPFv2",
                  "passive interface lo0", "redistribute isis"):
            self.assertIn(x, o["reason"])
        for x in ("update-source lo0 of neighbor 10.255.0.2", "neighbor 10.0.0.9", "network nonsense", "redistribute isis"):
            self.assertIn(x, b["reason"])
        self.assertIn("Dynamic routing is in sophos-routing.txt", msgs(out["notes"], "warn"))
        self.assertTrue([k for k in out["marks"] if k["file"] == sophos.ROUTING_FILE])
        self.assertNotRegex(t, r"(?i)password|md5|authentication-key")

    def test_bad_asn_and_ibgp_only(self):
        m = base()
        m["bgp"] = {"asn": "65001.5", "router_id": "", "neighbors": [], "networks": [], "redistribute": []}
        out, _ = write(m)
        self.assertEqual(_routing(out), "")
        self.assertEqual(_led(out, "bgp", "AS 65001.5")["status"], "manual")
        m["bgp"] = {"asn": 65001, "router_id": "0.0.0.0", "networks": [], "redistribute": [],
                    "neighbors": [{"ip": "10.1.0.2", "remote_as": 65001}]}
        t = _routing(write(m)[0])
        self.assertNotIn("ebgp-requires-policy", t.split("router bgp")[1])    # iBGP only: FRR needs no policy
        self.assertNotIn("router-id", t.split("router bgp")[1])              # 0.0.0.0 = not set

    def test_sophos_source_has_no_dynamic_routing(self):
        m = sophos.read(fixture("sfos-synthetic-full.xml"))
        self.assertEqual((m["bgp"], m["ospf"]), (None, None))
        self.assertIn("holds no dynamic routing", msgs(m["notes"]))

    def test_other_vendors_ipv6_bgp_ospf(self):
        """Cross: other readers' IPv6 + BGP + OSPF fixtures -> Sophos import + console file; the import reads back."""
        done = 0
        for vendor, name in (("fortigate", "extra/ark-synthetic-ipv6-bgp-ospf.conf"),
                             ("paloalto", "extra/ark-synthetic-ipv6-bgp-ospf-set.txt"),
                             ("huawei", "usg6000e-synthetic-ipv6-routing.cfg")):
            if not os.path.exists(os.path.join(HERE, "fixtures", vendor, name)):
                continue
            m = _src(vendor, name)
            if m is None or not (m.get("bgp") or m.get("ospf")):
                continue                                                     # that reader is being worked on
            with self.subTest(vendor=vendor):
                out, xml = write(m, _ifmap_for(m))
                t = _routing(out)
                if m.get("bgp"):
                    self.assertIn(f"router bgp {m['bgp']['asn']}\n", t)
                    self.assertIn(_led(out, "bgp", f"AS {m['bgp']['asn']}")["status"], ("partial", "manual"))
                if m.get("ospf"):
                    self.assertIn("router ospf\n", t)
                    self.assertEqual(_led(out, "ospf", "OSPF")["status"], "partial")
                back = sophos.read(xml)
                self.assertEqual(model.validate(back), [])
                v6 = lambda mm, k: sorted(x.get("value") or x.get("dst") for x in mm[k] if model.family(
                    x if k == "addresses" else x["dst"]) == 6)
                self.assertTrue(v6(back, "addresses"), vendor)
                self.assertTrue(set(v6(back, "routes")) <= set(v6(m, "routes")))
                self.assertTrue(any((r.get("dst") or "").count(":") for r in back["routes"]) or not v6(m, "routes"))
                done += 1
        if not done:
            self.skipTest("no other reader gives BGP/OSPF yet")


if __name__ == "__main__":
    unittest.main(verbosity=1)
