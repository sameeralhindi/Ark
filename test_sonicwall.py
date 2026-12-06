"""Tests for sonicwall.py (SonicWall SonicOS reader / SonicOS 7 E-CLI writer): python test_sonicwall.py
Every fixture in fixtures/sonicwall is read; FortiGate, Sophos and ASA fixtures are written as SonicWall scripts and read back."""
import glob, os, re, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))
sys.path.insert(0, HERE)
import model, sonicwall
from model import ANY

FIX = os.path.join(HERE, "fixtures", "sonicwall")
SYN = os.path.join(FIX, "ark-synthetic-sonicos7.exp")
CLI = os.path.join(FIX, "sonicos7-cli-doc-examples.txt")


def load(path):
    with open(path, "rb") as f:
        return f.read()


def syn_user():
    """The synthetic 7.x export with its built-in default rule 3 (Discard) turned into a user rule."""
    return load(os.path.join(FIX, "ark-synthetic-sonicos7-decoded.txt")).replace(b"policyDefaultRule_3=2", b"policyDefaultRule_3=0")


def msgs(notes, level=None):
    return " | ".join(n["msg"] for n in notes if level is None or n["level"] == level)


def led(rows):
    return {(r["kind"], r["name"]): r for r in rows}


IFMAP = {"X0": {"port": "X0", "zone": "LAN"}, "X1": {"port": "X1", "zone": "WAN"}, "X2": {"port": "X2", "zone": "DMZ"},
         "X0:V100": {"port": "X0:V100", "zone": "Servers"}}


def write(m, ifmap=IFMAP, **kw):
    out = sonicwall.write(m, dict(ifmap=ifmap, **kw))
    assert not any(n["area"] in ("check", "output") for n in out["notes"]), msgs(out["notes"])
    return out, out["files"][0]["content"]


def base():
    """Small FortiGate-like model: two LAN ports, one WAN port, a VLAN."""
    m = model.empty("fortigate", hostname="fw1")
    m["interfaces"] = [model.iface("port1", ip="10.1.0.1/24", role="lan", access=["ping", "https", "telnet"]),
                       model.iface("port2", ip="10.2.0.1/24", role="lan"),
                       model.iface("wan1", ip="203.0.113.2/29", role="wan"),
                       model.iface("vlan10", kind="vlan", vlan=10, parent="port1", ip="10.10.0.1/24")]
    m["zones"] = [{"name": "inside", "interfaces": ["port1", "port2"]}]
    m["addresses"] = [model.addr("net1", "subnet", "10.1.0.0/24"), model.addr("net2", "subnet", "10.2.0.0/24"),
                      model.addr("srv", "host", "10.2.0.10"), model.addr("pub", "host", "203.0.113.10"),
                      model.addr("rng", "range", "10.2.0.20-10.2.0.30"), model.addr("web", "fqdn", "www.example.com"),
                      model.addr("geo1", "geo", "SA")]
    m["services"] = [model.svc("HTTP", "tcp", [[80, 80]]), model.svc("DNS", "tcp-udp", [[53, 53]]),
                     model.svc("ping", "icmp", icmp_type=8), model.svc("gre", "ip", ipproto=47),
                     model.svc("srcport", "tcp", [[80, 80]], [[1024, 65535]]), model.svc("multi", "tcp", [[80, 80], [8080, 8081]])]
    m["routes"] = [model.route("0.0.0.0/0", "203.0.113.1", "wan1", 10), model.route("192.168.50.0/24", "10.2.0.254", "port2", 5),
                   model.route("172.16.0.0/12", "10.9.9.9", "", 10), model.route("10.99.0.0/16", "10.2.0.254", "port2", 10,
                                                                           enabled=False)]
    return m


BIFMAP = {"port1": {"port": "X0", "zone": "LAN"}, "port2": {"port": "X2", "zone": "Servers"},
          "wan1": {"port": "X1", "zone": "WAN"}, "vlan10": {"port": "X0.10", "zone": "LAN"}}


# =====================================================================================================================
class TestRead(unittest.TestCase):
    def test_every_fixture_detects_reads_and_validates(self):
        files = fixture_files("sonicwall")
        self.assertGreaterEqual(len(files), 4)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                data = load(f)
                self.assertTrue(sonicwall.detect(data))
                m = sonicwall.read(data, f)
                self.assertEqual(model.validate(m), [])
                self.assertTrue(m["rules"] and m["interfaces"] if os.sep + "extra" + os.sep not in f
                                else m["rules"] or m["vpns"])          # extra/: KB snippets with no interfaces
                self.assertFalse([n for n in m["notes"] if n["level"] == "error"], msgs(m["notes"]))

    def test_detect_refuses_other_vendors_and_noise(self):
        for v in ("fortigate", "sophos", "asa"):
            for f in fixture_files(v):
                self.assertFalse(sonicwall.detect(load(f)), f)
        for x in ("", "hello world", "QUJD", b"\x00\x01\x02", "address-object ipv4 x host 1.1.1.1"):
            self.assertFalse(sonicwall.detect(x), repr(x))

    def test_exp_equals_decoded_text(self):
        a = sonicwall.read(load(os.path.join(FIX, "pryorda-sample-export.exp")))
        b = sonicwall.read(load(os.path.join(FIX, "pryorda-sample-export-decoded.txt")))
        self.assertEqual(model.counts(a), model.counts(b))
        self.assertEqual(a["rules"], b["rules"])
        s = sonicwall.read(load(SYN))
        d = sonicwall.read(load(os.path.join(FIX, "ark-synthetic-sonicos7-decoded.txt")))
        self.assertEqual((s["rules"], s["nat"], s["interfaces"]), (d["rules"], d["nat"], d["interfaces"]))

    def test_pryorda_sample(self):
        m = sonicwall.read(load(os.path.join(FIX, "pryorda-sample-export.exp")))
        r = m["rules"][0]
        self.assertEqual((r["src_if"], r["dst_if"], r["dst"], r["services"], r["action"]),
                         (["LAN"], ["WAN"], ["Blaze Meter Group"], ["HTTP"], "accept"))
        self.assertEqual(m["addr_groups"][0]["members"], ["BlazeMeter 1 (US East)", "BlazeMeter 2 (US East)"])
        vl = next(i for i in m["interfaces"] if i["name"] == "X3:V3")
        self.assertEqual((vl["kind"], vl["vlan"], vl["parent"], vl["ip"], vl["zone"]), ("vlan", 3, "X3", "172.16.3.1/24", "Storage"))
        rows = led(m["ledger"])
        self.assertEqual(rows[("service", "HTTP")]["status"], "changed")        # built-in named but not in the file
        self.assertEqual(rows[("nat", "nat-0")]["status"], "unsupported")      # its objects are not in the sample

    def test_synthetic_7x_export(self):
        m = sonicwall.read(load(SYN))
        self.assertEqual((m["hostname"], m["model"], m["version"]), ("ark-lab-tz470", "TZ 470", "7.1.2-7019-R6288"))
        R = {r["id"]: r for r in m["rules"]}
        self.assertNotIn("3", R)                                              # built-in default rule: not carried
        self.assertEqual(led(m["ledger"])[("rule", "3")]["status"], "skipped")
        self.assertIn("1 built-in default access rules", msgs(m["notes"], "info"))
        U = {r["id"]: r for r in sonicwall.read(syn_user())["rules"]}
        self.assertEqual([U[i]["action"] for i in ("0", "2", "3")], ["accept", "reject", "deny"])   # Allow, Deny, Discard
        self.assertEqual([r["id"] for r in m["rules"]][:3], ["0", "5", "8"])          # zone pair first, then priority
        self.assertFalse(R["4"]["enabled"])
        self.assertEqual((R["5"]["schedule"], R["7"]["users"]), ("After Hours", ["Trusted Users"]))
        self.assertIn("source port service Alt HTTP", R["8"]["disabled_why"])
        self.assertIn("Printer MAC", R["6"]["disabled_why"])
        self.assertEqual(R["6"]["dst"], [ANY])
        grp = next(g for g in m["addr_groups"] if g["name"] == "All Internal")
        self.assertNotIn("Printer MAC", grp["members"])
        rows = led(m["ledger"])
        self.assertEqual(rows[("addr_group", "All Internal")]["status"], "partial")
        self.assertEqual((R["v6-0"]["src_if"], R["v6-0"]["dst"]), (["LAN"], ["::/0"]))      # IPv6 rule: any pinned to ::/0
        self.assertEqual(next(x for x in m["addresses"] if x["name"] == "v6 LAN")["value"], "2001:db8:1::/64")
        self.assertEqual(rows[("nat", "nat-4")]["status"], "unsupported")      # loopback NAT: both sides translated
        self.assertEqual(rows[("nat", "nat-5")]["status"], "skipped")          # built-in, non-deletable
        N = {n["name"]: n for n in m["nat"]}
        self.assertEqual((N["nat-0"]["kind"], N["nat-0"]["proto"], N["nat-0"]["orig_port"], N["nat-0"]["trans_port"],
                          N["nat-0"]["in_if"]), ("dnat", "tcp", "8080", "80", "X1"))
        self.assertEqual(N["nat-1"]["kind"], "static")
        self.assertEqual((N["nat-2"]["kind"], N["nat-2"]["trans_src"], N["nat-2"]["out_if"]), ("snat", "interface", "X1"))
        self.assertEqual(N["nat-3"]["kind"], "identity")
        self.assertIn(model.route("0.0.0.0/0", "203.0.113.1", "X1", 1, True, "default gateway of X1"), m["routes"])
        self.assertIn(("10.20.0.0/16", "203.0.113.1", "X1", 20), [(r["dst"], r["gateway"], r["interface"], r["distance"])
                                                                  for r in m["routes"]])
        self.assertEqual(rows[("route", "pbrObj1")]["status"], "unsupported")  # policy-based route
        v = m["vpns"][0]
        self.assertEqual((v["peer"], v["ike"], v["p1"], v["dh"], v["local"], v["remote"], v["psk"]),
                         ("198.51.100.77", 2, ["aes-256-sha1"], ["14"], ["192.168.10.0/24"], ["10.20.0.0/16"], False))
        self.assertEqual(rows[("vpn", "WAN GroupVPN")]["status"], "manual")
        x4 = next(i for i in m["interfaces"] if i["name"] == "X4")
        self.assertFalse(x4["enabled"])
        x3 = next(i for i in m["interfaces"] if i["name"] == "X3")
        self.assertEqual((x3["mode"], x3["role"]), ("dhcp", "wan"))
        self.assertEqual(next(z for z in m["zones"] if z["name"] == "LAN").get("intrazone"), "allow")
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual((a["Corp LAN"]["value"], a["DHCP Pool"]["type"], a["Update Site"]["type"], a["Corp LAN"]["zone"]),
                         ("192.168.10.0/24", "range", "fqdn", "LAN"))
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual((s["Ping 8"]["icmp_type"], s["GRE"]["ipproto"], s["App Ports"]["dst"]), (8, 47, [[8000, 8010]]))

    def test_cli_doc_examples(self):
        data = load(CLI)
        m = sonicwall.read(data)
        self.assertNotIn("PLACEHOLDER", repr(m))                              # a shared secret is never read
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["X0"]["ip"], i["X0"]["access"], i["X0"]["description"]), ("192.168.168.168/24", ["https", "ping"],
                                                                                      "Default LAN"))
        self.assertEqual((i["X2:V100"]["parent"], i["X2:V100"]["vlan"], i["X3"]["mode"]), ("X2", 100, "dhcp"))
        self.assertIn(("0.0.0.0/0", "203.0.113.1", "X1"), [(r["dst"], r["gateway"], r["interface"]) for r in m["routes"]])
        R = {r["name"] or r["id"]: r for r in m["rules"]}
        self.assertEqual((R["HR blocked"]["action"], R["HR blocked"]["enabled"], R["HR blocked"]["log"]), ("reject", False, True))
        self.assertEqual((R["Drop bad range"]["action"], R["Drop bad range"]["dst"]), ("deny", ["198.51.100.10-198.51.100.20"]))
        self.assertEqual((R["OfficePolicy"]["schedule"], R["OfficePolicy"]["comment"]), ("After hours",
                                                                                         "Access Rule to allow IT to access servers"))
        self.assertIn("X0 IP", R["OfficePolicy"]["disabled_why"])               # built-in object the text does not define
        N = {n["name"]: n for n in m["nat"]}
        self.assertEqual((N["Webserver inbound"]["kind"], N["Webserver inbound"]["orig_port"]), ("dnat", "639"))
        self.assertEqual(N["nat-2"]["kind"], "snat")                           # HTTP: built-in service, defined by Ark
        v = m["vpns"][0]
        self.assertEqual((v["name"], v["ike"], v["p1"], v["psk"], v["remote"]), ("testS2S", 2, ["aes-128-sha1"], True,
                                                                                  ["192.168.15.0/24"]))
        self.assertEqual(m["unparsed"][0]["text"], "user local")
        self.assertEqual(led(m["ledger"])[("address", "Sales Network Access Point")]["status"], "unsupported")

    def test_flat_cli_without_indentation(self):
        txt = ('address-object ipv4 "Office LAN"\nzone VPN\nnetwork 192.168.15.0 255.255.255.0\nexit\ncommit\n'
               'address-object ipv4 Srv host 10.0.0.5 zone LAN\n'
               'access-rule ipv4 from LAN to VPN action allow source address name Srv service any destination address name "Office LAN"\n'
               'name "flat rule"\nno enable\nexit\n')
        m = sonicwall.read(txt)
        self.assertEqual([(a["name"], a["value"], a["zone"]) for a in m["addresses"]],
                         [("Office LAN", "192.168.15.0/24", "VPN"), ("Srv", "10.0.0.5", "LAN")])
        self.assertEqual((m["rules"][0]["name"], m["rules"][0]["enabled"]), ("flat rule", False))

    def test_odd_input_never_raises(self):
        for x in (b"", "garbage", "YWRkck9iaklkXzA9eA==&&", "addrObjId_0=a&addrObjType_0=99&policyAction_0=7&x_1=2&y_2=3",
                  'access-rule ipv4 from "LAN to WAN\naddress-object ipv4 "x\nnat-policy ipv4 inbound\n',
                  b"\xff\xfe\x00garbage", "service-object a tcp x y\nservice-object b\naccess-rule ipv4 uuid 1\n"):
            m = sonicwall.read(x)
            self.assertIsInstance(m["notes"], list)
        m = sonicwall.read("addrObjId_0=a&addrObjType_0=99&policyAction_0=7&policySrcZone_0=LAN&policyDstZone_0=WAN&x_1=2")
        self.assertIn("action value 7", m["rules"][0]["disabled_why"])


# =====================================================================================================================
class TestWrite(unittest.TestCase):
    def test_files_and_load_order(self):
        out, txt = write(sonicwall.read(load(SYN)))
        names = [f["name"] for f in out["files"]]
        self.assertEqual(names[0], "ark-lab-tz470-to-sonicwall.txt")
        self.assertEqual(names[-1], "README-load-order.txt")
        self.assertEqual(names[1:-1], sorted(names[1:-1]))
        self.assertTrue(all(f["kind"] == "script" for f in out["files"]))
        for f in out["files"][:-1]:
            self.assertTrue(f["content"].startswith("# Ark"), f["name"])
        readme = out["files"][-1]["content"]
        self.assertIn("findstr /v /b", readme)
        self.assertLess(readme.index("01-zones"), readme.index("07-access-rules"))
        self.assertEqual(txt.count("\ncommit\n"), len([n for n in names[1:-1] if n != "10-vpn.txt"]))
        self.assertEqual(out["vpn_keys"], [])
        self.assertEqual(sonicwall.check(txt, ["X1 IP", "HTTP", "HTTPS"]), [])    # the box's own built-ins

    def test_rules_actions_priority_and_disabled(self):
        out, txt = write(sonicwall.read(syn_user()))
        rules = re.findall(r"^access-rule ipv[46] from (\S+|\"[^\"]+\") to (\S+|\"[^\"]+\") action (\w+).*\n((?:    .*\n)+)", txt, re.M)
        self.assertEqual(len(rules), 10)                                     # 9 IPv4 + the IPv6 rule v6-0
        acts = [a for _, _, a, _ in rules]
        self.assertIn("deny", acts)
        self.assertIn("discard", acts)
        self.assertEqual(sum("    no enable" in b for *_, b in rules), out["stats"]["rules_disabled"])
        lan_wan = [b for f, t, _, b in rules if (f, t) == ("LAN", "WAN")]
        self.assertEqual([re.search(r"priority manual (\d+)", b).group(1) for b in lan_wan], ["1", "2", "3", "1"])  # IPv6 rules: own order
        self.assertIn("# Error: rule 5:", txt)                               # schedule: written disabled, marked above it
        self.assertIn("comment \"Ark: schedule After Hours not recreated | Ark from ark-lab-tz470 SonicWall rule 5", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("rule", "5")]["status"], "disabled")
        self.assertEqual(rows[("rule", "4")]["reason"], "disabled in the source")
        self.assertEqual(rows[("vpn", "Branch Office")]["status"], "manual")
        self.assertIn("# Error: vpn Branch Office:", txt)

    def test_interfaces_zones_and_gateway(self):
        out, txt = write(sonicwall.read(load(SYN)), iface_disabled=True)
        self.assertIn('zone Servers\n    security-type trusted\n    exit', txt)
        self.assertIn("interface X0 vlan 100\n    ip-assignment Servers static\n        ip 10.100.0.1 netmask 255.255.255.0", txt)
        self.assertIn("        gateway 203.0.113.1\n", txt)                     # default route kept on the WAN interface
        self.assertNotIn("destination any service any gateway host 203.0.113.1", txt)
        self.assertLess(txt.index("interface X0\n"), txt.index("interface X0 vlan 100"))
        self.assertEqual(txt.count("    shutdown-port\n"), 4)
        rows = led(out["ledger"])
        self.assertEqual(rows[("interface", "X3")]["status"], "skipped")
        self.assertEqual(rows[("route", "0.0.0.0/0 via 203.0.113.1 on X1")]["reason"], "written as the gateway of X1")

    def test_objects_groups_and_names(self):
        m = base()
        m["addresses"].append(model.addr("X1 Subnet", "subnet", "203.0.113.0/29"))
        m["addresses"].append(model.addr("a" * 80 + '"#?', "host", "10.1.0.9"))
        m["rules"] = [model.rule("1", name="many", src_if=["inside"], dst_if=["wan1"], src=["net1", "net2", "X1 Subnet"],
                                 dst=["web", "pub", "a" * 80 + '"#?'], services=["HTTP", "DNS", "ping", "gre", "multi"],
                                 action="accept", log=True),
                      model.rule("2", name="geo", src_if=["port1"], dst_if=["wan1"], src=["geo1"], services=["srcport"],
                                 action="deny")]
        out, txt = write(m, BIFMAP)
        self.assertNotIn('service-object HTTP ', txt)                         # the box's own HTTP is reused
        self.assertIn("    service-object HTTP\n", txt)
        self.assertIn("service-object DNS_2_1 tcp 53 53", txt)                # DNS: reserved name, one object per protocol
        self.assertIn("service-object DNS_2_2 udp 53 53", txt)
        self.assertIn("service-group DNS_2\n    service-object DNS_2_1\n    service-object DNS_2_2", txt)
        self.assertIn("service-object ping_2 icmp echo-request", txt)
        self.assertIn("service-object gre gre", txt)
        self.assertIn("address-object fqdn web\n    domain www.example.com", txt)
        self.assertIn('address-object ipv4 "X1 Subnet_2"', txt)              # SonicOS default name: not overwritten
        self.assertNotIn('"#?', txt)
        self.assertEqual(sonicwall._names.fit("sonicwall", "address", "a\\b")[0], "a_b")
        long = re.search(r'address-object ipv4 (a+_*)\n', txt).group(1)
        self.assertLessEqual(len(long), 63)
        self.assertIn("source address group many_id1_src", txt)
        self.assertIn("destination address group many_id1_dst", txt)
        self.assertIn("service group many_id1_svc", txt)
        self.assertIn("address-group ipv4 many_id1_dst\n    address-object fqdn web", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("address", "geo1")]["status"], "unsupported")
        self.assertEqual(rows[("service", "srcport")]["status"], "unsupported")
        self.assertEqual(rows[("rule", "2")]["status"], "disabled")
        self.assertIn("no src left", rows[("rule", "2")]["reason"])
        self.assertEqual(rows[("service", "HTTP")]["target"], "HTTP")
        self.assertEqual(sonicwall.check(txt, ["HTTP"]), [])
        self.assertTrue(sonicwall.check(txt))                                 # HTTP is not defined in the script itself

    def test_zone_pairs_any_and_unmapped(self):
        m = base()
        m["rules"] = [model.rule("1", src_if=[ANY], dst_if=["wan1"], action="accept"),
                      model.rule("2", src_if=["port1", "port2"], dst_if=["wan1"], action="accept"),
                      model.rule("3", src_if=["dmz9"], dst_if=["wan1"], action="deny"),
                      model.rule("4", src_if=["port1", "dmz9"], dst_if=["wan1"], action="accept", src_negate=True, src=["net1"])]
        m["interfaces"].append(model.iface("dmz9", ip="10.9.0.1/24"))
        out, txt = write(m, BIFMAP)
        self.assertEqual(len(re.findall(r"^access-rule ipv4 from (\S+) to WAN", txt, re.M)), 3 + 2 + 1)
        rows = led(out["ledger"])
        self.assertIn("# Warning: rule 1: source zone any expanded to LAN, Servers, WAN", txt)
        self.assertIn("written as 3 rules, one per zone pair (LAN->WAN, Servers->WAN, WAN->WAN)", txt)
        self.assertEqual(rows[("rule", "3")]["status"], "manual")
        self.assertIn("# Error: rule 3:", txt)
        self.assertEqual(rows[("rule", "4")]["status"], "disabled")
        self.assertIn("negated source", rows[("rule", "4")]["reason"])
        # the disabled copy never names net1 itself: enabled as is, that would pass exactly the excluded source
        r4 = re.findall(r"^access-rule ipv4 from LAN to WAN .*", txt, re.M)[-1]
        self.assertIn("source address any", r4)
        self.assertIn("written as any", rows[("rule", "4")]["reason"])

    def test_nat_forms_and_policy_nat(self):
        m = base()
        m["nat"] = [model.nat("fwd", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp", orig_port="8443",
                              trans_port="443"),
                    model.nat("one", "static", in_if="wan1", orig_dst="pub", trans_dst="srv"),
                    model.nat("pat", "snat", out_if="wan1", orig_src="net1", trans_src="interface"),
                    model.nat("nonat", "identity", in_if="port1", out_if="wan1", orig_src="net1", orig_dst="net2"),
                    model.nat("both", "dnat", in_if="inside", orig_dst="pub", trans_dst="srv"),
                    model.nat("udp2", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp-udp", orig_port="53")]
        m["rules"] = [model.rule("1", src_if=["port1"], dst_if=["wan1"], src=["net1"], action="accept", nat=True),
                      model.rule("2", src_if=["wan1"], dst_if=["port2"], dst=["pub"], services=["HTTP"], action="accept")]
        out, txt = write(m, BIFMAP)
        self.assertIn("nat-policy ipv4 inbound X1 outbound any source any translated-source original destination name pub "
                      "translated-destination name srv service protocol TCP 8443 8443 translated-service protocol TCP 443 443", txt)
        self.assertIn("    reflexive\n", txt)
        self.assertIn("translated-source name \"X1 IP\"", txt)
        self.assertIn("nat-policy ipv4 inbound X0 outbound X1 source name net1 translated-source original destination name net2", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("nat", "both")]["status"], "manual")           # zone of two ports: no single inbound port
        self.assertEqual(rows[("nat", "udp2")]["status"], "manual")
        self.assertEqual(rows[("rule", "1")]["reason"], "policy source NAT written as NAT policies rule_id1_nat")
        nats = re.findall(r"^nat-policy .*\n    name (\S+)\n    priority manual (\d+)", txt, re.M)
        self.assertEqual(nats, [("fwd", "1"), ("one", "2"), ("pat", "3"), ("nonat", "4"), ("rule_id1_nat", "5")])

    def test_nat_literal_ips(self):
        """The model allows an IP as NAT address (FortiGate VIP mapped IP): written inline, never dropped."""
        m = base()
        m["nat"] = [model.nat("vip", "dnat", in_if="wan1", orig_dst="pub", trans_dst="10.2.0.10", proto="tcp",
                              orig_port="25", trans_port="25"),
                    model.nat("out", "snat", out_if="wan1", orig_src="net1", trans_src="203.0.113.9"),
                    model.nat("rng", "snat", out_if="wan1", orig_src="10.1.0.0/24", trans_src="203.0.113.9-203.0.113.12")]
        m["rules"] = [model.rule("1", src_if=["wan1"], dst_if=["port2"], dst=["pub"], action="accept")]
        out, txt = write(m, BIFMAP)
        self.assertIn("destination name pub translated-destination host 10.2.0.10 service protocol TCP 25 25", txt)
        self.assertIn("source name net1 translated-source host 203.0.113.9 ", txt)
        self.assertIn("source network 10.1.0.0 255.255.255.0 translated-source range 203.0.113.9 203.0.113.12 ", txt)
        self.assertEqual({r["status"] for r in out["ledger"] if r["kind"] == "nat"}, {"converted"})
        back = sonicwall.read(txt)
        self.assertEqual({n["trans_dst"] or n["trans_src"] for n in back["nat"]},
                         {"10.2.0.10", "203.0.113.9", "203.0.113.9-203.0.113.12"})

    def test_fortigate_vip_becomes_nat_policy(self):
        import fortigate_ir
        m = fortigate_ir.read(load(os.path.join(HERE, "fixtures", "fortigate", "fgt72-hq-vdom.conf")).decode())
        out, txt = write(m, ifmap_for(m))
        self.assertRegex(txt, r"nat-policy ipv4 inbound X\d+ outbound any source any translated-source original destination "
                              r"name VIP-MAIL-SMTP translated-destination host 10\.10\.100\.25 service protocol TCP 25 25")
        self.assertNotIn("NAT VIP-MAIL-SMTP not written", msgs(out["notes"]))
        self.assertEqual(led(out["ledger"])[("nat", "VIP-MAIL-SMTP")]["status"], "converted")

    def test_rule_to_real_server_of_port_forward(self):
        """Non-ASA sources: a rule naming the real server of a port forward is flagged (Error), never widened."""
        m = base()
        m["nat"] = [model.nat("fwd", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp", orig_port="443",
                              trans_port="443")]
        m["rules"] = [model.rule("1", src_if=["wan1"], dst_if=["port2"], dst=["srv"], action="accept"),
                      model.rule("2", src_if=["wan1"], dst_if=["port2"], dst=["pub"], action="accept")]
        out, txt = write(m, BIFMAP)
        rows = led(out["ledger"])
        self.assertEqual(rows[("rule", "1")]["status"], "manual")
        self.assertIn("# Error: rule 1:", txt)
        self.assertIn("add pub to its destination", rows[("rule", "1")]["reason"])
        self.assertIn("destination address name srv\n    name rule_id1\n    priority manual 1", txt)   # written as is, enabled
        self.assertNotEqual(rows[("rule", "2")]["status"], "manual")
        import sophos
        out, txt = write(sophos.read(load(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml"))),
                         ifmap_for(sophos.read(load(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml")))))
        self.assertEqual(led(out["ledger"])[("rule", "2")]["status"], "manual")

    def test_unmapped_summary_and_any_on_builtin_zones(self):
        import fortigate_ir, sophos
        m = fortigate_ir.read(load(os.path.join(HERE, "fixtures", "fortigate", "fgt72-small.conf")).decode())
        out = sonicwall.write(m, {})
        self.assertEqual(out["notes"][0]["level"], "error")
        self.assertRegex(out["notes"][0]["msg"], r"^\d+ rules.* not written because their interfaces are not mapped .*"
                                                  r"\(the port map is empty\)")
        out, txt = write(m, ifmap_for(m))
        self.assertNotIn("not written because their interfaces", msgs(out["notes"]))
        # a rules-only Sophos export: no interfaces, built-in zones only; any -> any becomes every zone pair
        out, txt = write(sophos.read(load(os.path.join(HERE, "fixtures", "sophos", "sample1-objects-rules.xml"))), {})
        self.assertEqual(len(re.findall(r'^access-rule ipv4 .*\n    name Deny_rest_id3\n', txt, re.M)), 1)
        self.assertEqual(len(re.findall(r"^access-rule ipv4 from \S+ to \S+ action discard", txt, re.M)), 9)
        self.assertNotEqual(led(out["ledger"])[("rule", "3")]["status"], "manual")

    def test_routes(self):
        out, txt = write(base(), BIFMAP)
        self.assertIn("route-policy ipv4 interface X2 metric 1 source any destination network 192.168.50.0 255.255.255.0 "
                      "service any gateway host 10.2.0.254 distance value 5", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("route", "172.16.0.0/12 via 10.9.9.9 on -")]["status"], "manual")
        self.assertEqual(rows[("route", "10.99.0.0/16 via 10.2.0.254 on port2")]["status"], "skipped")
        self.assertIn("gateway 203.0.113.1", txt)

    def test_interfaces_vlan_access_and_bad_rows(self):
        m = base()
        ifmap = dict(BIFMAP, port2={"port": "bad port!", "zone": "LAN"})
        out, txt = write(m, ifmap)
        self.assertIn("interface X0 vlan 10", txt)
        self.assertIn("    management ping\n    management https\n", txt)
        self.assertNotIn("management telnet", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("interface", "port2")]["status"], "manual")
        self.assertEqual(rows[("interface", "port1")]["status"], "partial")   # telnet not carried

    def test_options_skip_keep_names_and_delta(self):
        m = base()
        m["rules"] = [model.rule("7", name="web", src_if=["port1"], dst_if=["wan1"], src=["net1"], dst=["web"],
                                 services=["gre"], action="accept")]
        out, txt = write(m, BIFMAP, keep_names=True, skip_sections=["interfaces", "objects"])
        self.assertNotIn("interface X0", txt)
        self.assertNotIn("address-object", txt)
        self.assertIn("    name web\n", txt)
        self.assertEqual(sonicwall.check(txt, ["net1", "web", "gre"]), [])
        rows = led(out["ledger"])
        self.assertEqual(rows[("address", "net1")]["status"], "skipped")
        self.assertEqual(rows[("interface", "port1")]["status"], "skipped")
        m = base()
        m["addresses"][0]["exists"] = True
        m["rules"] = [model.rule("1", src_if=["port1"], dst_if=["wan1"], src=["net1"], action="accept")]
        out, txt = write(m, BIFMAP)
        self.assertNotIn("address-object ipv4 net1", txt)
        self.assertIn("source address name net1", txt)
        self.assertTrue({"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"} <= sonicwall.OPTIONS)

    def test_discard_unref_false_writes_every_object(self):
        m = base()
        out, txt = write(m, BIFMAP, discard_unref=False)
        for n in ("net1", "net2", "srv", "rng"):
            self.assertIn(f"address-object ipv4 {n}\n", txt)
        out, txt = write(base(), BIFMAP)
        self.assertNotIn("address-object ipv4 net1", txt)
        self.assertEqual(led(out["ledger"])[("address", "net1")]["status"], "skipped")

    def test_ledger_one_row_per_source_object(self):
        m = sonicwall.read(load(SYN))
        m["addresses"].append(model.addr("unused-host", "host", "192.0.2.99"))      # referenced by nothing
        m["services"].append(model.svc("unused-svc", "tcp", [[9999, 9999]]))
        out, _ = write(m)
        rows = led(out["ledger"])
        for k in (("address", "unused-host"), ("service", "unused-svc")):
            self.assertEqual(rows[k]["status"], "skipped")
            self.assertIn("not used by any written rule", rows[k]["reason"])
        keys = [(r["kind"], r["name"]) for r in out["ledger"]]
        self.assertEqual(len(keys), len(set(keys)))
        want = {(k, model.key_of(k, o)) for lst, k in model.LISTS.items() for o in m[lst]}
        self.assertLessEqual(want, set(keys))
        for r in out["ledger"]:
            self.assertIn(r["status"], model.LEDGER_STATUS)

    def test_empty_and_broken_models(self):
        out = sonicwall.write(model.empty("fortigate"), {})
        self.assertEqual(out["files"][0]["content"], "")
        out = sonicwall.write({"vendor": "x"}, {})
        self.assertTrue(any(n["area"] == "output" for n in out["notes"]))


# =====================================================================================================================
def ifmap_for(m):
    """Every interface a rule/route/NAT could use gets X<n> (VLANs on their parent's port), zone by role."""
    rows, k = {}, 0
    for i in m["interfaces"]:
        if i["kind"] in ("physical", "aggregate", "switch", "other"):
            rows[i["name"]] = {"port": f"X{k}", "zone": {"wan": "WAN", "dmz": "DMZ"}.get(i.get("role") or "", "LAN")}
            k += 1
    for i in m["interfaces"]:
        if i["kind"] == "vlan" and i.get("vlan"):
            p = rows.get(i.get("parent"), {}).get("port") or f"X{k}"
            k += 0 if i.get("parent") in rows else 1
            rows[i["name"]] = {"port": f"{p}:V{i['vlan']}", "zone": "LAN"}
    return rows


class TestRoundTripAndCrossVendor(unittest.TestCase):
    def round(self, m, label):
        out = sonicwall.write(m, {"ifmap": ifmap_for(m)})
        self.assertFalse([n for n in out["notes"] if n["area"] in ("check", "output")], label + msgs(out["notes"]))
        txt = out["files"][0]["content"]
        if not txt:
            return out, None
        self.assertTrue(sonicwall.detect(txt), label)
        back = sonicwall.read(txt)
        self.assertEqual(model.validate(back), [], label)
        self.assertFalse([n for n in back["notes"] if n["level"] == "error"], label + msgs(back["notes"]))
        self.assertEqual(len(back["rules"]), out["stats"].get("rules", 0), label)
        return out, back

    def test_sonicwall_round_trip(self):
        for f in [SYN, CLI, os.path.join(FIX, "pryorda-sample-export.exp")]:
            with self.subTest(f=os.path.basename(f)):
                m = sonicwall.read(load(f))
                out, back = self.round(m, f)
                self.assertEqual(sorted(r["action"] for r in m["rules"]), sorted(r["action"] for r in back["rules"]))
                self.assertEqual(sum(r["enabled"] for r in back["rules"]), out["stats"]["rules"] - out["stats"]["rules_disabled"])
        m = sonicwall.read(load(SYN))
        out, back = self.round(m, "syn")
        self.assertEqual({(n["kind"], n["orig_port"], n["trans_port"]) for n in back["nat"]},
                         {(n["kind"], n["orig_port"], n["trans_port"]) for n in m["nat"]})

    def test_fortigate_fixtures(self):
        import fortigate_ir
        files = fixture_files("fortigate")
        self.assertTrue(files)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                self.round(fortigate_ir.read(load(f).decode("utf-8", "replace")), f)

    def test_sophos_fixtures(self):
        import sophos
        files = fixture_files("sophos")
        self.assertTrue(files)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                self.round(sophos.read(load(f)), f)

    def test_asa_fixtures(self):
        try:
            import asa
        except Exception:                                # asa.py is being changed by another agent
            self.skipTest("asa.py not importable")
        for f in fixture_files("asa"):
            with self.subTest(f=os.path.basename(f)):
                self.round(asa.read(load(f).decode("utf-8", "replace"), f), f)

    def test_huawei_and_paloalto_fixtures(self):
        import importlib
        for mod in ("huawei", "paloalto"):
            try:
                reader = importlib.import_module(mod)
            except Exception:                            # being changed by another agent
                continue
            for f in fixture_files(mod):
                with self.subTest(f=os.path.basename(f)):
                    self.round(reader.read(load(f)), f)


class TestSweepFindings(unittest.TestCase):
    """Real-world sweep (fixtures/sonicwall/extra and cross-vendor findings)."""
    def kb(self, name):
        return sonicwall.read(load(os.path.join(FIX, "extra", name)))

    def test_65_one_liners_and_routing_policy(self):
        m = self.kb("kb-port-forward-nat.txt")                        # 'access-rule from ...' / 'nat-policy inbound ...'
        self.assertEqual([(r["src_if"], r["dst_if"], r["action"]) for r in m["rules"]], [(["WAN"], ["LAN"], "accept")])
        self.assertEqual([(n["kind"], n["in_if"], n["orig_port"]) for n in m["nat"]], [("dnat", "X1", "639"), ("snat", "X0", "80")])
        m = self.kb("kb-tunnel-interface-vpn.txt")
        self.assertEqual([(r["dst"], r["interface"]) for r in m["routes"]], [("172.27.24.0/24", "TI2")])
        self.assertFalse([n for n in m["notes"] if "not converted" in n["msg"]])

    def test_tunnel_interface_vpn_and_zone_binding(self):
        m = self.kb("kb-tunnel-interface-vpn.txt")
        self.assertEqual([(v["name"], v["interface"], v["peer"], v["local"], v["p2"]) for v in m["vpns"]],
                         [("To Remote Site", "X1", "192.168.170.51", ["0.0.0.0/0"], ["3des-sha256"]),
                          ("To Central Site", "X1", "192.168.170.31", ["0.0.0.0/0"], ["3des-sha256"])])
        t = load(os.path.join(FIX, "extra", "kb-s2s-vpn-ikev2.txt")).decode().replace(
            "configure\n", "configure\ninterface X1\n    ip-assignment WAN static\n        ip 192.0.2.2 netmask 255.255.255.0\n"
                           "        exit\n    exit\n", 1)
        self.assertEqual({v["interface"] for v in sonicwall.read(t)["vpns"]}, {"X1"})      # 'bound-to zone WAN'
        self.assertEqual({v["interface"] for v in self.kb("kb-s2s-vpn-ikev2.txt")["vpns"]}, {""})   # no WAN port in the file

    def test_writer_zone_rename_port_translation_and_marks(self):
        import paloalto, sophos
        m = sonicwall.read(load(SYN))
        ifm = {i["name"]: {"port": i["name"], "zone": i["zone"] or "LAN"} for i in m["interfaces"]}
        ifm["X0"]["zone"] = "ZX0"
        t = sonicwall.write(m, {"ifmap": ifm})["files"][0]["content"]
        self.assertRegex(t, r'address-object ipv4 "Corp LAN"\n    network \S+ \S+\n    zone ZX0\n')
        m = paloalto.read(load(os.path.join(HERE, "fixtures", "paloalto", "panos-batfish-destination-nat-brace.txt")).decode())
        out = sonicwall.write(m, {"ifmap": {"ethernet1/2.1": {"port": "X1", "zone": "WAN"},
                                            "ethernet1/1.1": {"port": "X0:V1", "zone": "LAN"}}})
        self.assertTrue([n for n in out["notes"] if "port translation to 1234 was left out" in n["msg"]])
        m = sophos.read(load(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml")))
        out = sonicwall.write(m, {"ifmap": {i["name"]: {"port": f"X{k}", "zone": "LAN"} for k, i in enumerate(m["interfaces"])}})
        self.assertIn("# Warning: address #Port2: renamed #Port2 to _Port2", out["files"][0]["content"])


# =====================================================================================================================
def _src(vendor, name):
    """A fixture read by its own vendor module (None when that module is not importable: other agents edit them)."""
    try:
        mod = __import__({"fortigate": "fortigate_ir"}.get(vendor, vendor))
    except Exception:
        return None
    text = load(os.path.join(HERE, "fixtures", vendor, name)).decode("utf-8")
    return mod.read(text, name) if vendor == "asa" else mod.read(text)


def _props(lst, ph):
    import fortigate_ir
    return [fortigate_ir._prop(x, ph) for x in lst]


class TestIPsec(unittest.TestCase):
    def tunnel(self, m, name, ifmap=None, **kw):
        v = next(x for x in m["vpns"] if x["name"] == name)
        out, txt = write(m, ifmap or {v["interface"]: {"port": "X1", "zone": "WAN"}}, **kw)
        return v, out, txt, led(out["ledger"])

    def test_fixture_tunnels_written_and_read_back(self):
        for vendor, f, name in (("fortigate", "extra/lab-waf-ipsec-hq.conf", "Site1-to-Site2"),
                                ("asa", "asa922-lab-main.cfg", "outside_map-1"),
                                ("paloalto", "panos-synthetic-11.1.xml", "to-branch"),
                                ("huawei", "usg6650-synthetic-full.cfg", "map1")):
            m = _src(vendor, f)
            if m is None:
                continue
            with self.subTest(f=f):
                v, out, txt, rows = self.tunnel(m, name, vpn_keys={name: "Key-123!x"})
                self.assertIn(rows[("vpn", name)]["status"], ("converted", "changed", "partial"))
                self.assertEqual(out["vpn_keys"], [name])
                self.assertEqual(sonicwall.check(txt, ["X1 IP"]), [])
                block = re.search(r"^vpn policy site-to-site \S+\n((?:    .*\n)+)", txt, re.M).group(1)
                self.assertIn("    enable\n", block)
                self.assertIn("shared-secret Key-123!x\n", block)
                back = sonicwall.read(txt)
                b = next(x for x in back["vpns"] if x["name"] == name)
                self.assertEqual((b["interface"], b["peer"], b["ike"], b["psk"]), ("X1", v["peer"], v["ike"], True))
                for k in (1, 2):                                                     # SonicOS: the first it takes
                    self.assertEqual(_props(b[f"p{k}"], k), [next(x for x in _props(v[f"p{k}"], k) if x)])
                self.assertEqual(b["dh"], [re.match(r"\d+", v["dh"][0]).group()] if v["dh"] else ["14"])
                for side in ("local", "remote"):
                    self.assertEqual(set(sonicwall._vpn_nets(back, b[side])), set(sonicwall._vpn_nets(m, v[side])), side)
                self.assertEqual(b.get("pfs", ""), v.get("pfs", ""))

    def test_no_key_random_secret_disabled_and_refusals(self):
        m = _src("paloalto", "panos-synthetic-11.1.xml")
        ifmap = {"ethernet1/1": {"port": "X1", "zone": "WAN"}, "ae1": {"port": "X2", "zone": "DMZ"}}
        v, out, txt, rows = self.tunnel(m, "to-branch", ifmap)
        self.assertEqual((rows[("vpn", "to-branch")]["status"], out["vpn_keys"]), ("partial", []))
        self.assertIn("RANDOM shared secret", rows[("vpn", "to-branch")]["reason"])
        self.assertRegex(txt, r"vpn policy site-to-site to-branch\n    no enable\n")
        self.assertIn("# Error: vpn to-branch: RANDOM shared secret", txt)
        self.assertRegex(txt, r'address-object ipv4 "to-branch remote"\n    network 10\.50\.0\.0 255\.255\.255\.0\n    zone VPN\n')
        self.assertIn("    proposal ipsec encryption aes-gcm16-256\n    no proposal ipsec perfect-forward-secrecy\n", txt)
        self.assertEqual(rows[("route", "10.50.0.0/24 via - on to-branch")]["status"], "converted")   # the policy routes it
        self.assertRegex(txt, r"access-rule ipv4 from DMZ to VPN action allow")                # PAN-OS zone vpn (tunnel)
        m = _src("fortigate", "fgt72-hq-vdom.conf")
        _, out, txt, rows = self.tunnel(m, "VPN-DC", vpn_keys={"VPN-DC": "Key-1234"})
        self.assertEqual(rows[("vpn", "VPN-DC")]["status"], "unsupported")               # GCM in IKE: phase 2 only on SonicOS
        self.assertEqual((rows[("vpn", "ADVPN-WAN1")]["status"], out["vpn_keys"]), ("manual", []))
        self.assertNotIn("vpn policy", txt)

    def test_mapping_limits(self):
        m = base()
        t = {"interface": "wan1", "peer": "198.51.100.9", "ike": 1, "mode": "aggressive", "p1": ["aes256-sha256", "3des-sha1"],
             "p2": ["aes256-sha256"], "dh": ["15", "14"], "local": ["net1"], "remote": ["10.99.0.0/24", "10.98.0.0/24"],
             "psk": True, "comment": "", "pfs": "16", "life1": 50}
        m["vpns"] = [dict(t, name="agg"), dict(t, name="bad", dh=["15"]), dict(t, name="off", comment="disabled on the source")]
        out, txt = write(m, BIFMAP, vpn_keys={"agg": "has space", "off": "Key-1234"})
        rows = led(out["ledger"])
        self.assertEqual([rows[("vpn", n)]["status"] for n in ("agg", "bad", "off")], ["partial", "unsupported", "partial"])
        why = rows[("vpn", "agg")]["reason"]
        for s in ("RANDOM shared secret", "PFS group 16 is not a SonicOS group", "14 written, 15 left out",
                  "aes-256 sha-256 written, 1 other(s) left out"):
            self.assertIn(s, why)
        self.assertIn("disabled on the source: written disabled", rows[("vpn", "off")]["reason"])
        self.assertIn("typed key holds a space", msgs(out["notes"], "warn"))
        agg = txt.split("vpn policy site-to-site agg\n")[1].split("\n    exit\n")[0] + "\n    exit\n"
        for s in ("no enable", "proposal ike exchange aggressive", "proposal ike dh-group 14", "proposal ike lifetime 28800",
                  'network remote group "agg remote"', "bound-to zone WAN"):
            self.assertIn("    " + s + "\n", agg)
        self.assertRegex(txt, r"vpn policy site-to-site off\n    no enable\n")
        self.assertEqual(out["vpn_keys"], ["off"])
        self.assertEqual(sonicwall.check(txt), [])


V6R = os.path.join(FIX, "ark-synthetic-sonicos7-ipv6-routing.txt")
V6MAP = {"X0": {"port": "X0", "zone": "LAN"}, "X1": {"port": "X1", "zone": "WAN"}, "X2": {"port": "X2", "zone": "DMZ"}}
# other vendors' fixtures with IPv6, BGP and OSPF (reader module, path under fixtures/)
CROSS = [("fortigate_ir", "fortigate/extra/ark-synthetic-ipv6-bgp-ospf.conf"), ("sophos", "sophos/sfos-ipv6-synthetic.xml"),
         ("asa", "asa/asa920-synthetic-ipv6-routing.cfg"), ("huawei", "huawei/usg6000e-synthetic-ipv6-routing.cfg"),
         ("paloalto", "paloalto/extra/ark-synthetic-ipv6-bgp-ospf-set.txt"), ("fortigate_ir", "fortigate/fgt72-hq-vdom.conf")]


class TestIPv6AndDynamicRouting(unittest.TestCase):
    """IPv6, BGP and OSPF (features-api 'IPv6, dynamic routing and trust features')."""
    def test_read_fixture(self):
        data = load(V6R)
        m = sonicwall.read(data)
        I = {i["name"]: i for i in m["interfaces"]}
        self.assertEqual((I["X0"]["ip6"], I["X1"]["ip6"], I["X2"].get("ip6")), ("2001:db8:10::1/64", "2001:db8:ffff::2/64", None))
        R = {(r["dst"], r["gateway"], r["interface"], r["distance"]) for r in m["routes"]}
        self.assertTrue({("::/0", "fe80::1", "X1", 1), ("2001:db8:99::/48", "2001:db8:10::fe", "X0", 5)} <= R)
        A = {a["name"]: a for a in m["addresses"]}
        self.assertEqual([A[n]["type"] for n in ("v6 LAN", "v6 Web", "v6 Pool")], ["subnet", "host", "range"])
        self.assertEqual(next(g for g in m["addr_groups"] if g["name"] == "All Web")["members"], ["Web4", "v6 Web"])
        self.assertEqual(next(s for s in m["services"] if s["name"] == "Ping6")["icmp_type"], 128)
        self.assertEqual(len(m["rules"]), 4)
        rows = led(m["ledger"])
        self.assertEqual(rows[("nat", "nat66 out")]["status"], "manual")             # NAT66: note only
        b = m["bgp"]
        self.assertEqual((b["asn"], b["router_id"], b["redistribute"]), (65010, "203.0.113.2", ["connected"]))
        self.assertIn("redistribute static route-map STATIC-OUT (not carried", b["lost"])   # filtered: never unfiltered
        self.assertEqual(b["networks"], ["192.168.10.0/24", "172.16.20.0/24", "2001:db8:10::/48"])
        N = {n["ip"]: n for n in b["neighbors"]}
        self.assertEqual((N["203.0.113.1"]["description"], N["198.51.100.9"]["update_source"], N["198.51.100.9"]["shutdown"],
                          N["2001:db8:ffff::1"]["remote_as"]), ("ISP A uplink", "X0", True, 64500))
        o = m["ospf"]
        self.assertEqual([(a["id"], a["networks"], a.get("type")) for a in o["areas"]],
                         [("0.0.0.0", ["192.168.10.0/24"], None), ("1", ["172.16.20.0/24"], "stub")])
        self.assertEqual((o["router_id"], o["passive"], o["redistribute"]), ("192.168.10.1", ["X2"], ["static"]))
        for p in ("bgp", "ospf"):
            self.assertEqual(rows[(p, p)]["status"], "partial")
        self.assertIn("route-map ISP-IN", rows[("bgp", "bgp")]["reason"])
        self.assertIn("authentication", rows[("ospf", "ospf")]["reason"])
        self.assertIn("route-map (1)", msgs(m["notes"]))
        self.assertIn("PLACEHOLDER-NOT-A-SECRET", data.decode())
        self.assertNotIn("PLACEHOLDER", repr(m))                                    # passwords are never read
        self.assertFalse(m.get("unparsed"))

    def test_write_and_round_trip(self):
        m = sonicwall.read(load(V6R))
        out, txt = write(m, V6MAP)
        self.assertIn("interface ipv6 X1\n    ipv6-traffic\n    ip-assignment static\n        ip 2001:db8:ffff::2\n"
                      "        prefix-length 64\n        gateway fe80::1\n        exit\n    exit\n", txt)
        self.assertIn("route-policy ipv6 interface X0 metric 1 source any destination network 2001:db8:99:: /48 service any "
                      "gateway host 2001:db8:10::fe distance value 5", txt)
        self.assertIn('service-object Ping6 icmpv6 echo-request', txt)
        self.assertIn('address-group ipv6 "All Web_v6"\n    address-object ipv6 "v6 Web"', txt)      # split per family
        # 'web both' is an access-rule ipv4: it matches IPv4 only, so its mixed group gets no IPv6 rule (model "family")
        self.assertRegex(txt, r"access-rule ipv4 from WAN to DMZ .* destination address group \"All Web\"")
        self.assertNotRegex(txt, r"access-rule ipv6 from WAN to DMZ .* destination address group \"All Web_v6\"")
        self.assertIn("routing\n    mode advanced\n    bgp\n        configure terminal\n        router bgp 65010\n", txt)
        self.assertIn("         address-family ipv6 unicast\n          neighbor 2001:db8:ffff::1 activate\n"
                      "          network 2001:db8:10::/48\n         exit-address-family\n", txt)
        self.assertIn("        end\n        write\n        exit\n    exit\n", txt)
        self.assertNotIn("password", txt)
        self.assertIn("         area 1 stub\n", txt)
        rows = led(out["ledger"])
        self.assertEqual(rows[("bgp", "AS 65010")]["status"], "partial")           # IPv6 redistribution left out
        self.assertEqual([rows[("bgp", f"neighbor {n}")]["status"] for n in ("203.0.113.1", "2001:db8:ffff::1")],
                         ["converted", "converted"])
        self.assertEqual([rows[k]["status"] for k in (("ospf", "OSPF"), ("ospf", "area 0.0.0.0"), ("ospf", "area 1"))],
                         ["converted"] * 3)
        self.assertEqual(rows[("route", "::/0 via fe80::1 on X1")]["reason"], "written as the IPv6 gateway of X1")
        self.assertIn("11-dynamic-routing.txt", [f["name"] for f in out["files"]])
        self.assertIn("ZebOS shell", msgs(out["notes"], "info"))
        back = sonicwall.read(txt)
        self.assertEqual(model.validate(back), [])
        for k in ("asn", "router_id", "networks", "redistribute"):
            self.assertEqual(back["bgp"][k], m["bgp"][k], k)
        self.assertEqual(back["bgp"]["neighbors"], m["bgp"]["neighbors"])
        self.assertEqual(back["ospf"], {k: v for k, v in m["ospf"].items() if k != "lost"})
        self.assertEqual({(i["name"], i.get("ip6")) for i in back["interfaces"]}, {(i["name"], i.get("ip6")) for i in m["interfaces"]})
        key = lambda rs: {(r["dst"], r["gateway"], r["interface"]) for r in rs}
        self.assertEqual(key(back["routes"]), key(m["routes"]))
        fam = lambda mm: sorted(model.family(a) for a in mm["addresses"] if not a["name"].startswith(("::", "2001:db8:99", "10.")))
        self.assertEqual(fam(back), [4, 6, 6])                                     # Corp LAN and v6 Pool are unused: skipped
        self.assertEqual(sum(1 for r in back["rules"]), 4)                           # 'web both' is IPv4 only (access-rule ipv4)
        self.assertEqual([r.get("family") for r in back["rules"]], [r.get("family") for r in m["rules"]])

    def test_writer_edges(self):
        m = base()
        m["interfaces"][0]["ip6"] = "2001:db8:1::1/64"
        m["interfaces"].append(model.iface("lo0", kind="loopback", ip="10.255.0.1/32"))
        m["bgp"] = {"asn": 4200000001, "router_id": "", "neighbors": [
            {"ip": "10.1.0.9", "remote_as": 65001, "description": "", "update_source": "lo0", "shutdown": False,
             "ebgp_multihop": 2},
            {"ip": "peer-group-a", "remote_as": 65001},
            {"ip": "10.1.0.10", "remote_as": "x"}], "networks": ["10.1.0.0/24", "bogus"], "redistribute": ["rip", "ospf"]}
        m["ospf"] = {"router_id": "10.255.0.1", "passive": ["vlan10", "nowhere"], "redistribute": ["kernel"],
                     "areas": [{"id": "0", "networks": ["2001:db8:1::/64"], "interfaces": ["port1", "lo0"]},
                               {"id": "x.y", "networks": ["10.9.0.0/24"]}, {"id": "2", "networks": ["10.2.0.0/24"], "type": "weird"}]}
        out, txt = write(m, BIFMAP)
        self.assertIn("        bgp extended-asn-cap\n        router bgp 4200000001\n", txt)
        self.assertIn(" neighbor 10.1.0.9 ebgp-multihop 2\n", txt)
        self.assertNotIn("update-source", txt)
        self.assertNotIn("peer-group-a", txt.split("routing", 1)[1].split("# ")[0])
        rows = led(out["ledger"])
        self.assertEqual([rows[("bgp", f"neighbor {n}")]["status"] for n in ("10.1.0.9", "peer-group-a", "10.1.0.10")],
                         ["partial", "manual", "manual"])
        why = rows[("bgp", "AS 4200000001")]["reason"]
        for s in ("router ID", "network 'bogus'", "redistribute rip", "extended-asn-cap"):
            self.assertIn(s, why)
        self.assertIn(" redistribute ospf\n", txt)
        o = txt.split("router ospf\n")[1].split("        end\n")[0]
        self.assertIn(" network 10.1.0.0/24 area 0\n", o)                           # area by interface: its subnet
        self.assertIn(" network 10.2.0.0/24 area 2\n", o)
        self.assertNotIn("passive-interface", o)                                    # VLAN port and unmapped: left out
        self.assertEqual([rows[("ospf", a)]["status"] for a in ("area 0", "area 2")], ["partial", "partial"])
        self.assertIn("OSPFv3 is not written", rows[("ospf", "area 0")]["reason"])
        self.assertIn("lo0 (not mapped)", rows[("ospf", "area 0")]["reason"])
        self.assertIn("area type weird", rows[("ospf", "area 2")]["reason"])
        why = rows[("ospf", "OSPF")]["reason"]
        for s in ("area 'x.y'", "vlan10 (a VLAN sub-interface", "nowhere (not mapped)", "redistribute kernel"):
            self.assertIn(s, why)
        self.assertIn("# Warning: bgp neighbor 10.1.0.9:", txt)
        self.assertIn("# Error: bgp neighbor peer-group-a:", txt)
        self.assertIn("interface ipv6 X0\n", txt)
        m["bgp"]["asn"] = "nope"
        out, txt = write(m, BIFMAP)
        self.assertEqual(led(out["ledger"])[("bgp", "AS nope")]["status"], "manual")
        self.assertNotIn("router bgp", txt)
        self.assertEqual(sonicwall.check(txt), [])

    def test_ipv6_routes_objects_and_nat66(self):
        m = base()
        m["interfaces"][2]["ip6"] = "2001:db8:ff::2/64"
        m["addresses"] += [model.addr("v6host", "host", "2001:db8:ff::10"), model.addr("v6glob", "subnet", "2a00:1450::/32")]
        m["routes"] += [model.route("::/0", "2001:db8:ff::1", "", 1), model.route("2001:db8:77::/48", "2001:db8:ff::99", "", 3),
                        model.route("2001:db8:78::/48", "10.2.0.1", "port2", 3)]
        m["rules"] = [model.rule("1", src_if=["port1"], dst_if=["wan1"], src=["net1", "v6glob"], dst=["v6host"], action="accept")]
        m["nat"] = [model.nat("n66", "snat", orig_src="v6glob", out_if="wan1", trans_src="interface")]
        out, txt = write(m, BIFMAP)
        rows = led(out["ledger"])
        self.assertIn("gateway 2001:db8:ff::1\n", txt.split("interface ipv6 X1\n")[1])   # no interface: found by prefix
        self.assertIn("route-policy ipv6 interface X1 metric 1 source any destination network 2001:db8:77:: /48", txt)
        self.assertEqual(rows[("route", "2001:db8:78::/48 via 10.2.0.1 on port2")]["status"], "unsupported")
        self.assertEqual(rows[("nat", "n66")]["status"], "manual")
        self.assertRegex(txt, r'address-object ipv6 v6host\n    host 2001:db8:ff::10\n    zone WAN\n')   # zone of X1's prefix
        self.assertIn("address-object ipv6 v6glob\n    network 2a00:1450:: /32\n    zone WAN\n", txt)
        self.assertRegex(txt, r"access-rule ipv6 from LAN to WAN .*source address name v6glob .*destination address name v6host")
        self.assertNotIn("access-rule ipv4", txt)                                   # IPv4 source, IPv6 destination only

    def test_cross_vendor_fixtures(self):
        import importlib
        for mod, rel in CROSS:
            with self.subTest(f=rel):
                try:
                    reader = importlib.import_module(mod)
                except Exception:                        # another agent may be changing that module
                    self.skipTest(f"{mod} not importable")
                data = load(os.path.join(HERE, "fixtures", rel))
                m = reader.read(data.decode("utf-8", "replace") if mod in ("fortigate_ir", "asa") else data)
                ifm = ifmap_for(m)
                out = sonicwall.write(m, {"ifmap": ifm})
                self.assertFalse([n for n in out["notes"] if n["area"] in ("check", "output")], msgs(out["notes"]))
                back = sonicwall.read(out["files"][0]["content"])
                self.assertEqual(model.validate(back), [])
                rows = led(out["ledger"])
                if m.get("bgp"):
                    nb = {n["ip"] for n in m["bgp"]["neighbors"] if rows.get(("bgp", f"neighbor {n['ip']}"), {}).get("status")
                          in ("converted", "partial")}
                    self.assertEqual((back["bgp"]["asn"], {n["ip"] for n in back["bgp"]["neighbors"]}),
                                     (int(m["bgp"]["asn"]), nb))
                    self.assertEqual(back["bgp"]["networks"], m["bgp"]["networks"])
                if m.get("ospf"):
                    self.assertEqual(back["ospf"]["router_id"], m["ospf"]["router_id"])
                    src = {(a["id"], n) for a in m["ospf"]["areas"] for n in a["networks"] if model.family(n) == 4}
                    self.assertTrue(src <= {(a["id"], n) for a in back["ospf"]["areas"] for n in a["networks"]})
                port = {k: v["port"] for k, v in ifm.items()}
                six = {(port[i["name"]], i["ip6"]) for i in m["interfaces"] if i.get("ip6") and i["name"] in port
                       and i["kind"] != "tunnel"}
                self.assertLessEqual(six, {(i["name"], i.get("ip6")) for i in back["interfaces"]}, rel)
                self.assertEqual(bool(six), "v6" in rel)                    # the IPv6 fixtures really test IPv6
                v6 = {r["dst"] for r in m["routes"] if model.family(r["dst"]) == 6 and
                      rows.get(("route", model.key_of("route", r)), {}).get("status") == "converted"}
                self.assertTrue(v6 and v6 <= {r["dst"] for r in back["routes"]} or not six, rel)


if __name__ == "__main__":
    unittest.main(verbosity=1)
