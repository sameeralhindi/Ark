"""Tests for fortigate_ir.py (FortiGate <-> vendor-neutral model): python test_fortigate_ir.py
Fixtures always run; the real backups in samples/ are used too when present (never committed)."""
import glob, json, os, re, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fgt, model, fortigate_ir as F

HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))

FIX = os.path.join(HERE, "fixtures", "fortigate")
SAMPLES = glob.glob(os.path.join(HERE, "samples", "*.conf"))


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return F.read(f.read(), name)


def ident(m, skip=("tunnel",)):
    return {i["name"]: {"port": i["name"]} for i in m["interfaces"] if i["kind"] not in skip}


def msgs(notes, level=None):
    return [n["msg"] for n in notes if level is None or n["level"] == level]


def closed_world(tc, text, ports):
    """Every name the script uses is defined in the script, is a FortiOS built-in, or is a mapped port (13 s6.1)."""
    root = fgt.parse(text)
    d = {}
    for c in root.children:
        if c.kind == "config":
            d.setdefault(c.name, []).extend(c.edits())
    names = lambda t: {e.name for e in d.get(t, [])}
    addrs = names("firewall address") | names("firewall addrgrp") | names("firewall vip") | names("firewall vipgrp") | {"all"}
    svcs = names("firewall service custom") | names("firewall service group") | set(F.PRE)
    ifs = set(ports) | names("system interface") | names("system zone") | names("vpn ipsec phase1-interface") | {"any"}
    zones = names("system zone")
    tc.assertNotIn("uuid", text)
    tc.assertNotIn(" ENC ", text)
    tc.assertNotIn("PRIVATE KEY", text)
    for t in ("firewall address", "firewall addrgrp", "firewall vip", "firewall service custom", "firewall service group"):
        for n in names(t):
            tc.assertLessEqual(len(n), 79, n)
            tc.assertFalse(re.search(r"[\"'<>()#?]", n), n)
    tc.assertFalse(names("firewall address") & names("firewall vip"), "address and VIP share one namespace")
    for e in d.get("firewall policy", []):
        g = lambda k: e.get(k) or []
        tc.assertLessEqual(len(e.get1("name")), 35)
        tc.assertTrue(set(g("srcintf")) <= ifs, g("srcintf"))
        tc.assertTrue(set(g("dstintf")) <= ifs, g("dstintf"))
        tc.assertTrue(set(g("srcaddr")) <= addrs, g("srcaddr"))
        tc.assertTrue(set(g("dstaddr")) <= addrs, g("dstaddr"))
        tc.assertTrue(set(g("service")) <= svcs, g("service"))
        tc.assertTrue(set(g("poolname")) <= names("firewall ippool"), g("poolname"))
        tc.assertIn(e.get1("schedule"), {"always"} | names("firewall schedule recurring"))   # ASA time-range: recurring
    for e in d.get("firewall addrgrp", []):
        tc.assertTrue(set(e.get("member")) <= names("firewall address") | names("firewall addrgrp"), e.get("member"))
    for e in d.get("firewall service group", []):
        tc.assertTrue(set(e.get("member")) <= svcs, e.get("member"))
    for e in d.get("firewall vipgrp", []):
        tc.assertTrue(set(e.get("member")) <= names("firewall vip"))
    for e in d.get("system zone", []):
        tc.assertTrue(set(e.get("interface")) <= ifs - zones)
    for e in d.get("router static", []) + d.get("router static6", []):
        tc.assertIn(e.get1("device"), ifs - zones)
    a6 = names("firewall address6") | names("firewall addrgrp6") | {"all"}       # FortiGate's own IPv6 namespace
    for e in d.get("firewall policy", []):
        tc.assertTrue(set((e.get("srcaddr6") or []) + (e.get("dstaddr6") or [])) <= a6, e.get("srcaddr6"))
        tc.assertTrue(e.get("srcaddr") or e.get("srcaddr6"), e.name)              # a policy needs one family
    for e in d.get("firewall addrgrp6", []):
        tc.assertTrue(set(e.get("member")) <= names("firewall address6") | names("firewall addrgrp6"), e.get("member"))
    for e in d.get("firewall address6", []):
        tc.assertLessEqual(len(e.name), 79, e.name)
    for c in root.children:                      # routing settings blocks: interfaces must be written/mapped ports
        if c.kind == "config" and c.name in ("router bgp", "router ospf"):
            for n in c.walk():
                if n.kind == "line" and n.key in ("update-source", "passive-interface"):
                    tc.assertTrue({v for v, _ in n.vals} <= ifs - zones, n.vals)
            tc.assertNotIn("password", fgt.write(c))
    for e in d.get("vpn ipsec phase2-interface", []):
        tc.assertIn(e.get1("phase1name"), names("vpn ipsec phase1-interface"))
    return d


def renumber(text):
    """'edit 0' (next free id) -> 1, 2, 3... so the script can be read back as a backup."""
    n = iter(range(1, 100000))
    return re.sub(r"^(\s*)edit 0$", lambda m: f"{m.group(1)}edit {next(n)}", text, flags=re.M)


# ---- reading ----------------------------------------------------------------------------------------------
class ReadFixtures(unittest.TestCase):
    def test_every_fixture_reads_clean(self):
        for f in fixture_files("fortigate", "*.conf"):
            with open(f, encoding="utf-8") as fh:
                t = fh.read()
            self.assertTrue(F.detect(t), f)
            m = F.read(t, f)
            self.assertEqual(model.validate(m), [], f)
            self.assertFalse([n for n in m["notes"] if "could not be read" in n["msg"]], f)
            json.dumps(m)                                # plain JSON for the browser

    def test_batfish_address(self):
        m = load("fgt-batfish-address.conf")
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual(a["ipmask"]["value"], "1.1.1.0/24")
        self.assertEqual(a["ipmask"]["comment"], "Hello world")
        self.assertEqual(a["iprange"], model.addr("iprange", "range", "1.1.1.0-1.1.1.255"))
        self.assertEqual((a["fqdn"]["type"], a["geography"]["value"]), ("fqdn", "AQ"))
        self.assertEqual(a["interface-subnet"]["value"], "1.1.1.0/24")
        self.assertEqual(len([n for n in a if len(n) == 79]), 1)
        for gone in ("wildcard", "mac", "dynamic", "undefined-refs", "iprange-default", "wildcard-default"):
            self.assertNotIn(gone, a)
            self.assertTrue(any(gone in x for x in msgs(m["notes"])), gone)
        self.assertNotIn("ipmask-default", a)            # 0.0.0.0/0 -> the model's 'any'
        self.assertEqual(m["zones"], [{"name": "zoneA", "interfaces": ["port2"]}])

    def test_batfish_policy_set_append_and_defaults(self):
        m = load("fgt-batfish-firewall-policy.conf")
        r = {x["id"]: x for x in m["rules"]}
        self.assertEqual([x["id"] for x in m["rules"]], ["0", "4294967294", "1", "2", "3"])
        self.assertFalse(r["0"]["enabled"])
        self.assertEqual(r["4294967294"]["action"], "deny")    # no action = deny
        self.assertEqual(r["1"]["src_if"], ["port1", "port2"])
        self.assertEqual(r["1"]["services"], ["custom_tcp_11", "custom_tcp_12_from_11"])
        self.assertEqual(r["3"]["src_if"], ["zone1", "port2", "zone3", "zone2"])
        self.assertEqual(r["3"]["dst_if"], ["zone1", "zone3"])      # later 'set' replaces, 'append' adds
        self.assertEqual((r["2"]["src"], r["2"]["services"], r["2"]["src_if"]), (["any"], ["any"], ["any"]))
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual((s["custom_tcp_12_from_11"]["dst"], s["custom_tcp_12_from_11"]["src"]), ([[12, 12]], [[11, 11]]))

    def test_small_services_vip_nat_users_schedule(self):
        m = load("fgt72-small.conf")
        g = {x["name"]: x for x in m["svc_groups"]}
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual(g["ENIP"]["members"], ["ENIP-tcp", "ENIP-udp"])      # tcp and udp ports differ -> split
        self.assertEqual(s["ENIP-tcp"]["dst"], [[44818, 44818], [2222, 2222]])
        self.assertEqual((s["ICMP-ECHO"]["proto"], s["ICMP-ECHO"]["icmp_type"]), ("icmp", 8))
        self.assertEqual(s["RDP"]["dst"], [[3389, 3389]])                      # built-in missing from the file
        n = m["nat"][0]
        self.assertEqual((n["kind"], n["orig_dst"], n["trans_dst"], n["orig_port"], n["in_if"]),
                         ("dnat", "hist-vip", "10.30.5.10", "443", "port1"))
        r = {x["id"]: x for x in m["rules"]}
        self.assertEqual(r["7"]["dst"], ["hist-vip"])
        self.assertTrue(r["4"]["nat"])
        self.assertEqual(r["5"]["users"], ["Engineers"])
        self.assertEqual(r["6"]["schedule"], "business-hours")
        self.assertEqual(r["9"]["action"], "deny")
        self.assertEqual((r["20"]["src"], r["20"]["dst"], r["20"]["services"]), (["all_v6"], ["plc6"], ["MODBUS"]))  # policy6
        self.assertEqual({a["name"]: a["value"] for a in m["addresses"]}["plc6"], "2001:db8:30::/64")
        self.assertTrue(any("business-hours" in x for x in msgs(m["notes"], "warn")))
        self.assertEqual({i["name"]: i["zone"] for i in m["interfaces"]}, {"port1": "", "port2": "internal-zone", "port3": "internal-zone"})

    def test_multivdom_vlan_lag_pool_vpn_routes(self):
        m = load("fgt72-hq-vdom.conf")
        self.assertTrue(any("only VDOM 'OFFICE'" in x for x in msgs(m["notes"], "warn")))
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertNotIn("mgmt", i)                      # root VDOM
        self.assertEqual((i["VL10-DATA"]["kind"], i["VL10-DATA"]["vlan"], i["VL10-DATA"]["parent"]), ("vlan", 10, "LAG-CORE"))
        self.assertEqual((i["LAG-CORE"]["kind"], i["LAG-CORE"]["members"]), ("aggregate", ["x1", "x2"]))
        self.assertEqual((i["ADVPN-WAN1"]["kind"], i["ADVPN-WAN1"]["zone"]), ("tunnel", "OVERLAY"))
        self.assertEqual(i["wan1"]["access"], ["ping"])
        self.assertEqual(m["zones"][0]["intrazone"], "allow")
        r = {x["id"]: x for x in m["rules"]}
        pool = next(a for a in m["addresses"] if a.get("pool"))
        self.assertEqual((pool["name"], pool["value"], pool["pool"]), ("POOL-GUEST", "203.0.113.4", "overload"))
        self.assertEqual((r["2"]["nat"], r["2"]["pool"]), (True, "POOL-GUEST"))
        self.assertEqual(r["1"]["profiles"], {"ssl": "certificate-inspection", "av": "default", "web": "default", "app": "default"})
        self.assertEqual(r["11"]["action"], "deny")
        v = {x["name"]: x for x in m["vpns"]}
        self.assertEqual((v["VPN-DC"]["peer"], v["VPN-DC"]["ike"], v["VPN-DC"]["local"], v["VPN-DC"]["remote"]),
                         ("203.0.113.130", 2, ["10.10.0.0/16"], ["10.40.0.0/16"]))
        self.assertEqual(v["ADVPN-WAN1"]["peer"], "dynamic")
        self.assertEqual([(x["dst"], x["interface"], x["distance"]) for x in m["routes"]],
                         [("0.0.0.0/0", "wan1", 10), ("0.0.0.0/0", "wan2", 20), ("172.16.10.0/24", "vlod0", 10),
                          ("10.40.0.0/16", "VPN-DC", 10)])
        self.assertNotIn("PLACEHOLDER", json.dumps(m))   # PSKs are never read

    def test_vigil_static_vip_and_left_out(self):
        m = load("fgt74-vigil-demo.conf")
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual((n["web-vip"]["kind"], n["sftp-vip"]["kind"]), ("dnat", "dnat"))   # no nat-source-vip: one-way
        self.assertTrue(any("local-in" in x for x in msgs(m["notes"])))
        self.assertEqual(m["hostname"], "FGT-DEMO")


class ReadFocused(unittest.TestCase):
    HEAD = "#config-version=FG100F-7.2.10-FW-build1706-240808:opmode=0:vdom=0:user=admin\n"

    def conf(self, body):
        return F.read(self.HEAD + body)

    IFS = ('config system interface\n    edit "port1"\n        set ip 10.0.0.1 255.255.255.0\n    next\n'
           '    edit "port2"\n        set ip 192.0.2.1 255.255.255.0\n        set role wan\n    next\nend\n')

    def test_bad_reference_disables_or_drops_rule(self):
        m = self.conf(self.IFS + '''config firewall address
    edit "wc"
        set type wildcard
        set wildcard 10.0.0.1 255.0.0.255
    next
    edit "h1"
        set subnet 10.0.0.5 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "wc" "h1"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 2
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "wc"
        set dstaddr "all"
        set service "ALL"
    next
end
''')
        self.assertEqual(len(m["rules"]), 2)                # F5: written disabled, never dropped
        r, r2 = m["rules"]
        self.assertEqual((r["enabled"], r["src"]), (False, ["h1"]))
        self.assertIn("wc (wildcard masks have no equivalent)", r["disabled_why"])
        self.assertEqual((r2["enabled"], r2["src"]), (False, [model.ANY]))     # nothing left: any, disabled, with the reason
        self.assertIn("written as any", r2["disabled_why"])
        self.assertTrue(any("Policy 2" in x and "deny rule" in x for x in msgs(m["notes"], "error")))
        self.assertEqual(model.validate(m), [])

    def test_service_forms(self):
        m = self.conf('''config firewall service custom
    edit "S1"
        set tcp-portrange 80 443:1024-65535
    next
    edit "S2"
        set tcp-portrange 53
        set udp-portrange 53
    next
    edit "GRE2"
        set protocol IP
        set protocol-number 47
    next
    edit "TS"
        set protocol ICMP
        set icmptype 3
        set icmpcode 4
    next
    edit "BOUND"
        set tcp-portrange 22
        set iprange 10.0.0.1
    next
    edit "PROXY"
        set protocol HTTP
    next
end
config firewall service group
    edit "G"
        set member "S2" "BOUND"
    next
end
''')
        s = {x["name"]: x for x in m["services"]}
        g = {x["name"]: x for x in m["svc_groups"]}
        self.assertEqual(g["S1"]["members"], ["S1-tcp1", "S1-tcp2"])      # different source ports -> two entries
        self.assertEqual(s["S1-tcp2"]["src"], [[1024, 65535]])
        self.assertEqual((s["S2"]["proto"], s["S2"]["dst"]), ("tcp-udp", [[53, 53]]))
        self.assertEqual((s["GRE2"]["proto"], s["GRE2"]["ipproto"]), ("ip", 47))
        self.assertEqual((s["TS"]["icmp_type"], s["TS"]["icmp_code"]), (3, 4))
        self.assertNotIn("BOUND", s)
        self.assertNotIn("PROXY", s)
        self.assertEqual(g["G"]["members"], ["S2"])
        self.assertTrue(any("Service group G" in x for x in msgs(m["notes"], "warn")))

    def test_sdwan_zone_and_routes(self):
        m = self.conf(self.IFS + '''config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "port2"
            set gateway 192.0.2.254
        next
    end
end
config router static
    edit 1
        set sdwan-zone "virtual-wan-link"
    next
    edit 2
        set dst 10.9.0.0 255.255.0.0
        set blackhole enable
    next
    edit 3
        set dst 10.8.0.0/16
        set gateway 10.0.0.254
        set device "port1"
        set status disable
    next
end
''')
        self.assertEqual(m["zones"], [{"name": "virtual-wan-link", "interfaces": ["port2"], "sdwan": True}])
        self.assertEqual([(r["dst"], r["gateway"], r["interface"], r["enabled"]) for r in m["routes"]],
                         [("0.0.0.0/0", "192.0.2.254", "port2", True), ("10.8.0.0/16", "10.0.0.254", "port1", False)])
        self.assertTrue(any("blackhole" in x for x in msgs(m["notes"], "warn")))

    def test_central_snat(self):
        m = self.conf(self.IFS + '''config system settings
    set central-nat enable
end
config firewall address
    edit "LAN"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall central-snat-map
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set orig-addr "LAN"
        set dst-addr "all"
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set nat enable
    next
end
''')
        n = m["nat"][0]
        self.assertEqual((n["kind"], n["orig_src"], n["out_if"], n["trans_src"]), ("snat", "LAN", "port2", "interface"))
        self.assertFalse(m["rules"][0]["nat"])           # central NAT mode ignores the policy flag

    def test_odd_input_never_raises(self):
        for data in (b"\x00\x01\x02binary", "", "garbage {{{ \n end end next", b"\xff\xfe config system interface",
                     "config firewall policy\n    edit 1\n        set srcintf\n    next\nend\n"):
            m = F.read(data)
            self.assertIsInstance(m, dict)
            self.assertEqual(model.validate(m), [])

    def test_detect(self):
        self.assertTrue(F.detect(self.HEAD))
        for f in fixture_files("asa") + fixture_files("sophos"):
            with open(f, encoding="utf-8", errors="replace") as fh:
                self.assertFalse(F.detect(fh.read()), f)


# ---- writing ----------------------------------------------------------------------------------------------
def mk(**kw):
    m = model.empty(kw.pop("vendor", "sophos"))
    m.update(kw)
    return m


class WriteFixtures(unittest.TestCase):
    def test_closed_world_every_fixture(self):
        for f in fixture_files("fortigate", "*.conf"):
            m = load(os.path.relpath(f, FIX))
            ifmap = ident(m, skip=())
            out = F.write(m, {"ifmap": ifmap})
            self.assertEqual(out["files"][0]["kind"], "script")
            closed_world(self, out["files"][0]["content"], [v["port"] for v in ifmap.values()])

    def test_vigil_round_trip(self):
        m = load("fgt74-vigil-demo.conf")
        out = F.write(m, {"ifmap": ident(m), "keep_names": True})
        text = out["files"][0]["content"]
        self.assertIn('set dstaddr "web-vip"', text)
        self.assertNotIn('edit "HTTP"', text)            # same as the target's built-in: reused, not redefined
        self.assertIn('edit "SUBMISSION"', text)
        back = F.read(renumber(text))
        key = lambda r: (r["name"], r["action"], r["enabled"], r["src_if"], r["dst_if"], r["src"], r["dst"], r["services"], r["nat"], r["log"])
        self.assertEqual([key(r) for r in back["rules"]], [key(r) for r in m["rules"]])
        self.assertEqual({(n["name"], n["kind"], n["trans_dst"], n["orig_port"]) for n in back["nat"]},
                         {(n["name"], n["kind"], n["trans_dst"], n["orig_port"]) for n in m["nat"]})

    def test_hq_round_trip_pool_vlan(self):
        m = load("fgt72-hq-vdom.conf")
        ifmap = ident(m)
        out = F.write(m, {"ifmap": ifmap, "keep_names": True})
        text = out["files"][0]["content"]
        self.assertIn('edit "VL10-DATA"\n        set vdom "root"\n        set interface "LAG-CORE"\n        set vlanid 10', text)
        self.assertIn('set type aggregate\n        set member "x1" "x2"', text)
        self.assertLess(text.index('edit "LAG-CORE"'), text.index('edit "VL10-DATA"'))     # parent before its VLANs
        self.assertIn('set poolname "POOL-GUEST"', text)
        self.assertIn('edit "VPN-DC"', text)             # simple tunnel: written with a random key
        self.assertNotIn("PLACEHOLDER", text)
        self.assertTrue(any("RANDOM pre-shared key" in x for x in msgs(out["notes"])))
        self.assertTrue(any("ADVPN-WAN1" in x and "not written" in x for x in msgs(out["notes"])))
        back = F.read(renumber(text))
        self.assertEqual([(r["name"], r["pool"]) for r in back["rules"] if r["nat"]],
                         [("LAN-verso-Internet", ""), ("Ospiti-verso-Internet", "POOL-GUEST"), ("Test-temporaneo", "")])

    def test_unmapped_interfaces(self):
        m = load("fgt72-hq-vdom.conf")
        out = F.write(m, {"ifmap": {"wan1": {"port": "port1"}, "VL50-GUEST": {"port": "VL50-GUEST"}}})
        text = out["files"][0]["content"]
        self.assertNotIn('edit "VL50-GUEST"', text)      # VLAN whose parent is not mapped (only its '# Error:' line)
        self.assertTrue(any("VLAN VL50-GUEST not written" in x for x in msgs(out["notes"], "error")))
        self.assertTrue(any("Blocca-ospiti-verso-sede" in x and "deny rule" in x for x in msgs(out["notes"], "error")))
        self.assertEqual(text.count("config firewall policy"), 0)


class WriteFocused(unittest.TestCase):
    def sophos_like(self):
        return mk(
            interfaces=[model.iface("Port1", ip="10.0.0.1/24", zone="LAN", access=["Ping", "HTTPS", "UserPortal"]),
                        model.iface("Port2", ip="198.51.100.2/24", zone="WAN", role="wan"),
                        model.iface("Port3", ip="172.16.0.1/24", zone="DMZ")],
            zones=[{"name": "LAN", "interfaces": ["Port1"]}, {"name": "WAN", "interfaces": ["Port2"]},
                   {"name": "DMZ", "interfaces": ["Port3"]}],
            addresses=[model.addr("LAN-NET", "subnet", "10.0.0.0/24"), model.addr("BIG", "subnet", "10.0.0.0/16"),
                       model.addr("Web-Public", "host", "198.51.100.10"), model.addr("Web-Real", "host", "172.16.0.10"),
                       model.addr("VPN-NET", "subnet", "10.50.0.0/16"), model.addr("Web", "host", "172.16.0.99"),
                       model.addr("Bad<Name>(x)?", "host", "10.0.0.7"), model.addr("N" * 90, "fqdn", "example.com")],
            services=[model.svc("HTTP", "tcp", [[80, 80]]), model.svc("NTP", "udp", [[123, 123]]),
                      model.svc("HTTPS", "tcp", [[443, 443]]), model.svc("H323-t", "tcp", [[1720, 1720], [1503, 1503]]),
                      model.svc("H323-u", "udp", [[1719, 1719]]), model.svc("SRC", "tcp-udp", [[5000, 5001]], [[1024, 65535]]),
                      model.svc("PROTO50", "ip", ipproto=50), model.svc("UNREACH", "icmp", icmp_type=3, icmp_code=1)],
            svc_groups=[{"name": "H323", "members": ["H323-t", "H323-u"], "comment": ""}],
            rules=[model.rule(1, name="lan-out", src_if=["LAN"], dst_if=["WAN"], src=["LAN-NET"], services=["HTTP", "NTP", "H323"], action="accept"),
                   model.rule(2, name="big-out", src_if=["LAN"], dst_if=["WAN"], src=["BIG"], services=["SRC"], action="accept"),
                   model.rule(3, name="web-in", src_if=["WAN"], dst_if=["DMZ"], dst=["Web-Public"], services=["HTTPS"], action="accept", log=True),
                   model.rule(4, name="to-vpn", src_if=["LAN"], dst_if=["WAN"], src=["LAN-NET"], dst=["VPN-NET"], action="accept"),
                   model.rule(5, name="x" * 50, src_if=["LAN"], dst_if=["DMZ"], src=["Bad<Name>(x)?", "N" * 90], dst=["Web"],
                              services=["PROTO50", "UNREACH"], action="reject"),
                   model.rule(6, name="sched", src_if=["LAN"], dst_if=["DMZ"], action="accept", schedule="WorkHours"),
                   model.rule(7, name="users", src_if=["LAN"], dst_if=["DMZ"], action="accept", users=["Staff"])],
            nat=[model.nat("Web", "dnat", in_if="Port2", orig_dst="Web-Public", trans_dst="Web-Real", proto="tcp",
                           orig_port="443", trans_port="8443"),
                 model.nat("no-nat-vpn", "identity", orig_src="LAN-NET", orig_dst="VPN-NET"),
                 model.nat("pat", "snat", out_if="WAN", orig_src="LAN-NET", trans_src="interface"),
                 model.nat("pat-big", "snat", out_if="Port2", orig_src="10.0.0.0/8", trans_src="198.51.100.20-198.51.100.21")])

    IFMAP = {"Port1": {"port": "port1"}, "Port2": {"port": "wan1"}, "Port3": {"port": "dmz"}}

    def write(self, m, ifmap=None):
        out = F.write(m, {"ifmap": ifmap or self.IFMAP, "keep_names": True})
        d = closed_world(self, out["files"][0]["content"], [v["port"] for v in (ifmap or self.IFMAP).values()])
        return out, d, {e.get1("name"): e for e in d.get("firewall policy", [])}

    def test_zones_vip_snat_names(self):
        m = self.sophos_like()
        self.assertEqual(model.validate(m), [])
        out, d, pol = self.write(m)
        text = out["files"][0]["content"]
        self.assertEqual({e.name: e.get("interface") for e in d["system zone"]}, {"LAN": ["port1"], "WAN": ["wan1"], "DMZ_2": ["dmz"]})
        self.assertTrue(any("Zone DMZ is written as DMZ_2" in x for x in msgs(out["notes"])))   # zone vs port name
        # NAT: covered rule gets interface NAT, exemption wins over PAT, wider source only partly covered by the first NAT
        self.assertEqual(pol["lan-out"].get1("nat"), "enable")
        self.assertEqual(pol["to-vpn"].get1("nat"), "")
        self.assertEqual(pol["big-out"].get1("nat"), "")
        self.assertTrue(any("big-out" in x and "only part" in x for x in msgs(out["notes"])))
        # DNAT: the rule's public destination becomes the VIP; the address named like the NAT is renamed
        vip = d["firewall vip"][0]
        self.assertEqual((vip.name, vip.get1("extip"), vip.get1("mappedip"), vip.get1("extintf"), vip.get1("extport"), vip.get1("mappedport")),
                         ("Web", "198.51.100.10", "172.16.0.10", "wan1", "443", "8443"))
        self.assertEqual(pol["web-in"].get("dstaddr"), ["Web"])
        self.assertTrue(any("web-in" in x and "forwards tcp port 443 to 8443" in x for x in msgs(out["notes"], "warn")))
        self.assertEqual(pol["web-in"].get1("logtraffic"), "all")
        self.assertIn("Web_2", {e.name for e in d["firewall address"]})
        self.assertNotIn("Web-Public", {e.name for e in d["firewall address"]})
        # names: policy 35, address 79, forbidden characters replaced
        p5 = next(e for n, e in pol.items() if n.startswith("xxx"))
        self.assertEqual(len(p5.get1("name")), 35)
        self.assertIn("Bad_Name__x__", p5.get("srcaddr"))
        self.assertIn("N" * 79, p5.get("srcaddr"))
        self.assertEqual((p5.get1("action"), p5.get1("send-deny-packet")), ("deny", "enable"))
        # services: built-in reused when identical, renamed when not
        svc = {e.name: e for e in d["firewall service custom"]}
        self.assertNotIn("HTTP", svc)
        self.assertNotIn("HTTPS", svc)
        self.assertEqual(pol["lan-out"].get("service"), ["HTTP", "NTP_2", "H323"])
        self.assertEqual(svc["NTP_2"].get("udp-portrange"), ["123"])
        self.assertEqual((svc["SRC"].get("tcp-portrange"), svc["SRC"].get("udp-portrange")), (["5000-5001:1024-65535"], ["5000-5001:1024-65535"]))
        self.assertEqual((svc["PROTO50"].get1("protocol"), svc["PROTO50"].get1("protocol-number")), ("IP", "50"))
        self.assertEqual((svc["UNREACH"].get1("icmptype"), svc["UNREACH"].get1("icmpcode")), ("3", "1"))
        # rules that cannot be expressed are disabled with a note
        self.assertEqual(pol["sched"].get1("status"), "disable")
        self.assertEqual(pol["users"].get1("status"), "disable")
        self.assertTrue(any("WorkHours" in x for x in msgs(out["notes"])))
        self.assertTrue(any("source NAT pat-big" in x.lower() or "Source NAT pat-big" in x for x in msgs(out["notes"])))
        # interface: Sophos access names mapped, unknown reported; IP written with mask
        self.assertIn('edit "port1"\n        set mode static\n        set ip 10.0.0.1 255.255.255.0\n        set allowaccess ping https', text)
        self.assertTrue(any("UserPortal" in x for x in msgs(out["notes"])))
        self.assertEqual(out["stats"]["rules"], 7)

    def test_snat_pool_and_unmapped(self):
        m = self.sophos_like()
        m["nat"] = [model.nat("pool", "snat", out_if="WAN", orig_src="BIG", trans_src="198.51.100.20-198.51.100.21")]
        out, d, pol = self.write(m)
        self.assertEqual((pol["lan-out"].get1("ippool"), pol["lan-out"].get("poolname")), ("enable", ["pool-198.51.100.20-198.51.100.21"]))
        self.assertEqual(d["firewall ippool"][0].get1("startip"), "198.51.100.20")
        out, d, pol = self.write(m, {"Port1": {"port": "port1"}})      # WAN and DMZ not mapped
        self.assertEqual(pol, {})
        self.assertTrue(any("lan-out" in x and "not mapped" in x for x in msgs(out["notes"], "warn")))
        self.assertTrue(any("x" * 20 in x and "deny rule" in x for x in msgs(out["notes"], "error")))

    def test_failed_nat_drops_rules_to_public_address(self):
        m = self.sophos_like()
        m["nat"][0]["trans_dst"] = "some.fqdn.example"
        out, d, pol = self.write(m)
        self.assertNotIn("web-in", pol)
        self.assertTrue(any("NAT Web not written" in x for x in msgs(out["notes"])))

    def test_vlan_and_vpn(self):
        m = mk(vendor="asa",
               interfaces=[model.iface("Gi0/0", ip="203.0.113.2/24", role="wan"), model.iface("Gi0/1"),
                           model.iface("Gi0/1.10", kind="vlan", vlan=10, parent="Gi0/1", ip="10.10.0.1/24"),
                           model.iface("Gi0/1.20", kind="vlan", vlan=20, parent="Gi0/1", ip="10.20.0.1/24", mode="static")],
               routes=[model.route("0.0.0.0/0", "203.0.113.1", "Gi0/0", 1), model.route("10.99.0.0/16", "10.10.0.254", "")],
               vpns=[{"name": "to-branch", "interface": "Gi0/0", "peer": "198.51.100.7", "ike": 2, "p1": ["aes256-sha256"],
                      "p2": ["aes256-sha256"], "dh": ["14"], "local": ["10.10.0.0/24"], "remote": ["10.60.0.0/24", "10.61.0.0/24"],
                      "psk": True, "comment": ""},
                     {"name": "asa-style", "interface": "Gi0/0", "peer": "198.51.100.8", "ike": 1, "p1": ["aes-256"],
                      "p2": ["esp-aes-256"], "dh": ["2"], "local": [], "remote": [], "psk": True, "comment": ""}])
        ifmap = {"Gi0/0": {"port": "wan1"}, "Gi0/1": {"port": "port2"}, "Gi0/1.10": {"port": "vlan10"},
                 "Gi0/1.20": {"port": "a-very-long-vlan-name"}}
        out = F.write(m, {"ifmap": ifmap})
        text = out["files"][0]["content"]
        d = closed_world(self, text, ["wan1", "port2", "vlan10"])
        self.assertIn('edit "vlan10"\n        set vdom "root"\n        set interface "port2"\n        set vlanid 10', text)
        self.assertNotIn('edit "a-very-long', text)
        self.assertEqual(len(d["vpn ipsec phase2-interface"]), 2)
        self.assertEqual(d["vpn ipsec phase1-interface"][0].name, "to-branch")
        psk = d["vpn ipsec phase1-interface"][0].get1("psksecret")
        again = fgt.parse(F.write(m, {"ifmap": ifmap})["files"][0]["content"])
        self.assertNotEqual(psk, next(c for c in again.children if c.name == "vpn ipsec phase1-interface").edits()[0].get1("psksecret"))
        routes = [(e.get1("dst"), e.get("dst"), e.get1("device")) for e in d["router static"]]
        self.assertIn(("10.60.0.0", ["10.60.0.0", "255.255.255.0"], "to-branch"), routes)
        self.assertIn(("10.99.0.0", ["10.99.0.0", "255.255.0.0"], "vlan10"), routes)      # interface found from the gateway
        self.assertTrue(any("asa-style" in x and "FortiGate form" in x for x in msgs(out["notes"])))
        self.assertTrue(any("Gi0/1.20" in x and "15 characters" in x for x in msgs(out["notes"], "error")))

    def test_dhcp_route_and_group_cycle(self):
        m = mk(interfaces=[model.iface("Port1", mode="dhcp"), model.iface("Port2", ip="10.0.0.1/24")],
               routes=[model.route("0.0.0.0/0", "", "Port1")],
               addresses=[model.addr("A", "host", "10.0.0.5"), model.addr("G", "geo", "XYZ")],
               addr_groups=[{"name": "G1", "members": ["A", "G2", "G"], "comment": ""}, {"name": "G2", "members": ["G1"], "comment": ""}],
               rules=[model.rule(1, src_if=["Port2"], dst_if=["Port1"], src=["G1"], action="accept")])
        out = F.write(m, {"ifmap": {"Port1": {"port": "wan1"}, "Port2": {"port": "port2"}}})
        d = closed_world(self, out["files"][0]["content"], ["wan1", "port2"])
        self.assertEqual(d["router static"][0].get1("dynamic-gateway"), "enable")
        self.assertEqual(d["firewall addrgrp"][0].get("member"), ["A"])
        self.assertTrue(any("Address group G1" in x for x in msgs(out["notes"])))

    def test_asa_real_address_rules_get_vips(self):
        m = mk(vendor="asa", interfaces=[model.iface("outside", ip="203.0.113.2/24"), model.iface("dmz", ip="10.60.0.1/24")],
               addresses=[model.addr("WEB", "host", "10.60.0.10"), model.addr("WEB-PUB", "host", "203.0.113.10")],
               rules=[model.rule("OUT:1", src_if=["outside"], dst_if=["dmz"], dst=["WEB"], action="accept"),
                      model.rule("DMZ:1", src_if=["dmz"], dst_if=["outside"], dst=["WEB"], action="accept")],
               nat=[model.nat("WEB-nat", "static", in_if="outside", out_if="dmz", orig_dst="WEB-PUB", trans_dst="WEB")])
        out, d, pol = self.write(m, {"outside": {"port": "wan1"}, "dmz": {"port": "dmz"}})
        self.assertEqual(pol["rule-OUT:1"].get("dstaddr"), ["WEB", "WEB-nat"])      # real address kept, VIP added
        self.assertEqual(pol["rule-DMZ:1"].get("dstaddr"), ["WEB"])                 # not from the public side
        self.assertEqual(d["firewall vip"][0].get1("extip"), "203.0.113.10")

    def test_empty_model(self):
        out = F.write(model.empty("asa"), {})
        self.assertEqual(out["files"][0]["content"], "")
        self.assertTrue(msgs(out["notes"], "error"))


class ReviewRegressions(unittest.TestCase):
    """One test per reviewer finding (2026-12): each reproduced, fixed, and kept from coming back."""
    HEAD = ReadFocused.HEAD
    IFS = ('config system interface\n    edit "port1"\n        set ip 10.0.0.1 255.255.255.0\n    next\n'
           '    edit "wan1"\n        set ip 192.0.2.1 255.255.255.0\n    next\n'
           '    edit "wan2"\n        set ip 192.0.3.1 255.255.255.0\n    next\nend\n')
    IM = {"in": {"port": "port1"}, "out": {"port": "wan1"}}

    def fgt(self, body):
        m = F.read(self.HEAD + self.IFS + body)
        self.assertEqual(model.validate(m), [])
        return m

    def write(self, m, ifmap=None):
        ifmap = ifmap or self.IM
        out = F.write(m, {"ifmap": ifmap, "keep_names": True})
        d = closed_world(self, out["files"][0]["content"], [v["port"] for v in ifmap.values()])
        return out, d, {e.get1("name"): e for e in d.get("firewall policy", [])}

    def pub(self, **kw):
        """in = LAN 10.0.0.0/24, out = WAN; Pub 203.0.113.10 forwards to Real 10.0.0.10."""
        m = mk(interfaces=[model.iface("in", ip="10.0.0.1/24"), model.iface("out", ip="203.0.113.2/24")],
               addresses=[model.addr("Pub", "host", "203.0.113.10"), model.addr("Pub2", "host", "203.0.113.11"),
                          model.addr("Real", "host", "10.0.0.10")],
               services=[model.svc("HTTPS", "tcp", [[443, 443]]), model.svc("HTTP", "tcp", [[80, 80]]),
                         model.svc("BAD", "ip", ipproto=999)])
        m.update(kw)
        return m

    def test_1_sophos_rule_on_real_address_gets_no_vip(self):
        import sophos
        with open(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml"), encoding="utf-8") as f:
            m = sophos.read(f.read())
        ifmap = {i["name"]: {"port": i["name"].lower()} for i in m["interfaces"]}
        out, d, pol = self.write(m, ifmap)
        # Sophos matches the public address: a rule naming the real server never passed the DNAT (sweep finding)
        self.assertEqual(pol["WAN to web"].get("dstaddr"), ["web-srv"])
        self.assertTrue(any("real server of VIPs DNAT web" in x for x in msgs(out["notes"], "warn")))
        # a DNAT no rule reaches is a warning, not an info line
        m = self.pub(rules=[model.rule(1, src_if=["in"], dst_if=["out"], action="accept")],
                     nat=[model.nat("n1", "dnat", in_if="out", orig_dst="Pub", trans_dst="Real", proto="tcp", orig_port="443")])
        out, d, pol = self.write(m)
        self.assertNotIn("firewall vip", d)
        self.assertTrue(any("VIPs n1 not written" in x for x in msgs(out["notes"], "warn")))

    def test_1b_real_address_vip_respects_nat_interface(self):
        m = self.pub(vendor="asa", zones=[{"name": "WAN", "interfaces": ["out"]}, {"name": "LAN", "interfaces": ["in"]}],
                     rules=[model.rule("from-wan", src_if=["WAN"], dst_if=["LAN"], dst=["Real"], action="accept"),
                            model.rule("from-lan", src_if=["LAN"], dst_if=["LAN"], dst=["Real"], action="accept")],
                     nat=[model.nat("n1", "static", in_if="out", orig_dst="Pub", trans_dst="Real")])
        out, d, pol = self.write(m)
        self.assertEqual(pol["rule-from-wan"].get("dstaddr"), ["Real", "n1"])     # zone WAN holds the NAT's interface
        self.assertEqual(pol["rule-from-lan"].get("dstaddr"), ["Real"])

    def test_2_wildcard_fqdn(self):
        m = self.fgt('config firewall address\n    edit "w"\n        set type wildcard-fqdn\n        set wildcard-fqdn "*.example.com"\n'
                     '    next\n    edit "f"\n        set type fqdn\n        set fqdn "www.example.com"\n    next\nend\n'
                     'config firewall policy\n    edit 1\n        set srcintf "port1"\n        set dstintf "wan1"\n'
                     '        set srcaddr "all"\n        set dstaddr "w" "f"\n        set action accept\n        set service "ALL"\n'
                     '    next\nend\n')
        out, d, pol = self.write(m, {"port1": {"port": "port1"}, "wan1": {"port": "wan1"}})
        a = {e.name: e for e in d["firewall address"]}
        self.assertEqual((a["w"].get1("type"), a["w"].get1("wildcard-fqdn"), a["w"].get1("fqdn")), ("wildcard-fqdn", "*.example.com", ""))
        self.assertEqual((a["f"].get1("type"), a["f"].get1("fqdn")), ("fqdn", "www.example.com"))

    def test_3_nat_source_vip(self):
        m = self.fgt('config firewall vip\n    edit "both"\n        set extip 192.0.2.10\n        set mappedip "10.0.0.10"\n'
                     '        set extintf "wan1"\n        set nat-source-vip enable\n    next\n'
                     '    edit "in-only"\n        set extip 192.0.2.11\n        set mappedip "10.0.0.11"\n        set extintf "wan1"\n'
                     '    next\n    edit "pf-nsv"\n        set extip 192.0.2.12\n        set mappedip "10.0.0.12"\n        set extintf "wan1"\n'
                     '        set portforward enable\n        set extport 22\n        set mappedport 22\n        set nat-source-vip enable\n'
                     '    next\nend\nconfig firewall policy\n    edit 1\n        set srcintf "wan1"\n        set dstintf "port1"\n'
                     '        set srcaddr "all"\n        set dstaddr "both" "in-only" "pf-nsv"\n        set action accept\n'
                     '        set service "ALL"\n    next\nend\n')
        self.assertEqual({n["name"]: n["kind"] for n in m["nat"]}, {"both": "static", "in-only": "dnat", "pf-nsv": "dnat"})
        self.assertTrue(any("pf-nsv" in x and "nat-source-vip" in x for x in msgs(m["notes"], "warn")))
        out, d, pol = self.write(m, {"port1": {"port": "port1"}, "wan1": {"port": "wan1"}})
        v = {e.name: e for e in d["firewall vip"]}
        self.assertEqual((v["both"].get1("nat-source-vip"), v["in-only"].get1("nat-source-vip")), ("enable", ""))
        back = F.read(renumber(out["files"][0]["content"]))
        self.assertEqual({n["name"]: n["kind"] for n in back["nat"]}, {"both": "static", "in-only": "dnat", "pf-nsv": "dnat"})
        # ASA-style bidirectional static NAT keeps its outbound mapping
        m = self.pub(rules=[model.rule(1, src_if=["out"], dst_if=["in"], dst=["Pub"], action="accept")],
                     nat=[model.nat("s1", "static", in_if="out", orig_dst="Pub", trans_dst="Real")])
        out, d, pol = self.write(m)
        self.assertEqual(d["firewall vip"][0].get1("nat-source-vip"), "enable")

    def test_4_policy_natip_fixedport_noted(self):
        m = self.fgt('config firewall policy\n    edit 1\n        set srcintf "port1"\n        set dstintf "wan1"\n'
                     '        set srcaddr "all"\n        set dstaddr "all"\n        set action accept\n        set service "ALL"\n'
                     '        set nat enable\n        set natip 198.51.100.77 255.255.255.255\n        set fixedport enable\n    next\nend\n')
        w = msgs(m["notes"], "warn")
        self.assertTrue(any("Policy 1" in x and "natip 198.51.100.77" in x for x in w))
        self.assertTrue(any("Policy 1" in x and "fixedport" in x for x in w))

    def test_5_route_priority_and_sdwan_equal_cost(self):
        m = self.fgt('config router static\n    edit 1\n        set gateway 192.0.2.254\n        set device "wan1"\n'
                     '        set priority 5\n    next\n    edit 2\n        set gateway 192.0.3.254\n        set device "wan2"\n'
                     '        set priority 20\n    next\nend\n')
        self.assertEqual([r.get("priority") for r in m["routes"]], [5, 20])
        out, d, pol = self.write(m, {"wan1": {"port": "wan1"}, "wan2": {"port": "wan2"}})
        self.assertEqual([e.get1("priority") for e in d["router static"]], ["5", "20"])
        m = self.fgt('config system sdwan\n    set status enable\n    config members\n        edit 1\n            set interface "wan1"\n'
                     '            set gateway 192.0.2.254\n        next\n        edit 2\n            set interface "wan2"\n'
                     '            set gateway 192.0.3.254\n        next\n    end\nend\n'
                     'config router static\n    edit 1\n        set sdwan-zone "virtual-wan-link"\n    next\nend\n')
        self.assertEqual(len(m["routes"]), 2)
        self.assertTrue(any("equal-cost" in x for x in msgs(m["notes"], "warn")))

    def test_6_port_forward_services_and_other_ports(self):
        m = self.pub(rules=[model.rule("in1", src_if=["out"], dst_if=["in"], dst=["Pub"], services=["HTTPS"], action="accept"),
                            model.rule("in-other", src_if=["out"], dst_if=["in"], dst=["Pub"], services=["HTTP"], action="accept"),
                            model.rule("in-both", src_if=["out"], dst_if=["in"], dst=["Pub"], services=["HTTP", "HTTPS"], action="accept")],
                     nat=[model.nat("n1", "dnat", in_if="out", orig_dst="Pub", trans_dst="Real", proto="tcp", orig_port="443",
                                    trans_port="8443")])
        out, d, pol = self.write(m)
        self.assertEqual(pol["rule-in1"].get("dstaddr"), ["n1"])               # service is exactly the forwarded port
        self.assertEqual(pol["rule-in-other"].get("dstaddr"), ["Pub"])         # port 80 never reaches the VIP
        self.assertEqual(pol["rule-in-both"].get("dstaddr"), ["n1", "Pub"])
        w = msgs(out["notes"], "warn")
        self.assertTrue(any("in1" in x and "real port 8443" in x for x in w))
        self.assertFalse(any("in-other" in x and "8443" in x for x in w))

    def test_7_vipgrp_interface(self):
        grp = [{"name": "PubGrp", "members": ["Pub", "Pub2"], "comment": ""}]
        rules = [model.rule(1, src_if=["out"], dst_if=["in"], dst=["PubGrp"], action="accept")]
        m = self.pub(addr_groups=grp, rules=rules, nat=[model.nat("n1", "static", in_if="out", orig_dst="Pub", trans_dst="Real"),
                                                        model.nat("n2", "static", in_if="out", orig_dst="Pub2", trans_dst="Real")])
        m["addresses"].append(model.addr("Real2", "host", "10.0.0.11"))
        m["nat"][1]["trans_dst"] = "Real2"
        out, d, pol = self.write(m)
        g = d["firewall vipgrp"][0]
        self.assertEqual((g.name, g.get1("interface"), g.get("member")), ("PubGrp", "wan1", ["n1", "n2"]))
        m["nat"][1]["in_if"] = "any"                     # different extintf: no group, the VIPs go into the policy
        out, d, pol = self.write(m)
        self.assertNotIn("firewall vipgrp", d)
        self.assertEqual(pol["rule-1"].get("dstaddr"), ["n1", "n2"])

    def test_8_vpn_proposals_and_unused_tunnel(self):
        with open(os.path.join(HERE, "fixtures", "asa", "asa922-lab-main.cfg"), encoding="utf-8") as f:
            import asa
            m = asa.read(f.read())
        ifmap = {i["name"]: {"port": f"port{k}"} for k, i in enumerate(m["interfaces"], 1)}
        out, d, pol = self.write(m, ifmap)
        p1 = d["vpn ipsec phase1-interface"][0]
        self.assertEqual((p1.get("proposal"), p1.get("dhgrp")), (["aes256-sha256"], ["20"]))
        self.assertEqual({e.get1("proposal") for e in d["vpn ipsec phase2-interface"]}, {"aes256-sha256"})
        self.assertTrue(any(p1.name in x and "no written policy uses it" in x for x in msgs(out["notes"], "warn")))
        self.assertEqual([F._prop(x, 2) for x in ("esp-aes-256-esp-sha-hmac", "AES256-SHA2_256", "aes-gcm-256-null", "aes-256")],
                         ["aes256-sha1", "aes256-sha256", "aes256gcm", None])
        # in this fixture no policy uses VPN-DC (true on the source too); once one does, no warning
        m = load("fgt72-hq-vdom.conf")
        self.assertTrue(any("VPN-DC" in x and "no written policy" in x for x in msgs(F.write(m, {"ifmap": ident(m)})["notes"])))
        m["rules"].append(model.rule("x", src_if=["VL10-DATA"], dst_if=["VPN-DC"], action="accept"))
        out = F.write(m, {"ifmap": ident(m)})
        self.assertFalse(any("VPN-DC" in x and "no written policy" in x for x in msgs(out["notes"])))

    def test_9_vip_of_dropped_rule_not_written(self):
        m = self.pub(rules=[model.rule("in2", src_if=["out"], dst_if=["in"], dst=["Pub"], services=["BAD"], action="accept")],
                     nat=[model.nat("n1", "static", in_if="out", orig_dst="Pub", trans_dst="Real")])
        out, d, pol = self.write(m)
        self.assertNotIn("firewall vip", d)
        self.assertTrue(any("VIPs n1 not written" in x for x in msgs(out["notes"], "warn")))
        m["addr_groups"] = [{"name": "G", "members": ["Pub"], "comment": ""}]
        m["rules"][0]["dst"] = ["G"]
        out, d, pol = self.write(m)
        self.assertNotIn("firewall vipgrp", d)

    def test_10_partial_exemption_and_rule_to_firewall(self):
        m = self.pub(vendor="asa", addresses=[model.addr("lan", "subnet", "10.0.0.0/24"), model.addr("rem", "subnet", "10.9.0.0/16"),
                                              model.addr("self", "host", "10.0.0.1")],
                     rules=[model.rule("1", src_if=["in"], dst_if=["out"], src=["lan"], action="accept"),
                            model.rule("to-self", src_if=["in"], dst_if=["in"], dst=["self"], action="accept")],
                     nat=[model.nat("ex", "identity", orig_src="lan", orig_dst="rem"),
                          model.nat("pat", "snat", orig_src="lan", trans_src="interface")])
        out, d, pol = self.write(m)
        self.assertEqual(pol["rule-1"].get1("nat"), "enable")
        self.assertTrue(any("Rule 1" in x and "exempt from NAT" in x for x in msgs(out["notes"], "warn")))
        self.assertTrue(any("to-self" in x and "firewall itself" in x for x in msgs(out["notes"], "warn")))
        m["vpns"] = [{"name": "t", "interface": "out", "peer": "198.51.100.7", "ike": 2, "p1": ["aes256-sha256"],
                      "p2": ["aes256-sha256"], "dh": ["14"], "local": ["10.0.0.0/24"], "remote": ["10.9.0.0/16"], "psk": True, "comment": ""}]
        out, d, pol = self.write(m)
        self.assertTrue(any("Rule 1" in x and "exempt from NAT" in x for x in msgs(out["notes"], "error")))

    def test_11_asa_management_access(self):
        import asa
        with open(os.path.join(HERE, "fixtures", "asa", "asa98-dc-synthetic.cfg"), encoding="utf-8") as f:
            m = asa.read(f.read())
        ifmap = {i["name"]: {"port": f"port{k}"} for k, i in enumerate(m["interfaces"], 1)}
        out, d, pol = self.write(m, ifmap)
        acc = {e.name: e.get("allowaccess") or [] for e in d["system interface"]}
        self.assertFalse(any("telnet" in v for v in acc.values()))
        self.assertTrue(any("ssh" in v for v in acc.values()))
        w = msgs(out["notes"], "warn")
        self.assertTrue(any("telnet" in x and "not enabled" in x for x in w))
        self.assertTrue(any("trusthost" in x for x in w))
        m = load("fgt72-hq-vdom.conf")                   # FortiGate to FortiGate keeps what the unit had, no extra notes
        self.assertFalse(any("trusthost" in x for x in msgs(F.write(m, {"ifmap": ident(m)})["notes"])))

    def test_12_empty_lists_long_names_bad_values(self):
        m = self.pub(interfaces=[model.iface("in", ip="10.0.0.1/24"), model.iface("out", ip="203.0.113.2/24"),
                                 model.iface("lo", kind="loopback", ip="10.255.0.1/32")],
                     addresses=[model.addr("bad", "host", "0.0.0.0/0"), model.addr("ok", "host", "10.0.0.5")],
                     rules=[model.rule("nosrc", src_if=["in"], dst_if=["out"], src=[], action="accept"),
                            model.rule("nosvc", src_if=["in"], dst_if=["out"], services=[], action="deny"),
                            model.rule("bad", src_if=["in"], dst_if=["out"], dst=["bad"], action="accept"),
                            model.rule("ok", src_if=["in"], dst_if=["out"], dst=["ok"], action="accept")])
        ifmap = dict(self.IM, lo={"port": "Lo-very-long-name-1"})
        out, d, pol = self.write(m, ifmap)
        text = out["files"][0]["content"]
        self.assertNotRegex(text, r"set (srcaddr|dstaddr|service) *\n")
        self.assertEqual(set(pol), {"rule-ok"})
        self.assertNotIn('edit "Lo-very-long', text)
        self.assertTrue(any("nosrc" in x and "empty" in x for x in msgs(out["notes"], "warn")))
        self.assertTrue(any("nosvc" in x and "empty" in x for x in msgs(out["notes"], "error")))
        self.assertTrue(any("Address bad" in x for x in msgs(out["notes"], "warn")))
        self.assertTrue(any("Loopback lo" in x and "15 characters" in x for x in msgs(out["notes"], "error")))
        # whatever the model holds, write() answers with notes instead of raising
        for junk in ({"interfaces": [{"name": "x"}]}, {"rules": [{"id": 1}]}, {"nat": [{"name": "n", "kind": "dnat"}]}):
            r = F.write(dict(model.empty("asa"), **junk), {"ifmap": {"x": {"port": "port1"}}})
            self.assertIn("notes", r)


class WriterFeatures(unittest.TestCase):
    """Ledger (F1), names (F3), disabled rules (F5), options (F11), section files (F12), VPN keys (F13), delta export."""
    IFMAP = WriteFocused.IFMAP

    def model(self):
        m = WriteFocused.sophos_like(None)
        m["hostname"] = "fw1"
        m["addresses"] += [model.addr("unused", "host", "10.9.9.9"), model.addr("G", "geo", "XYZ")]
        m["rules"][3]["dst"] = ["VPN-NET", "G"]                     # one destination FortiGate cannot hold
        m["rules"].append(model.rule(8, name="only-bad", src_if=["LAN"], dst_if=["WAN"], dst=["G"], action="deny"))
        return m

    def go(self, m=None, ifmap=None, **opts):
        ifmap = ifmap or self.IFMAP
        out = F.write(m or self.model(), dict(opts, ifmap=ifmap))
        text = out["files"][0]["content"]
        d = closed_world(self, text, [v["port"] for v in ifmap.values()])
        return out, text, d, {e.get1("name"): e for e in d.get("firewall policy", [])}

    @staticmethod
    def led(out):
        return {(r["kind"], r["name"]): r for r in out["ledger"]}

    def test_f1_one_ledger_row_per_source_object(self):
        m = self.model()
        out, text, d, pol = self.go(m)
        led = self.led(out)
        self.assertEqual(len(led), len(out["ledger"]))
        for lst, kind in model.LISTS.items():
            for o in m[lst]:
                self.assertIn((kind, model.key_of(kind, o)), led)
        self.assertTrue(all(r["status"] in model.LEDGER_STATUS for r in out["ledger"]))
        st = lambda k, n: led[(k, n)]["status"]
        self.assertEqual((st("rule", "6"), st("rule", "4"), st("rule", "8"), st("rule", "5")),
                         ("disabled", "disabled", "unsupported", "changed"))
        self.assertEqual((st("interface", "Port2"), led[("interface", "Port2")]["target"]), ("converted", "wan1"))
        self.assertEqual((st("address", "unused"), st("address", "G"), st("nat", "Web"), st("nat", "pat-big")),
                         ("skipped", "unsupported", "converted", "manual"))
        self.assertEqual(st("service", "H323-t"), "changed")         # carried by the FortiGate built-in H323
        self.assertIn(led[("rule", "8")]["reason"], msgs(out["notes"], "error"))     # Review shows note and row once

    def test_f3_renames(self):
        m = self.model()
        out, text, d, pol = self.go(m)
        self.assertEqual(out["renames"]["address"]["Bad<Name>(x)?"], "Bad_Name__x__")
        self.assertEqual(out["renames"]["zone"], {"DMZ": "DMZ_2"})
        self.assertEqual(m["renames"], out["renames"])
        p5 = next(e for n, e in pol.items() if n.startswith("xxx"))
        self.assertEqual((len(p5.get1("name")), p5.get1("name")[-4:]), (35, "_id5"))     # the id survives truncation
        self.assertIn("too long", self.led(out)[("rule", "5")]["reason"])

    def test_f5_rule_names_comments_and_disabled_rules(self):
        out, text, d, pol = self.go()
        self.assertEqual(pol["lan-out_id1"].get1("comments"), "Ark from fw1 Sophos rule 1")
        p4 = pol["to-vpn_id4"]                                       # written disabled without the address it cannot hold
        self.assertEqual((p4.get1("status"), p4.get("dstaddr")), ("disable", ["VPN-NET"]))
        self.assertTrue(p4.get1("comments").startswith("Ark: G not on FortiGate | Ark from fw1 Sophos rule 4"))
        self.assertTrue(pol["sched_id6"].get1("comments").startswith("Ark: schedule WorkHours"))
        self.assertFalse([n for n in pol if n.startswith("only-bad")])  # nothing left to match: not written, error note
        self.assertTrue(any("only-bad" in x and "not written" in x and "deny rule" in x for x in msgs(out["notes"], "error")))
        m = self.model()
        m["rules"][0]["comment"] = "c" * 400
        out, text, d, pol = self.go(m, keep_names=True)
        c = pol["lan-out"].get1("comments")
        self.assertEqual(len(c), 255)
        self.assertTrue(c.startswith("Ark from fw1 Sophos rule 1: ccc"))

    def test_f12_section_files_header_and_marks(self):
        out, text, d, pol = self.go(date="2026-12-03")
        names = [f["name"] for f in out["files"]]
        self.assertEqual((names[0], names[-1]), ("fw1-to-fortigate.txt", "README-load-order.txt"))
        parts = names[1:-1]
        self.assertEqual((parts, parts[0], parts[-1]), (sorted(parts), "01-system-interface.txt", "10-firewall-policy.txt"))
        self.assertTrue(all(f["kind"] == "script" for f in out["files"]))
        head = text[:text.index("\n\n")]
        for x in ("# Source: fw1 Sophos", "# Date: 2026-12-03", "Search this file for lines starting with # Error:"):
            self.assertIn(x, head)
        self.assertEqual(tuple(map(int, re.search(r"# (\d+) errors and (\d+) warnings", head).groups())),
                         (len(re.findall(r"^# Error:", text, re.M)), len(re.findall(r"^# Warning:", text, re.M))))
        for f in out["files"][1:-1]:                                 # each part: same header, then a slice of the script
            self.assertTrue(f["content"].startswith(head))
            self.assertIn(f["content"].split("\n\n", 2)[2], text)
        readme = out["files"][-1]["content"]
        self.assertEqual([readme.index(p) for p in parts], sorted(readme.index(p) for p in parts))
        self.assertRegex(text, r"# Error: Rule 6 \(sched\) written DISABLED[^\n]*\n    edit 0\n        set name \"sched_id6\"")
        self.assertRegex(text, r"\n# Warning: renamed DMZ to DMZ_2[^\n]*\n    edit \"DMZ_2\"")
        self.assertRegex(text, r"\n# Error: Rule 8 \(only-bad\) not written")      # where it would have been
        noted = {n["msg"].replace("?", "") for n in out["notes"]} | {r["reason"].replace("?", "") for r in out["ledger"]}
        for line in re.findall(r"^# Error: (.*)$", text, re.M):      # every mark comes from a note or a ledger row
            self.assertIn(line, noted)
        self.assertEqual(len(F.read(renumber(text))["rules"]), out["stats"]["rules"])
        self.assertEqual(F.write(model.empty("asa"), {})["files"][0]["content"], "")

    def test_f11_options(self):
        import migrate
        self.assertTrue({"keep_names", "policy_index_start", "iface_disabled", "nat_mode", "skip:interfaces", "skip:objects"} <= F.OPTIONS)
        keys, secs = migrate.live("sophos", "fortigate")
        self.assertTrue({"keep_names", "policy_index_start", "iface_disabled", "nat_mode"} <= keys and {"interfaces", "objects"} <= set(secs))
        out, text, d, pol = self.go(policy_index_start=100, iface_disabled=True, ifmap=dict(self.IFMAP, Port3={"port": "mgmt"}))
        self.assertEqual([e.name for e in d["firewall policy"]], [str(x) for x in range(100, 100 + len(d["firewall policy"]))])
        self.assertTrue(any("ids 100 to" in x for x in msgs(out["notes"], "warn")))
        self.assertEqual({e.name: e.get1("status") for e in d["system interface"]}, {"port1": "down", "wan1": "down", "mgmt": ""})
        out = F.write(self.model(), {"ifmap": self.IFMAP, "skip_sections": ["interfaces", "objects"]})
        text, led = out["files"][0]["content"], self.led(out)
        self.assertNotIn("config system interface\n", text)
        for x in ('edit "LAN-NET"', 'edit "HTTP"', 'edit "NTP"\n'):      # the target holds them under these names
            self.assertNotIn(x, text)
        for x in ('edit "Bad_Name__x__"', 'edit "NTP_2"'):              # a new name cannot be on the target: written
            self.assertIn(x, text)
        self.assertTrue(any("get a new name on FortiGate" in x for x in msgs(out["notes"], "warn")))
        self.assertIn("# Warning: config system interface is left out", text)
        self.assertIn('set srcaddr "LAN-NET"', text)                  # rules still name them: they must exist on the box
        self.assertEqual((led[("interface", "Port1")]["status"], led[("address", "LAN-NET")]["status"]), ("skipped", "skipped"))
        self.assertFalse(any("The script changes interfaces" in x for x in msgs(out["notes"])))
        m = ReviewRegressions.pub(None, rules=[model.rule(1, src_if=["in"], dst_if=["out"], action="accept")],
                                  nat=[model.nat("n1", "dnat", in_if="out", orig_dst="Pub", trans_dst="Real", proto="tcp", orig_port="443")])
        out, text, d, pol = self.go(m, ReviewRegressions.IM, nat_mode="linked")
        p = pol["n1_nat"]                                            # linked: the VIP is kept with a DISABLED policy to it
        self.assertEqual((p.get1("status"), p.get("dstaddr"), p.get("srcintf"), p.get("dstintf")), ("disable", ["n1"], ["wan1"], ["port1"]))
        self.assertEqual(self.led(out)[("nat", "n1")]["status"], "disabled")
        out, text, d, pol = self.go(m, ReviewRegressions.IM)       # safe (default): left out, engineer adds the policy
        self.assertNotIn("firewall vip", d)
        self.assertEqual(self.led(out)[("nat", "n1")]["status"], "manual")

    def test_f13_typed_vpn_keys(self):
        vpn = lambda n, peer: {"name": n, "interface": "Gi0/0", "peer": peer, "ike": 2, "p1": ["aes256-sha256"], "p2": ["aes256-sha256"],
                               "dh": ["14"], "local": ["10.10.0.0/24"], "remote": ["10.60.0.0/24"], "psk": True, "comment": ""}
        m = mk(vendor="asa", interfaces=[model.iface("Gi0/0", ip="203.0.113.2/24")],
               vpns=[vpn("to branch office 1", "198.51.100.7"), vpn("t2", "198.51.100.8")])
        key = 'Typed "key" 12345'
        out = F.write(m, {"ifmap": {"Gi0/0": {"port": "wan1"}}, "vpn_keys": {"to branch office 1": key, "t2": "has?mark-123"}})
        d = closed_world(self, out["files"][0]["content"], ["wan1"])
        p1 = {e.name: e for e in d["vpn ipsec phase1-interface"]}
        t = out["renames"]["vpn"]["to branch office 1"]
        self.assertTrue(len(t) <= 15 and " " not in t)                # a phase1-interface name is an interface name
        self.assertEqual(p1[t].get1("psksecret"), key)
        self.assertNotIn("has?mark", p1["t2"].get1("psksecret"))
        self.assertEqual(out["vpn_keys"], ["to branch office 1"])
        notes = msgs(out["notes"])
        self.assertFalse(any(t in x and "RANDOM" in x for x in notes))
        self.assertTrue(any("t2" in x and "RANDOM" in x for x in notes) and any("t2" in x and "'?'" in x for x in notes))
        dump = json.dumps({k: v for k, v in out.items() if k != "files"})
        self.assertFalse("Typed" in dump or "has?mark" in dump)       # keys only ever go into the script
        led = self.led(out)
        self.assertEqual((led[("vpn", "to branch office 1")]["target"], led[("vpn", "t2")]["status"]), (t, "partial"))

    def test_delta_objects_on_the_target_are_not_written(self):
        m = self.model()
        for o in m["interfaces"] + m["zones"] + m["addresses"][:1]:  # LAN-NET
            o["exists"] = True
        out = F.write(m, {"ifmap": self.IFMAP})
        text, led = out["files"][0]["content"], self.led(out)
        for x in ("config system interface", "config system zone", 'edit "LAN-NET"'):
            self.assertNotIn(x, text)
        self.assertIn('set srcaddr "LAN-NET"', text)
        self.assertEqual(led[("address", "LAN-NET")]["status"], "skipped")
        self.assertIn("already on the target", led[("zone", "LAN")]["reason"])


SOPHOS_EXTRA = """
  <IPHost transactionid=""><Name>my "quoted" host</Name><IPFamily>IPv4</IPFamily><IPAddress>10.1.1.77</IPAddress><HostType>IP</HostType></IPHost>
  <FirewallRule transactionid="">
    <Name>excl2</Name><Status>Enable</Status><Position>Bottom</Position><PolicyType>Network</PolicyType>
    <NetworkPolicy><Action>Drop</Action><LogTraffic>Enable</LogTraffic>
      <SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>WAN</Zone></DestinationZones>
      <SourceNetworks><Network>lan-net</Network></SourceNetworks><Services><Service>Any</Service></Services>
      <Exclusions><SourceNetworks><Network>web-srv</Network></SourceNetworks></Exclusions>
    </NetworkPolicy>
  </FirewallRule>
  <FirewallRule transactionid="">
    <Name>sched-rule</Name><Status>Enable</Status><Position>Bottom</Position><PolicyType>Network</PolicyType>
    <NetworkPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic><Schedule>Work hours</Schedule>
      <SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>WAN</Zone></DestinationZones>
      <SourceNetworks><Network>my "quoted" host</Network></SourceNetworks>
    </NetworkPolicy>
  </FirewallRule>
  <FirewallRule transactionid="">
    <Name>to-local</Name><Status>Enable</Status><Position>Bottom</Position><PolicyType>Network</PolicyType>
    <NetworkPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic>
      <SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>LOCAL</Zone></DestinationZones>
    </NetworkPolicy>
  </FirewallRule>
  <IPHost transactionid=""><Name>unused-host</Name><IPFamily>IPv4</IPFamily><IPAddress>10.1.1.88</IPAddress><HostType>IP</HostType></IPHost>
</Configuration>"""


class ReviewFixes2(unittest.TestCase):
    """Sophos -> FortiGate and app reviewer findings (2026-12-03): one regression test each."""
    IM = {"Port1": {"port": "port1"}, "Port2": {"port": "wan1"}, "Port3": {"port": "dmz"}}

    def sophos(self):
        import sophos
        with open(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml"), encoding="utf-8") as f:
            return sophos.read(f.read().replace("</Configuration>", SOPHOS_EXTRA))

    def run_(self, m=None, keys=None, **opts):
        import migrate
        r = migrate.run(m or self.sophos(), "fortigate", self.IM, opts, keys)
        text = r["files"][0]["content"]
        d = closed_world(self, text, [v["port"] for v in self.IM.values()])
        return r, text, {(x["kind"], x["name"]): x for x in r["ledger"]}, {e.get1("name"): e for e in d.get("firewall policy", [])}

    def test_rule_the_reader_disabled_keeps_its_reason(self):
        r, text, led, pol = self.run_()
        row = led[("rule", "3")]                                     # excl2: enabled on Sophos, a deny rule
        self.assertEqual(row["status"], "disabled")
        self.assertIn("exclusions", row["reason"])
        self.assertTrue(pol["excl2_id3"].get1("comments").startswith("Ark: SourceNetworks exclusions"))
        self.assertRegex(text, r"# Error: Rule 3 \(excl2\) written DISABLED: [^\n]*exclusions[^\n]*deny rule")
        self.assertNotIn("# Warning: disabled in the source", text)

    def test_one_row_per_rule_with_a_schedule(self):
        r, text, led, pol = self.run_()
        self.assertEqual([k for k in led if k[0] == "rule" and "sched" in k[1]], [])     # keyed by id only
        self.assertEqual(led[("rule", "4")]["status"], "disabled")

    def test_rule_to_the_local_zone(self):
        r, text, led, pol = self.run_()
        self.assertIn("traffic to the firewall itself (Sophos zone LOCAL)", led[("rule", "5")]["reason"])
        self.assertNotIn("not mapped", led[("rule", "5")]["reason"])

    def test_typed_key_with_a_line_break_is_not_written(self):
        m = self.sophos()
        m["vpns"] = [{"name": "to_HQ", "interface": "Port2", "peer": "198.51.100.7", "ike": 2, "p1": ["aes256-sha256"],
                      "p2": ["aes256-sha256"], "dh": ["14"], "local": ["10.1.1.0/24"], "remote": ["10.60.0.0/24"], "psk": True,
                      "comment": ""}]
        for bad in ("new\nline-key", "tab\there-key", "café-key-123"):
            r, text, led, pol = self.run_(m, {"to_HQ": bad})
            self.assertEqual(r["vpn_keys"], {"to_HQ": False})
            self.assertNotIn(bad, text)
            self.assertTrue(any("line break, a control character or a non-ASCII" in n["msg"] for n in r["notes"]))

    def test_policy_index_start_has_a_ceiling(self):
        import migrate
        self.assertRaises(ValueError, migrate.check, {"policy_index_start": 4294967295})
        out = F.write(self.sophos(), {"ifmap": self.IM, "policy_index_start": 4294967294})
        self.assertFalse(re.search(r"^    edit 429496729\d$", out["files"][0]["content"], re.M))
        self.assertTrue(any("leaves no room" in n["msg"] for n in out["notes"] if n["level"] == "error"))

    def test_unwritten_vips_each_their_own_reason(self):
        m = mk(interfaces=[model.iface("in", ip="10.0.0.1/24"), model.iface("out", ip="203.0.113.2/24")],
               addresses=[model.addr("Pub", "host", "203.0.113.10"), model.addr("Pub2", "host", "203.0.113.11"),
                          model.addr("Real", "host", "10.0.0.10"), model.addr("Real2", "host", "10.0.0.11")],
               nat=[model.nat("fwd1", "dnat", in_if="out", orig_dst="Pub", trans_dst="Real", proto="tcp", orig_port="443"),
                    model.nat("fwd2", "dnat", in_if="out", orig_dst="Pub2", trans_dst="Real2", proto="tcp", orig_port="80")])
        im = {"in": {"port": "port1"}, "out": {"port": "wan1"}}
        text = F.write(m, {"ifmap": im})["files"][0]["content"]
        errs = re.findall(r"^# Error: (VIP .*)$", text, re.M)
        self.assertEqual(len(errs), 2)
        self.assertEqual(len(set(errs)), 2)
        self.assertTrue(errs[0].startswith("VIP fwd1 not written") and errs[1].startswith("VIP fwd2 not written"))
        text = F.write(m, {"ifmap": im, "skip_sections": ["interfaces"], "iface_disabled": True})["files"][0]["content"]
        self.assertNotIn("switched off", text)                       # the interface section is not written at all

    def test_unreferenced_objects_follow_the_options(self):
        r, text, led, pol = self.run_()                              # default: discarded, 'Move to carried' offered
        self.assertTrue(led[("address", "unused-host")]["reason"].startswith("not referenced"))
        self.assertNotIn('edit "unused-host"', text)
        r, text, led, pol = self.run_(force_keep=[["address", "unused-host"]])
        self.assertIn('edit "unused-host"', text)
        self.assertEqual(led[("address", "unused-host")]["status"], "converted")
        r, text, led, pol = self.run_(discard_unref=False)
        self.assertIn('edit "unused-host"', text)

    def test_delta_writes_the_chosen_object_and_nothing_on_the_target(self):
        import analyze, copy, migrate
        a = self.sophos()
        b = copy.deepcopy(a)
        b["addresses"].append(model.addr("NEWHOST1", "host", "10.123.0.1"))
        sub, dels = analyze.delta(a, b, [["address", "NEWHOST1"]])
        r = migrate.run(sub, "fortigate", self.IM, {"discard_unref": False, "iface_disabled": True})
        names = [f["name"] for f in r["files"]]
        self.assertEqual(names[1:], ["04-firewall-address.txt", "README-load-order.txt"])
        self.assertIn('edit "NEWHOST1"', r["files"][0]["content"])
        self.assertFalse(re.search(r"^# (Error|Warning):", r["files"][0]["content"], re.M))
        self.assertEqual({x["status"] for x in r["ledger"] if x["kind"] == "interface"}, {"skipped"})


class SweepFindings(unittest.TestCase):
    """Real-world sweep (fixtures/fortigate/extra)."""
    def test_port_zero_and_single_host_range(self):
        m = load(os.path.join("extra", "fwf60d-old-full.conf"))
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual((s["DHCP"]["proto"], s["DHCP"]["dst"]), ("udp", [[67, 68]]))     # 'tcp-portrange 0': no TCP half
        self.assertFalse({"DHCP-tcp", "DHCP6-tcp", "IKE-tcp", "ALL_UDP-tcp", "QUAKE-tcp", "RAUDIO-tcp"} & set(s))
        self.assertFalse([x for x in m["services"] if [0, 0] in x["dst"]])
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual(n["VIP-ADparaRedtrust"]["trans_dst"], "10.120.1.10")             # mappedip "a-a" is one host

    def test_phase1_interface_is_a_tunnel_interface(self):
        m = load(os.path.join("extra", "lab-htl-fav1.conf"))                  # no 'system interface' entry for it
        t = {i["name"]: i for i in m["interfaces"] if i["kind"] == "tunnel"}
        self.assertEqual(t["RAS_for_Praun"]["parent"], "Dorf_VPN_GW_LB")
        r = next(x for x in m["rules"] if x["name"] == "VPN_RAS_for_Praun_remote")
        self.assertEqual((r["src_if"], r["enabled"], r.get("disabled_why")), (["RAS_for_Praun"], True, None))

    def test_edit_0_entries_each_get_an_id(self):
        route = """    edit 0
        set dst 10.{k}.0.0 255.255.0.0
        set gateway 10.0.0.9
        set device port1
    next
"""
        pol = """    edit 0
        set name p{k}
        set srcintf port1
        set dstintf port1
        set srcaddr all
        set dstaddr all
        set action accept
        set schedule always
        set service ALL
    next
"""
        conf = """config system interface
    edit port1
        set ip 10.0.0.1 255.255.255.0
    next
end
config router static
""" + route.format(k=1) + route.format(k=2) + "end\nconfig firewall policy\n" + pol.format(k=1) + pol.format(k=2) + "end\n"
        m = F.read(conf)
        self.assertEqual([(r["id"], r["name"]) for r in m["rules"]], [("0", "p1"), ("1", "p2")])
        self.assertEqual(len(m["routes"]), 2)
        m = load("fgt74-vigil-demo.conf")
        back = F.read(F.write(m, {"ifmap": ident(m)})["files"][0]["content"])     # Ark's own script reads back whole
        self.assertEqual(len(back["rules"]), len(m["rules"]))


@unittest.skipUnless(SAMPLES, "real samples not present")
class RealSamples(unittest.TestCase):
    def test_read_write_samples(self):
        for f in SAMPLES:
            with open(f, encoding="utf-8", errors="replace") as fh:
                t = fh.read()
            m = F.read(t, f)
            self.assertEqual(model.validate(m), [], f)
            self.assertFalse([n for n in m["notes"] if "could not be read" in n["msg"]], f)
            dump = json.dumps(m)
            self.assertNotIn(" ENC ", dump)
            self.assertNotIn("PRIVATE KEY", dump)
            ifmap = ident(m)
            out = F.write(m, {"ifmap": ifmap})
            text = out["files"][0]["content"]
            closed_world(self, text, [v["port"] for v in ifmap.values()])
            if m["rules"]:
                back = F.read(renumber(text))
                self.assertEqual(len(back["rules"]), out["stats"].get("rules", 0), f)


# 'diagnose firewall iprope show 100004 ...' as FortiOS 7.x prints it (docs/research/hitcounts.md [1][2][4]); policy 2 has
# counters but no 'hit count' line (0 hits); the local-in group (00100001) must not be read as firewall policy 1.
IPROPE_7X = """FGT-HQ (OFFICE) # diagnose firewall iprope show 100004 1 2 11
idx:1
pkts:172139 (0 0 0 0 0 0 0 0)
bytes:100413507 (0 0 0 0 0 0 0 0)
asic_pkts:702 (0 0 0 0 0 0 0 0)
asic_bytes:171463 (0 0 0 0 0 0 0 0)
nturbo_pkts:0 (0 0 0 0 0 0 0 0)
nturbo_bytes:0 (0 0 0 0 0 0 0 0)
flag:0x0
hit count:5170 (0 0 0 0 0 0 0 0)
first hit:2026-11-21 11:56:39 last hit:2026-12-04 22:07:27
established session count:10
first est:2026-11-21 11:56:39 last est:2026-12-04 22:07:27
idx:2
pkts:110 (0 0 0 0 0 0 0 0)
bytes:12207 (0 0 0 0 0 0 0 0)
asic_pkts:0 (0 0 0 0 0 0 0 0)
asic_bytes:0 (0 0 0 0 0 0 0 0)
flag:0x0
idx:11
pkts:211865 (7677 20673 19757 18952 19994 19036 19263 18879)
bytes:21002251 (652549 2243693 2005623 1795485 2048681 1792136 1846935 1779403)
asic_pkts:0 (0 0 0 0 0 0 0 0)
asic_bytes:0 (0 0 0 0 0 0 0 0)
flag:0x0
hit count:2316 (71 248 210 209 221 219 212 195)
first hit:2026-11-21 12:55:56 last hit:2026-12-04 09:52:59
established session count:4
first est:2026-11-21 12:55:56 last est:2026-12-04 09:52:59

FGT-HQ (OFFICE) # diagnose firewall iprope show 00100001 1
idx:1
pkts:16 (16 0 0 0 0 0 0 0)
bytes:960 (960 0 0 0 0 0 0 0)
flag:0x0
hit count:1 (1 0 0 0 0 0 0 0)
"""
# FortiOS 6.x one-line form ([3])
IPROPE_6X = """idx=2 pkts/bytes=144967/135758174 asic_pkts/asic_bytes=0/0 flag=0x0 hit count:663
idx=5 pkts/bytes=17/1814 asic_pkts/asic_bytes=0/0 flag=0x0 hit count:1
"""
# REST GET /api/v2/monitor/firewall/policy/?vdom=OFFICE ([7][8]; policy 0 = implicit deny)
MONITOR_JSON = """{"http_method":"GET","results":[
 {"policyid":0,"active_sessions":0,"bytes":0,"packets":0,"hit_count":0},
 {"policyid":1,"uuid":"5e1e0000-0000-51ef-8000-000000000020","active_sessions":3,"bytes":100413507,"packets":172139,
  "software_bytes":100242044,"software_packets":171437,"asic_bytes":171463,"asic_packets":702,"nturbo_bytes":0,
  "nturbo_packets":0,"last_used":1764875247,"first_used":1763715399,"hit_count":5170,"session_count":10,
  "session_last_used":1764875247,"session_first_used":1763715399},
 {"policyid":11,"active_sessions":0,"bytes":0,"packets":0,"hit_count":0}],
 "vdom":"OFFICE","path":"firewall","name":"policy","action":"","status":"success","serial":"FG100FTK00000000",
 "version":"v7.2.10","build":1706}"""
# GUI Policy & Objects > Firewall Policy > Export > CSV with Bytes / Hit Count / Last Used added ([9][10]); an
# interface-pair heading row, a thousands separator, and an empty Hit Count cell (reported on 7.2.7 [11]).
GUI_CSV = """\ufeffID,Name,From,To,Source,Destination,Schedule,Service,Action,NAT,Security Profiles,Log,Bytes,Hit Count,Last Used
"VL10-DATA \u2192 wan1 (2)",,,,,,,,,,,,,,
1,LAN-verso-Internet,VL10-DATA,wan1,LAN-HQ,all,always,ALL,ACCEPT,Enabled,"certificate-inspection, default",All,95.76 MB,"5,170",3 minute(s) ago
2,Ospiti-verso-Internet,VL50-GUEST,wan1,LAN-GUEST,all,always,"HTTP, HTTPS",ACCEPT,Enabled,,UTM,0 B,0,
3,Test-temporaneo,VL10-DATA,wan2,LAN-HQ,all,always,ALL,ACCEPT,Enabled,,UTM,1.2 kB,,
0,Implicit Deny,any,any,all,all,always,ALL,DENY,,,Disabled,0 B,0,
"""


class VdomsAndHitCounts(unittest.TestCase):
    def test_vdom_list_default_and_choice(self):
        with open(os.path.join(FIX, "fgt72-hq-vdom.conf"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(F.vdoms(text), ["root", "OFFICE", "DMZ"])
        self.assertEqual(F.vdoms(text.encode()), ["root", "OFFICE", "DMZ"])
        self.assertEqual(F.vdoms(ReadFocused.HEAD + ReadFocused.IFS), [])
        m = F.read(text, "hq")                               # root has no policies: OFFICE is the first with policies
        self.assertEqual(m["vdom"], "OFFICE")
        w = msgs(m["notes"], "warn")
        self.assertTrue(any("only VDOM 'OFFICE' (the first with policies)" in x and "root, DMZ" in x for x in w), w)
        self.assertEqual({r["name"]: r["status"] for r in m["ledger"] if r["kind"] == "other"},
                         {"VDOM root": "skipped", "VDOM DMZ": "skipped"})
        d = F.read(text, "hq", {"vdom": "DMZ"})
        self.assertEqual(d["vdom"], "DMZ")
        self.assertEqual(d["hostname"], "FGT-HQ")            # config global is shared by every VDOM
        self.assertEqual([i["name"] for i in d["interfaces"]], ["port10", "vlod1"])     # only 'set vdom "DMZ"'
        self.assertEqual([(r["id"], r["name"], r["src_if"], r["dst_if"]) for r in d["rules"]],
                         [("1", "Sede-verso-Web", ["vlod1"], ["port10"])])
        self.assertEqual([(r["dst"], r["interface"]) for r in d["routes"]], [("0.0.0.0/0", "vlod1")])
        self.assertEqual({a["name"] for a in d["addresses"]} >= {"DMZ-WEB01", "LAN-HQ"}, True)
        self.assertFalse(any(e for e in model.validate(d)))
        r = F.read(text, "hq", {"vdom": "root"})
        self.assertEqual(sorted(i["name"] for i in r["interfaces"]), ["ha1", "ha2", "mgmt"])
        self.assertEqual(r["rules"], [])
        bad = F.read(text, "hq", {"vdom": "NOPE"})
        self.assertEqual(bad["vdom"], "OFFICE")
        self.assertTrue(any("VDOM 'NOPE' is not in this file" in x for x in msgs(bad["notes"], "error")))
        one = F.read(ReadFocused.HEAD + ReadFocused.IFS, "x", {"vdom": "root"})          # single VDOM: root is fine
        self.assertNotIn("vdom", one)
        self.assertFalse(any(n["area"] == "vdom" for n in one["notes"]))
        self.assertTrue(any("single-VDOM" in x for x in msgs(F.read(ReadFocused.HEAD + ReadFocused.IFS, "x",
                                                                       {"vdom": "DMZ"})["notes"], "error")))

    def test_multivdom_interface_without_vdom_left_out(self):
        text = ("#config-version=FG100F-7.2.10-FW-build1706-240808:opmode=0:vdom=1:user=admin\nconfig vdom\nedit root\n"
                "next\nedit A\nnext\nend\nconfig global\nconfig system interface\n    edit \"port1\"\n        set vdom \"A\"\n"
                "        set ip 10.0.0.1 255.255.255.0\n    next\n    edit \"port9\"\n        set ip 10.9.0.1 255.255.255.0\n"
                "    next\nend\nend\nconfig vdom\nedit A\nconfig firewall policy\n    edit 1\n        set srcintf \"port1\"\n"
                "        set dstintf \"port9\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action accept\n"
                "        set schedule \"always\"\n        set service \"ALL\"\n    next\nend\nnext\nend\n")
        m = F.read(text)
        self.assertEqual((m["vdom"], [i["name"] for i in m["interfaces"]]), ("A", ["port1"]))
        self.assertFalse(m["rules"][0]["enabled"])           # port9 is not in VDOM A: rule disabled, not widened
        self.assertIn("port9 (interface not in this VDOM)", m["rules"][0]["disabled_why"])

    def test_hitcounts_cli(self):
        self.assertEqual(F.parse_hitcounts(IPROPE_7X), {"1": 5170, "2": 0, "11": 2316})
        self.assertEqual(F.parse_hitcounts(IPROPE_6X.encode()), {"2": 663, "5": 1})
        self.assertEqual(F.parse_hitcounts("idx:7\n"), {})   # cut off before its counters: no count, not 0

    def test_hitcounts_json_and_csv(self):
        self.assertEqual(F.parse_hitcounts(MONITOR_JSON), {"0": 0, "1": 5170, "11": 0})
        self.assertEqual(F.parse_hitcounts(GUI_CSV), {"1": 5170, "2": 0, "0": 0})        # empty cell (3) left out
        self.assertEqual(F.parse_hitcounts("ID,Name,Bytes\n1,a,0 B\n"), {})               # no Hit Count column
        self.assertEqual(F.parse_hitcounts(""), {})
        self.assertEqual(F.parse_hitcounts("{not json"), {})
        m = load("fgt72-hq-vdom.conf")                       # keys are the reader's rule ids
        self.assertTrue(set(F.parse_hitcounts(IPROPE_7X)) <= {r["id"] for r in m["rules"]})

    def test_hitcounts_vdoms_never_mix(self):
        multi = json.dumps([{"vdom": "OFFICE", "results": [{"policyid": 1, "hit_count": 7}]},
                            {"vdom": "root", "results": [{"policyid": 1, "hit_count": 0}, {"policyid": 2, "hit_count": 3}]}])
        self.assertEqual(F.parse_hitcounts(multi, "OFFICE"), {"1": 7})
        self.assertEqual(F.parse_hitcounts(multi, "root"), {"1": 0, "2": 3})
        self.assertRaisesRegex(ValueError, "VDOMs OFFICE, root", F.parse_hitcounts, multi)       # no VDOM given: refused
        self.assertRaisesRegex(ValueError, "not DMZ", F.parse_hitcounts, multi, "DMZ")
        two = IPROPE_6X + IPROPE_6X.replace("hit count:663", "hit count:0")                    # two VDOMs, none named
        self.assertRaisesRegex(ValueError, "Policy 2 has two", F.parse_hitcounts, two, "root")
        self.assertEqual(F.parse_hitcounts(IPROPE_6X * 2, "root"), {"2": 663, "5": 1})       # the same paste twice
        csv_ = "ID,VDOM,Hit Count\n1,OFFICE,7\n1,root,0\n"
        self.assertEqual(F.parse_hitcounts(csv_, "OFFICE"), {"1": 7})


# ---- IPv6, BGP and OSPF (docs/features-api.md "IPv6, dynamic routing and trust features") ---------------------------
V6 = os.path.join("extra", "ark-synthetic-ipv6-bgp-ospf.conf")      # syntax sources: docs/research/fortigate.md


class IPv6AndRouting(unittest.TestCase):
    def test_read_synthetic(self):
        m = load(V6)
        self.assertEqual(model.validate(m), [])
        self.assertEqual({i["name"]: i.get("ip6", "") for i in m["interfaces"]},
                         {"wan1": "2001:db8:100::2/64", "internal1": "2001:db8:1::1/64", "dmz": "2001:db8:2::1/64", "lo0": ""})
        a = {x["name"]: (x["type"], x["value"]) for x in m["addresses"]}
        self.assertEqual((a["pool6"], a["web6"], a["updates6"]), (("range", "2001:db8:2::100-2001:db8:2::1ff"),
                         ("host", "2001:db8:2::10"), ("fqdn", "updates.example.com")))
        self.assertEqual(a["LAN4_v6"], ("subnet", "2001:db8:4::/64"))       # same name as an IPv4 object: renamed
        g = {x["name"]: x["members"] for x in m["addr_groups"]}
        self.assertEqual((g["WEB"], g["WEB_v6"]), (["web4"], ["web6", "pool6"]))
        r = {x["id"]: x for x in m["rules"]}
        self.assertEqual((r["1"]["src"], r["1"]["dst"], r["1"]["nat"]), (["LAN4", "LAN6", "LAN4_v6"], ["all_v4", "all_v6"], True))
        self.assertEqual((r["2"]["src"], r["2"]["dst"], r["4"]["dst"], r["4"]["action"]), (["all_v6"], ["WEB_v6"], ["updates6"], "deny"))
        self.assertEqual([(x["dst"], x["gateway"], x["interface"], x["distance"]) for x in m["routes"]],
                         [("0.0.0.0/0", "198.51.100.1", "wan1", 10), ("::/0", "2001:db8:100::1", "wan1", 10),
                          ("2001:db8:50::/48", "2001:db8:2::254", "dmz", 20)])
        b = m["bgp"]
        self.assertEqual((b["asn"], b["router_id"], b["networks"], b["redistribute"]),
                         (65010, "10.255.255.1", ["10.1.0.0/24", "2001:db8:1::/64"], ["connected", "static"]))
        nb = {n["ip"]: n for n in b["neighbors"]}
        self.assertEqual(list(nb), ["198.51.100.1", "2001:db8:100::1", "10.255.255.2", "203.0.113.9"])
        self.assertEqual((nb["10.255.255.2"]["update_source"], nb["203.0.113.9"]["ebgp_multihop"], nb["203.0.113.9"]["shutdown"],
                          nb["198.51.100.1"]["description"], nb["2001:db8:100::1"]["remote_as"]), ("lo0", 3, True, "ISP-A", 64500))
        self.assertEqual(m["ospf"], {"router_id": "10.255.255.1", "passive": ["internal1"], "redistribute": ["static"],
                                     "areas": [{"id": "0.0.0.0", "networks": ["10.1.0.0/24"], "interfaces": []},
                                               {"id": "0.0.0.1", "networks": ["172.16.0.0/24"], "interfaces": []}]})
        self.assertNotIn("REDACTED", json.dumps(m))                      # the neighbor password is never read
        w = msgs(m["notes"], "warn")
        for s in ("198.51.100.1 uses a password", "route-map-in", "activate disable", "NAT66", "OSPFv3"):
            self.assertTrue(any(s in x for x in w), s)
        led = {(x["kind"], x["name"]): x["status"] for x in m["ledger"]}
        self.assertEqual((led[("nat", "web-nat66")], led[("ospf", "router ospf6")]), ("manual", "manual"))

    def test_read_bgp_ospf_fixtures(self):
        m = load("fgt72-hq-vdom.conf")
        self.assertEqual((m["bgp"]["asn"], m["bgp"]["neighbors"], m["bgp"]["networks"]), (65000, [], ["10.10.0.0/16", "172.16.10.0/24"]))
        led = {(x["kind"], x["name"]) for x in m["ledger"] if x["status"] == "manual"}
        self.assertTrue({("bgp", "neighbor-group SPOKES-WAN1"), ("bgp", "neighbor-range 1")} <= led, led)
        self.assertEqual((m["ospf"]["areas"], m["ospf"]["redistribute"]),
                         ([{"id": "0.0.0.0", "networks": ["10.10.254.0/29", "10.10.99.0/24"], "interfaces": []}], ["connected"]))
        self.assertTrue(any("default-information-originate" in x for x in msgs(m["notes"], "warn")))
        b = load(os.path.join("extra", "bf-bgp.conf"))["bgp"]
        self.assertEqual((b["asn"], [(n["ip"], n["remote_as"], n["update_source"]) for n in b["neighbors"]], b["networks"]),
                         (1, [("2.2.2.2", 1, "port1"), ("11.11.11.2", 4294967295, "")], ["3.3.3.0/24", "4.4.4.0/24"]))
        self.assertIsNone(load("fgt72-small.conf")["bgp"])

    def test_round_trip(self):
        m = load(V6)
        out = F.write(m, {"ifmap": ident(m), "keep_names": True})
        text = out["files"][0]["content"]
        d = closed_world(self, text, [i["name"] for i in m["interfaces"]])
        self.assertIn("config ipv6\n            set ip6-address 2001:db8:100::2/64\n        end", text)
        self.assertEqual({e.name for e in d["firewall address6"]}, {"LAN6", "LAN4_v6", "web6", "pool6", "updates6"})
        self.assertEqual([(e.name, e.get("member")) for e in d["firewall addrgrp6"]], [("WEB_v6", ["web6", "pool6"])])
        pol = {e.get1("name"): e for e in d["firewall policy"]}
        self.assertEqual(len(pol), 4)                                     # FortiOS 7 carries both families in one policy
        self.assertEqual((pol["web-in-dual"].get("dstaddr"), pol["web-in-dual"].get("dstaddr6")), (["WEB"], ["WEB_v6"]))
        self.assertIsNone(pol["web-in-v6"].get("srcaddr"))                # IPv6 only: no IPv4 address fields
        self.assertEqual(pol["lan-out-dual"].get1("nat"), "enable")       # FortiGate to FortiGate: same NAT as the source
        self.assertIn("config network6\n        edit 0\n            set prefix6 2001:db8:1::/64", text)
        self.assertIn('set passive-interface "internal1"', text)
        self.assertNotRegex(text, "REDACTED|password")
        back = F.read(renumber(text))
        key = lambda r: (r["name"], r["action"], r["src"], r["dst"], r["services"], r["nat"], r["log"])
        self.assertEqual([key(r) for r in back["rules"]], [key(r) for r in m["rules"]])
        ad = lambda mm: {(a["name"], a["type"], a["value"]) for a in mm["addresses"]}
        self.assertEqual(ad(back), ad(m))
        gr = lambda mm: {g["name"]: g["members"] for g in mm["addr_groups"]}
        self.assertEqual(gr(back), gr(m))
        rt = lambda mm: [(x["dst"], x["gateway"], x["interface"], x["distance"]) for x in mm["routes"]]
        self.assertEqual(rt(back), rt(m))
        i6 = lambda mm: {i["name"]: i.get("ip6") for i in mm["interfaces"]}
        self.assertEqual(i6(back), i6(m))
        self.assertEqual((back["bgp"], back["ospf"]), (m["bgp"], m["ospf"]))
        led = {(x["kind"], x["name"]): x["status"] for x in out["ledger"]}
        self.assertEqual((led[("bgp", "AS 65010")], led[("ospf", "OSPF")], led[("addr_group", "WEB_v6")],
                          led[("route", "::/0 via 2001:db8:100::1 on wan1")]), ("converted",) * 4)

    def test_mixed_families_from_another_vendor(self):
        m = mk(vendor="asa",
               interfaces=[model.iface("inside", ip="10.0.0.1/24", ip6="2001:db8:a::1/64"), model.iface("outside", ip="198.51.100.2/24")],
               addresses=[model.addr("h4", "host", "10.0.0.5"), model.addr("h6", "host", "2001:db8:a::5"),
                          model.addr("n6", "subnet", "2001:db8:b::/48"), model.addr("web", "fqdn", "example.com")],
               addr_groups=[{"name": "MIX", "members": ["h4", "h6"], "comment": ""}],
               rules=[model.rule(1, name="mix-out", src_if=["inside"], dst_if=["outside"], src=["MIX"], action="accept", nat=True),
                      model.rule(2, name="v4-to-v6", src_if=["inside"], dst_if=["outside"], src=["h4"], dst=["n6"], action="accept"),
                      model.rule(3, name="fqdn6", src_if=["inside"], dst_if=["outside"], src=["h6"], dst=["web"])],
               routes=[model.route("2001:db8:c::/48", "2001:db8:a::fe"), model.route("2001:db8:d::/48", "10.0.0.254")])
        out = F.write(m, {"ifmap": {"inside": {"port": "port1"}, "outside": {"port": "port2"}}, "keep_names": True})
        text = out["files"][0]["content"]
        d = closed_world(self, text, ["port1", "port2"])
        self.assertEqual([(e.name, e.get("member")) for e in d["firewall addrgrp"]], [("MIX", ["h4"])])
        self.assertEqual([(e.name, e.get("member")) for e in d["firewall addrgrp6"]], [("MIX", ["h6"])])
        pol = {e.get1("name"): e for e in d["firewall policy"]}
        self.assertEqual(set(pol), {"mix-out", "mix-out_v6", "fqdn6"})    # NAT only for IPv4: the IPv6 part on its own
        self.assertEqual((pol["mix-out"].get("srcaddr"), pol["mix-out"].get("srcaddr6"), pol["mix-out"].get1("nat")), (["MIX"], None, "enable"))
        self.assertEqual((pol["mix-out_v6"].get("srcaddr6"), pol["mix-out_v6"].get("dstaddr6"), pol["mix-out_v6"].get1("nat")), (["MIX"], ["all"], ""))
        self.assertEqual((pol["fqdn6"].get("dstaddr6"), pol["fqdn6"].get("dstaddr")), (["web"], None))
        self.assertEqual([e.get1("type") for e in d["firewall address6"] if e.name == "web"], ["fqdn"])
        self.assertEqual([(e.get1("dst"), e.get1("device")) for e in d["router static6"]], [("2001:db8:c::/48", "port1")])
        self.assertIn("set ip6-address 2001:db8:a::1/64", text)
        led = {(x["kind"], x["name"]): x["status"] for x in out["ledger"]}
        self.assertEqual((led[("addr_group", "MIX")], led[("rule", "1")], led[("rule", "2")],
                          led[("route", "2001:db8:d::/48 via 10.0.0.254 on -")]), ("changed", "changed", "skipped", "unsupported"))

    def test_routing_from_another_vendor(self):
        nb = lambda ip, ra, **kw: dict({"ip": ip, "remote_as": ra, "description": "", "update_source": "", "shutdown": False,
                                        "ebgp_multihop": 0}, **kw)
        m = mk(vendor="huawei", interfaces=[model.iface("GE0/0/1", ip="10.0.1.1/24"), model.iface("GE0/0/2", ip="10.0.2.1/24"),
                                            model.iface("LoopBack0", kind="loopback", ip="10.255.0.1/32")],
               bgp={"asn": "1.10", "router_id": "10.255.0.1", "redistribute": ["connected", "eigrp"],
                    "neighbors": [nb("10.0.1.2", 65001, description="peer", update_source="LoopBack0", ebgp_multihop=True),
                                  nb("10.0.2.2", "x"), nb("2001:db8::2", 65002)],
                    "networks": ["10.0.1.0/24", "2001:db8:1::/64", "bogus"]},
               ospf={"router_id": "", "passive": ["GE0/0/2", "Vlanif9"], "redistribute": ["static"],
                     "areas": [{"id": 0, "networks": ["2001:db8:5::/64"], "interfaces": ["GE0/0/1", "GE0/0/9"]},
                               {"id": "bad", "networks": [], "interfaces": []}]})
        out = F.write(m, {"ifmap": {"GE0/0/1": {"port": "port1"}, "GE0/0/2": {"port": "port2"}}})
        text = out["files"][0]["content"]
        closed_world(self, text, ["port1", "port2"])
        bgp, ospf = text[text.index("config router bgp"):text.index("config router ospf")], text[text.index("config router ospf"):]
        self.assertIn("set as 65546", bgp)                                # asdot 1.10 -> asplain
        self.assertIn('edit "10.0.1.2"\n            set remote-as 65001\n            set description "peer"\n'
                      '            set ebgp-enforce-multihop enable\n            set ebgp-multihop-ttl 255', bgp)
        self.assertIn('edit "2001:db8::2"', bgp)
        self.assertNotIn("10.0.2.2", bgp)
        self.assertNotIn("update-source", bgp)                            # LoopBack0 is not mapped
        self.assertIn("set prefix6 2001:db8:1::/64", bgp)
        self.assertNotIn('redistribute "eigrp"', bgp)                                  # no such FortiOS source
        self.assertIn("set prefix 10.0.1.0 255.255.255.0\n            set area 0.0.0.0", ospf)
        self.assertIn('set passive-interface "port2"', ospf)
        self.assertNotRegex(ospf, r"(?m)^ +set router-id")
        led = {(x["kind"], x["name"]): x["status"] for x in out["ledger"]}
        self.assertEqual((led[("bgp", "AS 1.10")], led[("bgp", "neighbor 10.0.1.2")], led[("bgp", "neighbor 10.0.2.2")],
                          led[("bgp", "neighbor 2001:db8::2")], led[("ospf", "OSPF")], led[("ospf", "area 0.0.0.0")]),
                         ("partial", "partial", "manual", "converted", "partial", "partial"))
        w = " ".join(msgs(out["notes"], "warn"))
        for s in ("update source LoopBack0 is not mapped", "network 'bogus'", "redistribution of 'eigrp'", "OSPFv3",
                  "interface GE0/0/9 (not mapped)", "passive interface Vlanif9", "area 'bad'", "router ID"):
            self.assertIn(s, w)
        self.assertTrue(any("redistribute6" in x for x in msgs(out["notes"], "info")))
        bad = F.write(mk(bgp={"asn": "0", "neighbors": []}), {"ifmap": {}})
        self.assertTrue(any("not a valid AS number" in x for x in msgs(bad["notes"], "error")))

    def test_other_vendors_to_fortigate(self):
        """Every fixture of the other vendors: closed world (IPv6 tables and routing included); BGP/OSPF written."""
        import migrate
        seen = {"address6": 0, "bgp": 0, "ospf": 0}
        for v in migrate.VENDORS:
            if v == "fortigate":
                continue
            for f in fixture_files(v):
                with open(f, "rb") as h:
                    data = h.read()
                m = migrate.read(v, data if v in migrate.BYTES_IN else data.decode("utf-8", "replace"), f)
                ifmap = ident(m, skip=())
                out = F.write(m, {"ifmap": ifmap})
                self.assertFalse([x for x in out["notes"] if x["area"] == "output" and "could not be written" in x["msg"]], f)
                text = out["files"][0]["content"]
                d = closed_world(self, text, [x["port"] for x in ifmap.values()])
                seen["address6"] += len(d.get("firewall address6", []))
                if m.get("bgp") and F._asplain(m["bgp"].get("asn")):
                    self.assertIn("config router bgp", text, f)
                    seen["bgp"] += 1
                if m.get("ospf"):
                    self.assertIn("config router ospf", text, f)
                    seen["ospf"] += 1
        self.assertTrue(all(seen.values()), seen)


class EquivalenceFindings(unittest.TestCase):
    """Equivalence sweep findings (tools/eq_sweep.py, 2026-12-06)."""
    def run_eq(self, path, target):
        import migrate, batch
        with open(os.path.join(HERE, "fixtures", *path.split("/")), "rb") as f:
            data = f.read()
        v = migrate.detect(data)
        m = migrate.read(v, data if v in migrate.BYTES_IN else batch.decode(data), os.path.basename(path))
        ifmap = batch.ifmap_for(m, target, {})
        r = migrate.run(m, target, ifmap, {})
        return m, r, migrate.equivalence(m, target, r["files"], ifmap, 2000, vdom=m.get("vdom") or "")["differences"]

    def policies(self, r):
        root = fgt.parse(r["files"][0]["content"])
        return {e.get1("name"): e for c in root.children if c.kind == "config" and c.name == "firewall policy"
                for e in c.edits()}

    def test_route_to_address_group_is_one_route_per_member(self):
        # FortiOS router static dstaddr takes an address or an address group (allow-routing); the VPN wizard writes a group
        m, r, diff = self.run_eq("fortigate/extra/lab-enterprise-hq-full.conf", "asa")
        routes = [(x["dst"], x["interface"]) for x in m["routes"]]
        self.assertIn(("10.10.10.0/24", "To-BR1"), routes)
        self.assertIn(("10.10.20.0/24", "To-BR1"), routes)
        self.assertTrue(any("blackhole" in x["reason"] for x in m["ledger"] if x["kind"] == "route"))   # route 3 stays a note
        import ipaddress
        br1 = [ipaddress.ip_network(n) for n in ("10.10.10.0/24", "10.10.20.0/24")]
        self.assertFalse([x for x in diff if ":" not in x["flow"]["dst"]
                          and any(ipaddress.ip_address(x["flow"]["dst"]) in n for n in br1)])

    def test_policy_family(self):
        # a policy matches only the families it names addresses for: 'all' in srcaddr/dstaddr is IPv4 (6.4.0)
        r = {x["id"]: x for x in load("fgt72-small.conf")["rules"]}
        self.assertEqual((r["6"].get("family"), r["9"].get("family"), r["20"].get("family")), (4, 4, 6))
        self.assertNotIn("family", {x["id"]: x for x in load(V6)["rules"]}["1"])      # both families: no key
        rule = lambda fam: model.rule(1, src_if=["in"], dst_if=["out"], action="accept", family=fam)
        for fam, want4, want6 in ((6, None, ["all"]), (4, ["all"], None), (None, ["all"], None)):
            m = mk(vendor="asa", interfaces=[model.iface("in"), model.iface("out")], rules=[rule(fam)])
            out = F.write(m, {"ifmap": {"in": {"port": "port1"}, "out": {"port": "wan1"}}})
            p = closed_world(self, out["files"][0]["content"], ["port1", "wan1"])["firewall policy"][0]
            self.assertEqual((p.get("srcaddr"), p.get("srcaddr6"), p.get("dstaddr6")), (want4, want6, want6), fam)

    def test_real_address_vips_only_for_asa_sources(self):
        # PAN-OS (and Sophos) rules match the pre-NAT address: adding the VIP of a NAT to the real address widened
        m, r, diff = self.run_eq("paloalto/extra/batfish-security-rules-original-flow.txt", "fortigate")
        self.assertEqual(diff, [])
        self.assertNotIn("TRANSLATE_2_TO_1", self.policies(r)["PERMIT_DST_1_id1"].get("dstaddr"))
        self.assertEqual(self.run_eq("sophos/sfos-synthetic-full.xml", "fortigate")[2], [])

    def test_vip_stand_in_is_not_written_as_an_address(self):
        # rule 3 names port-forward VIP HQ-Web-VIP-8080 with service ALL: a FortiGate policy matches only what the VIP
        # translates, so the reader's stand-in address (the extip) must not be added (it opened the extip on every port)
        m, r, diff = self.run_eq("fortigate/extra/lab-enterprise-hq-full.conf", "fortigate")
        dsts = [p.get("dstaddr") for p in self.policies(r).values() if "HQ-Web-VIP-8080" in (p.get("dstaddr") or [])]
        self.assertEqual(dsts, [["HQ-Web-VIP-8080"]])
        self.assertNotIn("HQ-Web-VIP-8080_2", r["files"][0]["content"])
        self.assertEqual(diff, [])
        # a port-changing forward: the policy names the mapped port (HTTP for 8080 -> 80) and keeps its VIP
        m = load("fgt72-small.conf")
        vip = next(n for n in m["nat"] if n["kind"] == "dnat" and n.get("orig_port"))
        m["nat"] = [dict(vip, orig_port="8080", trans_port="80")]
        m["rules"] = [model.rule(1, src_if=[vip["in_if"]], dst_if=["any"], dst=[vip["orig_dst"]], services=["HTTP"],
                                 action="accept", family=4)]
        m["services"].append(model.svc("HTTP", "tcp", [[80, 80]]))
        ports = sorted({i["name"] for i in m["interfaces"]})
        out = F.write(m, {"ifmap": {p: {"port": p} for p in ports}})
        p = closed_world(self, out["files"][0]["content"], ports)["firewall policy"][0]
        self.assertEqual(p.get("dstaddr"), [vip["orig_dst"]])

    def test_zone_member_reason_names_the_zone_rule(self):
        # port2/port3 mapped into target zone internal-zone: the reason must not send the engineer to the port map
        import migrate, batch
        m = load("fgt72-small.conf")
        ifmap, zof = batch.ifmap_for(m, "fortigate", {}), migrate._zones_of(m)
        for k, row in ifmap.items():
            if row.get("port") and zof.get(k):
                row["zone"] = zof[k]
        r = migrate.run(m, "fortigate", ifmap, {})
        row = next(x for x in r["ledger"] if x["kind"] == "rule" and x["name"] == "1")
        self.assertIn("(FortiOS refuses a zone member in a policy)", row["reason"])
        self.assertNotIn("not mapped", row["reason"])

    def test_failed_dnat_with_any_destination_keeps_dst_any_rules(self):
        m, r, diff = self.run_eq("paloalto/panos-batfish-destination-nat-brace.txt", "fortigate")
        self.assertEqual(self.policies(r)["PERMIT_ALL_id1"].get("dstaddr"), ["all"])
        self.assertTrue(any("NAT DEST_NAT_NAME1 not written" in x["msg"] for x in r["notes"]))
        self.assertEqual(diff, [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
