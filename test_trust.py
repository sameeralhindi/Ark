"""Tests for the trust features: simulate.py, limits.py, project.py, names.bulk_rename. python test_trust.py
Public fixtures only; never prints file content."""
import copy, ipaddress, os, sys, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze, batch, limits, migrate, model, names, project, simulate
from model import addr, iface, rule, svc

FIX = lambda *p: os.path.join(HERE, "fixtures", *p)
IP = lambda v: (ipaddress.ip_address(v).version, int(ipaddress.ip_address(v)))


def fixture(*p):
    with open(FIX(*p), "rb") as f:
        data = f.read()
    v = migrate.detect(data)
    return migrate.read(v, data if v in migrate.BYTES_IN else batch.decode(data), p[-1])


def verdicts(m, flows):
    side = simulate._Side(m, [], "t")
    return [simulate._verdict(side, x)["rule"] + "/" + simulate._verdict(side, x)["action"]
            for x in simulate._decide(side, flows, side.tokens)]


def base():
    m = model.empty("fortigate", interfaces=[iface("port1", ip="10.1.0.1/24", ip6="2001:db8:1::1/64"),   # v6net routed
                                             iface("port2", ip="192.0.2.1/24"), iface("port3", ip="10.2.0.1/24")],
                    zones=[{"name": "LAN", "interfaces": ["port1", "port3"]}],
                    addresses=[addr("web", "host", "10.1.0.10"), addr("lan", "subnet", "10.1.0.0/24"),
                               addr("v6net", "subnet", "2001:db8:1::/64"), addr("v6host", "host", "2001:db8:1::5")],
                    addr_groups=[{"name": "grp", "members": ["web"], "comment": ""}],
                    services=[svc("HTTPS", "tcp", [[443, 443]]), svc("hi", "tcp", [[8000, 8100]])],
                    svc_groups=[{"name": "sg", "members": ["HTTPS", "hi"], "comment": ""}],
                    routes=[model.route("0.0.0.0/0", "192.0.2.254", "port2")])
    m["rules"] = [rule(1, name="deny-web", src_if=["port2"], dst_if=["LAN"], dst=["grp"], services=["HTTPS"]),
                  rule(2, name="allow-lan", src_if=["port2"], dst_if=["LAN"], dst=["lan"], services=["sg"], action="accept"),
                  rule(3, name="v6", src_if=["port2"], dst_if=["port1"], dst=["v6net"], services=["HTTPS"], action="accept"),
                  rule(4, name="not-web", src_if=["port1"], dst_if=["port2"], src=["web"], src_negate=True,
                       services=["HTTPS"], action="accept")]
    return m


def fam(v):
    try:
        return ipaddress.ip_address(v).version
    except ValueError:
        return 0


class Simulate(unittest.TestCase):
    def test_same_model_has_no_difference(self):
        m = base()
        r = simulate.equivalence(m, copy.deepcopy(m))
        self.assertGreater(r["checked"], 20)
        self.assertEqual(r["differences"], [])
        self.assertEqual(r["label"], "sampled, not exhaustive")

    def test_reordered_rules_show_deciding_rule_on_each_side(self):
        m, o = base(), base()
        o["rules"][0], o["rules"][1] = o["rules"][1], o["rules"][0]
        d = simulate.equivalence(m, o)["differences"]
        self.assertTrue(d)
        hit = [x for x in d if x["flow"]["dst"] == "10.1.0.10" and x["flow"]["port"] == 443]
        self.assertTrue(hit)
        self.assertEqual((hit[0]["before"]["rule"], hit[0]["before"]["action"]), ("deny-web", "deny"))
        self.assertEqual((hit[0]["after"]["rule"], hit[0]["after"]["action"]), ("allow-lan", "accept"))
        self.assertEqual(hit[0]["flow"]["src_if"], "port2")
        self.assertEqual(hit[0]["flow"]["dst_if"], "port1")         # the route (connected 10.1.0.0/24) picks the egress

    def test_interfaces_go_through_ifmap_and_zones(self):
        m, o = base(), base()
        ren = {"port1": "ethernet1/1", "port2": "ethernet1/2", "port3": "ethernet1/3"}
        o["interfaces"] = [dict(i, name=ren[i["name"]]) for i in o["interfaces"]]
        o["zones"] = [{"name": "trust", "interfaces": ["ethernet1/1", "ethernet1/3"]}]      # LAN under a new name
        for r in o["rules"]:
            r["src_if"], r["dst_if"] = [ren.get(x, "trust") for x in r["src_if"]], [ren.get(x, "trust") for x in r["dst_if"]]
        ifmap = {k: {"port": v} for k, v in ren.items()}
        self.assertEqual(simulate.equivalence(m, o, ifmap=ifmap)["differences"], [])
        o["rules"][2]["dst_if"] = ["ethernet1/3"]                  # the v6 rule now points the wrong way
        d = simulate.equivalence(m, o, ifmap=ifmap)["differences"]
        self.assertTrue(d and all("v6" in (x["before"]["rule"], x["after"]["rule"]) for x in d))
        self.assertTrue(any(x["flow"]["dst_if"] == "port1" and x["before"]["rule"] == "v6" for x in d))
        self.assertTrue(all(x["flow"]["dst_if"] == "port1" for x in d))      # the route picks the egress, not the rule
        self.assertTrue(all(fam(x["flow"]["dst"]) == 6 for x in d))

    def test_unmapped_interface_is_skipped_with_a_note(self):
        m, o = base(), base()
        m["rules"].append(rule(5, name="from-3", src_if=["port3"], dst_if=["port2"], action="accept"))
        o["interfaces"] = o["interfaces"][:2]                     # port3 is not on the new box
        o["zones"] = [{"name": "LAN", "interfaces": ["port1"]}]
        r = simulate.equivalence(m, o, ifmap={"port1": {"port": "port1"}, "port2": {"port": "port2"}})
        self.assertTrue(r["checked"])
        self.assertIn("Interface port3 is not mapped: flows through it were not checked.", r["skipped"])
        self.assertFalse(any("port3" in (x["flow"]["src_if"], x["flow"]["dst_if"]) for x in r["differences"]))

    def test_negation_and_families(self):
        m, o = base(), base()
        o["rules"][3]["src_negate"] = False                        # the writer lost the negation
        r = simulate.equivalence(m, o)
        d = [x for x in r["differences"] if "not-web" in (x["before"]["rule"], x["after"]["rule"])]
        self.assertTrue(d)
        self.assertTrue(any(x["flow"]["src"] == "10.1.0.10" and x["after"]["rule"] == "not-web" for x in d))
        o = base()
        del o["rules"][2]                                          # IPv6 rule not written
        d = simulate.equivalence(m, o)["differences"]
        self.assertTrue(d and all(x["before"]["rule"] == "v6" and x["after"]["rule"] == "(implicit deny)" for x in d))
        self.assertEqual(simulate._show((6, 0)), "::")

    def test_fixture_round_trip_never_mixes_families(self):
        with open(FIX("fortigate", "fgt72-small.conf"), encoding="utf-8") as f:
            src = migrate.read("fortigate", f.read(), "fgt72-small.conf")
        ifmap = migrate.default_ifmap(src, "paloalto", None, suggest=True)
        out = migrate.run(src, "paloalto", ifmap)
        om = migrate.read("paloalto", out["files"][0]["content"], "out")
        r = simulate.equivalence(src, om, 5000, ifmap)
        self.assertGreater(r["checked"], 50)
        for x in r["differences"]:
            f = x["flow"]
            fs, fd = fam(f["src"]), fam(f["dst"])
            self.assertFalse(fs and fd and fs != fd, f)
            self.assertFalse(f["proto"] == "icmp6" and 4 in (fs, fd), f)
            self.assertFalse(f["proto"] == "icmp" and 6 in (fs, fd), f)
            self.assertNotEqual(x["before"]["action"] == "accept", x["after"]["action"] == "accept")

    def test_asa_hairpin_and_same_security(self):
        # 08-cisco-asa-format.md: without same-security-traffic the ASA drops traffic back out its own interface
        # (intra-interface) and between equal levels (inter-interface), whatever the ACL says
        m = fixture("asa", "asa920-synthetic-ipv6-routing.cfg")
        hair = ("outside", "outside", IP("::"), IP("::"), "icmp6", 128)          # ::/0 routes back out outside
        into = ("outside", "inside", IP("::"), IP("2001:db8:40::1"), "icmp6", 128)
        self.assertEqual(verdicts(m, [hair, into]), ["(implicit deny)/deny", "OUTSIDE_IN-2/accept"])   # guessed ACE
        r = next(x for x in m["rules"] if x["name"] == "OUTSIDE_IN-2")
        r["dst_if"], r["guessed"] = ["any"], False                 # only the device setting can drop it now
        next(i for i in m["interfaces"] if i["name"] == "dmz")["level"] = 0      # = outside's level
        eq = ("outside", "dmz", IP("::"), IP("2001:db8:40::1"), "icmp6", 128)
        for ss, want in ((None, ["accept", "accept"]), ([], ["deny", "deny"]),
                         (["intra-interface"], ["accept", "deny"]), (["inter-interface"], ["deny", "accept"])):
            m.pop("same_security", None)
            if ss is not None:
                m["same_security"] = ss
            self.assertEqual([v.split("/")[1] for v in verdicts(m, [hair, eq])], want, ss)

    def test_unroutable_destination(self):
        m = fixture("fortigate", "extra", "bf-policy.conf")         # connected networks only, no default route
        o = copy.deepcopy(m)
        o["addresses"] += [addr("n3", "subnet", "10.0.3.0/24"), addr("n4", "subnet", "10.0.4.0/24")]
        next(x for x in o["rules"] if x["id"] == "2")["dst"] = ["n3", "n4"]     # the ASA writer's narrowing of 'any'
        r = simulate.equivalence(m, o)
        self.assertEqual(r["differences"], [])                     # exact for every routable flow
        self.assertGreater(r["checked"], 10)                       # 'any' is sampled behind port3/port4 instead
        m["addresses"].append(addr("far", "host", "198.51.100.9"))   # no route: the FortiGate drops it before policy
        m["rules"].insert(0, rule(99, src_if=["port1"], dst_if=["port3"], dst=["far"], action="accept"))
        r = simulate.equivalence(m, o)
        self.assertFalse([x for x in r["differences"] if x["flow"]["dst"] == "198.51.100.9"])
        self.assertTrue(any("no route" in s for s in r["skipped"]))
        m["interfaces"][0]["mode"] = "dhcp"                        # a DHCP default route may appear: checked again
        self.assertTrue([x for x in simulate.equivalence(m, o)["differences"] if x["flow"]["dst"] == "198.51.100.9"])

    def test_rule_family(self):
        # a FortiGate policy on IPv4 addresses (or 'all') never passes IPv6 (FortiOS 6.4.0 consolidated policy)
        m = base()
        m["rules"] = [rule(1, src_if=["port2"], dst_if=["port1"], action="accept", family=4),
                      rule(2, src_if=["port2"], dst_if=["port1"], action="deny")]
        f4 = ("port2", "port1", IP("192.0.2.9"), IP("10.1.0.9"), "tcp", 443)
        f6 = ("port2", "port1", IP("2001:db8:2::9"), IP("2001:db8:1::9"), "tcp", 443)
        self.assertEqual(verdicts(m, [f4, f6]), ["#1/accept", "#2/deny"])
        m["rules"][0]["family"] = 6
        self.assertEqual(verdicts(m, [f4, f6]), ["#2/deny", "#1/accept"])

    def test_route_learning_notes(self):
        # Sophos' 'export holds no dynamic routing' info note is not route learning: unrouted flows are skipped
        m = base()
        m["routes"] = []
        m["addresses"].append(addr("far", "host", "198.51.100.9"))
        m["rules"].insert(0, rule(99, src_if=["port1"], dst_if=["port2"], dst=["far"], action="accept"))
        o = copy.deepcopy(m)
        o["rules"].pop(0)
        far = lambda q: [x for x in q["differences"] if x["flow"]["dst"] == "198.51.100.9"]
        m["notes"] = [{"level": "info", "area": "routes", "msg": "The Sophos export holds no dynamic routing (OSPF, BGP, "
                                                                  "RIP live in the routing console)."}]
        self.assertFalse(far(simulate.equivalence(m, o)))
        m["notes"][0]["msg"] = "Rules here use BGP/OSPF, but the Sophos export holds no dynamic routing."
        self.assertTrue(far(simulate.equivalence(m, o)))

    def test_eui64_connected_network_routes_by_its_interface(self):
        # ASA reader: an EUI-64 interface's connected /64 is Iface net6 (address unknown), more specific than a route
        m = base()
        m["interfaces"][2]["net6"] = "2001:db8:3::/64"
        m["routes"].append(model.route("2001:db8::/32", "2001:db8:1::fe", "port1"))
        eg = simulate._egress(simulate._Side(m, [], "t"))
        self.assertEqual(eg(IP("2001:db8:3::9")), (64, "port3"))

    def test_port_forward_translates_only_its_ports(self):
        m = fixture("fortigate", "extra", "lab-enterprise-hq-full.conf")      # VIP 203.0.113.6 tcp/8080 -> :80
        eg, vip, out = simulate._egress(simulate._Side(m, [], "t")), IP("203.0.113.6"), IP("203.0.113.7")
        self.assertEqual(eg(vip, ("tcp", 8080))[1], "HQServersVLAN20")
        self.assertIs(eg(vip, ("tcp", 443)), False)                # port1's own address, not forwarded: local-in
        v = verdicts(m, [("port1", "HQServersVLAN20", out, vip, "tcp", 8080), ("port1", "port1", out, vip, "tcp", 443)])
        self.assertEqual(v[0], "WAN-to-HQ-Web-Server/accept")
        self.assertNotEqual(v[1], "WAN-to-HQ-Web-Server/accept")   # the policy's VIP matches translated traffic only
        hw = fixture("huawei", "usg6650-synthetic-full.cfg")      # nat server on the interface address (Mail_IF)
        if0 = next(i["ip"] for i in hw["interfaces"] if i["name"] == "GigabitEthernet1/0/0").split("/")[0]
        for m, pub, real, port, other in ((fixture("sophos", "sfos-synthetic-full.xml"), "203.0.113.2", "Port3", 443, 80),
                                          (fixture("huawei", "extra", "ensp-fw-ethtrunk-natpool.cfg"), "109.1.1.15",
                                           "GigabitEthernet1/0/2", 80, 443), (hw, if0, "GigabitEthernet1/0/1.20", 25, 80)):
            eg = simulate._egress(simulate._Side(m, [], "t"))
            self.assertEqual(eg(IP(pub), ("tcp", port))[1], real, pub)
            for sv in (("tcp", other), ("icmp", 8)):
                h = eg(IP(pub), sv)
                self.assertFalse(h and h[1] == real, (pub, sv))

    def test_fqdn_destination_is_an_internet_host(self):
        m = fixture("sonicwall", "ark-synthetic-sonicos7.exp")
        flows, _ = simulate._flows(simulate._Side(m, [], "s"), simulate._Side(m, [], "o"), None, 2000)
        fq = [f for f in flows if f[3][0] == "fqdn"]
        self.assertTrue(fq and all(f[1] == "X1" for f in fq))     # leaves by the default route, as an internet host
        m["addresses"].append(addr("net_out", "range", "128.0.0.0-255.255.255.255"))   # holds the stand-in
        next(x for x in m["rules"] if x["name"] == "LAN to Internet")["dst"] = ["net_out"]
        self.assertEqual(verdicts(m, [("X0", "X1", IP("192.168.10.5"), ("fqdn", "updates.example.com"), "tcp", 443)]),
                         ["LAN to Internet/accept"])

    def test_vlan_mapped_as_parent_dot_vlan(self):
        src = fixture("huawei", "usg6650-synthetic-full.cfg")
        out = model.empty("sonicwall", interfaces=[iface("X0:V20", kind="vlan", parent="X0", vlan=20, zone="DMZ")])
        _, mapped = simulate._flows(simulate._Side(src, [], "s"), simulate._Side(out, [], "o"),
                                    {"GigabitEthernet1/0/1.20": {"port": "X0.20", "zone": "dmz"}}, 0)
        self.assertTrue({"X0:V20", "DMZ"} <= mapped("GigabitEthernet1/0/1.20"))   # the writer's interface and zone

    def test_fragment_without_interfaces_uses_its_zones(self):
        m = fixture("sophos", "sfos-sfoslint-rules.xml")           # zones without members, no interfaces
        o = copy.deepcopy(m)
        next(x for x in o["rules"] if x["name"] == "Regola senza zona")["src_if"] = [z["name"] for z in o["zones"]]
        r = simulate.equivalence(m, o)                             # 'any' written as every zone (SonicWall writer)
        self.assertGreater(r["checked"], 0)
        self.assertEqual(r["differences"], [])

    def test_speed_5000_flows_2000_rules(self):
        m = model.empty("fortigate", interfaces=[iface("a", ip="10.0.0.1/8"), iface("b", ip="172.16.0.1/12")])
        for i in range(2000):
            m["addresses"] += [addr(f"s{i}", "subnet", f"10.{i // 256}.{i % 256}.0/24"),
                               addr(f"d{i}", "host", f"172.16.{i // 256}.{i % 256}")]
            m["services"].append(svc(f"p{i}", "tcp", [[1000 + i, 1000 + i + (i % 7)]]))
            m["rules"].append(rule(i, name=f"r{i}", src_if=["a"], dst_if=["b"], src=[f"s{i}"], dst=[f"d{i}"],
                                   services=[f"p{i}"], action="accept" if i % 3 else "deny"))
        o = copy.deepcopy(m)
        o["rules"].reverse()
        t = time.time()
        r = simulate.equivalence(m, o, 5000)
        self.assertEqual(r["checked"], 5000)
        self.assertLess(time.time() - t, 10)


class Limits(unittest.TestCase):
    def test_known_models(self):
        m = model.empty("fortigate", rules=[{}] * 2500, vpns=[{}] * 10)
        rows = {r["item"]: r for r in limits.check(m, "fortigate", "FGT60F")}
        self.assertNotIn("model", rows)
        self.assertEqual((rows["policies"]["limit"], rows["policies"]["level"]), (2000, "error"))
        self.assertEqual(rows["ipsec_tunnels"]["level"], "ok")
        self.assertIn("FG-60F-DAT", rows["policies"]["note"])
        m["rules"] = [{}] * 9500
        for name in ("FortiGate-100F", "FG100E", "FG121G", "FGT_201F"):
            self.assertEqual({r["item"]: r["level"] for r in limits.check(m, "fortigate", name)}["policies"], "warn", name)
        self.assertEqual(limits.lookup("fortigate", "FG1000F")[0], "*")            # 100F must not match 1000F
        sw = model.empty("sonicwall", vpns=[{}] * 120)
        self.assertEqual({r["item"]: r["level"] for r in limits.check(sw, "sonicwall", "TZ 470")}["ipsec_tunnels"], "ok")
        self.assertEqual({r["item"]: r["level"] for r in limits.check(sw, "sonicwall", "TZ370")}["ipsec_tunnels"], "error")

    def test_unknown_model_and_unpublished_vendor(self):
        m = model.empty("asa", vpns=[{}] * 80)
        rows = limits.check(m, "asa", "ASA")
        self.assertEqual((rows[0]["item"], rows[0]["level"]), ("model", "info"))
        self.assertIn("unknown model", rows[0]["note"])
        self.assertEqual({r["item"]: r["level"] for r in rows}["ipsec_tunnels"], "warn")   # default: warn, not error
        rows = limits.check(model.empty("sophos", rules=[{}] * 99999), "sophos", "XGS 2100")
        self.assertEqual([r["item"] for r in rows], ["model"])
        self.assertTrue(all(isinstance(v, int) or k == "source"
                            for t in limits.LIMITS.values() for row in t.values() for k, v in row.items()))
        self.assertTrue(all(row.get("source") for t in limits.LIMITS.values() for row in t.values()))   # every number cited


@unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows only")
class Project(unittest.TestCase):
    STATE = {"source": b"\x00config\xff" * 50, "ifmap": {"port1": {"port": "ethernet1/1"}}, "opts": {"x": [1, 2.5, None]},
             "vpn_keys": {"t1": "secret"}, "decisions": [{"vpn_keys": "x", "keep": True}], "hits": {"1": 5}}

    def test_round_trip_without_secrets(self):
        blob = project.save(self.STATE)
        self.assertTrue(blob.startswith(b"ARKPROJ1"))
        self.assertNotIn(b"ethernet1/1", blob)                     # encrypted, not just compressed
        back = project.load(blob)
        self.assertEqual(back["source"], self.STATE["source"])
        self.assertEqual(back["ifmap"], self.STATE["ifmap"])
        self.assertEqual(back["opts"], self.STATE["opts"])
        self.assertNotIn("vpn_keys", back)
        self.assertEqual(back["decisions"], [{"keep": True}])

    def test_password_and_errors(self):
        blob = project.save(self.STATE, password="pa55")
        self.assertEqual(project.load(blob, "pa55")["hits"], {"1": 5})
        with self.assertRaisesRegex(ValueError, "password"):
            project.load(blob)
        with self.assertRaisesRegex(ValueError, "Wrong password"):
            project.load(blob, "nope")
        with self.assertRaisesRegex(ValueError, "not an Ark project"):
            project.load(b"PK\x03\x04junk")
        bad = bytearray(project.save({"a": 1}))
        bad[-5] ^= 0xFF
        with self.assertRaises(ValueError):
            project.load(bytes(bad))

    def test_other_user_or_pc_message(self):
        real = project._dpapi
        project._dpapi = lambda data, ent, protect: (None, project.NTE_BAD_KEY_STATE)
        try:
            with self.assertRaisesRegex(ValueError, "another Windows user or on another PC"):
                project.load(project.MAGIC + b"-" + b"\x00" * 40)
        finally:
            project._dpapi = real


class BulkRename(unittest.TestCase):
    def model(self):
        m = base()
        m["nat"] = [model.nat("vip1", "dnat", orig_dst="web", trans_dst="lan")]
        m["addresses"].append(addr("vip1", "host", "192.0.2.10"))
        m["vpns"] = [{"name": "t", "local": ["lan"], "remote": ["v6net"], "pairs": [["lan", "v6net"]]}]
        m["routes"].append(model.route("lan", "", "port1"))
        return m

    def test_prefix_rewrites_every_reference_and_undo(self):
        m, hist = self.model(), []
        before = copy.deepcopy(m)
        mp = names.bulk_rename(m, "address", "prefix", "h_", history=hist)
        self.assertEqual(mp, {"web": "h_web", "lan": "h_lan", "v6net": "h_v6net", "v6host": "h_v6host"})   # not the VIP
        self.assertEqual(m["rules"][1]["dst"], ["h_lan"])
        self.assertEqual(m["rules"][3]["src"], ["h_web"])
        self.assertEqual(m["addr_groups"][0]["members"], ["h_web"])
        self.assertEqual((m["nat"][0]["orig_dst"], m["nat"][0]["trans_dst"]), ("h_web", "h_lan"))
        self.assertEqual((m["vpns"][0]["local"], m["vpns"][0]["pairs"]), (["h_lan"], [["h_lan", "h_v6net"]]))
        self.assertEqual(m["routes"][1]["dst"], "h_lan")
        self.assertEqual(m["renames"]["address"]["web"], "h_web")
        self.assertEqual(hist[-1]["renamed"]["map"], mp)
        analyze.undo(m, hist)
        self.assertEqual(m, before)

    def test_modes_clashes_and_limits(self):
        m = self.model()
        m["addresses"].append(addr("WEB", "host", "10.1.0.11"))
        mp = names.bulk_rename(m, "address", "upper", only=["web", "lan"])
        self.assertEqual(mp, {"web": "WEB_2", "lan": "LAN"})     # WEB exists (case-insensitive): fit() adds _2
        mp = names.bulk_rename(m, "address", "lower", only=["LAN"])
        self.assertEqual(mp, {"LAN": "lan"})                      # a case change never clashes with itself
        mp = names.bulk_rename(m, "service", "regex", r"^(\w+)$", r"svc-\1")
        self.assertEqual(mp, {"hi": "svc-hi"})                    # HTTPS is a built-in name: never renamed
        self.assertEqual(m["svc_groups"][0]["members"], ["HTTPS", "svc-hi"])
        self.assertEqual(m["rules"][1]["services"], ["sg"])
        mp = names.bulk_rename(m, "address", "suffix", "x" * 100, only=["lan"])
        self.assertEqual(len(mp["lan"]), names.limit("fortigate", "address"))
        self.assertEqual(names.bulk_rename(m, "rule", "replace", "-", "_"),
                         {"deny-web": "deny_web", "allow-lan": "allow_lan", "not-web": "not_web"})
        with self.assertRaises(ValueError):
            names.bulk_rename(m, "address", "regex", "(")
        with self.assertRaises(ValueError):
            names.bulk_rename(m, "address", "shout")
        with self.assertRaises(ValueError):
            names.bulk_rename(m, "zone", "upper")


if __name__ == "__main__":
    unittest.main()
