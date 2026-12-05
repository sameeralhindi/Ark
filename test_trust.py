"""Tests for the trust features: simulate.py, limits.py, project.py, names.bulk_rename. python test_trust.py
Public fixtures only; never prints file content."""
import copy, ipaddress, os, sys, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze, limits, migrate, model, names, project, simulate
from model import addr, iface, rule, svc

FIX = lambda *p: os.path.join(HERE, "fixtures", *p)


def base():
    m = model.empty("fortigate", interfaces=[iface("port1", ip="10.1.0.1/24"), iface("port2", ip="192.0.2.1/24"),
                                             iface("port3", ip="10.2.0.1/24")],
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
        self.assertTrue(any(x["flow"]["dst_if"] == "port3" and x["after"]["rule"] == "v6" for x in d))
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
