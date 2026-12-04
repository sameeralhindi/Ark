"""Tests for analyze.merge_suggestions and analyze.rule_diff (feature 7): python test_analyze_extra.py"""
import os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze, migrate, model


def rules_model():
    m = model.empty("fortigate", hostname="T")
    m["interfaces"] = [model.iface(p) for p in ("port1", "port2", "port3")]
    m["addresses"] = [model.addr("a1", "host", "10.1.0.1"), model.addr("a2", "host", "10.1.0.2")] + \
        [model.addr(f"s{i}", "host", f"10.2.0.{i}") for i in range(1, 5)]
    m["services"] = [model.svc("HTTPS", "tcp", [[443, 443]]), model.svc("SSH", "tcp", [[22, 22]])]
    R = lambda i, **kw: model.rule(i, **{"src_if": ["port1"], "dst_if": ["port2"], "src": ["a1"], "services": ["HTTPS"],
                                         "action": "accept", **kw})
    m["rules"] = [R(1, dst=["s1"]), R(2, dst=["s2"]),                       # next to each other: dst merge
                  R(3, src=["any"], dst=["s3"], action="deny"),               # decides s3 differently
                  R(4, dst=["s3"]),                                           # cannot move up past 3; 1+2 can move down
                  R(5, src=["any"], dst=["any"], services=["any"], action="deny"),   # blocks everything below it
                  R(6, dst=["s4"]),
                  R(7, src=["a2"], dst=["s4"]),                               # src merge with 6
                  R(8, dst=["s4"], services=["SSH"]),                         # services merge with 6, 7 in between
                  R(9, dst=["s1"], users=["bob"]),                            # users differ: never with 1
                  R(10, dst=["s2"], services=["SSH"], enabled=False),          # disabled: never
                  R(11, src_if=["port3"], dst=["s1"]),                        # other interface: never
                  R(12, src=["a2"], dst=["s1"], services=["SSH"])]            # differs in two fields from 1: never
    return m


class MergeSuggestions(unittest.TestCase):
    def test_groups(self):
        got, info = analyze.merge_suggestions(rules_model())
        self.assertFalse(info["limited"])
        self.assertEqual([(s["field"], s["rules"], s["at"]) for s in got],
                         [("dst", ["1", "2", "4"], "4"), ("src", ["6", "7"], "6"), ("services", ["6", "8"], "6")])
        dst = got[0]["merged"]
        self.assertEqual((dst["id"], dst["dst"], dst["src"], dst["services"]), ("4", ["s1", "s2", "s3"], ["a1"], ["HTTPS"]))
        self.assertIn("no rule between them", got[0]["why"])
        self.assertNotIn("no rule between them", got[1]["why"])
        self.assertEqual(got[1]["merged"]["src"], ["a1", "a2"])
        self.assertEqual(got[2]["merged"]["services"], ["HTTPS", "SSH"])

    def test_blocked_both_ways_and_any(self):
        m = rules_model()
        m["rules"][2]["dst"] = ["any"]                    # rule 3 now denies everything 1, 2 and 4 send
        got, _ = analyze.merge_suggestions(m)
        self.assertEqual([s["rules"] for s in got if s["field"] == "dst"], [["1", "2"]])
        m["rules"][1]["dst"] = ["any"]                    # joined with 'any' the merged rule is 'any'
        got, _ = analyze.merge_suggestions(m)
        self.assertEqual(next(s for s in got if s["field"] == "dst")["merged"]["dst"], ["any"])

    def test_same_outcome_between_does_not_block_and_unknown_overlaps(self):
        m = rules_model()
        m["rules"][2]["action"] = "accept"                # rule 3 now accepts too: 4 can move up
        got, _ = analyze.merge_suggestions(m)
        self.assertEqual(next(s for s in got if s["field"] == "dst")["at"], "1")
        m = rules_model()
        m["addresses"].append(model.addr("fq", "fqdn", "x.example.com"))
        m["rules"][2]["dst"] = ["fq"]                     # an FQDN may be any address: blocks both ways
        m["rules"][2]["src"] = ["a1"]
        got, _ = analyze.merge_suggestions(m)
        self.assertEqual([s["rules"] for s in got if s["field"] == "dst"], [["1", "2"]])

    def test_ports_and_negate(self):
        m = rules_model()
        m["rules"][2]["services"] = ["SSH"]               # rule 3 denies SSH only: HTTPS rules pass it both ways
        m["rules"][2]["dst"] = ["any"]
        got, _ = analyze.merge_suggestions(m)
        self.assertEqual(next(s for s in got if s["field"] == "dst")["rules"], ["1", "2", "4"])
        m["rules"][0]["dst_negate"] = m["rules"][1]["dst_negate"] = True
        got, _ = analyze.merge_suggestions(m)            # negated destinations are never joined
        self.assertFalse([s for s in got if s["field"] == "dst" and "1" in s["rules"]])

    def test_cap_and_budget(self):
        m = rules_model()
        self.assertTrue(analyze.merge_suggestions(m, cap=3)[1]["limited"])
        self.assertTrue(analyze.merge_suggestions(m, budget=-1)[1]["limited"])


def diff_model():
    m = model.empty("fortigate", hostname="T")
    m["interfaces"] = [model.iface(p) for p in ("port1", "port2", "port3")]
    m["zones"] = [{"name": "inside", "interfaces": ["port1", "port3"]}]
    m["addresses"] = [model.addr("h1", "host", "10.0.0.1")]
    m["addr_groups"] = [{"name": "g1", "members": ["h1"], "comment": ""}]
    m["services"] = [model.svc("s1", "tcp", [[8443, 8443]])]
    m["rules"] = [model.rule(1, name="web", src_if=["inside"], dst_if=["port2"], src=["h1"], dst=["g1"], services=["s1"],
                             action="accept"),
                  model.rule(2, name="old", action="deny"),
                  model.rule(3, name="off", src_if=["port2"], dst_if=["any"], action="accept")]
    return m


OUT = {"ledger": [{"kind": "rule", "name": "1", "status": "changed", "reason": "renamed", "action": "", "target": "web_1"},
                  {"kind": "rule", "name": "2", "status": "skipped", "reason": "engineer chose: do not migrate",
                   "action": "", "target": ""},
                  {"kind": "rule", "name": "3", "status": "disabled", "reason": "cannot be expressed",
                   "action": "Fix, then enable it.", "target": ""}],
       "renames": {"address": {"h1": "h1_2"}, "object": {"g1": "g1x"}, "service": {"s1": "s1_2"}, "rule": {"off": "off_x"}}}
IFMAP = {"port1": {"port": "Port1", "zone": "LAN", "nameif": "inside"}, "port2": {"port": "Port2", "zone": "WAN",
                                                                                  "nameif": "outside"},
         "port3": {"port": "", "zone": "LAN"}}


class RuleDiff(unittest.TestCase):
    def test_zone_target(self):
        d = {x["id"]: x for x in analyze.rule_diff(diff_model(), OUT, IFMAP, "sophos")}
        a = d["1"]["after"]
        self.assertEqual((a["name"], a["src_if"], a["dst_if"], a["src"], a["dst"], a["services"]),
                         ("web_1", ["LAN"], ["WAN"], ["h1_2"], ["g1x"], ["s1_2"]))    # port3: no port, not written
        self.assertEqual(d["1"]["before"]["src"], ["h1"])
        self.assertEqual(d["1"]["changed"], ["name", "src_if", "dst_if", "src", "dst", "services"])
        self.assertEqual((d["2"]["after"], d["2"]["status"], d["2"]["changed"]), (None, "skipped", []))
        self.assertEqual((d["3"]["after"]["enabled"], d["3"]["after"]["name"], d["3"]["todo"]), (False, "off_x", "Fix, then enable it."))
        self.assertEqual(d["3"]["changed"], ["name", "src_if", "enabled"])

    def test_port_targets_and_no_map(self):
        fgt = {x["id"]: x for x in analyze.rule_diff(diff_model(), OUT, IFMAP, "fortigate")}["1"]["after"]
        self.assertEqual((fgt["src_if"], fgt["dst_if"]), (["inside"], ["Port2"]))       # FortiGate keeps the zone
        asa = {x["id"]: x for x in analyze.rule_diff(diff_model(), OUT, IFMAP, "asa")}["1"]["after"]
        self.assertEqual((asa["src_if"], asa["dst_if"]), (["inside"], ["outside"]))
        raw = analyze.rule_diff(diff_model(), OUT)[0]["after"]
        self.assertEqual((raw["src_if"], raw["dst_if"]), (["inside"], ["port2"]))
        self.assertEqual(analyze.rule_diff(diff_model(), {})[0]["after"], None)          # no ledger row: not written

    def test_zone_members_once_and_split_names(self):
        both = dict(IFMAP, port3={"port": "Port3", "zone": "LAN"})                   # two members, one zone
        a = analyze.rule_diff(diff_model(), OUT, both, "sophos")[0]["after"]
        self.assertEqual(a["src_if"], ["LAN"])
        none = dict(IFMAP, port1={"port": "", "zone": "LAN"})                        # no member mapped
        self.assertEqual(analyze.rule_diff(diff_model(), OUT, none, "sophos")[0]["after"]["src_if"], ["inside (not mapped)"])
        out = dict(OUT, ledger=[dict(OUT["ledger"][0], target="web_nat, web_1")])    # one rule, two FortiGate policies
        a = analyze.rule_diff(diff_model(), out, IFMAP, "fortigate")[0]["after"]
        self.assertEqual((a["name"], a["also"]), ("web_nat", ["web_1"]))

    def test_real_run(self):
        f = os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml")
        with open(f, "rb") as fh:
            m = migrate.read("sophos", fh.read(), f)
        ifmap = migrate.default_ifmap(m, "huawei", [], suggest=True)
        r = migrate.run(m, "huawei", ifmap, {}, decisions={"2": "skip"})
        d = {x["id"]: x for x in analyze.rule_diff(m, r, ifmap, "huawei")}
        self.assertEqual(set(d), {str(x["id"]) for x in m["rules"]})
        self.assertEqual((d["1"]["after"]["src_if"], d["1"]["after"]["dst_if"]), (["trust"], ["untrust"]))
        self.assertNotIn(" ", d["1"]["after"]["name"])                               # Huawei names have no spaces
        self.assertEqual((d["2"]["after"], d["2"]["status"]), (None, "skipped"))


if __name__ == "__main__":
    unittest.main()
