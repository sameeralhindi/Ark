"""Tests for the official-tool features (names, analyze, support, ledger, reports, endpoints): python test_features.py
Uses fixtures/ always and the real backups in samples/ when present. Never prints file content, keys or ENC values."""
import base64, copy, csv, datetime, glob, http.client, io, json, os, sys, threading, unittest, zipfile
from http.server import ThreadingHTTPServer
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze, batch, migrate, model, names, report, support

FIX = lambda *p: os.path.join(HERE, "fixtures", *p)


def raw(path):
    with open(path, "rb") as f:
        return f.read()


def fixtures(vendor, extra=True):
    """Config files of one vendor's fixture folder (READMEs and source notes left out); extra: sub-folders too."""
    return sorted(f for f in glob.glob(FIX(vendor, "**", "*") if extra else FIX(vendor, "*"), recursive=extra)
                  if os.path.isfile(f) and not f.lower().endswith(".md"))


def small():
    m = model.empty("fortigate", hostname="T")
    m["interfaces"] = [model.iface("port1", ip="10.0.0.1/24"), model.iface("port2", ip="192.0.2.1/24")]
    m["addresses"] = [model.addr("h1", "host", "10.0.0.5"), model.addr("h2", "subnet", "10.0.0.5/32"),
                      model.addr("h3", "host", "10.0.0.6"), model.addr("net", "subnet", "10.0.0.0/24"),
                      model.addr("a1", "host", "10.9.9.1"), model.addr("a2", "host", "10.9.9.2")]
    m["addr_groups"] = [{"name": "g1", "members": ["h1", "h3"], "comment": ""}, {"name": "g2", "members": ["h2", "h3"], "comment": ""},
                        {"name": "gA", "members": ["a1"], "comment": ""}, {"name": "gB", "members": ["gA"], "comment": ""},
                        {"name": "gC", "members": ["a2"], "comment": ""}, {"name": "gE", "members": [], "comment": ""}]
    m["services"] = [model.svc("s1", "tcp", [[443, 443]]), model.svc("s2", "tcp", [[443]]), model.svc("s3", "tcp", [[22, 22]]),
                     model.svc("HTTP", "tcp", [[80, 80]]), model.svc("web", "tcp", [[80, 443]])]
    m["svc_groups"] = [{"name": "sg", "members": ["s2", "s3"], "comment": ""}]
    R = lambda i, **kw: model.rule(i, **{"src_if": ["port1"], "dst_if": ["port2"], **kw})
    m["rules"] = [R(1, dst=["net"], action="accept"),
                  R(2, dst=["h2"], services=["s1"], action="deny"),            # shadowed by 1
                  R(3, dst=["g2"], services=["sg"], action="accept"),          # redundant (1 covers it)
                  R(4, dst=["gC"], enabled=False, action="accept"),
                  R(5, src_if=["port2"], dst_if=["port1"], dst=["net", "h1"], services=["web", "s1"], action="accept"),
                  R(6, src_if=["port2"], dst_if=["port1"], dst=["a2"], services=["s3"], action="accept"),
                  R(7, src_if=["port2"], dst_if=["port1"], dst=["a2"], services=["s1"], action="accept"),       # mergeable with 6
                  R(8, src_if=["port2"], dst_if=["port1"], dst=["gE"], action="deny"),
                  R(10, dst=["a2"], action="accept", schedule="old")]
    m["nat"] = [model.nat("vip1", "dnat", orig_dst="h2", trans_dst="h3")]
    return m


class Names(unittest.TestCase):
    def test_limits_and_rules(self):
        self.assertEqual(names.fit("fortigate", "address", "web", set()), ("web", None))
        n, why = names.fit("fortigate", "interface", "VeryLongInterfaceName1", set())
        self.assertEqual((len(n), n[-4:]), (15, "ame1"))
        self.assertIn("too long (22 > 15)", why)
        taken = set()
        a, b = names.fit("fortigate", "interface", "Server-Group-Number-12", taken)[0], names.fit("fortigate", "interface", "Server-Group-Number-13", taken)[0]
        self.assertNotEqual(a, b)
        x, y = names.fit("sophos", "address", "A" * 70 + "x", taken)[0], names.fit("sophos", "address", "A" * 70 + "y", taken)
        self.assertEqual((len(x), len(y[0]), y[0][-2:]), (60, 60, "_2"))
        self.assertIn("name clash", y[1])
        self.assertEqual(names.fit("sophos", "address", "a,b/c", set())[0], "a_b_c")
        self.assertEqual(names.fit("sophos", "service", "S" * 55, set())[0], "S" * 50)
        t = {"web"}
        self.assertEqual(names.fit("fortigate", "address", "WEB", t)[0], "WEB_2")
        self.assertEqual(names.fit("asa", "nameif", "in side", set())[0], "in_side")
        self.assertEqual(names.fit("fortigate", "rule", "P" * 40, set()), names.fit("fortigate", "rule", "P" * 40, set()))

    def test_records_rename(self):
        m = model.empty("sophos")
        names.fit("sophos", "address", "x#1", set(), m)
        self.assertEqual(m["renames"], {"address": {"x#1": "x_1"}})
        self.assertEqual(m["ledger"][0]["status"], "changed")


class Analyze(unittest.TestCase):
    def test_unreferenced_transitive(self):
        u = {(x["kind"], x["name"]) for x in analyze.unreferenced(small())}
        self.assertTrue({("addr_group", "gB"), ("addr_group", "gA"), ("address", "a1")} <= u)
        self.assertFalse({("address", "a2"), ("addr_group", "gC"), ("address", "h2"), ("service", "HTTP")} & u)

    def test_duplicates_merge_undo(self):
        m = small()
        before, probs = copy.deepcopy(m), model.validate(m)
        d = {x["kind"]: x for x in analyze.duplicates(m)}
        self.assertEqual(sorted(d["address"]["names"]), ["h1", "h2"])
        self.assertEqual(d["address"]["keep"], "h2")                        # most referenced
        self.assertEqual(sorted(d["service"]["names"]), ["s1", "s2"])
        hist = []
        done, skipped = analyze.merge(m, [{"kind": "address", "keep": "h1", "remove": ["h2"]},
                                          {"kind": "service", "keep": "s1", "remove": ["s2"]}], hist)
        self.assertEqual(model.validate(m), probs)
        self.assertNotIn("h2", json.dumps(m["rules"]) + json.dumps(m["addr_groups"]) + json.dumps(m["nat"]))
        self.assertEqual(m["nat"][0]["orig_dst"], "h1")
        self.assertIn({"kind": "address", "name": "h2", "status": "skipped", "reason": "merged into h1", "action": "",
                       "target": "h1", "line": None}, m["ledger"])
        g = [x for x in analyze.duplicates(m) if x["kind"] == "addr_group"]
        self.assertEqual(sorted(g[0]["names"]), ["g1", "g2"])              # equal once h2 became h1
        analyze.merge(m, [{"kind": "addr_group", "keep": "g1", "remove": ["g2"]}], hist)
        self.assertEqual(model.validate(m), probs)
        analyze.undo(m, hist)
        analyze.undo(m, hist)
        self.assertEqual(m, before)
        with self.assertRaises(ValueError):
            analyze.undo(m, hist)
        with self.assertRaises(ValueError):
            analyze.merge(m, [{"kind": "service", "keep": "web", "remove": ["HTTP"]}], hist)     # built-in
        with self.assertRaises(ValueError):
            analyze.merge(m, [{"kind": "address", "keep": "h1", "remove": ["nope"]}], hist)

    def test_vip_port_forwards_are_not_overlap(self):
        m = small()
        m["addresses"] += [model.addr("vip80", "host", "192.0.2.10"), model.addr("vip443", "host", "192.0.2.10")]
        m["nat"] += [model.nat("vip80", "dnat", orig_dst="vip80", trans_dst="h3", proto="tcp", orig_port="80", trans_port="80"),
                     model.nat("vip443", "dnat", orig_dst="vip443", trans_dst="h3", proto="tcp", orig_port="443", trans_port="443")]
        m["rules"] = [model.rule(20, src_if=["port2"], dst_if=["port1"], dst=["vip80", "vip443"], action="accept"),
                      model.rule(21, src_if=["port2"], dst_if=["port1"], dst=["vip80"], action="accept"),
                      model.rule(22, src_if=["port2"], dst_if=["port1"], dst=["vip443"], action="accept")]
        f, _ = analyze.rules(m)
        self.assertFalse([x for x in f if x["type"] == "overlap"])
        self.assertEqual({(x["type"], x["rule"]) for x in f if x["type"] in ("redundant", "shadowed")},
                         {("redundant", "21"), ("redundant", "22")})            # rule 20 holds both; 21 does not hide 22

    def test_merge_counts_a_name_once(self):
        done, _ = analyze.merge(small(), [{"kind": "address", "keep": "h1", "remove": ["h2", "h2"]}], [])
        self.assertEqual(done[0]["removed"], ["h2"])

    def test_group_inside_itself_skipped(self):
        m = small()
        m["addr_groups"] += [{"name": "outer", "members": ["inner"], "comment": ""}, {"name": "inner", "members": ["a1"], "comment": ""}]
        done, skipped = analyze.merge(m, [{"kind": "addr_group", "keep": "outer", "remove": ["inner"]}], [])
        self.assertEqual(done, [])
        self.assertTrue(skipped)

    def test_rule_findings(self):
        f, info = analyze.rules(small(), today=datetime.date(2026, 1, 1), schedules={"old": {"end": "2020-05-01"}})
        got = {(x["type"], x["rule"], x["base"]) for x in f}
        for want in (("shadowed", "2", "1"), ("redundant", "3", "1"), ("disabled", "4", ""), ("expired", "10", ""),
                     ("mergeable", "7", "6"), ("empty", "8", "")):
            self.assertIn(want, got)
        self.assertTrue(any(t == "overlap" and r == "5" for t, r, _ in got))
        self.assertFalse(info["limited"])
        _, info = analyze.rules(small(), cap=3)
        self.assertTrue(info["limited"])

    def test_analysis_workbook(self):
        import openpyxl, report
        m = small()
        wb = openpyxl.load_workbook(io.BytesIO(report.analysis_workbook(analyze.analyze(m), m)))
        self.assertEqual(wb.sheetnames, ["Summary", "Detail"])
        summ = {r[0]: r[1] for r in wb["Summary"].iter_rows(min_row=2, values_only=True)}
        self.assertEqual((summ["shadowed"], summ["redundant"]), (1, 1))
        det = [r for r in wb["Detail"].iter_rows(min_row=2, values_only=True) if r[0] == "3" and r[2] == "redundant"][0]
        self.assertEqual((det[3], det[10], det[11]), ("1", "h2 h3", "s2 s3"))       # base rule; groups expanded to members

    def test_diff_and_delta(self):
        a, b = small(), small()
        b["addresses"][0]["value"] = "10.0.0.50"
        b["addresses"].append(model.addr("new", "host", "10.1.1.1"))
        b["addresses"] = [x for x in b["addresses"] if x["name"] != "a1"]
        b["addr_groups"] = [g for g in b["addr_groups"] if g["name"] != "gA"]
        b["addr_groups"][[g["name"] for g in b["addr_groups"]].index("gB")]["members"] = []
        b["rules"] = [b["rules"][1], b["rules"][0]] + b["rules"][2:] + [model.rule(9, dst=["new"], action="accept")]
        rows, counts = analyze.diff(a, b)
        st = {(x["kind"], x["key"]): x["status"] for x in rows}
        self.assertEqual(st[("address", "h1")], "changed")
        self.assertEqual(st[("address", "new")], "added")
        self.assertEqual(st[("address", "a1")], "deleted")
        self.assertEqual(st[("rule", "9")], "added")
        self.assertIn("moved", {st.get(("rule", "1")), st.get(("rule", "2"))})
        ch = next(x for x in rows if x["key"] == "h1")["fields"]
        self.assertEqual(ch, [{"field": "value", "was": "10.0.0.5", "now": "10.0.0.50"}])
        sub, dels = analyze.delta(a, b, [["rule", "9"], ["address", "a1"]])
        self.assertEqual([r["id"] for r in sub["rules"]], ["9"])
        self.assertTrue(next(x for x in sub["addresses"] if x["name"] == "new")["exists"])
        self.assertEqual([d["key"] for d in dels], ["a1"])
        self.assertIn('delete "a1"', analyze.deletions_text(dels, "fortigate"))


class Support(unittest.TestCase):
    def test_table_shape(self):
        feats = [f for f, _, _ in support.SUPPORT[support.PAIRS[0]]]
        for p in support.PAIRS:
            self.assertEqual([f for f, _, _ in support.SUPPORT[p]], feats)
            self.assertTrue(all(s in (support.S, support.P, support.M, support.N) for _, s, _ in support.SUPPORT[p]))
            self.assertTrue(all(d for _, s, d in support.SUPPORT[p] if s != support.N), p)
        rows = support.rows("fortigate", "sophos")
        self.assertTrue(rows and all(r["count"] is None for r in rows))
        with self.assertRaises(ValueError):
            support.rows("asa", "bogus")
        self.assertEqual(len(support.PAIRS), 36)                                   # every pair of the 6 vendors, X -> X too
        self.assertEqual(set(support.PAIRS), {(s, t) for s in migrate.VENDORS for t in migrate.VENDORS})
        self.assertEqual(set(support.VENDORS), set(migrate.VENDORS))
        st = lambda s, t, f: next(x[1] for x in support.SUPPORT[(s, t)] if x[0] == f)
        self.assertEqual(st("huawei", "sonicwall", "IPsec site-to-site"), support.P)          # SonicWall writes site-to-site
        self.assertEqual(st("sonicwall", "sophos", "IPsec site-to-site"), support.P)
        self.assertEqual(st("sonicwall", "paloalto", "Aggregates"), support.N)               # SonicWall reads no LAG
        self.assertEqual(st("paloalto", "huawei", "Schedules"), support.M)                   # Huawei disables those rules
        for (s, t), tab in support.SUPPORT.items():                                # a pair is never better than its reader
            if (s, t) not in support._HAND:
                for f, status, _ in tab:
                    self.assertLessEqual(support._RANK[support._RD[f][support.VENDORS.index(s)][0]], support._RANK[status],
                                         (s, t, f)) if (s, t, f) not in support._OVR else None
        c = support.asa_counts("router ospf 1\nntp server 192.0.2.1\ncrypto dynamic-map DYN 10 set ikev1 transform-set T\n"
                               "crypto dynamic-map DYN 10 set pfs\naaa-server R (inside) host 10.0.0.9\n")
        self.assertEqual((c["NTP"], c["Dial-up VPN"], c["LDAP/RADIUS servers"], c["SNMP"]), (1, 1, 1, 0))
        self.assertEqual([f for f, _, _ in support.SUPPORT[("huawei", "asa")]][-3:], ["IPv6", "BGP", "OSPF"])
        self.assertEqual((st("sophos", "fortigate", "BGP"), st("asa", "paloalto", "IPv6"), st("fortigate", "fortigate", "OSPF")),
                         (support.M, support.S, support.S))           # Sophos exports hold no routing; FGT -> FGT copies it
        m = model.empty("asa")
        m["addresses"] = [model.addr("v6", "subnet", "2001:db8::/64"), model.addr("v4", "host", "10.0.0.1")]
        m["bgp"] = {"asn": 65010, "router_id": "", "neighbors": [{"ip": "192.0.2.1"}, {"ip": "2001:db8::2"}], "networks": [],
                    "redistribute": []}
        c = support.model_counts(m)
        self.assertEqual((c["IPv6"], c["BGP"], c["OSPF"]), (1, 2, 0))

    def test_supported_rows_are_backed_by_fixtures(self):
        """Every Supported cross-vendor row with a writer stat must be written from at least one fixture."""
        files = {v: [(f, raw(f)) for f in fixtures(v, extra=False)] for v in migrate.VENDORS}
        syn = FIX("sophos", "sfos-synthetic-full.xml")                         # same file, rule pointed at its group
        files["sophos"].append((syn, raw(syn).replace(b"<DestinationNetworks><Network>web-srv<",
                                                                    b"<DestinationNetworks><Network>dmz-hosts<")))
        for src, tgt in [p for p in support.PAIRS if p != ("fortigate", "fortigate")]:
            stats = []
            for f, data in files[src]:
                m = migrate.read(src, data if src in migrate.BYTES_IN else data.decode("utf-8", "replace"), f)
                ports = [i["name"] for i in m["interfaces"] if i["kind"] == "physical"]
                if tgt in ("fortigate", "sophos", "asa"):                    # these writers take any port name
                    ifmap = {k: v for k, v in migrate.default_ifmap(m, tgt, ports).items()}
                    for i in m["interfaces"]:
                        ifmap.setdefault(i["name"], {"port": i["name"], "zone": migrate.guess_zone(i)})
                        ifmap[i["name"]]["port"] = ifmap[i["name"]]["port"] or i["name"]
                else:                                                          # the new box's own port names
                    ifmap = migrate.default_ifmap(m, tgt, [], suggest=True)
                stats.append(migrate.run(m, tgt, ifmap, {"discard_unref": False})["stats"])
            for feat, status, _ in support.SUPPORT[(src, tgt)]:
                key = support.STAT.get(feat, {}).get(tgt)
                if status == support.S and key:
                    self.assertTrue(any(s.get(key) for s in stats), f"{src}->{tgt} {feat}: no fixture writes {key}")


class Vendors(unittest.TestCase):
    """PAN-OS, Huawei and SonicWall hooked into migrate (detect, ports, zones) and the shared 'objects unticked' rule."""
    def test_detect_every_fixture(self):
        import importlib, sanitize
        for v in migrate.VENDORS:
            files = fixtures(v)
            self.assertTrue(files, v)
            for f in files:
                data = raw(f)
                self.assertEqual(migrate.detect(data), v, f)                        # no vendor takes another's file
                claim = [w for w in migrate.VENDORS if importlib.import_module(migrate.VENDORS[w][0]).detect(data)]
                self.assertEqual(claim, [v], f)
                self.assertEqual(sanitize.detect(data.decode("utf-8", "replace")), v, f)
        self.assertEqual(migrate.detect("#\n sysname R1\n#\ninterface GigabitEthernet0/0/1\n ip address 10.0.0.1 24\n"), "")
        self.assertEqual(migrate.detect(b"PK\x03\x04not a zip"), "")

    def test_huawei_zip(self):
        cfg = raw(FIX("huawei", "usg6650-synthetic-full.cfg"))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("vrpcfg.cfg", cfg)
        self.assertEqual(migrate.detect(buf.getvalue()), "huawei")
        self.assertIn("huawei", migrate.BYTES_IN)
        a, b = migrate.read("huawei", buf.getvalue(), "z"), migrate.read("huawei", cfg, "c")
        self.assertEqual((len(a["rules"]), len(a["addresses"])), (len(b["rules"]), len(b["addresses"])))
        import sanitize
        self.assertEqual(sanitize.cfg_from_zip(buf.getvalue()), cfg)

    def test_suggested_ports(self):
        m = model.empty("fortigate")
        m["interfaces"] = [model.iface("port1", ip="10.0.0.1/24"), model.iface("mgmt", ip="192.168.1.99/24"),
                           model.iface("wan1", ip="203.0.113.2/30", role="wan"), model.iface("dmz", ip="172.16.0.1/24"),
                           model.iface("port9"), model.iface("port9.20", kind="vlan", vlan=20, parent="port9", ip="10.20.0.1/24"),
                           model.iface("unused")]
        want = {"sophos": ("Port2", "Port1"), "asa": ("GigabitEthernet0/0", "GigabitEthernet0/1"),
                "paloalto": ("ethernet1/1", "ethernet1/2"), "huawei": ("GigabitEthernet1/0/0", "GigabitEthernet1/0/1"),
                "sonicwall": ("X1", "X0")}
        for tgt, (wan, lan) in want.items():
            d = migrate.default_ifmap(m, tgt, migrate.DEFAULT_PORTS[tgt], suggest=True)
            self.assertEqual((d["wan1"]["port"], d["port1"]["port"]), (wan, lan), tgt)
            self.assertNotIn(d["dmz"]["port"], ("", wan, lan))                     # the others: next free ports in order
            self.assertEqual(d["port9.20"]["port"], d["port9"]["port"] + ".20", tgt)   # VLAN follows its parent
            self.assertEqual(d["mgmt"]["port"], "", tgt)                           # the UI maps mgmt to mgmt itself
            self.assertNotIn("unused", d)
            ports = [r["port"] for r in d.values() if r["port"]]
            self.assertEqual(len(ports), len(set(ports)), tgt)
            self.assertFalse(any(migrate.MGMT.match(p) for p in ports), tgt)
        self.assertEqual(migrate.default_ifmap(m, "asa", [], suggest=True)["wan1"]["nameif"], "outside")
        m["interfaces"].append(model.iface("port9.x", kind="vlan", parent="port9", ip="10.21.0.1/24"))   # untagged: no ".None"
        self.assertEqual(migrate.default_ifmap(m, "sonicwall", [], suggest=True)["port9.x"]["port"], "")
        self.assertEqual(migrate.default_ifmap(m, "paloalto", [])["wan1"]["port"], "")   # a loaded backup: same names only

    def test_zones_for_targets(self):
        hw = migrate.read("huawei", raw(FIX("huawei", "usg6650-synthetic-full.cfg")), "h")
        z = {r["name"]: r["zone"] for r in migrate.interface_rows(hw)}
        self.assertEqual(z["GigabitEthernet1/0/0"], "untrust")
        sw = migrate.default_ifmap(hw, "sonicwall", migrate.DEFAULT_PORTS["sonicwall"], suggest=True)
        self.assertEqual((sw["GigabitEthernet1/0/0"]["zone"], sw["GigabitEthernet1/0/0"]["port"]), ("WAN", "X1"))
        self.assertEqual(migrate.default_ifmap(hw, "huawei", [])["GigabitEthernet1/0/0"]["zone"], "untrust")   # kept
        pan = migrate.read("paloalto", raw(FIX("paloalto", "panos-synthetic-11.1.xml")), "p")
        pz = {r["name"]: r["zone"] for r in migrate.interface_rows(pan)}
        d = migrate.default_ifmap(pan, "paloalto", [])
        self.assertTrue(all(d[n]["zone"] == pz[n] for n in d if pz.get(n)))      # PAN-OS keeps the zone names
        self.assertEqual(migrate.default_ifmap(pan, "huawei", [])["ethernet1/1"]["zone"], "untrust")
        self.assertEqual(migrate.default_ifmap(pan, "sophos", [])["ethernet1/1"]["zone"], "WAN")
        self.assertEqual(migrate.ZONES["huawei"][0], "trust")

    def test_objects_unticked_disable_rules_in_every_writer(self):
        m = small()
        m["services"][1]["dst"] = [[443, 443]]                                       # small() keeps one malformed range
        m["rules"].append(model.rule(11, src_if=["port1"], dst_if=["port2"], action="accept"))   # any/any: stays on
        before = copy.deepcopy(m)
        for tgt in migrate.VENDORS:
            ports = migrate.DEFAULT_PORTS[tgt]
            ifmap = {"port1": {"port": ports[1], "zone": migrate.ZONES.get(tgt, ["LAN"])[0]},
                     "port2": {"port": ports[2], "zone": migrate.ZONES.get(tgt, ["", "WAN"])[1]}}
            keys, secs = migrate.live("fortigate", tgt, engine=False)
            self.assertIn("objects", secs, tgt)
            r = migrate.run(m, tgt, ifmap, {"skip_sections": ["objects"], "discard_unref": False})
            led = {(x["kind"], x["name"]): x for x in r["ledger"]}
            for rule in m["rules"]:
                row = led[("rule", str(rule["id"]))]
                uses = [x for x in rule["src"] + rule["dst"] + rule["services"] if x != "any"]
                if uses and rule["enabled"]:
                    self.assertEqual(row["status"], "disabled", (tgt, rule["id"]))
                    self.assertTrue(row["reason"].startswith(migrate.SKIP_OBJ), (tgt, row))
            self.assertNotEqual(led[("rule", "11")]["status"], "disabled", tgt)
            self.assertTrue(any("objects unticked" in n["msg"] for n in r["notes"]), tgt)
            self.assertFalse(any("features this target cannot express" in n["msg"] for n in r["notes"]), tgt)
            for o in m["addresses"]:
                self.assertIn(led[("address", o["name"])]["status"], ("skipped", "changed"), (tgt, o["name"]))
        self.assertEqual(m, before)                                                # the source model is untouched
        pm = migrate.prepare(m, migrate.options("fortigate", "paloalto", {"skip_sections": ["objects"]}, engine=False))
        self.assertFalse([x for x in pm["rules"] if x["enabled"] and (x["dst"] != ["any"] or x["services"] != ["any"])])
        out = migrate.run(m, "paloalto", {"port1": {"port": "ethernet1/2"}, "port2": {"port": "ethernet1/1"}},
                          {"skip_sections": ["objects"]})["files"][0]["content"]
        self.assertNotIn("set address h1 ", out)
        self.assertRegex(out, r"rules \S+ disabled yes")

    def test_report_howto(self):
        import report
        c = {"meta": {"src_vendor": "fortigate"}, "options": {"iface_disabled": True}, "ifmap": {"port1": {"port": "ethernet1/1"}}}
        for tgt, word in (("paloalto", "commit"), ("huawei", "save"), ("sonicwall", "commit")):
            items = report.checklist(tgt, c)
            self.assertTrue(any(word in x for x in items), tgt)
            self.assertTrue(any("switched off" in x for x in items), tgt)


class Ledger(unittest.TestCase):
    def test_run_options_decisions(self):
        m = small()
        ifmap = {"port1": {"port": "Port1", "zone": "LAN"}, "port2": {"port": "Port2", "zone": "WAN"}}
        r = migrate.run(m, "sophos", ifmap, {}, None, {"1": "skip", "3": "disabled"})
        led = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual(led[("rule", "1")]["status"], "skipped")
        self.assertEqual(led[("rule", "3")]["status"], "disabled")
        self.assertEqual(led[("address", "a1")]["status"], "skipped")          # unreferenced, discarded by default
        self.assertTrue(r["options"]["discard_unref"])
        self.assertEqual(len(led), len([x for x in r["ledger"] if x["name"]]))  # one row per object
        self.assertEqual(m, small())                                            # the source model is never touched
        r = migrate.run(m, "sophos", ifmap, {"skip_sections": ["rules", "bogus"], "discard_unref": False})
        self.assertEqual(r["options"]["skip_sections"], ["rules"])
        self.assertTrue(all(x["status"] == "skipped" for x in r["ledger"] if x["kind"] == "rule"))

    def test_options_checked_and_unapplied_ones_named(self):
        for bad in ({"skip_sections": "routes"}, {"nat_mode": "zzz"}, {"policy_index_start": "abc"}, {"policy_index_start": -5},
                    {"keep_names": "yes"}, {"bogus": 1}, {"fallback_iface": 3}, []):
            with self.assertRaises(ValueError, msg=bad):
                migrate.check(bad)
        migrate.check({"skip_sections": ["users"], "keep_names": None, "policy_index_start": 3, "nat_mode": "safe"})
        use, warn = migrate.applied("fortigate", "sophos", {"policy_index_start": 7, "skip_sections": ["dhcp", "users"]})
        self.assertNotIn("policy_index_start", use)                                     # Sophos has no policy ids
        self.assertEqual(use["skip_sections"], ["users"])
        self.assertEqual(len(warn), 2)
        self.assertEqual(migrate.applied("fortigate", "sophos", {})[1], [])               # defaults never warn
        self.assertEqual(migrate.live("fortigate", "fortigate")[0], {"skip_sections", "discard_unref", "policy_index_start", "force_keep"})
        self.assertNotIn("interfaces", migrate.live("fortigate", "fortigate")[1])        # files A and B always keep them
        use, warn = migrate.applied("fortigate", "fortigate", {"keep_names": True, "policy_index_start": 100})
        self.assertEqual((warn, use["keep_names"], use["policy_index_start"]), ([], True, 100))   # names are always kept there
        for bad in ({"force_keep": [["rule", "1"]]}, {"force_keep": ["address"]}, {"force_keep": [["address", ""]]}):
            with self.assertRaises(ValueError, msg=bad):
                migrate.check(bad)
        migrate.check({"force_keep": [["address", "a1"], ["svc_group", "sg"]]})

    def test_force_keep_moves_to_carried(self):
        m = small()
        ifmap = {"port1": {"port": "Port1", "zone": "LAN"}, "port2": {"port": "Port2", "zone": "WAN"}}
        r = migrate.run(m, "sophos", ifmap, {"force_keep": [["addr_group", "gB"]]})
        st = {(x["kind"], x["name"]): (x["status"], x["reason"]) for x in r["ledger"]}
        for k in (("addr_group", "gB"), ("addr_group", "gA"), ("address", "a1")):   # the group and what it needs
            self.assertNotEqual(st[k], ("skipped", "not referenced"), k)
        self.assertEqual(st[("addr_group", "g1")], ("skipped", "not referenced"))      # the rest is still discarded
        self.assertIn(["addr_group", "gB"], r["options"]["force_keep"])

    def test_marks_from_scripts_xml_and_tar(self):
        import tarfile
        xml = "<Configuration>\n<!-- Ark: Warning: rule 4 written disabled -->\n<FirewallRule/>\n</Configuration>"
        tar_xml = xml.replace("rule 4", "rule 5")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            data = tar_xml.encode()
            info = tarfile.TarInfo("Entities.xml")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        files = [{"name": "a.txt", "content": "config x\n# Error: policy 12 not written: user source\n    # Warning: renamed\nend\n"},
                 {"name": "e.xml", "content": xml}, {"name": "x.tar", "content": buf.getvalue()}]
        got = [(m["file"], m["line"], m["level"]) for m in migrate.marks(files)]
        self.assertEqual(got, [("a.txt", 2, "error"), ("a.txt", 3, "warning"), ("e.xml", 2, "warning"), ("x.tar/Entities.xml", 2, "warning")])
        files.append({"name": "01-section.txt", "content": "# Error: policy 12 not written: user source\n"})
        self.assertEqual(len(migrate.marks(files)), 4)                             # a section copy of the combined file: once
        same = "# Warning: disabled in the source\n    edit 0\n    next\n"           # review: one text on several lines
        files = [{"name": "all.txt", "content": same * 3}, {"name": "10-firewall-policy.txt", "content": same * 3}]
        self.assertEqual([(m["file"], m["line"]) for m in migrate.marks(files)], [("all.txt", 1), ("all.txt", 4), ("all.txt", 7)])

    def test_fortigate_target_by_vendor_is_the_model_path(self):
        # review: a FortiGate chosen by vendor only runs fortigate_ir.write, not the FGT -> FGT engine
        keys, secs = migrate.live("fortigate", "fortigate", engine=False)
        self.assertTrue({"keep_names", "iface_disabled", "nat_mode", "discard_unref"} <= keys and "interfaces" in secs)
        m = migrate.read("fortigate", open(FIX("fortigate", "fgt72-small.conf"), encoding="utf-8").read(), "s")
        ifmap = {i["name"]: {"port": i["name"]} for i in m["interfaces"] if i["kind"] == "physical"}
        r = migrate.run(m, "fortigate", ifmap, {"iface_disabled": True, "nat_mode": "linked"})
        self.assertEqual((r["options"]["keep_names"], r["options"]["iface_disabled"]), (False, True))
        self.assertFalse([n for n in r["notes"] if "not applied for this pair" in n["msg"]])
        self.assertIn("set status down", r["files"][0]["content"])
        self.assertRaises(ValueError, migrate.check, {"policy_index_start": 4294967295})

    def test_typed_vpn_key_reported_only_when_written(self):
        import report
        s = migrate.read("sophos", open(FIX("sophos", "sample2-interfaces-vpn.xml"), "rb").read(), "s2")
        ports = [i["name"] for i in s["interfaces"] if i["kind"] == "physical"]
        r = migrate.run(s, "fortigate", migrate.default_ifmap(s, "fortigate", ports), {}, {v["name"]: "Unique-Key-12345" for v in s["vpns"]})
        self.assertEqual(set(r["vpn_keys"]), {v["name"] for v in s["vpns"]})          # names only; True when the writer took it
        self.assertNotIn("Unique-Key-12345", json.dumps({k: v for k, v in r.items() if k != "files"}, default=str))
        for x in report.vpn_rows(s, r["vpn_keys"]):
            self.assertTrue(x["status"] == "entered" if r["vpn_keys"][x["tunnel"]] else x["status"].startswith("entered, not in the output"))
        out = {"files": [{"content": 'set psksecret "Unique-Key-12345"'}]}
        self.assertEqual(migrate.keys_written(out, {"t": "Unique-Key-12345"}), {"t": True})
        self.assertEqual(migrate.keys_written({"vpn_keys": ["t"], "files": []}, {"t": "x", "u": "y"}), {"t": True, "u": False})
        self.assertEqual(report.vpn_rows(s, {v["name"]: True for v in s["vpns"]})[0]["status"], "entered")

    def test_every_source_object_has_a_row(self):
        for f in glob.glob(FIX("fortigate", "*.conf")) + glob.glob(FIX("sophos", "*.xml")):
            v = migrate.detect(open(f, "rb").read())
            data = open(f, "rb").read()
            m = migrate.read(v, data if v == "sophos" else data.decode("utf-8", "replace"), f)
            for tgt in ("fortigate", "sophos"):
                ports = [i["name"] for i in m["interfaces"] if i["kind"] == "physical"]
                r = migrate.run(m, tgt, migrate.default_ifmap(m, tgt, ports), {})
                have = {(x["kind"], x["name"]) for x in r["ledger"]}
                for lst, kind in model.LISTS.items():
                    for o in m[lst]:
                        self.assertIn((kind, model.key_of(kind, o)), have, f"{os.path.basename(f)} -> {tgt}")


# ---- Cisco ASA stage (docs/features-api.md "Cisco ASA stage") ---------------------------------------------
DC = FIX("asa", "asa98-dc-synthetic.cfg")


def show_access_list(path, hits):
    """A 'show access-list' paste of an ASA file's ACLs: line numbers count remarks, as on the box; object-group lines
    get expanded child lines whose counts add up to the parent's. hits(acl, line) -> count."""
    out, n = [], {}
    for ln in open(path, encoding="utf-8").read().splitlines():
        t = ln.split()
        if len(t) < 3 or t[0] != "access-list":
            continue
        n[t[1]] = n.get(t[1], 0) + 1
        if n[t[1]] == 1:
            out.append(f"access-list {t[1]}; 9 elements; name hash: 0x1a2b3c4d")
        body = " ".join(t[2:])
        if t[2] == "remark":
            out.append(f"access-list {t[1]} line {n[t[1]]} {body}")
            continue
        h = hits(t[1], n[t[1]])
        out.append(f"access-list {t[1]} line {n[t[1]]} {body} (hitcnt={h}) 0x0000{n[t[1]]:04x}")
        if "object-group" in t:
            out += [f"  access-list {t[1]} line {n[t[1]]} extended permit tcp any4 host 10.60.0.1{k} eq www "
                    f"(hitcnt={h // 2 + (h % 2 if k else 0)}) 0x1111{k:04x}" for k in (0, 1)]
    return "\n".join(out) + "\n"


class AsaStage(unittest.TestCase):
    def read(self, opts=None):
        return migrate.read("asa", open(DC, encoding="utf-8").read(), "dc.cfg", opts)

    def test_switched_on_and_reader_options(self):
        self.assertNotIn("asa", migrate.LATER)
        m = self.read()
        self.assertEqual(m["read_opts"], migrate.READ_OPTS)
        d = migrate.default_ifmap(m, "asa", [])                                    # ASA -> ASA keeps nameif and level
        self.assertEqual((d["partner"]["nameif"], d["partner"]["level"], d["inside"]["level"]), ("partner", 50, 100))
        self.assertTrue(all(r.get("acl") and isinstance(r.get("line"), int) for r in m["rules"] if ":" in r["id"]))
        migrate.check({"asa_default_allow": True, "asa_unref_acls": False, "asa_inline_groups": False, "asa_route_ifs": False,
                       "extra_routes": [{"dst": "10.70.0.0/16", "gateway": "10.50.0.254", "interface": "inside"}]})
        for bad in ({"asa_default_allow": "yes"}, {"extra_routes": "x"}, {"extra_routes": [{"dst": "10.70.0.0/33", "interface": "x"}]},
                    {"extra_routes": [{"dst": "10.70.0.0/16", "gateway": "nope", "interface": "inside"}]},
                    {"extra_routes": [{"dst": "10.70.0.0/16", "interface": ""}]}, {"extra_routes": [{"dst": "1.0.0.0/8", "interface": "a", "x": 1}]}):
            with self.assertRaises(ValueError, msg=bad):
                migrate.check(bad)
        self.assertEqual(migrate.check_routes([{"dst": "10.70.1.5/16", "interface": "inside"}], {"inside"}),
                         [{"dst": "10.70.0.0/16", "gateway": "", "interface": "inside"}])
        with self.assertRaises(ValueError):
            migrate.check_routes([{"dst": "10.70.0.0/16", "interface": "nosuch"}], {"inside"})
        keys, _ = migrate.live("asa", "fortigate", engine=False)
        self.assertTrue(set(migrate.READ_OPTS) | {"asa_route_ifs"} <= keys)
        self.assertFalse({"asa_default_allow", "asa_route_ifs"} & migrate.live("fortigate", "sophos", engine=False)[0])
        use, warn = migrate.applied("fortigate", "sophos", {"asa_default_allow": True}, engine=False)
        self.assertNotIn("asa_default_allow", use)
        self.assertTrue(any("asa_default_allow" in n["msg"] for n in warn))           # set for a pair it cannot apply to
        self.assertEqual(migrate.applied("asa", "sophos", {}, engine=False)[1], [])

    def test_extra_routes_and_route_ifs(self):
        extra = [{"dst": "10.60.0.20/32", "gateway": "10.50.0.254", "interface": "inside"}]
        a, b = self.read(), self.read({"extra_routes": extra})
        self.assertEqual(b["read_opts"]["extra_routes"], extra)
        self.assertTrue(any(r.get("extra") for r in b["routes"]))
        moved = [r["id"] for r in b["rules"] if "APP-REAL" in r["dst"] and "inside" in r["dst_if"]]
        self.assertTrue(moved)                                                     # APP-REAL now routes to inside
        self.assertFalse([r for r in a["rules"] if "APP-REAL" in r["dst"] and "inside" in r["dst_if"]])
        ifmap = migrate.default_ifmap(b, "fortigate", [])
        for k, v in ifmap.items():
            v["port"] = v["port"] or k
        r = migrate.run(b, "fortigate", ifmap, {"asa_route_ifs": False})
        rows = [x for x in r["ledger"] if x["kind"] == "route" and x["reason"].startswith("added on the Map page")]
        self.assertEqual(len(rows), 1)
        self.assertFalse(any("10.60.0.20" in f["content"] and "set dst 10.60.0.20" in f["content"]
                             for f in r["files"] if isinstance(f["content"], str)))  # never written
        self.assertTrue(any("derived from routes" in n["msg"] for n in r["notes"]))
        self.assertTrue(r["options"]["asa_route_ifs"] is False)
        pm = migrate.prepare(b, migrate.options("asa", "fortigate", {"asa_route_ifs": False}, engine=False))
        self.assertTrue(all(x["dst_if"] == ["any"] and not x.get("guessed") for x in pm["rules"]
                            if x["id"] in {y["id"] for y in b["rules"] if y.get("guessed")}))
        self.assertTrue(any(y.get("guessed") for y in b["rules"]))                 # the source model is untouched

    def test_never_hit_and_report_hits(self):
        m = small()
        for r in m["rules"]:
            r["hits"] = 0 if r["id"] in ("4", "6") else 5
        f = analyze.analyze(m)
        self.assertEqual([x["rule"] for x in f["rules"] if x["type"] == "never_hit"], ["6"])   # rule 4 is disabled already
        self.assertIn("counters reset", next(x["why"] for x in f["rules"] if x["type"] == "never_hit"))
        self.assertEqual(f["counts"]["never_hit"], 1)
        import report
        c = {"kind": "post", "ledger": [{"kind": "rule", "name": "6", "status": "disabled", "reason": "x", "action": "", "target": ""}],
             "analysis": f, "hits": {"6": 0, "1": 5}}
        html = report.sections(c)
        self.assertIn("<th>Hits</th>", html)
        self.assertIn("never_hit: 1", html)
        self.assertNotIn("<th>Hits</th>", report.sections(dict(c, hits={})))
        self.assertEqual(json.loads(report.report_json(dict(c, meta={})))["hits"], {"6": 0, "1": 5})


# ---- endpoints -------------------------------------------------------------------------------------------
class Endpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app
        cls.app = app
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, method, path, body=None, raw=False, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        h = {"Host": "localhost", "X-Ark": "1", **(headers or {})}
        data = body if raw else (json.dumps(body).encode() if body is not None else None)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, out

    def ok(self, method, path, body=None, **kw):
        st, out = self.call(method, path, body, **kw)
        self.assertEqual(st, 200, out[:300])
        return out

    def load(self, kind, path):
        return json.loads(self.ok("POST", f"/api/{kind}", open(path, "rb").read(), raw=True, headers={"X-Name": os.path.basename(path)}))

    def setUp(self):
        self.ok("POST", "/api/clear", {})

    def test_new_vendor_flow(self):
        self.assertEqual(self.load("source", FIX("huawei", "usg6650-synthetic-full.cfg"))["vendor"], "huawei")
        for v in ("paloalto", "huawei", "sonicwall"):
            self.ok("POST", "/api/target-vendor", {"vendor": v})
            info = json.loads(self.ok("POST", "/api/mapinfo", {}))
            self.assertEqual(info["zones"], migrate.ZONES[v])
            ports = [r["port"] for r in info["default"].values() if r["port"]]   # no backup: the vendor's own port names
            self.assertTrue(ports and len(ports) == len(set(ports)), v)
            self.assertTrue({p.split(".")[0] for p in ports if not p.lower().startswith("loopback")}     # new loopbacks
                            <= {p["name"] for p in info["target"]["ports"]}, v)
            self.assertTrue(any(r["count"] for r in json.loads(self.ok("GET", f"/api/support?src=huawei&tgt={v}"))["rows"]))
            mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"], "opts": {}}))
            self.assertTrue(mig["files"] and mig["ledger"], v)
        self.assertIn("commit", self.ok("GET", "/api/download/report.html?kind=post").decode())   # SonicWall load steps
        for name in ("a.cfg", "b.cfg"):
            j = json.loads(self.ok("POST", "/api/compare", raw(FIX("huawei", "usg6650-synthetic-full.cfg")), raw=True,
                                   headers={"X-Name": name, "X-Slot": name[0]}))
        self.assertEqual(j["diff"], [])
        j = json.loads(self.ok("POST", "/api/sanitize", raw(FIX("sonicwall", "ark-synthetic-sonicos7.exp")), raw=True,
                               headers={"X-Name": "fw.exp"}))
        self.assertEqual((j["vendor"], j["name"]), ("sonicwall", "fw (sanitized).exp"))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("vrpcfg.cfg", raw(FIX("huawei", "usg6600-ipsec-huaweicloud.cfg")))
        j = json.loads(self.ok("POST", "/api/sanitize", buf.getvalue(), raw=True, headers={"X-Name": "vrpcfg.zip"}))
        self.assertEqual((j["vendor"], j["name"]), ("huawei", "vrpcfg (sanitized).cfg"))
        self.assertNotIn("PLACEHOLDER-NOT-A-REAL-KEY", j["text"])
        st, out = self.call("POST", "/api/source", b"hello", raw=True, headers={"X-Name": "x.txt"})
        self.assertEqual(st, 400)
        self.assertIn(b"SonicWall", out)

    def test_cross_vendor_flow(self):
        src = (glob.glob(os.path.join(HERE, "samples", "Backup-*.conf")) or [FIX("fortigate", "fgt72-hq-vdom.conf")])[0]
        self.load("source", src)
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        rows = json.loads(self.ok("GET", "/api/support?src=fortigate&tgt=sophos"))["rows"]
        self.assertTrue(any(r["count"] for r in rows))
        an = json.loads(self.ok("POST", "/api/analyze", {}))
        self.assertEqual(set(an), {"duplicates", "rules", "unreferenced", "counts"})
        pre = self.ok("GET", "/api/download/report.html?kind=pre").decode()
        self.assertIn("What Ark can carry", pre)
        if an["duplicates"]:
            d = an["duplicates"][0]
            j = json.loads(self.ok("POST", "/api/merge", {"sets": [{"kind": d["kind"], "keep": d["keep"],
                                                                  "remove": [n for n in d["names"] if n != d["keep"]]}]}))
            self.assertEqual(j["merged"], len(d["names"]) - 1)
            self.assertEqual(len(j["history"]), 1)
            j = json.loads(self.ok("POST", "/api/merge/undo", {}))
            self.assertEqual(j["history"], [])
        st, _ = self.call("POST", "/api/merge", {"sets": "x"})
        self.assertEqual(st, 400)
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        key = "Secret-Key-For-Test-123"
        tun = [v["name"] for v in self.app.STATE["src_model"]["vpns"]]
        ifmap = copy.deepcopy(info["default"])
        auto = next(iter(ifmap))
        free = [p["name"] for p in info["target"]["ports"] if p["name"] not in {v.get("port") for v in ifmap.values()}]
        ifmap[auto].update(port=ifmap[auto].get("port") or free[0], zone="Planted_Zone", auto_zone=True)
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": ifmap, "hostname": "x", "opts": {"policy_index_start": 7},
                                                          "vpn_keys": {t: key for t in tun}, "decisions": {"1": "disabled"}}))
        self.assertTrue(mig["report_ready"] and mig["ledger"])
        self.assertIsInstance(mig["marks"], list)
        self.assertEqual(self.ok("GET", "/api/download/analysis.xlsx")[:2], b"PK")
        self.assertNotIn("policy_index_start", mig["options"])                         # Sophos has no policy ids: named, not used
        self.assertTrue(any("policy_index_start" in n["msg"] for n in mig["notes"]))
        self.assertEqual(set(mig["vpn_keys"]), set(tun))
        self.assertTrue(set(info["live"]["options"]) >= {"discard_unref", "skip_sections"})
        for bad in ({"vpn_keys": {"t": "abc"}}, {"vpn_keys": ["x"]}, {"decisions": {"1": "drop"}}, {"decisions": "x"},
                    {"opts": {"nat_mode": "zzz"}}, {"opts": {"bogus": True}}, {"opts": {"fallback_iface": "NoSuchPort"}}):
            st, _ = self.call("POST", "/api/migrate", {"ifmap": info["default"], **bad})
            self.assertEqual(st, 400, bad)
        items = [{"key": "a", "level": "warn", "kind": "rule", "name": "7", "msg": "Planted issue A", "choice": "fixed", "note": "done by hand"},
                 {"key": "b", "level": "error", "kind": "vpn", "name": "x", "msg": "Planted issue B", "choice": ""}]
        st, _ = self.call("POST", "/api/review", {"items": items + [{"choice": "maybe"}]})
        self.assertEqual(st, 400)
        self.ok("POST", "/api/review", {"items": items, "forced": True})
        post = self.ok("GET", "/api/download/report.html?kind=post").decode()
        rj = self.ok("GET", "/api/download/report.json").decode()
        for text in ("Decisions", "done by hand", "Unresolved at export (1)", "Planted issue B", "Exported with these open",
                     "Zones created (1)", "Planted_Zone"):
            self.assertIn(text, post)
        self.assertTrue(json.loads(rj)["review"]["forced"])
        self.assertFalse([v for v in json.loads(rj)["vpns"] if v["status"] == "entered"])   # Sophos output holds no key
        self.assertEqual(set(json.loads(rj)) >= {"meta", "stats", "ledger", "notes", "decisions"}, True)
        session = self.ok("GET", "/api/session").decode()
        for text in (post, rj, session):
            self.assertNotIn(key, text)
            self.assertNotRegex(text, r"ENC [A-Za-z0-9+/=]{20,}")
        csv_all = self.ok("GET", "/api/download/ledger.csv").decode()
        self.assertTrue(csv_all.startswith("kind,name,status"))
        self.assertNotIn(",converted,", self.ok("GET", "/api/download/ledger.csv?status=skipped").decode())
        z = zipfile.ZipFile(io.BytesIO(self.ok("GET", "/api/download/all.zip")))
        for n in ("report.html", "report.json", "names-map.csv", "unparsed-lines.txt", "ark-ifmap.txt", "Entities.xml"):
            self.assertIn(n, z.namelist())
        self.assertNotIn(key.encode(), z.read("report.json") + z.read("report.html"))
        self.assertTrue(self.ok("GET", "/api/download/vpn-keys.csv").decode().startswith("Tunnel,Peer,IKE,Key"))

    def test_compare(self):
        a, b = FIX("fortigate", "fgt72-small.conf"), FIX("fortigate", "fgt74-vigil-demo.conf")
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        j = self.load_slot("a", a)
        self.assertEqual(j["waiting"], "b")
        j = self.load_slot("b", b)
        self.assertTrue(j["diff"] and j["counts"])
        self.assertTrue({x["status"] for x in j["diff"]} >= {"added", "deleted"})
        st, _ = self.call("POST", "/api/compare", open(FIX("sophos", "sample1-objects-rules.xml"), "rb").read(), raw=True,
                          headers={"X-Slot": "a"})
        self.assertEqual(st, 400)                                              # not the same vendor
        self.assertEqual(self.app.STATE["cmp"]["a"]["vendor"], "fortigate")    # ...and slot a was not replaced
        added = [[x["kind"], x["key"]] for x in j["diff"] if x["status"] in ("added", "deleted")][:5]
        st, out = self.call("POST", "/api/compare/export", {"keys": added})
        self.assertEqual(st, 400, out)                                         # no interface map yet
        self.load("source", a)
        self.ok("POST", "/api/migrate", {"ifmap": json.loads(self.ok("POST", "/api/mapinfo", {}))["default"]})
        st, _ = self.call("POST", "/api/compare/export", {"keys": [["address", "zzz"]]})
        self.assertEqual(st, 400)                                              # not in the comparison
        e = json.loads(self.ok("POST", "/api/compare/export", {"keys": added}))
        self.assertTrue(e["notes"][0]["msg"].startswith("Only the ticked changes are written"))
        self.assertFalse([x for x in e["ledger"] if x["reason"].startswith("already on the target")])
        self.assertIn("deletions.txt", [f["name"] for f in e["files"]])
        self.ok("GET", e["files"][0]["url"])

    def test_review_fixes(self):
        """App findings of the 2026-12-03 review: bad shapes answer 400, long previews say so, merges do not outlive a
        FortiGate target backup, the compare export needs a ticked change."""
        src = FIX("fortigate", "fgt72-small.conf")
        self.load("source", src)
        self.ok("POST", "/api/target-vendor", {"vendor": "fortigate"})
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        self.assertTrue({"keep_names", "iface_disabled", "nat_mode"} <= set(info["live"]["options"]))
        for bad in ({"ifmap": [1]}, {"ifmap": "x"}, [1]):
            st, out = self.call("POST", "/api/migrate", bad)
            self.assertEqual(st, 400, out)
        tun = [v["name"] for v in self.app.STATE["src_model"]["vpns"]] or ["t"]
        st, out = self.call("POST", "/api/migrate", {"ifmap": info["default"], "vpn_keys": {tun[0]: "abcdef\nexecute factory-reset"}})
        self.assertEqual(st, 400, out)
        self.assertNotIn(b"factory-reset", out)
        old, self.app.PREVIEW = self.app.PREVIEW, 100
        try:
            mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"]}))
        finally:
            self.app.PREVIEW = old
        f = mig["files"][0]
        self.assertEqual((len(f["preview"]), f.get("truncated")), (100, True))
        self.assertFalse(mig["options"]["keep_names"])
        d = analyze.duplicates(self.app.STATE["src_model"])[0]
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        self.ok("POST", "/api/merge", {"sets": [{"kind": d["kind"], "keep": d["keep"], "remove": [n for n in d["names"] if n != d["keep"]]}]})
        t = self.load("target", FIX("fortigate", "fgt72-hq-vdom.conf"))
        self.assertEqual(t.get("merges_undone"), 1)
        self.assertNotIn("merged", json.loads(self.ok("GET", "/api/session")))
        self.assertTrue(all(len(x["names"]) > 1 for x in analyze.duplicates(self.app.source_model())))   # unmerged again
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        self.load_slot("a", src)
        self.load_slot("b", FIX("fortigate", "fgt74-vigil-demo.conf"))
        st, out = self.call("POST", "/api/compare/export", {"keys": []})
        self.assertEqual(st, 400, out)

    def test_asa_source(self):
        """ASA stage endpoints: routes table, hit counts, reader options re-read on migrate, refusals for other vendors."""
        j = self.load("source", DC)
        self.assertEqual(j["vendor"], "asa")
        self.ok("POST", "/api/target-vendor", {"vendor": "fortigate"})
        rt = json.loads(self.ok("GET", "/api/routes"))
        self.assertTrue({"connected", "file"} <= {r["source"] for r in rt["routes"]})
        self.assertTrue(rt["guessed"] > 0)
        self.assertIn({"dst": "10.50.0.0/24", "gateway": "", "interface": "inside", "source": "connected"}, rt["routes"])
        for bad in ({"extra_routes": [{"dst": "10.1.0.0/16", "interface": "nosuch"}]}, {"extra_routes": "x"}, {}, [1]):
            st, out = self.call("POST", "/api/routes", bad)
            self.assertEqual(st, 400, (bad, out))
        add = [{"dst": "10.60.0.20/32", "gateway": "10.50.0.254", "interface": "inside"}]
        r = json.loads(self.ok("POST", "/api/routes", {"extra_routes": add}))
        self.assertTrue(r["changed_rules"] >= 1)
        self.assertIn(dict(add[0], source="added"), r["routes"])
        self.assertEqual(json.loads(self.ok("POST", "/api/routes", {"extra_routes": add}))["changed_rules"], 0)   # same again
        paste = show_access_list(DC, lambda acl, line: 0 if (acl, line) == ("OUTSIDE_IN", 6) else 10 * line + 1)
        h = json.loads(self.ok("POST", "/api/hitcounts", paste.encode(), raw=True))
        m = self.app.STATE["src_model"]
        self.assertEqual((h["matched"], h["unmatched"]), (len(m["rules"]), 0))      # OUTSIDE_IN line 8 (IPv6) is a rule now
        self.assertEqual((h["rules"]["OUTSIDE_IN:6"], h["rules"]["OUTSIDE_IN:2"]), (0, 21))   # parent count, not a child's
        st, _ = self.call("POST", "/api/hitcounts", b"nothing here", raw=True)
        self.assertEqual(st, 400)
        self.assertEqual(self.app.STATE["src_model"]["rules"][0]["hits"], 21)      # a bad paste keeps the counts
        an = json.loads(self.ok("POST", "/api/analyze", {}))
        self.assertIn("OUTSIDE_IN:6", [f["rule"] for f in an["rules"] if f["type"] == "never_hit"])
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        self.assertTrue({"asa_default_allow", "asa_unref_acls", "asa_inline_groups", "asa_route_ifs"} <= set(info["live"]["options"]))
        ifmap = info["default"]
        for k, v in ifmap.items():
            v["port"] = v["port"] or f"port{list(ifmap).index(k) + 1}"
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": ifmap, "opts": {"asa_default_allow": True},
                                                          "decisions": {"OUTSIDE_IN:6": "skip"}}))
        m2 = self.app.STATE["src_model"]
        self.assertIsNot(m2, m)                                                       # read again with the new option
        self.assertEqual((m2["read_opts"]["asa_default_allow"], m2["read_opts"]["extra_routes"]), (True, add))
        self.assertEqual(m2["rules"][0]["hits"], 21)                                  # counts survive the re-read
        self.assertEqual(mig["options"]["extra_routes"], add)
        led = {(x["kind"], x["name"]): x for x in mig["ledger"]}
        self.assertEqual(led[("rule", "OUTSIDE_IN:6")]["status"], "skipped")
        self.assertTrue(any(x["kind"] == "route" and x["reason"].startswith("added on the Map page") for x in mig["ledger"]))
        rep = self.ok("GET", "/api/download/report.html?kind=post").decode()
        self.assertIn("<th>Hits</th>", rep)
        self.assertEqual(json.loads(self.ok("GET", "/api/download/report.json"))["hits"]["OUTSIDE_IN:6"], 0)
        rows = {r["feature"]: r for r in json.loads(self.ok("GET", "/api/support?src=asa&tgt=fortigate"))["rows"]}
        self.assertEqual(rows["Firewall rules"]["count"], len(m2["rules"]))
        self.assertEqual((rows["BGP"]["count"], rows["OSPF"]["count"], rows["IPv6"]["count"]), (0, 0, 1))   # one IPv6 object
        self.load("source", FIX("fortigate", "fgt72-small.conf"))                    # FortiGate source: refused
        for method, path, body in (("POST", "/api/hitcounts", paste.encode()), ("GET", "/api/routes", None),
                                   ("POST", "/api/routes", {"extra_routes": []})):
            st, _ = self.call(method, path, body, raw=isinstance(body, bytes))
            self.assertEqual(st, 400, path)

    def test_asa_hits_and_map_checks(self):
        """Review round 2: a paste for no rule of this file is refused (earlier counts kept); a line whose ACE differs
        from the rule is not applied; a port or nameif with a line break is refused; an empty level is unset."""
        self.load("source", DC)
        self.ok("POST", "/api/target-vendor", {"vendor": "asa"})
        paste = show_access_list(DC, lambda acl, line: 10 * line + 1)
        h = json.loads(self.ok("POST", "/api/hitcounts", paste.encode(), raw=True))
        self.assertEqual(h["mismatched"], [])
        st, out = self.call("POST", "/api/hitcounts", b"access-list NOSUCH line 1 extended permit ip any any "
                                                      b"(hitcnt=18446744073709551615) 0x1\n", raw=True)
        self.assertEqual(st, 400, out)
        rules = {r["id"]: r for r in self.app.STATE["src_model"]["rules"]}
        self.assertEqual(rules["OUTSIDE_IN:2"]["hits"], 21)                         # kept
        wrong = paste.replace("access-list OUTSIDE_IN line 7 extended permit tcp any4 host 10.60.0.10 eq https",
                              "access-list OUTSIDE_IN line 7 extended permit tcp any6 any6 eq https")
        self.assertNotEqual(wrong, paste)
        h = json.loads(self.ok("POST", "/api/hitcounts", wrong.encode(), raw=True))
        self.assertEqual(h["mismatched"], ["OUTSIDE_IN:7"])
        self.assertNotIn("OUTSIDE_IN:7", h["rules"])
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        ifmap = info["default"]
        for i, v in enumerate(ifmap.values()):
            v["port"] = v["port"] or f"GigabitEthernet0/{i}"
        first = next(iter(ifmap))
        for f, bad in (("port", "Gi0/1\nreload"), ("nameif", "in side"), ("level", "abc")):
            st, out = self.call("POST", "/api/migrate", {"ifmap": {**ifmap, first: dict(ifmap[first], **{f: bad})}})
            self.assertEqual(st, 400, (f, out))
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": {**ifmap, first: dict(ifmap[first], level="")}}))
        self.assertTrue(mig["files"])

    def test_asa_target(self):
        """FortiGate -> ASA: the Map page's nameif / security level reach the script."""
        self.load("source", FIX("fortigate", "fgt72-small.conf"))
        self.ok("POST", "/api/target-vendor", {"vendor": "asa"})
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        ifmap = info["default"]
        self.assertTrue(all(v["nameif"] for v in ifmap.values()))
        ports = [p["name"] for p in info["target"]["ports"]]
        for i, (k, v) in enumerate(ifmap.items()):
            v["port"] = v["port"] or ports[i]
        first = next(iter(ifmap))
        ifmap[first].update(nameif="planted_nif", level=42)
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": ifmap}))
        text = "".join(f["preview"] for f in mig["files"])
        self.assertIn(" nameif planted_nif", text)
        self.assertIn(" security-level 42", text)
        self.assertTrue(mig["ledger"])

    def test_vdoms_and_fortigate_hits(self):
        """Multi-VDOM FortiGate: /api/source lists the VDOMs, /api/vdom re-reads the model path; FortiGate hit counts
        (REST JSON) land on the rules by policy id and feed never_hit; an ASA system config lists its contexts."""
        j = self.load("source", FIX("fortigate", "fgt72-hq-vdom.conf"))
        self.assertEqual((j["vdoms"], j["vdom"]), (["root", "OFFICE", "DMZ"], "OFFICE"))
        d = json.loads(self.ok("POST", "/api/vdom", {"vdom": "DMZ"}))
        self.assertEqual(d["vdom"], "DMZ")
        self.assertEqual([r["id"] for r in self.app.STATE["src_model"]["rules"]], ["1"])
        for bad in ({"vdom": "NOPE"}, {"vdom": ""}, [1]):
            st, _ = self.call("POST", "/api/vdom", bad)
            self.assertEqual(st, 400, bad)
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["vdom"], "DMZ")
        self.ok("POST", "/api/vdom", {"vdom": "OFFICE"})
        ids = [r["id"] for r in self.app.STATE["src_model"]["rules"]]
        paste = json.dumps({"results": [{"policyid": int(i), "hit_count": 0 if i == ids[1] else 9} for i in ids] +
                                       [{"policyid": 9999, "hit_count": 4}]})
        h = json.loads(self.ok("POST", "/api/hitcounts", paste.encode(), raw=True))
        self.assertEqual((h["matched"], h["unmatched"], h["rules"][ids[1]]), (len(ids), 1, 0))
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["hits"][ids[0]], 9)
        an = json.loads(self.ok("POST", "/api/analyze", {}))
        self.assertIn(ids[1], [f["rule"] for f in an["rules"] if f["type"] == "never_hit"])
        st, _ = self.call("POST", "/api/hitcounts", json.dumps({"results": [{"policyid": 9999, "hit_count": 1}]}).encode(), raw=True)
        self.assertEqual(st, 400)                                                   # no rule of this file: counts kept
        self.assertEqual(self.app.STATE["src_model"]["rules"][1]["hits"], 0)
        # 'vdom=*' answer: policy 1 of VDOM root (0 hits) must not overwrite OFFICE's 7
        multi = json.dumps([{"vdom": "OFFICE", "results": [{"policyid": int(ids[0]), "hit_count": 7}]},
                            {"vdom": "root", "results": [{"policyid": int(ids[0]), "hit_count": 0}]}])
        h = json.loads(self.ok("POST", "/api/hitcounts", multi.encode(), raw=True))
        self.assertEqual((h["matched"], h["rules"][ids[0]]), (1, 7))
        an = json.loads(self.ok("POST", "/api/analyze", {}))
        self.assertNotIn(ids[0], [f["rule"] for f in an["rules"] if f["type"] == "never_hit"])
        st, out = self.call("POST", "/api/hitcounts", json.dumps({"vdom": "root", "results": [
            {"policyid": int(ids[0]), "hit_count": 0}]}).encode(), raw=True)
        self.assertEqual(st, 400)                                                   # only another VDOM: refused
        self.assertIn(b"VDOM root, not OFFICE", out)
        from test_asa import ASA_SYSTEM
        j = json.loads(self.ok("POST", "/api/source", ASA_SYSTEM.encode(), raw=True, headers={"X-Name": "system.cfg"}))
        self.assertTrue(j["contexts"] and "vdoms" not in j)
        st, _ = self.call("POST", "/api/vdom", {"vdom": "root"})
        self.assertEqual(st, 400)
        self.assertNotIn("vdoms", self.load("source", FIX("fortigate", "fgt72-small.conf")))

    def test_paloalto_hits(self):
        self.load("source", FIX("paloalto", "panos-synthetic-11.1.xml"))
        frag = ('<rules><entry name="lan-to-internet"><hit-count>0</hit-count></entry>'
                '<entry name="dns-out"><hit-count>7</hit-count></entry><entry name="gone"><hit-count>1</hit-count></entry></rules>')
        h = json.loads(self.ok("POST", "/api/hitcounts", frag.encode(), raw=True))
        self.assertEqual((h["matched"], h["unmatched"], h["rules"]), (2, 1, {"1": 0, "2": 7}))
        an = json.loads(self.ok("POST", "/api/analyze", {}))
        self.assertIn("1", [f["rule"] for f in an["rules"] if f["type"] == "never_hit"])
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["msummary"]["rules"][1]["hits"], 7)
        self.load("source", FIX("huawei", "usg6650-synthetic-full.cfg"))
        st, out = self.call("POST", "/api/hitcounts", frag.encode(), raw=True)
        self.assertEqual(st, 400, out)

    def test_device_errors_and_report(self):
        """/api/errors matches a pasted Huawei error to the output line and its ledger row; the post report and
        report.json carry it; before a run it is refused."""
        self.load("source", DC)
        self.ok("POST", "/api/target-vendor", {"vendor": "huawei"})
        st, _ = self.call("POST", "/api/errors", {"text": "Error: x"})
        self.assertEqual(st, 400)                                                   # convert first
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"]}))
        part = next(f for f in self.app.STATE["mig"]["files"] if f["name"].endswith("security-policy.txt"))
        lines = part["content"].splitlines()
        i = next(i for i, s in enumerate(lines) if s.strip().startswith("destination-address address-set "))
        rule = next(s.split()[-1] for s in reversed(lines[:i]) if s.startswith(" rule name "))
        text = f"noise line\n[USG-policy-security-rule-{rule}] {lines[i].strip()}\nError: The address set does not exist.\n"
        j = json.loads(self.ok("POST", "/api/errors", {"text": text}))
        e = j["errors"][1]
        self.assertEqual((j["vendor"], e["file"], e["line"], e["kind"], e["name"]), ("huawei", part["name"], i + 1, "rule", rule))
        self.assertEqual((j["matched"], j["unmatched"]), (1, 1))
        row = next(x for x in mig["ledger"] if x["kind"] == "rule" and rule in (x["name"], x.get("target")))
        self.assertEqual(e["ref"], {"kind": "rule", "name": row["name"], "status": row["status"]})
        for bad in ({"text": ""}, {"text": 5}, {"text": "x", "vendor": "cisco"}, [1], {"text": "x" * 2_000_001}):
            st, _ = self.call("POST", "/api/errors", bad)
            self.assertEqual(st, 400, bad)
        rep = self.ok("GET", "/api/download/report.html?kind=post").decode()
        self.assertIn("Errors from the device (1 matched, 1 unmatched)", rep)
        self.assertEqual(json.loads(self.ok("GET", "/api/download/report.json"))["errors"][1]["name"], rule)
        self.ok("POST", "/api/migrate", {"ifmap": info["default"]})                 # a new run: the old errors are gone
        self.assertNotIn("Errors from the device", self.ok("GET", "/api/download/report.html?kind=post").decode())

    def test_batch(self):
        b64 = lambda p: base64.b64encode(raw(p)).decode()
        files = [{"name": "dc.cfg", "data": b64(DC)}, {"name": "dc.cfg", "data": b64(DC)},
                 {"name": "x.txt", "data": base64.b64encode(b"hello").decode()}]
        j = json.loads(self.ok("POST", "/api/batch", {"target": "sophos", "files": files, "ifmap": "# none\n",
                                                      "opts": {"discard_unref": True, "skip_sections": ["users"]}}))
        self.assertEqual([r["file"] for r in j["summary"]], ["dc.cfg", "dc.cfg", "x.txt"])
        self.assertEqual(j["summary"][0]["vendor"], "asa")
        self.assertTrue(j["summary"][2]["errors"].startswith("failed"))
        self.assertEqual(j["unused_map"], [])
        z = zipfile.ZipFile(io.BytesIO(self.ok("GET", "/api/download/batch.zip")))
        self.assertTrue({"summary.csv", "dc/report.html", "dc_2/report.json"} <= set(z.namelist()))
        j = json.loads(self.ok("POST", "/api/batch", {"target": "sophos", "files": files[:1], "ifmap": "nope0 -> Port9\n"}))
        self.assertEqual(j["unused_map"], ["nope0"])
        self.ok("POST", "/api/clear", {})                                          # clear forgets the batch zip too
        st, _ = self.call("GET", "/api/download/batch.zip")
        self.assertNotEqual(st, 200)
        for bad in ({"target": "sophos", "files": []}, {"target": "nope", "files": files[:1]},
                    {"target": "sophos", "files": [{"name": "a", "data": "!!"}]}, {"target": "sophos", "files": files[:1], "ifmap": 3},
                    {"target": "sophos", "files": files[:1], "opts": {"bogus": 1}}):
            st, _ = self.call("POST", "/api/batch", bad)
            self.assertEqual(st, 400, bad)

    def test_guide_merge_suggestions_rule_diff(self):
        st, out = self.call("GET", "/guide")
        self.assertEqual(st, 200)
        self.assertIn(b"Ark guide", out)
        self.assertIn(b'id="s4"', out)                                              # per-step ? links land on a section
        self.load("source", FIX("paloalto", "panos-synthetic-11.1.xml"))
        ms = json.loads(self.ok("POST", "/api/merge-suggestions", {}))
        self.assertIsInstance(ms["items"], list)
        self.assertIn("limited", ms)
        self.ok("POST", "/api/target-vendor", {"vendor": "fortigate"})
        st, _ = self.call("POST", "/api/rule-diff", {})
        self.assertEqual(st, 400)                                                   # convert first
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        self.ok("POST", "/api/migrate", {"ifmap": info["default"]})
        d = json.loads(self.ok("POST", "/api/rule-diff", {"ids": ["1"]}))["rules"]
        self.assertEqual([x["id"] for x in d], ["1"])
        self.assertEqual(d[0]["before"]["name"], "lan-to-internet")
        self.assertTrue({"after", "changed", "status", "reason", "todo"} <= set(d[0]))
        self.assertEqual(len(json.loads(self.ok("POST", "/api/rule-diff", {}))["rules"]), len(self.app.STATE["src_model"]["rules"]))
        st, _ = self.call("POST", "/api/rule-diff", {"ids": "1"})
        self.assertEqual(st, 400)

    def load_slot(self, slot, path):
        return json.loads(self.ok("POST", "/api/compare", open(path, "rb").read(), raw=True,
                                  headers={"X-Slot": slot, "X-Name": os.path.basename(path)}))

    def test_fortigate_to_fortigate(self):
        old = glob.glob(os.path.join(HERE, "samples", "Backup-*.conf"))
        new = glob.glob(os.path.join(HERE, "samples", "Baseline-*.conf"))
        if not old or not new:
            self.skipTest("real samples not present")
        self.load("source", old[0])
        t = self.load("target", new[0])
        mapping = {s["old"]: s["new"] for s in t.get("ports", {}).get("suggest", []) if isinstance(s, dict) and "old" in s}
        self.assertEqual(set(t["ports"]["live"]["options"]), {"skip_sections", "discard_unref", "policy_index_start", "force_keep"})
        r = json.loads(self.ok("POST", "/api/convert", {"mapping": mapping, "opts": {"skip_sections": ["users", "vpn", "dhcp"],
                                                                                     "discard_unref": True, "policy_index_start": 500}}))
        ids = [c["id"] for c in r["cli"]]                                     # ids only: never print the scripts
        kept = {i["msg"].split(" is carried")[0] for i in r["issues"] if i["area"] == "Options"}
        self.assertFalse([x for x in ids if x.startswith(("user ", "vpn ", "system dhcp")) and x not in kept], ids)
        self.assertTrue(kept and all(x.startswith(("user ", "vpn ")) for x in kept), kept)   # still used: stays, noted
        self.assertTrue(any(x["reason"].startswith("not selected") and "files A and B too" in x["reason"] for x in r["ledger"]))
        self.assertTrue(any(x["reason"] == "not referenced" for x in r["ledger"]))
        self.assertTrue(any(x["kind"] == "rule" and x["target"] == "500" for x in r["ledger"]))
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["request"]["opts"]["skip_sections"], ["users", "vpn", "dhcp"])
        a = self.ok("GET", "/api/download/conf-a").decode()
        self.assertNotIn("config system dhcp server", a)
        self.assertNotIn("\n    edit 500\n", a)                                  # file A keeps the old ids
        self.assertIn("\n    edit 500\n", self.ok("GET", "/api/download/conf-b").decode())
        x = self.ok("GET", "/api/download/analysis.xlsx")
        self.assertEqual(x[:2], b"PK")
        rep = self.ok("GET", "/api/download/report.html?kind=post").decode()
        self.assertIn("Not carried over", rep)
        self.assertNotRegex(rep, r"ENC [A-Za-z0-9+/=]{20,}")
        st, _ = self.call("POST", "/api/merge", {"sets": []})
        self.assertEqual(st, 400)
        z = zipfile.ZipFile(io.BytesIO(self.ok("GET", "/api/download/all.zip")))
        self.assertEqual(sum(n.endswith(".conf") for n in z.namelist()), 2)

    # ---- IPv6, dynamic routing and trust features (2026-12-05) ----------------------------------------------------
    V6 = FIX("fortigate", "extra", "ark-synthetic-ipv6-bgp-ospf.conf")

    def test_ipv6_routing_summary_and_support(self):
        """FortiGate summary carries the model's BGP / OSPF / IPv6 routes; model summaries carry ip6 and routing;
        the support panel counts IPv6, BGP and OSPF in the loaded file."""
        s = self.load("source", self.V6)["summary"]
        self.assertTrue(s["routing"]["bgp"]["neighbors"] and s["routing"]["ospf"]["areas"] and s["routing"]["routes6"])
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["summary"]["routing"], s["routing"])
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        rows = {r["feature"]: r for r in json.loads(self.ok("GET", "/api/support?src=fortigate&tgt=sophos"))["rows"]}
        self.assertTrue(rows["IPv6"]["count"] and rows["BGP"]["count"] and rows["OSPF"]["count"])
        self.assertEqual(rows["BGP"]["status"], support.P)
        self.assertNotIn("REDACTED", json.dumps(s["routing"]))                   # the fixture's BGP password is never read
        m = self.load("source", FIX("asa", "asa920-synthetic-ipv6-routing.cfg"))["msummary"]
        self.assertTrue(m["bgp"] and m["ospf"] and any(r["ip6"] for r in m["rows"]))
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        used = {r["name"] for r in info["rows"] if r["used"]}
        self.assertTrue({n["update_source"] for n in m["bgp"]["neighbors"] if n.get("update_source")} <= used)

    def test_equivalence_and_capacity(self):
        """/api/equivalence after a run (both paths), /api/capacity, capacity notes in the review gate and the reports."""
        import limits
        self.load("source", FIX("fortigate", "fgt72-small.conf"))
        self.ok("POST", "/api/target-vendor", {"vendor": "paloalto"})
        st, out = self.call("POST", "/api/equivalence", {})
        self.assertEqual(st, 400, out)                                               # convert first
        for bad in ({"model": 5}, {"model": "x" * 61}, {"model": "a\nb"}):
            self.assertEqual(self.call("POST", "/api/capacity", bad)[0], 400, bad)
        cap = json.loads(self.ok("POST", "/api/capacity", {"model": "PA-1410"}))
        self.assertEqual((cap["vendor"], cap["model"]), ("paloalto", "PA-1410"))
        self.assertTrue(any(r["item"] == "policies" and r["limit"] == 10000 and r["level"] == "ok" for r in cap["rows"]))
        old = limits.LIMITS["paloalto"]
        limits.LIMITS["paloalto"] = {"ARKTINY": {"policies": 1, "source": "test limit"}, **old}
        try:
            info = json.loads(self.ok("POST", "/api/mapinfo", {}))
            mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"], "opts": {}, "model": "ARK-TINY"}))
        finally:
            limits.LIMITS["paloalto"] = old
        self.assertTrue(any(r["item"] == "policies" and r["level"] == "error" for r in mig["capacity"]))
        n = [x for x in mig["notes"] if x.get("area") == "capacity"]
        self.assertTrue(n and n[0]["level"] == "error" and "over its limit of 1" in n[0]["msg"], n)
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["tgt_model_name"], "ARK-TINY")
        q = json.loads(self.ok("POST", "/api/equivalence", {}))
        self.assertEqual((q["label"], q["target"]), ("sampled, not exhaustive", "paloalto"))
        self.assertGreater(q["checked"], 20)
        for d in q["differences"]:
            self.assertEqual(set(d), {"flow", "before", "after", "cause"})
            self.assertNotEqual(d["before"]["action"] == "accept", d["after"]["action"] == "accept")
            self.assertIn(d["cause"]["kind"], ("", "shared", "ledger"))                 # the run's ledger was passed
        self.assertEqual(sum(q["causes"].values()), len(q["differences"]))
        rep = self.ok("GET", "/api/download/report.html?kind=post").decode()
        for t in ("Equivalence check", "sampled, not exhaustive", "Capacity of the new box", "test limit"):
            self.assertIn(t, rep)
        rj = json.loads(self.ok("GET", "/api/download/report.json"))
        self.assertEqual(rj["equivalence"]["checked"], q["checked"])
        self.assertTrue(rj["capacity"])
        json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"], "opts": {}}))   # a new run: the check is gone
        self.assertIsNone(json.loads(self.ok("GET", "/api/download/report.json"))["equivalence"])
        self.load("source", FIX("fortigate", "fgt72-small.conf"))                  # FortiGate to FortiGate: file B is checked
        t = self.load("target", self.V6)
        mapping = {p["name"]: p["name"] for p in t["target"]["ports"]}
        self.ok("POST", "/api/convert", {"mapping": mapping, "model": "FGT60F"})
        q = json.loads(self.ok("POST", "/api/equivalence", {}))
        self.assertGreater(q["checked"], 0)
        self.assertEqual(q["target"], "fortigate")
        self.assertEqual(sum(q["causes"].values()), len(q["differences"]))

    def test_bulk_rename(self):
        """/api/rename (preview, apply) and /api/rename/undo; applied names reach the conversion and survive an ASA re-read."""
        self.load("source", FIX("huawei", "usg6650-synthetic-full.cfg"))
        self.ok("POST", "/api/target-vendor", {"vendor": "sophos"})
        m = self.app.STATE["src_model"]
        before = [a["name"] for a in m["addresses"]]
        for bad in ({"kind": "bogus", "mode": "prefix", "a": "x"}, {"kind": "address", "mode": "zz", "a": "x"},
                    {"kind": "address", "mode": "prefix"}, {"kind": "address", "mode": "regex", "a": "("},
                    {"kind": "address", "mode": "upper", "only": "x"}, [1]):
            self.assertEqual(self.call("POST", "/api/rename", bad)[0], 400, bad)
        pv = json.loads(self.ok("POST", "/api/rename", {"kind": "address", "mode": "prefix", "a": "AX_", "preview": True}))
        self.assertTrue(pv["map"] and not pv["applied"])
        self.assertEqual([a["name"] for a in self.app.STATE["src_model"]["addresses"]], before)   # preview changes nothing
        j = json.loads(self.ok("POST", "/api/rename", {"kind": "address", "mode": "prefix", "a": "AX_"}))
        self.assertEqual(j["map"], pv["map"])
        self.assertEqual(j["renames"][-1]["kind"], "address")
        self.assertTrue(all(a["name"].startswith("AX_") for a in j["msummary"]["addresses"] if a["name"] in pv["map"].values()))
        info = json.loads(self.ok("POST", "/api/mapinfo", {}))
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"], "opts": {"discard_unref": False}}))
        self.assertIn(next(iter(pv["map"].values())), mig["files"][0]["preview"])           # the new name is written
        j = json.loads(self.ok("POST", "/api/rename/undo", {}))
        self.assertEqual(set(j["map"]), set(pv["map"].values()))
        self.assertEqual([a["name"] for a in self.app.STATE["src_model"]["addresses"]], before)
        self.assertEqual(self.call("POST", "/api/rename/undo", {})[0], 400)            # nothing renamed left
        self.load("source", DC)                                                        # ASA: a re-read replays the rename
        self.ok("POST", "/api/target-vendor", {"vendor": "fortigate"})
        j = json.loads(self.ok("POST", "/api/rename", {"kind": "service", "mode": "suffix", "a": "_S"}))
        self.assertTrue(j["map"])
        self.ok("POST", "/api/routes", {"extra_routes": [{"dst": "10.60.0.20/32", "gateway": "10.50.0.254", "interface": "inside"}]})
        names2 = {s["name"] for s in self.app.STATE["src_model"]["services"]}
        self.assertTrue(set(j["map"].values()) <= names2)
        self.assertEqual(len(self.app.STATE["merge_hist"]), 1)
        self.load("source", FIX("fortigate", "fgt72-small.conf"))                     # FortiGate to FortiGate: refused
        self.load("target", self.V6)
        self.assertEqual(self.call("POST", "/api/rename", {"kind": "address", "mode": "upper"})[0], 400)

    def test_project_save_open(self):
        """/api/project/save and /api/project/open: files, renames, hit counts, model name and page choices come back;
        typed VPN keys never go in; clear messages for a missing / wrong password and for a file that is not a project."""
        self.assertEqual(self.call("POST", "/api/project/save", {})[0], 400)            # nothing loaded
        self.load("source", DC)
        self.ok("POST", "/api/target-vendor", {"vendor": "paloalto"})
        self.ok("POST", "/api/capacity", {"model": "PA-1420"})
        self.ok("POST", "/api/hitcounts", show_access_list(DC, lambda acl, line: 10 * line + 1).encode(), raw=True)
        mp = json.loads(self.ok("POST", "/api/rename", {"kind": "address", "mode": "suffix", "a": "_r"}))["map"]
        self.ok("POST", "/api/routes", {"extra_routes": [{"dst": "10.60.0.20/32", "gateway": "10.50.0.254", "interface": "inside"}]})
        ui = {"ifmap": {"inside": {"port": "ethernet1/2", "zone": "trust"}}, "decisions": {"OUTSIDE_IN:6": "skip"},
              "resolved": {"k": {"choice": "accept", "note": ""}}, "tmodel": "PA-1420", "vpnKeys": {"t": "Never-Saved-Key-99"}}
        self.assertEqual(self.call("POST", "/api/project/save", {"password": 5})[0], 400)
        blob = self.ok("POST", "/api/project/save", {"password": "pw-123", "ui": ui})
        self.assertTrue(blob.startswith(b"ARKPROJ1P"))
        import project
        self.assertNotIn("Never-Saved-Key-99", json.dumps(project.load(blob, "pw-123"), default=str))
        hits = {str(r["id"]): r["hits"] for r in self.app.STATE["src_model"]["rules"] if r.get("hits") is not None}
        self.ok("POST", "/api/clear", {})
        b64 = base64.b64encode(blob).decode()
        for body, word in (({"data": b64}, "password"), ({"data": b64, "password": "nope"}, "Wrong password"),
                           ({"data": base64.b64encode(b"hello").decode()}, "not an Ark project"), ({"data": "%%"}, "not an Ark project"),
                           ({}, "base64")):
            st, out = self.call("POST", "/api/project/open", body)
            self.assertEqual(st, 400, body)
            self.assertIn(word, json.loads(out)["error"])
        j = json.loads(self.ok("POST", "/api/project/open", {"data": b64, "password": "pw-123"}))
        self.assertEqual(j["ui"], {k: v for k, v in ui.items() if k != "vpnKeys"})
        s = j["session"]
        self.assertEqual((s["src_vendor"], s["tgt_vendor"], s["tgt_model_name"]), ("asa", "paloalto", "PA-1420"))
        self.assertEqual(s["hits"], hits)
        self.assertTrue(set(mp.values()) <= {a["name"] for a in s["msummary"]["addresses"]})
        m = self.app.STATE["src_model"]
        self.assertEqual(m["read_opts"]["extra_routes"][0]["dst"], "10.60.0.20/32")    # reader options come back
        self.assertEqual(json.loads(self.ok("POST", "/api/rename/undo", {}))["map"], {b: a for a, b in mp.items()})
        plain = self.ok("POST", "/api/project/save", {})                               # no password: this user only
        self.assertTrue(plain.startswith(b"ARKPROJ1-"))
        self.ok("POST", "/api/project/open", {"data": base64.b64encode(plain).decode()})

    def test_review_round_app(self):
        """Review fixes (2026-12-05): merge undo never takes back a rename; FortiGate to FortiGate capacity counts every
        VDOM; old FortiOS headers ('5.02') load; project ui opts keep migration options only; a project that fails to
        read keeps the loaded session; an empty output gets its own equivalence message."""
        self.load("source", DC)
        self.ok("POST", "/api/target-vendor", {"vendor": "fortigate"})
        d = analyze.duplicates(self.app.STATE["src_model"])[0]
        self.ok("POST", "/api/merge", {"sets": [{"kind": d["kind"], "keep": d["keep"], "remove": [n for n in d["names"] if n != d["keep"]]}]})
        mp = json.loads(self.ok("POST", "/api/rename", {"kind": "address", "mode": "prefix", "a": "N_"}))["map"]
        st, out = self.call("POST", "/api/merge/undo", {})
        self.assertEqual(st, 400)
        self.assertIn("rename", json.loads(out)["error"])
        s = json.loads(self.ok("GET", "/api/session"))
        self.assertEqual((s["last_op"], len(s["renames_done"])), ("rename", 1))         # nothing was undone
        self.assertTrue(set(mp.values()) <= {a["name"] for a in self.app.STATE["src_model"]["addresses"]})
        self.ok("POST", "/api/rename/undo", {})
        self.assertEqual(json.loads(self.ok("POST", "/api/merge/undo", {}))["merged"], len(d["names"]) - 1)
        # project: opts keep migration options only; a damaged project keeps the session
        blob = self.ok("POST", "/api/project/save", {"ui": {"opts": {"iface_disabled": False, "x": "Typed-Secret-77"}}})
        j = json.loads(self.ok("POST", "/api/project/open", {"data": base64.b64encode(blob).decode()}))
        self.assertEqual(j["ui"], {"opts": {"iface_disabled": False}})
        import project
        bad = project.save({"ark": 1, "src": {"name": "x.conf", "raw": b"#config-version=FG100E-7.0.12-FW-build0523-230807:opmode=0:vdom=0\nconfig firewall policy\n    edit 1\n        set srcintf\n"}})
        was = self.app.STATE["src_name"]
        orig = self.app.migrate.read
        self.app.migrate.read = lambda *a, **k: (_ for _ in ()).throw(ValueError("reader failed"))
        try:
            self.assertEqual(self.call("POST", "/api/project/open", {"data": base64.b64encode(bad).decode()})[0], 400)
        finally:
            self.app.migrate.read = orig
        self.assertEqual((self.app.STATE["src_name"], self.app.STATE["src_vendor"]), (was, "asa"))   # session kept
        # FortiGate to FortiGate: the capacity check counts every VDOM the engine copies
        self.load("source", FIX("fortigate", "fgt72-hq-vdom.conf"))
        self.load("target", self.V6)
        vd = migrate.module("fortigate").vdoms(raw(FIX("fortigate", "fgt72-hq-vdom.conf")))
        total = sum(len(migrate.read("fortigate", raw(FIX("fortigate", "fgt72-hq-vdom.conf")).decode(), "x", {"vdom": v})["rules"]) for v in vd)
        rows = json.loads(self.ok("POST", "/api/capacity", {"model": "FGT60F"}))["rows"]
        self.assertGreater(len(vd), 1)
        self.assertEqual(next(r["count"] for r in rows if r["item"] == "policies"), total)
        # FortiOS 5 / 7.04-style two-part versions in the first line
        for f in (FIX("fortigate", "extra", "fwf60d-old-full.conf"), FIX("fortigate", "fgt74-vigil-demo.conf")):
            self.assertEqual(self.load("source", f)["vendor"], "fortigate", f)
        # an empty output: its own message, not "convert first"
        self.load("source", FIX("asa", "extra", "batfish-acl-object.cfg"))
        self.ok("POST", "/api/target-vendor", {"vendor": "paloalto"})
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": {}, "opts": {}}))
        if not (mig["files"] and mig["files"][0].get("preview")):
            st, out = self.call("POST", "/api/equivalence", {})
            self.assertEqual(st, 400)
            self.assertIn("output is empty", json.loads(out)["error"])

class ReviewRound(unittest.TestCase):
    """Conversion fixes from the 2026-12-05 review (IPv6 / BGP / OSPF round)."""
    V6 = FIX("fortigate", "extra", "ark-synthetic-ipv6-bgp-ospf.conf")
    HW = FIX("huawei", "usg6000e-synthetic-ipv6-routing.cfg")

    def conv(self, path, tgt, opts=None, text=None):
        data = raw(path) if text is None else text.encode()
        v = migrate.detect(data)
        m = migrate.read(v, data if v in migrate.BYTES_IN else data.decode("utf-8", "replace"), os.path.basename(path))
        ifm = migrate.default_ifmap(m, tgt, [], suggest=True)
        return m, ifm, migrate.run(m, tgt, ifm, opts or {})

    def led(self, out, kind, name):
        return next(x for x in out["ledger"] if x["kind"] == kind and x["name"] == name)

    def test_asa_dual_stack_nat_and_fqdn_family(self):
        m, ifm, out = self.conv(self.V6, "asa")
        s = out["files"][0]["content"]
        self.assertIn("nat (inside,outside) after-auto source dynamic LAN4 interface\n", s)      # IPv4 part of rule 1
        self.assertEqual(self.led(out, "rule", "1")["status"], "disabled")   # supersedes the NAT 'partial' row
        self.assertIn("deny ip object web6 object updates6 inactive", s)                          # FQDN is fqdn v4
        r4 = self.led(out, "rule", "4")
        self.assertEqual(r4["status"], "disabled")
        self.assertIn("fqdn v4", r4["reason"])
        self.assertTrue(any("Rule 4" in n["msg"] and "may now pass" in n["msg"] for n in out["notes"]))
        self.assertTrue(any("other vendors: the IPv4 part at most" in n["msg"] for n in out["notes"]))
        m, ifm, out = self.conv(self.V6, "sonicwall")
        r4 = self.led(out, "rule", "4")
        self.assertIn("FQDN updates6 is an IPv4 object", r4["reason"])
        self.assertIn("may now pass", r4["reason"])

    def test_loopbacks_mapped_by_default(self):
        m = migrate.read("fortigate", raw(self.V6).decode(), "v6")
        want = {"fortigate": "lo0", "paloalto": "loopback.1", "huawei": "LoopBack0", "asa": "Loopback0", "sophos": "", "sonicwall": ""}
        for t, port in want.items():
            self.assertEqual(migrate.default_ifmap(m, t, [], suggest=True)["lo0"]["port"], port, t)
        for t in ("fortigate", "paloalto", "huawei", "asa"):
            m, ifm, out = self.conv(self.V6, t)
            s = out["files"][0]["content"]
            self.assertIn("10.255.255.1", s, t)                                                    # the loopback is written
            nb = [x for x in out["ledger"] if x["kind"] == "bgp" and x["name"] == "neighbor 10.255.255.2"]
            self.assertTrue(all(x["status"] == "converted" for x in nb), (t, nb))
        for t in ("sophos", "sonicwall"):
            m, ifm, out = self.conv(self.V6, t)
            self.assertIn("has no loopback interface", self.led(out, "interface", "lo0")["reason"])
        q = migrate.equivalence(m, "paloalto", self.conv(self.V6, "paloalto")[2]["files"],
                                migrate.default_ifmap(m, "paloalto", [], suggest=True), 2000)
        self.assertEqual(q["differences"], [])                                                     # loopback: own zone

    def test_filtered_redistribution_left_out(self):
        hw = migrate.read("huawei", raw(self.HW), "hw")
        self.assertEqual(hw["bgp"]["redistribute"], ["connected"])                             # route-policy STATIC-OUT
        fgt = raw(self.V6).decode().replace('config redistribute "static"\n        set status enable',
                                             'config redistribute "static"\n        set status enable\n        set route-map "RM-OUT"')
        asa_txt = raw(FIX("asa", "asa920-synthetic-ipv6-routing.cfg")).decode().replace(" redistribute static subnets",
                                                                                      " redistribute static subnets route-map RM")
        for path, text, proto, src_v in ((self.V6, fgt, "bgp", "fortigate"), (FIX("asa", "asa920-synthetic-ipv6-routing.cfg"), asa_txt, "ospf", "asa")):
            m = migrate.read(src_v, text, "x")
            self.assertNotIn("static", m[proto]["redistribute"], src_v)
            self.assertIn("static", m[proto]["lost"], src_v)
        for t in ("fortigate", "asa", "paloalto", "sonicwall"):
            m, ifm, out = self.conv(self.HW, t)
            row = next(x for x in out["ledger"] if x["kind"] == "bgp" and x["name"] == "AS 65010")
            self.assertEqual(row["status"], "partial", t)
            self.assertIn("STATIC-OUT", row["reason"], t)
        s = self.conv(self.HW, "asa")[2]["files"][0]["content"]
        self.assertNotIn("redistribute static", s[s.index("router bgp"):s.index("router ospf")])   # BGP: never unfiltered

    def test_ospf_area_type_and_bgp_without_neighbors(self):
        for t, line in (("fortigate", "set type stub"), ("asa", " area 0.0.0.1 stub"), ("huawei", "  stub")):
            m, ifm, out = self.conv(self.HW, t)
            s = out["files"][0]["content"]
            self.assertIn(line, s, t)
            back = migrate.read(t, s if t != "huawei" else s.encode(), "back")
            self.assertEqual([a.get("type") for a in back["ospf"]["areas"] if a["id"] == "0.0.0.1"], ["stub"], t)
        m, ifm, out = self.conv(self.V6, "asa")                                   # passive-interface internal1
        self.assertIn("no passive-interface for OSPFv2", " ".join(n["msg"] for n in out["notes"]))
        hq = FIX("fortigate", "fgt72-hq-vdom.conf")
        for t in ("asa", "huawei", "paloalto", "sophos", "sonicwall"):
            m, ifm, out = self.conv(hq, t)
            rows = [x for x in out["ledger"] if x["kind"] == "bgp" and x["name"] in ("AS 65000", "65000")]
            self.assertTrue(rows and all(x["status"] == "partial" and "peers with nobody" in x["reason"] for x in rows), t)

    def test_equivalence_asa_shutdown_and_interior_samples(self):
        m, ifm, out = self.conv(self.V6, "asa")                                 # interfaces written shut down (default)
        self.assertIn("\n shutdown\n", out["files"][0]["content"])
        q = migrate.equivalence(m, "asa", out["files"], ifm, 2000)
        # rule 1 is written inactive (an ASA ACL cannot keep its wan1-only limit): expected, ledger 'disabled'
        self.assertEqual({(x["before"]["rule"], x["after"]["rule"]) for x in q["differences"]},
                         {("lan-out-dual", "(implicit deny)")})
        self.assertTrue(any("taken as up" in x for x in q["skipped"]))
        import simulate                                                          # a /64 narrowed inside: still seen
        a = model.empty("fortigate")
        # n6 connected on p2: a destination the source has no route for is not checked (simulate.py)
        a["interfaces"] = [model.iface("p1", ip="10.0.0.1/24"), model.iface("p2", ip="10.1.0.1/24", ip6="2001:db8::1/64")]
        a["addresses"] = [model.addr("n6", "subnet", "2001:db8::/64")]
        a["rules"] = [model.rule(1, src_if=["p1"], dst_if=["p2"], dst=["n6"], action="accept")]
        b = copy.deepcopy(a)
        b["addresses"] = [model.addr("n6", "subnet", "2001:db8::/64"), model.addr("hole", "subnet", "2001:db8:0:0:7000::/66")]
        b["rules"].insert(0, model.rule(0, src_if=["p1"], dst_if=["p2"], dst=["hole"], action="deny"))
        self.assertTrue(simulate.equivalence(a, b, 500)["differences"])


class EquivalenceCauses(unittest.TestCase):
    """Each equivalence difference says why it is there (migrate.causes); the suggested map writes on FortiGate."""
    HQ, SMALL, HW = FIX("fortigate", "fgt72-hq-vdom.conf"), FIX("fortigate", "fgt72-small.conf"), FIX("huawei", "usg6650-synthetic-full.cfg")

    def read(self, path, vdom=""):
        data = raw(path)
        v = migrate.detect(data)
        return migrate.read(v, data if v in migrate.BYTES_IN else data.decode("utf-8"), os.path.basename(path),
                            {"vdom": vdom} if vdom else None)

    def test_shared_zone(self):
        """Two OFFICE VLANs mapped into one PAN-OS zone: guest traffic now matches the LAN's internet rule."""
        m = self.read(self.HQ, "OFFICE")
        R = lambda p, z: {"port": p, "zone": z, "level": None, "nameif": ""}
        ifmap = {"wan1": R("ethernet1/1", "untrust"), "LAG-CORE": R("ethernet1/2", "core"), "VL10-DATA": R("ethernet1/2.10", "LAN"),
                 "VL50-GUEST": R("ethernet1/2.50", "LAN"), "VL100-SRV": R("ethernet1/2.100", "SRV")}
        r = migrate.run(m, "paloalto", ifmap, {})
        q = migrate.equivalence(m, "paloalto", r["files"], ifmap, 2000, ledger=r["ledger"])
        d = [x for x in q["differences"] if x["cause"]["kind"] == "shared"]
        self.assertTrue(d)
        self.assertEqual((d[0]["flow"]["src_if"], d[0]["after"]["action"]), ("VL50-GUEST", "accept"))
        self.assertIn("VL50-GUEST and VL10-DATA share zone LAN on the target", d[0]["cause"]["text"])
        self.assertEqual(q["causes"]["shared"], len(d))
        self.assertEqual(sum(q["causes"].values()), len(q["differences"]))

    def test_ledger_and_unexplained(self):
        """A rule Ark writes disabled (plc-updates: FQDN destination, no Huawei domain-set) is 'ledger'; without the ledger
        the same difference has no known cause, listed first. Each interface in its own zone: nothing shared."""
        m = self.read(self.SMALL)
        ifmap = {k: dict(v, zone=k) for k, v in batch.ifmap_for(m, "huawei", {}).items()}
        r = migrate.run(m, "huawei", ifmap, {})
        q = migrate.equivalence(m, "huawei", r["files"], ifmap, 2000, ledger=r["ledger"])
        d = [x for x in q["differences"] if x["before"]["rule"] == "plc-updates"]
        self.assertTrue(d)
        self.assertEqual(d[0]["cause"]["kind"], "ledger")
        self.assertTrue(d[0]["cause"]["text"].startswith("plc-updates: disabled: "), d[0]["cause"]["text"])
        kinds = [x["cause"]["kind"] for x in q["differences"]]
        self.assertEqual(kinds, sorted(kinds, key=migrate.CAUSE_ORDER.get))                 # unexplained first
        q = migrate.equivalence(m, "huawei", r["files"], ifmap, 2000)
        n = q["causes"]
        self.assertEqual(n, {"": len(q["differences"]), "shared": 0, "ledger": 0})
        self.assertEqual(q["differences"][0]["cause"], {"kind": "", "text": "No known cause: check this rule by hand."})
        self.assertEqual(report.cause_text(q), f": {n['']} unexplained, {n['shared']} shared zone, 0 in the ledger")
        html = report.sections({"kind": "post", "equivalence": q})
        self.assertIn(f"differences: {n['']} unexplained", html)
        self.assertIn("<th>Cause</th>", html)
        self.assertNotIn("Not simulated", html)                                   # was 'Not simulated: NAT is not simulated'

    def test_fortigate_vlan_names_fit(self):
        """Huawei VLANs to FortiGate: the suggested port is the source name cut to FortiOS's 15 characters, so the VLANs,
        zones trust/dmz and their rules are written (they were all refused: 'longer than 15 characters')."""
        m = self.read(self.HW)
        ifmap = batch.ifmap_for(m, "fortigate", {})
        self.assertEqual((ifmap["GigabitEthernet1/0/1.10"]["port"], ifmap["GigabitEthernet1/0/1.20"]["port"]),
                         ("GigabitEthe1.10", "GigabitEthe1.20"))
        r = migrate.run(m, "fortigate", ifmap, {})
        led = {(x["kind"], x["name"]): x["status"] for x in r["ledger"]}
        self.assertNotEqual(led[("interface", "GigabitEthernet1/0/1.10")], "manual")
        self.assertNotIn(led[("rule", "2")], ("manual", "disabled"))                            # LAN_Out is written
        q = migrate.equivalence(m, "fortigate", r["files"], ifmap, 2000, ledger=r["ledger"])
        self.assertFalse([x for x in q["differences"] if x["before"]["rule"] in ("LAN_Out", "Allow_Web")])
        self.assertEqual(migrate.vlan_port({"name": "VL10-DATA"}, "x1", "fortigate", set()), "VL10-DATA")   # name kept
        self.assertEqual(migrate.vlan_port({"name": "VL10-DATA", "vlan": 10}, "x1", "paloalto", set()), "x1.10")


if __name__ == "__main__":
    unittest.main()
