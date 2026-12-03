"""Tests for the official-tool features (names, analyze, support, ledger, reports, endpoints): python test_features.py
Uses fixtures/ always and the real backups in samples/ when present. Never prints file content, keys or ENC values."""
import copy, datetime, glob, http.client, io, json, os, sys, threading, unittest, zipfile
from http.server import ThreadingHTTPServer
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze, migrate, model, names, support

FIX = lambda *p: os.path.join(HERE, "fixtures", *p)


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
            support.rows("asa", "sophos")

    def test_supported_rows_are_backed_by_fixtures(self):
        """Every Supported cross-vendor row with a writer stat must be written from at least one fixture."""
        files = {v: [(f, open(f, "rb").read()) for f in glob.glob(FIX(v, "*"))] for v in ("fortigate", "sophos")}
        syn = FIX("sophos", "sfos-synthetic-full.xml")                         # same file, rule pointed at its group
        files["sophos"].append((syn, open(syn, "rb").read().replace(b"<DestinationNetworks><Network>web-srv<",
                                                                    b"<DestinationNetworks><Network>dmz-hosts<")))
        for src, tgt in (("fortigate", "sophos"), ("sophos", "fortigate")):
            stats = []
            for f, data in files[src]:
                m = migrate.read(src, data if src == "sophos" else data.decode("utf-8", "replace"), f)
                ports = [i["name"] for i in m["interfaces"] if i["kind"] == "physical"]
                ifmap = {k: v for k, v in migrate.default_ifmap(m, tgt, ports).items()}
                for i in m["interfaces"]:
                    ifmap.setdefault(i["name"], {"port": i["name"], "zone": migrate.guess_zone(i)})
                    ifmap[i["name"]]["port"] = ifmap[i["name"]]["port"] or i["name"]
                stats.append(migrate.run(m, tgt, ifmap, {"discard_unref": False})["stats"])
            for feat, status, _ in support.SUPPORT[(src, tgt)]:
                key = support.STAT.get(feat, {}).get(tgt)
                if status == support.S and key:
                    self.assertTrue(any(s.get(key) for s in stats), f"{src}->{tgt} {feat}: no fixture writes {key}")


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
        use, warn = migrate.applied("fortigate", "sophos", {"keep_names": True, "skip_sections": ["interfaces", "users"]})
        self.assertNotIn("keep_names", use)
        self.assertEqual(use["skip_sections"], ["users"])
        self.assertEqual(len(warn), 2)
        self.assertEqual(migrate.applied("fortigate", "sophos", {})[1], [])               # defaults never warn
        self.assertEqual(migrate.live("fortigate", "fortigate")[0], {"skip_sections"})

    def test_typed_vpn_key_reported_only_when_written(self):
        import report
        s = migrate.read("sophos", open(FIX("sophos", "sample2-interfaces-vpn.xml"), "rb").read(), "s2")
        ports = [i["name"] for i in s["interfaces"] if i["kind"] == "physical"]
        r = migrate.run(s, "fortigate", migrate.default_ifmap(s, "fortigate", ports), {}, {v["name"]: "Unique-Key-12345" for v in s["vpns"]})
        self.assertTrue(r["vpn_keys"] and not any(r["vpn_keys"].values()))           # the writer does not take keys yet
        self.assertNotIn("Unique-Key-12345", json.dumps(r, default=str))
        rows = report.vpn_rows(s, r["vpn_keys"])
        self.assertTrue(all(x["status"].startswith("entered, not in the output") for x in rows))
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
        mig = json.loads(self.ok("POST", "/api/migrate", {"ifmap": info["default"], "hostname": "x", "opts": {"keep_names": True},
                                                          "vpn_keys": {t: key for t in tun}, "decisions": {"1": "disabled"}}))
        self.assertTrue(mig["report_ready"] and mig["ledger"])
        self.assertNotIn("keep_names", mig["options"])                                 # no writer applies it yet: named, not used
        self.assertTrue(any("keep_names" in n["msg"] for n in mig["notes"]))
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
        for text in ("Decisions", "done by hand", "Unresolved at export (1)", "Planted issue B", "Exported with these open"):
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
        self.assertIn("deletions.txt", [f["name"] for f in e["files"]])
        self.ok("GET", e["files"][0]["url"])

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
        r = json.loads(self.ok("POST", "/api/convert", {"mapping": mapping, "opts": {"skip_sections": ["users", "vpn"]}}))
        self.assertFalse([c for c in r["cli"] if c["id"].startswith(("user ", "vpn "))])
        self.assertTrue(any(x["reason"].startswith("not selected") and "files A and B" in x["reason"] for x in r["ledger"]))
        self.assertEqual(json.loads(self.ok("GET", "/api/session"))["request"]["opts"]["skip_sections"], ["users", "vpn"])
        rep = self.ok("GET", "/api/download/report.html?kind=post").decode()
        self.assertIn("Not carried over", rep)
        self.assertNotRegex(rep, r"ENC [A-Za-z0-9+/=]{20,}")
        st, _ = self.call("POST", "/api/merge", {"sets": []})
        self.assertEqual(st, 400)
        z = zipfile.ZipFile(io.BytesIO(self.ok("GET", "/api/download/all.zip")))
        self.assertEqual(sum(n.endswith(".conf") for n in z.namelist()), 2)


if __name__ == "__main__":
    unittest.main()
