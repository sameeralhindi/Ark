"""Tests for batch.py (feature 6): python test_batch.py. Uses public fixtures only; never prints file content."""
import contextlib, csv, io, json, os, sys, tempfile, unittest, zipfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import batch

FIX = lambda *p: os.path.join(HERE, "fixtures", *p)
HW, SF = FIX("huawei", "usg6650-synthetic-full.cfg"), FIX("sophos", "sfos-synthetic-full.xml")


def unzip(z):
    zf = zipfile.ZipFile(io.BytesIO(z))
    return zf, list(csv.DictReader(io.StringIO(zf.read("summary.csv").decode("utf-8"))))


class Batch(unittest.TestCase):
    def test_folders_reports_and_summary(self):
        with open(SF, "rb") as f:
            sf = f.read()
        z = batch.run([HW, ("sfos-synthetic-full.xml", sf), ("dir/sfos-synthetic-full.xml", sf), ("junk.txt", b"hello")],
                      "sophos")
        zf, rows = unzip(z)
        self.assertEqual([r["file"] for r in rows], ["usg6650-synthetic-full.cfg", "sfos-synthetic-full.xml",
                                                     "sfos-synthetic-full.xml", "junk.txt"])
        self.assertEqual(list(rows[0]), list(batch.SUMMARY))
        self.assertEqual(rows[0]["vendor"], "huawei")
        self.assertEqual(int(rows[1]["rules"]), 2)
        self.assertEqual(sum(int(rows[0][k]) for k in batch.SUMMARY[3:8]), int(rows[0]["rules"]))   # every rule counted
        self.assertTrue(rows[3]["errors"].startswith("failed:"))
        names = zf.namelist()
        for d in ("usg6650-synthetic-full", "sfos-synthetic-full", "sfos-synthetic-full_2"):
            self.assertIn(f"{d}/report.html", names)
            self.assertIn("Migration report", zf.read(f"{d}/report.html").decode("utf-8"))
            j = json.loads(zf.read(f"{d}/report.json"))
            self.assertEqual(j["meta"]["tgt_vendor"], "sophos")
            self.assertTrue(any(x["kind"] == "rule" for x in j["ledger"]))
            self.assertTrue(len([n for n in names if n.startswith(d + "/")]) > 2)          # the writer's own files too
        self.assertFalse([n for n in names if n.startswith("junk")])
        self.assertFalse([n for n in names if ".." in n or n.startswith("/")])

    def test_map_file_applies_and_suggestions_fill_the_rest(self):
        text = ("# shared map\nGigabitEthernet1/0/1 -> Port2 zone=LAN\nGigabitEthernet1/0/2 -> -\n"
                "Port3 -> Port7 zone=DMZ\nnot-in-any-file -> Port9\n")
        zf, rows = unzip(batch.run([HW, SF], "sophos", text))
        tgt = lambda d: {x["name"]: x for x in json.loads(zf.read(f"{d}/report.json"))["ledger"] if x["kind"] == "interface"}
        hw, sf = tgt("usg6650-synthetic-full"), tgt("sfos-synthetic-full")
        self.assertEqual(hw["GigabitEthernet1/0/1"]["target"], "Port2")
        self.assertEqual(hw["GigabitEthernet1/0/1.10"]["target"], "Port2.10")     # VLAN follows its mapped parent
        self.assertEqual(hw["GigabitEthernet1/0/2"]["status"], "skipped")         # '-' = left out
        self.assertNotIn(hw["GigabitEthernet1/0/0"]["target"], ("", "Port2"))    # suggestion, never the mapped port
        self.assertEqual((sf["Port3"]["target"], sf["Port1"]["target"]), ("Port7", "Port1"))

    def test_fortigate_vlan_names_and_difference_causes(self):
        """A VLAN following its mapped parent onto FortiGate gets a name FortiOS accepts (15 characters), so it is written;
        summary.csv's differences say how many are unexplained / shared zone / in the ledger."""
        zf, rows = unzip(batch.run([HW, FIX("fortigate", "fgt72-small.conf")], "fortigate", "GigabitEthernet1/0/1 -> port2\n"))
        led = {x["name"]: x for x in json.loads(zf.read("usg6650-synthetic-full/report.json"))["ledger"] if x["kind"] == "interface"}
        self.assertEqual(led["GigabitEthernet1/0/1.10"]["target"], "GigabitEthe1.10")
        self.assertNotEqual(led["GigabitEthernet1/0/1.10"]["status"], "manual")
        d = rows[1]["differences"]
        self.assertRegex(d, r"^0 of \d+ sampled flows$" if d.startswith("0 ") else
                         r"^\d+ of \d+ sampled flows: \d+ unexplained, \d+ shared zone, \d+ in the ledger$")

    def test_parse_ifmap(self):
        got = batch.parse_ifmap("a -> p1 zone=L-1 nameif=in level=250  # c\nb -> -\nc ->\n\n# x\n")
        self.assertEqual(got, {"a": {"port": "p1", "zone": "L_1", "nameif": "in", "level": 100}, "b": {"port": ""},
                               "c": {"port": ""}})
        self.assertRaises(ValueError, batch.parse_ifmap, "no arrow here")
        self.assertRaises(ValueError, batch.parse_ifmap, "a -> p1\x01")             # would add a command to a script
        self.assertRaises(ValueError, batch.run, [SF], "sophos", "bad line")
        self.assertRaises(ValueError, batch.run, [SF], "nokia")
        self.assertRaises(ValueError, batch.run, [SF], "sophos", None, {"no_such_option": 1})

    def test_safe_names(self):
        for bad in ("../../evil", "..\\x", "a/b", "c:d", ".hidden", "", "\x00x"):
            s = batch.safe(bad)
            self.assertTrue(s and "/" not in s and "\\" not in s and ":" not in s and not s.startswith("."), repr(s))
        self.assertEqual([batch.safe(x) for x in ("CON", "nul", "com1.cfg", "Lpt9", "a.cfg ", "fw. ", "...", "console")],
                         ["_CON", "_nul", "_com1.cfg", "_Lpt9", "a.cfg", "fw", "_", "console"])

    def test_summary_says_what_rule_counts_hide(self):
        """A 3-VDOM backup with no map: VDOMs not read and unmapped interfaces are in 'notes'; unused map lines in
        map-unused.txt."""
        zf, rows = unzip(batch.run([FIX("fortigate", "fgt72-hq-vdom.conf"), HW], "sophos", "nowhere0 -> Port9\n"))
        n = rows[0]["notes"]
        self.assertIn("not read: VDOM root, VDOM DMZ", n)
        self.assertRegex(n, r"\d+ interface\(s\) not mapped \(rules on them disabled\): ")
        self.assertIn("map-unused.txt", zf.namelist())
        self.assertIn("nowhere0", zf.read("map-unused.txt").decode("utf-8"))
        zf, _ = unzip(batch.run([HW], "sophos", "GigabitEthernet1/0/1 -> Port2\n"))
        self.assertNotIn("map-unused.txt", zf.namelist())

    def test_cli(self):
        with tempfile.TemporaryDirectory() as t:
            out, mp = os.path.join(t, "o.zip"), os.path.join(t, "m.txt")
            with open(mp, "w", encoding="utf-8") as f:
                f.write("Port1 -> Port4\n")
            with contextlib.redirect_stdout(io.StringIO()) as so:
                self.assertEqual(batch.main(["sophos", SF, os.path.join(t, "missing.cfg"), "--map", mp, "-o", out]), 0)
            self.assertIn("sfos-synthetic-full.xml", so.getvalue())
            with open(out, "rb") as f:
                _, rows = unzip(f.read())
            self.assertTrue(rows[1]["errors"].startswith("failed: FileNotFoundError"))
            with open(mp, "w", encoding="utf-8") as f:
                f.write("nonsense\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(batch.main(["sophos", SF, "--map", mp, "-o", out]), 2)


if __name__ == "__main__":
    unittest.main()
