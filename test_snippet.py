"""Tests for snippet.py + the /api/snippet edit path in app.py (show, save, strip admin passwords): python test_snippet.py
Only fixtures/ is used (samples/ hold real customer backups and are never read here)."""
import glob, os, re, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))
import app, snippet
import snip_sweep as sw


def fixture_files():
    out = []
    for v in ("fortigate", "asa", "huawei", "paloalto", "sonicwall", "sophos"):
        out += [f for f in sorted(glob.glob(os.path.join(HERE, "fixtures", v, "**", "*"), recursive=True))
                if os.path.isfile(f) and not f.endswith((".md", ".json"))]
    return out


def fx(*p):
    with open(os.path.join(HERE, "fixtures", *p), "rb") as f:
        return f.read()


def load(data, name="t.conf"):
    app.reset()
    return app.load_src(data, name)


def rows(out, n=2):
    """A few Summary rows per table, as snip_sweep builds the request for them."""
    tables, src = (sw.FGT_TABLES, out["summary"]) if "summary" in out else (sw.M_TABLES, out["msummary"])
    for tid, k in tables.items():
        for r in (src.get(k) or [])[:n]:
            yield sw.request(tid, r)


def counts(out):
    s = out.get("summary") or out.get("msummary")
    return {k: len(v) for k, v in s.items() if isinstance(v, list)}


class SelfTest(unittest.TestCase):
    def test_selftest(self):
        snippet._selftest()


class RoundTrip(unittest.TestCase):
    def test_unchanged_save_every_fixture(self):
        for f in fixture_files():
            with open(f, "rb") as fh:
                data = fh.read()
            out = load(data, os.path.basename(f))
            text, kind = snippet.as_text(data)
            for body in list(rows(out, 1))[:6]:
                with self.subTest(file=os.path.basename(f), row=body["name"]):
                    load(data, os.path.basename(f))
                    j = app.edit_src("/api/snippet", body)
                    if not j["text"]:
                        continue
                    r = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
                    if kind == "plain":
                        self.assertEqual(app.STATE["src_raw"], data)
                    else:
                        self.assertEqual(snippet.as_text(app.STATE["src_raw"])[0], text)
                    self.assertEqual(counts(r), counts(out))

    def test_modified_block_changes_only_that_block(self):
        data = fx("fortigate", "fgt72-small.conf")
        out = load(data)
        text = data.decode()
        name = out["summary"]["addresses"][0]["name"]
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": name})
        self.assertEqual(len(j["spans"]), 1)
        s, e, _ = j["spans"][0]
        new = j["text"].replace("    next", '        set comment "edited"\n    next', 1)
        r = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": new})
        self.assertEqual(app.STATE["src_raw"].decode(), text[:s] + new + text[e:])
        self.assertEqual(r["edits"], 1)

    def test_exp_reencode_keeps_model(self):
        for f in ("ark-synthetic-sonicos7.exp", "pryorda-sample-export.exp"):
            data = fx("sonicwall", f)
            out = load(data, f)
            body = next(rows(out, 1))
            j = app.edit_src("/api/snippet", body)
            self.assertTrue(j["text"])
            r = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
            self.assertEqual(counts(r), counts(out))


class CRLF(unittest.TestCase):
    def test_crlf_file_stays_crlf(self):
        data = fx("sophos", "sfos-sfoslint-rules.xml")
        out = load(data, "s.xml")
        j = app.edit_src("/api/snippet", {"hint": "ma", "name": out["msummary"]["addresses"][0]["name"]})
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
        self.assertEqual(app.STATE["src_raw"], data)
        j = app.edit_src("/api/snippet", {"hint": "ma", "name": out["msummary"]["addresses"][0]["name"]})
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"].replace("\r\n", "\n") + "<!-- x -->\n"})
        raw = app.STATE["src_raw"]
        self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"))
        self.assertEqual(len(raw), len(data) + len(b"<!-- x -->\r\n"))


class FortiGate(unittest.TestCase):
    def test_vdom_blocks_are_not_items(self):
        t = fx("fortigate", "fgt72-hq-vdom.conf").decode()
        for hint in ("", "ad", "if"):
            self.assertEqual(snippet.find(t, "plain", "fortigate", "root", hint), [])

    def test_same_name_in_two_vdoms_stays_two_places(self):
        data = fx("fortigate", "fgt72-hq-vdom.conf")
        text = data.decode()
        load(data)
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": "LAN-HQ"})
        self.assertEqual(len(j["spans"]), 2)
        self.assertEqual(len({c for _, _, c in j["spans"]}), 2)
        self.assertIn("VDOM", j["spans"][0][2])
        # keeping both blocks saves in place; dropping one is refused instead of deleting the other VDOM's copy
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
        self.assertEqual(app.STATE["src_raw"], data)
        with self.assertRaises(ValueError) as cm:
            app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"].split("    next\n")[0] + "    next\n"})
        self.assertIn("edit blocks", str(cm.exception))
        self.assertEqual(app.STATE["src_raw"], data)
        self.assertEqual(len(text), len(data.decode()))

    def test_quoted_names_and_nested_config(self):
        t = ('config system interface\n    edit "port 1"\n        set ip 10.0.0.1 255.255.255.0\n        config ipv6\n'
             '            set ip6-address 2001:db8::1/64\n        end\n    next\n    edit "a\\"b"\n        set vdom "root"\n    next\nend\n'
             'config vpn ipsec phase1-interface\n    edit "T1"\n        set interface "port 1"\n    next\nend\n'
             'config vpn ipsec phase2-interface\n    edit "P2"\n        set phase1name "T1"\n    next\n    edit "P3"\n        set phase1name "T2"\n    next\nend\n')
        sp = snippet.find(t, "plain", "fortigate", "port 1", "if")
        self.assertEqual(len(sp), 1)
        self.assertIn("config ipv6", t[sp[0][0]:sp[0][1]])
        self.assertIn('set vdom "root"', t[snippet.find(t, "plain", "fortigate", 'a"b', "if")[0][0]:][:60])
        sp = snippet.find(t, "plain", "fortigate", "T1", "ips")
        self.assertEqual([t[s:e].split("\n")[0].strip() for s, e, _ in sp], ['edit "T1"', 'edit "P2"'])
        old = "".join(t[s:e] for s, e, _ in sp)
        out = snippet.apply(t, sp, old, old.replace("T1", "T9", 1).replace('phase1name "T1"', 'phase1name "T9"'))
        self.assertIn('edit "T9"', out)
        self.assertIn('edit "P3"', out)
        self.assertEqual(out.count("edit "), t.count("edit "))

    def test_broken_cli_is_refused_and_file_kept(self):
        data = fx("fortigate", "fgt72-small.conf")
        out = load(data)
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": out["summary"]["addresses"][0]["name"]})
        for bad in ('edit "zz"\n set subnet 1.1.1.1 255.255.255.255\n', "next\nnext\nend\nend\n", "config firewall address\n edit \"q\"\n", "end\nend\n"):
            load(data)
            r = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": bad})
            self.assertIn("summary", r)                         # still readable, the rest of the file is intact
            self.assertEqual(app.STATE["src_raw"].count(b"config firewall addrgrp"), data.count(b"config firewall addrgrp"))
        load(data)
        with self.assertRaises(ValueError) as cm:               # not readable at all: refused, STATE back to the original
            app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": "\x00junk"})
        self.assertIn("Your file is unchanged", str(cm.exception))
        self.assertEqual(app.STATE["src_raw"], data)
        self.assertIsNotNone(app.STATE["src"])
        self.assertEqual(app.STATE["src_edits"], 0)

    def test_strip_admin_passwords_only_in_system_admin(self):
        t = ('config system admin\n    edit "a"\n        set password ENC xx\n        set accprofile "p"\n    next\nend\n'
             'config user local\n    edit "u"\n        set password ENC yy\n    next\nend\n'
             'config system ha\n    set password ENC zz\nend\n'
             'config vpn ipsec phase1-interface\n    edit "t"\n        set psksecret ENC pp\n    next\nend\n')
        new, n = snippet.strip_admin_passwords(t)
        self.assertEqual(n, 1)
        self.assertEqual(t.count("set password"), 3)
        self.assertEqual(new.count("set password"), 2)
        self.assertIn('set accprofile "p"', new)
        for f in ("fgt72-hq-vdom.conf", "fgt74-vigil-demo.conf", "fgt72-small.conf"):
            t = fx("fortigate", f).decode()
            new, n = snippet.strip_admin_passwords(t)
            blocks = [b for b in snippet.fgt_blocks(t) if b["section"] == "system admin"]
            pw = re.compile(r"^[ \t]*set (?:password|old-password) ", re.M)
            self.assertEqual(len(pw.findall(t)) - len(pw.findall(new)), sum(len(pw.findall(t[b["start"]:b["end"]])) for b in blocks))


class Safety(unittest.TestCase):
    def setUp(self):
        self.data = fx("fortigate", "fgt72-small.conf")
        out = load(self.data)
        self.j = app.edit_src("/api/snippet", {"hint": "ad", "name": out["summary"]["addresses"][0]["name"]})

    def save(self, spans, old=None, text=""):
        return app.edit_src("/api/snippet/save", {"spans": spans, "old": self.j["text"] if old is None else old, "text": text})

    def test_bad_spans_refused(self):
        n = len(self.data.decode())
        for spans in ([[0, n + 5, ""]], [[-1, 3, ""]], [[10, 5, ""]], [[30, 40, "a"], [10, 20, "b"]], [[0, 20, "a"], [10, 30, "b"]],
                      [], "x", [[1, 2]], [["1", 2, ""]]):
            with self.subTest(spans=spans), self.assertRaises(ValueError):
                self.save(spans)
            self.assertEqual(app.STATE["src_raw"], self.data)

    def test_stale_old_refused(self):
        with self.assertRaises(ValueError) as cm:
            self.save(self.j["spans"], old="something else\n")
        self.assertIn("Open it again", str(cm.exception))
        self.assertEqual(app.STATE["src_raw"], self.data)

    def test_append_and_admin_pw_need_fortigate_and_text(self):
        with self.assertRaises(ValueError):
            app.edit_src("/api/source/append", {"text": "  \n"})
        with self.assertRaises(ValueError):
            app.edit_src("/api/source/admin-pw", {})                      # no admin password in this file
        app.edit_src("/api/source/append", {"text": 'config firewall address\n    edit "zz"\n        set subnet 9.9.9.9 255.255.255.255\n    next\nend'})
        self.assertIn(b'edit "zz"', app.STATE["src_raw"])
        self.assertEqual(app.STATE["src_edits"], 1)

    def test_nothing_loaded_and_bad_body(self):
        app.reset()
        with self.assertRaises(ValueError):
            app.edit_src("/api/snippet", {"name": "x"})
        load(self.data)
        with self.assertRaises(ValueError):
            app.edit_src("/api/snippet", [])



class Containers(unittest.TestCase):
    """Sophos .tar and Huawei .zip: the edit goes into the member, every other member stays byte-identical."""

    def _round(self, raw, vendor, name, old_val, new_val):
        import snippet
        text, kind = snippet.as_text(raw)
        sp = snippet.find(text, kind, vendor, name)
        self.assertTrue(sp, name)
        old = "".join(text[s:e] for s, e, _ in sp)
        self.assertIn(old_val, old)
        new_raw = snippet.to_raw(snippet.apply(text, sp, old, old.replace(old_val, new_val)), kind, raw)
        t2, k2 = snippet.as_text(new_raw)
        self.assertEqual(k2, kind)
        self.assertEqual(t2, text.replace(old, old.replace(old_val, new_val), 1))
        return new_raw

    def test_sophos_tar(self):
        import io, tarfile, snippet
        xml = open(os.path.join(HERE, "fixtures", "sophos", "sample1-objects-rules.xml"), "rb").read()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for n, d in (("Entities.xml", xml), ("other.txt", b"keep me\n")):
                ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
        raw = buf.getvalue()
        text, _ = snippet.as_text(raw)
        import re
        nm = re.search(r"<IPHost[^>]*>\s*<Name>([^<]+)</Name>", text).group(1)
        blk = "".join(text[s:e] for s, e, _ in snippet.find(text, "tar", "sophos", nm))
        ip = re.search(r"<IPAddress>([^<]+)</IPAddress>", blk).group(1)
        new = self._round(raw, "sophos", nm, ip, "198.51.100.77")
        with tarfile.open(fileobj=io.BytesIO(new)) as t:
            self.assertEqual(t.extractfile("other.txt").read(), b"keep me\n")

    def test_huawei_zip(self):
        import io, zipfile, re, snippet
        cfg = open(os.path.join(HERE, "fixtures", "huawei", "usg6650-synthetic-full.cfg"), "rb").read()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("vrpcfg.cfg", cfg); z.writestr("readme.txt", "keep me")
        raw = buf.getvalue()
        text, _ = snippet.as_text(raw)
        nm = re.search(r"^ip address-set (\S+)", text, re.M).group(1)
        blk = "".join(text[s:e] for s, e, _ in snippet.find(text, "zip", "huawei", nm))
        line = blk.splitlines()[1]
        new = self._round(raw, "huawei", nm, line, line + " ")
        with zipfile.ZipFile(io.BytesIO(new)) as z:
            self.assertEqual(z.read("readme.txt"), b"keep me")


class ReviewFixes(unittest.TestCase):
    """Regressions for the reviewed findings (1-9)."""

    def test_multi_span_lines_never_move(self):                 # 1
        t = "set address WEB ip-netmask 10.0.0.1/32\nset address DB ip-netmask 10.0.0.2/32\nset address WEB description x\n"
        sp = snippet.find(t, "plain", "paloalto", "WEB")
        self.assertEqual(len(sp), 2)
        old = "".join(t[s:e] for s, e, _ in sp)
        out = snippet.apply(t, sp, old, old.replace("10.0.0.1", "10.0.0.9").replace(" x", " y"))
        self.assertEqual(out, t.replace("10.0.0.1", "10.0.0.9").replace(" x", " y"))
        with self.assertRaises(ValueError):                     # a line added: refused, never piled at the first place
            snippet.apply(t, sp, old, old + "set address WEB tag z\n")
        self.assertEqual(snippet.apply(t, sp, old, ""), "set address DB ip-netmask 10.0.0.2/32\n")
        t2 = "object network W\n host 1.1.1.1\nobject network X\n host 2.2.2.2\n"
        x = t2.index("object network X")
        sp2 = [(0, x, ""), (x, len(t2), "")]     # as two places (not merged here)
        self.assertEqual(snippet.apply(t2, sp2, t2, t2.replace("1.1.1.1", "3.3.3.3")), t2.replace("1.1.1.1", "3.3.3.3"))
        with self.assertRaises(ValueError) as cm:               # line count changed: refused, naming the counts
            snippet.apply(t2, sp2, t2, t2 + " description d\n")
        self.assertIn("2 places (2 + 2 lines): keep 4 lines", str(cm.exception))

    def test_asa_interface_by_port(self):                       # 2
        load(fx("asa", "asa922-lab-main.cfg"))
        j = app.edit_src("/api/snippet", {"hint": "mi", "name": "outside", "alt": "GigabitEthernet0/0"})
        self.assertTrue(j["text"].startswith("interface GigabitEthernet0/0\n"))
        self.assertIn(" nameif outside", j["text"])

    def test_rule_rows_never_a_file_line(self):                 # 3
        data = fx("asa", "asa922-lab-main.cfg")
        out = load(data)
        rules = {r["id"]: r for r in app.STATE["src_model"]["rules"]}
        for r in out["msummary"]["rules"]:
            j = app.edit_src("/api/snippet", sw.request("mr", r))
            self.assertTrue(j["text"].startswith("access-list "), r["id"])
            self.assertIn(rules[r["id"]]["ace"], j["text"])
        self.assertEqual(app.edit_src("/api/snippet", {"hint": "mr", "name": "", "alt": "1", "line": 1})["text"], "")
        load(fx("sonicwall", "pryorda-sample-export.exp"))
        self.assertEqual(app.edit_src("/api/snippet", {"hint": "mr", "name": "", "alt": "0"})["text"], "")

    def test_exp_matches_name_keys_only(self):                  # 4
        t = "zoneObjId_1=LAN\nzoneObjZoneType_1=0\npolicySrcZone_0=LAN\naddrObjId_1=WEB\naddrObjV6Id_1=WEB6\naddro_atomToGrp_1=G\n"
        self.assertEqual(snippet.find(t, "plain", "sonicwall", "0"), [])
        self.assertEqual(["".join(t[s:e] for s, e, _ in snippet.find(t, "plain", "sonicwall", "LAN"))], ["zoneObjId_1=LAN\nzoneObjZoneType_1=0\n"])
        self.assertEqual("".join(t[s:e] for s, e, _ in snippet.find(t, "plain", "sonicwall", "WEB")), "addrObjId_1=WEB\n")
        load(fx("sonicwall", "pryorda-sample-export.exp"))
        self.assertEqual(app.edit_src("/api/snippet", {"hint": "mz", "name": "LAN"})["text"], "")   # was the rule's policySrcZone_0

    def test_invalid_xml_refused(self):                         # 5
        for v, f in (("sophos", "sfos-synthetic-full.xml"), ("paloalto", "panos-synthetic-11.1.xml")):
            data = fx(v, f)
            out = load(data, f)
            j = app.edit_src("/api/snippet", next(rows(out, 1)))
            self.assertTrue(j["text"])
            with self.assertRaises(ValueError) as cm:
                app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"] + "<broken"})
            self.assertIn("not valid XML", str(cm.exception))
            self.assertEqual(app.STATE["src_raw"], data)
            self.assertEqual(counts(app.load_src(app.STATE["src_raw"], f)), counts(out))

    def test_latin1_bytes_kept(self):                           # 6
        data = fx("fortigate", "fgt72-small.conf").replace(b"\nend\n", b"\nend\n#caf\xe9\n", 1)
        out = load(data)
        name = out["summary"]["addresses"][0]["name"]
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": name})
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
        self.assertEqual(app.STATE["src_raw"], data)
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": name})
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"].replace("next", '    set comment "x"\n    next', 1)})
        self.assertIn(b"#caf\xe9\n", app.STATE["src_raw"])

    def test_failed_save_restores_whole_session(self):          # 7
        data = fx("fortigate", "fgt72-small.conf")
        out = load(data)
        app.STATE.update(hits={"1": 5}, merge_hist=["m"], review={"r": 1}, equiv=("x", 1))
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": out["summary"]["addresses"][0]["name"]})
        with self.assertRaises(ValueError):
            app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": "\x00junk"})
        self.assertEqual((app.STATE["hits"], app.STATE["merge_hist"], app.STATE["review"], app.STATE["equiv"]),
                         ({"1": 5}, ["m"], {"r": 1}, ("x", 1)))

    def test_exp_line_break_values(self):                       # 8
        import base64
        raw = base64.b64encode(b"addrObjId_1=WEB&addrObjComment_1=a%0D%0Ab&addrObjIp1_1=10.0.0.1&addrObjId_2=DB&")
        text, kind = snippet.as_text(raw)
        self.assertIn("addrObjComment_1=a\\r\\nb\n", text)
        self.assertEqual(len(text.splitlines()), 4)
        self.assertEqual(snippet.to_raw(text, kind, raw), raw)
        new = base64.b64decode(snippet.to_raw(text.replace("10.0.0.1", "10.0.0.9"), kind, raw))
        self.assertEqual(new, b"addrObjId_1=WEB&addrObjComment_1=a%0D%0Ab&addrObjIp1_1=10.0.0.9&addrObjId_2=DB&")

    def test_container_member_as_readers_pick(self):            # 9
        import io, tarfile, zipfile, huawei
        xml = fx("sophos", "sample1-objects-rules.xml")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            d = tarfile.TarInfo("x/Entities.xml"); d.type = tarfile.DIRTYPE; t.addfile(d)
            ti = tarfile.TarInfo("x/ENTITIES.XML"); ti.size = len(xml); t.addfile(ti, io.BytesIO(xml))
        self.assertEqual(snippet.as_text(buf.getvalue()), (xml.decode(), "tar"))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("notes.bin", b"x"); z.writestr("vrpcfg.txt", b"sysname A\n"); z.writestr("b.cfg", b"sysname B\n")
        raw = buf.getvalue()
        self.assertEqual(snippet.as_text(raw)[0], huawei._unzip(raw))
        new = snippet.to_raw("sysname C\n", "zip", raw)
        with zipfile.ZipFile(io.BytesIO(new)) as z:
            self.assertEqual((z.read("vrpcfg.txt"), z.read("b.cfg")), (b"sysname C\n", b"sysname B\n"))



class RuleNotObject(unittest.TestCase):
    def test_rule_named_like_an_object_opens_the_rule(self):
        hw = "ip address-set WEB type object\n address 0 10.0.0.1 mask 32\n#\nsecurity-policy\n rule name WEB\n  action permit\n#\n"
        sp = snippet.find(hw, "plain", "huawei", "WEB", "mr")
        self.assertEqual([hw[a:b] for a, b, _ in sp], [" rule name WEB\n  action permit\n"])
        pan = "set address WEB ip-netmask 10.0.0.1/32\nset rulebase security rules WEB action allow\n"
        sp = snippet.find(pan, "plain", "paloalto", "WEB", "mr")
        self.assertEqual([pan[a:b] for a, b, _ in sp], ["set rulebase security rules WEB action allow\n"])


def cli_paste(j):
    """index.html's cliPaste (with vsec) run in node on a /api/snippet reply."""
    import json, shutil, subprocess
    if not shutil.which("node"):
        raise unittest.SkipTest("node not installed")
    with open(os.path.join(HERE, "index.html"), encoding="utf-8") as fh:
        page = fh.read()
    js = re.search(r"^const vsec = .*$", page, re.M).group() + "\n" + re.search(r"^function cliPaste\(j\) \{.*?^\}$", page, re.M | re.S).group()
    js += f"\nprocess.stdout.write(cliPaste({json.dumps(j)}));"
    return subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout


class SecondReview(unittest.TestCase):
    def test_multi_place_multi_line_items_save(self):           # 1
        load(fx("asa", "asa98-dc-synthetic.cfg"))
        j = app.edit_src("/api/snippet", {"hint": "ma", "name": "WEB-REAL"})
        self.assertEqual(len(j["spans"]), 2)
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"].replace("10.60.0.10", "10.60.0.11")})
        t = snippet.as_text(app.STATE["src_raw"])[0]
        self.assertIn("object network WEB-REAL\n host 10.60.0.11\n", t)
        self.assertIn("object network WEB-REAL\n nat (dmz,outside) static 203.0.113.10\n", t)
        j = app.edit_src("/api/snippet", {"hint": "ma", "name": "WEB-REAL"})
        with self.assertRaises(ValueError) as cm:
            app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"] + " description x\n"})
        self.assertIn("(2 + 2 lines): keep 4 lines", str(cm.exception))
        data = fx("sonicwall", "ark-synthetic-sonicos7.exp")
        load(data, "a.exp")
        j = app.edit_src("/api/snippet", {"hint": "mi", "name": "X0"})
        self.assertGreater(len(j["spans"]), 1)
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
        self.assertEqual(app.STATE["src_raw"], data)

    def test_every_multi_place_item_saves(self):                # 1, over every fixture row
        for f in fixture_files():
            with open(f, "rb") as fh:
                data = fh.read()
            out = load(data, os.path.basename(f))
            for body in rows(out, 10 ** 6):
                load(data, os.path.basename(f))
                j = app.edit_src("/api/snippet", body)
                if len(j["spans"]) < 2:
                    continue
                with self.subTest(file=os.path.basename(f), row=body["name"]):
                    app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
                    if j["vendor"] in ("fortigate", "asa", "paloalto") or j["kind"] == "exp":
                        self.assertEqual(app.STATE["src_raw"], data)
                    j = app.edit_src("/api/snippet", body)
                    ln = j["text"].splitlines(keepends=True)
                    k = next(i for i, x in enumerate(ln) if x.strip() and x.strip() not in ("next", "end", "}") and not x.strip().startswith("edit "))
                    ln[k] = ln[k].rstrip("\r\n") + (" " if j["kind"] != "exp" else "9") + "\n"     # one line changed
                    app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": "".join(ln)})

    def test_exp_v6_rule_and_name_kinds(self):                  # 2
        t, k = snippet.as_text(fx("sonicwall", "ark-synthetic-sonicos7.exp"))
        sp = snippet.find(t, k, "sonicwall", "LAN to Internet", "mr")
        got = "".join(t[s:e] for s, e, _ in sp)
        self.assertIn("policyName_0=LAN to Internet\n", got)
        self.assertNotIn("V6_", got)
        x = "addrObjId_1=WEB\naddrObjIp1_1=10.0.0.1\npolicyName_0=WEB\npolicyAction_0=2\npolicyActionV6_0=1\n"
        self.assertEqual("".join(x[s:e] for s, e, _ in snippet.find(x, "plain", "sonicwall", "WEB", "mr")), "policyName_0=WEB\npolicyAction_0=2\n")
        self.assertEqual("".join(x[s:e] for s, e, _ in snippet.find(x, "plain", "sonicwall", "WEB", "ma")), "addrObjId_1=WEB\naddrObjIp1_1=10.0.0.1\n")

    def test_exp_line_break_edit_round_trip(self):              # 3
        import base64
        raw = base64.b64encode(b"loginBanner_0=Authorised%0D%0Ause only!&addrObjId_1=A%5CB&x_1=1&")
        text, kind = snippet.as_text(raw)
        self.assertIn("loginBanner_0=Authorised\\r\\nuse only!\n", text)
        self.assertEqual(snippet.to_raw(text, kind, raw), raw)
        new = base64.b64decode(snippet.to_raw(text.replace("use only", "staff only").replace("x_1=1", "x_1=2"), kind, raw))
        self.assertEqual(new, b"loginBanner_0=Authorised%0D%0Astaff%20only%21&addrObjId_1=A%5CB&x_1=2&")
        new = base64.b64decode(snippet.to_raw(text.replace("Authorised", "Auth\\\\x"), kind, raw))
        self.assertIn(b"loginBanner_0=Auth%5Cx%0D%0Ause", new)

    def test_container_size_caps(self):                         # 4
        import io, tarfile, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.cfg", b"sysname A\n")
            z.writestr("pad.bin", b"\0" * (65 * 2 ** 20))
        with self.assertRaises(ValueError):
            snippet.to_raw("sysname B\n", "zip", buf.getvalue())
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for n, d in (("Entities.xml", b"<a/>"), ("pad", b"\0" * 4096)):
                ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
        self.assertTrue(snippet.to_raw("<b/>", "tar", buf.getvalue()))
        cap, snippet._CAP = snippet._CAP, 4000                 # the total cap, checked from the headers before reading
        try:
            with self.assertRaises(ValueError):
                snippet.to_raw("<b/>", "tar", buf.getvalue())
        finally:
            snippet._CAP = cap

    def test_panos_brace_rule(self):                            # 5
        t = fx("paloalto", "panos-batfish-destination-nat-brace.txt").decode()
        sp = snippet.find(t, "plain", "paloalto", "PERMIT_ALL", "mr")
        self.assertEqual(len(sp), 1)
        self.assertTrue(t[sp[0][0]:sp[0][1]].lstrip().startswith("PERMIT_ALL {"))
        b = "address {\n  PERMIT_ALL {\n    ip-netmask 1.1.1.1;\n  }\n}\n"
        self.assertEqual(snippet.find(b, "plain", "paloalto", "PERMIT_ALL", "mr"), [])

    def test_multi_vdom_global_items(self):                     # 6
        t = fx("fortigate", "fgt72-hq-vdom.conf").decode()
        g = next(b for b in snippet.fgt_blocks(t) if b["global"] and b["section"] == "system interface")
        load(fx("fortigate", "fgt72-hq-vdom.conf"))
        j = app.edit_src("/api/snippet", {"hint": "if", "name": g["name"]})
        self.assertEqual(j["section"], "system interface (global)")
        out = cli_paste(j)
        self.assertTrue(out.startswith("config global\nconfig system interface\n"), out[:80])
        self.assertTrue(out.endswith("next\nend\nend\n"))
        app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"].replace("next", "    set description \"x\"\n    next", 1)})
        v = next(b for b in snippet.fgt_blocks(t) if b["vdom"] and b["section"] == "firewall address")
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": v["name"]})
        self.assertTrue(cli_paste(j).startswith(f"config vdom\nedit {v['vdom']}\nconfig firewall address\n"))
        load(fx("fortigate", "fgt72-small.conf"))
        j = app.edit_src("/api/snippet", {"hint": "if", "name": app.STATE and next(b["name"] for b in snippet.fgt_blocks(fx("fortigate", "fgt72-small.conf").decode()) if b["section"] == "system interface")})
        self.assertEqual(j["section"], "system interface")
        self.assertTrue(cli_paste(j).startswith("config system interface\n"))

class AppendMerge(unittest.TestCase):
    """/api/source/append merges into the file (cliadd): no object twice; saves keep merges, renames, hits, VDOM, edits."""
    GRP = 'config firewall addrgrp\n    edit "partners"\n        append member "partner-2" "office-lan"\n    next\nend\n' \
          'config firewall address\n    edit "zz-new"\n        set subnet 9.9.9.9 255.255.255.255\n    next\nend'

    def test_existing_group_merged(self):
        load(fx("fortigate", "fgt74-vigil-demo.conf"))
        out = app.edit_src("/api/source/append", {"text": self.GRP})
        g = [x for x in out["summary"]["addrgrps"] if x["name"] == "partners"]
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["members"], ["partner-1", "partner-2", "office-lan"])
        m = [x for x in app.source_model()["addr_groups"] if x["name"] == "partners"]
        self.assertEqual([x["members"] for x in m], [["partner-1", "partner-2", "office-lan"]])
        text = app.STATE["src"].text
        a = text.index("config firewall address\n")
        self.assertLess(a, text.index('edit "zz-new"'))
        self.assertLess(text.index('edit "zz-new"'), text.index("\nend", a))
        self.assertEqual(text.count("config firewall address\n"), 1)
        self.assertEqual(len(app.edit_src("/api/snippet", {"hint": "ag", "name": "partners"})["spans"]), 1)

    def test_crlf_kept(self):
        load(fx("fortigate", "fgt74-vigil-demo.conf").replace(b"\n", b"\r\n"))
        app.edit_src("/api/source/append", {"text": self.GRP})
        raw = app.STATE["src_raw"]
        self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"))
        self.assertIn(b'set member "partner-1" "partner-2" "office-lan"\r\n', raw)

    def test_set_unset_and_nested(self):
        import cliadd
        t = 'config firewall policy\n    edit 1\n        set name "a"\n        set comments "c"\n        config x\n            edit 1\n            next\n        end\n    next\nend\n'
        r = cliadd.merge(t, 'config firewall policy\nedit 1\nset name "b"\nunset comments\nconfig x\nedit 2\nnext\nend\nnext\nend\nconfig system dns\nset primary 1.1.1.1\nend')
        self.assertEqual(r, 'config firewall policy\n    edit 1\n        set name "b"\n        config x\n            edit 1\n            next\n            edit 2\n            next\n        end\n'
                            '    next\nend\nconfig system dns\n    set primary 1.1.1.1\nend\n')

    def test_save_keeps_session(self):
        load(fx("fortigate", "fgt74-vigil-demo.conf"))
        m, hist = app.source_model(), app.STATE["merge_hist"]
        req = {"kind": "addr_group", "mode": "prefix", "a": "G_", "b": "", "vendor": None}
        app.names.bulk_rename(m, history=hist, **req)
        hist[-1]["req"] = req
        app.STATE["hits"] = {"1": 7}
        app.apply_hits(m)
        out = app.edit_src("/api/source/append", {"text": self.GRP})
        self.assertEqual(out["renames_done"][0]["map"]["partners"], "G_partners")
        self.assertEqual(out["last_op"], "rename")
        self.assertEqual(out["hits"], {"1": 7})
        self.assertIn("G_partners", [g["name"] for g in app.source_model()["addr_groups"]])
        j = app.edit_src("/api/snippet", {"hint": "ag", "name": "G_partners"})     # the renamed row still finds its lines
        self.assertIn('edit "partners"', j["text"])
        st = app.project_state({})
        self.assertEqual(st["edits"], 1)
        app._restore(st, st["src"], st["tgt"], st["src"]["raw"], "fortigate")
        self.assertEqual(app.session_payload()["edits"], 1)

    def test_save_keeps_vdom(self):
        load(fx("fortigate", "fgt72-hq-vdom.conf"))
        vd = app.migrate.module("fortigate").vdoms(app.STATE["src_raw"])[-1]
        app.STATE.update(src_vdom=vd, src_model=None)
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": app.source_model()["addresses"][0]["name"]})
        out = app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})
        self.assertEqual((app.STATE["src_vdom"], out["vdom"]), (vd, vd))



class SaveKeepsMore(unittest.TestCase):
    """Saves keep hits under undo and ASA reader options; cliadd merges nested tables and refuses unbalanced CLI."""
    ASA = ("asa", "asa922-lab-main.cfg")

    def _save_same(self):
        m = app.source_model()
        j = app.edit_src("/api/snippet", {"hint": "ad", "name": m["addresses"][0]["name"]})
        return app.edit_src("/api/snippet/save", {"spans": j["spans"], "old": j["text"], "text": j["text"]})

    def test_undo_rename_keeps_hits(self):
        load(fx(*self.ASA), "a.cfg")
        m = app.source_model()
        r = m["rules"][0]
        app.STATE["hits"] = {(r["acl"], r["line"]): 5}
        app.apply_hits(m)
        req = {"kind": "address", "mode": "prefix", "a": "X_", "b": "", "vendor": None}
        app.names.bulk_rename(m, history=app.STATE["merge_hist"], **req)
        app.STATE["merge_hist"][-1]["req"] = req
        self._save_same()
        m = app.source_model()
        app.analyze.undo(m, app.STATE["merge_hist"])
        self.assertEqual(m["rules"][0]["hits"], 5)
        app.names.bulk_rename(app.source_model(), history=app.STATE["merge_hist"], **req)
        app.STATE["merge_hist"][-1]["req"] = req
        st = app.project_state({})                       # project open: same order
        app._restore(st, st["src"], st["tgt"], st["src"]["raw"], "asa")
        m = app.source_model()
        app.analyze.undo(m, app.STATE["merge_hist"])
        self.assertEqual(m["rules"][0]["hits"], 5)

    def test_save_keeps_read_opts(self):
        load(fx(*self.ASA), "a.cfg")
        m = app.source_model()
        rts = app.migrate.check_routes([{"dst": "10.99.0.0/16", "gateway": "", "interface": m["interfaces"][0]["name"]}],
                                       {i["name"] for i in m["interfaces"]})
        app.reread(dict(m["read_opts"], extra_routes=rts, asa_unref_acls=True))
        self._save_same()
        ro = app.source_model()["read_opts"]
        self.assertEqual((len(ro["extra_routes"]), ro["asa_unref_acls"]), (1, True))

    def test_nested_merge(self):
        import cliadd
        t = ('config system sdwan\n    config members\n' + "".join(f'        edit {i}\n            set interface "port{i}"\n        next\n' for i in range(1, 5))
             + '    end\nend\nconfig system interface\n    edit "port1"\n        config ipv6\n            set ip6-address 2001:db8::1/64\n'
             '            set ip6-allowaccess ping\n        end\n    next\nend\n')
        r = cliadd.merge(t, 'config system sdwan\nconfig members\nedit 99\nset interface "port9"\nnext\nend\nend\n'
                            'config system interface\nedit "port1"\nconfig ipv6\nset ip6-allowaccess ping https\nend\nnext\nend')
        for i in range(1, 5):
            self.assertIn(f'edit {i}\n            set interface "port{i}"', r)
        self.assertIn('        next\n        edit 99\n            set interface "port9"\n        next\n    end\n', r)
        self.assertIn('set ip6-address 2001:db8::1/64\n            set ip6-allowaccess ping https\n        end\n', r)

    def test_unbalanced_refused(self):
        import cliadd
        t = 'config firewall address\n    edit "a"\n    next\nend\n'
        for bad in ('config firewall address\nedit "b"\nset comment "x"\nnext', 'edit "b"\nset comment "x"\nnext',
                    'set comment "x"', 'config firewall address\nedit "b"\nend', 'end'):
            with self.assertRaises(ValueError, msg=bad):
                cliadd.merge(t, bad)
        load(fx("fortigate", "fgt74-vigil-demo.conf"))
        with self.assertRaisesRegex(ValueError, "Not added: .*no 'end'"):
            app.edit_src("/api/source/append", {"text": 'config firewall address\nedit "zz"\nnext'})


class RowSections(unittest.TestCase):
    """Each Summary row finds its own block: stray edit, rule vs object at another indent, profile kind, address family,
    nested SD-WAN / SSL-VPN edits by key, nameless SonicWall V6 rule by id."""

    def sec(self, t, name, hint):
        return [(t[s:e], sec) for s, e, sec in snippet.find(t, "plain", "fortigate", name, hint)]

    def test_edit_outside_config(self):
        self.assertEqual(snippet.fgt_blocks('edit 1\nnext\n')[0]["global"], False)
        self.assertEqual(snippet.strip_admin_passwords('edit 1\nnext\n')[1], 0)

    def test_pan_rule_named_like_address(self):
        brace = ("config {\n  address {\n    WEB {\n      ip-netmask 10.0.0.1/32;\n    }\n  }\n  rulebase {\n    security {\n"
                 "      rules {\n        WEB {\n          from any;\n        }\n      }\n    }\n  }\n}\n")
        xml = ('<config><address><entry name="WEB"><ip-netmask>10.0.0.1/32</ip-netmask></entry></address><rulebase><security>'
               '<rules><entry name="WEB"><from><member>any</member></from></entry></rules></security></rulebase></config>\n')
        for t, rule, obj in ((brace, "from any", "ip-netmask"), (xml, "<from>", "<ip-netmask>")):
            r = [t[s:e] for s, e, _ in snippet.find(t, "plain", "paloalto", "WEB", "mr")]
            a = [t[s:e] for s, e, _ in snippet.find(t, "plain", "paloalto", "WEB", "ma")]
            self.assertTrue(len(r) == 1 and rule in r[0] and obj not in r[0], r)
            self.assertTrue(len(a) == 1 and obj in a[0] and rule not in a[0], a)

    def test_profile_schedule_family(self):
        t = ''.join(f'config {s}\n    edit "default"\n    next\nend\n' for s in ("antivirus profile", "webfilter profile", "dlp sensor"))
        t += 'config firewall address\n    edit "h"\n    next\nend\nconfig firewall address6\n    edit "h"\n    next\nend\n'
        t += 'config firewall schedule recurring\n    edit "always"\n    next\nend\nconfig system admin\n    edit "always"\n    next\nend\n'
        self.assertEqual([s for _, s in self.sec(t, "default", "pf:webfilter profile")], ["webfilter profile"])
        self.assertEqual(self.sec(t, "default", "pf:ips sensor"), [])          # never every profile of that name
        self.assertEqual([s for _, s in self.sec(t, "h", "ad4")], ["firewall address"])
        self.assertEqual([s for _, s in self.sec(t, "h", "ad6")], ["firewall address6"])
        self.assertEqual([s for _, s in self.sec(t, "always", "sc")], ["firewall schedule recurring"])

    def test_nested_by_key(self):
        t = ('config system sdwan\n    config members\n        edit 1\n            set interface "wan1"\n        next\n    end\n'
             '    config service\n        edit 1\n            set name "web"\n        next\n    end\nend\n'
             'config vpn ssl settings\n    config authentication-rule\n        edit 3\n            set groups "a"\n        next\n'
             '        edit 7\n            set groups "b"\n        next\n    end\nend\nconfig router static\n    edit 1\n    next\nend\n')
        m, r, a = self.sec(t, "1", "sdm"), self.sec(t, "1", "sdr"), self.sec(t, "2", "sslr")
        self.assertTrue(len(m) == 1 and "wan1" in m[0][0], m)
        self.assertTrue(len(r) == 1 and '"web"' in r[0][0], r)
        self.assertTrue(len(a) == 1 and '"b"' in a[0][0], a)                   # the 2nd rule, whatever its id
        self.assertEqual(self.sec(t, "9", "sdm"), [])                          # never another section's `edit 9`

    def test_sonicwall_nameless_v6_rule(self):
        t = "policyAction_0=1\npolicyName_0=\npolicyActionV6_0=2\npolicyNameV6_0=\npolicySrcZoneV6_0=LAN\naddrObjId_0=X\n"
        self.assertEqual([t[s:e] for s, e, _ in snippet.find(t, "exp", "sonicwall", "v6-0", "mr")],
                         ["policyActionV6_0=2\npolicyNameV6_0=\npolicySrcZoneV6_0=LAN\n"])
        self.assertEqual([t[s:e] for s, e, _ in snippet.find(t, "exp", "sonicwall", "0", "mr")], ["policyAction_0=1\npolicyName_0=\n"])


if __name__ == "__main__":
    unittest.main()
