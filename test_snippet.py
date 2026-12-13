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
            yield {"hint": tid, "name": sw.key(tid, r), "alt": r.get("port") or "", "terms": sw.terms(tid, r)}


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

if __name__ == "__main__":
    unittest.main()
