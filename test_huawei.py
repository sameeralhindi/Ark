"""Tests for huawei.py (Huawei USG VRP <-> vendor-neutral model): python test_huawei.py
Every fixture in fixtures/huawei is read; FortiGate and Sophos fixtures are written as Huawei scripts and read back."""
import glob, io, os, re, sys, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model, huawei as H

HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))
FIX = os.path.join(HERE, "fixtures", "huawei")
SYN = os.path.join(FIX, "usg6650-synthetic-full.cfg")
NAME = re.compile(r"[A-Za-z0-9_.\-]{1,31}")


def text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def ident(m):
    return {i["name"]: {"port": i["name"]} for i in m["interfaces"] if i["kind"] != "tunnel"}


def ports_for(m):
    """Map every interface to GigabitEthernet1/0/k (VLANs to <parent port>.<vlan>), as an engineer would."""
    out, k = {}, 0
    for i in m["interfaces"]:
        if i["kind"] in ("physical", "aggregate", "switch", "loopback", "other"):
            out[i["name"]] = {"port": f"GigabitEthernet1/0/{k}"}
            k += 1
    for i in m["interfaces"]:
        if i["kind"] == "vlan" and i["parent"] in out and i["vlan"] is not None:
            out[i["name"]] = {"port": f"{out[i['parent']]['port']}.{i['vlan']}"}
    return out


def closed_world(tc, script, ports):
    """Every name the script uses is defined before it in the script, is a Huawei built-in, or is a mapped port."""
    tc.assertTrue(script.isascii())
    tc.assertNotIn('"', script)
    tc.assertNotIn("?", script)
    tc.assertNotIn("PLACEHOLDER", script)
    d = {k: set() for k in ("aset", "sset", "zone", "pool", "acl", "ikep", "peer", "isp", "iface")}
    d["zone"] |= set(H.BUILTIN)
    d["iface"] |= set(ports)
    view = None
    for ln in script.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        t = s.split()
        if not ln.startswith(" "):
            view = t[0]
        defs = {r"ip address-set (\S+) type": "aset", r"ip service-set (\S+) type": "sset", r"firewall zone name (\S+)": "zone",
                r"nat address-group (\S+)": "pool", r"acl number (\d+)": "acl", r"ike proposal (\d+)": "ikep",
                r"ike peer (\S+)": "peer", r"ipsec proposal (\S+)": "isp", r"interface (\S+)": "iface"}
        for pat, k in defs.items():
            g = re.match(pat + r"$" if k in ("iface", "pool", "peer", "isp", "acl", "ikep") else pat, s)
            if g and not ln.startswith(" "):
                d[k].add(g.group(1))
                if k in ("aset", "sset", "pool", "peer", "isp"):
                    tc.assertTrue(NAME.fullmatch(g.group(1)), g.group(1))
        uses = [(r"address-set (\S+)$", "aset"), (r"service-set (\S+)$", "sset"), (r"^(?:source|destination)-zone (\S+)$", "zone"),
                (r"^nat server \S+ zone (\S+) ", "zone"), (r"address-group (\S+)$", "pool"), (r"^add interface (\S+)$", "iface"),
                (r"^egress-interface (\S+)$", "iface"), (r"global interface (\S+)", "iface"), (r"^security acl (\d+)$", "acl"),
                (r"^ike-proposal (\d+)$", "ikep"), (r"^ike-peer (\S+)$", "peer"), (r"^proposal (\S+)$", "isp")]
        for pat, k in uses if t[0] != "description" else ():
            for g in re.finditer(pat, s):
                tc.assertIn(g.group(1), d[k], f"{s!r}: {g.group(1)} is not defined before it")
        if view in ("security-policy", "nat-policy") and t[0] == "service":
            tc.assertTrue(t[1] in d["sset"] or t[1] in H.WRITE_PRE, s)
        if t[:2] == ["rule", "name"]:
            tc.assertTrue(NAME.fullmatch(t[2]), t[2])
        if t[0] == "description":
            tc.assertLessEqual(len(s) - len("description "), H.DESC, s)
    return d


def combined(out):
    return out["files"][0]["content"]


def source_rules(m):
    """Rules read back, without the IKE/ESP and routing (BGP/OSPF) local-zone rules the writer adds for a non-Huawei source."""
    return [r for r in m["rules"] if not r["name"].startswith(("ark_ike_", "ark_bgp_", "ark_ospf_"))]


# ---- reading ----------------------------------------------------------------------------------------------------
class ReadFixtures(unittest.TestCase):
    def test_every_fixture_reads_clean(self):
        files = fixture_files("huawei", "*.cfg")
        self.assertGreaterEqual(len(files), 4)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                t = text(f)
                self.assertTrue(H.detect(t))
                m = H.read(t, f)
                self.assertEqual(model.validate(m), [])
                v300 = re.search(r"^policy interzone ", t, re.M) and not re.search(r"^security-policy\s*$", t, re.M)
                self.assertEqual(bool([n for n in m["notes"] if n["area"] == "file"]), bool(v300))   # V300: said, not read
                self.assertTrue(m["interfaces"])
                for row in m.get("ledger", []):
                    self.assertIn(row["status"], model.LEDGER_STATUS)

    def test_detect_other_vendors(self):
        for f in fixture_files("*"):
            if os.sep + "huawei" + os.sep in f or f.endswith(".md"):
                continue
            with open(f, "rb") as fh:
                self.assertFalse(H.detect(fh.read()), f)
        self.assertFalse(H.detect("interface GigabitEthernet0/0\n nameif inside\n"))

    def test_flat_copy_and_console_prompt(self):
        m = H.read(text(os.path.join(FIX, "usg6000v-natserver-lab-flat.cfg")))
        self.assertEqual([r["name"] for r in m["rules"]], ["Internet", "Ftp"])
        self.assertEqual(m["rules"][1]["services"], ["ftp"])
        self.assertEqual({z["name"]: z["interfaces"] for z in m["zones"]}["dmz"], ["GigabitEthernet1/0/0"])
        n = m["nat"][0]
        self.assertEqual((n["kind"], n["in_if"], n["proto"], n["orig_port"], n["trans_port"]), ("dnat", "untrust", "tcp", "21", "21"))
        pools = {a["name"]: a for a in m["addresses"] if a.get("pool")}
        self.assertEqual(pools["nat pool"]["value"], "1.1.1.105-1.1.1.106")
        self.assertEqual([r["status"] for r in m["ledger"] if r["kind"] == "route"], ["manual"] * 3)   # NULL0 routes

    def test_lab_display_forms(self):
        m = H.read(text(os.path.join(FIX, "usg6000v1-zones-policy-lab.cfg")))
        r = {x["name"]: x for x in m["rules"]}
        self.assertEqual((r["lo_to_tr"]["src_if"], r["lo_to_tr"]["src"]), (["local"], ["n_10.0.20.0_24"]))
        self.assertEqual(len(r["tr_to_un"]["src"]), 2)
        self.assertEqual(r["un_to_dmz"]["dst"], ["h_10.0.3.3"])
        self.assertEqual(r["un_to_dmz"]["services"], ["telnet", "ftp", "icmp"])
        self.assertEqual(m["routes"][0]["dst"], "10.0.1.0/24")
        self.assertEqual(m["hostname"], "FW1")

    def test_ipsec_summary(self):
        m = H.read(text(os.path.join(FIX, "usg6600-ipsec-huaweicloud.cfg")))
        v = m["vpns"][0]
        self.assertEqual((v["name"], v["interface"], v["peer"], v["ike"], v["psk"]), ("vpnIPsec64", "GigabitEthernet0/0/2.64", "1.1.1.1", 1, True))
        self.assertEqual(v["local"], ["192.168.3.0/24", "192.168.4.0/24"])
        self.assertEqual(v["remote"], ["192.168.1.0/24", "192.168.2.0/24"])
        self.assertEqual(v["dh"], ["5"])
        self.assertNotIn("PLACEHOLDER", repr(m))                     # keys are never read

    def test_synthetic_objects(self):
        m = H.read(text(SYN))
        A, S = model.index(m)
        self.assertEqual((m["hostname"], m["version"]), ("HQ-USG6650", "V500R005C10SPC300"))
        self.assertEqual(A["LAN_Users"]["value"], "10.10.0.0/16")
        self.assertEqual([A[x]["value"] for x in A["Web_Servers"]["members"]], ["10.20.0.10", "10.20.0.11", "10.20.0.20-10.20.0.25"])
        self.assertEqual(A["Mgmt_Hosts_2"]["value"], "192.168.100.0/24")               # wildcard 0.0.0.255
        self.assertIn("LAN_Users", A["Branch Nets"]["members"])                          # quoted name, nested set
        self.assertEqual((S["Web_Alt"]["proto"], S["Web_Alt"]["dst"]), ("tcp-udp", [[8000, 8010]]))
        self.assertEqual((S["TCP_8080"]["dst"], S["TCP_8080"]["src"]), ([[8080, 8080]], []))
        mixed = [S[x] for x in S["Mixed"]["members"]]
        self.assertEqual([(s["proto"], s["icmp_type"], s["ipproto"]) for s in mixed], [("tcp", None, None), ("icmp", 8, None), ("ip", None, 47)])
        self.assertNotIn("Odd_Wildcard", A)
        self.assertEqual((A["V6_Only"]["type"], A["V6_Only"]["value"]), ("subnet", "2001:db8::/64"))   # IPv6 is read
        led = {(r["kind"], r["name"]): r["status"] for r in m["ledger"]}
        self.assertEqual((led[("address", "Odd_Wildcard")], led[("address", "Web_Servers")]), ("unsupported", "changed"))
        self.assertEqual(A["OneToOne"]["pool"], "one-to-one")

    def test_synthetic_interfaces_zones_routes(self):
        m = H.read(text(SYN))
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["GigabitEthernet1/0/1.10"]["kind"], i["GigabitEthernet1/0/1.10"]["vlan"], i["GigabitEthernet1/0/1.10"]["parent"]),
                         ("vlan", 10, "GigabitEthernet1/0/1"))
        self.assertEqual(i["Eth-Trunk1"]["members"], ["GigabitEthernet1/0/5", "GigabitEthernet1/0/6"])
        self.assertEqual((i["Dialer1"]["mode"], i["GigabitEthernet1/0/3"]["enabled"]), ("pppoe", False))
        self.assertEqual(i["GigabitEthernet0/0/0"]["access"], ["http", "https", "ping", "ssh"])
        self.assertNotIn("NULL0", i)
        self.assertEqual({z["name"] for z in m["zones"]}, {"local", "trust", "untrust", "dmz", "mgmt", "hrp"})
        self.assertEqual([(r["dst"], r["gateway"], r["distance"]) for r in m["routes"]],
                         [("0.0.0.0/0", "203.0.113.1", 60), ("10.40.0.0/16", "10.20.0.254", 70), ("172.16.0.0/12", "192.168.100.254", 60)])
        msgs = " ".join(n["msg"] for n in m["notes"])
        for word in ("OSPF", "HRP", "Policy-based routes", "VPN instance", "secondary address"):
            self.assertIn(word, msgs)

    def test_synthetic_rules(self):
        m = H.read(text(SYN))
        r = {x["name"]: x for x in m["rules"]}
        self.assertEqual([x["id"] for x in m["rules"]], [str(k) for k in range(1, 10)])
        self.assertEqual(r["Allow_Web"]["dst"], ["Web_Servers", "h_203.0.113.2", "h_203.0.113.5"])   # global addresses added
        self.assertTrue(r["Allow_Web"]["log"])
        self.assertEqual(r["LAN_Out"]["profiles"], {"av": "default", "ips": "default"})
        self.assertEqual(r["Mgmt_SSH"]["dst_if"], ["local"])
        self.assertFalse(r["Old_Rule"]["enabled"])
        self.assertNotIn("disabled_why", r["Old_Rule"])
        self.assertIn("application", r["App_Block"]["disabled_why"])
        self.assertTrue(r["Exclude_Test"].get("src_negate"))
        self.assertEqual((r["Work_Hours"]["schedule"], r["Work_Hours"]["users"]), ("work-hours", ["/default/staff"]))
        self.assertIn("Not_Defined", r["Broken_Refs"]["disabled_why"])
        self.assertFalse(r["Broken_Refs"]["enabled"])
        self.assertEqual((r["Deny_All"]["src_if"], r["Deny_All"]["action"]), (["any"], "deny"))

    def test_synthetic_nat_and_vpn(self):
        m = H.read(text(SYN))
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual(n["Web_HTTPS"]["kind"], "dnat")
        self.assertEqual((n["Web_HTTPS"]["orig_port"], n["Web_HTTPS"]["trans_port"]), ("443", "8443"))
        self.assertEqual(n["Web_Static"]["kind"], "static")
        self.assertEqual((n["Mail_IF"]["orig_dst"], n["Mail_IF"]["in_if"], n["Mail_IF"]["orig_port"]), ("interface", "GigabitEthernet1/0/0", "25"))
        self.assertEqual((n["NoNAT_VPN"]["kind"], n["LAN_PAT"]["trans_src"], n["DMZ_EasyIP"]["trans_src"]), ("identity", "Out_Pool", "interface"))
        self.assertEqual(n["LAN_PAT"]["out_if"], "GigabitEthernet1/0/0")
        self.assertEqual((n["DNAT_Policy"]["kind"], n["DNAT_Policy"]["trans_port"]), ("dnat", "80"))
        v = m["vpns"][0]
        self.assertEqual((v["p1"], v["p2"], v["dh"]), (["aes256-sha256"], ["aes256-sha256"], ["14"]))

    def test_zip_and_more_prompts(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("vrpcfg.cfg", text(SYN))
        data = buf.getvalue()
        self.assertTrue(H.detect(data))
        self.assertEqual(len(H.read(data)["rules"]), 9)
        paged = text(SYN).replace(" rule name LAN_Out", "  ---- More ----\x1b[42D                                          \x1b[42D rule name LAN_Out")
        self.assertEqual([r["name"] for r in H.read(paged)["rules"]], [r["name"] for r in H.read(text(SYN))["rules"]])

    def test_odd_input_never_raises(self):
        for bad in ("", "#\n", b"\x00\x01PK", "security-policy\n rule name\n", "nat server x global\n#\nfirewall zone\n",
                    "ip address-set a type group\n address 0 address-set a\n#\nsecurity-policy\n rule name r\n  "
                    "source-address address-set a\n", "ip route-static 1.2.3.4\nnat address-group p\n section 0 9.9.9.9 1.1.1.1\n",
                    "acl number 3000\n rule 5 permit ip source 10.1.1.0 0.0.255.0\n#\nipsec policy x 1 isakmp\n security acl 3000\n"):
            m = H.read(bad)
            self.assertIsInstance(m, dict)
            self.assertEqual(model.validate(m), [])

    def test_v300_interzone_refused_with_note(self):
        m = H.read("#\n sysname old\n#\nfirewall zone trust\n add interface GigabitEthernet0/0/1\n#\n"
                   "policy interzone trust untrust outbound\n policy 0\n  action permit\n#\n")
        self.assertTrue(any("V300" in n["msg"] for n in m["notes"]))


# ---- writing ----------------------------------------------------------------------------------------------------
class Write(unittest.TestCase):
    def setUp(self):
        self.m = H.read(text(SYN))
        self.out = H.write(self.m, {"ifmap": ident(self.m), "vpn_keys": {"map1": "S3cretKey-123"}})
        self.s = combined(self.out)

    def test_files_and_closed_world(self):
        names = [f["name"] for f in self.out["files"]]
        self.assertEqual(names[0], "HQ-USG6650-to-huawei.txt")
        self.assertEqual(names[-1], "README-load-order.txt")
        self.assertEqual([n[:2] for n in names[1:-1]], sorted(n[:2] for n in names[1:-1]))
        self.assertTrue(all(f["kind"] == "script" for f in self.out["files"]))
        for f in self.out["files"][:-1]:
            self.assertTrue(f["content"].startswith("# Ark"))
            self.assertIn("system-view\n", f["content"])
            self.assertTrue(f["content"].endswith("return\n"))
        closed_world(self, self.s, [p["port"] for p in ident(self.m).values()])

    def test_rules_disabled_with_reason_and_marks(self):
        s = self.s
        self.assertIn("rule name App_Block_id5", s)
        blk = s[s.index("rule name App_Block_id5"):].split(" quit", 1)[0]
        self.assertIn("  disable", blk)
        self.assertIn("description Ark: it matches on application", blk)
        self.assertRegex(s, r"# Error: Rule 5 \(App_Block\) written DISABLED[^\n]*\n rule name App_Block_id5")
        led = {(r["kind"], r["name"]): r for r in self.out["ledger"]}
        self.assertEqual(led[("rule", "5")]["status"], "disabled")
        self.assertEqual(led[("rule", "4")]["reason"], "disabled in the source")
        self.assertEqual(self.out["stats"]["rules_disabled"], 5)

    def test_dnat_rule_names_the_inside_address(self):
        blk = self.s[self.s.index("rule name Allow_Web_id1"):].split(" quit", 1)[0]
        self.assertNotIn("203.0.113", blk)                      # global addresses swapped back / already covered
        self.assertIn("destination-address address-set Web_Servers", blk)
        self.assertIn("nat server Web_HTTPS zone untrust protocol tcp global 203.0.113.2 443 inside 10.20.0.10 8443 no-reverse", self.s)
        self.assertIn("nat server Web_Static global 203.0.113.5 inside 10.20.0.11\n", self.s)
        self.assertIn("global interface GigabitEthernet1/0/0 25 inside 10.20.0.12 25", self.s)

    def test_nat_policy_and_pools(self):
        s = self.s
        self.assertIn("nat address-group Out_Pool\n mode pat\n section 0 203.0.113.3 203.0.113.4\nquit", s)
        self.assertRegex(s, r"rule name LAN_PAT\n  source-zone trust\n  egress-interface GigabitEthernet1/0/0\n"
                            r"  source-address address-set LAN_Users\n  action source-nat address-group Out_Pool")
        self.assertIn("action no-nat", s)
        self.assertIn("action source-nat easy-ip", s)

    def test_vpn_key_and_ipsec(self):
        self.assertEqual(self.out["vpn_keys"], ["map1"])
        self.assertIn(" pre-shared-key S3cretKey-123\n", self.s)
        self.assertNotIn("S3cretKey", " ".join(n["msg"] for n in self.out["notes"]))
        self.assertIn("rule 5 permit ip source 10.10.0.0 0.0.255.255 destination 10.50.0.0 0.0.255.255", self.s)
        out = H.write(self.m, {"ifmap": ident(self.m)})
        self.assertEqual(out["vpn_keys"], [])
        self.assertTrue(any("RANDOM" in n["msg"] for n in out["notes"]))
        out = H.write(self.m, {"ifmap": ident(self.m), "vpn_keys": {"map1": "has space"}})
        self.assertEqual(out["vpn_keys"], [])
        self.assertNotIn("has space", combined(out))

    def test_zones_written(self):
        s = self.s
        self.assertIn("firewall zone trust\n add interface GigabitEthernet0/0/0\n", s)
        self.assertRegex(s, r"firewall zone name mgmt\n set priority \d+\n add interface GigabitEthernet1/0/2\n")
        self.assertNotIn("zone name GigabitEthernet1_0_3", s)   # in no zone and used by nothing: no invented zone
        self.assertIn("source-zone mgmt\n  destination-zone local", s)

    def test_routes(self):
        self.assertIn("ip route-static 0.0.0.0 0.0.0.0 GigabitEthernet1/0/0 203.0.113.1\n", self.s)
        self.assertIn("ip route-static 10.40.0.0 255.255.0.0 10.20.0.254 preference 70 description to-lab\n", self.s)
        self.assertIn("ip route-static 172.16.0.0 255.240.0.0 192.168.100.254\n", self.s)

    def test_ledger_one_row_per_object(self):
        led = {(r["kind"], r["name"]) for r in self.out["ledger"]}
        for lst, kind in model.LISTS.items():
            for o in self.m[lst]:
                self.assertIn((kind, model.key_of(kind, o)), led, (kind, o.get("name")))
        for r in self.out["ledger"]:
            self.assertIn(r["status"], model.LEDGER_STATUS)

    def test_options(self):
        self.assertTrue({"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"} <= H.OPTIONS)
        s = combined(H.write(self.m, {"ifmap": ident(self.m), "keep_names": True}))
        self.assertIn("rule name Allow_Web\n", s)
        s = combined(H.write(self.m, {"ifmap": ident(self.m), "iface_disabled": True}))
        blk = s[s.index("interface GigabitEthernet1/0/0\n"):].split("quit", 1)[0]
        self.assertIn(" shutdown", blk)
        self.assertNotIn("undo shutdown", blk)
        mg = s[s.index("interface GigabitEthernet0/0/0\n"):].split("quit", 1)[0]
        self.assertIn("undo shutdown", mg)                      # never lock out the management port
        out = H.write(self.m, {"ifmap": ident(self.m), "skip_sections": ["interfaces", "objects"]})
        s = combined(out)
        self.assertNotIn("\ninterface GigabitEthernet1/0/2\n", s)
        self.assertNotIn("ip address-set LAN_Users", s)
        self.assertIn("source-address address-set LAN_Users", s)
        led = {(r["kind"], r["name"]): r for r in out["ledger"]}
        self.assertEqual(led[("address", "LAN_Users")]["status"], "skipped")

    def test_delta_exists_not_written(self):
        m = H.read(text(SYN))
        for a in m["addresses"]:
            if a["name"] == "LAN_Users":
                a["exists"] = True
        out = H.write(m, {"ifmap": ident(m)})
        self.assertNotIn("ip address-set LAN_Users ", combined(out))
        self.assertIn("address-set LAN_Users", combined(out))

    def test_unmapped_side_disables_rule(self):
        ifmap = {k: v for k, v in ident(self.m).items() if k != "GigabitEthernet1/0/2"}      # zone mgmt not mapped
        out = H.write(self.m, {"ifmap": ifmap})
        s = combined(out)
        blk = s[s.index("rule name Mgmt_SSH_id3"):].split(" quit", 1)[0]
        self.assertIn("  disable", blk)
        self.assertNotIn("source-zone", blk)
        self.assertEqual({r["name"]: r["status"] for r in out["ledger"] if r["kind"] == "rule"}["3"], "disabled")
        closed_world(self, s, [p["port"] for p in ifmap.values()])

    def test_empty_model_and_bad_ifmap(self):
        out = H.write(model.empty("fortigate"), {})
        self.assertTrue(any(n["level"] == "error" for n in out["notes"]))
        out = H.write(self.m, {"ifmap": {"GigabitEthernet1/0/0": {"port": "bad name?"}}})
        self.assertTrue(any("not a Huawei interface name" in n["msg"] for n in out["notes"]))


# ---- round trip and cross-vendor -----------------------------------------------------------------------------------
class EndToEnd(unittest.TestCase):
    def check(self, m, ifmap, tag):
        out = H.write(m, {"ifmap": ifmap})
        self.assertFalse([n for n in out["notes"] if n["area"] == "output"], tag)
        s = combined(out)
        closed_world(self, s, [r["port"] for r in ifmap.values()])
        back = H.read(s)
        self.assertEqual(model.validate(back), [], tag)
        self.assertFalse([n for n in back["notes"] if n["area"] == "file"], tag)
        for k in ("bgp", "ospf"):                        # a section the writer reports as written reads back
            row = next((r for r in out["ledger"] if r["kind"] == k), None)
            self.assertEqual(bool(m.get(k)), bool(row), tag)
            if row and row["status"] in ("converted", "partial"):
                self.assertTrue(back.get(k), tag)
        bi = {i["name"]: i.get("ip6", "") for i in back["interfaces"]}          # IPv6 interface addresses survive
        for i in m["interfaces"]:
            if i.get("ip6") and i["name"] in ifmap and ifmap[i["name"]]["port"] in bi:
                self.assertEqual(bi[ifmap[i["name"]]["port"]], i["ip6"], tag)
        ok = {r["name"] for r in out["ledger"] if r["kind"] == "route" and r["status"] in ("converted", "partial")}
        v6 = lambda mm, f=lambda r: True: sorted(r["dst"] for r in mm["routes"] if model.family(r["dst"]) == 6 and f(r))
        self.assertEqual(v6(back), v6(m, lambda r: model.key_of("route", r) in ok), tag)   # written IPv6 routes read back
        return out, back

    def test_round_trip(self):
        for f in fixture_files("huawei", "*.cfg"):
            with self.subTest(f=os.path.basename(f)):
                m = H.read(text(f))
                out, back = self.check(m, ident(m), f)
                self.assertEqual(len(back["rules"]), len(m["rules"]))
                self.assertEqual([r["action"] for r in back["rules"]], [r["action"] for r in m["rules"]])
                self.assertEqual([r["enabled"] for r in back["rules"]], [r["enabled"] and not r.get("disabled_why")
                                                                         and not r["users"] and not r["schedule"]
                                                                         and not r.get("src_negate") for r in m["rules"]])
                kinds = lambda mm: sorted(n["kind"] for n in mm["nat"])
                self.assertEqual(kinds(back), kinds(m))
                tun = {i["name"] for i in m["interfaces"] if i["kind"] == "tunnel"}     # ident() maps no tunnel
                self.assertEqual(len(back["routes"]), len([r for r in m["routes"] if r["interface"] not in tun]))
        m = H.read(text(SYN))
        out, back = self.check(m, ident(m), "syn")
        self.assertEqual([r["name"] for r in back["rules"]][:2], ["Allow_Web_id1", "LAN_Out_id2"])
        b = {r["name"]: r for r in back["rules"]}
        A, _ = model.index(back)
        leaves = lambda r: {A[y]["value"] for x in r["dst"] if x != model.ANY for y in model.flatten(x, {g["name"]: g for g in back["addr_groups"]})}
        self.assertIn("10.20.0.10", leaves(b["Allow_Web_id1"]))

    def test_fortigate_fixtures(self):
        import fortigate_ir
        files = fixture_files("fortigate", "*.conf")
        self.assertTrue(files)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                m = fortigate_ir.read(text(f), f)
                out, back = self.check(m, ports_for(m), f)
                written = sum(1 for r in out["ledger"] if r["kind"] == "rule" and r["status"] != "unsupported")
                self.assertEqual(written, len(m["rules"]))
                self.assertEqual(len(source_rules(back)), len(m["rules"]))

    def test_sophos_fixtures(self):
        import sophos
        files = fixture_files("sophos", "*.xml")
        self.assertTrue(files)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                with open(f, "rb") as fh:
                    m = sophos.read(fh.read(), f)
                out, back = self.check(m, ports_for(m), f)
                self.assertEqual(len(source_rules(back)), len(m["rules"]))

    def test_fortigate_policy_nat_and_vip(self):
        import fortigate_ir
        conf = """config system interface
    edit "port1"
        set ip 10.0.0.1 255.255.255.0
    next
    edit "wan1"
        set ip 203.0.113.2 255.255.255.0
    next
end
config firewall address
    edit "lan"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall vip
    edit "web"
        set extip 203.0.113.10
        set mappedip "10.0.0.10"
        set extintf "wan1"
        set portforward enable
        set extport 443
        set mappedport 8443
    next
end
config firewall policy
    edit 1
        set name "out"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "lan"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 2
        set name "in"
        set srcintf "wan1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "web"
        set action accept
        set schedule "always"
        set service "HTTPS"
    next
end
"""
        m = fortigate_ir.read(conf)
        out, back = self.check(m, {"port1": {"port": "GigabitEthernet1/0/1"}, "wan1": {"port": "GigabitEthernet1/0/0", "zone": "untrust"}}, "fgt")
        s = combined(out)
        self.assertIn("nat server web zone untrust protocol tcp global 203.0.113.10 443 inside 10.0.0.10 8443 no-reverse", s)
        blk = s[s.index("rule name in_id2"):].split(" quit", 1)[0]
        self.assertIn("destination-address address-set", blk)
        self.assertNotIn("203.0.113.10", s.split("nat server")[0])          # the rule names the inside address
        self.assertRegex(s, r"rule name out_id1_nat\n(.*\n)*?  action source-nat easy-ip")
        self.assertTrue(any("8443" in n["msg"] for n in out["notes"]))      # the rule's service names the public port
        z = {r["name"]: r for r in out["ledger"]}
        self.assertEqual(z["1"]["status"], "changed")


# ---- review fixes ---------------------------------------------------------------------------------------------------
class ReviewFixes(unittest.TestCase):
    def ipsec(self, s):
        return s[s.index("acl number 3999"):]

    def test_pfs_kept_apart_from_phase1_dh(self):
        m = H.read(text(SYN))
        v = m["vpns"][0]
        self.assertEqual((v["dh"], v["pfs"], v["mode"], v["local_ip"]), (["14"], "14", "main", "203.0.113.2"))
        s = self.ipsec(combined(H.write(m, {"ifmap": ident(m)})))
        self.assertRegex(s, r"ipsec policy ark_ipsec_1 10 isakmp\n security acl 3999\n ike-peer map1\n proposal map1\n pfs dh-group14\n")
        self.assertNotIn("tunnel local", s)                      # local-address = the interface address: the default
        no_pfs = text(SYN).replace(" pfs dh-group14\n", "")
        m = H.read(no_pfs)
        self.assertEqual(m["vpns"][0]["pfs"], "")
        self.assertNotIn("pfs", self.ipsec(combined(H.write(m, {"ifmap": ident(m)}))))

    def test_lifetimes_local_address_and_mode_carried(self):
        cfg = text(SYN).replace(" prf hmac-sha2-256\n", " prf hmac-sha2-256\n sa duration 28800\n") \
            .replace(" exchange-mode main\n", " exchange-mode aggressive\n") \
            .replace(" local-address 203.0.113.2\n", " tunnel local 203.0.113.3\n sa duration time-based 3600\n")
        m = H.read(cfg)
        v = m["vpns"][0]
        self.assertEqual((v["life1"], v["life2"], v["mode"], v["local_ip"]), (28800, 3600, "aggressive", "203.0.113.3"))
        out = H.write(m, {"ifmap": ident(m)})
        s = self.ipsec(combined(out))
        for line in (" sa duration 28800\nquit", " exchange-mode aggressive\n", " tunnel local 203.0.113.3\n",
                     " sa duration time-based 3600\nquit"):
            self.assertIn(line, s)
        back = H.read(combined(out))["vpns"][0]
        self.assertEqual({k: back[k] for k in ("pfs", "life1", "life2", "mode", "local_ip")},
                         {"pfs": "14", "life1": 28800, "life2": 3600, "mode": "aggressive", "local_ip": "203.0.113.3"})

    def test_other_vendor_tunnel_gets_ike_esp_rules_and_named_gaps(self):
        m = H.read(text(SYN))
        m["vendor"] = "fortigate"
        for k in ("pfs", "life1", "life2", "mode", "local_ip"):
            m["vpns"][0].pop(k)
        m["vpns"][0].update(ike=2, p1=["3des-sha1"], comment="crypto map x 10, PFS group5")   # the ASA reader's form
        out = H.write(m, {"ifmap": ident(m)})
        s = combined(out)
        closed_world(self, s, [p["port"] for p in ident(m).values()])
        pol = s[s.index("\nsecurity-policy\n"):]
        self.assertRegex(pol, r"^\nsecurity-policy\n rule name ark_ike_map1_in\n")          # before the source rules
        self.assertRegex(pol, r"rule name ark_ike_map1_in\n  description [^\n]*\n  destination-zone local\n"
                              r"  source-address address-set h_198.51.100.7\n  service ark_ike_esp\n  action permit\n")
        self.assertIn("rule name ark_ike_map1_out\n", pol)
        self.assertIn("ip service-set ark_ike_esp type object\n service 0 protocol udp destination-port 500\n"
                      " service 1 protocol udp destination-port 4500\n service 2 protocol 50\n", s)
        ip = self.ipsec(s)
        self.assertIn(" integrity-algorithm hmac-sha1-96\n prf hmac-sha1\n", ip)
        self.assertIn(" pfs dh-group5\n", ip)
        why = {r["name"]: r for r in out["ledger"] if r["kind"] == "vpn"}["map1"]["reason"]
        for word in ("IKE SA lifetime", "IPsec SA lifetime", "DES/3DES", "hmac-sha1-96", "ark_ike_map1_in"):
            self.assertIn(word, why)
        self.assertNotIn("PFS (none written)", why)
        back = H.read(s)
        self.assertEqual(sorted(r["name"] for r in back["rules"] if r["name"].startswith("ark_ike")), ["ark_ike_map1_in", "ark_ike_map1_out"])
        self.assertNotIn("rule name ark_ike", combined(H.write(H.read(text(SYN)), {"ifmap": ident(m)})))   # Huawei source: its own
        s = combined(H.write(m, {"ifmap": ident(m), "skip_sections": ["objects"]}))
        self.assertIn("ip service-set ark_ike_esp type object", s)          # Ark-made objects cannot be on the target yet
        self.assertIn("ip address-set h_198.51.100.7 type object", s)

    def test_ip_domain_set_form(self):
        for head in ("ip domain-set name DS1 type object", "domain-set name DS1"):
            with self.subTest(head=head):
                m = H.read(f"#\n sysname x\n#\n{head}\n add domain www.example.com\n#\nsecurity-policy\n rule name r1\n"
                           "  destination-address domain-set DS1\n  action deny\n#\n")
                self.assertEqual(model.index(m)[0]["DS1"]["value"], "www.example.com")
                self.assertEqual((m["rules"][0]["dst"], m["rules"][0]["enabled"]), (["DS1"], True))
                self.assertFalse([n for n in m["notes"] if "domain-set" in n["msg"]])

    def test_interface_name_with_space(self):
        m = H.read("#\n sysname x\n#\ninterface GigabitEthernet 1/0/1\n description to GigabitEthernet 1/0/9\n"
                   " ip address 1.1.1.1 255.255.255.0\n#\ninterface Eth-Trunk 1\n#\ninterface GigabitEthernet 1/0/5\n eth-trunk 1\n#\n"
                   "firewall zone untrust\n set priority 5\n add interface GigabitEthernet 1/0/1\n#\n"
                   "nat server web protocol tcp global interface GigabitEthernet 1/0/1 80 inside 10.0.0.5 80\n"
                   "ip route-static 0.0.0.0 0.0.0.0 GigabitEthernet 1/0/1 1.1.1.254\n#\n")
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual(sorted(i), ["Eth-Trunk1", "GigabitEthernet1/0/1", "GigabitEthernet1/0/5"])
        self.assertEqual(i["GigabitEthernet1/0/1"]["zone"], "untrust")
        self.assertEqual(i["GigabitEthernet1/0/1"]["description"], "to GigabitEthernet 1/0/9")   # free text untouched
        self.assertEqual(i["Eth-Trunk1"]["members"], ["GigabitEthernet1/0/5"])             # 'eth-trunk 1' is a command
        self.assertEqual((m["routes"][0]["interface"], m["routes"][0]["gateway"]), ("GigabitEthernet1/0/1", "1.1.1.254"))
        self.assertEqual(m["nat"][0]["in_if"], "GigabitEthernet1/0/1")

    def test_rename_warning_quotes_names(self):
        import sophos
        with open(os.path.join(HERE, "fixtures", "sophos", "sfos-synthetic-full.xml"), "rb") as fh:
            m = sophos.read(fh.read())
        s = combined(H.write(m, {"ifmap": ports_for(m)}))
        self.assertIn("# Warning: renamed 'LAN to WAN' to 'LAN_to_WAN_id1': forbidden characters", s)

    def test_tunnel_zone_member_is_flagged(self):
        m = model.empty("fortigate")
        m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/24"), model.iface("ADVPN", kind="tunnel")]
        m["zones"] = [{"name": "OVERLAY", "interfaces": ["ADVPN"]}]
        m["rules"] = [model.rule(1, name="r", src_if=["OVERLAY"], dst_if=["wan1"], action="accept")]
        out = H.write(m, {"ifmap": {"wan1": {"port": "GigabitEthernet1/0/0"}, "ADVPN": {"port": "GigabitEthernet1/0/11"}}})
        s = combined(out)
        self.assertRegex(s, r"# Warning: Zone OVERLAY: GigabitEthernet1/0/11 stands in for tunnel interface ADVPN[^\n]*\n"
                            r"firewall zone name OVERLAY\n")
        self.assertEqual({r["name"]: r["status"] for r in out["ledger"] if r["kind"] == "interface"}["ADVPN"], "partial")

    def test_nat_server_on_interface_address(self):
        m = H.read(text(SYN))
        s = combined(H.write(m, {"ifmap": ident(m)}))
        self.assertRegex(s, r"# Warning: NAT Web_HTTPS: global address 203.0.113.2 is the address of GigabitEthernet1/0/0[^\n]*\n"
                            r"nat server Web_HTTPS ")
        m = model.empty("fortigate")
        m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/24"), model.iface("lan", ip="10.0.0.1/24")]
        m["addresses"] = [model.addr("pub", "host", "203.0.113.2"), model.addr("srv", "host", "10.0.0.5")]
        m["nat"] = [model.nat("all_ports", "static", in_if="wan1", orig_dst="pub", trans_dst="srv")]
        out = H.write(m, {"ifmap": {"wan1": {"port": "GigabitEthernet1/0/0"}, "lan": {"port": "GigabitEthernet1/0/1"}}})
        self.assertNotIn("nat server all_ports", combined(out))
        self.assertEqual({r["name"]: r["status"] for r in out["ledger"] if r["kind"] == "nat"}["all_ports"], "manual")


class SweepFindings(unittest.TestCase):
    """Real-world sweep (fixtures/huawei/extra)."""
    def read(self, name):
        return H.read(text(os.path.join(FIX, "extra", name)))

    def test_route_based_ipsec_is_read(self):
        import fortigate_ir
        m = self.read("hwcloud-bgp-tunnel.cfg")
        v = {x["name"]: x for x in m["vpns"]}
        self.assertEqual(sorted(v), ["Tunnel100", "Tunnel200"])           # named after its tunnel, as FortiGate does
        self.assertEqual((v["Tunnel100"]["interface"], v["Tunnel100"]["peer"], v["Tunnel100"]["dh"], v["Tunnel100"]["pfs"],
                          v["Tunnel100"]["local"], v["Tunnel100"]["life2"]),
                         ("GigabitEthernet1/0/1", "1.1.1.2", ["15"], "15", ["0.0.0.0/0"], 3600))
        self.assertEqual({i["name"]: i["parent"] for i in m["interfaces"] if i["kind"] == "tunnel"},
                         {"Tunnel100": "GigabitEthernet1/0/1", "Tunnel200": "GigabitEthernet1/0/1"})
        out = fortigate_ir.write(m, {"ifmap": ports_for(m)})
        self.assertEqual(out["stats"].get("vpns"), 2)
        s = H.write(m, {"ifmap": ident(m)})                                 # any/any is never a policy-based ACL
        self.assertNotIn("ipsec policy", s["files"][0]["content"])
        self.assertTrue([n for n in s["notes"] if "route-based tunnel" in n["msg"]])

    def test_apply_policy_easy_ip_and_trunkport(self):
        m = self.read("hwcloud-v5-ipsec-policy-ikev2.cfg")
        self.assertEqual(m["vpns"][0]["interface"], "GigabitEthernet1/0/1")   # 'ipsec apply policy X'
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual((n["Snat_Internet"]["kind"], n["Snat_Internet"]["trans_src"]), ("snat", "interface"))
        m = self.read("ensp-fw-ethtrunk-natpool.cfg")
        t = next(i for i in m["interfaces"] if i["name"] == "Eth-Trunk1")
        self.assertEqual(t["members"], ["GigabitEthernet1/0/0", "GigabitEthernet1/0/3"])
        self.assertEqual(H._trunkports(["trunkport", "GigabitEthernet1/0/0", "to", "1/0/2"]),
                         ["GigabitEthernet1/0/0", "GigabitEthernet1/0/1", "GigabitEthernet1/0/2"])

    def test_nat_server_global_address_on_subnet_rule(self):
        import paloalto
        m = self.read("ensp-fw-ethtrunk-natpool.cfg")
        r = {x["name"]: x for x in m["rules"]}
        self.assertIn("h_109.1.1.15", r["untrust-dmz"]["dst"])             # 10.106.1.0/24 holds the inside host
        ifm = {"GigabitEthernet1/0/1": {"port": "ethernet1/1", "zone": "untrust"},
               "GigabitEthernet1/0/2": {"port": "ethernet1/2", "zone": "dmz"}, "Eth-Trunk1": {"port": "ae1", "zone": "trust"}}
        pub = lambda mm: [n for n in paloalto.write(mm, {"ifmap": ifm})["notes"] if "its public address" in n["msg"]]
        self.assertFalse(pub(m))
        for x in m["rules"]:
            x["dst"] = [d for d in x["dst"] if d != "h_109.1.1.15"]
        self.assertTrue(pub(m))                                           # PAN-OS: no rule reaches the forward: said


class EquivalenceFixes(unittest.TestCase):
    """Equivalence sweep 2026-12-06: Huawei matches after the nat server, so the output must never pass what the source
    denied without an Error mark (fixtures from the sweep lines)."""
    def run_(self, mod, rel, ifmap=None, edit=None):
        import simulate
        with open(os.path.join(HERE, "fixtures", rel), "rb") as fh:
            data = fh.read()
        m = mod.read(data if mod.__name__ == "sophos" else data.decode("utf-8", "replace"), rel)
        if edit:
            edit(m)
        ifmap = ifmap or ports_for(m)
        out = H.write(m, {"ifmap": ifmap})
        back = H.read(combined(out))
        d = simulate.equivalence(m, back, 2000, ifmap)["differences"]
        self.assertFalse([x for x in d if x["after"]["action"] == "accept" and x["before"]["action"] != "accept"], rel)
        return combined(out), {r["name"]: r for r in out["ledger"] if r["kind"] == "rule"}, back

    def block(self, s, name):
        return s[s.index(f" rule name {name}\n"):].split(" quit", 1)[0]

    def test_vip_rule_written_disabled(self):
        import fortigate_ir
        s, led, _ = self.run_(fortigate_ir, "fortigate/fgt74-vigil-demo.conf")
        self.assertIn("# Error: Rule 1 (web-servers-https) written DISABLED: destination web-vip (a NAT global address) is "
                      "written as the inside address 10.20.30.10", s)
        self.assertIn("  disable", self.block(s, "web-servers-https_id1"))
        for k in ("1", "2", "4", "5"):                   # the reason survives the profile / zone rows
            self.assertEqual(led[k]["status"], "disabled")
            self.assertIn("sent straight to", led[k]["reason"])
        for rel, k in (("fortigate/fgt72-small.conf", "7"), ("fortigate/extra/lab-enterprise-hq-full.conf", "3")):
            self.assertIn("sent straight to", self.run_(fortigate_ir, rel)[1][k]["reason"])
        m = model.empty("asa")                           # ASA ACLs match the real address too: exact, stays on
        m["interfaces"] = [model.iface("outside", ip="203.0.113.2/24"), model.iface("dmz", ip="10.0.0.1/24")]
        m["addresses"] = [model.addr("pub", "host", "203.0.113.9"), model.addr("srv", "host", "10.0.0.9")]
        m["nat"] = [model.nat("fwd", "dnat", in_if="outside", orig_dst="pub", trans_dst="srv")]
        m["rules"] = [model.rule(1, name="in", src_if=["outside"], dst_if=["dmz"], dst=["pub"], action="accept")]
        out = H.write(m, {"ifmap": {"outside": {"port": "GigabitEthernet1/0/0"}, "dmz": {"port": "GigabitEthernet1/0/1"}}})
        self.assertNotIn("  disable", self.block(combined(out), "in_id1"))
        self.assertEqual({r["name"]: r["status"] for r in out["ledger"] if r["kind"] == "rule"}["1"], "changed")

    def test_public_port_source_keeps_the_global_address(self):
        import sonicwall
        s, led, _ = self.run_(sonicwall, "sonicwall/ark-synthetic-sonicos7-decoded.txt")
        b = self.block(s, "Web_in_id1")                  # 80/443 never passed the 8080 forward there: exact as written
        self.assertIn("destination-address address-set Web_Server_Public", b)
        self.assertNotIn("  disable", b)

        def fwd(m):                                      # a rule naming the public port 8080 does take the forward
            m["services"].append(model.svc("alt8080", "tcp", [[8080, 8080]]))
            next(r for r in m["rules"] if r["id"] == "1")["services"] = ["alt8080"]
        s, led, _ = self.run_(sonicwall, "sonicwall/ark-synthetic-sonicos7-decoded.txt", edit=fwd)
        self.assertIn("destination-address address-set Web_Server_Private", self.block(s, "Web_in_id1"))
        self.assertEqual(led["1"]["status"], "disabled")

    def test_ipsec_tunnel_side_cut_to_remote_networks(self):
        import fortigate_ir
        rel = "fortigate/extra/lab-waf-ipsec-hq.conf"
        s, led, _ = self.run_(fortigate_ir, rel)
        self.assertIn("source-address address-set n_10.2.0.0_24", self.block(s, "vpn_Site1-to-Site2_remote__id13"))
        self.assertIn("destination-address address-set n_10.2.0.0_24", self.block(s, "vpn_Site1-to-Site2_local_0_id12"))
        self.assertIn("IPsec tunnel Site1-to-Site2 arrives in zone", led["13"]["reason"])
        for k, v in (("src_if", ["Site1-to-Site2", "port1"]), ("src", ["VIP-DVWA"])):   # mixed side / outside the remote
            def edit(m, k=k, v=v):
                next(r for r in m["rules"] if r["id"] == "13")[k] = v
            s, led, _ = self.run_(fortigate_ir, rel, edit=edit)
            self.assertIn("  disable", self.block(s, "vpn_Site1-to-Site2_remote__id13"))
            self.assertEqual(led["13"]["status"], "disabled")

    def test_rule_on_inside_address_only_is_disabled(self):
        import sophos
        s, led, _ = self.run_(sophos, "sophos/sfos-synthetic-full.xml")
        self.assertIn("  disable", self.block(s, "WAN_to_web_id2"))
        self.assertIn("covers the inside address 172.16.10.10 of nat server", led["2"]["reason"])
        import fortigate_ir                              # a subnet holding the server: stays on, with an Error mark
        with open(os.path.join(HERE, "fixtures", "fortigate", "extra", "fwf60d-old-full.conf"), encoding="utf-8") as fh:
            m = fortigate_ir.read(fh.read(), "fwf60d")
        out = H.write(m, {"ifmap": ports_for(m)})
        row = next(r for r in out["ledger"] if r["kind"] == "rule" and r["name"] == "70")
        self.assertEqual(row["status"], "partial")
        self.assertNotIn("err", row)
        self.assertIn("# Error: Rule 70: it covers the inside address 10.120.1.10", combined(out))
        self.assertNotIn("  disable", self.block(combined(out), "rule_id70"))

    def test_all_port_global_named_in_a_rule_never_matches(self):
        import paloalto
        s, led, back = self.run_(paloalto, "paloalto/extra/batfish-security-rules-original-flow.txt")
        r = next(x for x in back["rules"] if x["name"] == "PERMIT_DST_1_id1")
        self.assertTrue(r["enabled"])                    # 3.3.3.3 is always translated first: the output is exact
        self.assertEqual(r["dst"], ["h_2.2.2.2"])        # DST_ADDR_2 (3.3.3.3) left out, its forwarded 2.2.2.2 added


class IPv6AndRouting(unittest.TestCase):
    """IPv6, BGP and OSPF (docs/features-api.md, last section); fixture usg6000e-synthetic-ipv6-routing.cfg."""
    F = os.path.join(FIX, "usg6000e-synthetic-ipv6-routing.cfg")

    def setUp(self):
        self.m = H.read(text(self.F))

    def test_read_ipv6(self):
        m = self.m
        A, S = model.index(m)
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["GigabitEthernet1/0/0"]["ip6"], i["GigabitEthernet1/0/1"]["ip6"], i["GigabitEthernet1/0/2"]["ip6"]),
                         ("2001:db8:ffff::2/64", "2001:db8:10::1/64", ""))
        self.assertEqual([A[x]["value"] for x in A["Dual_Stack"]["members"]],
                         ["10.10.0.0/24", "2001:db8:10::/64", "2001:db8:10::100-2001:db8:10::1ff"])     # one set, both families
        self.assertEqual((S["ICMPv6_All"]["proto"], S["ICMPv6_Num"]["proto"]), ("icmp6", "icmp6"))
        r = {x["name"]: x for x in m["rules"]}
        self.assertEqual([A[x]["value"] for x in r["Inline6"]["src"] + r["Inline6"]["dst"]], ["2001:db8:77::/48", "2001:db8:10::25"])
        self.assertTrue(all(x["enabled"] for x in m["rules"]))
        self.assertEqual([(x["dst"], x["gateway"], x["distance"]) for x in m["routes"]],
                         [("::/0", "2001:db8:ffff::1", 60), ("2001:db8:40::/48", "2001:db8:10::fe", 70), ("0.0.0.0/0", "203.0.113.1", 60)])
        led = {(x["kind"], x["name"]): x["status"] for x in m["ledger"]}
        self.assertEqual(led[("nat", "Nat66_Lan")], "manual")                       # NAT66: note only
        self.assertEqual([n["name"] for n in m["nat"]], ["Snat_Lan"])
        msgs = " ".join(n["msg"] for n in m["notes"])
        for word in ("NAT66", "link-local", "OSPFv3", "Route policies", "prefix lists"):
            self.assertIn(word, msgs)
        self.assertNotIn("IPv6 settings not converted", msgs)                       # global 'ipv6' is read, not dropped
        self.assertNotIn("PLACEHOLDER", repr(m))                                    # keys are never read

    def test_read_bgp_ospf(self):
        b, o = self.m["bgp"], self.m["ospf"]
        self.assertEqual((b["asn"], b["router_id"], b["networks"], b["redistribute"]),
                         (65010, "10.255.0.1", ["10.10.0.0/24", "10.20.0.0/16", "2001:db8:10::/64"], ["connected"]))
        self.assertIn("import-route static route-policy STATIC-OUT': not carried", b["lost"])   # filtered: never unfiltered
        n = {x["ip"]: x for x in b["neighbors"]}
        self.assertEqual(sorted(n), ["10.255.0.2", "192.0.2.9", "2001:db8:ffff::1", "203.0.113.1"])
        self.assertEqual((n["203.0.113.1"]["remote_as"], n["203.0.113.1"]["description"]), (64500, "ISP-A transit"))
        self.assertEqual(n["10.255.0.2"]["update_source"], "LoopBack0")
        self.assertEqual((n["192.0.2.9"]["shutdown"], n["192.0.2.9"]["ebgp_multihop"]), (True, 3))
        self.assertEqual(o["router_id"], "10.255.0.1")
        self.assertEqual([(a["id"], a["networks"], a["interfaces"]) for a in o["areas"]],
                         [("0.0.0.0", ["10.255.255.0/30", "10.255.0.1/32"], []), ("0.0.0.1", [], ["GigabitEthernet1/0/1"])])
        self.assertEqual((o["passive"], o["redistribute"]), (["GigabitEthernet1/0/1"], ["static"]))
        led = {(x["kind"], x["name"]): x for x in self.m["ledger"]}
        self.assertEqual(led[("bgp", "65010")]["status"], "partial")
        for word in ("route-policy", "vpn-instance guest", "password ..."):
            self.assertIn(word, led[("bgp", "65010")]["reason"])
        self.assertEqual([a.get("type") for a in o["areas"]], [None, "stub"])          # the area type is carried
        self.assertIsNone(H.read(text(SYN))["bgp"])
        self.assertEqual(H.read(text(SYN))["ospf"]["areas"][0]["networks"], ["10.255.255.0/30"])

    def test_round_trip(self):
        m = self.m
        out = H.write(m, {"ifmap": ident(m)})
        s = combined(out)
        closed_world(self, s, [p["port"] for p in ident(m).values()])
        for line in ("ipv6\ninterface", " ipv6 enable\n ipv6 address 2001:db8:10::1 64\n", " address 0 2001:db8:10:: 64\n",
                     " address 0 range 2001:db8:10::100 2001:db8:10::1ff\n", " service 0 protocol 58\n",
                     "ipv6 route-static :: 0 GigabitEthernet1/0/0 2001:db8:ffff::1\n",
                     "ipv6 route-static 2001:db8:40:: 48 2001:db8:10::fe preference 70 description to-lab6\n",
                     " peer 192.0.2.9 ebgp-max-hop 3\n peer 192.0.2.9 ignore\n", " ipv6-family unicast\n  network 2001:db8:10:: 64\n",
                     " silent-interface GigabitEthernet1/0/1\n", " area 0.0.0.1\n  stub\n  network 10.10.0.1 0.0.0.0\n"):
            self.assertIn(line, s)
        self.assertNotIn("ark_bgp", s)                   # a Huawei source carries its own local-zone rules
        back = H.read(s)
        self.assertEqual(model.validate(back), [])
        ip6 = lambda mm: {i["name"]: i["ip6"] for i in mm["interfaces"]}
        self.assertEqual(ip6(back), ip6(m))
        v6 = lambda mm: sorted(a["value"] for a in mm["addresses"] if model.family(a) == 6)
        self.assertEqual(v6(back), v6(m))
        rt = lambda mm: [(r["dst"], r["gateway"], r["interface"], r["distance"]) for r in mm["routes"]]
        self.assertEqual(rt(back), rt(m))
        self.assertEqual(back["bgp"], {k: v for k, v in m["bgp"].items() if k != "lost"})
        o, ob = m["ospf"], back["ospf"]
        self.assertEqual({k: ob[k] for k in ("router_id", "passive", "redistribute")}, {k: o[k] for k in ("router_id", "passive", "redistribute")})
        self.assertEqual(ob["areas"][1], {"id": "0.0.0.1", "networks": ["10.10.0.1/32"], "interfaces": [], "type": "stub"})   # written as a network
        led = {(r["kind"], r["name"]): r["status"] for r in out["ledger"]}
        self.assertEqual((led[("bgp", "65010")], led[("ospf", "10.255.0.1")]), ("converted", "converted"))

    def test_other_vendor_source(self):
        m = model.empty("fortigate", hostname="fgt")
        m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/24", ip6="2001:db8:ffff::2/64"),
                           model.iface("lan", ip="10.0.0.1/24", ip6="2001:db8:10::1/64"), model.iface("dmz", ip="10.9.0.1/24")]
        m["addresses"] = [model.addr("web6", "host", "2001:db8:10::80"), model.addr("lan4", "subnet", "10.0.0.0/24"),
                          model.addr("lan6", "subnet", "2001:db8:10::/64"), model.addr("pub6", "host", "2001:db8:ffff::80")]
        m["addr_groups"] = [{"name": "lan_all", "members": ["lan4", "lan6"], "comment": ""}]
        m["services"] = [model.svc("ping6", "icmp6"), model.svc("echo6", "icmp6", icmp_type=128)]
        m["rules"] = [model.rule(1, name="out", src_if=["lan"], dst_if=["wan1"], src=["lan_all"], action="accept", nat=True),
                      model.rule(2, name="in6", src_if=["wan1"], dst_if=["lan"], dst=["web6"], services=["ping6"], action="accept"),
                      model.rule(3, name="echo", src_if=["wan1"], dst_if=["lan"], services=["echo6"], action="accept"),
                      model.rule(4, name="out6", src_if=["lan"], dst_if=["wan1"], src=["lan6"], action="accept", nat=True)]
        m["nat"] = [model.nat("vip6", "static", in_if="wan1", orig_dst="pub6", trans_dst="web6")]
        m["routes"] = [model.route("::/0", "2001:db8:ffff::1", "wan1"), model.route("10.8.0.0/16", "2001:db8::1", "lan")]
        m["bgp"] = {"asn": 65001, "router_id": "10.0.0.1", "networks": ["10.0.0.0/24", "2001:db8:10::/64"],
                    "redistribute": ["connected", "rip"], "neighbors": [
                        {"ip": "203.0.113.1", "remote_as": 64500, "description": "isp", "update_source": "wan1", "shutdown": False,
                         "ebgp_multihop": 0},
                        {"ip": "2001:db8:ffff::1", "remote_as": 64500, "description": "", "update_source": "", "shutdown": False,
                         "ebgp_multihop": 0},
                        {"ip": "10.9.9.9", "remote_as": 65002, "description": "", "update_source": "dmz", "shutdown": False,
                         "ebgp_multihop": 2}]}
        m["ospf"] = {"router_id": "10.0.0.1", "passive": ["lan", "dmz"], "redistribute": ["static"],
                     "areas": [{"id": "0", "networks": ["10.255.0.0/30", "2001:db8:1::/64"], "interfaces": ["lan", "dmz"]}]}
        ifmap = {"wan1": {"port": "GigabitEthernet1/0/0"}, "lan": {"port": "GigabitEthernet1/0/1"}}     # dmz left out
        out = H.write(m, {"ifmap": ifmap})
        s = combined(out)
        closed_world(self, s, [p["port"] for p in ifmap.values()])
        led = {(r["kind"], r["name"]): r for r in out["ledger"]}
        self.assertEqual(led[("bgp", "65001")]["status"], "partial")                 # rip, dmz update source
        self.assertIn("update source dmz", led[("bgp", "65001")]["reason"])
        self.assertEqual(led[("ospf", "10.0.0.1")]["status"], "partial")             # dmz, IPv6 network (OSPFv3)
        self.assertIn("OSPFv3", led[("ospf", "10.0.0.1")]["reason"])
        self.assertIn(" peer 203.0.113.1 connect-interface GigabitEthernet1/0/0\n", s)
        self.assertIn(" peer 10.9.9.9 ebgp-max-hop 2\n", s)
        self.assertNotIn("import-route rip", s)
        self.assertIn(" area 0.0.0.0\n  network 10.255.0.0 0.0.0.3\n  network 10.0.0.1 0.0.0.0\n quit\n", s)
        for rn in ("ark_bgp_in", "ark_bgp_out", "ark_ospf_in", "ark_ospf_out"):
            self.assertIn(f"rule name {rn}\n", s)
        self.assertEqual(led[("nat", "vip6")]["status"], "unsupported")              # NAT66: note only
        self.assertIn("IPv4 addresses only", led[("rule", "1")]["reason"])           # dual-stack rule: NAT44 of its IPv4 part
        self.assertIn("ip address-set lan_all_v4 type group\n address 0 address-set lan4\nquit\n", s)
        self.assertIn("  source-address address-set lan_all_v4\n  action source-nat easy-ip\n", s)
        self.assertIn("NAT66", led[("rule", "4")]["reason"])                         # IPv6-only rule: NAT66, note only
        self.assertEqual(s.count("source-nat"), 1)
        self.assertEqual(led[("service", "echo6")]["status"], "unsupported")         # ICMPv6 type: no confirmed form
        self.assertEqual(led[("route", "10.8.0.0/16 via 2001:db8::1 on lan")]["status"], "unsupported")
        back = H.read(s)
        self.assertEqual(model.validate(back), [])
        self.assertEqual({i["name"]: i["ip6"] for i in back["interfaces"]}["GigabitEthernet1/0/1"], "2001:db8:10::1/64")
        self.assertEqual(sorted(x["ip"] for x in back["bgp"]["neighbors"]), ["10.9.9.9", "2001:db8:ffff::1", "203.0.113.1"])
        self.assertEqual(back["bgp"]["redistribute"], ["connected"])
        self.assertEqual(back["ospf"]["areas"][0]["networks"], ["10.255.0.0/30", "10.0.0.1/32"])
        A, _ = model.index(back)
        snat = [n for n in back["nat"] if n["kind"] == "snat"]
        self.assertEqual([A[x]["value"] for x in model.flatten(snat[0]["orig_src"], {g["name"]: g for g in back["addr_groups"]})],
                         ["10.0.0.0/24"])
        out = H.write(m, {"ifmap": ifmap, "skip_sections": ["routes"]})
        self.assertNotIn("\nbgp ", combined(out))
        self.assertEqual({r["status"] for r in out["ledger"] if r["kind"] in ("bgp", "ospf")}, {"skipped"})

    def test_other_vendor_fixtures(self):
        import asa, paloalto, sonicwall
        for mod, vendor, pats in ((asa, "asa", ("*.cfg", "*.txt")), (paloalto, "paloalto", ("*.xml", "*.txt")),
                                  (sonicwall, "sonicwall", ("*.exp", "*.txt"))):
            for f in [f for p in pats for f in fixture_files(vendor, p)]:
                with open(f, "rb") as fh:
                    data = fh.read()
                if not mod.detect(data.decode("utf-8", "replace")):
                    continue
                with self.subTest(f=os.path.basename(f)):
                    m = mod.read(data, f)
                    EndToEnd.check(self, m, ports_for(m), f)


class CrossModule(unittest.TestCase):
    """2026-12-06 cross-module fixes: rule family and negated policy NAT."""
    def base(self):
        m = model.empty("fortigate", hostname="fgt")
        m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/24"), model.iface("lan", ip="10.0.0.1/24")]
        m["addresses"] = [model.addr("vpn", "subnet", "10.8.0.0/16")]
        return m, {"wan1": {"port": "GigabitEthernet1/0/0"}, "lan": {"port": "GigabitEthernet1/0/1"}}

    def test_ipv4_only_rule_any_is_ipv4_any(self):
        # a FortiGate policy on 'all' matches IPv4 only; a Huawei rule without addresses matches IPv6 too
        m, ifmap = self.base()
        m["rules"] = [model.rule(1, src_if=["lan"], dst_if=["wan1"], action="accept", family=4),
                      model.rule(2, src_if=["lan"], dst_if=["wan1"], action="accept")]
        s = combined(H.write(m, {"ifmap": ifmap}))
        self.assertIn(" address 0 0.0.0.0 mask 0\n", s)
        back = {r["id"]: r for r in H.read(s.encode())["rules"]}
        A = {a["name"]: a for a in H.read(s.encode())["addresses"]}
        r1 = next(r for r in back.values() if r["src"] != [model.ANY])
        self.assertEqual((A[r1["src"][0]]["type"], A[r1["src"][0]]["value"]), ("subnet", "0.0.0.0/0"))   # not any
        self.assertEqual(sum(1 for r in back.values() if r["src"] == r["dst"] == [model.ANY] and r["enabled"]), 1)

    def test_negated_destination_policy_nat_left_out(self):
        m, ifmap = self.base()
        m["rules"] = [model.rule(1, src_if=["lan"], dst_if=["wan1"], dst=["vpn"], dst_negate=True, action="accept",
                                 nat=True)]
        out = H.write(m, {"ifmap": ifmap})
        s = combined(out)
        self.assertNotIn("source-nat easy-ip", s)               # it would NAT exactly the excluded VPN traffic
        self.assertTrue(any("negates its destination" in n["msg"] for n in out["notes"]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
