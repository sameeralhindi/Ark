"""Tests for paloalto.py (PAN-OS reader/writer): python test_paloalto.py
Every fixture in fixtures/paloalto is read; the writer runs on them (round trip) and on the FortiGate, Sophos and ASA
fixtures (cross tests, ASA only while asa.py imports and reads)."""
import glob, os, re, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))
sys.path.insert(0, HERE)
import model, paloalto
from model import ANY

FIX = os.path.join(HERE, "fixtures", "paloalto")


def slurp(path, binary=False):
    with open(path, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8"})) as f:
        return f.read()


def fixture(name):
    return slurp(os.path.join(FIX, name))


def msgs(notes, level=None):
    return " | ".join(n["msg"] for n in notes if level is None or n["level"] == level)


def ifmap_for(m):
    """Every interface to a PAN-OS port, as an engineer would: PAN-OS names kept, other physical ports ethernet1/1x,
    VLANs parent.tag, loopbacks/tunnels numbered; zone = the source zone, else the interface name."""
    out, k, cnt = {}, 0, {"loopback": 0, "tunnel": 0}
    zone = {x: z["name"] for z in m["zones"] for x in z["interfaces"]}
    for i in m["interfaces"]:
        name = i.get("alias") or i["name"]
        if paloalto.PORT.fullmatch(name) and i["kind"] != "vlan":
            port = name
        elif i["kind"] in ("physical", "aggregate", "switch"):
            k += 1
            port = f"ethernet1/{k + 10}"
        elif i["kind"] in ("loopback", "tunnel"):
            cnt[i["kind"]] += 1
            port = f"{i['kind']}.{cnt[i['kind']] + 10}"
        else:
            continue
        out[i["name"]] = {"port": port, "zone": i.get("zone") or zone.get(i["name"]) or i["name"]}
    for i in m["interfaces"]:
        if i["kind"] == "vlan" and i.get("vlan") and i.get("parent") in out:
            out[i["name"]] = {"port": f"{out[i['parent']]['port']}.{i['vlan']}",
                              "zone": i.get("zone") or zone.get(i["name"]) or i["name"]}
    return out


def write(m, ifmap=None, **kw):
    out = paloalto.write(m, dict(ifmap=ifmap_for(m) if ifmap is None else ifmap, **kw))
    assert not any(n["area"] == "output" and n["level"] == "error" and "could not be written" in n["msg"]
                   for n in out["notes"]), msgs(out["notes"])
    return out, out["files"][0]["content"]


def closed_world(test, text):
    """Every line is a well-formed set command and every name a rule/group/NAT uses is defined in the script."""
    cmds = [l for l in text.splitlines() if l and not l.startswith("#")]
    for l in cmds:
        test.assertTrue(l.startswith("set "), l)
        test.assertEqual(l.count('"') % 2, 0, l)
        test.assertEqual(l.count("["), l.count("]"), l)
    tree = paloalto._set_tree(text, model.empty("x"))
    zones, addrs = set(tree.get("zone", {})), set(tree.get("address", {})) | set(tree.get("address-group", {}))
    svcs = set(tree.get("service", {})) | set(tree.get("service-group", {})) | {"any", "application-default",
                                                                                "service-http", "service-https"}
    lit = lambda x: x == "any" or model.family(x) or re.fullmatch(r"[A-Z]{2}|panw-[\w-]+-list", x)   # IPs, predefined lists
    for g, e in tree.get("address-group", {}).items():
        for x in e.get("static", {}):
            test.assertIn(x, addrs, f"address group {g}")
    for g, e in tree.get("service-group", {}).items():
        for x in e.get("members", {}):
            test.assertIn(x, svcs, f"service group {g}")
    for base in ("security", "nat"):
        for n, e in tree.get("rulebase", {}).get(base, {}).get("rules", {}).items():
            for z in list(e.get("from", {})) + list(e.get("to", {})):
                test.assertTrue(z == "any" or z in zones, f"{base} rule {n}: zone {z}")
            for x in list(e.get("source", {})) + list(e.get("destination", {})):
                test.assertTrue(lit(x) or x in addrs, f"{base} rule {n}: address {x}")
            for x in e.get("service", {}):
                test.assertIn(x, svcs, f"{base} rule {n}")
            for t in ("translated-address",):
                for x in paloalto._vals(e, "destination-translation", t):
                    test.assertTrue(lit(x) or x in addrs, f"NAT {n}: {x}")


# =====================================================================================================================
class TestRead(unittest.TestCase):
    def test_every_fixture_detects_reads_and_validates(self):
        files = fixture_files("paloalto", "*.xml") + fixture_files("paloalto", "*.txt")
        self.assertGreaterEqual(len(files), 5)
        for f in files:
            with self.subTest(f=os.path.basename(f)):
                t = slurp(f)
                self.assertTrue(paloalto.detect(t))
                self.assertTrue(paloalto.detect(t.encode("utf-8")))
                m = paloalto.read(t, f)
                self.assertEqual(model.validate(m), [])
                self.assertFalse([n for n in m["notes"] if n["area"] == "file" and n["level"] == "error"], msgs(m["notes"]))
                for n in m["notes"]:
                    self.assertIn(n["level"], ("error", "warn", "info"))

    def test_other_vendors_are_not_mine(self):
        others = fixture_files("fortigate") + fixture_files("sophos") + fixture_files("asa")
        for f in others:
            with self.subTest(f=os.path.basename(f)):
                self.assertFalse(paloalto.detect(slurp(f, True)))

    def test_synthetic_xml(self):
        m = paloalto.read(fixture("panos-synthetic-11.1.xml"))
        self.assertEqual((m["hostname"], m["version"], m["format"]), ("PA-HQ-01", "11.1.4", "xml"))
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["ethernet1/1"]["ip"], i["ethernet1/1"]["zone"], i["ethernet1/1"]["role"]), ("203.0.113.2/29", "untrust", "wan"))
        self.assertEqual(i["ethernet1/2"]["access"], ["ping", "https", "ssh"])
        self.assertEqual((i["ethernet1/2.20"]["kind"], i["ethernet1/2.20"]["vlan"], i["ethernet1/2.20"]["parent"]), ("vlan", 20, "ethernet1/2"))
        self.assertEqual((i["ethernet1/3"]["mode"], i["ethernet1/3"]["enabled"]), ("dhcp", False))
        self.assertEqual((i["ae1"]["kind"], i["ae1"]["ip"], i["ae1"]["members"]), ("aggregate", "10.30.0.1/24", ["ethernet1/4", "ethernet1/5"]))
        self.assertEqual(i["loopback.1"]["ip"], "10.255.0.1/32")
        self.assertEqual((i["to-branch"]["kind"], i["to-branch"]["alias"]), ("tunnel", "tunnel.1"))   # named after its tunnel
        self.assertEqual(i["ethernet1/6"]["kind"], "other")
        z = {x["name"]: x for x in m["zones"]}
        self.assertEqual(z["vpn"]["interfaces"], ["to-branch"])
        self.assertEqual(z["trust"]["intrazone"], "allow")
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual((a["web-srv"]["type"], a["web-srv"]["value"]), ("host", "10.30.0.10"))
        self.assertEqual((a["srv-gw"]["type"], a["srv-gw"]["value"]), ("subnet", "10.30.0.0/24"))
        self.assertEqual(a["nat-pool"]["value"], "203.0.113.4-203.0.113.5")
        self.assertEqual(a["shared-dns"]["comment"], "DNS server from the shared scope")    # shared scope is read
        self.assertEqual((a["KP"]["type"], a["198.51.100.0/24"]["type"]), ("geo", "subnet"))
        self.assertEqual((a["v6-host"]["type"], a["v6-host"]["value"]), ("host", "2001:db8::10"))    # IPv6 is read
        self.assertEqual({g["name"]: g["members"] for g in m["addr_groups"]}["mixed"], ["lan-net", "v6-host"])
        s = {x["name"]: x for x in m["services"]}
        self.assertEqual(s["tcp-web-alt"]["dst"], [[8080, 8081], [8888, 8888]])
        self.assertEqual((s["udp-syslog"]["src"], s["sctp-sig"]["proto"]), ([[1024, 65535]], "sctp"))
        self.assertEqual(s["service-http"]["dst"], [[80, 80], [8080, 8080]])                # predefined, as used
        r = {x["name"]: x for x in m["rules"]}
        self.assertEqual([x["name"] for x in m["rules"]][:3], ["lan-to-internet", "dns-out", "web-inbound"])
        self.assertEqual((r["dns-out"]["services"], r["dns-out"]["applications"], r["dns-out"]["app_default"]),
                         ([ANY], ["dns"], True))
        self.assertEqual(r["dns-out"]["profiles"]["app"], "dns")
        self.assertEqual(r["web-inbound"]["profiles"], {"av": "default", "ips": "strict"})
        self.assertEqual((r["block-bad-countries"]["action"], r["block-bad-countries"]["log"]), ("deny", False))
        self.assertEqual((r["not-to-servers"]["action"], r["not-to-servers"]["dst_negate"]), ("reject", True))
        self.assertEqual(r["syslog-to-dc"]["schedule"], "business-hours")
        self.assertEqual(r["it-admins"]["users"], ["example\\it-admins"])
        self.assertFalse(r["disabled-test"]["enabled"])
        self.assertNotIn("disabled_why", r["disabled-test"])
        self.assertFalse(r["old-v6-rule"]["enabled"])
        self.assertIn("panw-known-ip-list", r["old-v6-rule"]["disabled_why"])
        self.assertEqual(r["voice-intrazone"]["dst_if"], ["trust"])
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual(set(n), {"lan-pat_1", "lan-pat_2", "servers-pool", "no-nat-vpn", "web-dnat", "mail-static"})
        self.assertEqual((n["lan-pat_1"]["kind"], n["lan-pat_1"]["trans_src"], n["lan-pat_1"]["out_if"]), ("snat", "interface", "ethernet1/1"))
        self.assertEqual((n["servers-pool"]["trans_src"], n["no-nat-vpn"]["kind"]), ("nat-pool", "identity"))
        self.assertEqual({k: n["web-dnat"][k] for k in ("kind", "in_if", "orig_dst", "proto", "orig_port", "trans_dst", "trans_port")},
                         {"kind": "dnat", "in_if": "untrust", "orig_dst": "web-pub", "proto": "tcp", "orig_port": "443",
                          "trans_dst": "web-srv", "trans_port": "8443"})
        self.assertEqual((n["mail-static"]["kind"], n["mail-static"]["orig_dst"], n["mail-static"]["trans_dst"]),
                         ("static", "mail-pub", "mail-srv"))
        routes = {x["dst"]: x for x in m["routes"]}
        self.assertEqual(set(routes), {"0.0.0.0/0", "10.50.0.0/24", "10.60.0.0/16", "172.16.99.0/24"})  # discard left out
        self.assertEqual((routes["10.50.0.0/24"]["interface"], routes["10.60.0.0/16"]["distance"]), ("to-branch", 200))
        v = m["vpns"][0]
        self.assertEqual((v["name"], v["interface"], v["peer"], v["ike"], v["p1"], v["p2"], v["dh"], v["local"], v["remote"], v["psk"]),
                         ("to-branch", "ethernet1/1", "198.51.100.20", 2, ["aes256-sha256"], ["aes256gcm"], ["14"],
                          ["10.1.0.0/24"], ["10.50.0.0/24"], True))
        led = {(x["kind"], x["name"]): x["status"] for x in m["ledger"]}
        self.assertNotIn(("address", "v6-host"), led)
        self.assertEqual((led[("addr_group", "tagged-hosts")], led[("nat", "lb-fqdn")]), ("manual", "unsupported"))
        self.assertIn(("route", "192.0.2.128/25 via - on -"), led)
        text = msgs(m["notes"])
        for x in ("virtual wire", "decryption x1", "logical routers", "App-ID", "application-default"):
            self.assertIn(x, text)

    def test_set_format_with_and_without_vsys_prefix(self):
        body = ("set address web ip-netmask 10.0.0.5\nset service t81 protocol tcp port 81\n"
                "set zone inside network layer3 ethernet1/1\n"
                "set rulebase security rules \"r one\" from inside\nset rulebase security rules \"r one\" to any\n"
                "set rulebase security rules \"r one\" source any\nset rulebase security rules \"r one\" destination web\n"
                "set rulebase security rules \"r one\" service [ t81 service-https ]\n"
                "set rulebase security rules \"r one\" application any\nset rulebase security rules \"r one\" action allow\n")
        head = "set deviceconfig system hostname fw1\nset network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24\n"
        plain = paloalto.read(head + body)
        vsys = paloalto.read(head + "\n".join("set vsys vsys1 " + l[4:] for l in body.splitlines()) +
                             "\nset vsys vsys2 address other ip-netmask 1.1.1.1\n")
        for m in (plain, vsys):
            self.assertEqual(m["format"], "set")
            self.assertEqual(m["hostname"], "fw1")
            self.assertEqual(model.validate(m), [])
            r = m["rules"][0]
            self.assertEqual((r["name"], r["src_if"], r["dst"], r["services"]), ("r one", ["inside"], ["web"], ["t81", "service-https"]))
        self.assertIn("Multi-vsys", msgs(vsys["notes"]))
        self.assertNotIn("other", [a["name"] for a in vsys["addresses"]])

    def test_brace_format(self):
        m = paloalto.read(fixture("panos-batfish-destination-nat-brace.txt"))
        self.assertEqual((m["format"], m["hostname"]), ("brace", "destination-nat"))
        self.assertEqual([i["name"] for i in m["interfaces"] if i["kind"] == "vlan"], ["ethernet1/1.1", "ethernet1/1.2", "ethernet1/2.1"])
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual((n["DEST_NAT_NAME2"]["kind"], n["DEST_NAT_NAME2"]["trans_dst"], n["DEST_NAT_NAME2"]["trans_port"],
                          n["DEST_NAT_NAME2"]["in_if"]), ("dnat", "SERVER_NEW_ADDR", "1234", "OUTSIDE"))
        self.assertEqual(m.get("unparsed", []), [])                 # '# ...' comment lines inside the tree are skipped

    def test_set_fixtures(self):
        m = paloalto.read(fixture("panos-batfish-rulebase-set.txt"))
        r = {x["name"]: x for x in m["rules"]}
        self.assertEqual([x["name"] for x in m["rules"]], ["disabled rule", "RULE1", "RULE2", "3rd_RULE"])   # file order
        self.assertEqual((r["RULE2"]["src"], r["RULE2"]["src_negate"], r["RULE2"]["dst"]), (["2.2.2.2"], True, ["1.1.1.2", "1.1.4.2"]))
        self.assertFalse(r["disabled rule"]["enabled"])
        self.assertNotIn("disabled_why", r["disabled rule"])        # it was off on the source already
        m = paloalto.read(fixture("panos-batfish-ipsec-set.txt"))
        v = {x["name"]: x for x in m["vpns"]}
        self.assertEqual((v["TUN-V1"]["ike"], v["TUN-V1"]["p1"], v["TUN-V1"]["dh"]), (1, ["3des-sha1"], ["2"]))
        self.assertFalse(v["TUN-CERT"]["psk"])
        self.assertEqual((v["TUN-DYNAMIC"]["peer"], v["TUN-FQDN"]["peer"]), ("dynamic", "vpn.example.com"))
        names = {i["name"] for i in m["interfaces"]}
        self.assertIn("tunnel.1", names)                            # shared by two tunnels: keeps its own name
        self.assertIn("TUN-SUBIF", names)
        self.assertIn("TUN-NO-GW", [x["name"] for x in m["ledger"]])
        m = paloalto.read(fixture("panos-ironskillet-10.1-set.txt"))
        self.assertEqual(m["hostname"], "panos-01")
        self.assertTrue(all(not r["enabled"] and "panw-" in r["disabled_why"] for r in m["rules"]))   # EDLs: F5
        self.assertTrue(any("delete" in u["text"] for u in m["unparsed"]))
        m = paloalto.read(fixture("panos-appgw-vmseries-sample.xml"))
        self.assertEqual([i["mode"] for i in m["interfaces"]], ["dhcp", "dhcp"])
        n = m["nat"][0]
        self.assertEqual((n["kind"], n["trans_src"], n["out_if"], n["in_if"]), ("dnat", "interface", "ethernet1/2", "untrust"))

    def test_refusals_and_odd_input(self):
        x = paloalto.read('<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]><config>&x;</config>')
        self.assertIn("DOCTYPE", msgs(x["notes"]))
        pano = paloalto.read("<config version='10.2.0'><devices><entry name='localhost.localdomain'><device-group/>"
                             "</entry></devices></config>")
        self.assertIn("Panorama", msgs(pano["notes"]))
        for junk in ("", "<config", b"\xff\xfe\x00garbage", "set", "}}}{{{", "set rulebase security rules [ ] ] [",
                     "<response status='success'><result><config><devices/></config></result></response>"):
            m = paloalto.read(junk)
            self.assertIsInstance(m["notes"], list)
            self.assertEqual(model.validate(m), [])


# =====================================================================================================================
class TestWrite(unittest.TestCase):
    def test_round_trip_synthetic(self):
        m = paloalto.read(fixture("panos-synthetic-11.1.xml"))
        out, text = write(m, vpn_keys={"to-branch": "Secret-Key-123"})
        closed_world(self, text)
        back = paloalto.read(text)
        self.assertEqual(model.validate(back), [])
        self.assertEqual(len(back["rules"]), len(m["rules"]))
        rb = {r["name"]: r for r in back["rules"]}
        self.assertEqual(rb["dns-out_2"]["applications"], ["dns"])           # App-ID kept PAN -> PAN
        self.assertTrue(rb["dns-out_2"]["app_default"])
        self.assertEqual(rb["it-admins_8"]["users"], ["example\\it-admins"])
        self.assertTrue(rb["not-to-servers_6"]["dst_negate"])
        self.assertFalse(rb["syslog-to-dc_7"]["enabled"])                    # schedule not recreated: F5
        self.assertIn("schedule business-hours", rb["syslog-to-dc_7"]["comment"])
        self.assertEqual(rb["block-bad-countries_5"]["src"], ["KP", "198.51.100.0_24"])
        self.assertEqual(sorted(n["kind"] for n in back["nat"]), ["dnat", "identity", "snat", "snat", "snat", "static"])
        self.assertEqual({r["dst"] for r in back["routes"]}, {r["dst"] for r in m["routes"]})
        self.assertEqual(back["vpns"][0]["p2"], ["aes256gcm"])
        self.assertIn('pre-shared-key key "Secret-Key-123"', text)
        self.assertEqual(out["vpn_keys"], ["to-branch"])
        self.assertNotIn("Secret-Key-123", msgs(out["notes"]) + str(out["ledger"]))

    def test_files_marks_and_readme(self):
        m = paloalto.read(fixture("panos-synthetic-11.1.xml"))
        out, text = write(m)
        names = [f["name"] for f in out["files"]]
        self.assertEqual(names[0], "PA-HQ-01-to-paloalto.txt")
        self.assertEqual(names[-1], "README-load-order.txt")
        parts = names[1:-1]
        self.assertEqual(parts, sorted(parts))
        self.assertEqual(parts[0], "01-interfaces.txt")
        self.assertTrue(all(f["kind"] == "script" for f in out["files"]))
        for f in out["files"][1:-1]:                                     # paste files: commands only (no comment syntax)
            self.assertTrue(all(l.startswith("set ") for l in f["content"].splitlines()), f["name"])
        cmds = [l for l in text.splitlines() if l.startswith("set ")]
        self.assertEqual(cmds, [l for f in out["files"][1:-1] for l in f["content"].splitlines()])
        readme = out["files"][-1]["content"]
        self.assertIn("set cli scripting-mode on", readme)
        self.assertLess(readme.index("01-interfaces.txt"), readme.index("09-security-rules.txt"))
        import migrate
        mk = migrate.marks(out["files"])
        self.assertTrue(mk and all(x["file"] == names[0] for x in mk))
        self.assertTrue(any(x["level"] == "error" and "schedule business-hours" in x["text"] for x in mk))
        lines = text.splitlines()                                         # a mark sits directly above its object
        k = next(j for j, l in enumerate(lines) if l.startswith("# Error: schedule business-hours"))
        self.assertTrue(lines[k + 1].startswith("set rulebase security rules syslog-to-dc_7"))

    def test_ledger_has_one_row_per_object(self):
        m = paloalto.read(fixture("panos-synthetic-11.1.xml"))
        out, _ = write(m)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(len(led), len(out["ledger"]))
        for lst, kind in model.LISTS.items():
            for o in m[lst]:
                self.assertIn((kind, model.key_of(kind, o)), led, (kind, o))
        st = lambda k, n: led[(k, n)]["status"]
        self.assertEqual((st("rule", "7"), st("rule", "10"), st("rule", "1")), ("disabled", "disabled", "partial"))
        self.assertEqual(led[("rule", "10")]["reason"], "disabled in the source")
        self.assertEqual(led[("rule", "1")]["target"], "lan-to-internet_1")
        self.assertEqual((st("interface", "ethernet1/4"), led[("interface", "ethernet1/4")]["reason"]),
                         ("converted", "member of ae1 (aggregate-group)"))
        self.assertEqual(st("vpn", "to-branch"), "partial")              # random key without a typed one
        self.assertEqual(st("service", "service-http"), "converted")    # the PAN-OS predefined service, not written again
        self.assertNotIn("set service service-http ", "\n".join(f["content"] for f in out["files"]))

    def model_with(self, **kw):
        m = model.empty("fortigate", hostname="FW1")
        m["interfaces"] = [model.iface("port1", ip="10.1.0.1/24", role="lan", access=["ping", "https", "telnet", "fgfm"]),
                           model.iface("wan1", ip="203.0.113.2/29", role="wan"),
                           model.iface("vl10", kind="vlan", vlan=10, parent="port1", ip="10.10.0.1/24")]
        m["addresses"] = [model.addr("net1", "subnet", "10.1.0.0/24"), model.addr("srv", "host", "10.1.0.10"),
                          model.addr("pub", "host", "203.0.113.10"), model.addr("geo1", "geo", "SA"),
                          model.addr("w", "fqdn", "*.example.com"), model.addr("pool", "range", "203.0.113.4-203.0.113.5")]
        m["services"] = [model.svc("t80", "tcp", dst=[[80, 80]]), model.svc("dns", "tcp-udp", dst=[[53, 53]]),
                         model.svc("ping", "icmp", icmp_type=8), model.svc("gre", "ip", ipproto=47),
                         model.svc("odd", "ip", ipproto=99), model.svc("tr", "icmp", icmp_type=11)]
        m["svc_groups"] = [{"name": "mix", "members": ["t80", "ping"], "comment": ""},
                           {"name": "icmps", "members": ["ping", "tr"], "comment": ""}]
        m["addr_groups"] = [{"name": "g", "members": ["srv", "geo1"], "comment": ""}]
        for k, v in kw.items():
            m[k] = v
        return m

    def test_services_icmp_split_and_tcp_udp(self):
        R = lambda i, **kw: model.rule(i, name=f"r{i}", src_if=["port1"], dst_if=["wan1"], action="accept", **kw)
        m = self.model_with(rules=[R(1, services=["t80", "ping"]), R(2, services=["icmps"]), R(3, services=["mix"]),
                                   R(4, services=["dns", "gre"]), R(5, services=["odd"])])
        out, text = write(m)
        closed_world(self, text)
        self.assertIn("set service-group dns members [ dns-tcp dns-udp ]", text)
        self.assertIn("set service dns-tcp protocol tcp port 53", text)
        self.assertIn("set rulebase security rules r1_1 service t80", text)
        self.assertIn("set rulebase security rules r1_1-app application ping", text)   # split: ICMP as App-ID
        self.assertIn("set rulebase security rules r2_2 application [ ping icmp ]", text)
        self.assertIn("set rulebase security rules r3_3 service mix", text)
        self.assertIn("set service-group mix members t80", text)
        self.assertIn("set rulebase security rules r4_4-app application gre", text)
        self.assertIn("set rulebase security rules r5_5 disabled yes", text)            # protocol 99: no App-ID mapping
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("service", "odd")]["status"], led[("rule", "5")]["status"]), ("unsupported", "disabled"))
        self.assertIn("split in two", led[("rule", "1")]["reason"])
        self.assertIn("more ICMP types", led[("service", "tr")]["reason"])

    def test_objects_names_and_keep_names(self):
        long = "A" * 70 + "9"
        m = self.model_with(rules=[model.rule(1, name="web.rule#1", src_if=["port1"], dst_if=["wan1"], src=["g", long],
                                              dst=["geo1"], action="accept")])
        m["addresses"].append(model.addr(long, "host", "10.1.0.11"))
        out, text = write(m)
        closed_world(self, text)
        self.assertIn("set address-group g static srv", text)            # a region cannot sit in an address group
        self.assertIn("set rulebase security rules web_rule_1_1 source [ g SA ", text)   # ...so the rule names it
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("addr_group", "g")]["status"], "changed")
        self.assertNotIn("set rulebase security rules web_rule_1_1 disabled yes", text)
        self.assertEqual(led[("address", "w")]["status"], "unsupported") # PAN-OS FQDN objects take no wildcard
        self.assertIn("destination SA", text)                              # geo -> region code in the rule
        new = out["renames"]["address"][long]
        self.assertEqual(len(new), 63)
        self.assertTrue(new.endswith("A999"[-4:]) or new.endswith("9"))
        self.assertIn("set rulebase security rules web_rule_1_1 ", text)  # '.' and '#' are not rule characters
        text2 = write(m, keep_names=True)[1]
        self.assertIn("set rulebase security rules web_rule_1 ", text2)

    def test_interfaces_ports_and_options(self):
        m = self.model_with()
        ifmap = {"port1": {"port": "ethernet1/1", "zone": "inside"}, "wan1": {"port": "ethernet1/2", "zone": "outside"},
                 "vl10": {"port": "ethernet1/1.10", "zone": "inside"}}
        out, text = write(m, ifmap, iface_disabled=True)
        self.assertIn("set network interface ethernet ethernet1/1 layer3 ip 10.1.0.1/24", text)
        self.assertIn("set network interface ethernet ethernet1/1 layer3 units ethernet1/1.10 tag 10", text)
        self.assertIn("set network interface ethernet ethernet1/1 link-state down", text)
        self.assertIn("set network profiles interface-management-profile ark-ping-https ping yes", text)
        self.assertNotIn("telnet yes", text)                              # cleartext management is not switched on
        self.assertIn("set zone inside network layer3 [ ethernet1/1 ethernet1/1.10 ]", text)
        self.assertIn("set network virtual-router default interface [ ethernet1/1 ethernet1/1.10 ethernet1/2 ]", text)
        bad = write(m, {"port1": {"port": "Port1", "zone": "x"}})[0]
        led = {(x["kind"], x["name"]): x for x in bad["ledger"]}
        self.assertEqual(led[("interface", "port1")]["status"], "manual")
        self.assertEqual(led[("interface", "wan1")]["status"], "skipped")
        self.assertEqual(paloalto.OPTIONS, {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"})
        out, text = write(m, ifmap, skip_sections=["objects", "interfaces"])
        self.assertNotIn("set address ", text)
        self.assertNotIn("set zone ", text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("address", "net1")]["status"], led[("interface", "port1")]["status"]), ("skipped", "skipped"))

    def test_nat_kinds(self):
        nat = [model.nat("pat", "snat", in_if="port1", out_if="wan1", orig_src="net1", trans_src="interface"),
               model.nat("poolnat", "snat", in_if="port1", out_if="wan1", orig_src="net1", trans_src="pool"),
               model.nat("fwd", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp", orig_port="8080", trans_port="80"),
               model.nat("fwd2", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp-udp", orig_port="53"),
               model.nat("one", "static", in_if="wan1", orig_dst="pub", trans_dst="srv"),
               model.nat("exempt", "identity", in_if="port1", out_if="wan1", orig_src="net1", orig_dst="srv", enabled=False),
               model.nat("lost", "dnat", in_if="dmz9", orig_dst="pub", trans_dst="srv")]
        rules = [model.rule(1, name="out", src_if=["port1"], dst_if=["wan1"], src=["net1"], services=["t80"], action="accept", nat=True)]
        out, text = write(self.model_with(nat=nat, rules=rules))
        closed_world(self, text)
        for x in ("set rulebase nat rules pat source-translation dynamic-ip-and-port interface-address interface ethernet1/12",
                  "set rulebase nat rules poolnat source-translation dynamic-ip-and-port translated-address pool",
                  "set rulebase nat rules fwd destination-translation translated-port 80",
                  "set rulebase nat rules fwd service tcp-8080",
                  "set rulebase nat rules fwd2-tcp-53 service tcp-53", "set rulebase nat rules fwd2-udp-53 service udp-53",
                  "set rulebase nat rules one source-translation static-ip bi-directional yes",
                  "set rulebase nat rules exempt disabled yes",
                  "set rulebase nat rules out_1-nat source-translation dynamic-ip-and-port interface-address interface ethernet1/12"):
            self.assertIn(x, text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual(led[("nat", "lost")]["status"], "manual")
        self.assertEqual(led[("nat", "exempt")]["status"], "disabled")
        self.assertIn("out_1-nat", led[("rule", "1")]["reason"])

    def test_vpn_keys_routes_and_refusals(self):
        vpns = [{"name": "t1", "interface": "wan1", "peer": "198.51.100.1", "ike": 2, "p1": ["aes256-sha256"],
                 "p2": ["aes256-sha256"], "dh": ["14"], "local": ["10.1.0.0/24"], "remote": ["10.9.0.0/24"], "psk": True, "comment": ""},
                {"name": "t2", "interface": "wan1", "peer": "198.51.100.2", "ike": 2, "p1": ["chacha20poly1305-sha256"],
                 "p2": ["aes128-sha1"], "dh": ["14"], "local": [], "remote": [], "psk": True, "comment": ""},
                {"name": "t3", "interface": "wan1", "peer": "198.51.100.3", "ike": 1, "p1": ["aes128-sha1"],
                 "p2": ["aes128-sha1"], "dh": ["2"], "local": [], "remote": [], "psk": True, "comment": ""}]
        routes = [model.route("10.60.0.0/16", "10.1.0.254", "port1", 5), model.route("10.70.0.0/16", "10.1.0.254", "", 10, False),
                  model.route("10.80.0.0/16", "", "nowhere")]
        out, text = write(self.model_with(vpns=vpns, routes=routes), vpn_keys={"t1": "Typed-Key-1", "t3": 'bad"key'})
        closed_world(self, text)
        self.assertIn('set network ike gateway t1 authentication pre-shared-key key "Typed-Key-1"', text)
        self.assertNotIn('bad"key', text)
        self.assertEqual(out["vpn_keys"], ["t1"])
        self.assertIn("set network tunnel ipsec t1 auto-key proxy-id pid1 remote 10.9.0.0/24", text)
        self.assertIn("static-route r4-10.9.0.0-24 interface tunnel.1", text)   # a route into the tunnel is added
        self.assertIn("set zone VPN network layer3 [ tunnel.1 tunnel.2 ]", text)
        self.assertIn("admin-dist 10", text)                                       # distance 5 -> PAN-OS minimum 10
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("vpn", "t1")]["status"], led[("vpn", "t2")]["status"], led[("vpn", "t3")]["status"]),
                         ("converted", "unsupported", "partial"))
        rt = {k[1]: v["status"] for k, v in led.items() if k[0] == "route"}
        self.assertEqual(sorted(rt.values()), ["changed", "manual", "manual"])

    def test_panos_only_match_criteria(self):
        """Review: URL category, HIP, intra/interzone and predefined panw-* lists are match criteria. Other vendors get
        the rule disabled with the reason; PAN-OS to PAN-OS writes them back and keeps the rule on."""
        R = lambda n, *kv: "".join(f"set rulebase security rules {n} {x}\n" for x in
                                   ("source any", "destination any", "application any", "service any") + kv)
        text = ("set network interface ethernet ethernet1/1 layer3 ip 10.0.1.1/24\n"
                "set network interface ethernet ethernet1/2 layer3 ip 10.0.2.1/24\n"
                "set zone a network layer3 ethernet1/1\nset zone b network layer3 ethernet1/2\n" +
                R("intra-any", "from any", "to any", "rule-type intrazone", "action allow") +
                R("cat", "from a", "to b", "category social-networking", "action allow") +
                R("hip", "from a", "to b", "destination-hip x", "action drop") +
                R("inter", "from [ a b ]", "to [ a b ]", "rule-type interzone", "action allow") +
                R("edl", "from a", "to b", "source panw-highrisk-ip-list", "action deny") +
                R("intra-one", "from a", "to a", "rule-type intrazone", "action allow") +
                R("inter-ab", "from a", "to b", "rule-type interzone", "action allow") +
                R("off-cat", "from a", "to b", "category games", "action allow", "disabled yes"))
        m = paloalto.read(text)
        r = {x["name"]: x for x in m["rules"]}
        want = {"intra-any": {"rule-type": "intrazone"}, "cat": {"category": ["social-networking"]},
                "hip": {"destination-hip": ["x"]}, "inter": {"rule-type": "interzone"},
                "edl": {"source": ["panw-highrisk-ip-list"]}}
        for n, pm in want.items():
            self.assertEqual(r[n]["panos_match"], pm, n)
            self.assertFalse(r[n]["enabled"], n)                         # other vendors: off, with the reason
            self.assertEqual(r[n]["disabled_why"], r[n]["panos_why"], n)
        for n in ("intra-one", "inter-ab"):                              # expressible exactly: nothing to flag
            self.assertTrue(r[n]["enabled"], n)
            self.assertNotIn("panos_match", r[n])
        self.assertEqual(r["intra-one"]["dst_if"], ["a"])
        self.assertNotIn("disabled_why", r["off-cat"])                  # off on the source already
        self.assertEqual(r["off-cat"]["panos_match"], {"category": ["games"]})
        out, txt = write(m)
        closed_world(self, txt)
        for x in ("intra-any_1 rule-type intrazone", "cat_2 category social-networking", "hip_3 destination-hip x",
                  "inter_4 rule-type interzone", "edl_5 source panw-highrisk-ip-list", "off-cat_8 category games"):
            self.assertIn(f"set rulebase security rules {x}\n", txt)
        dis = [l.split()[4] for l in txt.splitlines() if l.endswith(" disabled yes")]
        self.assertEqual(dis, ["off-cat_8"])                             # PAN-OS to PAN-OS: on as on the source
        back = {x["name"]: x for x in paloalto.read(txt)["rules"]}
        for n, pm in want.items():
            self.assertEqual(back[f"{n}_{list(r).index(n) + 1}"]["panos_match"], pm, n)
        m["vendor"] = "fortigate"                                        # a writer that cannot use them: rules off
        txt = write(m)[1]
        for n in ("intra-any_1", "cat_2", "hip_3", "inter_4", "edl_5"):
            self.assertIn(f"set rulebase security rules {n} disabled yes", txt)
        self.assertNotIn("category social-networking", txt)
        self.assertNotIn("intra-one_6 disabled yes", txt)

    def test_nat_panos_zones_and_any_port(self):
        """Review: PAN-OS to PAN-OS DNAT keeps its own 'to' zone; translated port with service any is written."""
        m = paloalto.read(fixture("panos-batfish-destination-nat-brace.txt"))
        out, text = write(m, {i["name"]: {"port": i["name"], "zone": i["zone"]} for i in m["interfaces"]})
        closed_world(self, text)
        self.assertIn("set rulebase nat rules DEST_NAT_NAME1 to INSIDE\n", text)
        self.assertIn("set rulebase nat rules DEST_NAT_NAME1 from OUTSIDE\n", text)
        self.assertIn("set rulebase nat rules DEST_NAT_NAME2 destination-translation translated-port 1234\n", text)
        self.assertIn("set rulebase nat rules DEST_NAT_NAME2 service any\n", text)
        led = {(x["kind"], x["name"]): x["status"] for x in out["ledger"]}
        self.assertEqual((led[("nat", "DEST_NAT_NAME1")], led[("nat", "DEST_NAT_NAME2")]), ("converted", "converted"))
        nat = [model.nat("allports", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", trans_port="8080"),
               model.nat("range", "dnat", in_if="wan1", orig_dst="pub", trans_dst="srv", proto="tcp", orig_port="80-90",
                         trans_port="8080")]
        out, text = write(self.model_with(nat=nat))
        self.assertIn("set rulebase nat rules allports destination-translation translated-port 8080\n", text)
        self.assertIn("may need the original or the translated port", msgs(out["notes"]))
        self.assertNotIn("match the original port", msgs(out["notes"]))
        led = {(x["kind"], x["name"]): x["status"] for x in out["ledger"]}
        self.assertEqual((led[("nat", "allports")], led[("nat", "range")]), ("partial", "manual"))

    def test_icmp_any_and_geo_groups(self):
        """Review: ICMP with no type needs App-ID ping and icmp; groups of countries become region codes in the rule."""
        m = self.model_with()
        m["services"] += [model.svc("allicmp", "icmp"), model.svc("reply", "icmp", icmp_type=0)]
        m["addresses"].append(model.addr("geo2", "geo", "IR"))
        m["addr_groups"] += [{"name": "countries", "members": ["geo1", "geo2"], "comment": ""},
                             {"name": "nested", "members": ["countries", "srv"], "comment": ""}]
        R = lambda i, **kw: model.rule(i, name=f"r{i}", src_if=["wan1"], dst_if=["port1"], **kw)
        m["rules"] = [R(1, services=["allicmp"], action="accept"), R(2, services=["reply"], action="accept"),
                      R(3, src=["countries"]), R(4, src=["nested"])]
        out, text = write(m)
        closed_world(self, text)
        self.assertIn("set rulebase security rules r1_1 application [ ping icmp ]\n", text)
        self.assertIn("set rulebase security rules r2_2 application ping\n", text)
        self.assertIn("set rulebase security rules r3_3 source [ SA IR ]\n", text)
        self.assertIn("set address-group nested static srv\n", text)
        self.assertIn("set rulebase security rules r4_4 source [ nested SA IR ]\n", text)
        self.assertEqual(re.findall(r"rules (\S+) disabled yes", text), ["r2_2"])   # App-ID ping also matches echo request
        self.assertNotIn("set address-group countries", text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("addr_group", "countries")]["status"], led[("addr_group", "countries")]["target"]),
                         ("changed", "SA, IR"))
        self.assertEqual(led[("service", "allicmp")]["target"], "ping, icmp")
        import fortigate_ir
        fm = fortigate_ir.read(slurp(os.path.join(HERE, "fixtures", "fortigate", "fgt74-vigil-demo.conf")))
        text = write(fm)[1]
        self.assertNotIn("block-high-risk-countries_6 disabled yes", text)
        self.assertNotIn("not written: none of its members", text)

    def test_typed_icmp_app_id_never_widens(self):
        """Sweep: App-ID ping is echo request AND reply, ipv6-icmp every ICMPv6 type, so a typed ICMP service matched by
        App-ID allowed more than the source (fgt72-small eng-ping, sfos-ipv6 LAN6_to_web, asa icmp6 echo). An allow
        rule's App-ID half is written disabled (narrower) with a reason; untyped ICMP and deny rules stay on."""
        m = self.model_with()
        m["services"] += [model.svc("echo6", "icmp6", icmp_type=128), model.svc("allicmp", "icmp")]
        m["svc_groups"].append({"name": "both", "members": ["ping", "allicmp"], "comment": ""})
        R = lambda i, action="accept", **kw: model.rule(i, name=f"r{i}", src_if=["port1"], dst_if=["wan1"], action=action,
                                                        **kw)
        m["rules"] = [R(1, services=["ping"]), R(2, services=["t80", "ping"]), R(3, services=["echo6"]),
                      R(4, services=["both"]), R(5, services=["ping"], action="deny"), R(6, services=["gre"])]
        out, text = write(m)
        closed_world(self, text)
        self.assertEqual(re.findall(r"rules (\S+) disabled yes", text), ["r1_1", "r2_2-app", "r3_3"])
        self.assertIn('rules r2_2-app description "Ark: written disabled: application ping matches more ICMP', text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        st = lambda i: led[("rule", str(i))]["status"]
        self.assertEqual([st(i) for i in range(1, 7)], ["disabled", "partial", "disabled", "changed", "partial", "changed"])
        self.assertIn("rule r2_2-app written disabled", led[("rule", "2")]["reason"])
        self.assertIn("denies more", led[("rule", "5")]["reason"])
        self.assertIn("more ICMP types", led[("service", "echo6")]["reason"])
        import migrate, batch
        for f in ("fortigate/fgt72-small.conf", "fortigate/extra/lab-enterprise-hq-full.conf",
                  "sophos/sfos-ipv6-synthetic.xml"):
            with self.subTest(f=f):
                data = slurp(os.path.join(HERE, "fixtures", *f.split("/")), True)
                v = migrate.detect(data)
                sm = migrate.read(v, data if v in migrate.BYTES_IN else batch.decode(data), os.path.basename(f))
                ifmap = batch.ifmap_for(sm, "paloalto", {})
                zof = migrate._zones_of(sm)
                for k, row in ifmap.items():          # tools/eq_sweep.py --one: nothing collapsed by the map
                    if row.get("port"):
                        row["zone"] = re.sub(r"[^A-Za-z0-9_-]", "_", zof.get(k) or k)[:15]
                r = migrate.run(sm, "paloalto", ifmap, {})
                q = migrate.equivalence(sm, "paloalto", r["files"], ifmap, 2000)
                self.assertFalse([d for d in q["differences"] if d["flow"]["proto"] in ("icmp", "icmp6")
                                  and d["before"]["action"] != "accept" and d["after"]["action"] == "accept"])

    def test_dh_groups_random_key_mark_and_empty_port(self):
        """Review: DH 15/16/21 need PAN-OS 10.2 and IKEv2; the random key line carries its own Error mark; a port with
        no address gets a leaf (mtu), not a bare 'layer3' line."""
        v = lambda n, ike, dh: {"name": n, "interface": "wan1", "peer": "198.51.100.1", "ike": ike, "p1": ["aes256-sha256"],
                                "p2": ["aes256-sha256"], "dh": [dh], "local": [], "remote": [], "psk": True, "comment": ""}
        m = self.model_with(vpns=[v("t21", 2, "21"), v("t15v1", 1, "15")])
        m["interfaces"].append(model.iface("port9"))
        m["zones"] = [{"name": "spare", "interfaces": ["port9"]}]
        out, text = write(m)
        closed_world(self, text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("vpn", "t21")]["status"], led[("vpn", "t15v1")]["status"]), ("partial", "manual"))
        self.assertIn("needs PAN-OS 10.2 or later", led[("vpn", "t21")]["reason"])
        self.assertIn("dh-group group21", text)
        self.assertIn("IKEv2 only", msgs(out["notes"]))
        lines = text.splitlines()
        k = next(j for j, l in enumerate(lines) if l.startswith("set network ike gateway t21 authentication pre-shared-key key"))
        self.assertTrue(lines[k - 1].startswith("# Error: RANDOM pre-shared key"))
        self.assertIn("replace the RANDOM pre-shared keys of: t21", out["files"][-1]["content"])
        self.assertIn("set network interface ethernet ethernet1/13 layer3 mtu 1500\n", text)
        self.assertFalse([l for l in lines if l.endswith(" layer3")])

    def test_empty_and_broken_models(self):
        out = paloalto.write(model.empty("sophos"), {"ifmap": {}})
        self.assertIn("Nothing could be written", msgs(out["notes"]))
        out = paloalto.write({"vendor": "x"}, {})                         # contract: a note, never an exception
        self.assertEqual(out["notes"][0]["level"], "error")


# =====================================================================================================================
class TestCross(unittest.TestCase):
    def run_model(self, m, label):
        out, text = write(m)
        closed_world(self, text)
        back = paloalto.read(text)
        self.assertEqual(model.validate(back), [], label)
        self.assertFalse([n for n in back["notes"] if "not defined in the export" in n["msg"]], label)
        led = {(x["kind"], x["name"]) for x in out["ledger"]}
        for lst, kind in model.LISTS.items():
            for o in m[lst]:
                self.assertIn((kind, model.key_of(kind, o)), led, (label, kind))
        for n in (m.get("bgp") or {}).get("neighbors") or []:              # dynamic routing: a row per peer / area
            self.assertIn(("bgp", f"neighbor {n['ip']}"), led, label)
        for a in (m.get("ospf") or {}).get("areas") or []:
            self.assertIn(("ospf", f"area {a['id']}"), led, label)
        return out, back

    def test_unmapped_tunnels_keep_their_zones(self):
        """An IPsec tunnel Ark creates goes to its source zone (else its own), never one shared VPN zone: a rule
        OVERLAY -> OVERLAY must not also allow traffic of tunnel VPN-DC (found by the equivalence check)."""
        import migrate, batch
        m = migrate.read("fortigate", slurp(os.path.join(HERE, "fixtures", "fortigate", "fgt72-hq-vdom.conf")), "x",
                         {"vdom": "OFFICE"})
        ifmap = batch.ifmap_for(m, "paloalto", {})
        r = migrate.run(m, "paloalto", ifmap, {})
        text = r["files"][0]["content"]
        self.assertRegex(text, r"set zone OVERLAY network layer3 \[ tunnel\.1 tunnel\.2 \]")
        self.assertRegex(text, r"set zone VPN-DC network layer3 tunnel\.3")
        q = migrate.equivalence(m, "paloalto", r["files"], ifmap, 2000)
        self.assertFalse([d for d in q["differences"] if d["after"]["rule"].startswith("Filiali-tra-loro")])

    def test_paloalto_round_trip_every_fixture(self):
        for f in fixture_files("paloalto"):
            if f.endswith(("README.md",)):
                continue
            with self.subTest(f=os.path.basename(f)):
                self.run_model(paloalto.read(slurp(f), f), f)

    def test_fortigate_fixtures(self):
        import fortigate_ir
        for f in fixture_files("fortigate"):
            with self.subTest(f=os.path.basename(f)):
                m = fortigate_ir.read(slurp(f), f)
                out, back = self.run_model(m, f)
                self.assertEqual(len(m["rules"]), len({r["comment"].split(" rule ")[1].split(":")[0].split(" ")[0]
                                                       for r in back["rules"] if " rule " in r["comment"]}), f)

    def test_sophos_fixtures(self):
        import sophos
        for f in fixture_files("sophos"):
            with self.subTest(f=os.path.basename(f)):
                self.run_model(sophos.read(slurp(f, True), f), f)

    def test_asa_fixtures(self):
        try:
            import asa
        except Exception:                                                  # asa.py is being extended elsewhere
            self.skipTest("asa.py does not import right now")
        for f in fixture_files("asa"):
            with self.subTest(f=os.path.basename(f)):
                m = asa.read(slurp(f), f)
                self.run_model(m, f)


V6 = os.path.join(FIX, "extra", "ark-synthetic-ipv6-bgp-ospf-set.txt")


class TestIPv6AndRouting(unittest.TestCase):
    """IPv6, BGP and OSPF (features-api.md, 'IPv6, dynamic routing and trust features'); syntax: docs/research/paloalto.md."""
    def test_read_fixture(self):
        m = paloalto.read(slurp(V6), V6)
        self.assertEqual(model.validate(m), [])
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["ethernet1/1"]["ip6"], i["ethernet1/3.30"]["ip6"], i["loopback.1"]["ip6"], i["ethernet1/3"]["ip6"]),
                         ("2001:db8:ffff::2/64", "2001:db8:30::1/64", "2001:db8:ff::1/128", ""))
        self.assertEqual(i["ethernet1/4"]["ip6"], "")                           # address set, IPv6 not switched on
        a = {x["name"]: (x["type"], x["value"]) for x in m["addresses"]}
        self.assertEqual((a["v6-lan"], a["v6-web"], a["v6-pool"], a["2001:db8:30::20"]),
                         (("subnet", "2001:db8:1::/64"), ("host", "2001:db8:30::10"),
                          ("range", "2001:db8:30::100-2001:db8:30::1ff"), ("host", "2001:db8:30::20")))
        self.assertEqual(m["addr_groups"][0]["members"], ["v4-lan", "v6-lan"])  # mixed families: fine on PAN-OS
        self.assertTrue(all(r["enabled"] for r in m["rules"]))
        self.assertEqual([(r["dst"], r["gateway"], r["interface"], r["distance"]) for r in m["routes"]],
                         [("0.0.0.0/0", "203.0.113.1", "ethernet1/1", 10), ("::/0", "2001:db8:ffff::1", "ethernet1/1", 10),
                          ("2001:db8:100::/48", "fe80::1", "ethernet1/3", 20)])
        led = {(x["kind"], x["name"]): x["status"] for x in m["ledger"]}
        self.assertEqual((led[("route", "2001:db8:dead::/48 via - on -")], led[("nat", "npt-lan")]), ("manual", "manual"))
        self.assertEqual((led[("bgp", "policy export no-private")], led[("bgp", "redistribution static-lab")]), ("manual", "manual"))
        self.assertEqual(m["bgp"], {"asn": 65001, "router_id": "10.255.0.1", "networks": ["10.1.0.0/24", "2001:db8:1::/64"],
                                    "redistribute": ["connected"], "neighbors": [
            {"ip": "203.0.113.1", "remote_as": 64500, "description": "isp-a", "update_source": "ethernet1/1", "shutdown": False, "ebgp_multihop": None},
            {"ip": "2001:db8:ffff::1", "remote_as": 64500, "description": "isp-a-v6", "update_source": "ethernet1/1", "shutdown": False, "ebgp_multihop": None},
            {"ip": "198.51.100.9", "remote_as": 64510, "description": "partner", "update_source": "loopback.1", "shutdown": True, "ebgp_multihop": 2},
            {"ip": "10.2.0.2", "remote_as": 65001, "description": "dc-rr", "update_source": "ethernet1/3", "shutdown": False, "ebgp_multihop": None}]})
        self.assertEqual(m["ospf"], {"router_id": "10.255.0.1", "passive": ["ethernet1/2"], "redistribute": ["connected"], "areas": [
            {"id": "0.0.0.0", "networks": ["10.1.0.0/24", "10.2.0.0/24"], "interfaces": ["ethernet1/2", "ethernet1/3"]},
            {"id": "0.0.0.10", "networks": ["10.30.0.0/24"], "interfaces": ["ethernet1/3.30"], "type": "stub"}]})
        text = msgs(m["notes"])
        for x in ("ospfv3", "no-private", "static-lab", "2001:db8:1::2/64", "ethernet1/4 (2001:db8:44::1/64)", "NPTv6",
                  "per-interface settings"):
            self.assertIn(x, text)
        for x in ("not converted (Ark converts IPv4 only)", "Dynamic routing is not converted"):
            self.assertNotIn(x, text)                                           # the old IPv4-only drops are gone
        self.assertIsNone(paloalto.read(fixture("panos-synthetic-11.1.xml"))["bgp"])   # 'enable no': nothing to carry

    def test_round_trip_fixture(self):
        m = paloalto.read(slurp(V6), V6)
        out, text = write(m)
        closed_world(self, text)
        for x in ("set network interface ethernet ethernet1/1 layer3 ipv6 enabled yes",
                  "set network interface ethernet ethernet1/1 layer3 ipv6 address 2001:db8:ffff::2/64 enable-on-interface yes",
                  "set network interface loopback units loopback.1 ipv6 address 2001:db8:ff::1/128 enable-on-interface yes",
                  "set address v6-web ip-netmask 2001:db8:30::10/128",
                  "set address v6-pool ip-range 2001:db8:30::100-2001:db8:30::1ff",
                  "set address-group dual-lan static [ v4-lan v6-lan ]",
                  "routing-table ipv6 static-route r2-v6-0 nexthop ipv6-address 2001:db8:ffff::1",
                  "set network virtual-router default protocol bgp install-route yes",
                  "protocol bgp redist-rules 2001:db8:1::/64 address-family-identifier ipv6",
                  "protocol bgp redist-rules ark-connect enable yes",
                  "protocol bgp peer-group ark-ebgp peer isp-a-v6 enable-mp-bgp yes",
                  "protocol bgp peer-group ark-ebgp peer isp-a-v6 local-address ip 2001:db8:ffff::2/64",   # dual-stack port
                  "protocol bgp peer-group ark-ebgp peer partner connection-options multihop 2",
                  "protocol bgp peer-group ark-ebgp peer partner enable no",
                  "protocol bgp peer-group ark-ibgp type ibgp",
                  "protocol ospf area 0.0.0.10 type stub",
                  "protocol ospf area 0.0.0.0 interface ethernet1/2 passive yes",
                  "protocol ospf export-rules ark-connect new-path-type ext-2"):
            self.assertIn(x, text)
        self.assertNotIn("reject-default-route", text)                         # PAN-OS to PAN-OS: its own default kept
        back = paloalto.read(text)
        self.assertEqual(model.validate(back), [])
        self.assertEqual((back["bgp"], back["ospf"]), (m["bgp"], m["ospf"]))
        self.assertEqual({i["name"]: i["ip6"] for i in back["interfaces"]}, {i["name"]: i["ip6"] for i in m["interfaces"]})
        self.assertEqual(back["routes"][1:], [dict(r, comment=back["routes"][k + 1]["comment"]) for k, r in enumerate(m["routes"][1:])])
        self.assertEqual({a["value"] for a in back["addresses"]}, {a["value"] for a in m["addresses"]})
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        self.assertEqual((led[("bgp", "AS 65001")]["status"], led[("bgp", "neighbor 198.51.100.9")]["status"],
                          led[("bgp", "neighbor 10.2.0.2")]["status"], led[("ospf", "OSPF")]["status"],
                          led[("ospf", "area 0.0.0.10")]["status"]), ("partial", "disabled", "converted", "converted", "converted"))
        self.assertEqual((out["stats"]["bgp_peers"], out["stats"]["ospf_areas"]), (4, 2))

    def test_dynamic_routing_from_another_vendor(self):
        m = model.empty("fortigate", hostname="FW2")
        m["interfaces"] = [model.iface("port1", ip="10.0.0.1/24", ip6="2001:db8:a::1/64"), model.iface("port2", ip="10.5.0.1/24"),
                           model.iface("lo0", kind="loopback", ip="192.0.2.1/32")]
        nb = lambda ip, ras, **kw: dict({"ip": ip, "remote_as": ras, "description": "", "update_source": "", "shutdown": False,
                                         "ebgp_multihop": None}, **kw)
        m["bgp"] = {"asn": 65010, "router_id": "", "networks": ["10.0.0.0/24", "2001:db8:a::/64", "nonsense"],
                    "redistribute": ["connected", "static", "isis"],
                    "neighbors": [nb("10.0.0.2", 65020), nb("2001:db8:a::2", "65020", description="ISP A (v6)"),
                                  nb("198.51.100.7", 65010, update_source="lo0", ebgp_multihop=True, shutdown=True),
                                  nb("10.9.9.9", 65030), nb("peer.example", 1), nb("10.0.0.3", "65020.1")]}
        m["ospf"] = {"router_id": None, "passive": ["port2"], "redistribute": ["bgp"],
                     "areas": [{"id": 0, "networks": ["10.0.0.0/24"], "interfaces": []},
                               {"id": "1", "networks": [], "interfaces": ["port9"]},
                               {"id": "51", "networks": ["10.5.0.0/24"], "interfaces": [], "type": "nssa"},
                               {"id": "x", "networks": [], "interfaces": ["port1"]}]}
        ifm = {"port1": {"port": "ethernet1/1", "zone": "lan"}, "port2": {"port": "ethernet1/2", "zone": "dmz"},
               "lo0": {"port": "loopback.1", "zone": "lan"}}
        out, text = write(m, ifm)
        closed_world(self, text)
        B, O = "set network virtual-router default protocol bgp", "set network virtual-router default protocol ospf"
        for x in (f"{B} router-id 192.0.2.1", f"{B} local-as 65010", f"{B} reject-default-route no",
                  f"{B} redist-rules 10.0.0.0/24 set-origin igp", f"{B} redist-rules 2001:db8:a::/64 address-family-identifier ipv6",
                  "protocol redist-profile ark-connect filter type connect", "protocol redist-profile ark-static priority 2",
                  "protocol redist-profile ark-bgp priority 3", f"{B} redist-rules ark-static enable yes",
                  f"{B} peer-group ark-ebgp peer peer-10.0.0.2 local-address interface ethernet1/1",
                  f'{B} peer-group ark-ebgp peer "ISP A _v6_" address-family-identifier ipv6',
                  f"{B} peer-group ark-ibgp peer peer-198.51.100.7 local-address interface loopback.1",
                  f"{B} peer-group ark-ibgp peer peer-198.51.100.7 connection-options multihop 255",
                  f"{O} router-id 192.0.2.1", f"{O} export-rules ark-bgp new-path-type ext-2",
                  f"{O} area 0.0.0.0 interface ethernet1/1 enable yes", f"{O} area 0.0.0.51 type nssa",
                  f"{O} area 0.0.0.51 interface ethernet1/2 passive yes"):
            self.assertIn(x, text)
        self.assertNotIn("10.9.9.9", "\n".join(l for l in text.splitlines() if not l.startswith("#")))   # only in its # Error: mark
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        st = lambda k, n: led[(k, n)]["status"]
        self.assertEqual([st("bgp", f"neighbor {x}") for x in ("10.0.0.2", "2001:db8:a::2", "198.51.100.7", "10.9.9.9",
                                                                 "peer.example", "10.0.0.3")],
                         ["changed", "changed", "disabled", "manual", "manual", "manual"])
        self.assertEqual((st("bgp", "AS 65010"), st("ospf", "OSPF")), ("partial", "changed"))
        self.assertIn("nonsense", led[("bgp", "AS 65010")]["reason"] + msgs(out["notes"]))
        self.assertIn("isis", msgs(out["notes"]))
        self.assertEqual([st("ospf", f"area {x}") for x in (0, 1, 51, "x")], ["converted", "manual", "converted", "manual"])
        back = paloalto.read(text)
        self.assertEqual([(n["ip"], n["update_source"], n["shutdown"]) for n in back["bgp"]["neighbors"]],
                         [("10.0.0.2", "ethernet1/1", False), ("2001:db8:a::2", "ethernet1/1", False),
                          ("198.51.100.7", "loopback.1", True)])
        self.assertEqual([(a["id"], a.get("type")) for a in back["ospf"]["areas"]], [("0.0.0.0", None), ("0.0.0.51", "nssa")])
        self.assertEqual(back["ospf"]["redistribute"], ["bgp"])
        none = paloalto.write(dict(m, bgp={"asn": "65000.5", "neighbors": [nb("10.0.0.2", 1)]}, ospf={"areas": []}), {"ifmap": {}})
        led = {(x["kind"], x["name"]): x["status"] for x in none["ledger"]}
        self.assertEqual((led[("bgp", "AS 65000.5")], led[("bgp", "neighbor 10.0.0.2")], led[("ospf", "OSPF")]),
                         ("manual", "manual", "manual"))

    def test_ipv6_objects_routes_and_nat66_from_another_vendor(self):
        m = TestWrite.model_with(TestWrite())
        m["interfaces"][0]["ip6"] = "2001:db8:1::1/64"
        m["interfaces"][1]["ip6"] = "not-an-address"
        m["addresses"] += [model.addr("h6", "host", "2001:db8:1::10"), model.addr("n6", "subnet", "2001:db8:1::/64"),
                           model.addr("r6", "range", "2001:db8:1::5-2001:db8:1::9"), model.addr("bad6", "range", "2001:db8::9-2001:db8::1")]
        m["addr_groups"] += [{"name": "dual", "members": ["net1", "n6"], "comment": ""}]
        m["routes"] = [model.route("2001:db8:2::/48", "2001:db8:1::fe", "port1"), model.route("2001:db8:3::/48", "fe80::1"),
                       model.route("2001:db8:4::/48", "10.1.0.254"), model.route("10.8.0.0/16", "10.1.0.254", "port1")]
        m["nat"] = [model.nat("nat66", "snat", in_if="port1", out_if="wan1", orig_src="n6", trans_src="interface")]
        r = lambda i, **kw: model.rule(i, name=f"r{i}", src_if=["port1"], dst_if=["wan1"], action="accept", **kw)
        m["rules"] = [r(1, src=["net1", "n6"], nat=True), r(2, src=["h6"], nat=True), r(3, src=["dual"], nat=True),
                      r(4, dst=["h6", "r6", "2001:db8:1::77"])]
        out, text = write(m)
        closed_world(self, text)
        for x in ("set address h6 ip-netmask 2001:db8:1::10/128", "set address n6 ip-netmask 2001:db8:1::/64",
                  "set address r6 ip-range 2001:db8:1::5-2001:db8:1::9", "set address-group dual static [ net1 n6 ]",
                  "set network interface ethernet ethernet1/11 layer3 ipv6 address 2001:db8:1::1/64 enable-on-interface yes",
                  "routing-table ipv6 static-route r1-v6-48 destination 2001:db8:2::/48",
                  "routing-table ipv6 static-route r1-v6-48 nexthop ipv6-address 2001:db8:1::fe",
                  "routing-table ip static-route r4-10.8.0.0-16 nexthop ip-address 10.1.0.254",
                  "set rulebase nat rules r1_1-nat source net1", "set rulebase security rules r4_4 destination [ h6 r6 2001:db8:1::77 ]"):
            self.assertIn(x, text)
        self.assertNotIn("bad6", [l.split()[2] for l in text.splitlines() if l.startswith("set address ")])
        self.assertNotIn("r2_2-nat", text)
        led = {(x["kind"], x["name"]): x for x in out["ledger"]}
        st = lambda k, n: led[(k, n)]["status"]
        self.assertEqual((st("address", "h6"), st("address", "bad6"), st("nat", "nat66")), ("converted", "unsupported", "manual"))
        self.assertIn("NAT66", led[("nat", "nat66")]["reason"])
        self.assertEqual((st("route", "2001:db8:3::/48 via fe80::1 on -"), st("route", "2001:db8:4::/48 via 10.1.0.254 on -")),
                         ("manual", "unsupported"))
        self.assertIn("IPv4 objects only", led[("rule", "1")]["reason"])
        self.assertIn("IPv6 only", led[("rule", "2")]["reason"])
        self.assertEqual((st("rule", "2"), st("rule", "3"), st("interface", "wan1")), ("partial", "partial", "partial"))
        back = paloalto.read(text)
        self.assertEqual(model.validate(back), [])
        self.assertEqual({i["name"]: i["ip6"] for i in back["interfaces"]}.get("ethernet1/11"), "2001:db8:1::1/64")
        self.assertIn("2001:db8:2::/48", [x["dst"] for x in back["routes"]])

    def test_other_vendors_ipv6_and_routing(self):
        """Every fixture of every vendor whose reader gives IPv6 objects, BGP or OSPF: written and read back."""
        import importlib, migrate
        seen = 0
        for v, (mod, _) in migrate.VENDORS.items():
            if v == "paloalto":
                continue
            try:
                reader = importlib.import_module(mod)
            except Exception:                                                  # being changed elsewhere right now
                continue
            for f in fixture_files(v):
                data = slurp(f, True)
                m = reader.read(data if v in migrate.BYTES_IN else data.decode("utf-8", "replace"), f)
                v6 = any(model.family(a) == 6 for a in m["addresses"]) or any(i.get("ip6") for i in m["interfaces"])
                if not (v6 or m.get("bgp") or m.get("ospf")):
                    continue
                seen += 1
                with self.subTest(f=os.path.basename(f)):
                    out, back = TestCross.run_model(self, m, f)
                    if m.get("bgp") and out["stats"].get("bgp_peers"):
                        self.assertTrue(back["bgp"]["neighbors"], f)
        print(f"\n  IPv6 / BGP / OSPF cross fixtures written: {seen}", file=sys.stderr)


def _hit_row(name, hits, last="-", first="-", made="Mon Jun 18 15:22:31 2026"):
    # column widths of the pan.dev sample (docs/research/hitcounts.md [13]): name 65, hit count 12, timestamps 26
    return f"{name:<65}{hits:<12}{last:<26}{'-':<26}{first:<26}{made:<26}{made}"


# 'show rule-hit-count vsys vsys-name vsys1 rule-base security rules all' (CLI table, [13][14])
PAN_HITS_CLI = "\n".join([
    "admin@PA-VM> show rule-hit-count vsys vsys-name vsys1 rule-base security rules all",
    "",
    f"{'Rule Name':<65}{'Hit Count':<12}{'Last Hit Timestamp':<26}{'Last Reset Timestamp':<26}{'First Hit Timestamp':<26}"
    f"{'Rule Create Timestamp':<26}Rule Modify Timestamp",
    "-" * 207,
    _hit_row("lan-to-internet", 510932, "Thu Dec 03 15:42:45 2026", "Mon Jun 18 15:22:31 2026"),
    _hit_row("dns-out", 4487, "Fri Nov 27 11:21:18 2026", "Wed Jun 20 11:40:01 2026"),
    _hit_row("web 2 - DMZ 443", 2321, "Wed Nov 18 07:27:20 2026", "Fri Jun 22 22:40:00 2026"),
    _hit_row("disabled-test", 0),
    _hit_row("intrazone-default", 0),
    _hit_row("interzone-default", 40945810, "Fri Dec 04 13:51:02 2026", "Mon Jun 18 15:22:31 2026"),
    "",
    "admin@PA-VM> "])
# the same op command through the XML API (type=op) [13]; a NAT rule base must not be mixed in
PAN_HITS_XML = """<response status="success"><result><rule-hit-count><vsys><entry name="vsys1"><rule-base>
<entry name="security"><rules>
<entry name="lan-to-internet"><latest>yes</latest><hit-count>510932</hit-count><last-hit-timestamp>1764776565</last-hit-timestamp><last-reset-timestamp>0</last-reset-timestamp><first-hit-timestamp>1781796151</first-hit-timestamp><rule-creation-timestamp>1781796151</rule-creation-timestamp><rule-modification-timestamp>1781796151</rule-modification-timestamp></entry>
<entry name="web 2 - DMZ 443"><latest>yes</latest><hit-count>2321</hit-count><last-hit-timestamp>1763450840</last-hit-timestamp><last-reset-timestamp>0</last-reset-timestamp><first-hit-timestamp>1781989200</first-hit-timestamp><rule-creation-timestamp>1781989200</rule-creation-timestamp><rule-modification-timestamp>1781989200</rule-modification-timestamp></entry>
<entry name="disabled-test"><latest>yes</latest><hit-count>0</hit-count><last-hit-timestamp>0</last-hit-timestamp><last-reset-timestamp>0</last-reset-timestamp><first-hit-timestamp>0</first-hit-timestamp><rule-creation-timestamp>1781796151</rule-creation-timestamp><rule-modification-timestamp>1781796151</rule-modification-timestamp></entry>
</rules></entry>
<entry name="nat"><rules><entry name="snat-out"><latest>yes</latest><hit-count>77</hit-count></entry></rules></entry>
</rule-base></entry></vsys></rule-hit-count></result></response>"""


class HitCounts(unittest.TestCase):
    def test_cli_table(self):
        got = paloalto.parse_hitcounts(PAN_HITS_CLI)
        self.assertEqual(got, {"lan-to-internet": 510932, "dns-out": 4487, "web 2 - DMZ 443": 2321, "disabled-test": 0,
                               "intrazone-default": 0, "interzone-default": 40945810})
        self.assertEqual(paloalto.parse_hitcounts(PAN_HITS_CLI.replace("\n", "\r\n").encode()), got)
        self.assertEqual(paloalto.parse_hitcounts("lan-to-internet 5 -\n"), {})     # no header: nothing guessed

    def test_xml_api(self):
        self.assertEqual(paloalto.parse_hitcounts(PAN_HITS_XML),
                         {"lan-to-internet": 510932, "web 2 - DMZ 443": 2321, "disabled-test": 0})
        frag = '<rules><entry name="a"><hit-count>3</hit-count></entry></rules>'        # pasted fragment
        self.assertEqual(paloalto.parse_hitcounts(frag), {"a": 3})
        self.assertEqual(paloalto.parse_hitcounts("<response><result>"), {})            # cut off: not XML
        self.assertEqual(paloalto.parse_hitcounts('<!DOCTYPE x [<!ENTITY e "1">]><rules><entry name="a">'
                                                  '<hit-count>&e;</hit-count></entry></rules>'), {})

    def test_keys_are_rule_names(self):
        m = paloalto.read(fixture("panos-synthetic-11.1.xml"))
        names = {r["name"] for r in m["rules"]}
        got = paloalto.parse_hitcounts(PAN_HITS_CLI)
        self.assertEqual(set(got) & names, {"lan-to-internet", "dns-out", "disabled-test"})


if __name__ == "__main__":
    unittest.main()
