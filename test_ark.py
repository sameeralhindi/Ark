"""Tests for Ark: python test_ark.py
Synthetic configs always run; the real sample backups in samples/ are used too when they are present (never committed)."""
import glob, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fgt, convert

OLD = '''#config-version=FG100E-7.0.12-FW-build0523-230504:opmode=0:vdom=0:user=admin
#conf_file_ver=1
#buildno=0523
#global_vdom=1
config system global
    set hostname "OLD-FW"
    set alias "FortiGate-100E"
    set timezone 38
end
config system npu
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 203.0.113.2 255.255.255.252
        set allowaccess ping https
        set type physical
        set role wan
        set snmp-index 1
    next
    edit "dmz"
        set vdom "root"
        set ip 172.16.0.1 255.255.255.0
        set type physical
        set snmp-index 2
    next
    edit "mgmt"
        set vdom "root"
        set ip 192.168.1.99 255.255.255.0
        set allowaccess ping https ssh
        set type physical
        set snmp-index 3
    next
    edit "ha1"
        set vdom "root"
        set type physical
    next
    edit "port1"
        set vdom "root"
        set type physical
    next
    edit "port2"
        set vdom "root"
        set type physical
    next
    edit "port10"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
        set type physical
        set description "port1 is not this"
    next
    edit "port11"
        set vdom "root"
        set type physical
    next
    edit "port12"
        set vdom "root"
        set type physical
    next
    edit "lan"
        set vdom "root"
        set ip 10.0.0.1 255.255.255.0
        set allowaccess ping https
        set type hard-switch
        set role lan
    next
    edit "VLAN20"
        set vdom "root"
        set ip 10.20.0.1 255.255.255.0
        set interface "port10"
        set vlanid 20
    next
    edit "agg1"
        set vdom "root"
        set type aggregate
        set member "port11" "port12"
    next
end
config system virtual-switch
    edit "lan"
        set physical-switch "sw0"
        config port
            edit "port1"
            next
            edit "port2"
            next
        end
    next
end
config system ha
    set hbdev "ha1" 50
    set monitor "wan1"
end
config system zone
    edit "DMZZ"
        set interface "dmz"
    next
end
config firewall address
    edit "lan"
        set type interface-subnet
        set subnet 10.0.0.1 255.255.255.0
        set interface "lan"
    next
    edit "port1"
        set subnet 1.1.1.1 255.255.255.255
        set comment "an address called port1"
    next
end
config firewall policy
    edit 1
        set name "out"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "lan"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 2
        set name "vlan20 out"
        set srcintf "VLAN20" "port10"
        set dstintf "wan1"
        set action accept
        set srcaddr "port1"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
    edit 3
        set name "only ha1"
        set srcintf "ha1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
config vpn ipsec phase1-interface
    edit "toHQ"
        set interface "wan1"
        set remote-gw 198.51.100.1
        set psksecret ENC abc
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "wan1"
    next
    edit 2
        set dst 10.99.0.0 255.255.0.0
        set gateway 10.10.10.254
        set device "port10"
    next
    edit 3
        set dst 10.98.0.0 255.255.0.0
        set device "ha1"
    next
end
'''

NEW = '''#config-version=FG121G-7.4.11-FW-build2878-260126:opmode=0:vdom=0:user=admin
#conf_file_ver=2
#buildno=2878
#global_vdom=1
config system global
    set alias "FortiGate-121G"
    set hostname "FortiGate-121G"
    set timezone "US/Pacific"
end
config system npu
    set dedicated-management-cpu disable
end
config system interface
    edit "mgmt"
        set vdom "root"
        set ip 192.168.1.99 255.255.255.0
        set allowaccess ping https ssh
        set type physical
        set snmp-index 1
    next
    edit "ha"
        set vdom "root"
        set type physical
        set snmp-index 2
    next
    edit "port1"
        set vdom "root"
        set mode dhcp
        set allowaccess ping https ssh fgfm
        set type physical
        set snmp-index 3
    next
    edit "port2"
        set vdom "root"
        set type physical
        set snmp-index 4
    next
    edit "port3"
        set vdom "root"
        set type physical
        set snmp-index 5
    next
    edit "port4"
        set vdom "root"
        set type physical
        set snmp-index 6
    next
    edit "port5"
        set vdom "root"
        set type physical
        set snmp-index 7
    next
    edit "x1"
        set vdom "root"
        set type physical
        set speed 10000full
        set mediatype sr
        set snmp-index 8
    next
    edit "lan"
        set vdom "root"
        set ip 192.168.100.99 255.255.255.0
        set type hard-switch
    next
end
config system physical-switch
    edit "sw0"
        set age-val 0
    next
end
config system virtual-switch
    edit "lan"
        set physical-switch "sw0"
        config port
            edit "port3"
            next
            edit "port4"
            next
            edit "port5"
            next
        end
    next
end
config system storage
    edit "SSD"
        set status enable
    next
end
config log disk setting
    set status enable
end
config system dhcp server
    edit 1
        set interface "lan"
    next
end
'''

MAP = {"wan1": "port1", "dmz": "port2", "mgmt": "mgmt", "ha1": "ha", "port1": "port3", "port2": "port4", "port10": "x1",
       "port11": "", "port12": ""}


def table(conf, name):
    return conf.table(name)


class Parser(unittest.TestCase):
    def test_round_trip_synthetic(self):
        self.assertEqual(fgt.write(fgt.parse(OLD)), OLD)
        self.assertEqual(fgt.write(fgt.parse(NEW)), NEW)

    def test_quotes_and_multiline(self):
        t = 'config x\n    edit "a b"\n        set v "say \\"hi\\"" "c:\\\\d"\n        set cert "-----BEGIN-----\nAAA\n-----END-----"\n    next\nend\n'
        r = fgt.parse(t)
        self.assertEqual(fgt.write(r), t)
        e = r.children[0].edits()[0]
        self.assertEqual(e.name, "a b")
        self.assertEqual(e.get("v"), ['say "hi"', "c:\\d"])
        self.assertIn("AAA", e.get1("cert"))

    def test_rewrite_quotes(self):
        n = fgt.parse("config a\n    set k x\nend\n").children[0]
        n.set("k", ['a "b"', "c"])
        self.assertIn('set k "a \\"b\\"" "c"', fgt.write(n))

    def test_samples_round_trip(self):
        for f in glob.glob(os.path.join(os.path.dirname(__file__), "samples", "*.conf")):
            with open(f, encoding="utf-8", newline="") as fh:
                t = fh.read()
            self.assertEqual(fgt.write(fgt.parse(t)), t, f)

    def test_not_a_backup(self):
        with self.assertRaises(ValueError):
            convert.load("hello")


class Convert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = convert.convert(OLD, NEW, MAP, {"header": "source"})
        cls.a = convert.load(cls.r["conf"])
        cls.b = convert.load(cls.r["conf_alt"])
        cls.msgs = " | ".join(i["msg"] for i in cls.r["issues"])

    def test_header(self):
        self.assertTrue(self.r["conf"].startswith("#config-version=FG121G-7.0.12-FW-build0523"))
        self.assertTrue(self.r["conf_alt"].startswith("#config-version=FG121G-7.4.11-FW-build2878"))
        self.assertIn("#buildno=2878", self.r["conf_alt"])

    def test_policy_interfaces(self):
        p = {e.name: e for e in self.a.entries("firewall policy")}
        self.assertEqual(p["1"].get("srcintf"), ["lan"])
        self.assertEqual(p["1"].get("dstintf"), ["port1"])
        self.assertEqual(p["2"].get("srcintf"), ["VLAN20", "x1"])
        self.assertEqual(p["3"].get("srcintf"), ["ha"])              # ha1 -> ha; see test_dropped for the drop case

    def test_address_called_port1_untouched(self):
        a = {e.name: e for e in self.a.entries("firewall address")}
        self.assertIn("port1", a)
        self.assertEqual(self.a.entries("firewall policy")[1].get("srcaddr"), ["port1"])
        self.assertEqual(a["lan"].get1("interface"), "lan")

    def test_vlan_parent_and_description(self):
        i = {e.name: e for e in self.a.entries("system interface")}
        self.assertEqual(i["VLAN20"].get1("interface"), "x1")
        self.assertEqual(i["x1"].get1("description"), "port1 is not this")
        self.assertEqual(i["x1"].get1("ip"), "10.10.10.1")
        self.assertEqual(i["x1"].get1("speed"), "10000full")       # the new port's hardware settings win
        self.assertEqual(i["x1"].get1("mediatype"), "sr")
        self.assertEqual(i["x1"].get1("snmp-index"), "8")

    def test_physical_ports_are_the_new_models(self):
        names = [e.name for e in convert.physical(self.a)]
        self.assertEqual(names, ["mgmt", "ha", "port1", "port2", "port3", "port4", "port5", "x1"])
        i = {e.name: e for e in self.a.entries("system interface")}
        self.assertEqual(i["port1"].get1("ip"), "203.0.113.2")      # wan1 settings moved
        self.assertIsNone(i["port1"].get("mode"))                  # not the new box's DHCP default

    def test_switch_rebuilt(self):
        vs = self.a.entries("system virtual-switch")[0]
        self.assertEqual([e.name for e in vs.block("port").edits()], ["port3", "port4"])

    def test_aggregate_with_dropped_members_removed(self):
        names = [e.name for e in self.a.entries("system interface")]
        self.assertNotIn("agg1", names)
        self.assertIn("agg1", self.msgs)

    def test_ha_and_zone_and_ipsec_and_routes(self):
        ha = self.a.table("system ha")
        self.assertEqual(ha.get("hbdev"), ["ha", "50"])
        self.assertEqual(ha.get("monitor"), ["port1"])
        self.assertEqual(self.a.entries("system zone")[0].get("interface"), ["port2"])
        self.assertEqual(self.a.entries("vpn ipsec phase1-interface")[0].get1("interface"), "port1")
        r = {e.name: e for e in self.a.entries("router static")}
        self.assertEqual(r["1"].get1("device"), "port1")
        self.assertEqual(r["2"].get1("device"), "x1")
        self.assertEqual(r["3"].get1("device"), "ha")

    def test_hardware_blocks_from_new_model(self):
        self.assertEqual(self.a.table("system npu").get1("dedicated-management-cpu"), "disable")
        self.assertIsNotNone(self.a.table("system storage"))
        self.assertIsNotNone(self.a.table("log disk setting"))
        self.assertEqual(self.a.table("system global").get1("alias"), "FortiGate-121G")

    def test_target_mode_rules(self):
        self.assertEqual(self.b.table("system global").get1("timezone"), "Asia/Riyadh")
        self.assertEqual(self.a.table("system global").get1("timezone"), "38")   # file A: the box converts it

    def test_secret_untouched(self):
        self.assertEqual(self.a.entries("vpn ipsec phase1-interface")[0].get("psksecret"), ["ENC", "abc"])

    def test_output_reparses_and_is_clean(self):
        rep = convert.Report()
        convert.check(self.a, convert.target_ports(convert.load(NEW)), rep)
        errs = [i["msg"] for i in rep.issues if i["level"] == "error"]
        self.assertEqual(errs, [])

    def test_cli(self):
        cli = {c["id"]: c for c in self.r["cli"]}
        self.assertEqual(self.r["cli"][0]["id"], "prep")
        prep = cli["prep"]["text"]
        self.assertIn('delete "port5"', prep)
        self.assertIn("delete 1", prep)                            # factory DHCP server on lan
        self.assertNotIn("uuid", "".join(c["text"] for c in self.r["cli"]))
        intf = cli["system interface"]["text"]
        self.assertIn("set mode static", intf)                     # port1 was DHCP on the new box
        self.assertNotIn("unset mode", intf)
        self.assertNotIn("set type physical", intf)
        self.assertIn("set srcintf \"VLAN20\" \"x1\"", cli["firewall policy"]["text"])

    def test_swap(self):
        r = convert.convert(OLD, NEW, dict(MAP, wan1="port2", dmz="port1"), {})
        a = convert.load(r["conf"])
        i = {e.name: e for e in a.entries("system interface")}
        self.assertEqual(i["port2"].get1("ip"), "203.0.113.2")
        self.assertEqual(i["port1"].get1("ip"), "172.16.0.1")
        self.assertEqual(a.entries("firewall policy")[0].get("dstintf"), ["port2"])

    def test_dropped(self):
        r = convert.convert(OLD, NEW, dict(MAP, ha1="", port10=""), {})
        a = convert.load(r["conf"])
        pol = {e.name for e in a.entries("firewall policy")}
        self.assertNotIn("3", pol)                                 # only source port gone -> policy removed and reported
        self.assertEqual(a.entries("firewall policy")[1].get("srcintf"), ["VLAN20"])
        self.assertNotIn("3", {e.name for e in a.entries("router static")})
        self.assertNotIn("2", {e.name for e in a.entries("router static")})
        errs = [i["msg"] for i in r["issues"] if i["level"] == "error"]
        self.assertTrue(any("firewall policy 3" in m for m in errs))
        self.assertTrue(any("VLAN20" in m for m in errs))          # VLAN lost its parent port

    def test_two_to_one_refused(self):
        with self.assertRaises(ValueError):
            convert.convert(OLD, NEW, dict(MAP, dmz="port1"), {})

    def test_unknown_target_port_refused(self):
        with self.assertRaises(ValueError):
            convert.convert(OLD, NEW, dict(MAP, dmz="port99"), {})

    def test_switch_port_warning(self):
        r = convert.convert(OLD, NEW, dict(MAP, port1="port5", port2="x1", port10=""), {})
        self.assertTrue(any("not switch ports" in i["msg"] for i in r["issues"]))

    def test_summary(self):
        s = convert.summary(convert.load(OLD))
        self.assertEqual(s["counts"]["policies"], 3)
        self.assertEqual(s["policies"][2]["action"], "deny")       # no action set = deny
        self.assertEqual(s["ipsec"][0]["remote"], "198.51.100.1")
        self.assertEqual([i["name"] for i in s["interfaces"] if i["type"] == "physical"][:2], ["wan1", "dmz"])


class Options(unittest.TestCase):
    """skip_sections / discard_unref / force_keep / policy_index_start in convert.py (FortiGate -> FortiGate)."""
    OLD2 = OLD.replace("config firewall address\n", '''config firewall address
    edit "h-used"
        set subnet 10.5.5.5 255.255.255.255
    next
    edit "old-host"
        set subnet 10.6.6.6 255.255.255.255
    next
    edit "factory-obj"
        set subnet 10.7.7.7 255.255.255.255
    next
''').replace("config firewall policy\n", '''config firewall addrgrp
    edit "g-used"
        set member "h-used"
    next
    edit "old-grp"
        set member "old-host"
    next
end
config firewall policy
''').replace('set srcaddr "lan"', 'set srcaddr "lan" "g-used"')
    NEW2 = NEW + 'config firewall address\n    edit "factory-obj"\n    next\nend\n'

    def run_(self, opts, old=None, new=None):
        r = convert.convert(old or self.OLD2, new or self.NEW2, MAP, dict(opts, header="source"))
        return r, convert.load(r["conf"]), convert.load(r["conf_alt"])

    def names(self, conf, table):
        return [e.name for e in conf.entries(table)]

    def test_defaults_change_nothing(self):
        self.assertEqual(convert.convert(OLD, NEW, MAP, {})["conf"], convert.convert(OLD, NEW, MAP, {
            "skip_sections": [], "discard_unref": False, "policy_index_start": 1, "keep_names": True})["conf"])

    def test_skip_routes_and_vpn_in_files_and_cli(self):
        r, a, b = self.run_({"skip_sections": ["routes", "vpn", "dhcp"]})
        for c in (a, b):
            self.assertEqual(self.names(c, "router static"), [])
            self.assertEqual(self.names(c, "vpn ipsec phase1-interface"), [])     # no rule or route uses the tunnel
            self.assertIsNotNone(c.table("system interface"))                   # never a system section
        ids = [x["id"] for x in r["cli"]]
        self.assertFalse([i for i in ids if i.startswith(("router ", "vpn "))])
        self.assertNotIn("system dhcp server", next(x for x in r["cli"] if x["id"] == "prep")["text"])   # new box's own DHCP left alone
        rows = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual(rows[("route", "1")]["status"], "skipped")
        self.assertIn("files A and B too", rows[("vpn", "toHQ")]["reason"])

    def test_used_section_is_kept_and_noted(self):
        r, a, b = self.run_({"skip_sections": ["objects"]})
        self.assertIn("lan", self.names(b, "firewall address"))
        self.assertTrue(any(i["area"] == "Options" and i["msg"].startswith("firewall address ") for i in r["issues"]))
        self.assertIn("firewall address", [x["id"] for x in r["cli"]])           # the CLI keeps it too: nothing dangles

    def test_skip_decides_entry_by_entry_and_keeps_tunnels_whole(self):
        # review 2026-12-03: one used name kept a whole table; a used tunnel kept its phase 1 but lost its phase 2
        old = self.OLD2.replace("config router static\n", '''config vpn ipsec phase2-interface
    edit "toHQ-p2"
        set phase1name "toHQ"
    next
    edit "spare-p2"
        set phase1name "spare"
    next
end
config router static
    edit 9
        set dst 10.77.0.0 255.255.0.0
        set device "toHQ"
    next
''').replace('''    edit "toHQ"''', '''    edit "spare"
        set interface "wan1"
        set remote-gw 198.51.100.9
    next
    edit "toHQ"''')
        r, a, b = self.run_({"skip_sections": ["vpn", "objects"]}, old=old)
        for c in (a, b):
            self.assertEqual(self.names(c, "vpn ipsec phase1-interface"), ["toHQ"])        # the route uses it
            self.assertEqual(self.names(c, "vpn ipsec phase2-interface"), ["toHQ-p2"])     # stays with its phase 1
            self.assertIn("h-used", self.names(c, "firewall address"))                   # used through g-used
            self.assertIn("factory-obj", self.names(c, "firewall address"))              # the new box's own: never removed
            self.assertNotIn("old-host", self.names(c, "firewall address"))              # unused: left out
            self.assertEqual(self.names(c, "firewall addrgrp"), ["g-used"])
        rows = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual((rows[("address", "old-host")]["status"], rows[("vpn", "spare-p2")]["status"]), ("skipped", "skipped"))
        self.assertTrue(any("1 other entry is left out" in i["msg"] for i in r["issues"] if i["area"] == "Options"))
        self.assertFalse([i for i in r["issues"] if "not defined in the file" in i["msg"]])

    def test_discard_unref_transitive_factory_and_force_keep(self):
        r, a, b = self.run_({"discard_unref": True})
        for c in (a, b):
            self.assertEqual(self.names(c, "firewall addrgrp"), ["g-used"])
            self.assertNotIn("old-host", self.names(c, "firewall address"))
            self.assertTrue({"h-used", "factory-obj", "lan"} <= set(self.names(c, "firewall address")))
        led = {(x["kind"], x["name"]): x["reason"] for x in r["ledger"]}
        self.assertEqual((led[("addr_group", "old-grp")], led[("address", "old-host")]), ("not referenced", "not referenced"))
        r, a, b = self.run_({"discard_unref": True, "force_keep": [["addr_group", "old-grp"]]})
        self.assertIn("old-host", self.names(b, "firewall address"))              # moved to carried with its member
        self.assertEqual(self.names(b, "firewall addrgrp"), ["g-used", "old-grp"])

    def test_skip_rules_then_discard(self):
        r, a, b = self.run_({"skip_sections": ["rules"], "discard_unref": True})
        self.assertEqual(self.names(b, "firewall policy"), [])
        self.assertNotIn("g-used", self.names(b, "firewall addrgrp"))            # only the dropped rules used it
        self.assertIn("port1", self.names(b, "firewall address"))                # its name is still in use (an interface): kept

    def test_policy_index_start(self):
        r, a, b = self.run_({"policy_index_start": 100})
        self.assertEqual(self.names(a, "firewall policy"), ["1", "2", "3"])        # file A keeps the old ids
        self.assertEqual(self.names(b, "firewall policy"), ["100", "101", "102"])
        self.assertEqual([e.get1("name") for e in b.entries("firewall policy")], ["out", "vlan20 out", "only ha1"])
        self.assertIn("edit 100\n", next(x for x in r["cli"] if x["id"] == "firewall policy")["text"])
        self.assertIn({"kind": "rule", "name": "1", "status": "changed", "reason": "policy id 1 -> 100 (file B and CLI)",
                       "action": "", "target": "100", "line": None}, r["ledger"])

    def test_options_add_no_undefined_reference(self):
        undef = lambda r: sorted(i["msg"] for i in r["issues"] if "not defined in the file" in i["msg"])
        base = undef(self.run_({})[0])
        for o in ({"skip_sections": ["routes", "objects", "rules", "nat", "vpn", "users", "dhcp"]}, {"discard_unref": True},
                  {"skip_sections": ["rules"], "discard_unref": True}):
            self.assertEqual(undef(self.run_(o)[0]), base, o)

    def test_engine_drops_are_ledger_rows(self):
        r = convert.convert(OLD, NEW, dict(MAP, ha1="", port10=""), {})
        rows = {(x["kind"], x["name"]): x for x in r["ledger"]}
        self.assertEqual(rows[("rule", "3")]["status"], "skipped")                # removed: its only port is not mapped
        self.assertEqual(rows[("route", "3")]["status"], "skipped")


class Regressions(unittest.TestCase):
    """Bugs found by the review on 2026-12-03."""

    def test_shift_inside_switch_table(self):
        # port1 -> port4, port2 -> port3: both stay in the hardware switch (renames happen at once, not one by one)
        r = convert.convert(OLD, NEW, dict(MAP, port1="port4", port2="port3"), {})
        a = convert.load(r["conf"])
        vs = a.entries("system virtual-switch")[0]
        self.assertEqual(sorted(e.name for e in vs.block("port").edits()), ["port3", "port4"])

    def test_suggest_maps_used_ports_without_a_same_name(self):
        # 60E-style names onto a portN box: a used wan1 gets a free port; an unused dmz stays out
        src = convert.load("""#config-version=FGT60E-7.0.5-FW-build0304-220823:opmode=0:vdom=0:user=admin
config system interface
    edit "wan1"
        set ip 192.0.2.2 255.255.255.0
        set type physical
    next
    edit "dmz"
        set ip 10.10.10.1 255.255.255.0
        set type physical
    next
end
config firewall policy
    edit 1
        set srcintf "wan1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
    next
end
""", "s")
        tgt = convert.load("""#config-version=FG121G-7.4.11-FW-build2878-251121:opmode=0:vdom=0:user=admin
config system interface
    edit "mgmt"
        set type physical
    next
    edit "x1"
        set type physical
    next
    edit "port1"
        set type physical
    next
end
""", "t")
        self.assertEqual(convert.suggest(src, tgt), {"wan1": "port1", "dmz": ""})

    def test_renamed_settings_are_carried_not_dropped(self):
        # 6.4 shapes with a 7.4 name: web-filter blacklist, AV options, SD-WAN default route, stitch action
        old = OLD.replace("FG100E-7.0.12", "FG100E-6.4.7") + """
config webfilter profile
    edit "w"
        config web
            set blacklist enable
        end
    next
end
config antivirus profile
    edit "a"
        config http
            set options scan
        end
        config smtp
            set options avmonitor
        end
    next
end
config system virtual-wan-link
    config members
        edit 1
            set interface "wan1"
        next
    end
end
config router static
    edit 90
        set distance 1
        set sdwan enable
    next
end
config system automation-stitch
    edit "s"
        set trigger "t"
        set action "x" "y"
    next
end
"""
        c = convert.load(convert.convert(old, NEW, MAP, {"header": "target"})["conf"])
        self.assertEqual(c.entries("webfilter profile")[0].block("web").get1("blocklist"), "enable")
        av = c.entries("antivirus profile")[0]
        self.assertEqual((av.block("http").get1("av-scan"), av.block("smtp").get1("av-scan")), ("block", "monitor"))
        self.assertEqual([e for e in c.entries("router static") if e.name == "90"][0].get1("sdwan-zone"), "virtual-wan-link")
        acts = c.entries("system automation-stitch")[0].block("actions")
        self.assertEqual([e.get1("action") for e in acts.edits()], ["x", "y"])

    SUGGEST_TGT = """#config-version=FG121G-7.4.11-FW-build2878-251121:opmode=0:vdom=0:user=admin
config system interface
    edit "port1"
        set type physical
    next
    edit "port2"
        set type physical
    next
    edit "port3"
        set type physical
    next
end
config system virtual-switch
    edit "lan"
        config port
            edit "port3"
            next
        end
    next
end
"""

    def suggest_src(self, extra=""):
        return convert.load("""#config-version=FGT60E-7.0.5-FW-build0304-220823:opmode=0:vdom=0:user=admin
config system interface
    edit "wan1"
        set ip 192.0.2.2 255.255.255.0
        set type physical
    next
""" + extra + """end
config firewall policy
    edit 1
        set srcintf "wan1"
        set dstintf "npu0_vlink0"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
    next
end
""", "s")

    def test_suggest_skips_switch_member_names(self):
        # port1 is only a hardware-switch member on the old box (no interface entry): it keeps its name, so wan1 must not take it
        src = self.suggest_src()
        src = convert.load(src.text + 'config system virtual-switch\n    edit "internal"\n        config port\n'
                           '            edit "port1"\n            next\n        end\n    next\nend\n', "s")
        self.assertNotIn("port1", convert.suggest(src, convert.load(self.SUGGEST_TGT, "t")).values())

    def test_suggest_never_maps_npu_vlink(self):
        src = self.suggest_src('    edit "npu0_vlink0"\n        set type physical\n    next\n')
        self.assertEqual(convert.suggest(src, convert.load(self.SUGGEST_TGT, "t"))["npu0_vlink0"], "")

    def test_suggest_prefers_switch_capable_ports_for_switch_members(self):
        # dmz sits in a hardware switch on the old box -> switch-capable port3; standalone wan1 -> port1
        src = self.suggest_src('    edit "dmz"\n        set type physical\n    next\n')
        src = convert.load(src.text + 'config system virtual-switch\n    edit "sw"\n        config port\n'
                           '            edit "dmz"\n            next\n        end\n    next\nend\n', "s")
        m = convert.suggest(src, convert.load(self.SUGGEST_TGT, "t"))
        self.assertEqual((m["wan1"], m["dmz"]), ("port1", "port3"))

    def sdwan_route(self, sdwan):
        old = OLD.replace("FG100E-7.0.12", "FG100E-7.0.0").replace("config router static", sdwan + """config router static
    edit 90
        set sdwan enable
    next
end
config router static6
    edit 91
        set sdwan enable
    next
end
config router static""")
        r = convert.convert(old, NEW, MAP, {"header": "target"})
        c = convert.load(r["conf"])
        pick = lambda t, n: [e for e in c.entries(t) if e.name == n]
        return r, pick("router static", "90"), pick("router static6", "91")

    def test_sdwan_route_uses_zones_with_members(self):
        _, v4, v6 = self.sdwan_route("""config system sdwan
    config zone
        edit "empty"
        next
        edit "isp"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "isp"
        next
    end
end
""")
        self.assertEqual((v4[0].get("sdwan-zone"), v6[0].get("sdwan-zone")), (["isp"], ["isp"]))

    def test_sdwan_route_without_members_is_skipped(self):
        r, v4, v6 = self.sdwan_route("")
        self.assertEqual((v4, v6), ([], []))
        self.assertTrue(any("no SD-WAN members" in i["msg"] for i in r["issues"]))

    def test_sdwan_route_zones_from_own_vdom(self):
        # SD-WAN zone ISP lives in VDOM root only; VDOM B's 'set sdwan enable' route must be skipped, not get ISP
        old = """#config-version=FG100E-6.4.7-FW-build1911-210824:opmode=0:vdom=1:user=admin
config vdom
edit root
next
edit B
next
end
config global
config system interface
    edit "wan1"
        set vdom "root"
        set ip 192.0.2.2 255.255.255.0
        set type physical
    next
    edit "dmz"
        set vdom "B"
        set ip 10.0.0.1 255.255.255.0
        set type physical
    next
end
end
config vdom
edit root
config system sdwan
    set status enable
    config zone
        edit "ISP"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "ISP"
        next
    end
end
config router static
    edit 4
        set sdwan enable
    next
end
next
edit B
config router static
    edit 5
        set sdwan enable
    next
end
next
end
"""
        r = convert.convert(old, NEW, MAP, {"header": "target"})
        c = convert.load(r["conf"])
        routes = {e.name: e.get("sdwan-zone") for e in c.entries("router static")}
        self.assertEqual(routes, {"4": ["ISP"]})
        self.assertTrue(any("router static 5" in i["msg"] and "no SD-WAN members" in i["msg"] for i in r["issues"]))

    def test_av_quarantine_is_carried(self):
        old = OLD.replace("FG100E-7.0.12", "FG100E-6.4.7") + """config antivirus profile
    edit "a"
        config http
            set options scan quarantine
        end
    next
end
"""
        http = convert.load(convert.convert(old, NEW, MAP, {"header": "target"})["conf"]).entries("antivirus profile")[0].block("http")
        self.assertEqual((http.get1("av-scan"), http.get1("quarantine")), ("block", "enable"))

    def test_sdwan_member_dropped_cleans_rules(self):
        old = OLD.replace("config router static", """config system sdwan
    set status enable
    config members
        edit 1
            set interface "wan1"
        next
        edit 2
            set interface "port10"
        next
    end
    config health-check
        edit "hc"
            set server "8.8.8.8"
            set members 1 2
        next
    end
    config service
        edit 1
            set name "only2"
            set dst "all"
            set priority-members 2
        next
    end
end
config router static""")
        r = convert.convert(old, NEW, dict(MAP, port10=""), {})
        a = convert.load(r["conf"])
        sd = a.table("system sdwan")
        self.assertEqual([e.name for e in sd.block("members").edits()], ["1"])
        self.assertEqual(sd.block("health-check").edits()[0].get("members"), ["1"])
        self.assertEqual(sd.block("service").edits(), [])

    def test_settings_replaced_exactly(self):
        old = OLD.replace("config system npu\nend\n", "config system npu\nend\nconfig system dns\n    set primary 8.8.4.4\nend\n")
        new = NEW.replace("config system npu\n", "config system dns\n    set primary 96.45.45.45\n    set protocol dot\n    set server-hostname \"globalsdns.fortinet.net\"\nend\nconfig system npu\n")
        r = convert.convert(old, new, MAP, {})
        dns = next(c for c in r["cli"] if c["id"] == "system dns")["text"]
        self.assertIn("unset protocol", dns)
        self.assertIn("unset server-hostname", dns)
        self.assertIn("set primary 8.8.4.4", dns)

    def test_snmp_index_unique(self):
        a = convert.load(convert.convert(OLD, NEW, MAP, {})["conf"])
        idx = [e.get1("snmp-index") for e in a.entries("system interface") if e.get1("snmp-index")]
        self.assertEqual(len(idx), len(set(idx)))

    def test_multivdom_does_not_crash(self):
        old = OLD.replace("#global_vdom=1\n", "#global_vdom=1\nconfig vdom\n    edit root\n    next\nend\nconfig global\n", 1)
        old = old.replace("config firewall address", "end\nconfig vdom\n    edit root\nconfig firewall address", 1) + "    next\nend\n"
        old = old.replace("vdom=0", "vdom=1", 1).replace("    set timezone 38\n", "    set timezone 38\n    set ssh-enc-algo aes256-ctr\n")
        r = convert.convert(old, NEW, MAP, {"header": "target"})
        self.assertTrue(r["conf"].startswith("#config-version="))
        self.assertEqual(r["cli"], [])
        self.assertTrue(any("multi-VDOM" in i["msg"].lower() or "Multi-VDOM" in i["msg"] for i in r["issues"]))

    def test_downgrade_flagged(self):
        newer_old = OLD.replace("FG100E-7.0.12", "FG100E-7.6.1")
        r = convert.convert(newer_old, NEW, MAP, {})
        self.assertTrue(any(i["level"] == "error" and "older" in i["msg"] for i in r["issues"]))


@unittest.skipUnless(glob.glob(os.path.join(os.path.dirname(__file__), "samples", "Backup*.conf")), "real samples not present")
class RealSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = os.path.join(os.path.dirname(__file__), "samples")
        with open(glob.glob(os.path.join(d, "Backup*.conf"))[0], encoding="utf-8") as f:
            cls.S = f.read()
        with open(glob.glob(os.path.join(d, "Baseline*.conf"))[0], encoding="utf-8") as f:
            cls.T = f.read()
        m = {"dmz": "port17", "wan1": "port1", "wan2": "port2", "ha1": "ha", "port1": "port3", "port16": "x3"}
        m.update({f"port{i}": "" for i in range(2, 16)})
        cls.m = m
        cls.r = convert.convert(cls.S, cls.T, m, {})
        cls.a = convert.load(cls.r["conf"])

    def test_counts(self):
        src = convert.load(self.S)
        self.assertEqual(len(self.a.entries("firewall policy")), len(src.entries("firewall policy")))
        self.assertEqual(len(self.a.entries("router static")), len(src.entries("router static")))
        self.assertEqual(len(self.a.entries("firewall address")), len(src.entries("firewall address")))

    def test_no_old_port_names_left(self):
        for n in self.a.root.walk():
            if n.kind == "line" and n.cmd == "set" and n.key in ("srcintf", "dstintf", "device", "interface", "source-interface"):
                for v, _ in n.vals:
                    self.assertNotIn(v, ("wan1", "wan2", "dmz", "port16", "ha1"), n.path())

    def test_role_and_addresses_untouched(self):
        i = {e.name: e for e in self.a.entries("system interface")}
        self.assertEqual(i["lan"].get1("role"), "lan")
        self.assertEqual(i["port17"].get1("role"), "dmz")
        pol = self.a.entries("firewall policy")[0]
        self.assertEqual(pol.get("srcaddr"), ["dmz"])               # the address object, not the port

    def test_no_errors(self):
        self.assertEqual([i["msg"] for i in self.r["issues"] if i["level"] == "error"], [])

    def test_cli_is_7_4(self):
        txt = "".join(c["text"] for c in self.r["cli"])
        self.assertNotIn("set visibility", txt)
        self.assertNotIn("uuid", txt)
        self.assertIn('set timezone "Asia/Riyadh"', txt)

    def test_options_add_no_undefined_reference(self):
        undef = lambda r: sorted(i["msg"] for i in r["issues"] if "not defined in the file" in i["msg"] or i["level"] == "error")
        base = undef(self.r)
        for o in ({"skip_sections": ["routes", "objects", "rules", "nat", "vpn", "users", "dhcp"], "discard_unref": True},
                  {"skip_sections": ["rules"], "discard_unref": True}, {"policy_index_start": 1000}):
            r = convert.convert(self.S, self.T, self.m, o)
            self.assertTrue(undef(r) == base, o)                    # assertTrue: a failure must not print config text
            self.assertTrue(any(x["status"] == "skipped" or x["reason"].startswith("policy id") for x in r["ledger"]))


class Sanitize(unittest.TestCase):
    """Every vendor: secrets out, and the safe copy still loads as the same vendor with the same objects."""
    SECRETS = {"paloalto": ("PLACEHOLDER-HASH", "-AQ==PLACEHOLDER=", "encrypted/blob"), "huawei": ("PLACEHOLDER-NOT-A-REAL-KEY",)}

    def test_every_fixture_round_trips(self):
        import migrate, sanitize
        here = os.path.dirname(os.path.abspath(__file__))
        for v in migrate.VENDORS:
            for f in sorted(glob.glob(os.path.join(here, "fixtures", v, "**", "*"), recursive=True)):   # extra/ too
                if not os.path.isfile(f) or f.endswith(".md"):
                    continue
                with open(f, "rb") as h:
                    data = h.read()
                text, got, st = sanitize.sanitize(data.decode("utf-8", "replace"))
                self.assertEqual((got, migrate.detect(text)), (v, v), f)
                for s in self.SECRETS.get(v, ()):
                    self.assertNotIn(s, text, f)                            # fixture placeholders stand for real keys
                a = migrate.read(v, data if v in migrate.BYTES_IN else data.decode("utf-8", "replace"), f)
                b = migrate.read(v, text.encode() if v in migrate.BYTES_IN else text, f)
                for k in ("rules", "addresses", "services", "interfaces", "nat", "vpns"):
                    self.assertEqual(len(a[k]), len(b[k]), (f, k))

    def test_new_vendor_secrets(self):
        import base64, sanitize
        t, v, st = sanitize.sanitize("set deviceconfig setting management api key lifetime 525600\n"
                                     "set shared server-profile radius R server S secret -AQ==Rad1us\n"
                                     "set address a ip-netmask 10.0.0.0/24\n")
        self.assertIn("api key lifetime 525600", t)                                # a path word, not a secret
        self.assertNotIn("Rad1us", t)
        t, v, st = sanitize.sanitize("#\n sysname FW\n#\nfirewall zone trust\n#\nsecurity-policy\n#\n"
                                     "radius-server shared-key cipher %@%@R4d%@%@\nospf 1\n authentication-mode simple plain Pl41n\n"
                                     "user-interface vty 0 4\n authentication-mode password\n protocol inbound ssh\n")
        self.assertEqual(v, "huawei")
        self.assertNotRegex(t, r"R4d|Pl41n")
        self.assertIn(" protocol inbound ssh", t)                                  # the line after a bare 'password' stays
        exp = base64.b64encode(b"buildNum=6.5&userObjPass_1=Us3rPw&radiusSecret=R4d&addrObjId_0=a&addrObjType_0=1").decode()
        t, v, st = sanitize.sanitize(exp)
        back = base64.b64decode(t).decode()
        self.assertEqual((v, st["secrets"]), ("sonicwall", 2))
        self.assertNotRegex(back, r"Us3rPw|=R4d")


if __name__ == "__main__":
    unittest.main(verbosity=1)
