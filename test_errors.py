"""Tests for errors.py (feature 1): python test_errors.py. The box answers below are written from the vendors' documented
error formats (sources: docs/research/device-errors.md); the output files copy the writers' layout (numbered parts, marks
above the object). One test runs a real migration of a public fixture."""
import os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import errors

F = lambda name, text: {"name": name, "content": text.lstrip("\n") if isinstance(text, str) else text}
ONE = lambda errs, level="error": [e for e in errs if e["level"] == level]
KEYS = {"level", "raw", "line", "file", "command", "kind", "name", "reason", "fix", "mark"}

FGT = [F("vault-to-fortigate.txt", "# combined script\nconfig firewall addrgrp\n    edit \"DMZ\"\n"
                                   "        set member \"WEB\" \"APP\"\n    next\nend\n"),
       F("04-firewall-address.txt", """
# Part 04-firewall-address
config firewall address
    edit "WEB"
        set subnet 10.0.0.1 255.255.255.255
    next
    edit "APP"
        set subnet 10.0.0.1 255.255.255.255
    next
end
"""), F("05-firewall-addrgrp.txt", """
config firewall addrgrp
# Warning: member geo-x of DMZ left out: geography objects have no equivalent
    edit "DMZ"
        set member "WEB" "APP"
    next
end
"""), F("01-system-interface.txt", """
config system interface
    edit "port1"
        set status down
    next
    edit "port2"
        set status down
    next
end
config system zone
    edit "LAN"
        set interface "port7"
    next
end
config vpn ipsec phase1-interface
    edit "to-hq"
        set psksecret ENC abcdef0123456789
    next
end
"""), F("10-firewall-policy.txt", """
config firewall policy
# Error: Address group geo-grp not written: no members left
# Warning: written disabled: schedule biz not recreated
    edit 0
        set name "web-in"
        set srcaddr "all"
        set dstaddr "DMZ"
        set status disable
    next
end
"""), {"name": "sophos-import.tar", "content": b"ustar"}]


class FortiGate(unittest.TestCase):
    def test_cli_paste_missing_member_and_noise(self):
        out = errors.parse("fortigate", """
FGT60F # config firewall addrgrp

FGT60F (addrgrp) # edit "DMZ"

FGT60F (DMZ) # set member "WEB" "APP"
entry not found in datasource

value parse error before 'APP'
Command fail. Return code -3

FGT60F (DMZ) # next

FGT60F (addrgrp) # end
something the box said that nobody knows
""", FGT)
        self.assertEqual(len(out), 2)
        e, u = out
        self.assertEqual(set(e), KEYS)
        self.assertEqual((e["file"], e["line"], e["kind"], e["name"]), ("05-firewall-addrgrp.txt", 4, "addr_group", "DMZ"))
        self.assertEqual(e["command"], 'set member "WEB" "APP"')
        self.assertIn("APP does not exist", e["reason"])
        self.assertIn("Return code -3", e["raw"])
        self.assertIn("left out", e["mark"])                   # a mark about this object, kept
        self.assertEqual(u["level"], "unmatched")
        self.assertEqual(u["raw"], "something the box said that nobody knows")

    def test_config_error_log(self):
        out = errors.parse("fortigate", """
>>> "set" "subnet" "10.0.0.1" "255.255.255.255" @ root.firewall.address.APP:value parse error (error -651)
>>> "config" "firewall" "policy64" @ root:command parse error (error -61)
>>> "set" "dstaddr" "DMZ" @ root.firewall.policy.7:entry not found in datasource (error -3)
""", FGT)
        a, p64, pol = out
        self.assertEqual((a["file"], a["line"], a["name"], a["kind"]), ("04-firewall-address.txt", 7, "APP", "address"))
        self.assertIn("refused the value", a["reason"])           # the config path picks APP's line, not WEB's twin
        self.assertIsNone(p64["line"])
        self.assertEqual(p64["command"], "config firewall policy64")
        self.assertIn("firmware does not accept", p64["reason"])
        self.assertEqual((pol["line"], pol["kind"], pol["name"]), (7, "rule", "web-in"))   # edit 0: named by set name
        self.assertIn("DMZ does not exist", pol["reason"])
        self.assertNotIn("geo-grp", pol["mark"])                  # that mark is about another object Ark left out
        self.assertIn("schedule biz", pol["mark"])

    def test_in_use_duplicate_paste_order_comment_and_masking(self):
        out = errors.parse("fortigate", """
FGT (interface) # edit "port1"
FGT (port1) # set status down
FGT (port1) # next
FGT (interface) # edit "port2"
FGT (port2) # set status down
command parse error before 'down'
Command fail. Return code -61
FGT (zone) # set interface "port7"
node_check_object fail! for interface-name port7
value parse error before 'port7'
Command fail. Return code -651
FGT (to-hq) # set psksecret ENC abcdef0123456789
Command fail. Return code -5
FGT (policy) # # Warning: written disabled: schedule biz not recreated
Command fail. Return code -61
""", FGT)
        down, zone, psk, comment = out
        self.assertEqual((down["line"], down["name"]), (6, "port2"))       # the second 'set status down', in paste order
        self.assertIn("firmware does not accept", down["reason"])
        self.assertEqual((zone["kind"], zone["name"]), ("zone", "LAN"))
        self.assertIn("already used elsewhere", zone["reason"])
        self.assertIn("refcnt show system.interface.name port7", zone["fix"])
        self.assertEqual(psk["kind"], "vpn")
        self.assertIn("already exists", psk["reason"])
        for k in ("raw", "command"):
            self.assertNotIn("abcdef", psk[k])
        self.assertEqual(comment["level"], "info")
        self.assertIsNone(comment["line"])


PAN = [F("09-security-rules.txt", """
set rulebase security rules web-in from untrust
set rulebase security rules web-in to dmz
set rulebase security rules web-in source any
set rulebase security rules web-in destination [ WEB h_203.0.113.10 ]
set rulebase security rules web-in service WEB-SVCS
set rulebase security rules web-in action allow
set rulebase security rules web-in log-end no
"""), F("04-addresses.txt", "set address WEB ip-netmask 10.0.0.1/32\n")]


class PaloAlto(unittest.TestCase):
    def test_set_mode_paste(self):
        out = errors.parse("paloalto", """
admin@PA-VM> configure
Entering configuration mode
[edit]
admin@PA-VM# set rulebase security rules web-in service WEB-SVCS
Server error : rulebase -> security -> rules -> web-in -> service 'WEB-SVCS' is not a valid reference
[edit]
admin@PA-VM# set rulebase security rules web-in log-end no
Invalid syntax.
[edit]
""", PAN)
        svc, syn = out
        self.assertEqual((svc["file"], svc["line"], svc["kind"], svc["name"]), ("09-security-rules.txt", 5, "rule", "web-in"))
        self.assertIn("WEB-SVCS does not exist", svc["reason"])
        self.assertEqual(syn["line"], 7)
        self.assertIn("firmware does not accept", syn["reason"])

    def test_commit_validation_block(self):
        out = errors.parse("paloalto", """
admin@PA-VM# commit

Commit job 12 is in progress. Use Ctrl+C to return to command prompt
.......55%...100%
Validation Error:
 vsys -> vsys1 -> rulebase -> security -> rules -> web-in -> destination 'h_203.0.113.10' is not a valid reference
 rulebase -> security -> rules -> web-in -> destination is invalid
Commit failed
""", PAN)
        dst, fail = out
        self.assertEqual((dst["line"], dst["name"]), (4, "web-in"))
        self.assertIn("h_203.0.113.10 does not exist", dst["reason"])
        self.assertIn("destination is invalid", dst["raw"])        # both lines about the same field: one Err
        self.assertEqual(fail["command"], "commit")
        self.assertIn("did not apply everything", fail["reason"])


ASA = [F("02-objects.txt", "! Part 02-objects\nobject network plc-net\n subnet 10.30.2.0 255.255.255.0\n"),
       F("04-access-lists.txt", """
! Part 04-access-lists
access-list in2 remark eng-to-plc_#1
access-list in2 extended permit object-group ICS object-group eng-all object plc-net log
! Warning: rule 3: disabled in the source
access-list in2 remark disabled-rdp_#3
access-list in2 remark Ark: written inactive [rule 3]
access-list in2 extended permit object RDP any4 object plc-net inactive
""")]


class Asa(unittest.TestCase):
    def test_paste_errors(self):
        bad = "access-list in2 extended permit object RDP any4 object plc-net inactive"
        echo = "ciscoasa(config)# " + bad
        out = errors.parse("asa", f"""
ciscoasa(config)# access-list in2 extended permit object-group ICS object-group eng-all object plc-net log
ERROR: specified object (eng-all) does not exist
{echo}
{" " * echo.index("inactive")}^
ERROR: % Invalid input detected at '^' marker.
ciscoasa(config)# access-list in2 remark eng-to-plc_#1
WARNING: <in2> found duplicate element
ciscoasa(config)# ! Warning: rule 3: disabled in the source
Cryptochecksum: 1234abcd 5678ef01
""", ASA)
        ref, inv, dup = out
        self.assertEqual((ref["line"], ref["kind"], ref["name"]), (3, "rule", "eng-to-plc_#1"))
        self.assertIn("eng-all does not exist", ref["reason"])
        self.assertEqual((inv["line"], inv["name"]), (7, "disabled-rdp_#3"))
        self.assertIn("(at 'inactive')", inv["reason"])            # the token under the '^'
        self.assertIn("disabled in the source", inv["mark"])
        self.assertEqual((dup["level"], dup["line"], dup["name"]), ("warning", 2, "eng-to-plc_#1"))
        self.assertIn("already exists", dup["reason"])


HW = [F("07-security-policy.txt", """
# Part 07-security-policy
system-view
security-policy
# Warning: destination h_203.0.113.10 (a NAT global address) left out: the rule already names the inside address
# Warning: renamed 'web in' to 'web_in'
 rule name web_in
  source-zone untrust
  destination-zone dmz
  destination-address address-set DMZ
  action permit
 quit
"""), F("08-nat.txt", "system-view\nnat-policy\n rule name snat\n  source-address address-set LAN\n quit\n")]


class Huawei(unittest.TestCase):
    def test_paste_errors(self):
        out = errors.parse("huawei", """
<USG6650> system-view
Enter system view, return user view with Ctrl+Z.
[USG6650] security-policy
[USG6650-policy-security] rule name web_in
[USG6650-policy-security-rule-web_in] destination-zone dmz
Error: The zone does not exist.
[USG6650-policy-security-rule-web_in] destination-address address-set DMZ
Error: The address set does not exist.
[USG6650-policy-security-rule-web_in] action permit
[USG6650-policy-security-rule-web_in] actoin permit
                                      ^
Error: Unrecognized command found at '^' position.
[USG6650] nat-policy
[USG6650-policy-nat] rule name snat
[USG6650-policy-nat-rule-snat] source-address address-set LAN
Error: The address set does not exist.
""", HW)
        zone, aset, typo, nat = out
        self.assertEqual((zone["file"], zone["line"], zone["kind"], zone["name"]), ("07-security-policy.txt", 8, "rule", "web_in"))
        self.assertIn("dmz does not exist", zone["reason"])
        self.assertIn("left out: the rule", zone["mark"])          # this rule's own marks, all of them
        self.assertIn("renamed", zone["mark"])
        self.assertIn("DMZ does not exist", aset["reason"])
        self.assertIsNone(typo["line"])                            # not a line of the output
        self.assertIn("(at 'actoin')", typo["reason"])
        self.assertEqual((nat["file"], nat["kind"], nat["name"]), ("08-nat.txt", "nat", "snat"))


SW = [F("07-access-rules.txt", """
# Part 07-access-rules
# Warning: rule 2: destinations written as group web_dst
access-rule ipv4 from WAN to DMZ action allow source address any service group WEB-SVCS destination address group web_dst
    name web-in
    priority manual 1
    enable
    exit
"""), F("03-address-objects.txt", "address-object ipv4 WEB\n    host 10.0.0.1\n    zone DMZ\n    exit\n")]


class SonicWall(unittest.TestCase):
    def test_paste_errors(self):
        out = errors.parse("sonicwall", """
admin@C0EAE4> configure
config(C0EAE4)# access-rule ipv4 from WAN to DMZ action allow source address any service group WEB-SVCS destination address group web_dst
% No matching command found.
config(C0EAE4)# address-object ipv4 WEB
% Already exists.
config(C0EAE4)# commit
% Applying changes...
% Changes made.
""", SW)
        rule, dup = out
        self.assertEqual((rule["line"], rule["kind"], rule["name"]), (3, "rule", "web-in"))
        self.assertIn("firmware does not accept", rule["reason"])
        self.assertIn("opens an object", rule["fix"])
        self.assertIn("web_dst", rule["mark"])
        self.assertEqual((dup["file"], dup["line"], dup["kind"], dup["name"]), ("03-address-objects.txt", 1, "address", "WEB"))
        self.assertIn("already exists", dup["reason"])


SOPHOS = [F("Entities.xml", """
<?xml version="1.0" encoding="UTF-8"?>
<Configuration APIVersion="2105.1" IPS_CAT_VER="0">
  <IPHost transactionid="">
    <Name>WEB</Name>
    <IPFamily>IPv4</IPFamily>
  </IPHost>
  <IPHost transactionid="">
    <Name>APP &amp; DB</Name>
  </IPHost>
  <!-- Ark: Warning: rule 2 'web-in': destination zone taken from the routing table -->
  <FirewallRule transactionid="">
    <Name>web-in</Name>
  </FirewallRule>
</Configuration>
"""), F("sophos-import.tar", b"\0" * 10)]


class Sophos(unittest.TestCase):
    def test_api_response(self):
        out = errors.parse("sophos", """<?xml version="1.0" encoding="UTF-8"?>
<Response APIVersion="2100.1" IPS_CAT_VER="1">
  <Login>
    <status>Authentication Successful</status>
  </Login>
  <IPHost transactionid="">
    <Status code="200">Configuration applied successfully.</Status>
  </IPHost>
  <IPHost transactionid="">
    <Status code="502">Message.IPHostRecordExists</Status>
  </IPHost>
  <FirewallRule transactionid="">
    <Status code="500">Operation could not be performed on Entity.</Status>
  </FirewallRule>
</Response>""", SOPHOS)
        dup, rule = out
        self.assertEqual((dup["line"], dup["kind"], dup["name"]), (7, "address", "APP & DB"))   # the 2nd IPHost
        self.assertIn("APP & DB already exists", dup["reason"])     # a message key, read through the code
        self.assertEqual((rule["line"], rule["kind"], rule["name"]), (11, "rule", "web-in"))
        self.assertIn("apiparser.log", rule["fix"])
        self.assertIn("routing table", rule["mark"])

    def test_login_failure_and_import_log(self):
        out = errors.parse("sophos", """
<Response><Login><status>Authentication Failure</status></Login></Response>
'WEB' The name already exists
Import finished
""", SOPHOS)
        login, name, other = out
        self.assertEqual(login["level"], "error")
        self.assertEqual((name["line"], name["name"]), (4, "WEB"))
        self.assertEqual(other["level"], "unmatched")


class General(unittest.TestCase):
    def test_vendor_bytes_empty_and_ledger(self):
        with self.assertRaises(ValueError):
            errors.parse("checkpoint", "x", [])
        self.assertEqual(errors.parse("asa", b"", []), [])
        led = [{"kind": "address", "name": "eng-all", "status": "skipped", "reason": "geo object, no ASA equivalent",
                "action": "", "target": ""}]
        e = errors.parse("asa", b"ciscoasa(config)# access-list in2 extended permit object-group ICS object-group eng-all "
                                b"object plc-net log\nERROR: specified object (eng-all) does not exist\n", ASA, led)[0]
        self.assertIn("ledger: address eng-all skipped: geo object", e["fix"])

    def test_every_line_kept(self):
        text = "FGT (DMZ) # set member \"WEB\" \"APP\"\nfirst odd line\nentry not found in datasource\nCommand fail.\n" \
               "second odd line\n"
        raw = "\n".join(e["raw"] for e in errors.parse("fortigate", text, FGT))
        for t in ("first odd line", "entry not found", "Command fail.", "second odd line"):
            self.assertIn(t, raw)

    def test_real_writer_output(self):
        import migrate
        with open(os.path.join(HERE, "fixtures", "asa", "asa98-dc-synthetic.cfg"), encoding="utf-8") as f:
            m = migrate.read("asa", f.read())
        out = migrate.run(m, "huawei", migrate.default_ifmap(m, "huawei", migrate.DEFAULT_PORTS["huawei"], suggest=True))
        part = next(f for f in out["files"] if f["name"].endswith("security-policy.txt"))
        lines = part["content"].splitlines()
        i = next(i for i, s in enumerate(lines) if s.strip().startswith("destination-address address-set "))
        rule = next(s.split()[-1] for s in reversed(lines[:i]) if s.startswith(" rule name "))
        e = errors.parse("huawei", f"[USG-policy-security-rule-{rule}] {lines[i].strip()}\n"
                                   "Error: The address set does not exist.\n", out["files"], out["ledger"])[0]
        self.assertEqual((e["file"], e["line"], e["kind"], e["name"]), (part["name"], i + 1, "rule", rule))
        self.assertIn("does not exist", e["reason"])
        # a line two rules share: the prompt's rule name picks the second copy, not the first
        seen = {}
        for j, s in enumerate(lines):
            if s.startswith(" rule name "):
                cur = s.split()[-1]
            elif s.startswith("  ") and s.strip() not in ("action permit", "action deny"):
                seen.setdefault(s.strip(), []).append((j, cur))
        k, ((_, r1), (j2, r2)) = next((k, v[:2]) for k, v in seen.items() if len(v) > 1 and v[0][1] != v[1][1])
        e = errors.parse("huawei", f"[USG-policy-security-rule-{r2}] {k}\nError: failed.\n", out["files"])[0]
        self.assertEqual((e["line"], e["name"]), (j2 + 1, r2))

    def test_prompt_context_picks_the_object(self):
        e = ONE(errors.parse("fortigate", "FGT (APP) # set subnet 10.0.0.1 255.255.255.255\nCommand fail. Return code -651\n"
                                          "FGT (APP) # next\nCommand fail. Return code -61\n", FGT))
        self.assertEqual([(x["file"], x["line"], x["name"]) for x in e],
                         [("04-firewall-address.txt", 7, "APP"), ("04-firewall-address.txt", 8, "APP")])
        e = ONE(errors.parse("fortigate", "FGT (address) # set subnet 10.0.0.1 255.255.255.255\nCommand fail. Return code "
                                          "-651\n", FGT))[0]           # no object in the prompt: the first copy
        self.assertEqual((e["line"], e["name"]), (4, "WEB"))

    def test_secrets_masked_everywhere(self):
        cases = [("fortigate", "FGT (x) # set psksecret SuperSecret123\nvalue parse error before 'SuperSecret123'\n"
                               "Command fail. Return code -651\n", "SuperSecret123"),
                 ("fortigate", '>>> "set" "psksecret" "SuperSecret123" @ root.vpn.ipsec.phase1-interface.x:command parse '
                               'error (error -61)\n', "SuperSecret123"),
                 ("asa", "asa(config)# username admin password 7 0822455D0A16\nERROR: bad\n", "0822455D0A16"),
                 ("asa", "asa(config-tunnel-ipsec)# ikev1 pre-shared-key 0 MySecretKey1\nERROR: bad 'MySecretKey1'\n",
                  "MySecretKey1"),
                 ("asa", "asa(config)# enable password 8 $8$abcDEF encrypted\nERROR: bad\n", "$8$abcDEF"),
                 ("huawei", "[USG-aaa] local-user admin password irreversible-cipher $1a$xyz\nError: bad\n", "$1a$xyz"),
                 ("paloalto", "admin@PA# set mgt-config users admin phash $1$abc\nInvalid syntax.\n", "$1$abc"),
                 ("sonicwall", "config(C0)# vpn psk MyKey99\n% Error bad\n", "MyKey99"),
                 ("sonicwall", "config(C0)# shared-secret Abc12345\n% Error: 'Abc12345' invalid\n", "Abc12345")]
        for v, text, secret in cases:
            for e in errors.parse(v, text):
                self.assertFalse([k for k in KEYS - {"line"} if secret in str(e[k])], (v, e))

    def test_sophos_answer_is_linear(self):
        import time
        t = time.time()
        errors.parse("sophos", '<Status code="500">' * 20000)
        errors.parse("sophos", "<IPHost>" * 20000 + "<Login><status>x" * 2000)
        self.assertLess(time.time() - t, 3)


if __name__ == "__main__":
    unittest.main()
