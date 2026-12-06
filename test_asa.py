"""Tests for asa.py (Cisco ASA reader/writer): python test_asa.py"""
import glob, json, os, re, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asa, model
from model import ANY

HERE = os.path.dirname(os.path.abspath(__file__))


def fixture_files(vendor, pat="*"):
    """Fixture files of one vendor, extra/ included (folders and .md notes left out)."""
    return sorted(f for f in glob.glob(os.path.join(HERE, "fixtures", vendor, "**", pat), recursive=True)
                  if os.path.isfile(f) and not f.endswith(".md"))


FIX = fixture_files("asa", "*.cfg")

SYN = r""": Saved
: Hardware:   ASA5516, 8192 MB RAM
ASA Version 9.12(4)
!
hostname fw-test
names
name 10.1.1.10 web-srv description Web server
name 10.9.0.0 lab-net
!
interface GigabitEthernet0/0
 description WAN uplink
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.248 standby 203.0.113.3
!
interface GigabitEthernet0/1
 no nameif
 no security-level
 no ip address
!
interface GigabitEthernet0/1.10
 vlan 10
 nameif inside
 security-level 100
 ip address 10.1.1.1 255.255.255.0
!
interface GigabitEthernet0/1.20
 vlan 20
 nameif users
 security-level 80
 ip address 10.2.0.1 255.255.0.0
!
interface GigabitEthernet0/2
 channel-group 1 mode active
 no nameif
interface GigabitEthernet0/3
 channel-group 1 mode active
 no nameif
interface Port-channel1
 nameif dmz
 security-level 50
 ip address 172.16.0.1 255.255.255.0
!
interface GigabitEthernet0/4
 shutdown
 nameif spare
 security-level 50
 ip address 192.168.99.1 255.255.255.0
!
interface Management0/0
 management-only
 nameif mgmt
 security-level 100
 ip address 192.168.1.1 255.255.255.0
!
interface GigabitEthernet0/5
 nameif isp2
 security-level 0
 ip address dhcp setroute
!
same-security-traffic permit intra-interface
!
time-range BIZ
 periodic weekdays 8:00 to 17:00
!
object network WEB
 host 10.1.1.10
object network WEB-PUB
 host 203.0.113.10
object network LAN
 subnet 10.1.1.0 255.255.255.0
object network USERS
 subnet 10.2.0.0 255.255.0.0
object network RNG
 range 10.1.1.50 10.1.1.60
object network FQ
 fqdn v4 updates.example.com
object network V6
 subnet 2001:db8::/64
object network DMZ-SRV
 host 172.16.0.10
 description dmz server
object network POOL
 range 203.0.113.4 203.0.113.5
object network DMZ-NET
 subnet 172.16.0.0 255.255.255.0
object network VPN-REMOTE
 subnet 192.168.50.0 255.255.255.0
object network LAB
 host lab-net
object service HTTP8080
 service tcp destination eq 8080
object service SRC-HI
 service tcp source range 1024 65535 destination eq https
object service DNS-BOTH
 service tcp-udp destination eq domain
object service PING
 service icmp echo
object service GRE
 service gre
object service P50
 service 50
object service SVC-80
 service tcp destination eq www
object-group network SERVERS
 network-object host web-srv
 network-object 172.16.0.0 255.255.255.0
 network-object object DMZ-SRV
 network-object 2001:db8::/64
 group-object NESTED
object-group network NESTED
 network-object host 10.1.1.20
object-group network ONLY6
 network-object 2001:db8:1::/64
object-group service WEB-PORTS tcp
 port-object eq www
 port-object range 8000 8100
object-group service TCPUDP-53 tcp-udp
 port-object eq domain
object-group service MIXED
 service-object tcp destination eq 443
 service-object udp destination eq 53
 service-object tcp-udp destination eq 88
 service-object icmp echo
 service-object object HTTP8080
 group-object WEB-PORTS
object-group protocol TCPUDP
 protocol-object tcp
 protocol-object udp
object-group icmp-type ICMP-OK
 icmp-object echo
 icmp-object echo-reply
 icmp-object unreachable
!
access-list OUTSIDE_IN remark Web to the server
access-list OUTSIDE_IN remark second remark line
access-list OUTSIDE_IN extended permit tcp any host web-srv eq www
access-list OUTSIDE_IN extended permit tcp any4 object WEB object-group WEB-PORTS
access-list OUTSIDE_IN extended permit object-group MIXED any object-group SERVERS
access-list OUTSIDE_IN extended permit icmp any any echo-reply
access-list OUTSIDE_IN extended permit icmp any4 any4 object-group ICMP-OK
access-list OUTSIDE_IN extended permit udp any eq 53 host 172.16.0.10 range 1024 65535 log informational interval 60
access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 lt 1024 inactive
access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 neq 25 time-range BIZ
access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 gt 1023 log disable
access-list OUTSIDE_IN extended permit object-group TCPUDP any host 172.16.0.10 eq domain
access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 eq kerberos
access-list OUTSIDE_IN extended permit tcp any any eq rdp
access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 object-group TCPUDP-53
access-list OUTSIDE_IN extended permit tcp any object FQ eq https
access-list OUTSIDE_IN extended permit ip any6 any6
access-list OUTSIDE_IN extended permit tcp any interface outside eq ssh
access-list OUTSIDE_IN extended permit gre any host 172.16.0.10
access-list OUTSIDE_IN extended deny ip 10.0.0.0 255.0.0.0 any log
access-list OUTSIDE_IN extended permit tcp any lab-net 255.255.0.0 eq ssh
access-list OUTSIDE_IN extended permit ip any object-group ONLY6
access-list OUTSIDE_IN extended permit tcp any 10.1.1.0 0.0.0.255 eq www
access-list INSIDE_IN extended permit ip object LAN any
access-list INSIDE_IN extended permit tcp object LAN host 10.1.1.99 eq www
access-list INSIDE_IN extended permit tcp user CORP\bob object LAN any eq https
access-list INSIDE_IN extended deny ip any 10.200.0.0 255.255.0.0
access-list INSIDE_IN extended permit tcp security-group name FOO any any eq https
access-list EGRESS extended deny tcp any any eq smtp
access-list EGRESS extended permit ip any any
access-list EGRESS extended deny ip any any
access-list VPN-ACL extended permit ip object LAN 192.168.50.0 255.255.255.0
access-list SPLIT standard permit 10.1.1.0 255.255.255.0
access-list UNUSED extended permit ip any any
access-group OUTSIDE_IN in interface outside
access-group INSIDE_IN in interface inside
access-group EGRESS out interface outside
!
object network WEB
 nat (inside,outside) static WEB-PUB service tcp www 8080
object network LAN
 nat (inside,outside) dynamic interface
object network USERS
 nat (users,outside) dynamic pat-pool POOL round-robin
object network DMZ-SRV
 nat (dmz,outside) static 203.0.113.6
object network DMZ-NET
 nat (dmz,outside) static 198.51.100.0
object network RNG
 nat (inside,outside) static 198.51.100.50
object network V6
 nat (inside,outside) static 2001:db8:9::
nat (inside,outside) source static LAN LAN destination static VPN-REMOTE VPN-REMOTE no-proxy-arp route-lookup
nat (inside,outside) after-auto source dynamic any interface
nat (dmz,outside) 1 source static DMZ-SRV WEB-PUB unidirectional
nat (inside,outside) source static WEB WEB-PUB inactive description test nat
nat (users,outside) source dynamic USERS POOL destination static VPN-REMOTE VPN-REMOTE
nat (outside,inside) source static any any destination static WEB-PUB WEB service HTTP8080 SVC-80
nat (inside,outside) source static UNDEFINED-OBJ WEB-PUB
!
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
route inside 10.9.0.0 255.255.0.0 10.1.1.254 1
route outside 198.18.0.0 255.254.0.0 203.0.113.1 5 track 1
route outside 0 0 203.0.113.9 1 tunneled
ipv6 route outside ::/0 2001:db8::1
!
crypto ipsec ikev1 transform-set TS esp-aes-256 esp-sha-hmac
crypto map MAP 10 match address VPN-ACL
crypto map MAP 10 set peer 198.51.100.77
crypto map MAP 10 set ikev1 transform-set TS
crypto map MAP 10 set pfs group5
crypto map MAP interface outside
crypto ikev1 policy 10
 authentication pre-share
 encryption aes-256
 hash sha
 group 5
 lifetime 86400
tunnel-group 198.51.100.77 type ipsec-l2l
tunnel-group 198.51.100.77 ipsec-attributes
 ikev1 pre-shared-key SECRETKEY123
username admin password abc123hash encrypted privilege 15
username bob password xyz pbkdf2 privilege 1
ssh 10.1.1.0 255.255.255.0 inside
http 192.168.1.0 255.255.255.0 mgmt
failover lan unit primary
router ospf 1
 network 10.1.1.0 255.255.255.0 area 0
some-weird-command foo
: end
"""

SHOW_ACL = """access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)
            alert-interval 300
access-list outside_in; 3 elements; name hash: 0x6892a938
access-list outside_in line 1 remark web servers
access-list outside_in line 2 extended permit tcp any object-group WEB eq www (hitcnt=4) 0x5d0fa8bb
  access-list outside_in line 2 extended permit tcp any host 10.1.1.10 eq www (hitcnt=2) 0x84cbe2a7
  access-list outside_in line 2 extended permit tcp any host 10.1.1.11 eq www (hitcnt=2) 0x9d3a7ef1
access-list outside_in line 3 extended deny ip any any (hitcnt=0) (inactive) 0x1d2f3a4b
"""

FTD = """NGFW Version 7.2.5
!
hostname ftd1
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 0
 ip address 10.1.1.1 255.255.255.0
object-group network FMC_INLINE_src_rule_268435457
 network-object 10.1.1.0 255.255.255.0
access-list CSM_FW_ACL_ remark rule-id 9998: PREFILTER POLICY: Default Tunnel and Priority Policy
access-list CSM_FW_ACL_ remark rule-id 9998: RULE: DEFAULT TUNNEL ACTION RULE
access-list CSM_FW_ACL_ advanced permit ipinip any any rule-id 9998
access-list CSM_FW_ACL_ remark rule-id 268435457: ACCESS POLICY: Pol - Mandatory
access-list CSM_FW_ACL_ remark rule-id 268435457: L7 RULE: Allow_Web
access-list CSM_FW_ACL_ advanced permit tcp ifc inside object-group FMC_INLINE_src_rule_268435457 ifc outside any eq www rule-id 268435457 event-log flow-end
access-list CSM_FW_ACL_ remark rule-id 268435458: L4 RULE: Block_Telnet
access-list CSM_FW_ACL_ advanced deny tcp any any eq telnet rule-id 268435458 event-log flow-start
access-list CSM_FW_ACL_ advanced trust tcp ifc inside any ifc outside any eq ssh rule-id 268435459
access-list CSM_FW_ACL_ advanced deny ip any any rule-id 268434432 event-log flow-start
access-group CSM_FW_ACL_ global
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""

PRE83 = """ASA Version 8.2(5)
hostname old
interface Ethernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
interface Ethernet0/1
 nameif inside
 security-level 100
 ip address 10.1.1.1 255.255.255.0
access-list outside_in extended permit tcp any host 203.0.113.10 eq www
access-list outside_in permit tcp any host 10.1.1.10 eq https
access-group outside_in in interface outside
global (outside) 1 interface
nat (inside) 1 0.0.0.0 0.0.0.0
static (inside,outside) 203.0.113.10 10.1.1.10 netmask 255.255.255.255
"""


def rd(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def by_id(m):
    return {r["id"]: r for r in m["rules"]}


def svcdef(m, name):
    return next(s for s in m["services"] if s["name"] == name)


def msgs(m, level=None):
    return [n["msg"] for n in m["notes"] if level is None or n["level"] == level]


def ident_map(m):
    return {i["name"]: {"port": i["physical_port"], "nameif": i["name"], "level": i["level"]}
            for i in m["interfaces"] if i["level"] is not None}


class Detect(unittest.TestCase):
    def test_fixtures_detected(self):
        for f in FIX:
            self.assertTrue(asa.detect(rd(f)), f)
        self.assertTrue(asa.detect(SHOW_ACL))
        self.assertTrue(asa.detect(FTD))
        self.assertTrue(asa.detect(SYN.encode()))

    def test_other_vendors_rejected(self):
        self.assertFalse(asa.detect("#config-version=FG100E-7.0.12\nconfig system global\nend\n"))
        self.assertFalse(asa.detect("<?xml version='1.0'?><Configuration></Configuration>"))
        for f in fixture_files("fortigate") + fixture_files("sophos"):
            self.assertFalse(asa.detect(rd(f)), f)


class Fixtures(unittest.TestCase):
    """Every public fixture reads cleanly, round-trips through write() and reads back."""

    def test_all_fixtures(self):
        for f in FIX:
            with self.subTest(f=os.path.basename(f)):
                text = rd(f)
                m = asa.read(text)
                self.assertEqual(model.validate(m), [])
                self.assertFalse([n for n in m["notes"] if n["area"] == "Check"])
                self.assertNotIn("PLACEHOLDER", json.dumps(m))
                out = asa.write(m, {"ifmap": ident_map(m)})
                self.assertFalse([n for n in out["notes"] if n["area"] == "Check"], out["notes"])
                f0 = out["files"][0]
                self.assertEqual(f0["kind"], "script")
                m2 = asa.read(f0["content"])
                self.assertEqual(model.validate(m2), [])
                self.assertFalse([n for n in m2["notes"] if n["level"] == "error"], msgs(m2, "error"))

    def test_nat_count_matches_nat_lines(self):
        """Note 13 test 3: split object-NAT blocks merged; one model NAT per parsed 'nat' line."""
        for f in FIX:
            text = rd(f)
            m = asa.read(text)
            lines = len(re.findall(r"^\s*nat ", text, re.M))
            failed = len([x for x in msgs(m) if "not converted (" in x and "nat" in x.lower()])
            self.assertEqual(len(m["nat"]) + failed, lines, os.path.basename(f))

    def test_split_object_blocks(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa98-dc-synthetic.cfg")))
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual(a["WEB-REAL"]["value"], "10.60.0.10")             # value from block 1
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual(n["WEB-REAL-nat"]["kind"], "static")               # NAT from block 2
        self.assertEqual(a[n["WEB-REAL-nat"]["orig_dst"]]["value"], "203.0.113.10")
        self.assertEqual(n["INSIDE-NET-nat"]["trans_src"], "interface")

    def test_dc_rules(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa98-dc-synthetic.cfg")))
        r = by_id(m)
        self.assertEqual(r["OUTSIDE_IN:2"]["services"], ["WEB-SVCS"])
        self.assertEqual(r["OUTSIDE_IN:2"]["dst_if"], ["dmz"])
        self.assertEqual(r["OUTSIDE_IN:2"]["comment"], "Public web to DMZ (real IPs, ASA 8.3+)")
        self.assertEqual(r["OUTSIDE_IN:4"]["schedule"], "BUSINESS_HOURS")
        # model.py: rules name the PUBLIC address of DNAT'ed traffic; the real one stays (ASA also routes to it)
        self.assertEqual(r["OUTSIDE_IN:2"]["dst"], ["DMZ-SERVERS", "h_203.0.113.10", "h_203.0.113.11"])
        self.assertEqual(r["OUTSIDE_IN:4"]["dst"], ["APP-REAL", "h_203.0.113.11"])
        self.assertEqual(r["DMZ_IN:2"]["dst"], ["INSIDE-NET"])
        out = asa.write(m, {"ifmap": ident_map(m)})["files"][0]["content"]
        self.assertIn("access-list outside_access_in extended permit object-group WEB-SVCS any4 object-group "
                      "DMZ-SERVERS\n", out)                                    # writer maps public back to real
        self.assertEqual((r["OUTSIDE_IN:8"]["src"], r["OUTSIDE_IN:8"]["dst"]), (["any6"], ["any6"]))   # any6 rule kept
        self.assertEqual(r["PARTNER_IN:2"]["services"], ["ROUTING-PROTOS"])
        self.assertEqual(r["GLOBAL_POLICY:2"]["src_if"], [ANY])
        ids = [x["id"] for x in m["rules"]]
        self.assertLess(ids.index("DMZ_IN:3"), ids.index("GLOBAL_POLICY:2"))   # global after interface ACLs

    def test_stig_out_acl_and_v6(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa95-stig-fw.cfg")))
        r = by_id(m)
        out = [x for x in m["rules"] if x["id"].startswith("ACL_GRAY_MGMT_OUT")]
        self.assertEqual([x["enabled"] for x in out], [True, False, False])   # leading deny kept, rest disabled
        self.assertEqual(out[0]["dst_if"], ["MGMT"])
        self.assertEqual(m["rules"][0]["id"], "ACL_GRAY_MGMT_OUT:1")          # outbound ACL first
        self.assertNotIn("ACL_OUTSIDE_IN:4", r)                               # to-the-box 'interface OUTSIDE'
        g = {x["name"]: x for x in m["addr_groups"]}
        self.assertEqual(len(g["OBJG_FMC"]["members"]), 4)                    # IPv6 members kept (IPv6 round)
        self.assertIn("2001:c5fc:ffff:2222::31", [a["value"] for a in m["addresses"] if a["name"] in g["OBJG_FMC"]["members"]])
        self.assertEqual(svcdef(m, "tcp_49")["dst"], [[49, 49]])              # tacacs
        self.assertTrue(any("ACL_GRAY_MGMT_OUT" in x and "DISABLED" in x for x in msgs(m, "error")))

    def test_batfish_service_objects(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa-batfish-objects-groups-acl.cfg")))
        s = svcdef(m, "OS_TCPUDP")
        self.assertEqual((s["proto"], s["src"], s["dst"]), ("tcp-udp", [[65535, 65535]], [[1, 65535]]))
        g = {x["name"]: x for x in m["svc_groups"]}
        mem = [svcdef(m, x) for x in g["OGS1"]["members"] if x != "OS_TCPUDP"]
        self.assertIn([[1236, 1236]], [x["dst"] for x in mem])                # 'source eq 3 eq 1236'
        self.assertIn([[3020, 3020]], [x["src"] for x in mem])                # cifs
        self.assertNotIn("OGS_UNDEF_OS", g)                                   # dangling -> empty -> left out
        self.assertTrue(any("OS_UNDEFINED" in x for x in msgs(m)))
        ag = {x["name"]: x for x in m["addr_groups"]}
        self.assertEqual(len(ag["mixed_group"]["members"]), 2)

    def test_twice_static_fixture(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa-batfish-nat-twice-static.cfg")))
        kinds = [n["kind"] for n in m["nat"]]
        self.assertIn("identity", kinds)                                      # source static any any
        self.assertTrue(any("undef-source-real" in x for x in msgs(m, "error")))
        self.assertEqual(m["nat"][-1]["comment"], "twice NAT after-auto Static Twice NAT")  # section 3 last

    def test_object_nat_inline_ip_keeps_size(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa-batfish-nat-object-mixed.cfg")))
        a = {x["name"]: x for x in m["addresses"]}
        n = {x["name"]: x for x in m["nat"]}
        self.assertEqual(a[n["source-subnet24-nat"]["orig_dst"]]["value"], "192.168.5.0/24")
        self.assertEqual(n["source-real-nat"]["trans_src"], "source-mapped-3")
        self.assertEqual(n["source-subnet29-nat"]["in_if"], ANY)              # 'nat static' without interfaces
        statics = [x for x in m["nat"] if "object NAT" in x["comment"]]
        self.assertEqual(statics[-1]["kind"], "snat")                         # object NAT: static before dynamic

    def test_lab_vpn_summary(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures/asa/asa922-lab-main.cfg")))
        v = m["vpns"][0]
        self.assertEqual((v["peer"], v["ike"], v["interface"], v["psk"]), ("172.25.1.2", 2, "outside", True))
        self.assertEqual(v["p2"], ["aes-256-sha-256"])
        self.assertEqual(v["remote"], ["10.2.0.0/16", "172.16.2.0/24"])
        self.assertEqual(m["nat"][0]["kind"], "identity")


class Synthetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = asa.read(SYN)
        cls.r = by_id(cls.m)

    def test_valid_and_secret_free(self):
        self.assertEqual(model.validate(self.m), [])
        s = json.dumps(self.m)
        for secret in ("SECRETKEY123", "abc123hash", "xyz"):
            self.assertNotIn(secret, s)
        self.assertEqual(self.m["users"], ["admin", "bob"])
        self.assertEqual((self.m["hostname"], self.m["model"], self.m["version"]), ("fw-test", "ASA", "9.12(4)"))

    def test_interfaces(self):
        i = {x["name"]: x for x in self.m["interfaces"]}
        self.assertEqual((i["inside"]["kind"], i["inside"]["vlan"], i["inside"]["parent"], i["inside"]["physical_port"]),
                         ("vlan", 10, "GigabitEthernet0/1", "GigabitEthernet0/1.10"))
        self.assertEqual(i["dmz"]["kind"], "aggregate")
        self.assertEqual(i["dmz"]["members"], ["GigabitEthernet0/2", "GigabitEthernet0/3"])
        self.assertEqual((i["outside"]["ip"], i["outside"]["level"], i["outside"]["role"], i["outside"]["description"]),
                         ("203.0.113.2/29", 0, "wan", "WAN uplink"))
        self.assertFalse(i["spare"]["enabled"])
        self.assertEqual(i["isp2"]["mode"], "dhcp")
        self.assertEqual(i["inside"]["access"], ["ssh"])
        self.assertEqual(i["mgmt"]["access"], ["https"])
        self.assertIsNone(i["GigabitEthernet0/1"]["level"])
        self.assertTrue(any("standby" in x for x in msgs(self.m)))

    def test_names_substitution(self):
        r = self.r["OUTSIDE_IN:3"]
        self.assertEqual(r["dst"][0], "h_10.1.1.10")
        self.assertEqual(r["comment"], "Web to the server / second remark line")
        a = {x["name"]: x for x in self.m["addresses"]}
        self.assertEqual(a["LAB"]["value"], "10.9.0.0")
        self.assertIn("h_10.1.1.10", {x["name"]: x for x in self.m["addr_groups"]}["SERVERS"]["members"])
        self.assertEqual(self.r["OUTSIDE_IN:21"]["dst"], ["n_10.9.0.0_16"])

    def test_objects(self):
        a = {x["name"]: x for x in self.m["addresses"]}
        self.assertEqual((a["RNG"]["type"], a["RNG"]["value"]), ("range", "10.1.1.50-10.1.1.60"))
        self.assertEqual((a["FQ"]["type"], a["FQ"]["value"]), ("fqdn", "updates.example.com"))
        self.assertEqual((a["V6"]["type"], a["V6"]["value"]), ("subnet", "2001:db8::/64"))     # IPv6 round
        self.assertEqual(a["DMZ-SRV"]["comment"], "dmz server")
        g = {x["name"]: x for x in self.m["addr_groups"]}
        self.assertEqual(g["SERVERS"]["members"], ["h_10.1.1.10", "n_172.16.0.0_24", "DMZ-SRV", "n_2001_db8___64", "NESTED"])
        self.assertEqual(g["ONLY6"]["members"], ["n_2001_db8_1___64"])
        self.assertEqual(svcdef(self.m, "DNS-BOTH")["proto"], "tcp-udp")
        self.assertEqual(svcdef(self.m, "PING")["icmp_type"], 8)
        self.assertEqual((svcdef(self.m, "GRE")["proto"], svcdef(self.m, "GRE")["ipproto"]), ("ip", 47))
        self.assertEqual(svcdef(self.m, "P50")["ipproto"], 50)
        self.assertEqual(svcdef(self.m, "SRC-HI")["src"], [[1024, 65535]])
        sg = {x["name"]: x for x in self.m["svc_groups"]}
        self.assertEqual(len(sg["MIXED"]["members"]), 6)
        self.assertEqual(svcdef(self.m, sg["MIXED"]["members"][2])["proto"], "tcp-udp")
        self.assertEqual([svcdef(self.m, x)["icmp_type"] for x in sg["ICMP-OK"]["members"]], [8, 0, 3])

    def test_port_operators(self):
        r = self.r
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:9"]["services"][0])["dst"], [[1, 1023]])          # lt
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:10"]["services"][0])["dst"], [[1, 24], [26, 65535]])  # neq
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:11"]["services"][0])["dst"], [[1024, 65535]])      # gt
        s = svcdef(self.m, r["OUTSIDE_IN:8"]["services"][0])
        self.assertEqual((s["proto"], s["src"], s["dst"]), ("udp", [[53, 53]], [[1024, 65535]]))
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:13"]["services"][0])["dst"], [[750, 750]])          # kerberos
        self.assertNotIn("OUTSIDE_IN:14", r)                                                             # 'rdp'
        self.assertTrue(any("OUTSIDE_IN:14" in x and "rdp" in x for x in msgs(self.m, "error")))

    def test_service_forms(self):
        r = self.r
        self.assertEqual(r["OUTSIDE_IN:4"]["services"], ["WEB-PORTS"])                  # typed group kept by name
        self.assertEqual(r["OUTSIDE_IN:5"]["services"], ["MIXED"])
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:6"]["services"][0])["icmp_type"], 0)
        self.assertEqual(r["OUTSIDE_IN:7"]["services"], ["ICMP-OK"])
        p = [svcdef(self.m, x)["proto"] for x in r["OUTSIDE_IN:12"]["services"]]       # protocol group + port
        self.assertEqual(p, ["tcp", "udp"])
        s = svcdef(self.m, r["OUTSIDE_IN:15"]["services"][0])                           # tcp-udp group in tcp ACE
        self.assertEqual((s["proto"], s["dst"]), ("tcp", [[53, 53]]))
        self.assertEqual(svcdef(self.m, r["OUTSIDE_IN:19"]["services"][0])["ipproto"], 47)

    def test_options(self):
        r = self.r
        self.assertTrue(r["OUTSIDE_IN:8"]["log"])
        self.assertFalse(r["OUTSIDE_IN:9"]["enabled"])
        self.assertEqual(r["OUTSIDE_IN:10"]["schedule"], "BIZ")
        self.assertTrue(any("BIZ" in x and "periodic weekdays" in x for x in msgs(self.m)))
        self.assertFalse(r["OUTSIDE_IN:11"]["log"])
        self.assertEqual(r["OUTSIDE_IN:20"]["action"], "deny")
        self.assertEqual(r["OUTSIDE_IN:20"]["line"], 20)

    def test_left_out_with_notes(self):
        self.assertNotIn("OUTSIDE_IN:18", self.r)                                       # to the box itself
        self.assertTrue(any("OUTSIDE_IN:18" in x and "own interface" in x for x in msgs(self.m)))
        self.assertEqual((self.r["OUTSIDE_IN:17"]["src"], self.r["OUTSIDE_IN:17"]["dst"]), (["any6"], ["any6"]))  # IPv6 kept
        self.assertEqual(self.r["OUTSIDE_IN:22"]["dst"], ["ONLY6"])
        r = self.r["OUTSIDE_IN:23"]                                                      # F5: kept disabled, dst any
        self.assertEqual((r["enabled"], r["dst"]), (False, [ANY]))
        self.assertIn("netmask", r["disabled_why"])
        self.assertFalse(self.r["INSIDE_IN:5"]["enabled"])                               # security-group
        self.assertEqual(self.r["INSIDE_IN:3"]["users"], ["CORP\\bob"])
        self.assertTrue(any("UNUSED" in x for x in msgs(self.m, "info")))

    def test_destination_interfaces(self):
        r = self.r
        self.assertEqual(r["OUTSIDE_IN:3"]["dst_if"], ["inside"])
        self.assertTrue(r["OUTSIDE_IN:3"]["guessed"])
        self.assertEqual(r["OUTSIDE_IN:5"]["dst_if"], ["inside", "dmz", "outside"])      # two nets + IPv6 via ::/0
        # any: mode A, no mgmt/spare/same level; outside itself too: the config permits intra-interface (hairpin)
        self.assertEqual(r["OUTSIDE_IN:6"]["dst_if"], ["outside", "inside", "users", "dmz"])
        self.assertEqual(r["OUTSIDE_IN:21"]["dst_if"], ["inside"])                       # static route
        self.assertEqual(r["INSIDE_IN:2"]["dst_if"], ["inside"])                         # intra-interface permitted
        self.assertEqual(r["INSIDE_IN:4"]["dst_if"], ["outside"])                        # default route
        self.assertEqual(r["OUTSIDE_IN:16"]["dst_if"], ["outside", "inside", "users", "dmz"])   # FQDN: as any
        self.assertTrue(any("OUTSIDE_IN:16" in x and "FQDN" in x for x in msgs(self.m)))

    def test_order_and_out_acl(self):
        ids = [x["id"] for x in self.m["rules"]]
        self.assertEqual(ids[:3], ["EGRESS:1", "EGRESS:2", "EGRESS:3"])
        e = [self.r[x] for x in ids[:3]]
        self.assertEqual([x["enabled"] for x in e], [True, False, False])
        self.assertEqual((e[0]["src_if"], e[0]["dst_if"], e[0]["guessed"]), ([ANY], ["outside"], False))
        self.assertLess(ids.index("OUTSIDE_IN:3"), ids.index("INSIDE_IN:1"))

    def test_implicit_permit_note_and_option(self):
        self.assertTrue(any("users" in x and "no inbound ACL" in x for x in msgs(self.m, "warn")))
        self.assertFalse([x for x in self.m["rules"] if x["id"].startswith("implicit")])
        m = asa.read(SYN, opts={"implicit_permit": True})
        imp = [x for x in m["rules"] if x["id"].startswith("implicit")]
        self.assertEqual([(x["src_if"], x["dst_if"]) for x in imp],
                         [(["users"], ["outside", "dmz", "isp2"]), (["dmz"], ["outside", "isp2"])])
        self.assertEqual(m["rules"][-1]["id"], "implicit:dmz")

    def test_nat(self):
        n = {x["name"]: x for x in self.m["nat"]}
        a = {x["name"]: x for x in self.m["addresses"]}
        w = n["WEB-nat"]
        self.assertEqual((w["kind"], w["orig_dst"], w["orig_port"], w["trans_dst"], w["trans_port"], w["in_if"],
                          w["out_if"]), ("dnat", "WEB-PUB", "8080", "WEB", "80", "outside", "inside"))
        self.assertEqual((n["LAN-nat"]["kind"], n["LAN-nat"]["trans_src"]), ("snat", "interface"))
        self.assertEqual(n["USERS-nat"]["trans_src"], "POOL")
        self.assertEqual(a["POOL"]["pool"], "overload")                            # pat-pool wins over dynamic use
        # a port forward untranslates only its port: the public address gets a copy of the rule limited to it (real
        # port 80, as ASA/FortiGate rules match), right after the rule; never the rule's other services
        self.assertEqual(self.r["OUTSIDE_IN:3"]["dst"], ["h_10.1.1.10"])
        ids = [x["id"] for x in self.m["rules"]]
        pf = self.m["rules"][ids.index("OUTSIDE_IN:3") + 1]
        self.assertEqual((pf["id"], pf["dst"], pf["src_if"]), ("OUTSIDE_IN:3+WEB-PUB", ["WEB-PUB"], ["outside"]))
        self.assertEqual([(s["proto"], s["dst"]) for s in self.m["services"] if s["name"] in pf["services"]],
                         [("tcp", [[80, 80]])])
        self.assertEqual(a[n["DMZ-NET-nat"]["orig_dst"]]["value"], "198.51.100.0/24")
        self.assertEqual(a[n["RNG-nat"]["orig_dst"]]["value"], "198.51.100.50-198.51.100.60")
        self.assertTrue(any("V6" in x and "IPv6" in x for x in msgs(self.m)))
        twice = [x for x in self.m["nat"] if x["comment"].startswith("twice")]
        k = [x["kind"] for x in twice]
        self.assertEqual(k[0], "identity")                                         # section 1 first
        self.assertEqual(twice[-1]["comment"], "twice NAT after-auto")            # section 3 last
        uni = next(x for x in twice if x["orig_src"] == "DMZ-SRV")
        self.assertEqual((uni["kind"], uni["trans_src"]), ("snat", "WEB-PUB"))
        off = next(x for x in twice if "test nat" in x["comment"])
        self.assertFalse(off["enabled"])
        scoped = next(x for x in twice if x["orig_src"] == "USERS")
        self.assertEqual((scoped["kind"], scoped["orig_dst"], scoped["trans_src"]), ("snat", "VPN-REMOTE", "POOL"))
        dn = next(x for x in twice if x["kind"] == "dnat")
        self.assertEqual((dn["orig_dst"], dn["trans_dst"], dn["orig_port"], dn["trans_port"]), ("WEB-PUB", "WEB", "80", "8080"))
        self.assertTrue(any("UNDEFINED-OBJ" in x for x in msgs(self.m, "error")))

    def test_routes_vpn_misc(self):
        rt = self.m["routes"]
        self.assertEqual([(x["dst"], x["interface"], x["distance"]) for x in rt],
                         [("0.0.0.0/0", "outside", 1), ("10.9.0.0/16", "inside", 1), ("198.18.0.0/15", "outside", 5),
                          ("::/0", "outside", 1)])
        self.assertEqual(rt[2]["comment"], "track 1")
        self.assertTrue(any("Tunneled" in x for x in msgs(self.m)))
        v = self.m["vpns"][0]
        self.assertEqual((v["name"], v["peer"], v["ike"], v["p1"], v["dh"], v["p2"], v["local"], v["remote"], v["psk"]),
                         ("MAP-10", "198.51.100.77", 1, ["aes-256-sha"], ["5"], ["esp-aes-256-esp-sha-hmac"],
                          ["10.1.1.0/24"], ["192.168.50.0/24"], True))
        for word in ("Failover", "Dynamic routing", "some-weird-command"):
            self.assertTrue(any(word in x for x in msgs(self.m)), word)


class OtherInputs(unittest.TestCase):
    def test_show_access_list(self):
        m = asa.read(SHOW_ACL)
        self.assertEqual(model.validate(m), [])
        self.assertEqual([r["id"] for r in m["rules"]], ["outside_in.1:2", "outside_in.2:2", "outside_in:3"])
        self.assertEqual(m["rules"][0]["dst"], ["h_10.1.1.10"])
        self.assertEqual(m["rules"][0]["comment"], "web servers")
        self.assertFalse(m["rules"][2]["enabled"])
        self.assertEqual(m["rules"][0]["src_if"], [ANY])
        self.assertTrue(any("show access-list" in x for x in msgs(m)))

    def test_ftd(self):
        m = asa.read(FTD)
        self.assertEqual(model.validate(m), [])
        self.assertEqual(m["model"], "FTD")
        r = {x["name"]: x for x in m["rules"]}
        web = r["Allow_Web"]
        self.assertEqual((web["src_if"], web["dst_if"], web["guessed"], web["enabled"], web["log"]),
                         (["inside"], ["outside"], False, False, True))
        self.assertTrue(any("Allow_Web" in x and "Snort" in x for x in msgs(m, "error")))
        self.assertEqual(r["Block_Telnet"]["action"], "deny")
        self.assertTrue(r["Block_Telnet"]["enabled"])
        self.assertEqual(r["CSM_FW_ACL_-9"]["action"], "accept")                       # trust
        self.assertEqual(r["CSM_FW_ACL_-9"]["dst_if"], ["outside"])
        self.assertEqual(r["DEFAULT TUNNEL ACTION RULE"]["services"], ["ip_4"])         # ipinip
        self.assertTrue(any("LINA" in x for x in msgs(m)))

    def test_pre83(self):
        m = asa.read(PRE83)
        self.assertEqual(model.validate(m), [])
        self.assertTrue(any("older than 8.3" in x for x in msgs(m, "error")))
        self.assertEqual(len([x for x in msgs(m, "error") if "Pre-8.3 NAT" in x]), 3)
        self.assertEqual(m["nat"], [])
        self.assertEqual([r["id"] for r in m["rules"]], ["outside_in:2"])            # no 'extended' keyword ok
        self.assertTrue(any("outside_in:1" in x and "never match" in x for x in msgs(m)))

    def test_odd_input_never_raises(self):
        for junk in ("", "garbage\n\x00\xff", b"\xff\xfe\x00", "access-list X extended\naccess-list\nnat (",
                     "interface\n nameif\nobject network\n host\nroute outside\naccess-group A in interface",
                     "object-group service G tcp\n port-object eq nosuchport\n port-object range 5\n"):
            m = asa.read(junk)
            self.assertIsInstance(m["notes"], list)
            self.assertEqual(model.validate(m), [])


# ---- writer ----------------------------------------------------------------------------------------------------------
def fgt_like():
    """A FortiGate-shaped model: zones, rule NAT, a port-forward VIP (dnat, out_if any), schedules, profiles."""
    m = model.empty("fortigate", hostname="FGT-1")
    m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/29", role="wan"),
                       model.iface("port1", ip="10.0.0.1/24", role="lan"),
                       model.iface("port2", ip="10.0.1.1/24", role="lan"),
                       model.iface("dmz", ip="172.16.0.1/24", role="dmz"),
                       model.iface("vlan30", kind="vlan", vlan=30, parent="port1", ip="10.30.0.1/24", role="lan"),
                       model.iface("ssl.root", kind="tunnel")]
    m["zones"] = [{"name": "LANZ", "interfaces": ["port1", "port2"]}]
    m["addresses"] = [model.addr("LAN0", "subnet", "10.0.0.0/24"), model.addr("LAN1", "subnet", "10.0.1.0/24"),
                      model.addr("SRV", "host", "172.16.0.10"), model.addr("SRV-PUB", "host", "203.0.113.5"),
                      model.addr("GEO-CN", "geo", "CN"), model.addr("WILD", "fqdn", "*.example.com"),
                      model.addr("a very long address name that is far longer than the sixty four ASA limit ok", "host",
                                 "10.0.0.9"),
                      model.addr("RNG", "range", "10.0.0.50-10.0.0.60"), model.addr("POOL1", "range",
                                                                                    "203.0.113.3-203.0.113.4")]
    m["addr_groups"] = [{"name": "LANS", "members": ["LAN0", "LAN1"], "comment": ""},
                        {"name": "CYC1", "members": ["CYC2", "SRV"], "comment": ""},
                        {"name": "CYC2", "members": ["CYC1", "LAN0"], "comment": ""},
                        {"name": "BADG", "members": ["GEO-CN"], "comment": ""}]
    m["services"] = [model.svc("HTTP", "tcp", [[80, 80]]), model.svc("WEB2", "tcp", [[80, 80], [443, 443]]),
                     model.svc("DNS", "tcp-udp", [[53, 53]]), model.svc("PING", "icmp", icmp_type=8),
                     model.svc("GRE", "ip", ipproto=47), model.svc("ALL_TCP", "tcp", [[1, 65535]]),
                     model.svc("SRCP", "udp", [[500, 500]], [[500, 500]]), model.svc("ZERO", "tcp", [[0, 0]])]
    m["svc_groups"] = [{"name": "WEBG", "members": ["HTTP", "WEB2", "PING"], "comment": ""}]
    R = model.rule
    m["rules"] = [
        R("1", name="lan-out", src_if=["LANZ"], dst_if=["wan1"], src=["LANS"], services=[ANY], action="accept",
          nat=True, log=True),
        R("2", name="pub-web", src_if=["wan1"], dst_if=["dmz"], dst=["SRV-PUB"], services=["HTTP", "DNS"],
          action="accept", nat=True),
        R("3", src_if=[ANY], dst_if=[ANY], src=["GEO-CN"], action="deny"),
        R("4", src_if=["port1"], dst_if=["port2"], src=["LAN0", "RNG"], dst=["LAN1"], services=["WEBG", "DNS"],
          action="accept", schedule="workhours"),
        R("5", src_if=["dmz"], dst_if=["wan1"], services=["GRE", "SRCP"], action="reject", profiles={"av": "default"}),
        R("6", src_if=["ssl.root"], dst_if=["port1"], action="accept"),
        R("7", src_if=["port1"], dst_if=["port1"], action="accept", enabled=False),
        R("8", src_if=["port1"], dst_if=["wan1"], users=["bob"], action="accept"),
        R("9", src_if=["port1"], dst_if=["wan1"], dst=["CYC1"], services=["ALL_TCP"], action="accept"),
        R("10", src_if=["port1"], dst_if=["wan1"], src=["a very long address name that is far longer than the sixty "
                                                        "four ASA limit ok"], action="accept", src_negate=True),
        R("11", src_if=["port1"], dst_if=["LOCAL"], action="accept"),
        R("12", src_if=["port1"], dst_if=["wan1"], dst=["WILD"], action="accept"),
        R("13", src_if=["vlan30"], dst_if=["wan1"], src=["a very long address name that is far longer than the sixty "
                                                         "four ASA limit ok"], services=["ZERO"], action="accept"),
        R("14", src_if=["vlan30"], dst_if=["wan1"], src=["a very long address name that is far longer than the sixty "
                                                         "four ASA limit ok"], action="accept", nat=True, pool="POOL1"),
    ]
    m["nat"] = [model.nat("vip-web", "dnat", in_if="wan1", out_if=ANY, orig_dst="SRV-PUB", trans_dst="SRV",
                          proto="tcp", orig_port="80", trans_port="8080"),
                model.nat("vip-web2", "dnat", in_if="wan1", out_if=ANY, orig_dst="SRV-PUB", trans_dst="SRV",
                          proto="tcp-udp", orig_port="53", trans_port="53"),
                model.nat("vip-range", "dnat", in_if="wan1", out_if="dmz", orig_dst="SRV-PUB", trans_dst="SRV",
                          proto="tcp", orig_port="5000-5010", trans_port="5000-5010"),
                model.nat("snat-if", "snat", in_if="port1", out_if="wan1", orig_src="LAN0", trans_src="interface"),
                model.nat("snat-any", "snat", in_if="port1", out_if=ANY, orig_src="LAN0", trans_src="interface"),
                model.nat("snat-pool", "snat", in_if="port2", out_if="wan1", orig_src="LANS", trans_src="POOL1"),
                model.nat("snat-lit", "snat", in_if="port2", out_if="wan1", orig_src="LAN1", trans_src="203.0.113.6"),
                model.nat("ident", "identity", in_if="port1", out_if="wan1", orig_src="LAN0", orig_dst="LAN1"),
                model.nat("static1", "static", in_if="port1", out_if="wan1", orig_src="LAN0", trans_src="SRV-PUB"),
                model.nat("off", "snat", enabled=False, in_if="port1", out_if="wan1", orig_src="LAN0",
                          trans_src="interface"),
                model.nat("svc-snat", "snat", in_if="port1", out_if="wan1", orig_src="LAN0", trans_src="interface",
                          proto="tcp", orig_port="25")]
    m["routes"] = [model.route("0.0.0.0/0", "203.0.113.1", "wan1", 10), model.route("10.50.0.0/16", "10.0.0.254", ""),
                   model.route("10.60.0.0/16", "10.0.0.253", "port1", enabled=False),
                   model.route("10.70.0.0/16", "", "port1"), model.route("10.80.0.0/16", "10.99.0.1", "port9")]
    m["vpns"] = [{"name": "to-branch", "interface": "wan1", "peer": "198.51.100.9", "ike": 2, "p1": [], "p2": [],
                  "dh": [], "local": [], "remote": [], "psk": True, "comment": ""}]
    m["users"] = ["alice"]
    return m


FGT_MAP = {"wan1": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0},
           "port1": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100},
           "port2": {"port": "GigabitEthernet0/2", "nameif": "inside2", "level": 100},
           "dmz": {"port": "GigabitEthernet0/3", "nameif": "dmz", "level": 50},
           "vlan30": {"port": "GigabitEthernet0/1.30", "nameif": "voice", "level": 90}}


class Writer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = fgt_like()
        cls.out = asa.write(cls.m, {"ifmap": FGT_MAP})
        cls.t = cls.out["files"][0]["content"]
        cls.notes = [n["msg"] for n in cls.out["notes"]]

    def has(self, line):
        self.assertIn(line, self.t.splitlines(), line)

    def note(self, *words):
        self.assertTrue(any(all(w in x for w in words) for x in self.notes), words)

    def test_no_internal_problems_and_rereads(self):
        self.assertFalse([n for n in self.out["notes"] if n["area"] == "Check"])
        m2 = asa.read(self.t)
        self.assertEqual(model.validate(m2), [])
        self.assertFalse(msgs(m2, "error"), msgs(m2, "error"))
        self.assertEqual(self.out["files"][0]["name"], "FGT-1-to-asa.txt")

    def test_names_limits_and_numbers(self):
        for x in re.findall(r"^object(?:-group)? \S+ (\S+)", self.t, re.M):
            self.assertLessEqual(len(x), 64)
            self.assertRegex(x, r"^[A-Za-z0-9_.\-]+$")
        for x in re.findall(r"^access-list (\S+)", self.t, re.M):
            self.assertLessEqual(len(x), 241)
        self.assertNotRegex(self.t, r"\beq [a-z]")                    # numbers only, never port names
        self.assertNotIn(" any ", " ".join(l for l in self.t.splitlines() if "extended permit" in l))  # any4
        self.note("name(s) changed")

    def test_interfaces(self):
        t = self.t
        self.assertIn("interface GigabitEthernet0/1.30\n vlan 30\n nameif voice\n security-level 90\n"
                      " ip address 10.30.0.1 255.255.255.0\n no shutdown", t)
        self.has(" nameif outside")
        self.assertNotRegex(t, r"(?m)^(?!!).*ssl\.root")                  # only in the rule 6 '! Error:' line
        self.assertNotIn("Management", t)

    def test_objects(self):
        self.assertIn("object-group service WEB2\n service-object tcp destination eq 80\n"
                      " service-object tcp destination eq 443", self.t)
        self.assertIn("object-group service DNS\n service-object tcp-udp destination eq 53", self.t)  # no 'object'
        self.assertNotRegex(self.t, r"(?m)^ service tcp-udp")
        self.assertIn("object service ALL_TCP\n service tcp\n", self.t)
        self.assertIn("object service SRCP\n service udp source eq 500 destination eq 500", self.t)
        self.assertIn("object-group service WEBG\n service-object object HTTP\n group-object WEB2\n"
                      " service-object object PING", self.t)
        self.assertIn("object service GRE\n service 47", self.t)
        self.assertIn("object service PING\n service icmp 8", self.t)
        self.assertIn("object network RNG\n range 10.0.0.50 10.0.0.60", self.t)
        m = fgt_like()
        m["addresses"].append(model.addr("10.0.0.7", "host", "10.0.0.7"))
        m["rules"] = [model.rule("1", src_if=["port1"], dst_if=["wan1"], src=["10.0.0.7"], action="accept")]
        t = asa.write(m, {"ifmap": FGT_MAP})["files"][0]["content"]
        self.assertIn("object network obj_10.0.0.7\n host 10.0.0.7", t)       # an IP-like name reads as an IP
        self.note("GEO-CN", "no ASA equivalent")
        self.note("WILD", "no ASA equivalent")
        self.note("ZERO", "no ASA equivalent")

    def test_zone_expansion_and_policy_nat(self):
        g = re.search(r"access-list inside_access_in extended permit ip object-group LANS object-group (ark_net_\d+) "
                      r"log\n", self.t)[1]                                     # wan1: what routes out of it
        self.has(f"access-list inside2_access_in extended permit ip object-group LANS object-group {g} log")
        body = re.search(rf"object-group network {g}\n((?: .*\n)+)", self.t)[1]
        self.assertIn(" network-object object n_0.0.0.0_5\n", body)
        self.assertNotRegex(body, r"n_10\.0\.0\.0_24|n_172\.16\.0\.0_24")       # LAN0 and dmz route elsewhere
        self.has("nat (inside,outside) after-auto source dynamic LANS interface")
        self.has("nat (inside2,outside) after-auto source dynamic LANS interface")
        self.note("twice NAT scoped by source and destination")

    def test_vip_swap_to_real(self):
        # FortiGate policies match the REAL port: HTTP (80) does not reach the 80->8080 forward, DNS reaches 53->53;
        # inactive: an ACE on the real address also passes traffic sent straight to it (FortiGate matches the VIP)
        self.has("access-list outside_access_in extended permit tcp any4 object SRV eq 53 inactive")
        self.has("access-list outside_access_in extended permit udp any4 object SRV eq 53 inactive")
        self.note("Rule 2", "sent straight to", "INACTIVE", "Enable it if that is acceptable")
        self.assertNotRegex(self.t, r"access-list \S+ extended .*(eq 8080|SRV-PUB)")     # remarks may name it
        self.note("2: SRV-PUB -> SRV")
        self.note("Rule 2", "port forward", "not written")                    # VIP + NAT: no useless twice NAT
        self.assertNotIn("nat (outside,dmz)", self.t)

    def test_literal_real_ip(self):
        """FortiGate VIPs carry the real server as a literal IP (trans_dst '172.16.0.20')."""
        m = fgt_like()
        m["addresses"].append(model.addr("VIP2", "host", "203.0.113.7"))
        m["nat"] = [model.nat("vip2", "dnat", in_if="wan1", out_if=ANY, orig_dst="VIP2", trans_dst="172.16.0.20",
                              proto="tcp", orig_port="443", trans_port="8443")]
        m["rules"] = [model.rule("1", src_if=["wan1"], dst_if=["dmz"], dst=["VIP2"], action="accept")]
        out = asa.write(m, {"ifmap": FGT_MAP})
        t = out["files"][0]["content"]
        self.assertIn("object network h_172.16.0.20\n host 172.16.0.20", t)
        self.assertIn("object network h_172.16.0.20\n nat (dmz,outside) static VIP2 service tcp 8443 443", t)
        self.assertIn("access-list outside_access_in extended permit tcp any4 object h_172.16.0.20 eq 8443", t)
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"])

    def test_any_src_replicated_and_deny(self):
        self.note("GEO-CN")
        for nif in ("outside", "inside", "inside2", "dmz", "voice"):
            self.assertNotRegex(self.t, rf"access-list {nif}_access_in extended deny ip any4 any4\n")
        self.note("Rule 3", "written INACTIVE", "deny/reject")                  # F5: kept, never silently dropped
        self.has("access-list outside_access_in extended deny ip any4 any4 inactive")

    def test_groups_schedule_reject_profiles(self):
        self.assertRegex(self.t, r"access-list inside_access_in extended permit object-group ark_svc_\d+ "
                                 r"object-group ark_net_\d+ object LAN1 inactive")
        self.note("schedule", "4 (workhours)")
        # rule 5 (dmz -> wan1): the destination interface limit is written as the networks routed out of wan1
        self.assertRegex(self.t, r"access-list dmz_access_in extended deny object-group ark_svc_\d+ any4 "
                                 r"object-group ark_net_\d+\n")
        self.note("reject rule(s) became 'deny'")
        self.note("security profiles")

    def test_left_out_rules(self):
        self.note("Rule 6", "not in the interface map", "left out")            # ssl.root unmapped: no ACL for it
        self.note("Rule 8", "users", "INACTIVE")                               # F5: the others are written inactive
        self.note("Rule 10", "negated", "INACTIVE")
        self.note("Rule 11", "LOCAL", "INACTIVE")
        self.note("Rule 12", "cannot be written", "INACTIVE")
        self.note("Rule 13", "cannot be written", "INACTIVE")
        self.assertEqual(self.out["stats"]["rules_left_out"], 1)
        self.assertEqual(self.out["stats"]["rules_disabled"], 9)                 # 2 3 4 8 9 10 11 12 13

    def test_cycle_flattened(self):
        self.assertIn("object-group network CYC1", self.t)
        # CYC1 (SRV on dmz, LAN0 on port1) never routes out wan1: on the source rule 9 matched nothing
        self.has("access-list inside_access_in extended permit object ALL_TCP any4 object-group CYC1 inactive")

    def test_disabled_and_same_security(self):
        self.has("access-list inside_access_in extended permit ip any4 any4 inactive")
        self.assertNotIn("same-security-traffic", self.t)   # rule 4 (inside -> inside2) is inactive (schedule), 7 off

    def test_dst_if_lost_note(self):
        """An accept whose ACE reaches beyond its destination interfaces is written inactive (Error), never partial."""
        self.note("Rule 9", "INACTIVE", "cannot limit it to destination interface(s) wan1", "to dmz")
        self.assertEqual(rows(self.out)[("rule", "9")]["status"], "disabled")

    def test_nat_written(self):
        t = self.t
        self.assertIn("object network SRV\n nat (dmz,outside) static SRV-PUB service tcp 8080 80", t)
        self.assertIn(" nat (dmz,outside) static SRV-PUB service tcp 53 53", t)
        self.assertIn(" nat (dmz,outside) static SRV-PUB service udp 53 53", t)
        self.assertRegex(t, r"object network SRV_nat\n host 172.16.0.10")      # copies for a 2nd/3rd object NAT
        self.note("vip-range", "one tcp/udp port")
        self.has("nat (inside,outside) after-auto source dynamic LAN0 interface")     # snat: twice NAT, in order
        self.note("snat-any", "specific outgoing interface")
        self.has("nat (inside2,outside) after-auto source dynamic LANS pat-pool POOL1")
        m = fgt_like()
        next(a for a in m["addresses"] if a["name"] == "POOL1")["pool"] = "one-to-one"
        t2 = asa.write(m, {"ifmap": FGT_MAP})["files"][0]["content"]
        self.assertIn("nat (inside2,outside) after-auto source dynamic LANS POOL1\n", t2)   # dynamic NAT, no PAT
        self.has("nat (inside2,outside) after-auto source dynamic LAN1 h_203.0.113.6")
        self.assertNotRegex(t, r"(?m)^ nat \(\S+\) dynamic")                     # no object NAT for snat
        self.note("ident", "after snat-if", "NOT translated")
        self.has("nat (inside,outside) source static LAN0 LAN0 destination static LAN1 LAN1 no-proxy-arp route-lookup")
        self.note("static1", "differ in size")                                 # /24 -> one host: not 1:1
        self.note("off", "disabled")
        self.note("svc-snat", "service")
        self.assertRegex(t, r"\nnat \(voice,outside\) after-auto source dynamic a_very_long_\S+ pat-pool POOL1\n")

    def test_routes(self):
        self.has("route outside 0.0.0.0 0.0.0.0 203.0.113.1 10")
        self.has("route inside 10.50.0.0 255.255.0.0 10.0.0.254 10")             # interface from connected net
        self.note("10.60.0.0/16", "disabled")
        self.note("10.70.0.0/16", "gateway")
        self.note("10.80.0.0/16", "port9")

    def test_vpn_users_notes(self):
        self.note("IPsec tunnel to-branch (peer 198.51.100.9) not written", "protected networks are any")
        self.note("1 user(s) not written")

    def test_empty_interface_gets_deny_all(self):
        m = fgt_like()
        m["rules"] = [r for r in m["rules"] if r["id"] == "2"]
        out = asa.write(m, {"ifmap": FGT_MAP})
        t = out["files"][0]["content"]
        for nif in ("inside", "inside2", "dmz", "voice"):
            self.assertIn(f"access-list {nif}_access_in extended deny ip any any", t)
            self.assertIn(f"access-group {nif}_access_in in interface {nif}", t)

    def test_sophos_like_zones(self):
        m = model.empty("sophos", hostname="XGS")
        m["interfaces"] = [model.iface("Port1", ip="10.0.0.1/24"), model.iface("Port3", ip="10.0.3.1/24"),
                           model.iface("Port2", ip="198.51.100.2/24")]
        m["zones"] = [{"name": "LAN", "interfaces": ["Port1", "Port3"]}, {"name": "WAN", "interfaces": ["Port2"]}]
        m["rules"] = [model.rule("r1", src_if=["LAN"], dst_if=["WAN"], action="accept"),
                      model.rule("r2", src_if=["LAN"], dst_if=["LAN"], action="accept"),
                      model.rule("r3", src_if=["WAN"], dst_if=["LOCAL"], action="accept")]
        ifmap = {"Port1": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100},
                 "Port3": {"port": "GigabitEthernet0/3", "nameif": "inside3", "level": 100},
                 "Port2": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0}}
        out = asa.write(m, {"ifmap": ifmap})
        t = out["files"][0]["content"]
        self.assertNotIn("extended permit ip any4 any4\n", t)
        g = re.findall(r"extended permit ip any4 object-group (ark_net_\d+)\n", t)      # r1, r1, r2, r2
        self.assertEqual(len(g), 4)
        wan = re.search(rf"object-group network {g[0]}\n((?: .*\n)+)", t)[1]   # r1: WAN has no default route here,
        self.assertIn("n_128.0.0.0_1", wan)                                     # so: all the LAN does not route
        self.assertNotRegex(wan, r"n_10\.0\.[03]\.0_24")
        self.assertIn("extended permit ip any4 any4 inactive\n", t)          # r3 (to LOCAL): F5, inactive
        self.assertIn("same-security-traffic permit inter-interface", t)
        self.assertIn("same-security-traffic permit intra-interface", t)
        self.assertIn("access-group outside_access_in in interface outside", t)   # only an inactive ACE: denies all
        self.assertNotRegex(t, r"access-list outside_access_in extended permit .*[^e]\n")
        self.assertTrue(any("r3" in n["msg"] and "LOCAL" in n["msg"] for n in out["notes"]))

    def test_question_marks_and_fqdn_nat(self):
        m = model.empty("fortigate")
        m["interfaces"] = [model.iface("a", ip="10.0.0.1/24", description="uplink? yes"), model.iface("b", ip="10.1.0.1/24")]
        m["addresses"] = [model.addr("F", "fqdn", "x.example.com"), model.addr("P", "host", "203.0.113.9")]
        m["rules"] = [model.rule("1", src_if=["a"], dst_if=["b"], action="accept", comment="why? because\nnew line")]
        m["nat"] = [model.nat("n1", "static", in_if="a", out_if="b", orig_dst="P", trans_dst="F")]
        out = asa.write(m, {"ifmap": {"a": {"port": "GigabitEthernet0/0", "nameif": "a", "level": 0},
                                      "b": {"port": "GigabitEthernet0/1", "nameif": "b", "level": 100}}})
        t = out["files"][0]["content"]
        self.assertNotIn("?", t)                                    # '?' opens CLI help when pasted
        self.assertIn("access-list a_access_in remark rule 1 why because new line", t)
        self.assertIn(" description uplink yes", t)
        self.assertNotIn(" nat (", t)
        self.assertTrue(any("n1" in n["msg"] and "FQDN" in n["msg"] for n in out["notes"]))

    def test_merge_two_ports_and_no_ifmap(self):
        m = fgt_like()
        ifmap = dict(FGT_MAP, port2={"port": "GigabitEthernet0/1", "nameif": "x", "level": 100})
        out = asa.write(m, {"ifmap": ifmap})
        self.assertEqual(out["files"][0]["content"].count("interface GigabitEthernet0/1\n"), 1)
        self.assertTrue(any("merged" in n["msg"] for n in out["notes"]))
        out = asa.write(asa.read(SYN), {})
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"])
        self.assertNotIn("\ninterface ", out["files"][0]["content"])


def small(vendor="fortigate"):
    """outside 203.0.113.2/24, inside 10.0.0.1/24, dmz 172.16.0.1/24; ifmap keeps the names."""
    m = model.empty(vendor, hostname="R")
    m["interfaces"] = [model.iface("outside", ip="203.0.113.2/24", role="wan"),
                       model.iface("inside", ip="10.0.0.1/24", role="lan"),
                       model.iface("dmz", ip="172.16.0.1/24", role="dmz")]
    A = model.addr
    m["addresses"] = [A("pub", "host", "203.0.113.7"), A("pub2", "host", "203.0.113.8"), A("ws", "host", "172.16.0.7"),
                      A("ws2", "host", "172.16.0.8"), A("other", "host", "172.16.0.99"), A("net", "subnet", "10.0.0.0/8"),
                      A("net2", "subnet", "10.0.1.0/24"), A("partner", "subnet", "198.51.100.0/24"),
                      A("poolB", "host", "203.0.113.9"), A("geo", "geo", "CN"), A("if-ip", "host", "203.0.113.2")]
    m["services"] = [model.svc("HTTP", "tcp", [[80, 80]]), model.svc("ALT", "tcp", [[8080, 8080]])]
    return m


SMALL_MAP = {"outside": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0},
             "inside": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100},
             "dmz": {"port": "GigabitEthernet0/2", "nameif": "dmz", "level": 50}}


def wr(m):
    out = asa.write(m, {"ifmap": SMALL_MAP})
    return out["files"][0]["content"], out["notes"]


class ReviewFixes(unittest.TestCase):
    """One regression per review finding."""

    def clean(self, notes):
        self.assertFalse([n for n in notes if n["area"] == "Check"], notes)

    def test_vip_group_swapped_inside(self):
        m = small()
        m["addr_groups"] = [{"name": "vips", "members": ["pub", "pub2"], "comment": ""},
                            {"name": "mixed", "members": ["pub", "other"], "comment": ""}]
        m["nat"] = [model.nat("d1", "dnat", in_if="outside", out_if="dmz", orig_dst="pub", trans_dst="ws"),
                    model.nat("d2", "dnat", in_if="outside", out_if="dmz", orig_dst="pub2", trans_dst="ws2")]
        m["rules"] = [model.rule("1", src_if=["outside"], dst_if=["dmz"], dst=["vips"], services=["HTTP"],
                                 action="accept"),
                      model.rule("2", src_if=["outside"], dst_if=["dmz"], dst=["mixed"], services=["HTTP"],
                                 action="accept")]
        t, notes = wr(m)
        self.clean(notes)
        acl = [l for l in t.splitlines() if " extended " in l and "deny ip any any" not in l]
        self.assertEqual(len(acl), 2)
        self.assertFalse([l for l in acl if re.search(r"\b(vips|mixed|pub2?)\b", l)], acl)
        g = {x: re.search(rf"object-group network {x}\n((?: .*\n)+)", t) for x in
             re.findall(r"object-group (ark_net_\d+)", "\n".join(acl))}
        self.assertEqual([sorted(re.findall(r"network-object object (\S+)", v[1])) for v in g.values()], [["ws", "ws2"], ["other", "ws"]])

    def test_snat_keeps_source_order(self):
        m = small()
        m["nat"] = [model.nat("s1", "snat", in_if="inside", out_if="outside", orig_src="net", orig_dst="partner",
                              trans_src="poolB"),
                    model.nat("s2", "snat", in_if="inside", out_if="outside", orig_src="net", trans_src="interface"),
                    model.nat("s3", "snat", in_if="inside", out_if="outside", orig_src="net2", trans_src="poolB")]
        t, notes = wr(m)
        self.clean(notes)
        lines = [l for l in t.splitlines() if l.startswith("nat ") or l.startswith(" nat ")]
        self.assertEqual(lines, ["nat (inside,outside) after-auto source dynamic net poolB destination static partner "
                                 "partner", "nat (inside,outside) after-auto source dynamic net interface",
                                 "nat (inside,outside) after-auto source dynamic net2 poolB"])

    def test_disabled_rule_nat_not_live(self):
        m = small()
        m["rules"] = [model.rule("9", src_if=["inside"], dst_if=["outside"], action="accept", nat=True, enabled=False),
                      model.rule("10", src_if=["inside"], dst_if=["outside"], action="accept", nat=True,
                                 schedule="night")]
        t, notes = wr(m)
        self.assertNotRegex(t, r"(?m)^nat ")
        self.assertIn("access-list inside_access_in extended permit ip any4 any4 inactive", t)
        for rid in ("9", "10"):
            self.assertTrue(any(f"Rule {rid} is written inactive" in n["msg"] and "after-auto source dynamic any "
                                "interface" in n["msg"] for n in notes), rid)

    def test_icmp_code_dropped(self):
        m = small()
        m["services"] += [model.svc("ping", "icmp", icmp_type=8, icmp_code=0),
                          model.svc("frag", "icmp", icmp_type=3, icmp_code=4)]
        m["rules"] = [model.rule("1", src_if=["inside"], dst_if=["outside"], services=["ping", "frag"],
                                 action="accept")]
        t, notes = wr(m)
        self.assertIn("object service ping\n service icmp 8\n", t)
        self.assertIn("object service frag\n service icmp 3\n", t)
        warn = [n["msg"] for n in notes if "ICMP" in n["msg"] and n["level"] == "warn"]
        self.assertEqual(len(warn), 1)
        self.assertIn("frag", warn[0])

    def test_skipped_deny_is_error(self):
        m = small()
        m["rules"] = [model.rule("6", name="block-geo", src_if=["outside"], dst_if=["dmz"], src=["geo"]),
                      model.rule("7", src_if=["outside"], dst_if=["dmz"], src=["geo"], action="accept"),
                      model.rule("8", src_if=["wan9"], dst_if=["dmz"]),
                      model.rule("9", src_if=["outside"], dst_if=["dmz"], src=["geo"], enabled=False)]
        _, notes = wr(m)
        lv = {r: next(n for n in notes if n["msg"].startswith(f"Rule {r}")) for r in ("6", "7", "8", "9")}
        self.assertEqual(lv["6"]["level"], "error")
        self.assertIn("deny/reject rule", lv["6"]["msg"])
        for r in ("7", "8", "9"):
            self.assertNotIn("deny/reject rule", lv[r]["msg"])

    def test_static_both_ways_warned(self):
        m = small()
        m["nat"] = [model.nat("web-vip", "dnat", in_if="outside", out_if="dmz", orig_dst="pub", trans_dst="ws"),
                    model.nat("ssh-vip", "dnat", in_if="outside", out_if="dmz", orig_dst="pub2", trans_dst="ws2",
                              proto="tcp", orig_port="22", trans_port="22")]
        t, notes = wr(m)
        self.assertIn("object network ws\n nat (dmz,outside) static pub", t)
        w = [n["msg"] for n in notes if "both ways" in n["msg"]]
        self.assertEqual(len(w), 1)
        self.assertIn("web-vip", w[0])
        self.assertNotIn("ssh-vip", w[0])

    def test_no_swap_when_nat_not_written(self):
        m = small()
        m["addr_groups"] = [{"name": "srvgrp", "members": ["ws", "ws2"], "comment": ""}]
        m["nat"] = [model.nat("d1", "dnat", in_if="outside", out_if="dmz", orig_dst="pub", trans_dst="srvgrp")]
        m["rules"] = [model.rule("1", src_if=["outside"], dst_if=["dmz"], dst=["pub"], services=["HTTP"],
                                 action="accept")]
        t, notes = wr(m)
        self.assertIn("access-list outside_access_in extended permit object HTTP any4 object pub", t)
        self.assertNotRegex(t, r"access-list .*srvgrp")
        self.assertTrue(any(n["level"] == "warn" and "pub is the public address of a NAT that was not written" in
                            n["msg"] for n in notes))
        self.assertFalse(any("replaced by the real ones" in n["msg"] for n in notes))

    def test_port_forwards_one_ace_each(self):
        def run(vendor, svcs):
            m = small(vendor)
            m["nat"] = [model.nat("f1", "dnat", in_if="outside", out_if="dmz", orig_dst="pub", trans_dst="ws",
                                  proto="tcp", orig_port="8080", trans_port="80"),
                        model.nat("f2", "dnat", in_if="outside", out_if="dmz", orig_dst="pub", trans_dst="ws2",
                                  proto="tcp", orig_port="22", trans_port="22")]
            m["rules"] = [model.rule("6", src_if=["outside"], dst_if=["dmz"], dst=["pub"], services=svcs,
                                     action="accept")]
            t, notes = wr(m)
            self.clean(notes)
            return [l.split(" extended ")[1] for l in t.splitlines() if l.startswith("access-list outside_access_in "
                                                                                     "extended permit")], notes
        acl, _ = run("fortigate", [ANY])                     # inactive: the ACE also passes traffic sent to ws directly
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80 inactive", "permit tcp any4 object ws2 eq 22 inactive"])
        acl, _ = run("fortigate", ["HTTP"])                  # FortiGate: the policy service is the real port
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80 inactive"])
        acl, _ = run("sophos", ["ALT"])                      # Sophos: the rule names the public service
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80 inactive"])
        acl, _ = run("huawei", [ANY])                        # Huawei rules already match the inside address: active
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80", "permit tcp any4 object ws2 eq 22"])
        acl, notes = run("sophos", ["HTTP"])
        self.assertEqual(acl, [])
        self.assertTrue(any("Rule 6" in n["msg"] and "let nothing through" in n["msg"] for n in notes))

    def test_check_ignores_free_text(self):
        m = small()
        m["interfaces"][1]["description"] = "uplink object store"
        m["addresses"][4]["comment"] = "backup object-group member"
        m["rules"] = [model.rule("1", name="allow object store", src_if=["inside"], dst_if=["dmz"], dst=["other"],
                                 action="accept")]
        t, notes = wr(m)
        self.assertIn("remark allow object store", t)
        self.clean(notes)

    def test_interface_address_port_forward(self):
        m = small("sophos")
        m["nat"] = [model.nat("web", "dnat", orig_dst="if-ip", trans_dst="ws", proto="tcp", orig_port="443",
                              trans_port="443"),
                    model.nat("all", "dnat", orig_dst="if-ip", trans_dst="ws2")]
        m["rules"] = [model.rule("1", src_if=["outside"], dst_if=["dmz"], dst=["if-ip"], action="accept")]
        t, notes = wr(m)
        self.clean(notes)
        self.assertIn("object network ws\n nat (dmz,outside) static interface service tcp 443 443", t)
        self.assertNotIn("object network if-ip", t)
        self.assertTrue(any("all (dnat)" in n["msg"] and "every port" in n["msg"] for n in notes))
        self.assertIn("access-list outside_access_in extended permit tcp any4 object ws eq 443", t)


class ReaderRobust(unittest.TestCase):
    def test_bare_crypto_line(self):
        m = asa.read(SYN + "crypto\ncrypto ipsec\n")
        self.assertTrue(m["rules"] and m["vpns"])
        self.assertFalse([x for x in msgs(m, "error") if "could not be read" in x])

    def test_one_bad_pass_keeps_the_rest(self):
        orig = asa._Reader.pass_vpn
        asa._Reader.pass_vpn = lambda self: [][1]
        try:
            m = asa.read(SYN)
        finally:
            asa._Reader.pass_vpn = orig
        self.assertTrue(m["rules"] and m["nat"])
        self.assertTrue(any("could not be read" in x for x in msgs(m, "error")))


class RoundTrip(unittest.TestCase):
    def test_synthetic_round_trip(self):
        m = asa.read(SYN)
        out = asa.write(m, {"ifmap": ident_map(m)})
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"], out["notes"])
        t = out["files"][0]["content"]
        self.assertNotIn("SECRETKEY123", t)
        m2 = asa.read(t)
        self.assertEqual(model.validate(m2), [])
        r1 = [r for r in m["rules"] if r["enabled"]]
        r2 = [r for r in m2["rules"] if r["enabled"] and not r["comment"].startswith("Synth")]
        self.assertGreaterEqual(len(r2), len([r for r in r1 if r["src_if"] != [ANY]]))
        self.assertIn(" nat (inside,outside) static WEB-PUB service tcp 80 8080", t)    # object NAT (on a copy)
        self.assertIn(" nat (inside,outside) static WEB-PUB service tcp 8080 80", t)    # twice NAT dst + service
        self.assertIn("nat (inside,outside) source static LAN LAN destination static VPN-REMOTE VPN-REMOTE "
                      "no-proxy-arp route-lookup", t)
        self.assertIn("\nnat (users,outside) after-auto source dynamic USERS pat-pool POOL\n", t)


INLINE = """ASA Version 9.12(4)
hostname inl
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
object network S1
 host 10.0.0.10
object network S2
 host 10.0.0.11
object-group network DM_INLINE_NETWORK_1
 network-object object S1
 group-object DM_INLINE_NETWORK_2
object-group network DM_INLINE_NETWORK_2
 network-object object S2
object-group service DM_INLINE_TCP_1 tcp
 port-object eq www
 port-object eq https
object-group network KEEP
 group-object DM_INLINE_NETWORK_3
object-group network DM_INLINE_NETWORK_3
 network-object host 10.0.0.12
access-list outside_in remark web
access-list outside_in extended permit tcp any object-group DM_INLINE_NETWORK_1 object-group DM_INLINE_TCP_1
access-list outside_in extended permit ip any object-group DM_INLINE_NETWORK_3
access-group outside_in in interface outside
"""

HITS = """access-list A; 4 elements; name hash: 0x1
access-list A line 1 remark hello (hitcnt=5)
access-list A line 2 extended permit tcp any object-group G eq www (hitcnt=0) 0xaa
  access-list A line 2 extended permit tcp any host 10.0.0.1 eq www (hitcnt=3) 0xbb
  access-list A line 2 extended permit tcp any host 10.0.0.2 eq www (hitcnt=4) 0xcc
access-list A line 3 extended permit ip any any (hitcnt=9) (inactive) 0xdd
access-list A line 4 extended deny ip any any log informational interval 300 (hitcnt=0) 0xee
access-list B line 1 advanced permit ip any any rule-id 5 (hitcnt=12) 0xff
access-list C line 7 extended permit ip object-group X any
  access-list C line 7 extended permit ip host 1.1.1.1 any (hitcnt=2) 0x1
"""


def rows(out_or_model):
    return {(r["kind"], r["name"]): r for r in out_or_model.get("ledger") or []}


def vpn_model(**kw):
    m = small()
    m["interfaces"].append(model.iface("to-hq", kind="tunnel"))
    m["vpns"] = [dict({"name": "to-hq", "interface": "outside", "peer": "198.51.100.9", "ike": 2, "p1": ["aes256-sha256"],
                       "p2": ["aes256-sha256"], "dh": ["14"], "local": ["10.0.0.0/24"], "remote": ["10.99.0.0/24"],
                       "psk": True, "comment": ""}, **kw)]
    m["routes"] = [model.route("10.99.0.0/24", "", "to-hq")]
    return m


class AsaStage(unittest.TestCase):
    """Cisco ASA stage (docs/features-api.md, 2026-12-04): one regression per contract item."""

    # ---- reader -----------------------------------------------------------------------------------------------------
    def test_rule_keys_acl_line_hits(self):
        m = asa.read(SYN)
        self.assertTrue(all({"acl", "line", "hits"} <= set(r) for r in m["rules"]))
        r = by_id(m)["OUTSIDE_IN:3"]                          # two remarks are lines 1 and 2, as 'show access-list'
        self.assertEqual((r["acl"], r["line"], r["hits"]), ("OUTSIDE_IN", 3, None))
        p = asa.read(SHOW_ACL)                                # expanded paste lines keep the parent's ACL line
        self.assertEqual({(r["acl"], r["line"]) for r in p["rules"]}, set(asa.parse_hitcounts(SHOW_ACL)))
        self.assertNotIn(("rule", "outside_in:2"), rows(p))  # the parent is carried by its expanded lines

    def test_parse_hitcounts(self):
        self.assertEqual(asa.parse_hitcounts(SHOW_ACL), {("outside_in", 2): 4, ("outside_in", 3): 0})
        h = asa.parse_hitcounts(HITS.encode())
        self.assertEqual(h, {("A", 2): 7, ("A", 3): 9, ("A", 4): 0, ("B", 1): 12, ("C", 7): 2})  # parent 0: children
        self.assertEqual(asa.parse_hitcounts("garbage\naccess-list X extended permit ip any any\n"), {})

    def test_connected_routes(self):
        c = asa.connected_routes(asa.read(SYN))
        self.assertIn({"dst": "10.1.1.0/24", "gateway": "", "interface": "inside", "source": "connected"}, c)
        self.assertFalse([x for x in c if x["interface"] in ("spare", "isp2")])   # shut down / DHCP: no network

    def test_default_allow_option(self):
        self.assertFalse([r for r in asa.read(SYN)["rules"] if r["id"].startswith("implicit")])
        imp = [r for r in asa.read(SYN, opts={"asa_default_allow": True})["rules"] if r["id"].startswith("implicit")]
        self.assertEqual([r["src_if"] for r in imp], [["users"], ["dmz"]])
        self.assertTrue(all(r["hits"] is None and r["acl"] == "" for r in imp))

    def test_unref_acls_option(self):
        m = asa.read(SYN)
        led = rows(m)
        self.assertNotIn("UNUSED:1", by_id(m))
        self.assertEqual(led[("acl", "UNUSED")]["status"], "skipped")
        self.assertEqual(led[("acl", "SPLIT")]["status"], "ignored")          # standard ACL: not a rule list
        self.assertEqual(led[("acl", "VPN-ACL")]["status"], "changed")        # crypto ACL: carried by the VPN
        m = asa.read(SYN, opts={"asa_unref_acls": True})
        r = by_id(m)["UNUSED:1"]
        self.assertEqual((r["enabled"], r["src_if"]), (False, [ANY]))
        self.assertIn("not bound by access-group", r["disabled_why"])
        self.assertFalse([x for x in m["rules"] if x["acl"] in ("VPN-ACL", "SPLIT")])
        self.assertEqual(model.validate(m), [])

    def test_inline_groups_option(self):
        m = asa.read(INLINE)
        r = by_id(m)
        self.assertEqual(r["outside_in:2"]["dst"], ["S1", "S2"])
        self.assertEqual([svcdef(m, x)["dst"] for x in r["outside_in:2"]["services"]], [[[80, 80]], [[443, 443]]])
        self.assertEqual(r["outside_in:3"]["dst"], ["h_10.0.0.12"])
        g = {x["name"] for x in m["addr_groups"] + m["svc_groups"]}
        self.assertEqual(g, {"KEEP", "DM_INLINE_NETWORK_3"})                 # still used by KEEP
        led = rows(m)
        for x, k in (("DM_INLINE_NETWORK_1", "addr_group"), ("DM_INLINE_NETWORK_2", "addr_group"),
                     ("DM_INLINE_TCP_1", "svc_group")):
            self.assertEqual(led[(k, x)]["status"], "changed", x)
        self.assertEqual(model.validate(m), [])
        off = by_id(asa.read(INLINE, opts={"asa_inline_groups": False}))
        self.assertEqual((off["outside_in:2"]["dst"], off["outside_in:2"]["services"]),
                         (["DM_INLINE_NETWORK_1"], ["DM_INLINE_TCP_1"]))

    def test_extra_routes_option(self):
        self.assertEqual(by_id(asa.read(SYN))["INSIDE_IN:4"]["dst_if"], ["outside"])        # default route
        m = asa.read(SYN, opts={"extra_routes": [{"dst": "10.200.0.0/16", "gateway": "10.2.0.254", "interface": "users"},
                                                 {"dst": "10.201.0.0/16", "interface": "nope"}]})
        self.assertEqual(by_id(m)["INSIDE_IN:4"]["dst_if"], ["users"])
        ex = [x for x in m["routes"] if x.get("extra")]
        self.assertEqual([(x["dst"], x["gateway"], x["interface"]) for x in ex], [("10.200.0.0/16", "10.2.0.254", "users")])
        self.assertTrue(any("Added route 2" in x and "nope" in x for x in msgs(m, "warn")))
        out = asa.write(m, {"ifmap": ident_map(m)})
        self.assertNotIn("route users 10.200.0.0", out["files"][0]["content"])           # never written
        self.assertEqual(rows(out)[("route", "10.200.0.0/16 via 10.2.0.254 on users")]["status"], "skipped")

    def test_reader_ledger_and_unparsed(self):
        m = asa.read(SYN)
        led = rows(m)
        for k in (("address", "V6"), ("addr_group", "ONLY6"), ("route", "::/0 via 2001:db8::1 on outside"),
                  ("rule", "OUTSIDE_IN:17"), ("route", "router ospf 1")):                  # IPv6 round: read now
            self.assertNotIn(k, led)
        for key, st in ((("route", "0.0.0.0/0 via 203.0.113.9 on outside"), "manual"),        # tunneled
                        (("nat", "nat-7"), "manual"), (("nat", "V6-nat"), "manual"),          # NAT66: note only
                        (("rule", "OUTSIDE_IN:18"), "manual"), (("rule", "OUTSIDE_IN:14"), "manual"),
                        (("other", "some-weird-command"), "ignored"), (("other", "failover"), "ignored")):
            self.assertEqual(led[key]["status"], st, key)
            self.assertIsInstance(led[key]["line"], int, key)
        self.assertTrue(any("rdp" in u["why"] and u["line"] for u in m["unparsed"]))
        self.assertEqual(rows(asa.read(rd(os.path.join(HERE, "fixtures/asa/asa-batfish-objects-groups-acl.cfg"))))[
            ("svc_group", "OGS_UNDEF_OS")]["status"], "manual")
        self.assertEqual(by_id(m)["EGRESS:2"]["disabled_why"][:12], "outbound ACL")       # reader-disabled rules
        self.assertIn("TrustSec", by_id(m)["INSIDE_IN:5"]["disabled_why"])

    # ---- writer -----------------------------------------------------------------------------------------------------
    def test_writer_ledger_one_row_per_object(self):
        m = fgt_like()
        out = asa.write(m, {"ifmap": FGT_MAP})
        led = rows(out)
        self.assertEqual(len(led), len(out["ledger"]))                        # the most serious row per object
        want = {(k, str(model.key_of(k, o))) for lst, k in model.LISTS.items() for o in m[lst]}
        self.assertEqual(want - set(led), set())
        for key, st in ((("rule", "6"), "manual"), (("rule", "3"), "disabled"), (("rule", "1"), "changed"),
                        (("rule", "5"), "partial"), (("rule", "2"), "disabled"), (("address", "GEO-CN"), "unsupported"),
                        (("interface", "ssl.root"), "skipped"), (("nat", "off"), "skipped"),
                        (("nat", "vip-range"), "unsupported"), (("nat", "snat-if"), "converted"),
                        (("route", "10.60.0.0/16 via 10.0.0.253 on port1"), "skipped"), (("vpn", "to-branch"), "manual"),
                        (("zone", "LANZ"), "changed"), (("service", "HTTP"), "converted")):
            self.assertEqual(led[key]["status"], st, key)
        self.assertEqual(led[("rule", "7")]["reason"], "disabled in the source")
        long = "a very long address name that is far longer than the sixty four ASA limit ok"
        self.assertEqual(led[("address", long)]["status"], "changed")
        self.assertEqual(out["renames"]["address"][long], led[("address", long)]["target"])
        self.assertLessEqual(len(led[("address", long)]["target"]), 64)

    def test_unsupported_rule_inactive_with_ark_remark(self):
        out = asa.write(fgt_like(), {"ifmap": FGT_MAP})
        lines = out["files"][0]["content"].splitlines()
        i = lines.index("access-list inside_access_in remark rule 8")
        self.assertTrue(lines[i - 1].startswith("! Error: rule 8: it matches users"), lines[i - 1])   # mark above
        self.assertRegex(lines[i + 1], r"^access-list inside_access_in remark Ark: it matches users.*\[rule 8\]$")
        self.assertTrue(lines[i + 2].endswith(" inactive"))
        for x in lines:
            if " remark " in x:
                self.assertLessEqual(len(x.split(" remark ", 1)[1]), 100, x)
        self.assertEqual(out["stats"]["rules_disabled"], 9)                    # + rule 9 (never routed to wan1), 2 (VIP)

    def test_marks_and_header_counts(self):
        import migrate
        out = asa.write(fgt_like(), {"ifmap": FGT_MAP})
        t = out["files"][0]["content"]
        err, warn = len(re.findall(r"(?m)^! Error:", t)), len(re.findall(r"(?m)^! Warning:", t))
        self.assertIn(f"! {err} errors and {warn} warnings are marked in the files.", t)
        mk = migrate.marks(out["files"])
        self.assertEqual(len([x for x in mk if x["level"] == "error"]), err)
        self.assertTrue(all(x["file"] == out["files"][0]["name"] for x in mk))           # copies listed once
        self.assertIn("! Error: Address GEO-CN", t)

    def test_numbered_files_and_readme(self):
        m = vpn_model()
        m["rules"] = [model.rule("1", src_if=["inside"], dst_if=["outside"], dst=["partner"], action="accept")]
        m["nat"] = [model.nat("s", "snat", in_if="inside", out_if="outside", orig_src="net", trans_src="interface")]
        m["routes"].append(model.route("0.0.0.0/0", "203.0.113.1", "outside"))
        out = asa.write(m, {"ifmap": SMALL_MAP, "vpn_keys": {"to-hq": "Typed-Key-123"}})
        names = [f["name"] for f in out["files"]]
        self.assertEqual((names[0], names[-1]), ("R-to-asa.txt", "README-load-order.txt"))
        parts = names[1:-1]
        self.assertEqual(parts, ["01-interfaces.txt", "02-objects.txt", "04-access-lists.txt", "05-access-groups.txt",
                                 "06-nat.txt", "07-routes.txt", "08-vpn.txt"])     # no group in this model: no 03
        body = lambda c: c.split("Paste in configuration mode (configure terminal).\n", 1)[1]
        combined = body(out["files"][0]["content"])
        for f in out["files"][1:-1]:
            sec = body(f["content"]).split("\n", 1)[1]            # minus the '! Part ...' line
            self.assertIn(f"! ---- {f['name'][:-4]}\n" + sec, combined)
        readme = out["files"][-1]["content"]
        self.assertEqual(re.findall(r"\d+\. (\S+\.txt)", readme), parts)
        self.assertIn("pre-shared keys", readme)
        self.assertTrue(all(f["kind"] == "script" for f in out["files"]))
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"])

    def test_options_declared_and_iface_disabled(self):
        self.assertEqual(asa.OPTIONS, {"keep_names", "iface_disabled", "skip:interfaces", "skip:objects"})
        m = small()
        m["interfaces"].append(model.iface("mgmt", ip="192.168.1.1/24"))
        ifmap = dict(SMALL_MAP, mgmt={"port": "Management0/0", "nameif": "mgmt", "level": 100})
        t = asa.write(m, {"ifmap": ifmap, "iface_disabled": True})["files"][0]["content"]
        self.assertIn("nameif outside\n security-level 0\n ip address 203.0.113.2 255.255.255.0\n shutdown", t)
        self.assertIn("nameif mgmt\n security-level 100\n ip address 192.168.1.1 255.255.255.0\n no shutdown", t)
        self.assertNotIn(" shutdown", asa.write(m, {"ifmap": ifmap})["files"][0]["content"].replace(" no shutdown", ""))

    def test_skip_sections(self):
        m = fgt_like()
        out = asa.write(m, {"ifmap": FGT_MAP, "skip_sections": ["interfaces", "objects"]})
        t, led = out["files"][0]["content"], rows(out)
        self.assertNotRegex(t, r"(?m)^interface ")
        self.assertIn("access-group outside_access_in in interface outside", t)       # nameifs still used
        self.assertEqual(led[("interface", "wan1")]["status"], "skipped")
        self.assertNotIn("object network LAN0\n", t)                                  # same name: on the ASA already
        self.assertNotIn("object-group network LANS\n", t)
        self.assertRegex(t, r"(?m)^object network a_very_long_address_name")         # new name: written anyway
        self.assertIn("nat (inside,outside) after-auto source dynamic LAN0 interface", t)
        self.assertEqual(led[("address", "LAN0")]["status"], "skipped")
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"], out["notes"])
        self.assertTrue(any("written anyway" in n["msg"] for n in out["notes"]))

    def test_keep_names_remark(self):
        on = asa.write(fgt_like(), {"ifmap": FGT_MAP, "keep_names": True})["files"][0]["content"]
        off = asa.write(fgt_like(), {"ifmap": FGT_MAP})["files"][0]["content"]
        self.assertIn("access-list inside_access_in remark lan-out\n", on)
        self.assertIn("access-list inside_access_in remark lan-out_#1\n", off)
        m = asa.read(SYN)                                     # ASA -> ASA keeps the source remark, no made-up name
        t = asa.write(m, {"ifmap": ident_map(m), "keep_names": True})["files"][0]["content"]
        self.assertIn("access-list outside_access_in remark Web to the server / second remark line\n", t)

    def test_vpn_typed_key_ikev2(self):
        key = "Typed-Key-123"
        out = asa.write(vpn_model(), {"ifmap": SMALL_MAP, "vpn_keys": {"to-hq": key}})
        t = out["files"][0]["content"]
        for line in ("crypto ikev2 policy 1000", " integrity sha256", " group 14", " prf sha256",
                     "crypto ipsec ikev2 ipsec-proposal to-hq-prop1", " protocol esp integrity sha-256",
                     "crypto map outside_map 10 set peer 198.51.100.9", "crypto map outside_map interface outside",
                     "crypto ikev2 enable outside", "tunnel-group 198.51.100.9 type ipsec-l2l",
                     f" ikev2 remote-authentication pre-shared-key {key}",
                     f" ikev2 local-authentication pre-shared-key {key}"):
            self.assertIn(line, t.splitlines(), line)
        self.assertRegex(t, r"access-list to-hq_cryptomap extended permit ip object n_10\.0\.0\.0_24 "
                            r"object n_10\.99\.0\.0_24")
        self.assertEqual(out["vpn_keys"], ["to-hq"])
        led = rows(out)
        self.assertEqual(led[("vpn", "to-hq")]["status"], "converted")
        self.assertEqual(led[("interface", "to-hq")]["status"], "changed")
        self.assertEqual(led[("route", "10.99.0.0/24 via - on to-hq")]["status"], "skipped")
        self.assertNotIn(key, json.dumps([out["notes"], out["ledger"], out["stats"]]))
        self.assertFalse([n for n in out["notes"] if n["area"] == "Check"])
        v = asa.read(t)["vpns"][0]                                                  # reads back
        self.assertEqual((v["peer"], v["ike"], v["remote"], v["psk"]), ("198.51.100.9", 2, ["10.99.0.0/24"], True))
        import migrate
        r = migrate.keys_written(out, {"to-hq": key})
        self.assertEqual(r, {"to-hq": True})

    def test_vpn_ikev1_random_and_bad_key(self):
        m = vpn_model(ike=1, p1=["aes-256-sha"], p2=["esp-aes-256-esp-sha-hmac", "esp-3des-esp-md5-hmac"])
        out = asa.write(m, {"ifmap": SMALL_MAP, "vpn_keys": {"to-hq": "has space"}})
        t = out["files"][0]["content"]
        self.assertIn("crypto ipsec ikev1 transform-set to-hq-ts1 esp-aes-256 esp-sha-hmac", t)
        self.assertNotIn("3des", t)                                                 # refused proposal left out
        self.assertRegex(t, r"\n ikev1 pre-shared-key [A-Za-z0-9_-]{32}\n")
        self.assertNotIn("has space", t + json.dumps(out["notes"]))
        self.assertEqual(out["vpn_keys"], [])
        self.assertEqual(rows(out)[("vpn", "to-hq")]["status"], "partial")
        self.assertTrue(any("RANDOM" in n["msg"] for n in out["notes"]))
        self.assertTrue(any("typed key" in n["msg"] for n in out["notes"]))

    def test_vpn_left_out_when_asa_would_refuse(self):
        for kw, st, word in (({"dh": ["2"]}, "unsupported", "DH group"),
                             ({"ike": 1, "p1": ["aes256-sha256"]}, "unsupported", "proposals"),
                             ({"remote": ["0.0.0.0/0"]}, "manual", "protected networks are any"),
                             ({"peer": "dynamic"}, "manual", "fixed IPv4"),
                             ({"interface": "wan9"}, "manual", "not mapped")):
            out = asa.write(vpn_model(**kw), {"ifmap": SMALL_MAP, "vpn_keys": {"to-hq": "Typed-Key-123"}})
            t = out["files"][0]["content"]
            self.assertNotRegex(t, r"(?m)^(crypto|tunnel-group) ", kw)
            self.assertNotIn("Typed-Key-123", t, kw)
            r = rows(out)[("vpn", "to-hq")]
            self.assertEqual(r["status"], st, kw)
            self.assertIn(word, r["reason"], kw)
            self.assertIn("! Error: IPsec tunnel to-hq", t, kw)


# ---- second review round (2026-12-04): each finding reproduced, then fixed ------------------------------------------
FGT_E1 = """#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0
config system global
    set hostname "E1"
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.0
    next
    edit "lan"
        set ip 10.1.0.1 255.255.0.0
        set description "مكتب الرياض"
    next
    edit "dmz"
        set ip 172.16.0.1 255.255.255.0
    next
    edit "vpn-a"
        set type tunnel
        set interface "wan1"
    next
end
config firewall address
    edit "LAN"
        set subnet 10.1.0.0 255.255.0.0
        set comment "Büro مكتب"
    next
    edit "R50"
        set subnet 192.168.50.0 255.255.255.0
    next
end
config firewall service custom
    edit "SMB"
        set tcp-portrange 445
    next
    edit "U5000"
        set udp-portrange 5000-5010
    next
end
config firewall vip
    edit "vip-pf-diff"
        set extip 203.0.113.10
        set mappedip "172.16.0.10"
        set extintf "wan1"
        set portforward enable
        set protocol udp
        set extport 5000-5010
        set mappedport 6000-6010
    next
end
config vpn ipsec phase1-interface
    edit "vpn-a"
        set interface "wan1"
        set ike-version 2
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 198.51.100.7
        set psksecret ENC PLACEHOLDER
    next
end
config vpn ipsec phase2-interface
    edit "vpn-a"
        set phase1name "vpn-a"
        set proposal aes256-sha256
        set dhgrp 14
        set keylifeseconds 3600
        set src-subnet 10.1.0.0 255.255.0.0
        set dst-subnet 192.168.50.0 255.255.255.0
    next
    edit "vpn-a-2"
        set phase1name "vpn-a"
        set proposal aes256-sha256
        set dhgrp 14
        set src-subnet 10.2.0.0 255.255.255.0
        set dst-subnet 192.168.51.0 255.255.255.0
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "wan1"
    next
    edit 2
        set dst 10.2.0.0 255.255.255.0
        set gateway 10.1.0.254
        set device "lan"
    next
    edit 3
        set dst 192.168.50.0 255.255.255.0
        set device "vpn-a"
    next
    edit 4
        set dst 192.168.51.0 255.255.255.0
        set device "vpn-a"
    next
end
config firewall policy
    edit 1
        set name "lan-dmz"
        set srcintf "lan"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set comments "ticket #123? \"bob\" ثم"
    next
    edit 2
        set name "no-smb-out"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "SMB"
    next
    edit 3
        set srcintf "wan1"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "vip-pf-diff"
        set action accept
        set schedule "always"
        set service "U5000"
    next
    edit 4
        set name "lan-out"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 5
        set srcintf "lan"
        set dstintf "vpn-a"
        set srcaddr "LAN"
        set dstaddr "R50"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 8
        set srcintf "vpn-a"
        set dstintf "lan"
        set srcaddr "R50"
        set dstaddr "LAN"
        set action accept
        set schedule "always"
        set service "HTTPS"
    next
end
"""
E1_MAP = {"wan1": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0},
          "lan": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100},
          "dmz": {"port": "GigabitEthernet0/2", "nameif": "dmz", "level": 50}}
ASA_T3 = """ASA Version 9.12(4)
hostname t3
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
interface GigabitEthernet0/1
 nameif dmz
 security-level 50
 ip address 10.60.0.1 255.255.255.0
object network SRV2
 host 10.60.0.22
 nat (dmz,outside) static interface service tcp 22 2222
access-list OUT extended permit tcp any object SRV2 eq 22
access-group OUT in interface outside
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
"""


def fix(name):
    return rd(os.path.join(HERE, "fixtures", "asa", name))


def conv(text, tgt, ifmap=None, opts=None, keys=None):
    """Source text -> migrate.run on target tgt; unmapped ports get port1.. / Port1.. / GigabitEthernet0/N."""
    import migrate
    m = migrate.read(migrate.detect(text), text, "x", opts)
    if ifmap is None:
        ifmap = migrate.default_ifmap(m, tgt, [])
        pre = {"fortigate": "port", "sophos": "Port", "asa": "GigabitEthernet0/"}[tgt]
        for k, (n, v) in enumerate(ifmap.items(), 1):
            v["port"] = v["port"] or f"{pre}{k}"
    out = migrate.run(m, tgt, ifmap, opts or {}, keys)
    return out, out["files"][0]["content"], {(r["kind"], r["name"]): r for r in out["ledger"]}


class ReviewRound2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out, cls.t, cls.led = conv(FGT_E1, "asa", E1_MAP)
        cls.notes = [n["msg"] for n in cls.out["notes"]]

    def note(self, *words, notes=None):
        self.assertTrue(any(all(w in x for w in words) for x in (notes or self.notes)), words)

    # -- ASA as the target --------------------------------------------------------------------------------------
    def test_destination_interface_limit_written_as_routed_networks(self):
        """lan->dmz 'all' no longer becomes 'permit ip any any' on inside (it shadowed the lan->wan1 SMB deny)."""
        self.assertIn("access-list inside_access_in extended permit ip any4 object n_172.16.0.0_24\n", self.t)
        g = re.search(r"access-list inside_access_in extended deny object SMB any4 object-group (ark_net_\d+)\n", self.t)[1]
        body = re.search(rf"object-group network {g}\n((?: .*\n)+)", self.t)[1]
        self.assertNotRegex(body, r"n_172\.16\.0\.0_24|n_10\.1\.0\.0_16|n_192\.168\.50\.0_24")  # routed elsewhere
        self.assertNotRegex(self.t, r"access-list inside_access_in extended permit ip any4 any4\n")
        self.assertEqual(self.led[("rule", "1")]["status"], "changed")

    def test_widened_permit_before_a_deny_is_written_inactive(self):
        m = model.empty("fortigate", hostname="E8")                       # policy routes: wan1 cannot be narrowed
        m["interfaces"] = [model.iface("lan", ip="10.1.0.1/16", role="lan"), model.iface("wan1", mode="dhcp", role="wan"),
                           model.iface("dmz", ip="172.16.0.1/24", role="dmz")]
        m["notes"] = [{"level": "warn", "area": "route", "msg": "2 policy routes were not converted."}]
        m["services"] = [model.svc("SMB", "tcp", [[445, 445]])]
        m["rules"] = [model.rule("1", src_if=["lan"], dst_if=["wan1"], action="accept"),
                      model.rule("2", src_if=["lan"], dst_if=["dmz"], services=["SMB"], action="deny")]
        ifmap = {k: v for k, v in E1_MAP.items()}
        out = asa.write(m, {"ifmap": ifmap})
        lines = out["files"][0]["content"].splitlines()
        i = lines.index("access-list inside_access_in extended permit ip any4 any4 inactive")
        self.assertRegex(lines[i - 1], r"remark Ark: it would shadow later deny rule\(s\) 2: .*\[rule 1\]$")
        self.assertIn("access-list inside_access_in extended deny object SMB any4 any4", lines)   # blocks more: safe
        self.assertEqual(rows(out)[("rule", "2")]["status"], "partial")
        self.assertEqual(rows(out)[("rule", "1")]["status"], "disabled")
        self.assertTrue(any(n["level"] == "error" and "Rule 1" in n["msg"] and "shadow" in n["msg"] for n in out["notes"]))
        m["services"].append(model.svc("HTTPS", "tcp", [[443, 443]]))          # disjoint from the deny: the source's
        m["rules"][0]["services"] = ["HTTPS"]                                   # implicit deny still covers lan->dmz
        out = asa.write(m, {"ifmap": ifmap})
        self.assertIn("access-list inside_access_in extended permit object HTTPS any4 any4 inactive\n",
                      out["files"][0]["content"])
        self.assertEqual(rows(out)[("rule", "1")]["status"], "disabled")
        self.assertRegex(rows(out)[("rule", "1")]["reason"], r"would also permit that traffic to dmz, which the source")
        m["notes"] = []                       # the static table is all: wan1 = every network not routed elsewhere
        out = asa.write(m, {"ifmap": ifmap})
        t = out["files"][0]["content"]
        g = re.search(r"access-list inside_access_in extended permit object HTTPS any4 object-group (ark_net_\d+)\n", t)[1]
        self.assertNotRegex(re.search(rf"object-group network {g}\n((?: .*\n)+)", t)[1], r"n_10\.1\.0\.0|n_172\.16\.0\.0")
        self.assertEqual(rows(out)[("rule", "1")]["status"], "changed")

    def test_crypto_acl_keeps_the_phase2_pairs_pfs_and_lifetime(self):
        acl = re.findall(r"(?m)^access-list vpn-a_cryptomap .*$", self.t)
        self.assertEqual(acl, ["access-list vpn-a_cryptomap extended permit ip object n_10.1.0.0_16 object n_192.168.50.0_24",
                               "access-list vpn-a_cryptomap extended permit ip object n_10.2.0.0_24 object n_192.168.51.0_24"])
        self.assertIn("crypto map outside_map 10 set pfs group14\n", self.t)
        self.assertIn("crypto map outside_map 10 set security-association lifetime seconds 3600\n", self.t)

    def test_identity_nat_for_tunnel_traffic_before_the_pat(self):
        nat = self.t.split("! ---- 06-nat\n", 1)[1].split("! ----", 1)[0]
        idn = ("nat (inside,outside) source static n_10.1.0.0_16 n_10.1.0.0_16 destination static n_192.168.50.0_24 "
               "n_192.168.50.0_24 no-proxy-arp route-lookup")
        self.assertIn(idn, nat)
        self.assertLess(nat.index(idn), nat.index("nat (inside,outside) after-auto source dynamic any interface"))
        self.assertIn("n_192.168.51.0_24 n_192.168.51.0_24 no-proxy-arp", nat)
        self.note("Identity NAT written for 2 crypto selector(s)")

    def test_rules_to_and_from_a_written_tunnel(self):
        self.assertIn("access-list inside_access_in extended permit ip object LAN object R50\n", self.t)   # active
        self.assertNotIn("to-the-box", self.led[("rule", "5")]["reason"])
        self.assertEqual(self.led[("rule", "8")]["status"], "manual")
        self.assertIn("vpn-filter", self.led[("rule", "8")]["reason"])
        self.note("Rule 8", "sysopt connection permit-vpn")

    def test_ace_to_an_unwritten_nat_public_address_is_inactive(self):
        lines = self.t.splitlines()
        i = lines.index("access-list outside_access_in extended permit object U5000 any4 object vip-pf-diff inactive")
        self.assertIn("remark Ark: its destination vip-pf-diff is the public address of a NAT that was not written",
                      lines[i - 1])
        self.assertEqual(self.led[("rule", "3")]["status"], "disabled")

    def test_text_outside_ascii_is_left_out(self):
        self.assertTrue(all(ord(c) < 128 for c in self.t), [c for c in self.t if ord(c) > 127][:5])
        self.assertIn(" description Buro", self.t)                              # accent dropped, Arabic left out
        self.assertIn("remark lan-dmz_#1 ticket #123\n", self.t)                 # '?' and Arabic left out
        self.note("outside ASCII")

    def test_skip_rules_writes_no_acl_or_binding(self):
        out, t, _ = conv(rd(os.path.join(HERE, "fixtures", "fortigate", "fgt72-hq-vdom.conf")), "asa",
                         opts={"skip_sections": ["rules"]})
        self.assertNotIn("access-group", t)
        self.assertNotIn("deny ip any any", t)
        self.assertTrue(any("Firewall rules are unticked" in n["msg"] for n in out["notes"]))

    def test_security_level_port_and_merge_checks(self):
        m = fgt_like()
        bad = {k: dict(v) for k, v in FGT_MAP.items()}
        bad["port1"]["level"], bad["port2"]["level"] = 150, "abc"
        bad["dmz"]["port"] = "Gi0/3\nreload"
        out = asa.write(m, {"ifmap": bad})
        t, msgs_ = out["files"][0]["content"], [n["msg"] for n in out["notes"]]
        self.assertIn(" nameif inside\n security-level 100\n", t)
        self.assertTrue(any("security level 150 is outside 0-100" in x for x in msgs_))
        self.assertTrue(any("'abc' is not a number" in x for x in msgs_))
        self.assertNotIn("reload", t.replace("'Gi0/3\\nreload'", ""))           # never a line of its own
        self.assertNotRegex(t, r"(?m)^reload")
        merged = {k: dict(v) for k, v in FGT_MAP.items()}
        merged["port1"]["port"] = merged["wan1"]["port"]                        # lan and wan on one ASA port
        out = asa.write(fgt_like(), {"ifmap": merged})
        r = rows(out)[("interface", "port1")]
        self.assertEqual(r["status"], "partial")
        self.assertIn("10.0.0.1/24 is not written", r["reason"])
        self.assertTrue(any(n["level"] == "error" and "both map to GigabitEthernet0/0" in n["msg"] for n in out["notes"]))

    def test_unnamed_source_and_empty_peer(self):
        out, _, _ = conv(rd(os.path.join(HERE, "fixtures", "sophos", "sample2-interfaces-vpn.xml")), "asa")
        self.assertEqual(out["files"][0]["name"], "sophos-to-asa.txt")
        self.assertIn("unnamed Sophos", out["files"][-1]["content"])
        out = asa.write(vpn_model(peer=""), {"ifmap": SMALL_MAP})
        self.assertIn("(peer none)", out["files"][0]["content"])

    def test_asa_to_asa_keeps_the_implicit_permit(self):
        out, t, _ = conv(fix("asa922-lab-main.cfg"), "asa")
        self.assertNotIn("access-group inside_access_in", t)                    # inside had no ACL on the source
        self.assertNotIn("access-list inside_access_in extended deny ip any any", t)
        self.assertIn("access-group outside_access_in in interface outside", t)
        self.assertTrue(any("implicit higher-to-lower permit stays" in n["msg"] for n in out["notes"]))
        out, t, led = conv(fix("asa922-lab-main.cfg"), "asa", opts={"asa_default_allow": True})
        self.assertNotIn("inside_access_in", t)                                 # the synthesised permit is the ASA's own
        self.assertIn("implicit higher-to-lower permit", led[("rule", "implicit:inside")]["reason"])

    def test_compare_delta_appends_without_rebinding(self):
        import analyze, migrate
        a = fix("asa98-dc-synthetic.cfg")
        b = a.replace("object INSIDE-NET eq 1433", "object INSIDE-NET eq 1434")
        ma, mb = migrate.read("asa", a), migrate.read("asa", b)
        d, _ = analyze.diff(ma, mb)
        keys = [[x["kind"], x["key"]] for x in d if x["kind"] == "rule"]
        self.assertTrue(keys)
        sub, dels = analyze.delta(ma, mb, keys)
        ifmap = migrate.default_ifmap(mb, "asa", [])
        for k, (n, v) in enumerate(ifmap.items()):
            v["port"] = f"GigabitEthernet0/{k}"
        out = migrate.run(sub, "asa", ifmap, {"discard_unref": False})
        t = out["files"][0]["content"]
        self.assertNotIn("access-group", t)
        self.assertNotIn("deny ip any any", t)
        self.assertTrue(any("Compare delta" in n["msg"] for n in out["notes"]))
        chg = [x for x in d if x["kind"] == "rule" and x["status"] == "changed"]
        text = analyze.deletions_text(dels, "asa", "vault-asa", chg)
        self.assertIn(f"rule {chg[0]['key']} changed", text)
        self.assertIn("no access-list", text)

    # -- ASA as the source ---------------------------------------------------------------------------------------
    def test_reader_round2(self):
        m = asa.read(fix("asa98-dc-synthetic.cfg"))
        r = by_id(m)
        self.assertTrue(r["OUTSIDE_IN:2"]["guessed"])                           # a route lookup chose dmz
        self.assertFalse(r["OUTSIDE_IN:9"]["guessed"])                          # 'any' fanned out: not from routes
        self.assertFalse(r["GLOBAL_POLICY:2"]["guessed"])
        self.assertEqual(m["schedules"]["BUSINESS_HOURS"], {"kind": "recurring", "days": list(asa.DAYS[:5]),
                                                            "start": "08:00", "stop": "18:00"})
        led = {(x["kind"], x["name"]): x for x in m["ledger"]}
        self.assertEqual(led[("vpn", "tunnel-group 198.51.100.9")]["status"], "manual")   # no crypto map: no tunnel
        m = asa.read(fix("asa922-lab-main.cfg"))
        names_ = {x["name"] for x in m["ledger"] if x["kind"] == "other"}
        self.assertIn("no snmp-server", names_)
        self.assertNotIn("no", names_)
        self.assertFalse(any("summarised only" in n["msg"] for n in m["notes"]))
        self.assertEqual((m["vpns"][0]["pfs"], m["vpns"][0]["life2"]), ("", None))
        self.assertTrue(any("an ASA target keeps the implicit permit" in n["msg"] for n in m["notes"]))
        acl = {i["name"]: i.get("acl") for i in m["interfaces"]}
        self.assertEqual((acl["outside"], acl["inside"]), (True, False))      # inside: no access-group in the file

    def test_groups_with_ipv6_members_are_kept(self):
        """IPv6 round: mixed groups keep their IPv6 members (split per family where the target needs it)."""
        for tgt in ("fortigate", "sophos", "asa"):
            out, _, led = conv(fix("asa95-stig-fw.cfg"), tgt)
            row = led[("addr_group", "OBJG_GREY_NET")]
            self.assertIn(row["status"], ("converted", "changed"), tgt)
            self.assertNotIn("left out", row["reason"], tgt)                       # no member lost
            self.assertIn(led[("rule", "ACL_GRAY_MGMT_IN:4")]["status"], ("converted", "changed"), tgt)
        self.assertEqual(row["status"], "converted")                                   # ASA groups mix families

    def test_f5_note_does_not_count_option_disabled_rules(self):
        out, _, led = conv(fix("asa95-stig-fw.cfg"), "fortigate", opts={"asa_unref_acls": True})
        f5 = next((n["msg"] for n in out["notes"] if "were written disabled because" in n["msg"]), "0 rules")
        dis = [x for x in out["ledger"] if x["kind"] == "rule" and x["status"] == "disabled"
               and "not bound by access-group" not in x["reason"] and x["reason"] != "disabled in the source"]
        self.assertEqual(int(f5.split()[0]), len(dis))

    def test_asa_to_fortigate_nat_schedule_pfs_and_interface_forward(self):
        out, t, led = conv(fix("asa98-dc-synthetic.cfg"), "fortigate")
        self.assertIn("set nat enable", t)                                      # INSIDE-NET PAT on the global rules
        self.assertRegex(t, r'set name "GLOBAL_POLICY-2_\S*_nat"\n\s+set srcintf "port\d+"\n\s+set dstintf "port\d+"')
        self.assertEqual(led[("nat", "INSIDE-NET-nat")]["status"], "changed")
        self.assertIn('config firewall schedule recurring\n    edit "BUSINESS_HOURS"\n        set day monday tuesday '
                      'wednesday thursday friday\n        set start 08:00\n        set end 18:00', t)
        self.assertIn('set schedule "BUSINESS_HOURS"', t)
        self.assertNotEqual(led[("rule", "OUTSIDE_IN:4")]["status"], "disabled")
        _, t, _ = conv(fix("asa922-lab-main.cfg"), "fortigate")
        p2 = t.split("config vpn ipsec phase2-interface", 1)[1].split("\nend", 1)[0]
        self.assertIn("set pfs disable", p2)                                    # the ASA map has no 'set pfs'
        self.assertNotIn("set dhgrp", p2)
        _, t, _ = conv(SYN, "fortigate")
        p2 = t.split("config vpn ipsec phase2-interface", 1)[1].split("\nend", 1)[0]
        self.assertIn("set dhgrp 5", p2)                                        # 'set pfs group5' on the ASA
        _, t, led = conv(ASA_T3, "fortigate")
        vip = t.split("config firewall vip", 1)[1].split("\nend", 1)[0]
        for x in ("set extip 203.0.113.2", "set extport 2222", "set mappedport 22", "set portforward enable"):
            self.assertIn(x, vip)
        self.assertIn('set dstaddr "SRV2" "SRV2-nat"', t)                       # never the box's own address
        self.assertEqual(led[("nat", "SRV2-nat")]["status"], "converted")
        t1 = ASA_T3.replace("hostname t3", "hostname t1") + ("interface GigabitEthernet0/2\n nameif inside\n security-level "
                                                             "100\n ip address 10.1.0.1 255.255.0.0\n"
                                                             "object network LAN\n subnet 10.60.0.0 255.255.255.0\n"
                                                             " nat (dmz,outside) dynamic interface\n"
                                                             "access-list IN extended permit ip object LAN any\n"
                                                             "access-group IN in interface dmz\n")
        _, t, led = conv(t1, "fortigate")                                       # dmz -> any: fanned out to outside
        self.assertRegex(t, r'set name "IN-1_idIN:1_nat"\n\s+set srcintf "(port\d+)"\n\s+set dstintf "port\d+"\n')
        self.assertEqual(led[("nat", "LAN-nat")]["status"], "changed")
        self.assertEqual(led[("rule", "IN:1")]["status"], "changed")

    def test_hit_count_lines_must_match_the_rule(self):
        aces = {}
        got = asa.parse_hitcounts("access-list OUTSIDE_IN line 7 extended permit tcp any6 any6 eq https (hitcnt=0) 0x1\n"
                                  "access-list OUTSIDE_IN line 2 extended permit object-group WEB-SVCS any4 object-group "
                                  "DMZ-SERVERS log informational interval 300 (hitcnt=5) 0x2\n", aces)
        self.assertEqual(got, {("OUTSIDE_IN", 7): 0, ("OUTSIDE_IN", 2): 5})
        r = by_id(asa.read(fix("asa98-dc-synthetic.cfg")))
        self.assertNotEqual(asa.ace_key(aces[("OUTSIDE_IN", 7)]), asa.ace_key(r["OUTSIDE_IN:7"]["ace"]))
        self.assertEqual(asa.ace_key(aces[("OUTSIDE_IN", 2)]), asa.ace_key(r["OUTSIDE_IN:2"]["ace"]))
        import report, support                                                  # an ACL on 2 interfaces: one total
        self.assertEqual(report._hit({"S@inside:1": 500, "S:1": 7}, "S@inside:1"), "500 (ACL total)")
        self.assertEqual(report._hit({"S@inside:1": 500, "S:1": 7}, "S:1"), 7)
        self.assertEqual(support.model_counts(asa.read(fix("asa98-dc-synthetic.cfg")))["IPsec site-to-site"], 1)


class SweepFindings(unittest.TestCase):
    def test_fragment_nameifs_get_stub_interfaces(self):
        m = asa.read(rd(os.path.join(HERE, "fixtures", "asa", "asa-batfish-nat-object-mixed.cfg")))
        self.assertEqual([(i["name"], i["kind"], i["ip"]) for i in m["interfaces"]],
                         [("outside", "other", ""), ("inside", "other", "")])
        self.assertTrue([x for x in msgs(m, "info") if "partial config" in x])
        ifm = {"outside": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0},
               "inside": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100}}
        self.assertGreater(asa.write(m, {"ifmap": ifm})["stats"].get("nat", 0), 0)      # mappable, so written


# System execution space of a multi-context ASA (docs/research/hitcounts.md [15]-[17]): interfaces are only allocated,
# rules live in each context's own config.
ASA_SYSTEM = """: Saved
:
ASA Version 9.12(4) <system>
!
hostname FW-DC
mac-address auto
!
interface GigabitEthernet0/0
!
interface GigabitEthernet0/1
!
interface GigabitEthernet0/2
!
interface GigabitEthernet0/2.100
 vlan 100
!
interface Management0/0
!
class default
  limit-resource All 0
  limit-resource ASDM 5
!
ftp mode passive
pager lines 24
failover
failover lan unit primary
failover lan interface FOLINK GigabitEthernet0/3
admin-context admin
context admin
  allocate-interface Management0/0
  config-url disk0:/admin.cfg
!
context CUST-A
  description Customer A edge
  allocate-interface GigabitEthernet0/0 outside
  allocate-interface GigabitEthernet0/1 inside
  config-url disk0:/cust-a.cfg
  join-failover-group 1
!
context CUST-B
  allocate-interface GigabitEthernet0/2.100
  config-url disk0:/cust-b.cfg
!
prompt hostname context
: end
"""
# 'changeto context CUST-A' + 'show running-config': a context's own config reads like single mode
ASA_CONTEXT = """: Saved
:
ASA Version 9.12(4) <context>
!
hostname CUST-A
!
interface outside
 nameif outside
 security-level 0
 ip address 203.0.113.10 255.255.255.0
!
interface inside
 nameif inside
 security-level 100
 ip address 10.20.0.1 255.255.255.0
!
object network WEB
 host 10.20.0.10
access-list OUT-IN extended permit tcp any object WEB eq https
access-group OUT-IN in interface outside
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
: end
"""


class MultiContext(unittest.TestCase):
    def test_system_context(self):
        self.assertEqual(asa.contexts(ASA_SYSTEM), ["admin", "CUST-A", "CUST-B"])
        self.assertEqual(asa.contexts(ASA_SYSTEM.encode()), ["admin", "CUST-A", "CUST-B"])
        self.assertTrue(asa.detect(ASA_SYSTEM))
        m = asa.read(ASA_SYSTEM, "system.cfg")
        self.assertEqual(m["rules"], [])
        err = [x for x in msgs(m, "error") if "multi-context" in x]
        self.assertEqual(len(err), 1)
        self.assertIn("CUST-A disk0:/cust-a.cfg", err[0])
        self.assertIn("Ark cannot fetch it", err[0])
        rows = {r["name"]: r for r in m["ledger"] if r["kind"] == "other"}
        self.assertEqual([rows[f"context {c}"]["status"] for c in ("admin", "CUST-A", "CUST-B")], ["manual"] * 3)
        self.assertIn("changeto context CUST-B", rows["context CUST-B"]["action"])
        self.assertNotIn("context", rows)                    # one row per context, not one for the keyword

    def test_context_config_reads_as_single_mode(self):
        self.assertEqual(asa.contexts(ASA_CONTEXT), [])
        m = asa.read(ASA_CONTEXT, "cust-a.cfg")
        self.assertEqual(m["hostname"], "CUST-A")
        self.assertFalse([x for x in msgs(m) if "context" in x.lower()])
        self.assertEqual([(r["src_if"], r["action"]) for r in m["rules"]], [(["outside"], "accept")])



# ---- IPv6, BGP and OSPF (docs/features-api.md "IPv6, dynamic routing and trust features"; docs/research/asa.md) ----
DUAL = "asa920-synthetic-ipv6-routing.cfg"
SECRETS = ("FAKEBGPKEY9", "FAKEOSPFKEY1")
DUAL_MAP = {"wan1": {"port": "GigabitEthernet0/0", "nameif": "outside", "level": 0},
            "lan": {"port": "GigabitEthernet0/1", "nameif": "inside", "level": 100}}


def dual_model(**bgp):
    """A non-ASA source (FortiGate-like) with IPv6 and basic BGP/OSPF, some of it beyond what the ASA writer takes."""
    m = model.empty("fortigate", hostname="fgt-dual")
    m["interfaces"] = [model.iface("wan1", ip="203.0.113.2/30", ip6="2001:db8:ffff::2/64", role="wan"),
                       model.iface("lan", ip="10.1.0.1/24", ip6="2001:db8:1::1/64", role="lan")]
    m["addresses"] = [model.addr("LAN6", "subnet", "2001:db8:1::/64"), model.addr("WEB6", "host", "2001:db8:1::80"),
                      model.addr("R6", "range", "2001:db8:1::10-2001:db8:1::1f")]
    m["addr_groups"] = [{"name": "MIX", "members": ["WEB6", "R6"], "comment": ""}]
    m["services"] = [model.svc("HTTPS", "tcp", [[443, 443]])]
    m["rules"] = [model.rule("1", name="lan6-out", src_if=["lan"], dst_if=["wan1"], src=["LAN6"], action="accept"),
                  model.rule("2", name="web6-in", src_if=["wan1"], dst_if=["lan"], dst=["MIX"], services=["HTTPS"],
                             action="accept")]
    m["routes"] = [model.route("::/0", "2001:db8:ffff::1", "wan1", 10), model.route("2001:db8:40::/48", "", "lan")]
    nb = lambda ip, ras, **kw: dict({"ip": ip, "remote_as": ras, "description": "", "update_source": "",
                                     "shutdown": False, "ebgp_multihop": None}, **kw)
    m["bgp"] = dict({"asn": 65010, "router_id": "10.255.0.1", "neighbors": [
        nb("203.0.113.1", 64500, description="isp"), nb("2001:db8:ffff::1", 64500, update_source="wan1", ebgp_multihop=2),
        nb("10.9.9.9", 65010, update_source="dmz9"), nb("not-an-ip", 1)],
        "networks": ["10.1.0.0/24", "2001:db8:1::/64"], "redistribute": ["connected", "rip"]}, **bgp)
    m["ospf"] = {"router_id": "10.255.0.1", "areas": [{"id": "0.0.0.0", "networks": ["10.1.0.0/24", "2001:db8:1::/64"],
                                                       "interfaces": ["lan"]}], "passive": ["lan"],
                 "redistribute": ["static", "bgp"]}
    return m


class Ipv6Routing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = asa.read(fix(DUAL), DUAL)
        cls.out = asa.write(cls.m, {"ifmap": ident_map(cls.m)})
        cls.t = cls.out["files"][0]["content"]
        cls.m2 = asa.read(cls.t)

    def test_reader_ipv6(self):
        m = self.m
        self.assertEqual({i["name"]: i["ip6"] for i in m["interfaces"]},
                         {"outside": "2001:db8:ffff::2/64", "inside": "2001:db8:1::1/64", "dmz": "2001:db8:10::1/64"})
        a = {x["name"]: x for x in m["addresses"]}
        self.assertEqual([(a[n]["type"], a[n]["value"]) for n in ("LAN6", "WEB6", "RANGE6")],
                         [("subnet", "2001:db8:1::/64"), ("host", "2001:db8:10::80"),
                          ("range", "2001:db8:1::100-2001:db8:1::1ff")])
        self.assertEqual({model.family(a[x]) for x in {g["name"]: g for g in m["addr_groups"]}["WEB-DUAL"]["members"]},
                         {4, 6})                                               # ASA groups mix families
        r = by_id(m)
        self.assertEqual((r["OUTSIDE_IN:2"]["src"], r["OUTSIDE_IN:2"]["dst"]), (["any6"], ["any6"]))
        self.assertEqual(svcdef(m, r["OUTSIDE_IN:2"]["services"][0])["proto"], "icmp6")
        self.assertEqual(a[r["INSIDE_IN:4"]["dst"][0]]["value"], "2001:db8:10::/64")   # inline IPv6 prefix
        self.assertEqual(r["INSIDE_IN:1"]["dst_if"], ["outside", "dmz"])           # ::/0 and the connected dmz /64
        self.assertEqual([(x["dst"], x["gateway"], x["interface"], x["distance"]) for x in m["routes"] if ":" in x["dst"]],
                         [("::/0", "2001:db8:ffff::1", "outside", 1), ("2001:db8:40::/48", "2001:db8:1::fe", "inside", 5)])
        led = rows(m)
        self.assertEqual(led[("nat", "LAN6-nat")]["status"], "manual")             # NAT66: note only
        self.assertIn("NAT66", led[("nat", "LAN6-nat")]["reason"])
        self.assertEqual(led[("route", "ipv6 router ospf 1")]["status"], "manual")  # OSPFv3: note only
        self.assertFalse([x for x in msgs(m) if "outside (ipv6 enable" in x])     # implied by the address

    def test_reader_bgp_ospf_and_no_secrets(self):
        b, o = self.m["bgp"], self.m["ospf"]
        self.assertEqual((b["asn"], b["router_id"]), (65010, "10.255.0.1"))
        nb = {n["ip"]: n for n in b["neighbors"]}
        self.assertEqual(list(nb), ["203.0.113.1", "10.1.0.2", "198.51.100.9", "2001:db8:ffff::1"])
        self.assertEqual((nb["203.0.113.1"]["remote_as"], nb["203.0.113.1"]["description"]), (64500, "ISP-A transit"))
        self.assertEqual(nb["10.1.0.2"]["update_source"], "inside")
        self.assertEqual((nb["198.51.100.9"]["ebgp_multihop"], nb["198.51.100.9"]["shutdown"]), (3, True))
        self.assertEqual(b["networks"], ["10.1.0.0/24", "2001:db8:1::/64"])
        self.assertEqual(b["redistribute"], ["connected", "static"])
        for w in ("password", "route-map ISP-IN", "redistribute static only in address-family ipv4"):
            self.assertIn(w, b["lost"])
        self.assertEqual(rows(self.m)[("bgp", "AS 65010")]["status"], "partial")
        self.assertEqual(o["router_id"], "10.255.0.1")
        self.assertEqual([(a["id"], a["networks"], a["interfaces"]) for a in o["areas"]],
                         [("0.0.0.0", ["10.1.0.0/24"], ["inside"]), ("0.0.0.1", ["172.16.10.0/24"], ["dmz"])])
        self.assertEqual(o["redistribute"], ["static"])
        self.assertIn("keys are never read", o["lost"])
        for k in SECRETS:                                                       # never read, never printed
            self.assertNotIn(k, json.dumps(self.m))
            self.assertNotIn(k, json.dumps(self.out))

    def test_writer_asa_syntax(self):
        t = self.t
        for line in (" ipv6 address 2001:db8:ffff::2/64", "object network WEB6\n host 2001:db8:10::80",
                     "object network RANGE6\n range 2001:db8:1::100 2001:db8:1::1ff",
                     "object network LAN6\n subnet 2001:db8:1::/64",
                     "access-list outside_access_in extended permit object-group WEB-PORTS any object-group WEB-DUAL\n",
                     "access-list inside_access_in extended permit ip object LAN6 any6\n",
                     "access-list inside_access_in extended permit ip object LAN4 any4\n",
                     "ipv6 route outside ::/0 2001:db8:ffff::1 1\n", "ipv6 route inside 2001:db8:40::/48 2001:db8:1::fe 5\n",
                     "router bgp 65010\n address-family ipv4 unicast\n  bgp router-id 10.255.0.1\n"
                     "  neighbor 203.0.113.1 remote-as 64500\n  neighbor 203.0.113.1 description ISP-A transit\n"
                     "  neighbor 203.0.113.1 activate\n",
                     "  neighbor 10.1.0.2 update-source inside\n", "  neighbor 198.51.100.9 ebgp-multihop 3\n",
                     "  network 10.1.0.0 mask 255.255.255.0\n",
                     " address-family ipv6 unicast\n  neighbor 2001:db8:ffff::1 remote-as 64500\n"
                     "  neighbor 2001:db8:ffff::1 activate\n  network 2001:db8:1::/64\n",
                     "router ospf 1\n router-id 10.255.0.1\n network 10.1.0.0 255.255.255.0 area 0.0.0.0\n"
                     " network 172.16.10.0 255.255.255.0 area 0.0.0.1\n redistribute static subnets\n"):
            self.assertIn(line, t)
        self.assertNotIn("nat (inside,outside) dynamic interface ipv6", t)       # NAT66 never written
        led = rows(self.out)
        self.assertEqual((led[("bgp", "AS 65010")]["status"], led[("ospf", "OSPF")]["status"]), ("partial", "partial"))
        self.assertEqual(self.out["stats"]["dynamic_routing"], 2)
        sec = {f["name"]: f["content"] for f in self.out["files"]}
        self.assertIn("router bgp 65010", next(v for k, v in sec.items() if k.startswith("07-routes")))

    def test_round_trip(self):
        """ASA -> model -> ASA -> model keeps the IPv6 objects, rules, routes and the basic BGP/OSPF sections."""
        m, m2 = self.m, self.m2
        self.assertFalse([x for x in msgs(m2, "error")])
        self.assertEqual([(i["name"], i["ip6"]) for i in m2["interfaces"]], [(i["name"], i["ip6"]) for i in m["interfaces"]])
        v6 = lambda mm: sorted(a["value"] for a in mm["addresses"] if model.family(a) == 6)
        self.assertEqual(v6(m2), v6(m))
        fam = lambda mm: [(r["action"], sorted({model.family(a) for x in r["src"] + r["dst"] for a in
                                                 flatten_vals(mm, x)})) for r in mm["rules"]]
        self.assertEqual(fam(m2), fam(m))
        self.assertEqual(sorted((r["dst"], r["gateway"], r["interface"]) for r in m2["routes"]),
                         sorted((r["dst"], r["gateway"], r["interface"]) for r in m["routes"]))
        strip = lambda d: {k: v for k, v in d.items() if k != "lost"}
        self.assertEqual(strip(m2["bgp"]), dict(strip(m["bgp"]), redistribute=["connected", "static"]))
        self.assertEqual(strip(m2["ospf"]), strip(m["ospf"]))
        self.assertNotIn("lost", m2["ospf"])                                     # what is left is all written
        again = asa.write(m2, {"ifmap": ident_map(m2)})["files"][0]["content"]
        dyn = lambda t: [x for x in t[t.index("\nrouter bgp"):].splitlines() if not x.startswith("!")]
        self.assertEqual(dyn(again), dyn(self.t))                                # second pass: same BGP/OSPF lines

    def test_writer_from_another_vendor(self):
        out = asa.write(dual_model(), {"ifmap": DUAL_MAP})
        t, led = out["files"][0]["content"], rows(out)
        for line in (" ipv6 address 2001:db8:ffff::2/64\n", "ipv6 route outside ::/0 2001:db8:ffff::1 10\n",
                     "access-list inside_access_in extended permit ip object LAN6 any6\n",
                     "object-group network MIX\n network-object object WEB6\n network-object object R6\n",
                     "  neighbor 2001:db8:ffff::1 ebgp-multihop 2\n  neighbor 2001:db8:ffff::1 update-source outside\n",
                     "  neighbor 10.9.9.9 remote-as 65010\n  neighbor 10.9.9.9 activate\n",
                     "  network 2001:db8:1::/64\n  redistribute connected\n",
                     " network 10.1.0.0 255.255.255.0 area 0.0.0.0\n redistribute static subnets\n"
                     " redistribute bgp 65010 subnets\n"):
            self.assertIn(line, t)
        self.assertRegex(t, r"permit object HTTPS any6 object-group MIX\n")       # model any -> any6 (IPv6 dst)
        cfg = "\n".join(x for x in t.splitlines() if not x.startswith("!"))          # '! Warning:' lines name them
        for bad in ("redistribute rip", "not-an-ip", "passive-interface", "update-source dmz9", "network 2001:db8:1::/64 area"):
            self.assertNotIn(bad, cfg)
        self.assertEqual(led[("route", "2001:db8:40::/48 via - on lan")]["status"], "manual")   # no gateway
        b, o = led[("bgp", "AS 65010")], led[("ospf", "OSPF")]
        self.assertEqual((b["status"], o["status"]), ("partial", "partial"))
        for w in ("redistribute rip", "not-an-ip", "dmz9"):
            self.assertIn(w, b["reason"])
        for w in ("passive", "2001:db8:1::/64 (IPv6 is OSPFv3"):
            self.assertIn(w, o["reason"])
        self.assertTrue(any("9.3(2)" in n["msg"] and "9.18(2)" in n["msg"] for n in out["notes"]))
        self.assertFalse(msgs(asa.read(t), "error"))

    def test_what_the_asa_cannot_take_is_not_written(self):
        out = asa.write(dual_model(asn="65010.70000"), {"ifmap": DUAL_MAP})        # asdot part > 65535
        t, led = out["files"][0]["content"], rows(out)
        self.assertNotIn("router bgp", t)
        self.assertEqual(led[("bgp", "AS 65010.70000")]["status"], "manual")
        self.assertIn("redistribute bgp (BGP is not written)", led[("ospf", "OSPF")]["reason"])
        m = dual_model()
        m["ospf"]["areas"] = [{"id": "0.0.0.0", "networks": ["2001:db8:1::/64"], "interfaces": []}]
        out = asa.write(m, {"ifmap": DUAL_MAP})
        self.assertNotIn("router ospf", out["files"][0]["content"])
        self.assertEqual(rows(out)[("ospf", "OSPF")]["status"], "manual")
        out = asa.write(dual_model(asn="4200000000"), {"ifmap": DUAL_MAP})            # 4-byte AS: 1-4294967295
        self.assertIn("router bgp 4200000000\n", out["files"][0]["content"])

    def test_cross_vendor_sources(self):
        """Other vendors' IPv6/BGP/OSPF fixtures -> ASA: valid output that the ASA reader reads back."""
        cases = (("huawei", "usg6000e-synthetic-ipv6-routing.cfg"), ("paloalto", "extra/ark-synthetic-ipv6-bgp-ospf-set.txt"),
                 ("sophos", "sfos-ipv6-synthetic.xml"), ("fortigate", "extra/bf-bgp.conf"), ("fortigate", "fgt72-small.conf"))
        for vendor, name in cases:
            path = os.path.join(HERE, "fixtures", vendor, name)
            if not os.path.exists(path):
                continue
            with self.subTest(name):
                import migrate
                text = rd(path)
                src = migrate.read(migrate.detect(text), text, name)
                out, t, led = conv(text, "asa")
                back = asa.read(t)
                self.assertFalse([x for x in msgs(back, "error")], name)
                if any(i.get("ip6") for i in src["interfaces"]):
                    self.assertIn(" ipv6 address ", t)
                for r in src["routes"]:                                           # every IPv6 route: a row
                    if model.family(r["dst"]) == 6:
                        self.assertIn(led[("route", model.key_of("route", r))]["status"], ("converted", "manual"), name)
                if "\nipv6 route " in t:
                    self.assertTrue(any(model.family(r["dst"]) == 6 for r in back["routes"]), name)
                if src.get("bgp"):
                    self.assertTrue(any(k == "bgp" for k, _ in led), name)
                    if "router bgp" in t:
                        self.assertTrue({n["ip"] for n in back["bgp"]["neighbors"]} <=
                                        {n["ip"] for n in src["bgp"]["neighbors"]}, name)
                if src.get("ospf") and "router ospf" in t:
                    self.assertTrue(back["ospf"]["areas"], name)

    def test_asa_source_to_other_targets(self):
        """The dual-stack fixture runs into the other writers without errors; keys never reach any output."""
        for tgt in ("fortigate", "sophos"):
            with self.subTest(tgt):
                out, t, led = conv(fix(DUAL), tgt)
                blob = json.dumps(out, default=str)
                self.assertIn("2001:db8:10::80", blob)
                for k in SECRETS:
                    self.assertNotIn(k, blob)


def sweep(rel, tgt="asa"):
    """Public fixture -> (source model, run, output text, ledger by (kind, name)) with the suggested map, as
    tools/eq_sweep.py does."""
    import migrate, batch
    data = open(os.path.join(HERE, "fixtures", rel), "rb").read()
    v = migrate.detect(data)
    m = migrate.read(v, data if v in migrate.BYTES_IN else batch.decode(data), os.path.basename(rel))
    out = migrate.run(m, tgt, batch.ifmap_for(m, tgt, {}), {})
    return m, out, out["files"][0]["content"], {(r["kind"], r["name"]): r for r in out["ledger"]}


def group_nets(t, line_re):
    """Networks of the object-group an ACE (regex with one group: its name) names, via the written objects."""
    import ipaddress
    g = re.search(line_re, t)[1]
    body = re.search(rf"object-group network {re.escape(g)}\n((?: .*\n)+)", t)[1]
    out = []
    for o in re.findall(r"network-object object (\S+)", body):
        b = re.search(rf"object network {re.escape(o)}\n (subnet|host) (\S+)(?: (\S+))?", t)
        out.append(ipaddress.ip_network(b[2] if b[1] == "host" else f"{b[2]}/{b[3]}" if b[3] else b[2]))
    return out


class EquivalenceRound(unittest.TestCase):
    """Sweep differences (tools/eq_sweep.py --one ... asa) traced to the ASA module: ground truth is the device."""

    def test_reader_mode_a_keeps_the_ingress_with_intra_interface(self):
        """08-cisco-asa-format.md: with 'same-security-traffic permit intra-interface' the ingress ACL also passes
        hairpin traffic, so 'any' fans out to the ingress interface too."""
        m = asa.read(fix("asa98-dc-synthetic.cfg"))
        self.assertEqual(m["same_security"], ["inter-interface"])            # for the simulator
        s = asa.read(SYN)
        self.assertEqual(s["same_security"], ["intra-interface"])
        self.assertIn("outside", by_id(s)["OUTSIDE_IN:6"]["dst_if"])

    def test_writer_hairpin_for_destination_any(self):
        """A PAN-OS from-any/to-any rule matches U-turn traffic (model dst_if any = every interface, the ingress
        too): the ASA needs intra-interface. An ASA source's global rules (read as any) keep the box's setting."""
        _, _, t, _ = sweep("paloalto/extra/batfish-nat-service.txt")
        self.assertIn("same-security-traffic permit intra-interface\n", t)
        _, _, t, _ = sweep("asa/asa98-dc-synthetic.cfg")
        self.assertNotIn("intra-interface", t)

    def test_inactive_rules_open_no_same_security(self):
        """sonicos7 doc rule 2 (LAN->LAN) is written inactive for its schedule: no intra-interface for it, so
        outside->outside to the port forward's server is not hairpinned (the SonicWall denies WAN->WAN)."""
        _, _, t, led = sweep("sonicwall/sonicos7-cli-doc-examples.txt")
        self.assertNotIn("same-security-traffic", t)
        self.assertNotIn("limited to destination interfaces", led[("rule", "1")]["reason"])

    def test_destination_limit_on_named_networks_is_written_as_routed_networks(self):
        """bf-firewall_vi_policy rule 2: any -> zone1 (port2, port3), dst addr2 10.0.0.0/16. On the FortiGate only
        the parts routed to port2/port3 match; the ACE names exactly those, not all of addr2 (any egress)."""
        _, _, t, led = sweep("fortigate/extra/bf-firewall_vi_policy.conf")
        self.assertIn("access-list inside2_access_in extended permit ip any4 object n_10.0.2.0_23\n", t)
        self.assertNotRegex(t, r"permit ip any4 object addr2\b")
        self.assertEqual(led[("rule", "2")]["status"], "changed")

    def test_wan_without_default_route_is_everything_not_routed_elsewhere(self):
        """usg6000v1 tr_to_un (trust -> untrust, dst any) with no default route: written as every network not routed
        to the other interfaces, so trust -> dmz (10.0.3.0/24 etc.) is no longer opened (default deny on the USG)."""
        m, _, t, led = sweep("huawei/usg6000v1-zones-policy-lab.cfg")
        nets = group_nets(t, r"access-list inside_access_in extended permit ip object-group ark_net_\d+ "
                             r"object-group (ark_net_\d+)\n")
        import ipaddress
        inside = [ipaddress.ip_interface(i["ip"]).network for i in m["interfaces"] if i.get("ip")
                  and i["name"] != "GigabitEthernet1/0/0"]
        self.assertTrue(inside)
        self.assertFalse([n for n in nets for x in inside if n.overlaps(x)], inside)
        self.assertTrue(any(ipaddress.ip_address("203.0.113.7") in n for n in nets))
        self.assertEqual(led[("rule", "2")]["status"], "changed")

    def test_sophos_info_note_is_not_dynamic_routing(self):
        """sfos-ipv6-synthetic rule 3 LAN6_out_any (LAN -> WAN, Any IPv6): the Sophos 'export holds no dynamic routing'
        info note no longer blocks narrowing, so LAN -> DMZ IPv6 (2001:db8:20::/64) is not opened."""
        import ipaddress
        _, _, t, led = sweep("sophos/sfos-ipv6-synthetic.xml")
        nets = group_nets(t, r"access-list inside_access_in extended permit ip any6 object-group (ark_net_\d+)\n")
        self.assertFalse(any(ipaddress.ip_address("2001:db8:20::80") in n for n in nets))
        self.assertTrue(any(ipaddress.ip_address("2001:4860::8888") in n for n in nets))
        self.assertEqual(led[("rule", "3")]["status"], "changed")

    def test_accept_beyond_its_destination_interfaces_is_inactive_with_an_error(self):
        """The source's implicit deny counts like a later deny: an accept that cannot be narrowed (FQDN destination,
        here fgt72-small rule 4 plc-updates) is written inactive with an Error and a 'disabled' row, never partial."""
        _, out, t, led = sweep("fortigate/fgt72-small.conf")
        self.assertEqual(led[("rule", "4")]["status"], "disabled")
        self.assertIn("which the source denied", led[("rule", "4")]["reason"])
        self.assertRegex(t, r"(?m)^! Error: rule 4: an ASA ACL cannot limit it to destination interface")
        self.assertFalse([r for r in out["ledger"] if r["kind"] == "rule" and r["status"] == "partial" and
                          "limited to destination interfaces" in r["reason"]])

    def test_bgp_learning_by_the_wan_only_still_narrows(self):
        """MP-BGP neighbors on the WAN only (sonicos7 ipv6-routing): 'v6 out' (LAN -> WAN) is every IPv6 network
        not routed elsewhere; OSPFv2 on X0 does not stop IPv6 narrowing. lab-htl (BGP on port1/port5): an inter-VLAN
        rule is narrowed with the learned-route caveat in its ledger row."""
        import ipaddress
        _, _, t, led = sweep("sonicwall/ark-synthetic-sonicos7-ipv6-routing.txt")
        nets = group_nets(t, r"access-list inside_access_in extended permit ip object v6_LAN object-group (ark_net_\d+)\n")
        self.assertTrue(any(ipaddress.ip_address("2001:db9::1") in n for n in nets))      # (a v6 /32 object)
        self.assertFalse(any(ipaddress.ip_address("2001:db8:10::5") in n for n in nets))   # X0's own network
        _, _, t, led = sweep("fortigate/extra/lab-htl-fav1.conf")
        self.assertEqual(led[("rule", "21")]["status"], "changed")
        self.assertIn("BGP/OSPF also learn routes by port1, port5", led[("rule", "21")]["reason"])
        self.assertNotRegex(t, r"(?m)^access-list \S+ extended permit ip any4 any4$")      # rule 100 no longer

    def test_ipv6_slash_32_literal_is_a_subnet(self):
        m = model.empty("fortigate", hostname="V6")
        m["interfaces"] = [model.iface("lan", ip6="2001:db8:10::1/64", role="lan"),
                           model.iface("wan", ip6="2001:db8:ffff::2/64", role="wan")]
        m["routes"] = [model.route("::/0", "2001:db8:ffff::1", "wan")]
        m["addresses"] = [model.addr("v6net", "subnet", "2001:db8:10::/64")]
        m["rules"] = [model.rule("1", src_if=["lan"], dst_if=["wan"], src=["v6net"], action="accept")]
        t = asa.write(m, {"ifmap": {"lan": {"port": "Gi0/1", "nameif": "inside", "level": 100},
                                    "wan": {"port": "Gi0/0", "nameif": "outside", "level": 0}}})["files"][0]["content"]
        self.assertIn(" subnet 2001:db9::/32\n", t)
        self.assertNotIn("host 2001:db9::", t)

    def test_eui64_connected_network_is_in_the_routing_view(self):
        """'ipv6 address X/64 eui-64': the ASA routes that /64 as connected (the address comes from the MAC)."""
        m = asa.read(fix("asa95-stig-fw.cfg"))
        i = {x["name"]: x for x in m["interfaces"]}
        self.assertEqual((i["INSIDE"]["ip6"], i["INSIDE"]["net6"]), ("", "2001:c5fc:ffff:a5a0::/64"))
        self.assertIn({"dst": "2001:c5fc:ffff:a5a0::/64", "gateway": "", "interface": "INSIDE", "source": "connected"},
                      asa.connected_routes(m))

    def test_port_forward_ace_only_where_the_nat_untranslates(self):
        """sonicos7 rule 1 'Web in' (WAN = X1 + X3): the NAT translates on X1 only, so the ACE on the real server is
        written on outside only; on outside2 it could pass nothing but traffic sent straight to the real address."""
        _, _, t, led = sweep("sonicwall/ark-synthetic-sonicos7.exp")
        self.assertRegex(t, r"access-list outside_access_in extended permit tcp any4 object Web_Server_Private eq 80")
        self.assertNotRegex(t, r"access-list outside2_access_in .*Web_Server_Private")

    def test_real_address_exposure_is_an_error(self):
        """ASA 8.3+ ACLs match the real address after NAT (08-cisco-asa-format.md:259), so a FortiGate VIP rule's ACE
        also admits traffic sent straight to the server: written inactive, with an Error mark and a 'disabled' row."""
        _, _, t, led = sweep("fortigate/fgt74-vigil-demo.conf")
        self.assertRegex(t, r"(?m)^! Error: rule 1: destination web-vip \(a NAT public address\) is written as the real "
                            r"address 10\.20\.30\.10 .* sent straight to 10\.20\.30\.10, which the source rule did not")
        self.assertRegex(t, r"(?m)^access-list outside_access_in extended permit .* object h_10\.20\.30\.10 log inactive$")
        self.assertEqual(led[("rule", "1")]["status"], "disabled")

    def test_forward_no_rule_allowed_is_an_error(self):
        """sfos-synthetic-full: 'DNAT web' forwards #Port2:443, but rule 2 names the real web-srv, not the public
        address (Sophos rules match the pre-NAT destination): on the ASA rule 2's ACE would pass the forward."""
        _, out, t, led = sweep("sophos/sfos-synthetic-full.xml")
        self.assertRegex(t, r"(?m)^! Error: nat DNAT web: no source rule allowed traffic to its public address")
        self.assertEqual(led[("nat", "DNAT web")]["status"], "partial")
        self.assertTrue(any(n["level"] == "error" and "DNAT web" in n["msg"] for n in out["notes"]))


def flatten_vals(m, name):
    """Address dicts behind a rule field name (groups flattened; 'any' -> family 0)."""
    a, _ = model.index(m)
    groups = {g["name"]: g for g in m["addr_groups"]}
    return [a.get(x) or x for x in model.flatten(name, groups)]


if __name__ == "__main__":
    unittest.main(verbosity=1)
