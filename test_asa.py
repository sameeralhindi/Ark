"""Tests for asa.py (Cisco ASA reader/writer): python test_asa.py"""
import glob, json, os, re, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asa, model
from model import ANY

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = sorted(glob.glob(os.path.join(HERE, "fixtures", "asa", "*.cfg")))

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
        for f in glob.glob(os.path.join(HERE, "fixtures", "fortigate", "*")) + \
                glob.glob(os.path.join(HERE, "fixtures", "sophos", "*")):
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
        self.assertNotIn("OUTSIDE_IN:8", r)                                 # any6 rule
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
        self.assertEqual(len(g["OBJG_FMC"]["members"]), 2)                    # IPv6 members dropped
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
        self.assertNotIn("V6", a)
        self.assertEqual(a["DMZ-SRV"]["comment"], "dmz server")
        g = {x["name"]: x for x in self.m["addr_groups"]}
        self.assertEqual(g["SERVERS"]["members"], ["h_10.1.1.10", "n_172.16.0.0_24", "DMZ-SRV", "NESTED"])
        self.assertNotIn("ONLY6", g)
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
        for rid, word in (("OUTSIDE_IN:17", "IPv6"), ("OUTSIDE_IN:18", "own interface"), ("OUTSIDE_IN:22", "IPv6"),
                          ("OUTSIDE_IN:23", "netmask")):
            self.assertNotIn(rid, self.r)
            self.assertTrue(any(rid in x and word in x for x in msgs(self.m)), rid)
        self.assertFalse(self.r["INSIDE_IN:5"]["enabled"])                               # security-group
        self.assertEqual(self.r["INSIDE_IN:3"]["users"], ["CORP\\bob"])
        self.assertTrue(any("UNUSED" in x for x in msgs(self.m, "info")))

    def test_destination_interfaces(self):
        r = self.r
        self.assertEqual(r["OUTSIDE_IN:3"]["dst_if"], ["inside"])
        self.assertTrue(r["OUTSIDE_IN:3"]["guessed"])
        self.assertEqual(r["OUTSIDE_IN:5"]["dst_if"], ["inside", "dmz"])                 # group spans two nets
        self.assertEqual(r["OUTSIDE_IN:6"]["dst_if"], ["inside", "users", "dmz"])         # any: mode A, no mgmt/spare/self/same level
        self.assertEqual(r["OUTSIDE_IN:21"]["dst_if"], ["inside"])                       # static route
        self.assertEqual(r["INSIDE_IN:2"]["dst_if"], ["inside"])                         # intra-interface permitted
        self.assertEqual(r["INSIDE_IN:4"]["dst_if"], ["outside"])                        # default route
        self.assertEqual(r["OUTSIDE_IN:16"]["dst_if"], ["inside", "users", "dmz"])       # FQDN: all but source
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
        self.assertEqual(self.r["OUTSIDE_IN:3"]["dst"], ["h_10.1.1.10", "WEB-PUB"])   # port forward's public address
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
                         [("0.0.0.0/0", "outside", 1), ("10.9.0.0/16", "inside", 1), ("198.18.0.0/15", "outside", 5)])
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
        self.assertEqual(self.out["files"][0]["name"], "FGT-1-asa.txt")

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
        self.assertNotIn("ssl.root", t)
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
        self.has("access-list inside_access_in extended permit ip object-group LANS any4 log")
        self.has("access-list inside2_access_in extended permit ip object-group LANS any4 log")
        self.has("nat (inside,outside) after-auto source dynamic LANS interface")
        self.has("nat (inside2,outside) after-auto source dynamic LANS interface")
        self.note("twice NAT scoped by source and destination")

    def test_vip_swap_to_real(self):
        # FortiGate policies match the REAL port: HTTP (80) does not reach the 80->8080 forward, DNS reaches 53->53
        self.has("access-list outside_access_in extended permit tcp any4 object SRV eq 53")
        self.has("access-list outside_access_in extended permit udp any4 object SRV eq 53")
        self.assertNotRegex(self.t, r"access-list .*(eq 8080|SRV-PUB)")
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
        self.note("Rule 3", "left out")

    def test_groups_schedule_reject_profiles(self):
        self.assertRegex(self.t, r"access-list inside_access_in extended permit object-group ark_svc_\d+ "
                                 r"object-group ark_net_\d+ object LAN1 inactive")
        self.note("schedule", "4 (workhours)")
        self.has("access-list dmz_access_in extended deny object-group ark_svc_" +
                 re.search(r"deny object-group ark_svc_(\d+) any4 any4", self.t)[1] + " any4 any4")
        self.note("reject rule(s) became 'deny'")
        self.note("security profiles")

    def test_left_out_rules(self):
        self.note("Rule 6", "not in the interface map")                        # ssl.root unmapped
        self.note("Rule 8", "users")
        self.note("Rule 10", "negated")
        self.note("Rule 11", "LOCAL")
        self.note("Rule 12", "cannot be written")
        self.note("Rule 13", "cannot be written")
        self.assertEqual(self.out["stats"]["rules_left_out"], 7)

    def test_cycle_flattened(self):
        self.assertIn("object-group network CYC1", self.t)
        self.has("access-list inside_access_in extended permit object ALL_TCP any4 object-group CYC1")

    def test_disabled_and_same_security(self):
        self.has("access-list inside_access_in extended permit ip any4 any4 inactive")
        self.has("same-security-traffic permit inter-interface")           # rule 4: inside -> inside2 (both 100)
        self.assertNotIn("intra-interface", self.t)                         # rule 7 (port1 -> port1) is disabled

    def test_dst_if_lost_note(self):
        self.note("limited to destination interfaces")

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
        self.note("to-branch peer 198.51.100.9")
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
        self.assertEqual(t.count("extended permit ip any4 any4"), 4)
        self.assertIn("same-security-traffic permit inter-interface", t)
        self.assertIn("same-security-traffic permit intra-interface", t)
        self.assertIn("access-list outside_access_in extended deny ip any any", t)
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
        acl, _ = run("fortigate", [ANY])
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80", "permit tcp any4 object ws2 eq 22"])
        acl, _ = run("fortigate", ["HTTP"])                  # FortiGate: the policy service is the real port
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80"])
        acl, _ = run("sophos", ["ALT"])                      # Sophos: the rule names the public service
        self.assertEqual(acl, ["permit tcp any4 object ws eq 80"])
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


if __name__ == "__main__":
    unittest.main(verbosity=1)
