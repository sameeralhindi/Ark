"""Where FortiOS configs reference interfaces and other objects.

Built from docs/research/03-interface-references.md (Fortinet's Ansible schema crawl) and checked against
the real 100E 7.0 / 121G 7.4 files. Paths are config paths without edit names and without a leading
'global' / 'vdom' (see cpath). Only these fields are ever rewritten when ports are remapped, so an address
object called "lan" or "set role lan" is never touched.
"""

# path -> keys whose values are interface names (single value or space-separated list)
INTF_FIELDS = {
    "system interface": {"interface", "member", "mirroring-port", "dhcp-relay-interface", "monitor-interface"},
    "system interface ipv6": {"ip6-upstream-interface"},
    "system interface ipv6 ip6-delegated-prefix-list": {"upstream-interface"},
    "system switch-interface": {"member", "span-dest-port", "span-source-port"},
    "system virtual-wire-pair": {"member"},
    "system zone": {"interface"},
    "system sdwan members": {"interface"},
    "system sdwan service": {"input-device"},
    "system sdwan duplication": {"srcintf", "dstintf"},
    "system virtual-wan-link members": {"interface"},
    "system virtual-wan-link service": {"input-device"},
    "system pppoe-interface": {"device"},
    "system gre-tunnel": {"interface"},
    "system ipip-tunnel": {"interface"},
    "system sit-tunnel": {"interface"},
    "system ipv6-tunnel": {"interface"},
    "system vxlan": {"interface"},
    "system geneve": {"interface"},
    "system vne-tunnel": {"interface"},
    "system vne-interface": {"interface"},
    "system lte-modem": {"interface"},
    "system modem": {"interface"},
    "system mobile-tunnel": {"roaming-interface"},
    "system mobile-tunnel network": {"interface"},
    "system ipam rules": {"interface"},
    "system proxy-arp": {"interface"},
    "system arp-table": {"interface"},
    "system ipv6-neighbor-cache": {"interface"},
    "system mac-address-table": {"interface"},
    "system nd-proxy": {"member"},
    "system object-tagging": {"interface"},
    "system dhcp server": {"interface"},
    "system dhcp6 server": {"interface", "upstream-interface"},
    "system dns": {"source-ip-interface", "interface"},
    "system dns-database": {"interface", "source-ip-interface"},
    "system ntp": {"interface"},
    "system ntp interface": {"interface-name"},
    "system ntp ntpserver": {"interface"},
    "system ptp": {"interface"},
    "system ptp server-interface": {"server-interface-name"},
    "system ha": {"hbdev", "backup-hbdev", "monitor", "pingserver-monitor-interface", "session-sync-dev"},
    "system ha ha-mgmt-interfaces": {"interface"},
    "system ha auto-virtual-mac-interface": {"interface-name"},
    "system cluster-sync": {"down-intfs-before-sess-sync", "session-sync-dev"},
    "system cluster-sync session-sync-filter": {"srcintf", "dstintf"},
    "system standalone-cluster": {"session-sync-dev", "monitor-interface", "pingsvr-monitor-interface"},
    "system dedicated-mgmt": {"interface"},
    "system link-monitor": {"srcintf"},
    "system netflow": {"interface", "source-ip-interface"},
    "system netflow collectors": {"interface", "source-ip-interface"},
    "system sflow": {"interface", "source-ip-interface"},
    "system sflow collectors": {"interface", "source-ip-interface"},
    "system snmp community hosts": {"interface"},
    "system snmp community hosts6": {"interface"},
    "system snmp user": {"interface"},
    "system snmp rmon-stat": {"source"},
    "system ddns monitor-interface": {"interface-name"},
    "system settings": {"device", "dhcp-proxy-interface"},
    "system admin gui-dashboard widget": {"interface"},
    "system sso-admin gui-dashboard widget": {"interface"},
    "system email-server": {"interface"},
    "system central-management": {"interface"},
    "system csf": {"upstream-interface"},
    "system fortiguard": {"interface"},
    "system fortisandbox": {"interface"},
    "system ftm-push": {"interface"},
    "system external-resource": {"interface"},
    "system sdn-connector": {"interface"},
    "system vdom-netflow": {"interface"},
    "system vdom-sflow": {"interface"},
    "system acme": {"interface"},
    "firewall policy": {"srcintf", "dstintf", "ssl-mirror-intf"},
    "firewall policy6": {"srcintf", "dstintf"},
    "firewall policy46": {"srcintf", "dstintf"},
    "firewall policy64": {"srcintf", "dstintf"},
    "firewall security-policy": {"srcintf", "dstintf"},
    "firewall proxy-policy": {"srcintf", "dstintf"},
    "firewall shaping-policy": {"srcintf", "dstintf"},
    "firewall central-snat-map": {"srcintf", "dstintf"},
    "firewall local-in-policy": {"intf"},
    "firewall local-in-policy6": {"intf"},
    "firewall multicast-policy": {"srcintf", "dstintf"},
    "firewall multicast-policy6": {"srcintf", "dstintf"},
    "firewall dos-policy": {"interface"},
    "firewall dos-policy6": {"interface"},
    "firewall interface-policy": {"interface"},
    "firewall interface-policy6": {"interface"},
    "firewall sniffer": {"interface"},
    "firewall on-demand-sniffer": {"interface"},
    "firewall acl": {"interface"},
    "firewall acl6": {"interface"},
    "firewall ttl-policy": {"srcintf"},
    "firewall vip": {"extintf"},
    "firewall vip srcintf-filter": {"interface-name"},
    "firewall vip6": {"extintf"},
    "firewall vip46": {"extintf"},
    "firewall vip64": {"extintf"},
    "firewall vipgrp": {"interface"},
    "firewall ippool": {"associated-interface", "arp-intf"},
    "firewall address": {"associated-interface", "interface"},
    "firewall address6": {"associated-interface"},
    "firewall multicast-address": {"associated-interface"},
    "firewall identity-based-route rule": {"device"},
    "firewall decrypted-traffic-mirror": {"interface"},
    "authentication rule": {"srcintf"},
    "router static": {"device"},
    "router static6": {"device"},
    "router policy": {"input-device", "output-device"},
    "router policy6": {"input-device", "output-device"},
    "router auth-path": {"device"},
    "router ospf ospf-interface": {"interface"},
    "router ospf6 ospf6-interface": {"interface"},
    "router rip distribute-list": {"interface"},
    "router rip offset-list": {"interface"},
    "router ripng distribute-list": {"interface"},
    "router ripng offset-list": {"interface"},
    "router ripng neighbor": {"interface"},
    "router bgp neighbor": {"update-source", "interface"},
    "router bgp neighbor-group": {"update-source", "interface"},
    "router bfd neighbor": {"interface"},
    "router bfd6 neighbor": {"interface"},
    "router multicast pim-sm-global": {"bsr-interface", "register-source-interface"},
    "router route-map rule": {"match-interface"},
    "log syslogd setting": {"source-ip-interface", "interface"},
    "log syslogd2 setting": {"source-ip-interface", "interface"},
    "log syslogd3 setting": {"source-ip-interface", "interface"},
    "log syslogd4 setting": {"source-ip-interface", "interface"},
    "log syslogd override-setting": {"source-ip-interface", "interface"},
    "log fortianalyzer setting": {"interface"},
    "log fortianalyzer2 setting": {"interface"},
    "log fortianalyzer3 setting": {"interface"},
    "log fortianalyzer-cloud setting": {"interface"},
    "log fortianalyzer override-setting": {"interface"},
    "log fortiguard setting": {"interface"},
    "log tacacs+accounting setting": {"interface"},
    "user radius": {"interface", "source-ip-interface"},
    "user tacacs+": {"interface"},
    "user ldap": {"interface", "source-ip-interface"},
    "user fsso": {"interface", "source-ip-interface"},
    "user domain-controller": {"interface"},
    "vpn ipsec phase1-interface": {"interface"},
    "vpn ipsec phase1": {"interface"},
    "vpn ipsec manualkey": {"interface"},
    "vpn ipsec manualkey-interface": {"interface"},
    "vpn ssl settings": {"source-interface"},
    "vpn ssl settings authentication-rule": {"source-interface"},
    "vpn ssl client": {"interface"},
    "vpn certificate setting": {"interface"},
    "web-proxy explicit": {"interface"},
    "web-proxy forward-server": {"interface"},
    "webfilter ips-urlfilter-setting": {"device"},
    "webfilter ips-urlfilter-setting6": {"device"},
    "endpoint-control fctems": {"interface"},
}

# tables whose edit names ARE interface names ("config port / edit "port1"")
INTF_TABLES = {
    "system virtual-switch port",
    "system interface fail-alert-interfaces",
    "system sdwan fail-alert-interfaces",
    "system dns-server",
    "router ospf passive-interface",
    "router ospf6 passive-interface",
    "router rip interface",
    "router rip passive-interface",
    "router ripng interface",
    "router ripng passive-interface",
    "router isis isis-interface",
    "router multicast interface",
    "router multicast6 interface",
    "system ha monitor-interface",
}

# fields where a single interface is required: if its port is dropped the whole entry goes
SINGLE_REQUIRED = {
    ("router static", "device"), ("router static6", "device"), ("system dhcp server", "interface"),
    ("system dhcp6 server", "interface"), ("system sdwan members", "interface"), ("vpn ipsec phase1-interface", "interface"),
    ("vpn ipsec phase1", "interface"), ("system interface", "interface"), ("firewall vip", "extintf"),
    ("router policy", "output-device"), ("system virtual-wan-link members", "interface"),
    ("system pppoe-interface", "device"), ("system gre-tunnel", "interface"), ("system ipip-tunnel", "interface"),
    ("firewall dos-policy", "interface"), ("firewall interface-policy", "interface"), ("system ha ha-mgmt-interfaces", "interface"),
}
# list fields that must keep at least one value (policy with no source interface is invalid)
LIST_REQUIRED = {
    ("firewall policy", "srcintf"), ("firewall policy", "dstintf"), ("firewall proxy-policy", "srcintf"),
    ("firewall proxy-policy", "dstintf"), ("firewall shaping-policy", "srcintf"), ("firewall shaping-policy", "dstintf"),
    ("firewall central-snat-map", "srcintf"), ("firewall central-snat-map", "dstintf"),
    ("firewall multicast-policy", "srcintf"), ("firewall multicast-policy", "dstintf"),
    ("system interface", "member"),
}

# where an interface must not also be referenced directly (it belongs to a container)
DIRECT_USE = {("firewall policy", "srcintf"), ("firewall policy", "dstintf"), ("router static", "device"),
              ("system dhcp server", "interface"), ("firewall vip", "extintf"), ("vpn ipsec phase1-interface", "interface"),
              ("system sdwan members", "interface"), ("firewall shaping-policy", "srcintf"), ("firewall shaping-policy", "dstintf")}

# blocks that describe the box's hardware: always taken from the target, never from the source
HARDWARE_BLOCKS = ["system npu", "system np6", "system np6xlite", "system np6lite", "system npu-post",
                   "system physical-switch", "system storage", "log disk setting"]

# security profile fields on a policy -> table that defines them
PROFILE_FIELDS = {
    "av-profile": "antivirus profile", "webfilter-profile": "webfilter profile", "dnsfilter-profile": "dnsfilter profile",
    "application-list": "application list", "ips-sensor": "ips sensor", "ssl-ssh-profile": "firewall ssl-ssh-profile",
    "file-filter-profile": "file-filter profile", "dlp-sensor": "dlp sensor", "dlp-profile": "dlp profile",
    "emailfilter-profile": "emailfilter profile", "voip-profile": "voip profile", "waf-profile": "waf profile",
    "icap-profile": "icap profile", "profile-protocol-options": "firewall profile-protocol-options",
    "videofilter-profile": "videofilter profile", "casb-profile": "casb profile", "virtual-patch-profile": "virtual-patch profile",
    "sctp-filter-profile": "sctp-filter profile", "ssh-filter-profile": "ssh-filter profile",
}

ADDR_TABLES = ["firewall address", "firewall addrgrp", "firewall vip", "firewall vipgrp", "firewall address6", "firewall addrgrp6",
               "firewall vip6", "firewall vipgrp6", "firewall wildcard-fqdn custom", "firewall wildcard-fqdn group",
               "firewall proxy-address", "firewall proxy-addrgrp", "firewall internet-service-name", "firewall multicast-address",
               "firewall multicast-address6", "system external-resource"]
SVC_TABLES = ["firewall service custom", "firewall service group"]

# object references used for "where used" and for checking the output: (path, key) -> tables a value may live in
OBJ_REFS = {
    ("firewall policy", "srcaddr"): ADDR_TABLES, ("firewall policy", "dstaddr"): ADDR_TABLES,
    ("firewall policy", "srcaddr6"): ADDR_TABLES, ("firewall policy", "dstaddr6"): ADDR_TABLES,
    ("firewall policy", "service"): SVC_TABLES, ("firewall policy", "poolname"): ["firewall ippool"],
    ("firewall policy", "poolname6"): ["firewall ippool6"], ("firewall policy", "schedule"): ["firewall schedule recurring", "firewall schedule onetime", "firewall schedule group"],
    ("firewall policy", "groups"): ["user group"], ("firewall policy", "users"): ["user local"],
    ("firewall shaping-policy", "srcaddr"): ADDR_TABLES, ("firewall shaping-policy", "dstaddr"): ADDR_TABLES,
    ("firewall shaping-policy", "service"): SVC_TABLES,
    ("firewall shaping-policy", "traffic-shaper"): ["firewall shaper traffic-shaper"],
    ("firewall shaping-policy", "traffic-shaper-reverse"): ["firewall shaper traffic-shaper"],
    ("firewall shaping-policy", "per-ip-shaper"): ["firewall shaper per-ip-shaper"],
    ("firewall addrgrp", "member"): ADDR_TABLES, ("firewall addrgrp6", "member"): ADDR_TABLES,
    ("firewall service group", "member"): SVC_TABLES, ("firewall vipgrp", "member"): ["firewall vip"],
    ("firewall local-in-policy", "srcaddr"): ADDR_TABLES, ("firewall local-in-policy", "dstaddr"): ADDR_TABLES,
    ("firewall local-in-policy", "service"): SVC_TABLES,
    ("firewall central-snat-map", "orig-addr"): ADDR_TABLES, ("firewall central-snat-map", "dst-addr"): ADDR_TABLES,
    ("firewall central-snat-map", "nat-ippool"): ["firewall ippool"],
    ("user group", "member"): ["user local", "user ldap", "user radius", "user tacacs+", "user fsso", "user group"],
    ("vpn ssl settings", "tunnel-ip-pools"): ADDR_TABLES, ("vpn ssl settings", "source-address"): ADDR_TABLES,
    ("vpn ssl settings authentication-rule", "groups"): ["user group"],
    ("vpn ssl settings authentication-rule", "portal"): ["vpn ssl web portal"],
    ("vpn ssl settings", "default-portal"): ["vpn ssl web portal"],
    ("vpn ipsec phase2-interface", "phase1name"): ["vpn ipsec phase1-interface"],
    ("vpn ipsec phase2-interface", "src-name"): ADDR_TABLES, ("vpn ipsec phase2-interface", "dst-name"): ADDR_TABLES,
    ("vpn ipsec phase1-interface", "usrgrp"): ["user group"],
    ("router static", "dstaddr"): ADDR_TABLES,
}
for k, t in PROFILE_FIELDS.items():
    OBJ_REFS[("firewall policy", k)] = [t]
    OBJ_REFS[("firewall proxy-policy", k)] = [t]

# names that exist on every FortiGate without being in the file
BUILTIN = {"all", "none", "any", "ALL", "always", "default", "Fortinet_Factory", "Fortinet_CA_SSL", "Fortinet_CA_Untrusted"}


def cpath(node):
    """Config path of a node with the multi-VDOM wrappers ('global', 'vdom') removed."""
    p = node.path()
    for w in ("global ", "vdom "):
        if p.startswith(w):
            p = p[len(w):]
    return p
