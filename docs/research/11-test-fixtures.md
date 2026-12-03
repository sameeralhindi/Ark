# 11 - Public test fixtures

All files are under `fixtures/<vendor>/`. Nothing is customer data. Checked by reading the files (CONFIRMED) unless marked UNVERIFIED. Secrets replaced with `PLACEHOLDER`. ASA files carry a `!` header with source and licence; Sophos XML carries an XML comment; FortiGate `.conf` files have no header (the `#config-version` line must stay first), so their sources are listed here.

Search note: `gh search code` with unquoted keywords plus `extension:` works; quoted multi-phrase searches returned nothing. Batfish test configs are tiny synthetic fragments (no header, 40-120 lines); the real-looking configs come from other repos.

## Cisco ASA (`fixtures/asa/`)

| File | Exercises | Source | Licence |
|---|---|---|---|
| asa95-stig-fw.cfg (494 lines) | ASA 9.5; 10 nameif interfaces, 20 object-groups, 27 access-list lines, 1 NAT, 1 route, crypto | https://github.com/nickrusso42518/stig/blob/194654c/configs/asa_fw.cfg | BSD-3-Clause |
| asa922-lab-main.cfg (214) | ASA 9.22; 8 interfaces, 7 object network, 2 object-groups, 7 ACL lines, 5 NAT, 3 routes, IKEv2 site-to-site crypto | https://github.com/briangeis/cisco-enterprise-network/blob/12b3673/configs/ASA-MAIN.cfg | GPL-3.0 (repo; fine for test use, do not embed in shipped app) |
| asa98-dc-synthetic.cfg (119) | 9.8 object NAT + global ACL, 8 object network, 4 object-groups, 21 ACL lines, 3 NAT, a route. Author seeded "GHOST" (shadowed) rules and "UNSUPPORTED" lines in comments, good for the unconverted report | https://github.com/natrajexplore/necromancer/blob/4bc70a5/samples/dead-configs/asa-9.8-dc.cfg | MIT |
| asa-batfish-nat-twice-static.cfg | Twice NAT: `nat (inside,outside) [after-auto] source static A B destination static C D`, `any`, `inactive`, undefined refs, group refs | batfish `grammar/cisco_asa/testconfigs/asa-nat-twice-static` | Apache-2.0 |
| asa-batfish-nat-object-mixed.cfg | Object (auto) NAT inside `object network`: `nat (in,out) static/dynamic`, `nat static` w/o interfaces, range mapped; twice dynamic | batfish `.../asa-nat-mixed` | Apache-2.0 |
| asa-batfish-objects-groups-acl.cfg | Concatenation of 3 batfish files (three `ASA Version` blocks, split before use): `object service` (tcp-udp, icmp), `object-group service` with `service-object object`, nested `group-object`, `access-group ... in/out interface`, undefined references | batfish `asa-service-object`, `asa-nested-network-object-group`, `asa-filters` | Apache-2.0 |

Gaps: no ASA fixture with a `threat-detection`/`policy-map`-heavy config, no `object-group service tcp` port-list style, no `route` with metric tracking. asa-batfish-objects-groups-acl is not a single device config; the loader must tolerate repeated `ASA Version`/`hostname`. Candidates not saved: Azure/Azure-vpn-config-samples ASA_9.1 (no licence found), averagesecurityguy/prometheus asa*.txt (NOASSERTION; ASA 8.0, 57 ACL lines, 8 NAT - good legacy 8.0 `nat`/`global` fixture if licence is cleared), PackeTsar/ASA-Cleanup (GPL-3.0, no NAT).

## FortiGate (`fixtures/fortigate/`)

| File | Exercises | Source | Licence |
|---|---|---|---|
| fgt72-hq-vdom.conf (733) | FortiOS 7.2.10, 100F, vdom mode (2 `config vdom`), 3 static routes, firewall policy, 1 VIP, 1 ippool, phase1-interface IPsec, ENC secrets replaced | https://github.com/TehMaat/Network-Config-Viewer/blob/cadf00d/samples/fortigate/fgt-hq-100f-fortios-7.2-vdom.conf | AGPL-3.0 (repo) |
| fgt72-small.conf (199) | FortiOS 7.2.5 60F, 2 policies, 1 VIP, no routes | https://github.com/okieotsec/RuleTruss/blob/c14b9f6/samples/small/configs/fortios-firewall.conf | AGPL-3.0 (repo) |
| fgt74-vigil-demo.conf (320) | FortiOS 7.4 VM, 1 policy, 1 VIP, IPsec phase1, local cert block (key body replaced by PLACEHOLDER; keep the quoted multi-line string for parser testing) | https://github.com/vigiltech01/vigil/blob/a0e3089/vigil/demo/fgt-demo.conf | Apache-2.0 |
| fgt-batfish-firewall-policy.conf (120) | policy edge cases: `append srcintf`, zones as interfaces, `any`, disabled rule, policy id 0 and 4294967294, custom services with `12:11` source:dest ranges, unquoted/quoted names. NO `#config-version` line | batfish `grammar/fortios/testconfigs/firewall_policy` | Apache-2.0 |
| fgt-batfish-address.conf (90) | address types (subnet/iprange/fqdn/etc), `all` empty object. NO `#config-version` line | batfish `.../fortios/testconfigs/address` | Apache-2.0 |

Gaps: none of these has `central-snat-map`, `config firewall vip` with port-forward `portforward enable` verified (UNVERIFIED which of the three VIPs use it), or a large policy set. Larger raw FortiOS dumps exist but are not saved (licence "none" = all rights reserved by default): fortinetsolutions/AWS-CloudFormationTemplates `Templates/Accelerate/base_current.conf` (FortiOS 5.6.3, 136 KB), cgustave/fgtconfig `t/01_global_4.3.12.conf` (334 KB, FortiOS 4.3 syntax - useful for the version-difference work in doc 04). Check licence before copying.

## Sophos SFOS (`fixtures/sophos/`)

No public real Entities.xml export was found (code search and Sophos repos only had templates). Two files:

| File | Exercises | Source | Licence |
|---|---|---|---|
| sfos-synthetic-full.xml | Hand-written. Zone, Interface (static IPv4), IPHost (IP/Network/IPRange), IPHostGroup, Services (TCPorUDP, ICMP), ServiceGroup, 2 FirewallRule (zone based), NATRule DNAT (translated destination, `#Port2` original dest) and SNAT/MASQ, 2 UnicastRoute. Element names follow the template files in sophos/Sophos-Migration-Utility-CLI (`tmpl/*.tmpl`, GPL-2.0, structure only). Values such as `#Port2`, `Echo Request`, `NATMethod 0` are UNVERIFIED against a real SFOS export - replace with a real export from the user when available | ours | ours |
| sfos-sfoslint-rules.xml | Invented export (Italian comments), 4 IPHost, 11 FirewallRule, 6 Services refs, 22 Zone refs; rules only | https://github.com/alessandrovezzoso/sfoslint/blob/main/examples/entities.example.xml | MIT |

Both parse as well-formed XML (checked with Python minidom). Note the real Entities.xml wraps entities in `<Configuration APIVersion=... IPS_CAT_VER=...>`; the Sophos utility Header template writes `IPS_CAT_VER="0"`.

## Not done / risks
- ASA/FortiGate files were read only partly; I did not run any code on them or verify they parse with Rewire's parser.
- Redaction was regex-based: grep for `password|psk|pre-shared|ENC|BEGIN` shows only PLACEHOLDER or non-secret lines, but ASA hashed `username ... encrypted` lines in asa95-stig-fw.cfg were handled only by the `password X encrypted` pattern. Re-grep before publishing the repo.
- AGPL/GPL fixtures: keep them in `fixtures/` only (test data), not bundled in the exe.
