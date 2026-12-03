# 03 - Every place a FortiOS config references an interface name

Scope: what an interface remap (old model port -> new model port) must touch, FortiOS 6.4 to 7.6.
Method (so you know how much to trust each part):

1. **Schema crawl (strongest source).** I read the DOCUMENTATION blocks of all 729 `fortios_*` modules in the official Fortinet Ansible collection (https://github.com/fortinet-ansible-dev/ansible-galaxy-fortios-collection, `main`, galaxy.yml version 2.6.0, i.e. the newest FortiOS schema). Fortinet generates those descriptions from the FortiOS CMDB schema, and every field that points at an interface carries the tag `Source system.interface.name` (often with `system.zone.name system.sdwan.zone.name` too). I walked every option and suboption and listed all fields with that tag, then separately scanned for interface-like names without the tag. The raw crawl is reproducible with `gh api` (no clone needed).
2. **Ground truth from the two real samples** in `firewall-converter/samples` (100E 7.0.19 backup, 121G 7.4.11 baseline). I scanned the 100E for every `set` line whose value equals an interface name (section 5).
3. **Fortinet KB / community / docs** for behaviour and pitfalls (section 6). URLs inline.

Limits, said plainly: the schema crawl reflects the *latest* FortiOS. I did not verify per-field `version_added` for 6.4/7.0/7.2/7.4, so a few fields below (marked "newer") may not exist in older releases; the converter should simply ignore a path that is absent. I did not read the FortiOS 6.4 CLI reference field by field. Fortinet's own CLI reference page for `system interface` was too large for WebFetch to give me the field list, which is why I used the schema crawl instead.

## 0. Syntax cheat sheet (how a reference looks in a .conf)

| Kind | Example in .conf | Remap action |
|---|---|---|
| **S** single value | `set device "port1"` | replace the one quoted token |
| **L** space-separated quoted list | `set srcintf "port1" "port2"` | replace each token; **dedupe** afterwards (two old ports mapped to one new port) |
| **K** edit-key (the table row key IS the interface) | `config passive-interface` / `edit "port1"` | rename the `edit` key; rows can collide |
| **P** list with extra numbers | `set hbdev "ha1" 50 "ha2" 100` | replace only the quoted names, keep priorities (from my knowledge of FortiOS HA syntax, not re-verified in a doc this session) |
| **Z** value can also be a zone or SD-WAN zone name | policy `srcintf "virtual-wan-link"` | **only replace when it equals an interface name**; zone names are a separate namespace |

`any` is a legal value in policy srcintf/dstintf, local-in `intf` and some others. Never remap it.

## 1. Core interface definition tables (the interface itself and what builds on it)

| Path | Field | Kind | Notes |
|---|---|---|---|
| `system interface` | `edit "<name>"` | K | The definition. Physical names cannot be created or renamed (see pitfalls), so new-model physical interfaces already exist in the baseline; you merge *settings* into them. |
| `system interface` (type vlan) | `set interface "<parent>"` | S | VLAN parent. The VLAN's own name is free text and is **not** changed by a remap; only this parent field is. |
| `system interface` (type aggregate / redundant) | `set member "p1" "p2"` | L | Ansible schema: `system_interface.member.interface_name`. |
| `system interface` | `set mirroring-port` | S | Port mirroring target. |
| `system interface` | `set dhcp-relay-interface` | S | Used when `dhcp-relay-interface-select-method specify`. |
| `system interface` | `config fail-alert-interfaces` / `edit "<if>"` | K | Link-failure alert targets. |
| `system interface` > `config ipv6` | `set ip6-upstream-interface`, `config ip6-delegated-prefix-list` -> `set upstream-interface` | S | Prefix delegation. |
| `system interface` | `set role`, `set vdom`, `set alias`, `set type`, `set speed` | not references | `role lan/wan/dmz/undefined` is a **keyword, not an interface**. In the sample, a hardware switch is *named* `lan` and `role lan` also exists, so naive text replace corrupts it. `speed` and `type` are model-dependent (100E ports 1G, 121G has x1-x4 SFP+), review them. |
| `system switch-interface` (software switch) | `config member` / `set member "p1" "p2"` | L | Schema: `member.interface_name`; also `span-dest-port`, `span-source-port`. |
| `system virtual-switch` (hardware switch, 6.4+/7.x) | `config port` / `edit "<port>"` | K | Present in both samples. In the 121G baseline the hardware switch `lan` already owns port3 to port16. |
| `system physical-switch` | `edit "sw0"` | model-specific, not an interface ref | Do not copy across models. |
| `system virtual-wire-pair` | `set member "p1" "p2"` | L | |
| `system zone` | `set interface "p1" "p2"` | L | Members of a zone cannot be used directly in policies (section 6). |
| `system sdwan` (6.4+; `system virtual-wan-link` in older/6.2 and earlier, schema still lists it) | `config members` / `set interface` | S | Also `fail-alert-interfaces`, `duplication` `srcintf`/`dstintf`, `service` `input-device`. Zone names inside `config zone` are their own namespace. |
| `system pppoe-interface` | `set device` | S | |
| `system gre-tunnel`, `ipip-tunnel`, `sit-tunnel`, `ipv6-tunnel`, `vxlan`, `geneve`, `vne-interface`, `vne-tunnel`, `lte-modem`, `modem`, `mobile-tunnel` | `set interface` (mobile-tunnel: `roaming-interface`, `network` `interface`) | S | Local tunnel/underlay interface. |
| `system ipam` (newer) | `config rules` `set interface` | L | Wildcards allowed, names matched as pattern. |
| `system proxy-arp`, `system arp-table`, `system ipv6-neighbor-cache`, `system mac-address-table`, `system nd-proxy` | `set interface` / `member` | S/L | Static ARP etc. People forget these. |
| `system object-tagging` | `set interface` | S | |

## 2. Firewall objects

| Path | Field | Kind |
|---|---|---|
| `firewall policy`, `firewall policy6` (also `firewall security-policy`, `consolidated-policy` in newer) | `set srcintf`, `set dstintf` | L, Z (interface, zone, SD-WAN zone, `any`) |
| same | `set ssl-mirror-intf` | L |
| `firewall policy46`, `firewall policy64` | `set srcintf`, `set dstintf` | S |
| `firewall proxy-policy` | `set srcintf`, `set dstintf` | L |
| `firewall shaping-policy` | `set srcintf`, `set dstintf` | L |
| `firewall central-snat-map` | `set srcintf`, `set dstintf` | L (required when central NAT is on) |
| `firewall local-in-policy`, `local-in-policy6` | `set intf` (single in older builds) and `intf-dict` (newer, table) | S / table, Z |
| `firewall multicast-policy`, `multicast-policy6` | `set srcintf`, `set dstintf` | S |
| `firewall dos-policy`, `dos-policy6` | `set interface` | S |
| `firewall interface-policy`, `interface-policy6` | `set interface` | S |
| `firewall sniffer`, `on-demand-sniffer` | `set interface` | S |
| `firewall acl`, `acl6` | `set interface` | S |
| `firewall ttl-policy` | `set srcintf` | S |
| `firewall vip`, `vip46` | `set extintf` (value may be `any`), `config srcintf-filter` / `set interface-name` (L) | S / L |
| `firewall vipgrp` | `set interface` | S |
| `firewall ippool` | `set associated-interface`, `set arp-intf` | S |
| `firewall address`, `multicast-address` | `set associated-interface`, and `set interface` (type interface-subnet) | S |
| `firewall identity-based-route` | `config rule` `set device` | S |
| `firewall decrypted-traffic-mirror` | `set interface` | L |
| `authentication rule` | `set srcintf` | L |

Gotcha from the sample: an **address object named `lan` and one named `dmz` exist** (`set dstaddr "lan" ...`, `set srcaddr "dmz"`) next to interfaces called `lan` and `dmz`. Value-based replacement without knowing the field would corrupt those. Remap only in fields from this table.

## 3. Routing

| Path | Field | Kind |
|---|---|---|
| `router static`, `router static6` | `set device` | S |
| `router policy`, `router policy6` | `set input-device`, `set output-device` | L (input), S (output) |
| `router auth-path` | `set device` | S |
| `router ospf` | `config ospf-interface` -> `set interface`; `config passive-interface` -> `edit "<if>"` | S; K |
| `router ospf6` | same two | S; K |
| `router rip`, `router ripng` | `config interface` `edit "<if>"` (K); `passive-interface` (K); `distribute-list` `set interface`; `offset-list` `set interface`; ripng `neighbor` `set interface` | K/S |
| `router isis` | `config isis-interface` `edit "<if>"` | K |
| `router bgp` | `neighbor`/`neighbor-group` `set update-source` and `set interface` (outgoing); `vrf-leak` `target` `set interface`; vrf leak variants | S |
| `router bfd`, `bfd6` | `config neighbor` `set interface` | S |
| `router multicast`, `multicast6` | `config interface` `edit "<if>"` (K) plus `update-source`; `pim-sm-global` `bsr-interface`, `register-source-interface` | K/S |
| `router route-map` | `config rule` `set match-interface` | S |

## 4. Services bound to an interface (the long tail people forget)

| Path | Field | Kind |
|---|---|---|
| `system dhcp server`, `dhcp6 server` | `set interface` (dhcp6 also `upstream-interface`) | S |
| `system dns` | `set source-ip-interface`; `set interface` (newer) | S |
| `system dns-server` | `edit "<if>"` | K (DNS service on interface) |
| `system dns-database` | `set interface`, `set source-ip-interface` | S |
| `system ntp` | `config interface` / `set interface-name` (server mode, L); `config ntpserver` `set interface` | L / S |
| `system ptp` | `set interface`; `server-interface` | S/L |
| `system ha` | `set hbdev` **P**; `set backup-hbdev` **P**; `set monitor` L; `set pingserver-monitor-interface` L; `set session-sync-dev` L; `config ha-mgmt-interfaces` `set interface` S; `config auto-virtual-mac-interface` L; `config link-group` `member` `devname` S; same fields inside `secondary-vcluster` and `vcluster` | mixed |
| `system cluster-sync`, `system standalone-cluster` | `session-sync-filter` `srcintf`/`dstintf`, `down-intfs-before-sess-sync`, `monitor-interface`, `pingsvr-monitor-interface`, `session-sync-dev` | S/L |
| `system dedicated-mgmt` | `set interface` | S |
| `system link-monitor` | `set srcintf` | S |
| `system sdwan` `health-check` | no interface field of its own (uses `members`) but `update-cascade-interface` is an enable flag, not a name | n/a |
| `system netflow`, `system sflow`, `system vdom-netflow`, `vdom-sflow` | `set interface` (+ `collectors` `interface`, `source-ip-interface`) | S |
| `system snmp community` | `config hosts` / `hosts6` `set interface` | S |
| `system snmp user` | `set interface` | S |
| `system snmp rmon-stat` | `set source` | S |
| `system ddns` | `config monitor-interface` | L |
| `system email-server`, `system central-management`, `system csf` (`upstream-interface`), `system fortiguard`, `system fortisandbox`, `system fortindr`, `system fortiai`, `system fortidata`, `system ftm-push`, `system external-resource`, `system sdn-vpn`, `system fabric-vpn`, `system speed-test-schedule`, `system evpn` | `set interface` / `source-ip-interface` / specific names shown in the schema | S |
| `system settings` | `set device`, `set dhcp-proxy-interface` | S |
| `system admin`, `system sso-admin` | `config gui-dashboard` / `config widget` `set interface` | S (dashboard widget) |
| `log syslogd`/`syslogd2..4` `setting` and `override-setting` | `set source-ip-interface`; also `set interface` when `interface-select-method specify` | S |
| `log fortianalyzer`/`2`/`3`/`cloud` `setting` and `override-setting`, `log fortiguard setting`, `log tacacs+accounting*` `setting`, `log disk setting` | `set interface` | S |
| `user radius`, `user tacacs+`, `user ldap`, `user fsso`, `user domain-controller`, `user external-identity-provider` | `set interface` (and `source-ip-interface`) | S; only meaningful if `interface-select-method specify` |
| `vpn ipsec phase1-interface` | `set interface` | S (the tunnel itself is a virtual interface named after the phase1) |
| `vpn ipsec phase1` (policy-based), `manualkey`, `manualkey-interface` | `set interface` | S |
| `vpn ssl settings` | `set source-interface` (L) and `authentication-rule` `source-interface` | L |
| `vpn ssl client` | `set interface` | S |
| `vpn certificate setting`, `vpn kmip-server` | `set interface` | S |
| `web-proxy explicit`, `web-proxy forward-server`, `isolator-server` | `set interface` | S |
| `webfilter ips-urlfilter-setting`, `setting6` | `set device` | S |
| `endpoint-control fctems` (+ override), `system acme`, `system fortidata` | `set interface` | S/L |
| `ztna`, `llm-proxy` (newer) | `interface`, `source-ip-interface` | S/L |
| `wireless-controller`, `switch-controller` (FortiLink) | `fortilink` fields, `vlan` fields that point to a VLAN *interface name*, `switch-controller managed-switch` `system-interface`; `wtp`/`wtp-profile` `vaps` | **do not remap blindly.** FortiLink is the aggregate/physical port that connects FortiSwitch/FortiAP, so changing it changes switch management. Flag it for the user. |

Model-specific (should be **dropped or re-created by the user**, not remapped): `system npu`, `system np6`, `system npu-post` (`port-npu-map`, `port-cpu-map`, `port-path-option`), `system global` `split-port-mode`, `system physical-switch`, `system storage`, `log disk setting` (manual-method guides say to remove storage/disk sections when the target has no disk, see section 6).

## 5. What a real file actually contains (100E 7.0.19 sample)

I scanned the 100E backup for every `set` value that equals one of its 28 interface names. Result by path and field (count is number of lines):

- `firewall policy` `srcintf` 25, `dstintf` 14
- `firewall shaping-policy` `srcintf` 2, `dstintf` 2
- `router static` `device` 8
- `system sdwan` > `members` `interface` 3
- `system dhcp server` `interface` 2
- `system zone` `interface` 1 (one list of 14 ports: `"port5" ... "port15" "port2" "port3" "port4"`, note the non-sorted order, so lists need token handling)
- `system ntp` `interface` 1
- `vpn ssl settings` `source-interface` 1
- `system admin` > `gui-dashboard` > `widget` `interface` 3
- `firewall address` `interface` 2
- **false positives**: `system interface` `role` 3 (role keywords equal to names `lan`), `firewall policy` `srcaddr`/`dstaddr` 2 (address objects named `dmz` and `lan`)

Other facts in the samples that matter for the converter:

- Interface sets differ: 100E has `wan1 wan2 dmz mgmt ha1 ha2 port1-port16 modem`; 121G has `mgmt ha port1-port24 x1-x4 modem` (no wan1/wan2/dmz/ha1/ha2). So wan1, wan2, dmz, ha1, ha2 have no same-name counterpart and must be mapped by the user.
- Both have a hard-switch interface named `lan` and an aggregate `fortilink`. In the 121G baseline `lan` owns port3-port16 (`config system virtual-switch`) and `fortilink` has `member "x1" "x2"`. In the 100E, `lan` owns only `port1`.
- The 100E policies reference the SD-WAN zone `virtual-wan-link` in 29 lines (`srcintf` 9, `dstintf` 20); those are zone names, not interfaces. The 100E has no `local-in-policy` and its `system ha` only has `set override disable`, no hbdev/monitor, but other customers' files will.
- Header: `#config-version=FG100E-7.0.19-FW-build0696-260129:opmode=0:vdom=0:user=admin`. The platform, version and build are in line 1; vdom=0 means no VDOM mode here (with VDOMs the `config vdom` / `edit <vdom>` wrapper changes where every table above lives).

## 6. How people do this today, and what goes wrong

**The manual method (officially "unsupported").** Fortinet documents it, but only as a fallback to FortiConverter:
- Best-practices guide 7.6 "Migrating a FortiGate configuration manually using configuration files": back up old, upgrade the new unit to the same firmware as the old, back up new, copy the new header line into the old file, edit the rest to match the new unit's interface layout, restore, reboot, run `diag debug config-error-log read`, fix errors, repeat until clean, then move cables. https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/541336 . It explicitly recommends FortiConverter and gives no naming rules, no list of sections to delete, nothing on HA or hardware switches.
- KB "How to load/convert a FortiGate configuration file from one unit to another": only same model works officially; unencrypted backups need matching model; edit the header; "changing only the header does not convert the rest"; update every reference (policies, static and policy routes, SD-WAN, IPsec, zones, DHCP, VIPs, local-in, dynamic routing); profiles may be lost; Fortinet Support does not support hand-edited configs; GUI error "Invalid configuration file or password required" when the file is incompatible. https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-load-convert-a-FortiGate-configuration-file/ta-p/197247 (mirrored: https://community.fortinet.com/fortigate-3/technical-tip-how-to-load-convert-a-fortigate-configuration-file-from-one-unit-to-another-file-conversion-for-a-different-model-98833)
- Older guides (search snippet of KB 197247 and vietnetdisti mirror, I did not open the older text itself) add: when the target has no disk, delete `config system storage` and `config log disk setting`, and iterate until restore errors disappear. https://vietnetdisti.freshdesk.com/support/solutions/articles/19000105379-how-to-load-convert-a-fortigate-configuration-file-from-one-unit-to-another-file-conversion-for-a-di
- Forum recipe for 80E to 100F: save as text, search and replace names in an editor, paste/restore. https://community.fortinet.com/t5/Support-Forum/Migrate-FortiGate-80E-to-FG100F/m-p/78414

**Known pitfalls of search and replace (my analysis plus the above):**
1. `port1` also hits `port10` to `port16` (and `"port1"` inside a longer `"port1.100"` VLAN name). Match whole quoted tokens only.
2. Swap and chain mappings (`port1 -> port2` and `port2 -> port1`, or `port2 -> port3, port3 -> port4`) corrupt a sequential replace. Substitute **simultaneously** from a dictionary in a single pass.
3. Value collisions with non-interface objects: address objects named `lan`/`dmz` and `role lan` (both present in the sample). Only touch the fields in sections 1 to 4.
4. Zone and SD-WAN zone names live in the same field as interfaces (`srcintf "virtual-wan-link"`); leave them. When an old interface that was an SD-WAN member disappears, the zone must still contain a valid member.
5. Many-to-one mapping (user maps two old ports to one new port) creates duplicate entries in lists (`set srcintf "p3" "p3"`), duplicate rows in K tables (two `edit "p3"`), and two `system interface` definitions for one port. Warn or block, and dedupe.
6. Interfaces in a **hardware switch, software switch, zone, aggregate or redundant interface** cannot be referenced directly: "once an interface joins a zone, policies must reference the zone name", and an interface already referenced cannot be added to a zone (Fortinet tips: https://community.fortinet.com/fortigate-3/technical-tip-unable-to-add-an-in-use-hardware-switch-into-a-zone-111633 , https://community.fortinet.com/fortigate-3/technical-tip-behavior-and-limitation-of-having-an-interface-in-a-zone-on-fortigate-225349 , https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-Unable-to-create-firewall-policy-with-an/ta-p/403702). On the 121G baseline port3-port16 are already inside the hardware switch `lan`; if the user maps an old port to one of those, the restore either errors or the reference is rejected. The tool must (a) know the target's default switch membership (read it from the baseline file the user supplies), (b) offer to remove the chosen port from the target `virtual-switch` (`config system virtual-switch / edit lan / config port / delete portN`), and (c) warn if a mapped target is still a switch member. This is also what FortiConverter users hit: its mapping page lists the target's virtual-switch member ports, a port you want must first be detached with the X (irreversible in the tool), the thread "FortiConverter stuck 100E to 70F" shows the Next button blocked by an "Unmapped interface" at the hardware-switch step with no confirmed fix. https://community.fortinet.com/t5/Support-Forum/Forticonverter-stuck-100E-to-70F/m-p/414133 ; mapping help: https://docs.fortinet.com/document/forticonverter/7.2.0/online-help/830155
7. **Physical interfaces cannot be created or renamed.** In current FortiOS normal interfaces (physical, VLAN, aggregate, loopback) cannot be renamed in GUI or CLI; the only true rename is editing the backup and restoring (and, in 8.0, IPsec phase1 interface rename). https://community.fortinet.com/support-forum-92/edit-interface-name-on-fortigate-with-high-availability-configuration-228414 . Consequence for the tool: never emit a `config system interface / edit "<new physical>"` block as if creating it; emit it as *settings applied to an existing port* (ip, allowaccess, vlan children, alias, role, etc.). VLANs, aggregates, loopbacks, software switches, tunnels can be created.
8. **Management/HA differences.** 100E has `mgmt`, `ha1`, `ha2`; 121G baseline has `mgmt` and `ha`. `system ha` `hbdev`/`ha-mgmt-interfaces`/`monitor` must be remapped too, and `ha2` has no target if the user picks the single `ha` port; the converter must allow "no target (drop)" and then remove that name from lists and warn if a K row or S field becomes empty. For HA also: change only the primary; verify with `get system ha status` and `diagnose sys ha checksum cluster` (same forum thread as item 7).
9. **Dropping.** If an old interface is mapped to nothing (new box has fewer ports), every S field that uses it must be deleted or the whole object (static route, DHCP server, VIP) disabled; L fields just lose that token; a policy whose srcintf or dstintf list becomes empty must be removed or flagged because an empty list fails import. Fortinet itself says deleted/integrated interfaces silently delete dependent firewall policies, VIPs and address objects (https://community.fortinet.com/fortigate-3/technical-tip-for-migrating-deleted-objects-after-integrating-an-interface-185334 ). FortiConverter likewise lets you delete a mapping when the target has fewer interfaces.
10. Header, firmware and version: the tool must also write the new `#config-version=` line (from the 121G baseline), and Fortinet advises upgrading the new unit to the same firmware first, otherwise an automatic upgrade of the config happens at restore with possible syntax/default changes (KB 197247 above). 7.0 -> 7.4 syntax differences are covered in `04-version-syntax-changes.md`.
11. **Verification on the real box.** After restore: `diag debug config-error-log read` (7.6 best-practices page above). To find leftover references to an old name: `diagnose sys cmdb refcnt show system.interface.name <name>` (current command; older `diagnose sys checkused` is deprecated; limited to the same VDOM) https://docs.fortinet.com/document/fortigate/6.2.3/cookbook/163148 , https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-Check-Referenced-Objects/ta-p/194815 . Useful as a printed "post-import checklist" in the tool.
12. Fortinet's native alternative, "Integrate Interface" (GUI right-click), moves references from a physical port into a zone/switch etc. but does **not** do physical-to-physical, does not work for VLANs, and is blocked by multicast/OSPF/HA references. So it is no substitute for a remap tool. https://community.fortinet.com/fortigate-3/technical-tip-how-to-migrate-a-referenced-interface-177088

## 7. FortiConverter's own approach (what to copy)

- A mapping table: each **source interface** (grouped by VDOM) -> **target FortiGate interface**, with columns for members, IP/netmask, type, access. Cells are edited by double-click (pick existing or type custom name). Mappings can be **imported/exported as a text file**, deleted per row for smaller targets, and created or changed afterwards on a Tuning page, then re-run. The interface used to reach the target device is locked. Detaching a target port from a virtual switch is a deliberate, warned action. https://docs.fortinet.com/document/forticonverter/7.2.0/online-help/830155 (page does not describe VLAN/aggregate handling or unmapped behaviour; I could not confirm those from Fortinet docs).
- Free licence exists for FortiGate to FortiGate conversion per Fortinet's KB (mentioned in KB 197247), but the engineer reports paid per migration; I could not verify the licensing terms, so do not repeat that claim to him as fact.

## 8. Design recommendations for our tool

1. Drive the remap from a **table of (path, field, kind)** exactly like sections 1 to 4, not from regex over text. Parse the conf into a tree (see `01-fortios-config-format.md`), apply the map to the listed fields, serialise. Unknown paths that contain a field called `interface`, `intf`, `device`, `srcintf`, `dstintf` and a value equal to an old interface name should be **reported** ("possible unmapped reference"), not silently changed.
2. Substitution is one simultaneous dictionary lookup per token. After remapping: dedupe lists, merge or flag duplicate K rows, remove empties, validate that each target name exists in the baseline's `system interface`.
3. Mapping UI: left column all old interfaces with type, IP, role, alias, **usage count** (number of references found), and members for aggregates/switches; right column dropdown of new-model interfaces from the supplied baseline, marking ones that are in the target's default hardware switch or already mapped. Choices: map / keep name (logical interfaces) / drop. Auto-suggest same-name matches (`port1` -> `port1`, `mgmt` -> `mgmt`), save/load mapping as a file.
4. Treat **logical** interfaces (VLAN, aggregate, software/hardware switch, loopback, tunnels, zones) as portable objects: keep name, remap only their physical parent/member fields. Treat model-specific sections as drop-and-warn.
5. Emit a report listing every changed line (path, field, old -> new), every dropped reference, every warning (hardware-switch conflicts, FortiLink, HA, speed/type mismatches), plus the post-import checklist from pitfall 11.
6. Test against the two sample files: 100E -> 121G with the counts in section 5 as expected values (e.g. 25 + 14 policy intf refs, 8 static routes, 1 zone list of 14 ports, 3 SD-WAN members; 0 changes to `role lan`, `srcaddr "dmz"`, `dstaddr "lan"`).

## Uncertain / not confirmed
- Per-version availability of each field (6.4 to 7.6): not checked; `intf-dict` in local-in-policy and `consolidated-policy`/`security-policy` are newer than 7.0 (inferred from their presence only in the latest schema).
- `hbdev` pair syntax is from my own knowledge, not a doc fetched this session; confirm against a real HA backup before relying on it.
- Interface name length limit (I believe 15 characters) not verified.
- Whether FortiConverter FortiGate-to-FortiGate is really free: unverified.
- How FortiConverter treats unmapped interfaces and VLAN/aggregate parents: undocumented in what I could read.
