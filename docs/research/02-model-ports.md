# 02 - FortiGate model ports and hardware switches (for the interface-mapping screen)

Confidence tags: [C] = confirmed on a Fortinet page I fetched; [P] = partly confirmed (snippet or inferred); [U] = NOT confirmed, from memory or absent. Treat [U] data as a placeholder the tool must let the user override.

## 0. Bottom line for the tool design

1. The mapping screen must NOT hard-code a model table as truth. Ship the table below as defaults, but (a) read the source config's interface names and types directly, and (b) let the user add/rename target ports freely. Model tables here are [C] for 100E, 100F, 120G/121G, 200E, 200F, 80F, 60F, 70F, 40F, 400F, 1100E and [U] for 60E, 300E, 600E, 90G port names.
2. Naming families seen in config (all [C]): `port1..portN` (100E, 100F, 120G, 200E/F, 400F, 1100E); `wan1/wan2/dmz/mgmt/ha1/ha2` (100E, 100F); `ha`/`mgmt` single names (120G, 200F, 400F, 1100E: docs say "HA, MGMT" labels only); `internal1..N` + `wan1/wan2/dmz/a/b` (60F, 70F, 80F); `lan1..3/a/wan` (40F); `lan1..lan22/wan1/wan2/x1..x8` (400G, not asked).
3. SFP and copper are NOT distinguishable from the name alone (port17 is SFP on 120G/200F but shared copper/SFP on 100F). The tool needs a per-model type table (below) or must let the user mark type/speed.
4. Hardware switch handling matters: a source `config system virtual-switch` block lists member ports. If members map to target ports that exist, re-emit the block; if the target has different default switches, the generated config must delete/avoid the default `lan`/`internal` switch first (see section 3).

## 1. Per-model interface tables

### FortiGate 100E / 101E  [C] (https://docs.fortinet.com/document/fortigate/7.2.3/hardware-acceleration/719639)
- 22 front-panel interfaces. Names in CLI: `wan1`, `wan2`, `dmz`, `mgmt`, `ha1`, `ha2`, `port1`..`port16`. The doc's `np6lite port-list` lists dmz, mgmt, wan1, wan2, ha1, ha2, port1..port16.
- All 10/100/1000BASE-T copper RJ45, 1G: dmz, mgmt, wan1, wan2, ha1, ha2, port1..port14.
- port15 and port16 are copper and are SHARED with SFP1 and SFP2 (1GE SFP). Only one of each pair can be connected. [C] for the sharing; [P] that the SFP cages appear in CLI as port15/port16 (the doc calls the cages SFP1/SFP2; I did not see a CLI listing with separate SFP names).
- Default switch: not confirmed. See section 3.
- Shipped/supported FortiOS: [U]. Hardware end of support is reported as about 2026-08-17 (EOO Aug 2021) by a third-party tracker and a Fortinet community post (https://www.parkplacetechnologies.com/eosl/fortinet/fortigate-100e/ , https://community.fortinet.com/t5/Support-Forum/Fortigate-E-and-F-series-EOL/m-p/229273); I could not confirm whether FortiOS 7.4/7.6 installs on it. A community comment says 7.2 is the last branch (unofficial).

### FortiGate 100F / 101F  [C] (https://docs.fortinet.com/document/fortigate/7.2.8/hardware-acceleration/47902)
- `dmz`, `mgmt`, `wan1`, `wan2`, `ha1`, `ha2`: copper 1G.
- `port1`..`port12`: copper 1G.
- `x1`, `x2`: 10G SFP+ (FortiLink-capable).
- `port13`..`port16`: 1G SFP.
- `port17`..`port20`: SHARED pairs, each is either 10/100/1000 copper or 1GE SFP (only one connected at a time). Doc example: 17 and 18 on SFP, 19 and 20 on copper.
- 28 front-panel interfaces total in the port list. Default switch: [U]. FortiOS: [U].

### FortiGate 120G / 121G  [C] (https://docs.fortinet.com/document/fortigate/7.0.14/hardware-acceleration/221839 ; datasheet text extracted from https://www.boll.ch/datasheets/fortigate-120g-series.pdf)
- `ha`, `mgmt` (datasheet: "GE RJ45 Management / HA 1 / 1"): copper 1G, not on the switch fabric, SOC5 CPU direct. CLI names are [P]: the doc only labels them HA and MGMT; on-device names are most likely `ha` and `mgmt` (confirm with a 121G baseline backup, which the engineer has).
- `port1`..`port16`: copper 10/100/1000, on SOC5 integrated switch fabric (ISF). Datasheet: "Hardware Accelerated GE RJ45 Ports 16".
- `port17`..`port24`: 1G SFP (datasheet: 8). The NPU port-list shows port17-20 on ge0-3 and port21-24 on ge20-23.
- `x1`..`x4`: 10G SFP+, FortiLink interfaces (datasheet: 4x 10GE SFP+).
- Console RJ45 x1, USB x1. 121G differs from 120G only by having a 480 GB SSD (datasheet table "Internal Storage -- / 1 x 480 GB SSD") [P: column alignment of the extracted text]; 120G/121G also list BLE.
- Interfaces can be added to a hardware switch only if mode is static and not referenced elsewhere (same page).
- Default switch: [U]. The 7.0.14 page does not say. The engineer's 121G baseline backup is the authority.
- FortiOS: Special-branch models on 7.0.12/7.0.15 per FortiManager release notes (https://docs.fortinet.com/document/fortimanager/7.4.2/release-notes/317857). FG-120G/FG-121G appear in the FortiOS 7.4.7 and 7.4.11 supported-model lists (https://docs.fortinet.com/document/fortigate/7.4.11/fortios-release-notes). A community post says 7.2.9 and 7.4.5 support the 120G (user-reported: https://community.fortinet.com/support-forum-92/fortigate-120g-and-fortios-7-2-7-4-170956). Exact minimum for the 121G: [U]; do not claim one. Practical statement: 7.0.12+ special branch, mainstream from 7.4.x, so a 100E (<=7.2) to 121G migration is a FortiOS version jump and the tool should warn.

### FortiGate 200E / 201E  [C] (https://docs.fortinet.com/document/fortigate/6.2.7/hardware-acceleration/854455)
- `mgmt`, `ha` (doc labels MGMT, HA; CLI names [P]): copper 1G, not on NP6Lite.
- `wan1`, `wan2`, `port1`..`port8`: copper 1G (NP6Lite_1).
- `port9`..`port14`: copper 1G (NP6Lite_0).
- `port15`..`port18`: 1G SFP (NP6Lite_0).
- Offload only works within the same NP6Lite; LAGs cannot span them. Hardware switch: [P], Fortinet's hardware-switch article excludes the 600E/601E; 200E not stated.
- Default switch/FortiOS: [U].

### FortiGate 200F / 201F  [C] (https://docs.fortinet.com/document/fortigate/7.0.8/hardware-acceleration/336140)
- `ha`, `mgmt` (labels HA, MGMT): copper 1G.
- `port1`..`port16`: copper 1G.
- `x1`..`x4`: 10G SFP+ (x3, x4 FortiLink).
- `port17`..`port24`: 1G SFP.
- Default switch/FortiOS: [U]. (Third-party datasheet summaries disagree on SFP+ counts; trust the Fortinet page.)

### FortiGate 60E / 61E  [U]
- I could not find the 60E fast-path page. From memory only: `wan1`, `wan2`, `dmz`, `internal1`..`internal7`?? (hardware switch "internal"), `a`/`b` absent. Do not ship as fact. A Fortinet article uses a 60E with a hardware switch named `internal` as its example (https://community.fortinet.com/t5/FortiGate/Technical-Note-How-to-delete-the-default-virtual-Hardware-Switch/ta-p/196365), confirming only that `internal` is the default switch name on a 60E.

### FortiGate 60F / 61F  [C] (https://docs.fortinet.com/document/fortigate/7.2.7/hardware-acceleration/758378)
- Ten copper 1G ports. CLI names from the port-list: `internal1`..`internal5` (front-panel labels 1-5), `a`, `b` (FortiLink), `dmz`, `wan1`, `wan2`.
- Default switch: [P] hardware switch `internal` with internal1..internal5 (confirmed for the 80F, same family; see below).

### FortiGate 70F / 71F  [C] (https://docs.fortinet.com/document/fortigate/7.6.7/hardware-acceleration/749156)
- Same hardware design as 60F/61F: `internal1`..`internal5`, `a`, `b`, `dmz`, `wan1`, `wan2`, all copper 1G. No x1/x2 or SFP seen on the page (earlier snippet answer). Mapping internalN to front-panel number is inferred.

### FortiGate 80F / 81F  [C] (https://docs.fortinet.com/document/fortigate/7.4.0/hardware-acceleration/300792)
- `wan1`, `wan2` (copper 1G) SHARED with `SFP1`, `SFP2` (1G SFP): pairs wan1/SFP1, wan2/SFP2, one connected at a time. (CLI name of the SFP cages: [U].)
- `internal1`..`internal6`, `a`, `b` (FortiLink), all copper 1G. No `dmz` in this port-list.
- Doc says internal1 "belongs to the `internal` hardware switch by default" on the 80F Bypass model [C]; so `internal` is the default switch on this family.

### FortiGate 40F  [C] (https://docs.fortinet.com/document/fortigate/7.2.8/hardware-acceleration/965349 ; default config https://community.fortinet.com/t5/Support-Forum/40F-Physical-ports-hard-switch-Disambiguation-Default-config/m-p/277341)
- `wan`, `lan1`, `lan2`, `lan3`, `a`: copper 1G.
- Default: hardware switch `lan` = lan1, lan2, lan3 defined in `config system virtual-switch` with `set physical-switch "sw0"`, IP 192.168.1.99/24; `a` is the sole member of `fortilink`; `wan` is DHCP client (forum thread, user-reported).

### FortiGate 90G / 91G  [P] (datasheet https://equ.co.jp/equnetshop/pdf/datasheet_90g.pdf ; text recovered with pdftotext, panel diagram only)
- Datasheet table: 1x RJ45 console, 1x USB, 2x "10/5/2.5/GE RJ45 or 10GE/GE SFP+/SFP shared media", 8x GE RJ45. Front panel diagram labels: HA, WAN1, WAN2 (shared with SFP+1/SFP+2), 1-6, A, B. CLI names ([U]): probably `ha`, `wan1`, `wan2`, `internal1..6`?, `a`, `b`. 91G adds 120 GB SSD (CDW listing, not Fortinet). FortiOS: [U].

### FortiGate 300E / 301E  [U]
- Only a Scribd datasheet snippet: "18x GE RJ45 ports (including 1x MGMT, 1x HA, 16x switch ports), 16x GE SFP slots"; 301E adds 480 GB SSD. Names probably `mgmt`, `ha`, `port1`..`port16`, SFP `port17`..`port32`: unconfirmed.

### FortiGate 400F / 401F  [C] (https://docs.fortinet.com/document/fortigate/7.0.7/hardware-acceleration/785717)
- HA and MGMT copper 1G (CLI names not given), `port1`..`port16` copper 1G, `port17`..`port24` 1G SFP, `x1`..`x4` 10/1G SFP+ (x1, x2 FortiLink), `x5`..`x8` 10G SFP+ ultra low latency (bypass ISF).
- Note: the 400G (not asked) is different: `wan1/wan2`, `lan1..lan22`, `x1..x8` (https://docs.fortinet.com/document/fortigate/7.6.6/hardware-acceleration/258495).

### FortiGate 600E / 601E  [U]
- No fast-path page found. Known only: Fortinet's hardware-switch article says the 600E/601E do not support hardware switches (https://community.fortinet.com/fortigate-3/technical-tip-comparing-hardware-switches-software-switches-and-vlan-switches-on-the-fortigate-106906) [C]. Names/ports not confirmed.

### FortiGate 1100E / 1101E  [C] (https://docs.fortinet.com/document/fortigate/7.0.8/hardware-acceleration/824164)
- HA, MGMT copper 1G (not on NP6); `port1`..`port16` copper 1G; `port17`..`port24` 1G SFP; `port25`..`port28` 10G SFP+; `port29`..`port32` 25G SFP28 (one interface group, shared speed: changing one changes all four); `port33`, `port34` 40G QSFP+.

## 2. Reference: other findings that affect mapping
- Shared copper/SFP pairs exist on 100E (15/16), 100F (17-20), 80F (wan1/2 vs SFP1/2), 90G (WAN1/2 vs SFP+1/2). The UI should flag "pair; only one physically usable" when a user maps two source ports onto both halves of a pair.
- Speed limits: ports on the 200E: QSGMII ports negotiate 10/100/1000; doc does not confirm RGMII ones. Do not over-model.
- FortiLink-capable ports: a, b (60F/70F/80F/40F), x1/x2 (100F, 400F), x1..x4 (120G), x3/x4 (200F). In a config, FortiLink ports normally appear in `config system interface` as the `fortilink` aggregate with members; the tool should treat `fortilink` as a virtual interface and map its members, not the aggregate.

## 3. Hardware switches in config

### Two different objects (confirmed, https://community.fortinet.com/fortigate-3/technical-tip-comparing-hardware-switches-software-switches-and-vlan-switches-on-the-fortigate-106906)
| | Hardware switch | Software switch |
|---|---|---|
| CLI | `config system virtual-switch` | `config system switch-interface` |
| Where | Needs a model with an ISF chip; physical members only | Any model/VM, any member type (physical, VLAN, tunnel, SSID); CPU-switched |
| In `config system interface` | `set type hard-switch` | `set type switch` |
- VLAN switch mode also uses `virtual-switch` (adds `set vlan N`); FortiGate can run VLAN switches or hardware switches, not both (`config system global; set virtual-switch-vlan enable`).
- Scope of that article: v6.2+. For v5.x/6.0 syntax I did not confirm; `config system physical-switch` exists in 6.0 (https://docs.fortinet.com/document/fortigate/6.0.0/cli-reference/624420/system-physical-switch). A 6.0-era 100E backup may differ, so the parser must accept both and be tested with the real 100E backup.

### Hardware-switch CLI (confirmed, https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-add-or-remove-physical-interface-from/ta-p/190563)
```
config system virtual-switch
    edit "lan"
        set physical-switch "sw0"      # REQUIRED for config port from 7.2.8+
        config port
            edit "port1"
            next
            edit "port2"
            next
        end
    next
end
```
- 7.2.8+: must set the physical switch before `config port` is accepted; earlier versions gave a parse error on `config port` under a new entry. So when generating for a newer target, always emit `set physical-switch "sw0"` (name `sw0` seen on the 40F default [C]; confirm on the 121G baseline).
- Before a physical port can join a switch: remove all references to it, IP 0.0.0.0, mode static.
- At least one member must remain, otherwise delete the whole switch.
- Software switch: `config system switch-interface / edit "x" / set member a b` replaces the list; removal uses `unselect member`.

### How to break (delete) the default hardware switch (confirmed, https://community.fortinet.com/t5/FortiGate/Technical-Note-How-to-delete-the-default-virtual-Hardware-Switch/ta-p/196365; article example 60E, v7.4.11, switch `internal`)
1. Find: `show system interface | grep -f 'set type hard-switch'`
2. References: `diagnose sys cmdb refcnt show system.interface.name <name>` (older: `diagnose sys checkused system.interface.name <name>`)
3. Delete the policy that uses it (`config firewall policy / delete <id>`) and the DHCP server (`config system dhcp server / delete <id>`).
4. `config system virtual-switch / delete "lan"` (or "internal" per model). On 6.2+, disable "Create address object matching subnet" in the GUI first.
5. Verify with `show system interface lan` (returns "entry is not found").
- Implication for the tool: the safest generated script for a migration is: (a) delete default policy/DHCP/address objects tied to the default switch on the TARGET before import, or (b) generate a full-file import where the default switch is simply absent. A pure "paste the CLI blocks" script cannot overwrite a populated default `lan`, so the summary must tell the user to run the break steps first. Order matters: dependents (policy, dhcp server, address, route) first.

### Which default switches ship (confirmed vs not)
- 40F: `lan` (lan1-3) [C, forum].
- 60E-style: `internal` [C example]; 80F family: `internal` (internal1 is a member) [C]; 60F/70F: [P] same as 80F.
- 100E, 100F, 120G/121G, 200E/F, 400F, 1100E: I found NO source stating a default hardware switch. Do not assume. From memory the 100E and larger boxes ship with plain separate interfaces and no hardware switch, but this is [U]. The engineer's two baseline files settle the 100E and 121G cases; the parser should read `config system virtual-switch` from them instead of trusting any table.
- Default management IP on factory FortiGates: 192.168.1.99/24 on the management interface, admin / blank password; entry-level models use port1 (not mgmt) (https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiGate-Initial-Configuration/ta-p/283529). Whether this is mgmt on the 121G: [U].

## 4. Open items to verify with the engineer's two sample files
1. Does the 100E backup contain `config system virtual-switch` or `switch-interface`? What FortiOS header (`#config-version=FGT100E-6.x...`)?
2. Exact CLI names of the 121G HA/MGMT ports and any default `lan`/`virtual-switch` block, and the physical-switch name.
3. Whether the 121G baseline has default policies/addresses/DHCP to be cleaned before import.
4. 121G target FortiOS version; the 100E source version. Version jump means CLI syntax drift (e.g. `set ssl-ssh-profile`, SD-WAN defaults in 7.4.9+: "some models with two WAN interfaces have a default SD-WAN configuration", source: Fortinet docs search summary, not fetched in full).
5. Re-run for 60E, 300E, 600E, 90G CLI names against real backups or `get hardware nic` output before shipping those entries.

## 5. Machine-readable block
Types: rj45, sfp, sfp+, sfp28, qsfp+, shared (copper/SFP pair; `pair` names the partner). Entries marked "conf" use C/P/U as above. Names marked with `?` in `notes` are unverified.

```json
{
  "FG100E": {
    "conf": "C",
    "ports": [
      {"name":"wan1","type":"rj45","speed":"1G"},
      {"name":"wan2","type":"rj45","speed":"1G"},
      {"name":"dmz","type":"rj45","speed":"1G"},
      {"name":"mgmt","type":"rj45","speed":"1G"},
      {"name":"ha1","type":"rj45","speed":"1G"},
      {"name":"ha2","type":"rj45","speed":"1G"},
      {"name":"port1","type":"rj45","speed":"1G"},{"name":"port2","type":"rj45","speed":"1G"},
      {"name":"port3","type":"rj45","speed":"1G"},{"name":"port4","type":"rj45","speed":"1G"},
      {"name":"port5","type":"rj45","speed":"1G"},{"name":"port6","type":"rj45","speed":"1G"},
      {"name":"port7","type":"rj45","speed":"1G"},{"name":"port8","type":"rj45","speed":"1G"},
      {"name":"port9","type":"rj45","speed":"1G"},{"name":"port10","type":"rj45","speed":"1G"},
      {"name":"port11","type":"rj45","speed":"1G"},{"name":"port12","type":"rj45","speed":"1G"},
      {"name":"port13","type":"rj45","speed":"1G"},{"name":"port14","type":"rj45","speed":"1G"},
      {"name":"port15","type":"shared","speed":"1G","pair":"SFP1"},
      {"name":"port16","type":"shared","speed":"1G","pair":"SFP2"}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed; 100E reported EOS ~2026-08; 7.2 reported as last branch (unofficial)"
  },
  "FG100F": {
    "conf": "C",
    "ports": [
      {"name":"dmz","type":"rj45","speed":"1G"},{"name":"mgmt","type":"rj45","speed":"1G"},
      {"name":"wan1","type":"rj45","speed":"1G"},{"name":"wan2","type":"rj45","speed":"1G"},
      {"name":"ha1","type":"rj45","speed":"1G"},{"name":"ha2","type":"rj45","speed":"1G"},
      {"name":"port1-port12","type":"rj45","speed":"1G","range":[1,12]},
      {"name":"x1","type":"sfp+","speed":"10G","fortilink":true},
      {"name":"x2","type":"sfp+","speed":"10G","fortilink":true},
      {"name":"port13-port16","type":"sfp","speed":"1G","range":[13,16]},
      {"name":"port17-port20","type":"shared","speed":"1G","range":[17,20],"note":"copper or SFP, one at a time"}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  },
  "FG120G": {
    "conf": "C",
    "ports": [
      {"name":"mgmt","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"ha","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"port1-port16","type":"rj45","speed":"1G","range":[1,16]},
      {"name":"port17-port24","type":"sfp","speed":"1G","range":[17,24]},
      {"name":"x1-x4","type":"sfp+","speed":"10G","fortilink":true,"range":[1,4]}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "variants": {"FG121G":"same ports, adds 480GB SSD"},
    "firmware": "special branch 7.0.12/7.0.15 first; in supported lists of 7.4.7 and 7.4.11; exact minimum unconfirmed"
  },
  "FG200E": {
    "conf": "C",
    "ports": [
      {"name":"mgmt","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"ha","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"wan1","type":"rj45","speed":"1G"},{"name":"wan2","type":"rj45","speed":"1G"},
      {"name":"port1-port14","type":"rj45","speed":"1G","range":[1,14]},
      {"name":"port15-port18","type":"sfp","speed":"1G","range":[15,18]}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  },
  "FG200F": {
    "conf": "C",
    "ports": [
      {"name":"mgmt","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"ha","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"port1-port16","type":"rj45","speed":"1G","range":[1,16]},
      {"name":"x1-x4","type":"sfp+","speed":"10G","range":[1,4],"note":"x3,x4 FortiLink"},
      {"name":"port17-port24","type":"sfp","speed":"1G","range":[17,24]}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  },
  "FG60E": {
    "conf": "U",
    "ports": [],
    "default_switch": {"name":"internal","conf":"C-example-only"},
    "firmware": "unconfirmed"
  },
  "FG60F": {
    "conf": "C",
    "ports": [
      {"name":"internal1-internal5","type":"rj45","speed":"1G","range":[1,5]},
      {"name":"a","type":"rj45","speed":"1G","fortilink":true},
      {"name":"b","type":"rj45","speed":"1G","fortilink":true},
      {"name":"dmz","type":"rj45","speed":"1G"},
      {"name":"wan1","type":"rj45","speed":"1G"},
      {"name":"wan2","type":"rj45","speed":"1G"}
    ],
    "default_switch": {"name":"internal","members":["internal1","internal2","internal3","internal4","internal5"],"conf":"P"},
    "firmware": "unconfirmed"
  },
  "FG70F": {
    "conf": "C",
    "ports": [
      {"name":"internal1-internal5","type":"rj45","speed":"1G","range":[1,5],"note":"mapping to panel numbers inferred"},
      {"name":"a","type":"rj45","speed":"1G","fortilink":true},
      {"name":"b","type":"rj45","speed":"1G","fortilink":true},
      {"name":"dmz","type":"rj45","speed":"1G"},
      {"name":"wan1","type":"rj45","speed":"1G"},
      {"name":"wan2","type":"rj45","speed":"1G"}
    ],
    "default_switch": {"name":"internal","conf":"U"},
    "firmware": "unconfirmed"
  },
  "FG80F": {
    "conf": "C",
    "ports": [
      {"name":"wan1","type":"shared","speed":"1G","pair":"SFP1"},
      {"name":"wan2","type":"shared","speed":"1G","pair":"SFP2"},
      {"name":"internal1-internal6","type":"rj45","speed":"1G","range":[1,6]},
      {"name":"a","type":"rj45","speed":"1G","fortilink":true},
      {"name":"b","type":"rj45","speed":"1G","fortilink":true}
    ],
    "default_switch": {"name":"internal","conf":"C (internal1 confirmed member; full member list unconfirmed)"},
    "firmware": "unconfirmed"
  },
  "FG40F": {
    "conf": "C",
    "ports": [
      {"name":"wan","type":"rj45","speed":"1G"},
      {"name":"lan1","type":"rj45","speed":"1G"},{"name":"lan2","type":"rj45","speed":"1G"},{"name":"lan3","type":"rj45","speed":"1G"},
      {"name":"a","type":"rj45","speed":"1G","fortilink":true}
    ],
    "default_switch": {"name":"lan","members":["lan1","lan2","lan3"],"physical_switch":"sw0","conf":"C (forum)"},
    "firmware": "unconfirmed"
  },
  "FG90G": {
    "conf": "P",
    "ports": [
      {"name":"ha","type":"rj45","speed":"1G","note":"name unconfirmed"},
      {"name":"wan1","type":"shared","speed":"10G","pair":"SFP+1","note":"10/5/2.5/1G RJ45 or SFP+/SFP"},
      {"name":"wan2","type":"shared","speed":"10G","pair":"SFP+2"},
      {"name":"1-6,a,b","type":"rj45","speed":"1G","note":"8x GE RJ45; CLI names unconfirmed"}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  },
  "FG300E": {"conf": "U", "ports": [], "default_switch": null, "firmware": "unconfirmed"},
  "FG400F": {
    "conf": "C",
    "ports": [
      {"name":"mgmt","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"ha","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"port1-port16","type":"rj45","speed":"1G","range":[1,16]},
      {"name":"port17-port24","type":"sfp","speed":"1G","range":[17,24]},
      {"name":"x1-x4","type":"sfp+","speed":"10G","range":[1,4],"note":"x1,x2 FortiLink; 10/1G"},
      {"name":"x5-x8","type":"sfp+","speed":"10G","range":[5,8],"note":"ultra low latency, bypass ISF"}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  },
  "FG600E": {"conf": "U", "ports": [], "default_switch": null, "hardware_switch_supported": false, "firmware": "unconfirmed"},
  "FG1100E": {
    "conf": "C",
    "ports": [
      {"name":"mgmt","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"ha","type":"rj45","speed":"1G","note":"CLI name unconfirmed"},
      {"name":"port1-port16","type":"rj45","speed":"1G","range":[1,16]},
      {"name":"port17-port24","type":"sfp","speed":"1G","range":[17,24]},
      {"name":"port25-port28","type":"sfp+","speed":"10G","range":[25,28]},
      {"name":"port29-port32","type":"sfp28","speed":"25G","range":[29,32],"note":"one speed group"},
      {"name":"port33-port34","type":"qsfp+","speed":"40G","range":[33,34]}
    ],
    "default_switch": null,
    "default_switch_conf": "U",
    "firmware": "unconfirmed"
  }
}
```

Models in the request with no entry above because I found nothing usable: 101E/101F/61E/61F/71F/81F/121G/201E/201F/91G/301E/401F/601E/1101E are covered only by being same-family variants of the entries above (the "1" variants add storage, same ports), which is the Fortinet naming convention, but I did not verify each variant page.
