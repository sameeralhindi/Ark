# Target capacity limits (limits.py)

Researched 2026-12-05. Every number in `limits.py` comes from one of the sources below. A limit that could not be
confirmed from a vendor document is **left out** (not checked), never guessed. An unknown model is checked against the
vendor default row (`"*"`, the smallest documented model) and reported with level `warn`, not `error`, plus an info
row "unknown model".

## FortiGate

Fortinet's per-model object tables (firewall.address, firewall.addrgrp, firewall.service.custom, firewall.vip,
router.static, ...) are published only in the interactive Maximum Values Table (https://docs.fortinet.com/max-value-table)
and on the unit with `print tablesize`. The page says the values "are the hard-coded maximum values" and to run
`print tablesize` for a complete table. The table is filled by a web API, which was not used here, so no object-table
numbers are in `limits.py`. Fortinet KB 219432 (FortiOS 7.4.10) notes that firewall.address counts IPv4 + IPv6 +
multicast addresses together, addrgrp counts addrgrp + addrgrp6, and firewall.policy counts policy, policy6, policy46,
policy64, DoS and multicast policies. That matches how `limits.check` counts (all families in one number).

Datasheet values (specification table rows "Firewall Policies", "Gateway-to-Gateway IPsec VPN Tunnels"):

| Model | Policies | G2G IPsec tunnels | VDOMs | Source |
|---|---|---|---|---|
| 60F / 61F | 2,000 | 200 | 10 / 10 | FG-60F-DAT-R51-20261001, https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-fortiwifi-60f-series.pdf |
| 100F / 101F | 10,000 | 2,000 | 10 / 10 | FG-100F-DAT-R44-20260414 (Fortinet PDF, distributor copy https://www.boll.ch/en/datasheets/FortiGate_100F_Series.pdf; fortinet.com no longer serves it) |
| 100E / 100EF | 10,000 | 2,000 | 10 / 10 | FG-100E-DAT-R29-20210715 (distributor copy https://www.boll.ch/en/datasheets/FortiGate_100E_Series.pdf) |
| 120G / 121G | 10,000 | 2,000 | 10 / 10 | FG-120G-DAT-R19-20260929, https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-120g-series.pdf |
| 200F / 201F | 10,000 | 2,000 | 10 / 10 | FortiGate 200F Series datasheet (distributor copy https://amt.com/wp-content/uploads/2023/08/fortigate-200f-series.pdf) |

Note: older 60F datasheets said 5,000 policies; the current R51 revision says 2,000, and Ark uses the current one.
Default for an unknown FortiGate: the 60F row.

## Palo Alto PAN-OS

- PA-1410 / PA-1420: 10,000 security policies and 1,000 zones (raised from 5,000). Source: PAN-OS "What's new",
  March 2025, "Increased Maximum Security Policies and Zones for the PA-1400 and PA-3400 Series",
  https://docs.paloaltonetworks.com/whats-new/new-features/march-2025/increased-maximum-security-policies-and-zones-for-the-pa-1400-and-pa-3400-series
- VM-Series: "Maximum Limits Based on Memory" (PAN-OS 11.1 / 11.2+),
  https://docs.paloaltonetworks.com/vm-series/11-1/vm-series-deployment/license-the-vm-series-firewall/software-ngfw/maximum-limits-based-on-memory

  | Tier (memory) | Security rules | NAT rules | Address objects | Address groups | Service objects | Service groups | Site-to-site (proxy ID) | Forwarding table | Zones |
  |---|---|---|---|---|---|---|---|---|---|
  | Tier 1 (4.5-8 GB) | 1,500 | 3,000 | 10,000 | 1,000 | 2,000 | 500 | 1,000 | 5,000 | 40 |
  | Tier 2 (9-20 GB) | 10,000 | 8,000 | 20,000 | 2,500 | 2,000 | 250 | 4,000 | 32,000 | 200 |
  | Tier 3 (24-64 GB) | 20,000 | 15,000 | 40,000 | 4,000 | 5,000 | 500 | 8,000 | 100,000 | 200 |
  | Tier 4 (121-128 GB) | 65,000 | 16,000 | 160,000 | 80,000 | 12,000 | 6,000 | (to be added) | 228,000 | 17,000 |

  The model name does not say the memory, so `limits.py` uses Tier 1 for any "VM" model and as the PAN-OS default.
  "routes" is checked against the forwarding-table size (the closest published number; static routes are part of it).
- PA-400 series: the official datasheet page (https://www.paloaltonetworks.com/resources/datasheets/pa-400-series) has
  no limits table in text form; not in `limits.py` (vendor default applies with the "unknown model" note).

## Cisco ASA

ASA access lists have no fixed per-model maximum (they are bounded by memory), so only VPN peers are checked.
Cisco Firepower 1000 Series data sheet c78-742469 (updated 2023-10-23), ASA table "Maximum VPN Peers",
https://www.cisco.com/c/en/us/products/collateral/security/firepower-1000-series/datasheet-c78-742469.html:
1010: 75, 1120: 150, 1140: 400, 1150: 800. Default for an unknown ASA: 75 (Firepower 1010).

Unconfirmed, left out: ASA 5512-X..5555-X "IPsec VPN peers" (250 / 250 / 750 / 2,500 / 5,000 per data sheet
c78-729807; the Cisco server timed out, the numbers were seen only in a search summary) and ASA 5506-X (10, 50 with
Security Plus; only a third-party copy). The current ASA 5500 data sheet c78-742475 (2020-03-30) lists connections only.

## SonicWall SonicOS 7

- TZ Series (Gen 7) datasheet, FY26 Q3 update,
  https://assets-cms.sonicwall.com/v3/assets/blt281ecbfc2563bf9b/blte447fd1fa7588717/68bb2383746165d560c31c62/FY26_Q3_Gen_7_TZ_Datasheet_Update.pdf

  | Model | Site-to-site VPN tunnels | VLAN interfaces |
  |---|---|---|
  | TZ270 | 50 | 64 |
  | TZ370 | 100 | 128 |
  | TZ470 | 150 | 128 |
  | TZ570 | 200 | 256 |
  | TZ670 | 250 | 256 |
- Gen 7 NSa Series datasheet (0815),
  https://assets-cms.sonicwall.com/v3/assets/blt281ecbfc2563bf9b/bltb19b75a4357c6947/689f94a8e5797f7898f7f035/Gen_7_NSa_Datasheet_(1)_-_0815.pdf

  | Model | Site-to-site VPN tunnels | Logical VLAN and tunnel interfaces (max) |
  |---|---|---|
  | NSa 2700 | 2,000 | 256 |
  | NSa 3700 | 3,000 | 256 |
  | NSa 4700 | 4,000 | 512 |
  | NSa 5700 | 6,000 | 512 |
  | NSa 6700 | 6,000 | 512 |

  SonicWall publishes no address-object or access-rule maxima in these datasheets. Default for an unknown SonicWall: TZ270.

## Sophos Firewall (XGS / SFOS)

No published maximum for firewall rules or objects: the Sophos community thread "XG - maximum rules limit"
(https://community.sophos.com/sophos-xg-firewall/f/discussions/73580/xg---maximum-rules-limit) asks and gets no
number; the XGS datasheets and sizing guides give throughput only. `limits.check` returns only the info row.

## Huawei USG6000E / USG6500E

The public product pages (https://e.huawei.com/en/products/security/usg6500e) list interfaces and throughput; no
security-policy, object or IPsec-tunnel maxima were found in public specifications. `limits.check` returns only the
info row (matches docs/research/huawei.md: limits not confirmed).

## Shape

`check(m, vendor, model_name) -> [{item, count, limit, level, note}]`: one info row (item "model") when the model is
unknown or nothing is published, then one row per published limit: `error` over a published limit of that model,
`warn` at 90 % or more, or over a vendor default (unknown model), else `ok`. `note` names the source.
