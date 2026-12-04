# IPsec site-to-site written to Sophos and SonicWall (2026-12-05)

What `sophos.py` and `sonicwall.py` write for a model `Vpn`, and where each value comes from. Both writers refuse a
tunnel (ledger `manual`, or `unsupported` when no proposal/DH group maps) rather than write something the box would
reject: no mapped WAN port, dial-up peer, no pre-shared key, proposals not set, or protected networks that are not
plain IPv4 hosts/subnets. Any/any (route-based) tunnels stay manual on both: neither writer creates tunnel interfaces.

## Sophos (VPNProfile + VPNIPSecConnection in Entities.xml)
Sources: SFOS API "Add VPN Policy / Edit VPN Policy" (v21:
https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/vpn/vpnprofile/operations/AddVPNPolicy&EditVPNPolicy.html),
"Add Failover Group IPSEC Connection / Edit IPSEC Connection" (v21:
https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/vpn/ipsecconnection/operations/AddFailoverGroupIPSECConnection&EditIPSECConnection.html),
Sophos-Migration-Utility-CLI templates (note 06/10), Avanet KB https://www.avanet.com/en/kb/sophos-firewall-ipsec-profile/.

| Item | Written | Evidence |
|---|---|---|
| Phase 1/2 encryption | DES 3DES AES128 AES192 AES256 AES128GCM16 AES256GCM16 (max 3 pairs) | API enum; Avanet: 3 pairs per phase |
| Authentication | MD5 SHA1 SHA2_256 SHA2_384 SHA2_512 | API enum |
| GCM | phase 1 only with IKEv2, its PRF as authentication; phase 2 with empty authentication (note "check the profile") | Avanet: SFOS uses no hash with AES-GCM; API lists the field as mandatory (conflict, open) |
| Aggressive mode | one pair per phase | Avanet |
| DH / PFS | `14(DH2048)` style list; PFS a group or `None` (never `SameAsPhase1`: the API spells it two ways) | API enum |
| Key life | 120-86400 s, clamped (noted); defaults 28800 / 3600 | API |
| Connection | `SiteToSite`, `PresharedKey` (5-64 chars), `ActionOnVPNRestart RespondOnly`, `LocalSubnet` / `RemoteNetwork/Network` = IPHost names, name `[A-Za-z][A-Za-z0-9_]*` max 100 | API |
| Status | `Inactive` | Sophos's own import tool writes Active/Inactive; the API page shows `Active/Deactive` (conflict, note 10; lab test open) |
| Key | typed on Review, else `CHANGE_ME_<hex>` with an Error mark, ledger partial | |

Routes whose destination lies in a written tunnel's remote networks are not written (Sophos routes them itself).
Rules on the source's tunnel interfaces use zone VPN and name the connection.

## SonicWall (SonicOS 7 E-CLI `vpn policy site-to-site`)
Sources: SonicOS/X 7 E-CLI guide example (fixtures/sonicwall/sonicos7-cli-doc-examples.txt), KB 170505778475339 and
KB tunnel-interface VPN (fixtures/sonicwall/extra), SonicOS 7.1 IPsec VPN guide
https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-1-ipsec_vpn/Content/ipsec-vpn-tunnel-interface-route-based-add.htm
and .../ipsec-vpn-types-vpn-security-about-ipsec.htm, KB "Key exchange (DH) Groups Supported - Site to Site VPN"
https://www.sonicwall.com/support/knowledge-base/key-exchange-dh-groups-supported-site-to-site-vpn/kA1VN0000000GT20AM .

| Item | Written | Evidence |
|---|---|---|
| Block | `gateway primary`, `auth-method shared-secret` / `shared-secret K` / `exit`, `network local|remote any|name X|group G`, `proposal ike exchange ikev2|main|aggressive`, `proposal ike encryption/authentication/dh-group/lifetime`, `proposal ipsec protocol esp/encryption/authentication/lifetime`, `no proposal ipsec perfect-forward-secrecy`, `bound-to interface X1`, `enable` / `no enable` | 7 E-CLI guide example + KB |
| One proposal per phase | first one SonicOS takes; others noted | GUI has one proposal per phase |
| IKE encryption | des, triple-des, aes-128/192/256 (no GCM in IKE) | 7.1 guide; community tech tip: GCM is phase 2 only |
| IPsec encryption | the same plus aes-gcm16-128/256 (no authentication line) | 7.1 guide (AESGCM16-128/192/256) |
| DH groups | 1 2 5 14 19 20 21 25 26 | 7.1 guide + KB |
| Networks | address objects (remote ones in zone VPN), several -> a group | KB examples use zone VPN |
| Key | typed on Review (no space, quote, `\`, `?`, `#`), else a RANDOM secret, `no enable`, `# Error:` line | |

Rules on a written tunnel's interface go to zone VPN; routes into a written tunnel are not written.

## Unverified (no SonicOS 7 CLI reference text was readable here; the PDF exceeds the fetch limit)
- SHA-2 keywords: Ark writes `sha-256/-384/-512` (the 7 guide example spells `sha-1`; the 5.9 KB spells `sha256`).
- `proposal ipsec perfect-forward-secrecy dh-group N` (only the `no` form is in the guide example).
- `aes-gcm16-128|256` keyword spelling.
- Sophos `Status Inactive` vs `Deactive`, empty phase-2 authentication with GCM: test on a lab unit.
