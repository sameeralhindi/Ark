# SonicWall fixtures (sonicwall.py, test_sonicwall.py)

No real customer data and no secrets: every address is from the documentation ranges (RFC 5737 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), private ranges or public service IPs already in the public sample; key values are
placeholders.

| File | Format | Source |
|---|---|---|
| `pryorda-sample-export.exp` | SonicOS 6.x `.exp` (base64 of `key=value&...`) | Public sample from https://github.com/pryorda/sonicwallRuleParser (`sampleExport.exp`, repo archived 2023-01-25; no license file in the repo). Copied unchanged: it holds no secrets (MAC addresses of the sample box and BlazeMeter public IPs only). It names objects it does not define (HTTP, FTP, To Google Ext/Int), which exercises the "not defined in the file" paths. |
| `pryorda-sample-export-decoded.txt` | the same export decoded, one `key=value` per line | Same repo, `sampleExport.txt` (the author built the .exp from it: `sed` newlines to `&`, `base64 -w 0`). |
| `ark-synthetic-sonicos7-decoded.txt` | SonicOS 7.x keys, decoded | Written for Ark. Key names follow the public parsers (faridlav/SonicWallParser `TableExtractor.cs` and `SyntheticExp.cs`, verified there against real 6.5.4 / 7.1 / 7.3 exports; pryorda/sonicwallRuleParser). Route keys (`pbrObj*`) are NOT confirmed by any public source (see docs/research/sonicwall.md). |
| `ark-synthetic-sonicos7.exp` | the file above as a 7.x export: base64 of the `&`-joined pairs + `&&` | Generated from the decoded file (7.x exports end in `&&`, per SonicWall KB "How to get the configurations of the firewall based on the exporting EXP file" and faridlav's `WriteExp`). |
| `sonicos7-cli-doc-examples.txt` | SonicOS 7 E-CLI, `show current-config` layout (command, indented sub-commands, `exit`) | Commands taken from SonicWall's documentation: SonicOS/X 7 E-CLI Reference Guide (https://www.sonicwall.com/techdocs/pdf/sonicosx-7-command-line-interface-reference-guide.pdf: address-object/group, service-object, access-rule, nat-policy, route-policy, interface/ip-assignment, VPN example) and KB "How can I enable port forwarding and allow access to a server through the SonicWall via the cli?" (https://www.sonicwall.com/support/knowledge-base/kA1VN0000000HYr0AM; its 6.5-style `nat-policy inbound` lines were given the 7.x `ipv4` keyword). The KB `show current-config` indentation sample: https://www.sonicwall.com/support/knowledge-base/how-to-copy-a-sonicos-cli-configuration-from-the-command-line/kA1VN0000000LAx0AM. The guide's example shared secret was replaced by `PLACEHOLDER-NOT-A-SECRET`; the public IP `1.1.1.1` by 203.0.113.80. |
| `ark-synthetic-sonicos7-ipv6-routing.txt` | SonicOS 7 E-CLI with IPv6 (interface ipv6, address-object/-group ipv6, access-rule ipv6, route-policy ipv6, nat-policy ipv6) and BGP/OSPF typed into the ZebOS shell (`routing` / `mode advanced` / `bgp` / `configure terminal` / `router bgp` ...) | Written for Ark from the SonicOS/X 7 E-CLI Reference Guide (IPv6 commands; `routing` / `mode advanced` / `ospf` -> ZebOS), SonicWall KB 170503244845922 (BGP by CLI: `router bgp`, `neighbor ... remote-as`, `network ... mask`, `write`) and IP Infusion ZebOS/OcNOS command references (OSPF `network P/L area`, `passive-interface`, `area N stub`; BGP `address-family ipv6 unicast`). The neighbor password is the placeholder `PLACEHOLDER-NOT-A-SECRET`; addresses are documentation ranges. Sources in docs/research/sonicwall.md. |

Re-generate the synthetic .exp after editing the decoded file:

```
python -c "import base64;t=[l for l in open('ark-synthetic-sonicos7-decoded.txt').read().splitlines() if l];open('ark-synthetic-sonicos7.exp','w',newline='').write(base64.b64encode('&'.join(t).encode()).decode()+'&&')"
```
