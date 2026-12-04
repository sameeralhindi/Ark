# Extra SonicWall fixtures (public KB examples; no full public .exp exists beyond pryorda's)
Searched: GitHub (pryorda, faridlav/SonicWallParser tests = generated synthetic data, sakkargan/firewall-healthcheck sample_configs = invented XML, not SonicOS), SonicWall KB, Batfish (no SonicWall support). Real exports are not published.
| File | Source |
|---|---|
| kb-s2s-vpn-ikev2.txt | https://www.sonicwall.com/en-us/support/knowledge-base/170505778475339 (site-to-site VPN E-CLI; object lines added, secret replaced by placeholder, indented like show current-config) |
| kb-tunnel-interface-vpn.txt | https://www.sonicwall.com/support/knowledge-base/configuring-tunnel-interface-static-route-based-vpn-using-enterprise-command-line/170503756462561 |
| kb-port-forward-nat.txt | https://www.sonicwall.com/support/knowledge-base/kA1VN0000000HYr0AM (1.1.1.1 replaced by 203.0.113.80; nat-policy lines are 6.5-style without `ipv4`) |
