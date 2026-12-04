# Extra Huawei fixtures (public examples; keys replaced with placeholders, addresses are the docs' own examples)

| File | Source | Changes |
|---|---|---|
| hwcloud-bgp-tunnel.cfg | https://support.huaweicloud.com/intl/en-us/admin-vpn/s2cvpn_admin_usg_00011.html (Huawei Cloud S2C VPN, USG, BGP mode) | Put in display form; inline comments dropped; PSK placeholder; sysname added |
| hwcloud-static-tunnel.cfg | https://support.huaweicloud.com/intl/en-us/admin-vpn/s2cvpn_admin_usg_00005.html (static routing mode) | Same |
| hwcloud-v5-ipsec-policy-ikev2.cfg | https://support.huaweicloud.com/admin-vpn/vpn_admin_0004.html (HW-USG V5, IPsec policy + ACL 3999) | Display form; elisions removed; B.B.B.Y -> 22.22.22.22; "nat policy" typo fixed to nat-policy; first Policy-Internet rule completed from the page's earlier block; PSK placeholder |
| ensp-fw-ethtrunk-natpool.cfg | https://cnblogs.com/wm-plengong/p/16154557.html (USG6000V1 FW+AC-AP+Eth-Trunk lab) | Typed commands rebuilt in display form (sections, indent); firewall part only |
| usg5500-ftp-natserver-interzone.cfg | https://saadsirajuddin.blogspot.com/2015/06/nat-server-on-huawei-usg5500.html (USG5500, old interzone policy) | Assembled from the post's blocks; sysname added |
| hwcloud-v5-ipsec-vpninstance-subif.cfg | https://support.huaweicloud.com/en-us/admin-vpn/en-us_topic_0175452092.html (USG6600 V100R001C30, VPN-instance sub-interface) | Display form; peer address and local address replaced with documentation addresses; vlan-type/ip binding lines added to make a firewall config |
