# 10 - Sophos Firewall (SFOS v18.5-v22) as SOURCE and TARGET: exact XML, built-ins, import behaviour

Complements 06-sophos-target.md. Tags: [CONFIRMED] = read in a source file/page named; [UNVERIFIED] = not seen in a source. Where Sophos's own docs contradict their own sample, both are noted.
Synthetic fixtures (built only from confirmed element names): `fixtures/sophos/sample1-objects-rules.xml`, `sample2-interfaces-vpn.xml`, `sample3-dnat-user-rule.xml` (other `sfos-*.xml` files in that folder were already there and were not touched).

## 0. Sources used (and which are strong)

| Source | Strength |
|---|---|
| https://github.com/sophos/Sophos-Migration-Utility-CLI (cloned, read `migrate.pl`, `Protocols.pm`, `tmpl/*.tmpl`, README; GPL-2.0, last commit 2026-07). Generates real importable Entities.xml, targets APIVersion 2105.1 | Strongest. Use element names/enums; do not copy code. |
| https://github.com/sophos/sophos-firewall-sdk (cloned; Apache-2.0; Python XML-API client, Jinja request templates in `sophosfirewall_python/templates/`, plus `unicastroute.j2` at repo root). NOTE: the PyPI package `sophosfirewall-python` lives in this repo; `sophos/sophosfirewall-python` and `sophos-iat/...` do NOT exist (404). | Strong for API-request XML (same element names as Entities.xml). |
| docs.sophos.com API pages v19-v23 (FirewallRule, NATRule, Services, Interface, VLAN, LAG, Zone, VPNIPSecConnection) | Strong on names/enums, but with internal inconsistencies (listed below). |
| https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/BackupAndFirmware/ImportExport/index.html | Import/export behaviour. |
| Community / blogs (networkguy.de, avanet.com, xsoar.pan.dev) | Weak, used for small facts only. |
| Sophos publishes NO public corpus of real Entities.xml exports that I could find (searched GitHub/forums). Real-export checks still need one file from a lab unit. | gap |

## 1. File format and transport

- Root: `<Configuration APIVersion="2105.1" IPS_CAT_VER="0">` (Header.tmpl) [CONFIRMED]. Older real exports show `APIVersion="1702.1"` (networkguy.de, XG 17) [CONFIRMED]; API-response examples elsewhere show 1700.1, 1905.1, 2000.1/2000.2, 2200.1 [CONFIRMED in doc/SDK examples]. No official table "APIVersion -> SFOS version" found [UNVERIFIED]. Practical rule: when SOURCE is Sophos read the attribute and keep it for display; when TARGET emit 2105.1 (Sophos's own tool says it imports into later firmware) with an override text box.
- Objects are direct children of `<Configuration>`, each with attribute `transactionid=""` (Sophos tool emits it; omitting it is fine in API requests, the SDK templates mix both) [CONFIRMED].
- Entity order in Sophos's generator (`@ORDER`, migrate.pl l.162) [CONFIRMED]: Interface, VLAN, Alias, Host(IPHost/FQDNHost/MACHost/IPList), DNSHostEntry, GatewayHost, Services, UnicastRoute, PIMDynamicRouting, URLGroup, IPHostGroup, FQDNHostGroup, CountryGroup, ServiceGroup, SDWANPolicyRoute, Schedule, Certificate, VPNProfile, VPNIPSecConnection, SSLTunnelAccessSettings, SiteToSiteServer, SiteToSiteClient, ApplicationFilterPolicy, PPTPConfiguration, SSLVPNPolicy, ATP, Time, DoSSettings, DoSBypassRules, DHCPServer, DHCPServerIpv6, WebFilterException, FirewallRule, NATRule(+its auto FirewallRule first), NTPServer. Zone is not in that list (Sophos tool never creates zones). Follow this order.
- Escape `& < > "` (their `escape_html`). Their sanitize for VPN names: `[^a-zA-Z0-9]+` -> `_` [CONFIRMED]. Default name truncation 50 (`escape_trunc`), API says: Services name max 50, IPHost/rules/NATRule/zone 60, Interface Name max 58, IPsec connection name max 100, no commas [CONFIRMED docs].
- Tar: Sophos tool writes one member named exactly `Entities.xml` (Archive::Tar `add_data('Entities.xml', ...)`, UTF-8) [CONFIRMED migrate.pl l.7127-7131]. A GUI-made export opens with 7-Zip into a `.` folder containing Entities.xml, i.e. member `./Entities.xml` [CONFIRMED networkguy.de]; with sensitive data it also holds `hashFile.json` and `propertyfile` [CONFIRMED Sophos Help]. Both layouts import per the evidence (generator layout is Sophos-endorsed). Python writer: `tarfile.open(..., "w")`, `TarInfo("Entities.xml")`, mode 0o644, no compression. Doc says: "Keep the filename Entities.xml", only `.tar` can be imported [CONFIRMED Help].

## 2. Import / export behaviour (GUI)

- Menu: Backup & firmware > Import export (docs wording "Backup and firmware") [CONFIRMED].
- Export: "Export full configuration" or selective (tick items; "Include dependent entity" pulls referenced objects). Only manually created users are exported; a RED device export needs DHCPServer ticked too [CONFIRMED].
- Import: choose `.tar`, Import, enter secure-storage master key if prompted. Same-or-newer firmware and pattern version on target; target needs same or more Ethernet ports; if port names differ (docs example: Port1 vs PortA) edit Entities.xml first; partial import only from lower to higher model; URL list import max 128 domains [CONFIRMED].
- Merge semantics: "doesn't replace the whole configuration": settings in file are applied, existing settings absent from the file are untouched, where both exist the imported value wins [CONFIRMED Help]. The Help page does NOT say what happens to same-named objects; a community note says same-name objects are overwritten, nothing deleted [COMMUNITY, from 06]. So: name clash with an existing object = overwrite (treat as UNVERIFIED), and a clash with a built-in (read-only) object probably fails per-object. Always avoid built-in names.
- Partial file is fine (Sophos tool emits only the types it has). Large batches: one blog advised <=100 definitions per import on an XG 650 (XG 17 era) [COMMUNITY, probably obsolete].
- Errors: System > Log viewer > Admin (choose "Admin" in drop-down) shows each entity imported/failed; hand-edit mistakes appear there [CONFIRMED Sophos README]. Per-entity failure is logged and other entities continue (README mentions "ENTITY 'PIMDynamicRouting' IMPORT Success / IMPORT Failed") [CONFIRMED].
- QA: Sophos Config Studio (https://docs.sophos.com/nsg/sophos-firewall/config-studio/index.html) opens an Entities.xml for view/edit/compare - a free validity check [CONFIRMED README].
- Gotcha [COMMUNITY]: IPHost objects created via API were not visible to firewall rules until refreshed (thread 101484); not reported for tar import.
- Group membership is stored by the group side too, but IPHost carries optional `HostGroupList/HostGroup`; exporting only IPHost and re-importing can wipe group memberships [COMMUNITY]. When writing, emit groups AND (optionally) `HostGroupList` consistently.

## 3. Exact XML by object (read AND write)

Values in bold-less code are literal. "TOOL" = emitted by Sophos migrate.pl; "DOC" = docs.sophos.com; "SDK" = sophos-firewall-sdk templates.

### 3.1 Interface (physical) [TOOL Interface.tmpl + DOC v21]
```xml
<Interface transactionid="">
  <Hardware>Port2</Hardware><Name>Port2</Name><InterfaceStatus>OFF</InterfaceStatus>
  <NetworkZone>LAN</NetworkZone>
  <IPv4Configuration>Enable</IPv4Configuration><IPv4Assignment>Static</IPv4Assignment>
  <IPAddress>10.10.0.1</IPAddress><Netmask>255.255.0.0</Netmask>
  <IPv6Configuration>Disable</IPv6Configuration><IPv6Assignment>Static</IPv6Assignment>
  <InterfaceSpeed>Auto Negotiate</InterfaceSpeed><AutoNegotiation>Enable</AutoNegotiation>
  <FEC>Off</FEC><BreakoutMembers>0</BreakoutMembers><BreakoutSource></BreakoutSource>
  <MTU>1500</MTU><MSS><OverrideMSS>Disable</OverrideMSS><MSSValue>1460</MSSValue></MSS>
  <Status>Disabled</Status><MACAddress>Default</MACAddress>
</Interface>
```
- `Hardware` = physical port id (mandatory); `Name` = display name, max 58 chars, rejects `' " < > # % / \ ,` (TOOL README note 18). Rules/NAT/VPN reference the interface by `Hardware`-resolved name (TOOL: "all references resolve against Hardware").
- `InterfaceStatus` ON|OFF (admin state). `<Status>` is a report-only port-status column; emit `Disabled` like the tool. Default to OFF for safety (lock-out risk).
- `IPv4Assignment` Static|DHCP|PPPoE. DHCP: omit IPAddress/Netmask. WAN-zone static gateway: DOC lists `GatewayName`, `GatewayIP` (used when zone is WAN) [DOC; not in TOOL, UNVERIFIED in real export]. Then gateway objects are created (GatewayHost, see 3.12).
- Conflicts in DOC: sample shows `AutoNegotiation Enable/Disable` and `IPv4Configuration Enable/Disable`, table says integer 0/1. The Sophos tool (which Sophos QA tests) uses `Enable`/`Disable` -> use that. `InterfaceSpeed` enum: Auto Negotiate, 10MbpsHD, 10MbpsFD, 100MbpsHD, 100MbpsFD, 1000MbpsHD, 1000MbpsFD, 5000MbpsFD, 10000MbpsFD, 20GbpsFD, 25GbpsFD, 40GbpsFD, 50GbpsFD, 56GbpsFD, 100GbpsFD. `FEC`: Off, Automatic, BaseR-encoding, RS-FEC-encoding. MTU int; MSSValue 536-8960 [DOC].
- Port naming: `Port1..PortN` in the tool, and tool maps UTM `ethN` -> `Port(N+1)` [CONFIRMED]. Docs mention a model with `PortA` style names exists (import page example Port1 vs PortA) [CONFIRMED mention only]; a forum CLI also showed `PortA1`. Per-model port tables: NOT found [UNVERIFIED]. Design: user picks target ports from a mapping UI/text; reader must treat Hardware as opaque string.
- Reading as SOURCE: zone is the child `NetworkZone` (physical) / `Zone` (VLAN) / `NetworkZone` (LAG). Interface IP + zone gives the "interface -> zone" map directly (much easier than FortiGate).

### 3.2 VLAN [TOOL VLAN.tmpl + DOC v22]
```xml
<VLAN transactionid="">
  <Zone>DMZ</Zone><Interface>Port2</Interface><Hardware>Port2.120</Hardware><Name>Port2.120</Name>
  <InterfaceStatus>OFF</InterfaceStatus><VLANID>120</VLANID>
  <IPv4Configuration>Enable</IPv4Configuration><IPv4Assignment>Static</IPv4Assignment>
  <IPAddress>10.20.0.1</IPAddress><Netmask>255.255.255.0</Netmask>
  <IPv6Configuration>Disable</IPv6Configuration><IPv6Assignment>Static</IPv6Assignment>
  <Status>Disabled</Status>
</VLAN>
```
`Hardware` convention `Port2.120` [CONFIRMED: docs community guide gives "Port2.1024", tool uses `PortN.V`]. VLANID 1-4094. Parent = `<Interface>`. Note the DOC lists `GatewayName/GatewayAddress` for WAN VLANs.

### 3.3 Alias (secondary IP) [TOOL Alias.tmpl]
```xml
<Alias transactionid=""><Interface>Port2</Interface><Name>Port2:1</Name><IPFamily>IPv4</IPFamily>
  <IPAddress>10.10.1.1</IPAddress><Netmask>255.255.255.0</Netmask></Alias>
```
Name convention `PortX:n` [partly UNVERIFIED]. VPN `AliasLocalWANPort` references it (docs sample "PortB:0").

### 3.4 LAG [DOC v22, not in TOOL]
```xml
<LAG><Name/><Hardware/>                       <!-- Hardware max 10 chars, e.g. LAG1 -->
 <MemberInterface><Interface>Port4</Interface><Interface>Port5</Interface></MemberInterface>
 <Mode>802.3ad(LACP)</Mode>                   <!-- or ActiveBackup -->
 <NetworkZone>LAN</NetworkZone><IPAssignment>Static</IPAssignment>
 <IPv4Configuration>Enable</IPv4Configuration><IPv4Address/><Netmask/>
 <XmitHashPolicy>Layer2</XmitHashPolicy>      <!-- Layer2 | Layer2+3 | Layer3+4, LACP only -->
 <MTU>1500</MTU><MACAddress>Default</MACAddress><InterfaceStatus>ON</InterfaceStatus></LAG>
```
Note the LAG IP element is `IPv4Address` (physical interface uses `IPAddress`). Cisco port-channel/FortiGate aggregate map here. Rest of fields (speed, FEC, MSS) as 3.1. [DOC only; not seen in an export -> UNVERIFIED shape on import].

### 3.5 Zone [DOC v21; SDK createzone.j2]
```xml
<Zone><Name>DMZ2</Name><Type>DMZ</Type><Description></Description>
 <ApplianceAccess>
  <AdminServices><HTTPS>Disable</HTTPS><SSH>Disable</SSH></AdminServices>
  <AuthenticationServices><ClientAuthentication/><CaptivePortal/><ADSSO/><RadiusSSO/><ChromebookSSO/></AuthenticationServices>
  <NetworkServices><DNS>Enable</DNS><Ping>Enable</Ping></NetworkServices>
  <VPNServices><IPsec/><RED/><SSLVPN/><VPNPortal/></VPNServices>
  <OtherServices><WebProxy/><WirelessProtection/><UserPortal/><DynamicRouting/><SMTPRelay/><SNMP/></OtherServices>
 </ApplianceAccess></Zone>
```
- `Type` allowed: LAN, WAN, DMZ, LOCAL, VPN, Discover (DOC text says "LAN or DMZ" only; table adds the rest). Name max 60, first char alnum not 0, `[A-Za-z0-9_]` only (no spaces/hyphens!) [DOC].
- Built-in zones present on every unit: LAN, WAN, DMZ, VPN, WiFi (the docs list rule zones Any, LAN, DMZ, VPN, WAN source; destination also LOCAL) [CONFIRMED rule doc]. `WiFi` exact string [UNVERIFIED].
- Tool never emits Zone and defaults to LAN. Recommendation: map to built-ins; create custom zones only if the source has more than the 3-4 role groups. A custom zone with ApplianceAccess defaults is risky (HTTPS/SSH exposure) -> emit all Disable except Ping/DNS if needed.
- Sophos zone = per interface single membership; zones rule-referenced by name (rules store `<Zone>` entries).

### 3.6 IPHost / FQDNHost / groups [TOOL Host.tmpl, SDK]
```xml
<IPHost transactionid=""><Name>H</Name><Description></Description><IPFamily>IPv4</IPFamily><IPAddress>10.20.0.10</IPAddress><HostType>IP</HostType></IPHost>
<IPHost ...><IPAddress>10.10.0.0</IPAddress><Subnet>255.255.0.0</Subnet><HostType>Network</HostType></IPHost>
<IPHost ...><StartIPAddress>10.10.1.100</StartIPAddress><EndIPAddress>10.10.1.200</EndIPAddress><HostType>IPRange</HostType></IPHost>
<IPHost ...><ListOfIPAddresses>1.1.1.1,2.2.2.2</ListOfIPAddresses><HostType>IPList</HostType></IPHost>
<FQDNHost transactionid=""><Name/><Description/><FQDN>updates.example.com</FQDN></FQDNHost>
<MACHost transactionid=""><Name/><Type>MACLIST</Type><MACList><MACAddress>aa:bb:cc:dd:ee:ff</MACAddress></MACList></MACHost>
<IPHostGroup transactionid=""><Name/><Description/><IPFamily>IPv4</IPFamily><HostList><Host>A</Host><Host>B</Host></HostList></IPHostGroup>
<FQDNHostGroup transactionid=""><Name/><Description/><FQDNHostList><FQDNHost>x</FQDNHost></FQDNHostList></FQDNHostGroup>
```
- Element ORDER differs by type in TOOL (HostType before/after IPAddress) - order does not matter (parsed by name) [UNVERIFIED but both orders come from Sophos]. SDK network sample: `Subnet` is a dotted netmask, not a prefix [CONFIRMED].
- Rules: IPv4 and IPv6 hosts cannot share a group; IPList objects cannot join a group; the system hosts `##ALL_*` cannot be put in groups; a normal host may be in several groups; no nested groups (tool warns); FQDN hosts form FQDNHostGroup (separate) [CONFIRMED avanet + tool].
- Reading as SOURCE: IPHost with `HostType` in IP/Network/IPRange/IPList. IPv6 hosts have `IPFamily` IPv6 (and `Subnet` is a prefix length there [UNVERIFIED]). Resolve FQDNHostGroup members to FQDN hosts. A rule's network entry may be IPHost, IPHostGroup, FQDNHost, FQDNHostGroup, MACHost, CountryGroup, or an interface host (see 4) - resolve by name across all these types.
- Country: `CountryGroup`: `<CountryGroup><Name/><Description/><CountryList><Country>name</Country></CountryList></CountryGroup>` [TOOL]. Country entries are SFOS host-country names (not ISO codes) [CONFIRMED README].

### 3.7 Services / ServiceGroup [TOOL Services.tmpl, DOC v22]
```xml
<Services transactionid=""><Name>TCP_8443</Name><Type>TCPorUDP</Type><ServiceDetails>
  <ServiceDetail><SourcePort>1:65535</SourcePort><DestinationPort>8443</DestinationPort><Protocol>TCP</Protocol></ServiceDetail></ServiceDetails></Services>
<Services><Name>IP_GRE</Name><Type>IP</Type><ServiceDetails><ServiceDetail><ProtocolName>GRE</ProtocolName></ServiceDetail></ServiceDetails></Services>
<Services><Name>ICMP_Echo</Name><Type>ICMP</Type><ServiceDetails><ServiceDetail><ICMPType>Echo</ICMPType><ICMPCode>No Code</ICMPCode></ServiceDetail></ServiceDetails></Services>
<Services><Name>ICMP6_Echo</Name><Type>ICMPv6</Type><ServiceDetails><ServiceDetail><ICMPv6Type>Echo Request</ICMPv6Type><ICMPv6Code>No Code</ICMPv6Code></ServiceDetail></ServiceDetails></Services>
<ServiceGroup transactionid=""><Name/><Description/><ServiceList><Service>HTTP</Service><Service>HTTPS</Service></ServiceList></ServiceGroup>
```
- Port syntax: single `80`, range `low:high` (colon) [TOOL `port_range`]; source default `1:65535`. One ServiceDetail per (protocol, range) pair; many ServiceDetail in one Services. Field max 11 chars [DOC]. Services with `any` are not emitted: "Any" is the built-in.
- `Type` = TCPorUDP | IP | ICMP | ICMPv6. IP: `ProtocolName` = names from this list (index -> name) [CONFIRMED Protocols.pm]: 1 ICMP, 2 IGMP, 4 IP, 6 TCP, 17 UDP, 41 IPv6, 47 GRE, 50 ESP, 51 AH, 58 ICMPv6, 88 EIGRP, 89 OSPFIGP, 94 IPIP, 103 PIM, 112 VRRP, 115 L2TP, 132 SCTP; any number without a name = `IPProto<N>` (e.g. `IPProto99`). Full table is in Protocols.pm `$IP_PROTOS` (0 HOPOPT ... 142 ROHC); copy it into the program (names are facts).
- ICMP names MUST be exact SFOS strings (they include Sophos typos on purpose, "These are the exact strings SFOS is expecting for import") [CONFIRMED Protocols.pm]. ICMPv4 (type: name; codes): 0 `Echo Reply` (0 `No Code`); 3 `Destination Unreachable` (0 `Hop Limit Exceeded In Transit`[sic], 1 `Host Unreachable`, 2 `Protocol Unreachable`, 3 `Port Unreachable`, 4 `Fragmentation Needed and Don't Fragment was Set`, ...); 4 `Source Quench`; 5 `Redirect`; 8 `Echo` (0 `No Code`); 9 `Router Advertisement`; 10 `Router Selection`; 11 `Time Exceeded` (0 `Time to Live exceeded in Transit`, 1 `Fragement Reassembly Time Exceeded`[sic]); 12 `Parameter Problem`; 13 `Timestamp`; 14 `Timestamp Reply`; 15 `Information Request`; 16 `Information Reply`; 17 `Address Mask Request`; 18 `Address Mask Reply`; 30 `Traceroute`; ... Wildcards: type `Any Type`, code `Any code` per DOC/the tool's own "Any code" fallback. ICMPv6: 1 `Destination Unreachable`, 2 `Packet Too Big`, 3 `Time Exceeded`, 4 `Parameter Problem`, 128 `Echo Request`, 129 `Echo Reply`, 133 `Router Solicitation`, 134 `Router Advertisement`, 135 `Neighbor Solicitation`, 136 `Neighbor Advertisement`, 137 `Redirect Message`, ... (code `No Code`). Reuse the tables from Protocols.pm verbatim (read them from the cloned repo at build time if the license is a concern: names are facts, GPL covers the file, not the strings; or retype).
- Service names (user-defined): max 50 chars, no comma. Predefined services are read-only and cannot be modified ("Default services ... can't be updated or deleted") [CONFIRMED Help].
- ServiceGroup members: Services names or other ServiceGroups? Tool warns nested groups unsupported [CONFIRMED README item 11] -> flatten.

### 3.8 FirewallRule [TOOL FirewallRule.tmpl, SDK createfwrule.j2, DOC v21]
```xml
<FirewallRule transactionid="">
  <Name>LAN_to_WAN_web</Name><Description/><IPFamily>IPv4</IPFamily>  <!-- IPFamily optional, default IPv4 -->
  <Status>Enable</Status><Position>Top</Position><PolicyType>Network</PolicyType>
  <!-- Position=After  =>  <After><Name>previous rule name</Name></After> -->
  <NetworkPolicy>
    <Action>Accept</Action><LogTraffic>Enable</LogTraffic>
    <SourceZones><Zone>LAN</Zone></SourceZones>
    <DestinationZones><Zone>WAN</Zone></DestinationZones>
    <SourceNetworks><Network>LAN_Users</Network></SourceNetworks>
    <DestinationNetworks><Network>Any</Network></DestinationNetworks>
    <Services><Service>HTTPS</Service></Services>
    <Schedule>All The Time</Schedule>
    <Exclusions><SourceNetworks/><DestinationNetworks/><Services/></Exclusions>
    <WebFilter>NULL</WebFilter> ... profile fields
  </NetworkPolicy>
</FirewallRule>
```
- Read/write rules for lists: **an omitted `SourceZones`/`DestinationZones`/`SourceNetworks`/`DestinationNetworks`/`Services` element = Any.** Both the SDK template and the Sophos tool omit the element for "Any" (SDK: `{% if src_zones and not 'Any' in src_zones %}`; tool strips 'Any'/'Any IPv4' from lists) [CONFIRMED]. When reading, treat missing as Any; also accept a literal `Any` entry. When writing, omit.
- `Position`: Top | Bottom | After | Before (DOC); the Sophos tool writes the first rule as `Top`, each next as `After` + `<After><Name>prev</Name></After>` [CONFIRMED migrate.pl ~1480-1495]. Use exactly that scheme. In real exports Position is probably not present (order = document order) [UNVERIFIED].
- `Section`: Central_TOP | Local | Central_Bottom [DOC; ignore, tool does not emit].
- `Action`: Accept | Reject | Drop [CONFIRMED]. `LogTraffic`: Enable|Disable. `Status`: Enable|Disable. `PolicyType`: Network | User | HTTPBased [CONFIRMED DOC; tool emits Network].
- Zone values allowed: source Any, LAN, DMZ, VPN, WAN, (plus custom zone names); destination also LOCAL (traffic to the firewall itself). `WiFi` [UNVERIFIED].
- `Schedule`: name; built-in `All The Time` (and `All Time on Sunday`) [CONFIRMED xsoar sample + SDK].
- `Exclusions`: nested `SourceZones, DestinationZones, SourceNetworks, DestinationNetworks, Services` [DOC].
- Profile fields (leave out unless the object exists on target): `WebFilter`, `ApplicationControl`, `IntrusionPrevention`, `TrafficShapingPolicy`(DOC spells `TrafficShapingPolicy`; the SDK writes `TrafficShappingPolicy`!), `ScanVirus`, `ZeroDayProtection`, `ProxyMode`, `DecryptHTTPS`, `ScanFTP`, `ScanSMTP/SMTPS/IMAP/IMAPS/POP3/POP3S`, `BlockQuickQuic`, `SourceSecurityHeartbeat`, `DestSecurityHeartbeat`, `MinimumSourceHBPermitted`, `MinimumDestinationHBPermitted` (SDK spells `MinimumDestHBPermitted`), `DSCPMarking` 0-63, `WebCategoryBaseQoSPolicy`, `ApplicationBaseQoSPolicy`. Value `NULL` = none. Spelling inconsistencies are inside Sophos's own docs -> when reading, accept both spellings.
- `PolicyType` User: block is `<UserPolicy>` instead of `<NetworkPolicy>` with the same children plus `MatchIdentity` (Enable|Disable), `ShowCaptivePortal`, `<Identity><Member>group-or-user</Member></Identity>`, `DataAccounting`, `WebFilterInternetScheme`, `ApplicationControlInternetScheme` [DOC; shape unconfirmed in a real export]. Reading: look for either child block (`NetworkPolicy` or `UserPolicy`), same inner parser. `HTTPBased` rules = WAF/reverse proxy -> manual.
- Names: unique, <=60, no commas. Rules in a rule GROUP exist (`FirewallRuleGroup`, DOC) - on read, ignore the grouping and keep order [UNVERIFIED shape].
- A rule cannot reference an object that does not exist; unknown objects fail the entity.

### 3.9 NATRule (SFOS v18+) [TOOL NAT.tmpl, DOC v22]
```xml
<NATRule transactionid="">
  <Name/><Description/><IPFamily>IPv4</IPFamily><Status>Enable</Status><Position>Bottom</Position>
  <LinkedFirewallrule>LAN_to_WAN_web</LinkedFirewallrule>   <!-- name, or the literal None -->
  <OriginalSourceNetworks><Network>LAN_Users</Network></OriginalSourceNetworks>
  <OriginalDestinationNetworks><Network>PUB_IP</Network></OriginalDestinationNetworks>
  <OriginalServices><Service>TCP_443_ext</Service></OriginalServices>
  <InboundInterfaces><Interface>Port3</Interface></InboundInterfaces>
  <OutboundInterfaces><Interface>Port3</Interface></OutboundInterfaces>
  <TranslatedSource>MASQ</TranslatedSource>               <!-- Original | MASQ | host name -->
  <TranslatedDestination>SRV_Web01</TranslatedDestination> <!-- Original | host name -->
  <TranslatedService>TCP_8443</TranslatedService>          <!-- Original | service name -->
  <HealthCheck>Disable</HealthCheck><NATMethod>0</NATMethod>
  <OverrideInterfaceNATPolicy>Disable</OverrideInterfaceNATPolicy>
</NATRule>
```
- Omitted Original* lists = Any. The tool uses host NAMES in Translated* (`ref_to_preferred_network_name`), DOC says "IPAddress/IPRange" - both exist; use a created IPHost name [CONFIRMED tool].
- `NATMethod`: DOC enum Round-robin, First_alive, Random, StickyIP, OnetoOne, meaningful only for load balancing; the tool writes `0` for a plain rule and the names when load-balancing [CONFIRMED migrate.pl 5877, 6300-6306]. For plain NAT write `0`.
- `LinkedFirewallrule` creates/links the NAT to that rule (position follows it); the tool's NTP rule writes `None` [CONFIRMED l.5870-5877]; the tool also writes an accompanying FirewallRule first for auto-NAT.
- Typical patterns (reading + writing):
  - Source NAT/masquerade: `TranslatedSource`=`MASQ`, `OriginalSource*`=inside nets, `OutboundInterfaces`=WAN port (or omitted).
  - Static source NAT / pool: `TranslatedSource`=IPHost name (single IP or range).
  - DNAT/port forward: `OriginalDestinationNetworks`=public IPHost (or interface IP host), `OriginalServices`=public service, `TranslatedDestination`=internal host, `TranslatedService`=internal service, `InboundInterfaces`=WAN port; companion FirewallRule WAN->inside zone with destination = the PUBLIC host and the PUBLIC service (sample3). 1:1 = source+destination rules with OnetoOne? (UTM 1to1 -> tool sets translated source or destination) [CONFIRMED tool l.6215-6225]; `NATMethod` `OnetoOne` exists for IP-range 1:1 [DOC].
- Legacy (v17/v18 pre-NAT-rule) exports: DNAT was done through "Business Application Rules"/firewall-rule `NATPolicy` fields in `FirewallRule` (Translated destination in the rule itself). I could NOT confirm the legacy element names [UNVERIFIED]; v18.0+ exports are NATRule-based. Do not support pre-18 sources in v1; show an error "needs v18+ export".
- Sophos default masquerade rule: every unit ships a default SNAT rule named `Default SNAT IPv4` (+ default firewall rule `#Default_Network_Policy`) [UNVERIFIED names]. When reading SOURCE, filter names starting with `#` (system) and warn on the rest.

### 3.10 UnicastRoute [TOOL UnicastRoute.tmpl; SDK unicastroute.j2]
```xml
<UnicastRoute transactionid=""><IPFamily>IPv4</IPFamily><DestinationIP>172.16.0.0</DestinationIP><Netmask>255.255.0.0</Netmask>
  <Gateway>10.10.0.254</Gateway><Interface></Interface><Distance>0</Distance><AdministrativeDistance>10</AdministrativeDistance>
  <Description/><Status>ON</Status><Blackhole>Disable</Blackhole></UnicastRoute>
```
- CORRECTION to 06: route `Status` is `ON`/`OFF` (tool: `$status = ($data->{status} ? 'ON' : 'OFF')`, migrate.pl l.4211), `Blackhole` Enable/Disable. Gateway route: `<Gateway>ip</Gateway><Interface></Interface>`; interface route: `<Gateway/><Interface>Port2.120</Interface>`; blackhole: Blackhole=Enable, Distance forced 0. In the tool `Distance` = metric for normal routes (blackhole 0), `AdministrativeDistance` = metric. Default route = `0.0.0.0/0.0.0.0`. IPv6: `IPFamily` IPv6 with prefix in `Netmask` [UNVERIFIED].
- SDK write template emits only IPFamily, DestinationIP, Netmask, Gateway, Interface(empty), Distance, AdministrativeDistance - minimum set.

### 3.11 SD-WAN policy route [TOOL SDWANPolicyRoute.tmpl]
```xml
<SDWANPolicyRoute transactionid=""><Name/><Description/><IPFamily>IPv4</IPFamily><Interface/><DSCPMarking/><Gateway>GW_name</Gateway><BackupGateway></BackupGateway>
 <SourceNetworks><Network>x</Network></SourceNetworks><DestinationNetworks><Network>Internet IPv4 group</Network></DestinationNetworks>
 <Services><Service>y</Service></Services><LinkSelection>...</LinkSelection><Healthcheck>...</Healthcheck><Status>Enable</Status></SDWANPolicyRoute>
```
Gateway references a `GatewayHost` object (3.12). `LinkSelection` values [UNVERIFIED]. Treat SD-WAN as partial/manual in both directions.

### 3.12 GatewayHost [TOOL GatewayHost.tmpl]
`<GatewayHost><Name/><IPFamily>IPv4</IPFamily><GatewayIP/><Interface/><NetworkZone></NetworkZone><NATPolicy/><Healthcheck>..</Healthcheck><MailNotification>OFF</MailNotification> (+ Interval, FailureRetries, Timeout, MonitoringCondition/Rule{Protocol,Port,IPAddress,Condition})</GatewayHost>`. WAN interface with a static gateway implies one. Not needed for static routes via gateway IP.

### 3.13 DHCPServer [TOOL; see 06 for sample] - the tool exports DHCP servers disabled because import often rejects enabled combos [CONFIRMED README]; static leases attached; lease_time seconds->minutes.

### 3.14 IPsec: VPNProfile + VPNIPSecConnection [TOOL, DOC v23]
Profile (tool VPNProfile.tmpl, sample2): fields `Name, Description, KeyingMethod Automatic, AllowReKeying, KeyNegotiationTries, AuthenticationMode MainMode, PassDataInCompressedFormat, Phase1{EncryptionAlgorithm1..3, AuthenticationAlgorithm1..3, SupportedDHGroups/DHGroup*, KeyLife, ReKeyMargin, RandomizeRe-KeyingMarginBy, DeadPeerDetection, CheckPeerAfterEvery, WaitForResponseUpto, ActionWhenPeerUnreachable}, Phase2{Encryption/Authentication 1..3, PFSGroup, KeyLife}, sha2_96_truncate, keyexchange`.
Exact value strings [CONFIRMED migrate.pl l.4676-4725]: encryption `None, DES, 3DES, AES128, AES192, AES256, TwoFish, BlowFish, Serpent`; (AES-GCM names are UNVERIFIED); auth `MD5, SHA1, SHA2_256, SHA2_384, SHA2_512`; DH `1(DH768), 2(DH1024), 5(DH1536), 14(DH2048), 15(DH3072), 16(DH4096)`, newer commented in tool: `17(DH6144), 18(DH8192), 19(ecp256), 20(ecp384), 21(ecp521), 25(ecp192), 26(ecp224), 31(curve25519)`; PFS = same strings or `SameasPhase-I` or `None`; ActionWhenPeerUnreachable `Disconnect | Hold | ReInitiate`; `keyexchange` `ikev1|ikev2` (tool writes ikev2 [UNVERIFIED enum]); lifetimes in seconds.
Connection (tool + DOC v23, sample2): inside `<VPNIPSecConnection><Configuration>...`:
`Name` (<=100, `A-Za-z` start, `[A-Za-z0-9_]`), `Description`, `ConnectionType` RemoteAccess|SiteToSite|HostToHost|TunnelInterface, `Policy` (profile name; built-ins: `Default Policy, DefaultHeadOffice, DefaultRemoteAccess, AES128_MD5, DefaultBranchOffice, DefaultL2TP`), `ActionOnVPNRestart` Disable|RespondOnly|Initiate, `AuthenticationType` PresharedKey|DigitalCertificate|RSAKey, `PresharedKey` (5-64 chars), `LocalWANPort`, `AliasLocalWANPort`, `RemoteHost`, `LocalSubnet` (repeatable, host names), `RemoteNetwork/Network`, `NATedLAN`, `LocalIDType`/`RemoteIDType` DNS|IP Address|Email|DER ASN1 DN (X.509), `LocalID`, `RemoteID`, `UserAuthenticationMode`, `Protocol` ALL|UDP|TCP|ICMP, `SubnetFamily` IPv4|IPv6|Dual, `EndpointFamily`, `Status`.
CONFLICT: `Status` is `Active|Deactive` in DOC; the tool writes `Active`/`Inactive` [both CONFIRMED]. Use the tool's `Inactive` for "created disabled"? Inconsistent -> UNVERIFIED which spelling imports; prefer to test on a lab unit. The tool also emits `DigitalCertificate` and `RemoteRSAKey` tags per auth type.
- Route-based (Cisco VTI / Forti route-based tunnel): `ConnectionType` TunnelInterface; its extra elements are NOT documented in the page I read [UNVERIFIED]. Policy-based site-to-site = SiteToSite with `LocalSubnet`/`RemoteNetwork` = the encryption-domain/ACL networks (Cisco crypto ACL, Forti phase2 selectors) - this is the natural target for crypto-map ACLs.
- Remote access (SSL VPN, L2TP, Cisco/IKEv1 dial-in): separate objects (`SSLVPNPolicy`, `SSLTunnelAccessSettings`, `SiteToSiteServer`/`Client` (SSL site-to-site), `PPTPConfiguration`) - summary only.
- PSKs are never readable from Forti/Cisco backups -> placeholder `CHANGE_ME_...`, connection inactive. Reading Sophos source: PSK is encrypted/absent in exports (secure storage key) - summary only.

### 3.15 Users / groups (summary only)
`User` fields (SDK createuser.j2): `Username, Name, Description, Password, UserType (User|Administrator), Profile (admin), Group, EmailList/EmailID, AccessTimePolicy, SSLVPNPolicy, ...`; exports contain only manually created users and password hashes/encrypted values. A `Group` entity holds `Name`, `Policies`, members. Rules reference identities by name in `UserPolicy/Identity/Member`. Do not migrate users; only list names referenced by rules and flag as manual [CONFIRMED scope, field list from SDK only].

## 4. Built-in names the writers can rely on

CONFIRMED (read in a source):
- Network objects: `Any` (all networks - omitted element is preferred), `Internet IPv4 group` (tool maps UTM "Internet IPv4" to it; Sophos docs recommend it as SD-WAN destination), `##ALL_RW`, `##ALL_IPSEC_RW`, `##ALL_SSLVPN_RW`, `##ALL_RW6`, `##ALL_IPSEC_RW6`, `##ALL_SSLVPN_RW6`, `##WWAN1` (xsoar sample + avanet). Per-interface hosts (named `#PortX`, address `#PortX-network`?) exist ("Interface hosts" in avanet) but exact names UNVERIFIED.
- Zones: `LAN, WAN, DMZ, VPN` (+ `LOCAL` destination-only in rules; `Any`).
- Services: confirmed present: `AH, AOL, BGP, DHCP, DNS, ESP` (xsoar sample), `HTTPS` (avanet), `NTP` (tool l.5874), `HTTP` very likely. Total ~60 predefined (63 per xsoar summary, UNVERIFIED). FULL LIST NOT FOUND ANYWHERE; docs only say they are read-only. Any other service name used in a rule (SSH, SMTP, Telnet, FTP, ...) is UNVERIFIED as built-in.
- Schedules: `All The Time`, `All Time on Sunday` [CONFIRMED xsoar sample].
- IPsec policies: `Default Policy, DefaultHeadOffice, DefaultRemoteAccess, AES128_MD5, DefaultBranchOffice, DefaultL2TP` [CONFIRMED DOC].
- Web filter policy names seen in samples: `Default Workplace Policy, No Explicit Content, ...` (leave profiles out).
Design for writers: DO NOT rely on built-in service names. Define every service the rules need with own prefix-free but non-colliding names (e.g. `tcp_443`, `udp_53`), and let the user's mapping table optionally redirect to built-ins like `HTTPS`/`DNS`. Reason: clash with a built-in (read-only) either overwrites or fails; unknown.

## 5. Reading Sophos as SOURCE (parser recipe)
1. Accept `.tar` (use `tarfile`, pick member whose basename is `Entities.xml`; ignore `hashFile.json`, `propertyfile`) or a bare `Entities.xml`. Ignore XML namespace (none). `ET.parse`, iterate `root` children, group by tag.
2. Index by tag+Name: Interface (Hardware->zone, IP), VLAN, LAG, Alias, IPHost, IPHostGroup, FQDNHost, FQDNHostGroup, MACHost, CountryGroup, Services, ServiceGroup, UnicastRoute, FirewallRule (iterate in document order), NATRule, VPNIPSecConnection, VPNProfile, Zone, GatewayHost, SDWANPolicyRoute, Schedule.
3. Resolve a rule `Network` name: look in IPHost, IPHostGroup (expand), FQDNHost, FQDNHostGroup, CountryGroup, MACHost; unknown name -> builtin (`Any`, `Internet IPv4 group`, `##ALL_*`, `#PortX`) = report as "built-in, needs manual mapping". Resolve `Service` name in Services/ServiceGroup; unknown -> built-in table (map known names HTTP 80/tcp, HTTPS 443/tcp, DNS 53 tcp+udp ...) else manual.
4. Zones to interfaces: zone->[interfaces] via Interface/VLAN/LAG zone fields; for Cisco/Forti targets, a rule between zones becomes a rule per (src-if, dst-if) pair or uses Forti zone objects.
5. NAT: pair NATRule with its `LinkedFirewallrule` if not None; otherwise standalone. Classify: TranslatedSource set => SNAT; TranslatedDestination != Original => DNAT.
6. Be tolerant: elements may be empty, `NULL`, or missing; enable flags are `Enable/Disable` mostly but sometimes `1/0` or `ON/OFF` (docs conflict) -> normalise.
7. Skip `#`-prefixed names (system defaults). Lists of `<Network>` may be inside `SourceNetworks` etc. in both `NetworkPolicy` and `UserPolicy`.

## 6. Sophos UTM (SG) as a source - worth it?
- Format: UTM `confd` snapshot (a Perl Storable file, `.abf`/snapshot, or `.abo` backup that embeds it); Sophos's tool reads them with Perl `Storable` (`util/convert_snapshot.pl` does `thaw`/`retrieve`, `nstore`) [CONFIRMED]. Not XML/text -> parsing from Python needs a Storable reader (non-trivial, security-sensitive deserialisation of Perl data).
- Lifecycle: UTM/SG end of sale 2023-06-30, END OF LIFE 2026-06-30, already past (today 2026-12-03) [CONFIRMED Sophos partner news].
- Verdict: do NOT support in v1; Sophos ships a free official UTM->SFOS tool (GPL, runs on the UTM box). Document "UTM users: run migrate.pl, then use our Sophos->X path on the resulting Export.tar".

## 7. Mapping gaps / pitfalls for writers (new vs 06)
1. Route `Status` is ON/OFF (06 said Enable). VPN `Status` spelling conflict (Active/Deactive vs Active/Inactive).
2. `FirewallRule` omit-for-Any semantics; first rule `Top`, others `After`+`<After><Name>`.
3. Zone names `[A-Za-z0-9_]` only; Interface Name rejects `' " < > # % / \ ,` (use `Hardware`-style `PortN` names unless user supplies).
4. NATRule `NATMethod` use `0` for normal rules; `LinkedFirewallrule` `None`.
5. Services names max 50; IP-protocol names must be from the Protocols.pm list; ICMP strings exact (typos included).
6. Interface IPs imported OFF; management-port lock-out risk; port-count/name must exist on target (edit Hardware).
7. Nested host/service groups not allowed (flatten); IPList cannot be group member; IPv4/IPv6 cannot be mixed in a group.
8. Importing on the target: same-or-newer firmware, same-or-more ports.
9. Everything touching real-unit acceptance (TunnelInterface connection, LAG, UserPolicy, GatewayName on interface, AES-GCM names, built-in service list) is UNVERIFIED; plan a one-time check on a lab/virtual unit: export a config and diff against these samples.
