# 06 - Sophos Firewall (SFOS) as conversion target

Scope: FortiGate -> Sophos (target), Sophos -> FortiGate (briefly). Confidence tags: [CONFIRMED] = read on the source page or in the Sophos repo; [COMMUNITY] = forum report; [UNVERIFIED] = could not confirm.

## 1. Bottom line (decisions for the converter)

1. Best output for Sophos = an `Export.tar` containing `Entities.xml`, imported at Backup & firmware > Import export. It is a plain XML file in a tar, no encryption on the file itself. Emit it as the primary deliverable, with the same objects also available as API-XML (`<Request><Set operation="add">`) as a secondary option.
2. Sophos itself ships an open-source (GPL-2.0) generator that produces exactly this tar from Sophos UTM: `sophos/Sophos-Migration-Utility-CLI` (Perl). Its `tmpl/*.tmpl` files are the most reliable real-world reference for Entities.xml element names. Do NOT copy code (GPL); copying element names/structure is fine. Source: https://github.com/sophos/Sophos-Migration-Utility-CLI
3. Sophos's own FortiGate path is "Config Studio" (web tool, partner/portal oriented): upload unencrypted FortiGate `.conf`, map ports, fix items, download `.tar`. Our tool is therefore a free offline equivalent; its report categories (Supported/Partial/Manual/Not supported) are a good UX model. Source: https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html
4. Biggest semantic gap: Sophos rules are zone-based, FortiGate rules are interface-based. Needs an interface->zone mapping step.

## 2. Backups: editable? encrypted?

- Config export from the GUI is a `.tar`; only `.tar` can be imported. It contains `Entities.xml` (editable). Exports with sensitive data also include `hashFile.json` and `propertyfile`. [CONFIRMED] https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/BackupAndFirmware/ImportExport/index.html
- Sensitive values (passwords, secrets, keys) are encrypted with the "secure storage master key"; importing on a different firewall needs that key or sensitive data/dependent config is lost. Configs without sensitive data need no key. [CONFIRMED, same page]
- Separate older "Backup" (full binary backup, optionally password-encrypted) is a different thing and not editable; do not target it. [UNVERIFIED detail, general knowledge]
- Import/export restrictions (same page) [CONFIRMED]: only between compatible devices; target firmware and pattern version must be same or newer; target must have equal or more Ethernet ports; if port names differ you may edit `Entities.xml` before import; partial import only from lower to higher models; URL lists max 128 domains; only manually created users exported; RED needs DHCPServer selected too.
- Editing/re-tarring: users unpack with 7-Zip, edit Entities.xml, repack. [COMMUNITY] https://community.sophos.com/sophos-xg-firewall/f/recommended-reads/123684/sophos-firewall-interface-vlan-migration-via-xml-import-export/519008
- Known repack failures: "not a supported file format" when the tar is made on macOS or with a bare `tar -cvf` layout; theory is the archive needs the same layout as an export (maybe a `./` entry). [COMMUNITY, unconfirmed] https://community.sophos.com/sophos-xg-firewall/f/discussions/138277/tar-import-fails/514532
- Sophos's own generator writes the tar with Perl `Archive::Tar`: single member named exactly `Entities.xml` at the tar root (no directory, no `./`), UTF-8, and imports fine per its README. [CONFIRMED from `migrate.pl` lines ~7129-7131]. Use Python `tarfile` with a single member `Entities.xml`, mode 0644, plain (uncompressed) tar. Recommended; test on a real unit.
- After import, check System > Log viewer > Admin: malformed XML / bad objects are logged there. [CONFIRMED README]
- Import semantics: elements matched by name; existing overwritten, missing created, nothing deleted. [COMMUNITY] https://community.sophos.com/utm-firewall/lifecycle-and-migration/f/discussions-forums/139664/utm-to-sfos-migration-utility/525912

## 3. Entities.xml structure

From Sophos's generator (Header/Footer templates) [CONFIRMED]:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Configuration APIVersion="2105.1" IPS_CAT_VER="0">
  <IPHost transactionid="">...</IPHost>
  ...
</Configuration>
```

- Root `<Configuration APIVersion="..." IPS_CAT_VER="0">`. Sophos's tool pins `APIVersion` to `2105.1` (SFOS ~18.5/19 era) and says imports work on later firmware. Real exports from v20/21 carry newer values (e.g. 2200.1 / 2300.x); [UNVERIFIED] exactly which values map to which SFOS. Recommendation: let the user paste the first line of a real export from the target unit (or default to 2105.1, as Sophos does).
- Each object is a direct child of `<Configuration>`, with an empty `transactionid=""` attribute, element names identical to API object names (IPHost, Services, FirewallRule, ...).
- Emission order matters (Sophos's script sorts by an `@ORDER` list): dependencies first. Use: Zone, Interface/VLAN/Alias, IPHost/FQDNHost/MACHost, FQDNHostGroup, IPHostGroup, Services, ServiceGroup, Schedule, UnicastRoute, DHCPServer, VPN objects, FirewallRule, NATRule (NAT rules reference the FirewallRule via `LinkedFirewallrule`). [Order itself is inferred; exact @ORDER list not extracted.]
- Escape `& < > "` in names/descriptions (their `escape_html`). Name limit 60 chars, no commas; Sophos's tool truncates to 30 for some types (URL groups) - [CONFIRMED from code, `trunc $full_name, 30`].
- Partial import is supported by simply including only some object types; Sophos's own tool emits only the types it can map, so a file with just hosts/services/rules is valid. [CONFIRMED by design of migrate.pl; GUI also supports selective export.]

## 4. Working XML (from Sophos's own templates, element names verified)

Source for all snippets in this section: https://github.com/sophos/Sophos-Migration-Utility-CLI/tree/master/tmpl (templates, values replaced by examples). The same element names appear in the API docs.

### IPHost - IP / Network / Range / List
```xml
<IPHost transactionid="">
  <Name>LAN120</Name><Description>TAS-DATA</Description><IPFamily>IPv4</IPFamily>
  <IPAddress>10.85.20.0</IPAddress><Subnet>255.255.255.0</Subnet>
  <HostType>Network</HostType>
  <HostGroupList><HostGroup>grpName</HostGroup></HostGroupList>   <!-- optional -->
</IPHost>
```
- Single IP: `HostType` = `IP`, `IPAddress` only. Range: `HostType` `IPRange` + `StartIPAddress`/`EndIPAddress`. List: `HostType` `IPList` + `ListOfIPAddresses` (comma separated, max 60 chars). [CONFIRMED API doc: https://docs.sophos.com/nsg/sophos-firewall/21.0/api/system/host%20and%20services/iphost/operations/AddIPHost&EditIPHost.html]
- Name max 60, cannot start with `#`, `(` or `,`; no commas.
- FortiGate `subnet 10.0.0.0 255.255.255.0` -> Network; `/32` -> IP; `iprange` -> IPRange; `fqdn` -> FQDNHost; `geography`/`wildcard-fqdn`/`interface-subnet`/`dynamic` -> no direct equivalent (see section 7).

### FQDNHost
```xml
<FQDNHost transactionid="">
  <Name>site-example</Name><Description></Description><FQDN>example.com</FQDN>
  <FQDNHostGroupList><FQDNHostGroup>g1</FQDNHostGroup></FQDNHostGroupList>  <!-- optional -->
</FQDNHost>
```

### IPHostGroup / FQDNHostGroup
```xml
<IPHostGroup transactionid="">
  <Name>grp</Name><Description></Description><IPFamily>IPv4</IPFamily>
  <HostList><Host>LAN120</Host><Host>LAN130</Host></HostList>
</IPHostGroup>
<FQDNHostGroup transactionid="">
  <Name>fgrp</Name><Description></Description>
  <FQDNHostList><FQDNHost>site-example</FQDNHost></FQDNHostList>
</FQDNHostGroup>
```
- Gotcha: IPHostGroup members must be concrete IPHost entities; nested groups are NOT allowed (Sophos's tool warns "Skipping nested network group member because SFOS host-group members must reference concrete host entities"). So FortiGate nested addrgrp must be flattened. [CONFIRMED migrate.pl line ~655]. Also a host group cannot mix FQDNHost with IPHost - they are separate group types (FQDNHostGroup is separate) [CONFIRMED by schema]; Sophos's FirewallRule source/dest lists can reference either (Network elements) [likely, UNVERIFIED].

### Services (custom TCP/UDP, IP protocol, ICMP)
```xml
<Services transactionid="">
  <Name>tcp-8443</Name><Type>TCPorUDP</Type>
  <ServiceDetails>
    <ServiceDetail><SourcePort>1:65535</SourcePort><DestinationPort>8443</DestinationPort><Protocol>TCP</Protocol></ServiceDetail>
    <ServiceDetail><SourcePort>1:65535</SourcePort><DestinationPort>8443</DestinationPort><Protocol>UDP</Protocol></ServiceDetail>
  </ServiceDetails>
</Services>
<Services transactionid=""><Name>proto-gre</Name><Type>IP</Type>
  <ServiceDetails><ServiceDetail><ProtocolName>GRE</ProtocolName></ServiceDetail></ServiceDetails></Services>
<Services transactionid=""><Name>icmp-echo</Name><Type>ICMP</Type>
  <ServiceDetails><ServiceDetail><ICMPType>Echo Request</ICMPType><ICMPCode>Any Code</ICMPCode></ServiceDetail></ServiceDetails></Services>
```
- `Type` values: `TCPorUDP`, `IP`, `ICMP`, `ICMPv6`. `DestinationPort` required for TCP/UDP, max 11 chars (`80`, `1024:2048` range syntax with colon). [CONFIRMED search result of Sophos API page https://docs.sophos.com/nsg/sophos-firewall/20.0/api/system/host%20and%20services/services/operations/AddService&UpdateService.html]
- Exact format of SourcePort default ("1:65535") and ICMP type/code strings: [UNVERIFIED] - I did not confirm the exact enumerated ICMP type names; take a real export from a target unit and copy the strings.
- A FortiGate custom service with both tcp-portrange and udp-portrange maps to one Services object with multiple ServiceDetail rows. Multiple ranges in one fortigate line (`80 443 8000-8010`) = one ServiceDetail per range (space separated in Forti).
- Built-in FortiGate services (HTTP, HTTPS, DNS, PING, ALL...) -> Sophos built-in names (`HTTP`, `HTTPS`, `DNS`, `ICMP`/`Any`?). Exact built-in Sophos service names must be fetched from a real export [UNVERIFIED]; keep an editable mapping table in the tool.

### ServiceGroup
```xml
<ServiceGroup transactionid=""><Name>web</Name><Description></Description>
  <ServiceList><Service>HTTP</Service><Service>HTTPS</Service></ServiceList></ServiceGroup>
```

### Zone (create custom zones)
API doc sample has `Zone` with `Name`, `Type` (LAN, DMZ; newer docs list LAN/WAN/DMZ/LOCAL/VPN/Discover), `Description`, `ApplianceAccess/AdminServices` (HTTPS, SSH Enable/Disable); MemberPorts read-only. [CONFIRMED via search result summaries, full XML not read] https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/network/zone/operations/AddZone&EditZone&EditZonefromAPI.html . Sophos's UTM tool does not emit Zone objects (it defaults zones to `LAN`). Default zones that exist on every unit: LAN, WAN, DMZ, VPN, Wi-Fi (plus LOCAL/Any as rule values). Safer: map to existing default zones; only create custom zones if user asks.

### Interface (physical), VLAN, Alias
```xml
<Interface transactionid="">
  <Hardware>Port2</Hardware><Name>Port2</Name><InterfaceStatus>Disable</InterfaceStatus>
  <NetworkZone>LAN</NetworkZone>
  <IPv4Configuration>Enable</IPv4Configuration><IPv4Assignment>Static</IPv4Assignment>
  <IPAddress>10.85.20.1</IPAddress><Netmask>255.255.255.0</Netmask>
  <IPv6Configuration>Disable</IPv6Configuration><IPv6Assignment>Static</IPv6Assignment>
  <InterfaceSpeed>Auto Negotiate</InterfaceSpeed><AutoNegotiation>Enable</AutoNegotiation>
  <FEC>Off</FEC><BreakoutMembers>0</BreakoutMembers><BreakoutSource></BreakoutSource>
  <MTU>1500</MTU><MSS><OverrideMSS>Disable</OverrideMSS><MSSValue>1460</MSSValue></MSS>
  <Status>Disabled</Status><MACAddress>Default</MACAddress>
</Interface>
<VLAN transactionid="">
  <Zone>LAN</Zone><Interface>Port2</Interface><Hardware>Port2.120</Hardware><Name>Port2.120</Name>
  <InterfaceStatus>Disable</InterfaceStatus><VLANID>120</VLANID>
  <IPv4Configuration>Enable</IPv4Configuration><IPv4Assignment>Static</IPv4Assignment>
  <IPAddress>10.85.20.1</IPAddress><Netmask>255.255.255.0</Netmask>
  <IPv6Configuration>Disable</IPv6Configuration><IPv6Assignment>Static</IPv6Assignment>
  <Status>Disabled</Status>
</VLAN>
<Alias transactionid=""><Interface>Port2</Interface><Name>Port2:1</Name><IPFamily>IPv4</IPFamily>
  <IPAddress>10.85.30.1</IPAddress><Netmask>255.255.255.0</Netmask></Alias>
```
- Notes: Sophos's tool imports interfaces administratively disabled (`InterfaceStatus` Disable) so the operator reviews first; the `<Status>` element is report-only (portstatus), not the admin toggle. Interface `Name` normally equals `Hardware` (`Port1`, `Port2`...). VLAN `Hardware`/`Name` convention `Port2.120` is my reading of the Sophos tool [partly UNVERIFIED]. IMPORTANT: importing interface IPs over an existing unit's management port can lock the user out. Default our output to excluding physical interfaces from the "safe" import, or keep them disabled as Sophos does.
- Sophos zone assignment is per-interface: `NetworkZone` (physical), `Zone` (VLAN).
- Aliases are the equivalent of FortiGate "secondary-IP" entries.
- Physical port names depend on model (XGS 87 has Port1-Port8, etc.). The Sophos Port Mapping Wizard in Config Studio asks for the target model: our tool needs a table of port counts per XGS model. [Model list UNVERIFIED]

### UnicastRoute (static routes)
```xml
<UnicastRoute transactionid="">
  <IPFamily>IPv4</IPFamily><DestinationIP>10.50.0.0</DestinationIP><Netmask>255.255.0.0</Netmask>
  <Gateway>10.85.20.254</Gateway><Interface></Interface>
  <Distance>1</Distance><AdministrativeDistance>1</AdministrativeDistance>
  <Description></Description><Status>Enable</Status><Blackhole>Disable</Blackhole>
</UnicastRoute>
```
- Gateway route: put value in `<Gateway>` and leave `<Interface></Interface>` empty; interface route: reverse (`<Gateway/>`). [CONFIRMED template]. Default route is 0.0.0.0/0. FortiGate `priority` ~ Sophos `Distance`; FortiGate `distance` ~ `AdministrativeDistance` (my mapping, UNVERIFIED semantics).
- Sophos also has `Gateway` objects (`GatewayHost` template exists) for WAN failover/SD-WAN policy routes; static routes via a gateway IP don't need them.

### DHCPServer
```xml
<DHCPServer transactionid="">
  <Name>dhcp-lan120</Name><Status>Enable</Status><Interface>Port2.120</Interface>
  <IPLease><IP>10.85.20.100-10.85.20.200</IP></IPLease>
  <StaticLease><Lease><HostName>printer</HostName><MACAddress>aa:bb:cc:dd:ee:ff</MACAddress><IPAddress>10.85.20.50</IPAddress></Lease></StaticLease>
  <ConflictDetection>Enable</ConflictDetection><LeaseForRelay>Disable</LeaseForRelay>
  <SubnetMask>255.255.255.0</SubnetMask><DomainName>corp.local</DomainName>
  <DefaultLeaseTime>1440</DefaultLeaseTime><MaxLeaseTime>2880</MaxLeaseTime>
  <UseApplianceDNSSettings>Disable</UseApplianceDNSSettings>
  <PrimaryDNSServer>10.85.20.1</PrimaryDNSServer><SecondaryDNSServer>8.8.8.8</SecondaryDNSServer>
  <Gateway>10.85.20.1</Gateway><UseInterfaceIPasGateway>Enable</UseInterfaceIPasGateway>
</DHCPServer>
```
Range format `start-end` in `<IP>` and lease-time units (minutes) are my inference from the template; [UNVERIFIED] - verify on a real export.

### FirewallRule (Sophos's own template emits NetworkPolicy)
```xml
<FirewallRule transactionid="">
  <Name>Allow LAN120 to WAN</Name><Description>FGT policy 12</Description>
  <Status>Enable</Status><Position>Bottom</Position><PolicyType>Network</PolicyType>
  <NetworkPolicy>
    <Action>Accept</Action><LogTraffic>Enable</LogTraffic>
    <SourceZones><Zone>LAN</Zone></SourceZones>
    <DestinationZones><Zone>WAN</Zone></DestinationZones>
    <SourceNetworks><Network>LAN120</Network></SourceNetworks>
    <DestinationNetworks><Network>Any</Network></DestinationNetworks>
    <Services><Service>HTTPS</Service></Services>
  </NetworkPolicy>
</FirewallRule>
```
- `PolicyType` values: `User`, `Network`, `HTTPBased` (HTTPBased = WAF/reverse proxy, IPv4 only). `UserPolicy` adds identity fields; `NetworkPolicy` does not. [CONFIRMED API doc https://docs.sophos.com/nsg/sophos-firewall/20.0/api/protect/firewall/securitypolicy/operations/Addfirewallrule&Editfirewallrule.html]
- Fields: `Name` (mandatory, max 60, no commas), `Status` Enable/Disable, `IPFamily` IPv4/IPv6, `Position` Top/Bottom/After/Before (`After`/`Before` with `<Name>`; only for Set), `Action` Accept/Reject/Drop (default Drop), `LogTraffic` Enable/Disable (default Disable), `SkipLocalDestined`, `SourceZones/DestinationZones` -> `Zone` (Any, LAN, DMZ, VPN, WAN; destination also LOCAL; custom zone names also allowed), `SourceNetworks/DestinationNetworks` -> `Network`, `Services` -> `Service`, `Schedule`, `Exclusions` (same sub-lists), plus profile fields: `WebFilter`, `ApplicationControl`, `IntrusionPrevention`, `TrafficShapingPolicy` (names of existing policies, default NULL), `ScanVirus`, `ZeroDayProtection`, `ProxyMode`, `DecryptHTTPS`, `ScanFTP`, `ScanSMTP/SMTPS/IMAP/IMAPS/POP3/POP3S`, `BlockQuickQuic`, `SourceSecurityHeartbeat`, `DestSecurityHeartbeat`, `DSCPMarking`.
- Sophos's own UTM tool omits SourceZones/DestinationZones entirely (=Any) [CONFIRMED template: no zone lines]. We should set zones from our interface->zone mapping; that is a clear improvement and the main value for the engineer.
- Any/All: object names `Any` for networks and services (Sophos built-in). [Name `Any` is standard; UNVERIFIED in the template but known from the product]
- The API doc page text was summarized for me; exact inconsistent value sets noted by the source (DataAccounting, RewriteHTML, ProxyMode) - avoid those fields.
- Name collision: rule names must be unique; FortiGate policies have numeric ids and optional names: use `"<name or 'policy'>-<id>"`.
- Multi-interface/multi-zone: Sophos allows a list of zones in `SourceZones`; FortiGate `srcintf` can list several.
- Order: Sophos evaluates top to bottom like FortiGate. Emit in FortiGate order. Sophos's tool uses `<Position>` with `<After><Name>` to order; in Entities.xml order simply follows file order [UNVERIFIED].
- Profiles: do not set profile fields unless the policy object exists on the target (otherwise import of the rule may fail) - only set if user picks mappings. This is a design recommendation.

### NATRule (SFOS 18+ separate NAT rules)
```xml
<NATRule transactionid="">
  <Name>SNAT-LAN120</Name><Description></Description><IPFamily>IPv4</IPFamily>
  <Status>Enable</Status><Position>Bottom</Position>
  <LinkedFirewallrule>Allow LAN120 to WAN</LinkedFirewallrule>
  <OriginalSourceNetworks><Network>LAN120</Network></OriginalSourceNetworks>
  <OriginalDestinationNetworks><Network>Any</Network></OriginalDestinationNetworks>
  <OriginalServices><Service>Any</Service></OriginalServices>
  <OutboundInterfaces><Interface>Port1</Interface></OutboundInterfaces>
  <TranslatedSource>MASQ</TranslatedSource>
  <TranslatedDestination>Original</TranslatedDestination>
  <TranslatedService>Original</TranslatedService>
  <HealthCheck>Disable</HealthCheck><NATMethod>StickyIP</NATMethod>
  <OverrideInterfaceNATPolicy>Disable</OverrideInterfaceNATPolicy>
</NATRule>
```
- Element names [CONFIRMED]: Sophos template above and API doc https://docs.sophos.com/nsg/sophos-firewall/22.0/api/protect/firewall/natrule/operations/AddNATpolicy&EditNATpolicy.html . `TranslatedSource` = `Original` / `MASQ` / IP address / IP range (an IPHost name is also accepted in the UI; the doc lists "IP address, IP range" - verify whether it is a host name or literal IP) [partly UNVERIFIED]. `TranslatedDestination` = `Original` / IP address / IP range / IP list / FQDN. `TranslatedService` = `Original` or a TCP/UDP service name. `NATMethod` default `StickyIP` (also Round-robin, First_alive, Random, OnetoOne). `InboundInterfaces`/`OutboundInterfaces` take Interface names. `LinkedFirewallrule` is optional; the generated rule is ordered with the linked firewall rule.
- For a DNAT (from FortiGate VIP), the matching FirewallRule must allow traffic to the *original* (pre-NAT, public) destination: ensure `DestinationNetworks` in the FirewallRule uses the public IP/WAN address host, service = the external port; NAT rule has `OriginalDestinationNetworks` = public IP host (or `#PortX` interface IP), `TranslatedDestination` = internal host, `TranslatedService` = internal port. [CONFIRMED structure; semantics from Sophos NAT docs/blog https://www.sophos.com/en-us/news/making-the-most-of-xg-firewall-v18-part-5]. In v18+ the FirewallRule evaluates on the DNAT-translated? destination: Sophos docs: loopback/reflexive and "Create linked firewall rule" behaviour: [UNVERIFIED]; always emit a loopback/hairpin NAT only if user ticks it.
- Sophos's own tool emits an extra auto-generated FirewallRule for "nat_auto" (UTM auto NAT) and sets NATRule `Position` Bottom; useful pattern: SNAT masquerade rules per outbound interface.
- Source-NAT in FortiGate lives on the policy (`set nat enable`, optional `ippool enable`/`poolname`) - on Sophos there is a global "default masquerade" (an `Original`/MASQ rule named `Default SNAT IPv4` that comes with the unit) [UNVERIFIED name] plus explicit NAT rules. Emitting one explicit NATRule per FortiGate policy with `nat enable` is simple and exact. Alternative: skip, show as warning.

### VPNIPSecConnection (site-to-site) - from Sophos template (heavily abbreviated)
```xml
<VPNIPSecConnection transactionid=""><Configuration>
  <Name>to-HQ</Name><Description></Description>
  <ConnectionType>SiteToSite</ConnectionType><Policy>DefaultBranchOffice</Policy>
  <ActionOnVPNRestart>RespondOnly</ActionOnVPNRestart>
  <AuthenticationType>PresharedKey</AuthenticationType>
  <SubnetFamily>IPv4</SubnetFamily><EndpointFamily>IPv4</EndpointFamily>
  <LocalWANPort>Port1</LocalWANPort><AliasLocalWANPort></AliasLocalWANPort>
  <RemoteHost>203.0.113.10</RemoteHost><NATedLAN/>
  <LocalIDType>IP Address</LocalIDType><LocalID></LocalID>
  <RemoteNetwork><Network>HQ-LAN</Network></RemoteNetwork>
  <RemoteIDType>IP Address</RemoteIDType><RemoteID></RemoteID>
  <UserAuthenticationMode>Disable</UserAuthenticationMode>
  <AllowedUser><User/></AllowedUser><Protocol>ALL</Protocol>
  <LocalPort/><RemotePort/><DisconnectOnIdleInterval/>
  <Status>Disable</Status><PresharedKey>CHANGE_ME</PresharedKey>
  <Username/><Password/>
  <LocalSubnet>LAN120</LocalSubnet>
</Configuration></VPNIPSecConnection>
```
- Template [CONFIRMED]; allowed enum strings (`ConnectionType`, `Policy`, `AuthenticationType`, `LocalIDType`) are [UNVERIFIED] - I did not read the API page. Sophos IPsec is a "connection + named IPsec policy (VPNIPSecProfile)" model; FortiGate phase1/phase2 proposals have to be mapped onto a Sophos IPsec policy (`VPNProfile` template exists) or onto a default one. Pre-shared keys in FortiGate backups are `ENC ...` strings (not recoverable) - must be re-entered by the user. Recommend: generate connections as DISABLED with placeholder PSK, put the Forti phase1/2 params in the report. Also Sophos Site-to-site uses policy-based/route-based (XFRM tunnel interface) distinction; FortiGate route-based tunnels (interface `type tunnel`) map better to Sophos "Tunnel interface" (XFRM) mode [partly UNVERIFIED].
- Remote access (FortiClient/dialup IPsec, SSL-VPN) does not map 1:1: Sophos has SSL VPN (remote access) and IPsec remote access (`VPNIPSecConnection` with ConnectionType RemoteAccess) with different profiles; treat as manual.

## 5. XML API (alternative delivery, lets us push or print per-object requests)

- HTTP: `POST https://<fw>:4444/webconsole/APIController` with form field `reqxml=<xml>` (port = admin HTTPS port, default 4444). Enable under Administration > Device access (API configuration, allowed IPs) [partly UNVERIFIED which menu name in v20+; "Backup & firmware > API" in older]. Example from rtadocs: `curl -k "https://<FW>:4444/webconsole/APIController" -F "reqxml=<payload.xml"`. [CONFIRMED search] https://rtadocs.srt.sophos.com/troubleshooting/firewalls/sophos/cli/
- Envelope [CONFIRMED]:
```xml
<Request>
  <Login><Username>admin</Username><Password>pass</Password></Login>
  <Set operation="add">
    <IPHost>
      <Name>LAN120</Name><IPFamily>IPv4</IPFamily><HostType>Network</HostType>
      <IPAddress>10.85.20.0</IPAddress><Subnet>255.255.255.0</Subnet>
    </IPHost>
  </Set>
</Request>
```
  (template for another object seen at https://sophosfirewall-python.readthedocs.io/en/stable/examples.html). `Get`, `Set operation="add|update"`, `Remove` are the verbs. Several objects can be in one `<Set>`? [UNVERIFIED]; one object per `<Set>` is the documented norm.
- Gotchas [COMMUNITY]: status 529 "Input request file is Invalid"; passwords with special chars may need XML escaping or `passwordform="encrypt"`; update of list-type elements (e.g. host list) replaces the whole list, so send full list. Rule `Position` controls ordering for add.
- Python reference lib (MIT? [UNVERIFIED]) `sophosfirewall-python` shows `create_rule`, `create_ip_host`, `submit_template`: https://pypi.org/project/sophosfirewall-python/ ; Ansible collection `sophos.sophos_firewall` exists too.
- Our recommendation: do NOT implement live API push in v1 (needs network access to the firewall, credentials, certificate handling). Offer "API XML script" as a secondary output only if cheap; main deliverable stays `Export.tar`.

## 6. Concept mapping FortiGate -> Sophos

| FortiGate | Sophos SFOS | Notes |
|---|---|---|
| `system interface` (port1..) | `Interface` (Port1..) + `NetworkZone` | model-dependent port names; user maps ports |
| interface `role` (lan/wan/dmz) | zone LAN/WAN/DMZ | Config Studio auto-maps by role (CONFIRMED docs) |
| `vlanid` sub-interface | `VLAN` | `Interface` = parent port |
| secondary-IP | `Alias` | |
| `system zone` | `Zone` (custom) | FortiGate zone with several interfaces = one Sophos zone; but Sophos interface belongs to ONE zone |
| `firewall address` subnet/ipmask | `IPHost` Network/IP | /32 -> IP |
| address `iprange` | `IPHost` IPRange | |
| address `fqdn` | `FQDNHost` | wildcard-fqdn: no direct equiv (FQDN host supports wildcards? [UNVERIFIED]) |
| address `geography` | `CountryGroup` | Sophos has country groups (template exists) |
| `addrgrp` | `IPHostGroup` / `FQDNHostGroup` | flatten nested groups; split mixed |
| `service custom` | `Services` | protocol-number/ICMP -> IP/ICMP type |
| `service group` | `ServiceGroup` | |
| `schedule onetime/recurring` | `Schedule` template exists | |
| `firewall policy` | `FirewallRule` (+ `NATRule` if `nat enable`) | srcintf/dstintf -> zones via mapping |
| policy action accept/deny | Accept/Drop (Reject optional) | |
| policy `logtraffic` all/utm/disable | LogTraffic Enable/Disable | |
| policy `users`/`groups` | `UserPolicy` + Identity members | auth servers must exist; manual |
| `firewall vip` | DNAT `NATRule` + FirewallRule to public IP | port forwarding: set `OriginalServices`/`TranslatedService` |
| `firewall ippool` | `NATRule` `TranslatedSource` = IP/range (`IPHost`) | |
| `router static` | `UnicastRoute` | |
| `router policy`/SD-WAN | `SDWANPolicyRoute` + gateways | manual/partial |
| `system dhcp server` | `DHCPServer` | |
| `webfilter profile` | Web filter policy | name only; categories need mapping; not generated |
| `application list` | Application control policy | |
| `ips sensor` | IPS policy | |
| `antivirus profile` | `ScanVirus` on rule | |
| `vpn ipsec phase1/2` | `VPNIPSecConnection` + IPsec policy | PSK not recoverable |
| `vpn ssl settings` | SSL VPN remote access | manual |
| `system admin` | admin users | not migrated (passwords hashed) |
| `system dns` / NTP | `DNS` / `NTPServer` settings | optional |

Security profiles: names of Sophos policies must already exist; Sophos built-ins exist by default (e.g. `Default Policy`/`Allow All` web filter, `Allow All` application control, IPS `lantowan_general`, `dmzpolicy`...) [UNVERIFIED exact names]. Recommendation: leave profile fields out of generated XML and list them in the report.

## 7. No equivalent / manual items

- Firewall policy is zone-based; FortiGate policies with interfaces that map to the same zone (e.g. LAN->LAN between two LAN interfaces) become intrazone rules (Sophos can handle with zone LAN to LAN).
- Per-policy UTM profile inspection modes (flow vs proxy), SSL inspection profiles (cert-inspection/deep) -> Sophos "Decrypt HTTPS" rule flag + SSL/TLS inspection rules (separate object) = manual.
- Central SNAT/DNAT policy tables, `ippool` types (overload, one-to-one, fixed-port-range, port block allocation) only partly map: NATMethod OnetoOne.
- FortiGate `internet-service` objects (ISDB), `dynamic`/fabric addresses, `wildcard` addresses, SDN connectors, `proxy-policy`, `explicit proxy`, `traffic-shaper`/`shaping-policy` (Sophos has traffic shaping policies, different model), `DoS-policy` (Sophos has DoSSettings), VDOMs (single VDOM only; Sophos Config Studio also limits to single VDOM), HA config, FortiLink/FortiSwitch/FortiAP/Wi-Fi controller (Sophos APX is different), SD-WAN rules (partial), certificates and private keys (not in backups in usable form), local users/passwords (hashed; cannot port), LDAP/RADIUS server secrets (`ENC`), IPsec/SSL PSK (`ENC`), admin accounts.
- `ENC` values: FortiGate backups encrypt secrets with a key tied to device unless `private-data-encryption` disabled; never attempt to decode. [COMMUNITY/known]

## 8. Sophos's own Fortinet -> Sophos offering

- "Fortinet to Sophos Firewall Migration Assistant" (partner news): accepts FortiGate 6.x and 7.x backups, single VDOM, target Sophos Firewall v21.0 or later; handles interfaces, address objects, service objects, static routes, firewall rules; partners download from the Partner Portal. [CONFIRMED via search summary, page itself not read in full] https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant
- Docs describe it as Config Studio: upload unencrypted `.conf` -> migration support status (Supported/Partial/Manual/Not supported) -> Port Mapping Wizard (select XGS model, Auto-assign or manual, may delete interfaces without deleting configs) -> Configuration Editor with Migration report (Auto-resolved / Action required) -> "Ready to export" -> Download `.tar` -> import on firewall at Backup & firmware > Import export -> recreate certificates/passwords, test. [CONFIRMED] https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html
- Config Studio is a free web tool, also usable to view/edit/compare Entities.xml: https://docs.sophos.com/nsg/sophos-firewall/config-studio/index.html (and the README of the UTM repo). So a nice QA step for our output: the engineer can upload our generated `Entities.xml` into Config Studio to validate and preview it. [CONFIRMED mentioned in repo README]
- Output type = `Export.tar` with `Entities.xml`. Our output is therefore compatible by construction.
- Sophos -> FortiGate: FortiConverter (paid service) supports Sophos sources (wizards documented at docs.fortinet.com/document/forticonverter/7.0.1/online-help/246976). Forum thread disagrees on direction; verify. [UNVERIFIED] No free open source tool found. For Sophos as a source: parse `Entities.xml` from a GUI export (same object names as above), which is far easier than parsing FortiGate CLI: ElementTree, iterate children of `<Configuration>`, group by tag.
- No public GitHub tool found that converts FortiGate `.conf` to Sophos `Entities.xml` (searched; none). Closest: Sophos UTM tool (Perl, GPL), `sophosfirewall-python` (API client).

## 9. Risks / things to test on a real unit before promising "no bugs"

1. APIVersion string accepted by target firmware (default 2105.1 like Sophos; add a text box for the version from a real export).
2. Exact built-in service/ICMP/zone/object names (`Any`, `HTTP`, `HTTPS`, `DNS`, `ICMP`...) - get from a sample export; keep mapping table editable.
3. Tar layout acceptance (single `Entities.xml`, no dir entries) and ordering in file.
4. Name sanitation: max 60, no commas; Sophos disallows some chars (leading `#`, `(`). Generate a rename report (FortiGate allows names with spaces/slashes).
5. Interface import can lock out management; keep generated interfaces disabled by default (as Sophos does) and warn.
6. Rules referencing objects that fail to import will fail or be skipped silently - tell user to check Log viewer > Admin.
7. SFOS version differences in API elements (v19 vs 21 vs 22 NATRule, Zone Type enum). Pin to the oldest common schema (the Sophos tool targets 2105.1 and says it works on later).

## 10. Source list

- Import/Export help (restrictions, format): https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/BackupAndFirmware/ImportExport/index.html
- Sophos migration (FortiGate/Config Studio): https://docs.sophos.com/support/migration/en-us/firewall/OtherFirewalls/index.html
- Fortinet -> Sophos migration assistant announcement: https://www.sophos.com/en-us/partner-news/introducing-the-fortinet-to-sophos-firewall-migration-assistant
- Sophos UTM migration utility (templates, GPL-2.0): https://github.com/sophos/Sophos-Migration-Utility-CLI (tmpl/*.tmpl, migrate.pl)
- API docs: IPHost https://docs.sophos.com/nsg/sophos-firewall/21.0/api/system/host%20and%20services/iphost/operations/AddIPHost&EditIPHost.html ; IPHostGroup https://docs.sophos.com/nsg/sophos-firewall/21.0/api/system/host%20and%20services/iphostgroup/operations/AddIpHostGroup&EditIpHostGroup.html ; Services https://docs.sophos.com/nsg/sophos-firewall/20.0/api/system/host%20and%20services/services/operations/AddService&UpdateService.html ; FirewallRule https://docs.sophos.com/nsg/sophos-firewall/20.0/api/protect/firewall/securitypolicy/operations/Addfirewallrule&Editfirewallrule.html ; NATRule https://docs.sophos.com/nsg/sophos-firewall/22.0/api/protect/firewall/natrule/operations/AddNATpolicy&EditNATpolicy.html ; Zone https://docs.sophos.com/nsg/sophos-firewall/21.0/api/configure/network/zone/operations/AddZone&EditZone&EditZonefromAPI.html ; VLAN https://docs.sophos.com/nsg/sophos-firewall/22.0/api/configure/network/vlan/operations/addvlan%26editvlan.html
- API usage (curl, reqxml): https://rtadocs.srt.sophos.com/troubleshooting/firewalls/sophos/cli/
- Python client: https://pypi.org/project/sophosfirewall-python/ , https://sophosfirewall-python.readthedocs.io/en/stable/examples.html
- Community, tar editing/failures: https://community.sophos.com/sophos-xg-firewall/f/recommended-reads/123684/sophos-firewall-interface-vlan-migration-via-xml-import-export/519008 , https://community.sophos.com/sophos-xg-firewall/f/discussions/138277/tar-import-fails/514532 , https://community.sophos.com/utm-firewall/lifecycle-and-migration/f/discussions-forums/139664/utm-to-sfos-migration-utility/525912
- FortiConverter Sophos wizard: https://docs.fortinet.com/document/forticonverter/7.0.1/online-help/246976

Honest limits of this research: several Sophos API doc pages were returned to me summarized (not raw), so enum value strings (ICMP names, IPsec ConnectionType/Policy, interface naming for VLAN) and the exact @ORDER of Entities.xml are not fully verified. The Sophos repo templates (verbatim read) are the strongest evidence. Before release, export a small config from a real/lab Sophos unit (or XGS virtual appliance trial) and diff our output against it.
