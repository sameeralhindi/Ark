<p align="center"><img src="logo-readme.png" width="96" alt=""></p>

# Wallaby

**Firewall migration tool.** (formerly Rewire) Moves a FortiGate backup to a new model (for example FortiGate 100E on FortiOS 7.0 to FortiGate 121G on 7.4) without FortiConverter.

Runs on one Windows PC as `Wallaby.exe` (its own window and a tray icon). Backups hold passwords and keys, so Wallaby listens on `127.0.0.1` only, keeps files in memory, and never saves or sends them anywhere.

## What it does

1. **Summary of the old box.** Interfaces, zones, SD-WAN, static and policy routes, DHCP, firewall policies (in match order), IPsec and SSL VPN, addresses, services, groups, VIPs, IP pools, security profiles, users, admins and certificates. Every table can be searched, sorted, copied and exported to Excel. Right-click shows where an object is used.
2. **Port mapping.** Each old physical port gets a new port (same names are filled in, unused ports can be left out). Every reference moves with it in one pass, so swaps are safe: policies, zones, SD-WAN members, static and policy routes, DHCP servers, VIPs, IP pools, IPsec, SSL VPN, HA heartbeat, VLAN parents, aggregates, hardware switches, NTP, DNS, syslog, dashboards and about 150 more fields. Only fields that hold interface names are touched (field list in `refs.py`), so an address object called `lan` or `set role lan` never changes.
3. **Review.** Must-fix, check and note items: policies or routes that would lose their only port, ports placed in the new box's built-in switch, lock-out risks (admin access, trusted hosts), secrets, firmware changes, plus a list of every changed line.
4. **Export.**
   - **File A**: the full config for the new model. The header keeps the old FortiOS version, so the new box converts the syntax while it loads it, as it does on a firmware upgrade.
   - **File B**: the same config already rewritten for the new box's FortiOS version.
   - **CLI scripts**: section by section, in paste order, without `uuid` lines and without anything the new box already has. A "Prepare" section runs first and frees ports from the factory switch.
   - **Migration report** (HTML, printable) and the Excel summary.

Hardware-only sections (`system npu`, `physical-switch`, `storage`, `log disk setting`) always come from the new box's own backup, and the new port's speed, media type and SNMP index win over the old port's.

FortiOS changes handled between versions include the `timezone` index becoming a name (7.4.2), `ssh-*-algo` moving to `system ssh-config` (7.4.4), `dlp-sensor` becoming `dlp-profile` (7.2), `log-invalid-packet` becoming `extended-log`, HA `upgrade-mode`, and SSL VPN tunnel mode removal (7.6.3). Any other `set` line that Fortinet's own schema says the new firmware dropped is removed and reported (`schema/fortios_schema.json`, generated from Fortinet's Ansible collection by `tools/make_schema.py`).

## Sanitize (share a config safely)

The shield button makes a copy of a FortiGate, Cisco ASA or Sophos config that is safe to send: passwords, hashes, pre-shared keys, certificates, keys and SNMP communities removed; IP addresses scrambled consistently (subnets stay subnets, private stays private, so the copy still converts the same way); hostname, user names, e-mails, serials, comments and any customer words you type replaced. Nothing is stored; the copy is only downloaded.

## Use

1. On the old FortiGate: System > Configuration > Backup (unencrypted). Drop the file on the left.
2. Back up the new FortiGate once (factory default or your baseline) and drop that file on the right.
3. Map the ports, read the review, export.
4. Restore file A (or paste the CLI sections). Then run `diagnose debug config-error-log read` **before any other reboot**: it lists every line the box rejected.

## Build and test

```
python test_wallaby.py
build.bat
```

`build.bat` installs PyInstaller, Pillow, pystray and openpyxl, runs the tests and writes `dist\Wallaby.exe`. Bump `VERSION` in `app.py` first. Development server: `python app.py` and open http://localhost:8920.

Real customer backups go in `samples\` (ignored by git); the tests use them when they are present.

## Limits

- A converted config is not supported by Fortinet. Test it on the new box before it goes into service.
- Encrypted secrets are copied unchanged. They load on another FortiGate when private-data-encryption is off; test an admin login before moving cables.
- Multi-VDOM backups are converted, but check each VDOM afterwards; the CLI script output covers single-VDOM backups.
- Time zone names other than Riyadh (index 38) are best matches; Wallaby asks you to check them.
- Fortinet to Sophos is planned next.

Created by Sameer Alhindi. Not affiliated with Fortinet; FortiGate and FortiOS are trademarks of Fortinet, Inc.
