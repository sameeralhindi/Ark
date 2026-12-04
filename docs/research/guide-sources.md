# Sources for docs/guide.md (export / load steps)

Confirmed by fetch (Dec 2026):
- Sophos import/export (menu Backup and firmware > Import export, .tar only, Entities.xml, firmware/pattern/port restrictions): https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/BackupAndFirmware/ImportExport/index.html
- PAN-OS paste load (set cli config-output-format set, ~20-line buffer, set cli scripting-mode on, dependency order, commit): https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-cli-quick-start/use-the-cli/load-configurations
- SonicWall CLI import (`import cli ftp://... merge best-effort` in config mode, yes to commit, errors in command output): https://www.sonicwall.com/support/knowledge-base/how-do-i-import-a-cli-text-file-into-a-sonicwall-firewall-6-5-0-0-above/kA1VN0000000Hs60AE
- FortiOS CLI `execute backup config tftp <file> <server> [password]`, GUI backup gives .conf: https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/702257 (search snippets; page body not read) and https://community.fortinet.com/fortigate-3/technical-tip-backup-configuration-files-via-tftp-99896
- Huawei Web UI System > Configuration File Management > Export (Current Configuration), vrpcfg.zip: FortiConverter Huawei page https://docs.fortinet.com/document/forticonverter-service/23.1.0/online-help/585580 and https://support.huawei.com/enterprise/en/doc/EDOC1100109033 (search results only)
- Cisco ASA `copy running-config tftp:` / copy to running-config merges: https://www.cisco.com/en/US/docs/security/asa/asa91/configuration/general/admin_swconfig.html (community pages for exact syntax)
- Earlier notes: docs/research/06, 10 (Sophos), paloalto.md, sonicwall.md, huawei.md.

Not confirmed from an official page (check on the device):
- FortiGate GUI path in 7.x (admin menu > Configuration > Backup; older System > Configuration > Backup) and Restore path.
- `diagnose debug config-error-log read` is already in Ark's HOWTO (index.html) and docs/research/18 item 66.
- Huawei `save` prompt and `Error:` output format (VRP convention, not fetched); `display current-configuration` is in huawei.md.
- Sophos log location wording ("Log viewer, Admin") from docs/research/06 (README of Sophos migration utility).
- Palo Alto Device > Setup > Operations > Export named configuration snapshot (standard PAN-OS menu, not re-fetched).
- ASA `write memory`, `packet-tracer` (standard IOS-style, in asa.py output notes).
- SonicWall UI path Device > Settings > Firmware & Settings (from sonicwall.md).
