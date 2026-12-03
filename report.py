"""Exports: Excel summary of a backup, the CLI script file, and a printable migration report (HTML)."""
import datetime, html as H, io, re


def _j(v):
    if isinstance(v, list):
        v = " ".join(str(x) for x in v)
    elif isinstance(v, dict):
        v = "; ".join(f"{k}: {x}" for k, x in v.items())
    elif isinstance(v, bool):
        v = "yes" if v else ""
    elif isinstance(v, (int, float)):
        return v
    v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", "" if v is None else str(v))   # Excel refuses control characters
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v                         # never let Excel run text as a formula


SHEETS = [
    ("Interfaces", "interfaces", [("name", "Name"), ("type", "Type"), ("alias", "Alias"), ("ip", "IP / mode"), ("role", "Role"),
                                  ("access", "Admin access"), ("vlanid", "VLAN"), ("parent", "Parent"), ("members", "Members"),
                                  ("in", "Member of"), ("status", "Status"), ("refs", "Used by")]),
    ("Zones", "zones", [("name", "Zone"), ("members", "Interfaces"), ("intrazone", "Intrazone")]),
    ("Static routes", "routes", [("id", "ID"), ("dst", "Destination"), ("gateway", "Gateway"), ("device", "Interface"),
                                 ("distance", "Distance"), ("status", "Status"), ("comment", "Comment")]),
    ("Policies", "policies", [("seq", "#"), ("id", "ID"), ("name", "Name"), ("status", "Status"), ("srcintf", "From"), ("dstintf", "To"),
                              ("srcaddr", "Source"), ("dstaddr", "Destination"), ("service", "Service"), ("action", "Action"),
                              ("nat", "NAT"), ("pool", "IP pool"), ("users", "Users / groups"), ("profiles", "Security profiles"),
                              ("log", "Log"), ("schedule", "Schedule"), ("comments", "Comments")]),
    ("IPsec VPN", "ipsec", [("name", "Tunnel"), ("interface", "Interface"), ("remote", "Remote gateway"), ("type", "Type"),
                            ("ike", "IKE"), ("proposal", "Proposal"), ("dhgrp", "DH"), ("auth", "Auth"), ("comments", "Comments")]),
    ("Addresses", "addresses", [("name", "Name"), ("type", "Type"), ("value", "Value"), ("interface", "Interface"),
                                ("comment", "Comment"), ("used", "Used by")]),
    ("Address groups", "addrgrps", [("name", "Group"), ("members", "Members"), ("used", "Used by")]),
    ("Services", "services", [("name", "Name"), ("category", "Category"), ("value", "Ports"), ("used", "Used by")]),
    ("Service groups", "svcgrps", [("name", "Group"), ("members", "Members"), ("used", "Used by")]),
    ("VIPs", "vips", [("name", "Name"), ("extip", "External IP"), ("mapped", "Mapped to"), ("extintf", "Interface"),
                      ("proto", "Protocol"), ("extport", "Ext port"), ("mappedport", "Mapped port"), ("comment", "Comment")]),
    ("IP pools", "ippools", [("name", "Name"), ("type", "Type"), ("start", "Start"), ("end", "End"), ("comment", "Comment")]),
    ("Security profiles", "profiles", [("kind", "Kind"), ("name", "Name"), ("detail", "Detail"), ("used", "Policies")]),
    ("Users", "users", [("name", "User"), ("type", "Type"), ("status", "Status"), ("twofactor", "2FA"), ("server", "Server")]),
    ("User groups", "groups", [("name", "Group"), ("type", "Type"), ("members", "Members")]),
    ("Admins", "admins", [("name", "Admin"), ("profile", "Profile"), ("trusted", "Trusted hosts"), ("twofactor", "2FA")]),
]


def workbook(s):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
    except ImportError:
        return None
    wb = Workbook()
    ws = wb.active
    ws.title = "Device"
    rows = [("Model", s["model"]), ("FortiOS", f'{s["version"]} build {s["build"]}'), ("Hostname", s["hostname"]),
            ("Exported", datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))] + [(k.replace("_", " ").capitalize(), v) for k, v in s["counts"].items()]
    for r in rows:
        ws.append(list(r))
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 22, 40
    head = PatternFill("solid", fgColor="1F4E78")
    for title, key, cols in SHEETS:
        data = s.get(key) or []
        ws = wb.create_sheet(title[:31])
        ws.append([c for _, c in cols])
        for cell in ws[1]:
            cell.font, cell.fill = Font(bold=True, color="FFFFFF"), head
        for d in data:
            ws.append([_j(d.get(k)) for k, _ in cols])
        for i, (k, c) in enumerate(cols, 1):
            w = max([len(c)] + [len(str(_j(d.get(k)))) for d in data[:300]]) + 2
            ws.column_dimensions[ws.cell(1, i).column_letter].width = min(max(w, 6), 60)
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"
        if data:
            ws.auto_filter.ref = ws.dimensions
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def cli_text(r, ids, host):
    secs = [c for c in r["cli"] if not ids or c["id"] in ids]
    head = [f"# CLI script: {host}  {r['src']['model']} {r['src']['version']}  ->  {r['tgt']['model']} {r['tgt']['version']}",
            f"# Made by Wallaby on {datetime.datetime.now():%Y-%m-%d %H:%M}. Paste in order, one section at a time, and read the output.",
            "# Before pasting: back up the new box. After: diagnose debug config-error-log read", ""]
    body = []
    for c in secs:
        body += [f"# ---- {c['title']} ({c['note']})", c["text"]]
    return "\n".join(head + body)


CSS = """body{font:13px/1.5 "Segoe UI",system-ui,sans-serif;color:#1a2433;margin:28px auto;max-width:1000px;padding:0 20px}
h1{font-size:24px;color:#1f4e78;margin:0}h2{font-size:14px;color:#1f4e78;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #c9d3e0;padding-bottom:4px;margin:26px 0 10px}
.kind{font-size:11px;font-weight:700;letter-spacing:.12em;color:#2f5597;text-transform:uppercase}
table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:8px}th{background:#1f4e78;color:#fff;text-align:left;padding:5px 8px;font-weight:600}
td{border:1px solid #e3e8ef;padding:4px 8px;vertical-align:top}tr:nth-child(even) td{background:#f2f7fa}
.l-error{color:#b91c1c;font-weight:700}.l-warn{color:#b45309;font-weight:700}.l-info{color:#677489}
.meta td{border:0;padding:1px 12px 1px 0}.mono{font-family:Consolas,monospace}
ol li{margin:4px 0}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"""


def html(r, s, host):
    e = H.escape
    lv = {"error": "Must fix", "warn": "Check", "info": "Note"}
    out = [f"<!doctype html><html><head><meta charset=utf-8><title>{e(host)} migration report</title><style>{CSS}</style></head><body>",
           "<div class=kind>FortiGate migration report</div>",
           f"<h1>{e(host)}: {e(r['src']['model'])} &rarr; {e(r['tgt']['model'])}</h1>",
           "<table class=meta>",
           f"<tr><td>Old box</td><td><b>{e(r['src']['model'])}</b> FortiOS {e(r['src']['version'])} build {e(r['src']['build'])}</td></tr>",
           f"<tr><td>New box</td><td><b>{e(r['tgt']['model'])}</b> FortiOS {e(r['tgt']['version'])} build {e(r['tgt']['build'])}</td></tr>",
           f"<tr><td>Made</td><td>{datetime.datetime.now():%Y-%m-%d %H:%M} by Wallaby</td></tr></table>",
           "<h2>Port mapping</h2><table><tr><th>Old port</th><th>New port</th></tr>"]
    for a, b in sorted(r["map"].items()):
        out.append(f"<tr><td class=mono>{e(a)}</td><td class=mono>{e(b) or '<i>left out</i>'}</td></tr>")
    out.append("</table><p>Ports with the same name on both models are kept as they are and not listed.</p>")
    out.append("<h2>Findings</h2><table><tr><th>Level</th><th>Area</th><th>Finding</th><th>What to do</th></tr>")
    for i in r["issues"]:
        out.append(f"<tr><td class=l-{i['level']}>{lv[i['level']]}</td><td>{e(i['area'])}</td><td>{e(i['msg'])}</td><td>{e(i.get('fix', ''))}</td></tr>")
    out.append("</table><h2>Changes made</h2><table><tr><th>Where</th><th>Field</th><th>Was</th><th>Now</th></tr>")
    for c in r["changes"]:
        out.append(f"<tr><td>{e(c['where'])}</td><td>{e(c['field'])}</td><td class=mono>{e(c['old'])}</td><td class=mono>{e(c['new'])}</td></tr>")
    out.append("</table><h2>Loading checklist</h2><ol>" + "".join(f"<li>{x}</li>" for x in CHECKLIST) + "</ol>")
    out.append(f"<h2>What the old box has</h2><table><tr>{''.join(f'<th>{e(k)}</th>' for k in s['counts'])}</tr>"
               f"<tr>{''.join(f'<td>{v}</td>' for v in s['counts'].values())}</tr></table></body></html>")
    return "".join(out)


CHECKLIST = [
    "Back up the new FortiGate as it is now (System &gt; Configuration &gt; Backup). That file is your way back.",
    "Connect to the new box by console cable or the <b>mgmt</b> port, not through a port the new config will change.",
    "Load file A (System &gt; Configuration &gt; Restore). If the box refuses it, try file B. The box reboots.",
    "Log in and run <span class=mono>diagnose debug config-error-log read</span> <b>before any other reboot</b>: it lists every line the box rejected, and the list is lost on reboot.",
    "Check every 'Must fix' and 'Check' finding above, then test admin login, internet access, VPN and each published server (VIP).",
    "Only then move the cables from the old box, one link at a time.",
]
