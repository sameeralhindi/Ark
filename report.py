"""Exports: Excel summary of a backup, the CLI script file, and a printable migration report (HTML)."""
import csv, datetime, html as H, io, json, re
import model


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
    for title, key, cols in SHEETS:
        data = s.get(key) or []
        _sheet(wb.create_sheet(title[:31]), [c for _, c in cols], [[d.get(k) for k, _ in cols] for d in data])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _sheet(ws, head, rows):
    """Header row (white on blue), rows made safe for Excel, sized columns, frozen header, filter."""
    from openpyxl.styles import Alignment, Font, PatternFill
    ws.append(list(head))
    for cell in ws[1]:
        cell.font, cell.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F4E78")
    for r in rows:
        ws.append([_j(x) for x in r])
    for i, c in enumerate(head, 1):
        w = max([len(c)] + [len(str(_j(r[i - 1]))) for r in rows[:300]]) + 2
        ws.column_dimensions[ws.cell(1, i).column_letter].width = min(max(w, 6), 60)
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = ws.dimensions


FINDINGS = ("shadowed", "redundant", "disabled", "expired", "overlap", "mergeable", "empty", "never_hit")


def analysis_workbook(an, m):
    """F9 rule analysis: Summary (count per finding) and Detail (one row per finding, groups expanded to members)."""
    try:
        from openpyxl import Workbook
    except ImportError:
        return None
    wb = Workbook()
    cnt = an.get("counts") or {}
    _sheet(wb.active, ("Finding", "Count"), [(k, cnt.get(k, 0)) for k in FINDINGS] +
           [("rules in the source", cnt.get("rules_total", 0)), ("rules analysed", cnt.get("rules_analyzed", 0)),
            ("limited", "yes" if cnt.get("limited") else "no"), ("note", CAVEAT)])
    wb.active.title = "Summary"
    rules = {str(r["id"]): r for r in m.get("rules") or []}
    ag, sg = {g["name"]: g for g in m.get("addr_groups") or []}, {g["name"]: g for g in m.get("svc_groups") or []}
    flat = lambda names, groups: " ".join(dict.fromkeys(y for x in names or [] for y in model.flatten(x, groups)))
    hits = any(r.get("hits") is not None for r in rules.values())       # pasted hit counts (ASA)
    rows = []
    for f in an.get("rules") or []:
        r = rules.get(f["rule"]) or {}
        rows.append((f["rule"], f["rule_name"], f["type"], f["base"], f["why"], r.get("action", ""),
                     "yes" if r.get("enabled", True) else "no", " ".join(r.get("src_if") or []), " ".join(r.get("dst_if") or []),
                     flat(r.get("src"), ag), flat(r.get("dst"), ag), flat(r.get("services"), sg)) + ((r.get("hits"),) if hits else ()))
    _sheet(wb.create_sheet("Detail"), ("Rule", "Name", "Finding", "Base rule", "Why", "Action", "Enabled", "From", "To",
                                       "Source", "Destination", "Services") + (("Hits",) if hits else ()), rows)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def cli_text(r, ids, host):
    secs = [c for c in r["cli"] if not ids or c["id"] in ids]
    head = [f"# CLI script: {host}  {r['src']['model']} {r['src']['version']}  ->  {r['tgt']['model']} {r['tgt']['version']}",
            f"# Made by Ark on {datetime.datetime.now():%Y-%m-%d %H:%M}. Paste in order, one section at a time, and read the output.",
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
           f"<tr><td>Made</td><td>{datetime.datetime.now():%Y-%m-%d %H:%M} by Ark</td></tr></table>",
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


# ==== cross-vendor and feature reports (F1, F3, F5, F7-F11, F13, F15) ===============================================

NOT_CONVERTED, WITH_CHANGES = ("manual", "unsupported", "ignored"), ("changed", "partial", "disabled")
LEDGER_COLS = ("kind", "name", "status", "reason", "action", "target", "line")
CAVEAT = ("Findings come from the configuration alone. A rule can look redundant but match logging or accounting "
          "intent. Check hit counts before deleting.")
HOWTO = {"fortigate": "Run <span class=mono>diagnose debug config-error-log read</span> right after loading, before any reboot.",
         "sophos": "Check Log Viewer &gt; Admin for import errors right after the import.",
         "asa": "Check <span class=mono>show running-config</span> and test flows with <span class=mono>packet-tracer</span>.",
         "paloalto": "Paste in configure mode after <span class=mono>set cli scripting-mode on</span>, then "
                     "<span class=mono>validate full</span> and <span class=mono>commit</span>.",
         "huawei": "Paste in <span class=mono>system-view</span>, check <span class=mono>display current-configuration</span>, "
                   "then <span class=mono>save</span>: nothing survives a reboot before that.",
         "sonicwall": "Remove the <span class=mono>#</span> review lines, paste in <span class=mono>configure</span> mode and "
                      "<span class=mono>commit</span> each part; check each VPN policy and its key (RANDOM ones arrive disabled)."}


def csv_text(head, rows):
    """CSV with every cell made safe for Excel (no formulas)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(head)
    for r in rows:
        w.writerow([_j(x) for x in r])
    return buf.getvalue()


def ledger_csv(rows, status=None):
    want = set(status.split(",")) if status else None
    return csv_text(LEDGER_COLS, [[r.get(k) for k in LEDGER_COLS] for r in rows if want is None or r["status"] in want])


def names_csv(renames):
    return csv_text(("old", "new", "kind"), [(a, b, k) for k, d in sorted((renames or {}).items()) for a, b in d.items()])


def unparsed_txt(rows):
    rows = rows or []
    ok = [r["line"] for r in rows if isinstance(r.get("line"), int)]
    head = f"# last line parsed successfully: {min(ok) - 1}\n" if ok else "# no unparsed lines reported by the reader\n"
    return head + "".join(f"{r.get('line', '?')}: {r.get('text', '')}   # {r.get('why', '')}\n" for r in rows)


def ifmap_txt(ifmap):
    out = ["# Ark interface map: source -> target [zone=Z] [nameif=N] [level=L]"]
    for k, v in (ifmap or {}).items():
        v = v if isinstance(v, dict) else {"port": v}
        extra = " ".join(f"{a}={v[a]}" for a in ("zone", "nameif", "level") if v.get(a) not in (None, "", 0))
        out.append(f"{k} -> {v.get('port') or ''}" + (f" {extra}" if extra else ""))
    return "\n".join(out) + "\n"


def vpn_rows(m, keys=None, enc=None, plain=None):
    """F13: one row per IPsec tunnel with its key status; never the key. enc/plain: tunnel names whose key the file holds
    encrypted / in clear text (FortiGate backups); keys: {tunnel: True if the output holds the key the engineer typed}."""
    out, keys = [], keys or {}
    for v in m.get("vpns") or []:
        n = v["name"]
        st = ("entered" if keys.get(n) else "entered, not in the output: re-enter on the box" if n in keys else "certificate" if not v.get("psk", True) else
              v.get("psk_status") or ("present in file" if n in (plain or ()) else
                                      "encrypted, cannot be carried" if n in (enc or ()) else "missing"))
        out.append({"tunnel": n, "peer": v.get("peer") or "", "ike": v.get("ike") or "", "status": st})
    return out


def vpn_csv(rows):
    return csv_text(("Tunnel", "Peer", "IKE", "Key"), [(r["tunnel"], r["peer"], r["ike"], "") for r in rows])


def checklist(tgt, c):
    """Load-and-test list, only items that apply."""
    e = H.escape
    items = ["Back up the new box as it is now and note its firmware."]
    certs = (c.get("counts_extra") or {}).get("Certificates")
    if certs and c["meta"]["src_vendor"] != tgt:
        items.append(f"Re-import certificates: the old file has {certs}.")
    sec = [r for r in c.get("vpns") or [] if r["status"] not in ("present in file", "entered")] + (c.get("secrets") or [])
    if sec:
        items.append(f"Re-enter {len(sec)} secrets (table 'Secrets to re-enter').")
    if (tgt == "sophos" or (c.get("options") or {}).get("iface_disabled")) and c.get("ifmap"):   # writers that honour it
        items.append("Interfaces were imported switched off: enable them one by one: " +
                     e(", ".join(sorted({v.get("port", "") for v in c["ifmap"].values() if v.get("port")}))) + ".")
    dis = [r["name"] for r in c.get("ledger") or [] if r["kind"] == "rule" and r["status"] == "disabled"]
    if dis:
        items.append(f"Rules written disabled ({len(dis)}): {e(', '.join(dis[:40]))}{' ...' if len(dis) > 40 else ''}.")
    items.append(HOWTO.get(tgt, HOWTO["fortigate"]))
    items.append("After cutover: clear ARP on neighbours, ping each gateway, one flow per VPN tunnel and per NAT/VIP, "
                 "check logs reach the collector, confirm admin access from the management network.")
    return items


def _tbl(head, rows, mono=()):
    e = H.escape
    if not rows:
        return "<p><i>None.</i></p>"
    h = "".join(f"<th>{e(x)}</th>" for x in head)
    b = "".join("<tr>" + "".join(f"<td{' class=mono' if i in mono else ''}>{e('' if v is None else str(v))}</td>"
                                 for i, v in enumerate(r)) + "</tr>" for r in rows)
    return f"<table><tr>{h}</tr>{b}</table>"


def _hit(hits, rid):
    """A rule's pasted hit count; an ACL bound to several interfaces ('@' in the id) counts once for all of them."""
    v = hits.get(rid, "")
    return f"{v} (ACL total)" if v and "@" in str(rid) else v


def _ledger_tbl(rows, hits=None):
    """hits: {rule id: count} from pasted hit counts; adds a Hits column to rule rows when present."""
    h = (lambda r: (_hit(hits, r["name"]) if r["kind"] == "rule" else "",)) if hits else (lambda r: ())
    return _tbl(("Kind", "Name", "Status", "Reason", "What to do", "Line") + (("Hits",) if hits else ()),
                [(r["kind"], r["name"], r["status"], r["reason"], r["action"], r.get("line") or "") + h(r) for r in rows], (1,))


def sections(c):
    """Report sections shared by the pre/post reports and appended to the FortiGate to FortiGate report."""
    e, out, led, hits = H.escape, [], c.get("ledger") or [], c.get("hits") or {}
    if c.get("support"):
        out.append("<h2>What Ark can carry</h2>" + _tbl(("Feature", "Status", "What exactly", "In this file"),
                   [(r["feature"], r["status"], r["detail"], "" if r["count"] is None else r["count"]) for r in c["support"]]))
    if c.get("options"):
        out.append("<h2>Selected options</h2>" + _tbl(("Option", "Value"), [(k, _j(v)) for k, v in c["options"].items()], (0,)))
    if c.get("ifmap"):
        out.append("<h2>Interface mapping</h2>" + _tbl(("Source", "Target", "Zone"),
                   [(k, v.get("port") or "left out", v.get("zone") or "") for k, v in c["ifmap"].items()], (0, 1)))
        zc = {}
        for k, v in c["ifmap"].items():                  # zones made by Auto-create zones (UI flag)
            if v.get("auto_zone") and v.get("zone") and v.get("port"):
                zc.setdefault(v["zone"], []).append(f"{v['port']} ({k})")
        if zc:
            out.append(f"<h2>Zones created ({len(zc)})</h2>" + _tbl(("Zone", "Members"), [(z, ", ".join(m)) for z, m in zc.items()], (0,)))
    rn = [(k, a, b) for k, d in (c.get("renames") or {}).items() for a, b in d.items()]
    if rn or c["kind"] == "post":
        out.append(f"<h2>Renamed objects ({len(rn)})</h2>" + _tbl(("Kind", "Old", "New"), rn, (1, 2)))
    if c.get("merged"):
        out.append("<h2>Merged duplicates</h2>" + _tbl(("Kind", "Kept", "Removed", "References rewritten"),
                   [(x["kind"], x["keep"], ", ".join(x["removed"]), x["refs"]) for x in c["merged"]], (1, 2)))
    if c["kind"] == "post":
        out.append("<h2>Not carried over</h2>" + _ledger_tbl([r for r in led if r["status"] == "skipped"], hits))
        out.append("<h2>Rules written disabled</h2>" + _ledger_tbl([r for r in led if r["kind"] == "rule" and r["status"] == "disabled"], hits))
        if c.get("decisions"):
            out.append("<h2>Rule actions chosen</h2>" + _tbl(("Rule", "Action"), sorted(c["decisions"].items()), (0,)))
        rv = c.get("review") or {"items": [], "forced": False}
        done, todo = [i for i in rv["items"] if i["choice"]], [i for i in rv["items"] if not i["choice"]]
        if done:
            out.append("<h2>Decisions</h2>" + _tbl(("Kind", "Name", "Issue", "Decision", "Note"), [
                (i["kind"], i["name"], i["msg"], "fixed outside Ark" if i["choice"] == "fixed" else "accepted", i["note"])
                for i in done], (1,)))
        if todo:
            out.append(f"<h2>Unresolved at export ({len(todo)})</h2>" + ("<p><b>Exported with these open.</b></p>" if rv["forced"] else "")
                       + _tbl(("Level", "Kind", "Name", "Issue"), [(i["level"], i["kind"], i["name"], i["msg"]) for i in todo], (2,)))
        out.append("<h2>Not converted</h2>" + _ledger_tbl([r for r in led if r["status"] in NOT_CONVERTED], hits))
        out.append("<h2>Converted with changes</h2>" + _ledger_tbl([r for r in led if r["status"] in ("changed", "partial")], hits))
    an = c.get("analysis")
    if an:
        cnt = an["counts"]
        out.append("<h2>Rule analysis</h2><p>" + e(", ".join(f"{k}: {cnt.get(k, 0)}" for k in
                   FINDINGS + ("duplicates", "unreferenced")))
                   + (" (limited to the first rules)" if cnt.get("limited") else "") + f"</p><p><i>{e(CAVEAT)}</i></p>"
                   + _tbl(("Finding", "Rule", "Name", "Base rule", "Why") + (("Hits",) if hits else ()),
                          [(f["type"], f["rule"], f["rule_name"], f["base"], f["why"]) + ((_hit(hits, f["rule"]),) if hits else ())
                           for f in an["rules"]], (1, 3)))
    if c.get("errors"):                                  # pasted on the Export page (Device errors)
        er = c["errors"]
        out.append(f"<h2>Errors from the device ({sum(x['level'] != 'unmatched' for x in er)} matched, "
                   f"{sum(x['level'] == 'unmatched' for x in er)} unmatched)</h2>" + _tbl(
                   ("Level", "File:line", "Command", "Object", "Reason", "Fix"),
                   [(x["level"], f"{x['file']}:{x['line']}" if x.get("line") else "", x["command"] or x["raw"],
                     " ".join(y for y in (x["kind"], x["name"]) if y), x["reason"],
                     " ".join(y for y in (x["fix"], x["mark"] and f"Ark mark: {x['mark']}") if y)) for x in er], (1, 2, 3)))
    q = c.get("equivalence")
    if q:                                                # Review > Equivalence (simulate.equivalence on the re-read output)
        out.append(f"<h2>Equivalence check ({q['checked']} flows checked, {len(q['differences'])} differences{cause_text(q)})</h2>"
                   f"<p><i>{e(q.get('label') or 'sampled, not exhaustive')}</i>: flows built from the rules' own addresses "
                   "and ports, decided first-match on the source rules and on Ark's output read back.</p>"
                   + _tbl(("Flow", "Interfaces", "Before (rule)", "Before", "After (rule)", "After", "Cause"),
                          [(flow_text(x["flow"]), f"{x['flow'].get('src_if') or 'any'} -> {x['flow'].get('dst_if') or 'any'}",
                            x["before"]["rule"], x["before"]["action"], x["after"]["rule"], x["after"]["action"],
                            (x.get("cause") or {}).get("text", "")) for x in q["differences"]], (0, 1, 2, 4))
                   + ("<p>Limits of this check:</p><ul>" + "".join(f"<li>{e(t)}</li>" for t in q.get("skipped") or []) + "</ul>"
                      if q.get("skipped") else ""))
    cap = [x for x in c.get("capacity") or [] if x.get("level") in ("error", "warn", "info")]
    if cap:
        out.append("<h2>Capacity of the new box</h2>" + _tbl(("Item", "In the source", "Limit", "Level", "Where the limit comes from"),
                   [(x["item"], x["count"], x["limit"] or "", x["level"], x.get("note") or "") for x in cap]))
    if c.get("unparsed"):
        out.append("<h2>Unparsed lines</h2>" + _tbl(("Line", "Text", "Why"),
                   [(r.get("line"), r.get("text"), r.get("why")) for r in c["unparsed"]], (1,)))
    probs = [n for n in c.get("notes") or [] if n.get("level") in ("error", "warn")]
    if probs:
        lv = {"error": "Must fix", "warn": "Check"}
        out.append("<h2>Errors and warnings</h2><table><tr><th>Level</th><th>Area</th><th>Finding</th></tr>" + "".join(
            f"<tr><td class=l-{n['level']}>{lv[n['level']]}</td><td>{e(n.get('area', ''))}</td><td>{e(n.get('msg', ''))}</td></tr>"
            for n in probs) + "</table>")
    if c.get("vpns") or c.get("secrets"):
        out.append("<h2>Secrets to re-enter</h2><p>Names and status only; Ark never prints a key.</p>"
                   + _tbl(("Tunnel", "Peer", "IKE", "Key status"), [(r["tunnel"], r["peer"], r["ike"], r["status"]) for r in c.get("vpns") or []], (0, 1))
                   + (_tbl(("Where", "Field"), [(s["where"], s["field"]) for s in c["secrets"]], (0,)) if c.get("secrets") else ""))
    if c.get("diff"):
        out.append("<h2>Changes since the first run</h2>" + _tbl(("Kind", "Item", "Status", "Fields"),
                   [(d["kind"], d["key"], d["status"], "; ".join(f"{f['field']}: {f['was']} -> {f['now']}" for f in d["fields"]))
                    for d in c["diff"]], (1,)))
    return "".join(out)


CAUSES = (("", "unexplained"), ("shared", "shared zone"), ("ledger", "in the ledger"))


def cause_text(q):
    """': 1 unexplained, 2 shared zone, 3 in the ledger' for an equivalence result with causes (migrate.causes), else ''."""
    n = q.get("causes")
    return ": " + ", ".join(f"{n.get(k, 0)} {t}" for k, t in CAUSES) if n and q.get("differences") else ""


def flow_text(f):
    """One simulated flow as 'src -> dst proto/port'."""
    port = f.get("port")
    return f"{f.get('src')} -> {f.get('dst')} {f.get('proto')}" + (f"/{port}" if port not in (None, "") else "")


def mig_html(c):
    """Pre- or post-migration report (c: context built by app.py)."""
    e, mt = H.escape, c["meta"]
    kind = "Pre-migration report" if c["kind"] == "pre" else "Migration report"
    host = mt.get("hostname") or "firewall"
    out = [f"<!doctype html><html><head><meta charset=utf-8><title>{e(host)} {e(kind.lower())}</title><style>{CSS}"
           ".bar{background:#2f5597;height:8px;display:inline-block;vertical-align:middle}</style></head><body>",
           f"<div class=kind>{e(kind)}</div><h1>{e(host)}: {e(mt.get('src_label', ''))} &rarr; {e(mt.get('tgt_label', ''))}</h1>",
           "<table class=meta>",
           f"<tr><td>Old box</td><td><b>{e(mt.get('model') or '')}</b> {e(mt.get('version') or '')} &nbsp; {e(mt.get('file') or '')}</td></tr>",
           f"<tr><td>New box</td><td><b>{e(mt.get('tgt_label') or '')}</b> {e(mt.get('tgt_file') or '')}</td></tr>",
           f"<tr><td>Made</td><td>{datetime.datetime.now():%Y-%m-%d %H:%M} by Ark {e(mt.get('ark', ''))}</td></tr></table>"]
    before, led = c.get("counts") or {}, c.get("ledger") or []
    if c["kind"] == "post":
        kinds = {"interfaces": "interface", "zones": "zone", "addresses": "address", "addr_groups": "addr_group",
                 "services": "service", "svc_groups": "svc_group", "rules": "rule", "nat": "nat", "routes": "route", "vpns": "vpn"}
        rows = []
        for k, n in before.items():
            after = sum(1 for r in led if r["kind"] == kinds.get(k) and r["status"] in ("converted",) + WITH_CHANGES)
            w = int(100 * after / n) if n else 0
            rows.append(f"<tr><td>{e(k)}</td><td>{n}</td><td>{after}</td><td><span class=bar style='width:{w}px'></span></td></tr>")
        out.append("<h2>Before / after</h2><table><tr><th>Category</th><th>Before</th><th>After</th><th></th></tr>"
                   + "".join(rows) + "</table>")
        st = {}
        for r in led:
            st[r["status"]] = st.get(r["status"], 0) + 1
        out.append("<p>" + e(" · ".join(f"{k} {v}" for k, v in sorted(st.items()))) + "</p>")
    else:
        out.append("<h2>Source</h2>" + _tbl(list(before), [list(before.values())]))
    out.append(sections(c))
    out.append("<h2>Checklist</h2><ol>" + "".join(f"<li>{x}</li>" for x in checklist(mt.get("tgt_vendor", ""), c)) + "</ol>")
    out.append("</body></html>")
    return "".join(out)


def report_json(c):
    """report.json: meta, stats, ledger, notes (+ warnings as {feature, message, context}), decisions. No secrets."""
    notes = c.get("notes") or []
    return json.dumps({"meta": dict(c["meta"], options=c.get("options") or {}),
                       "stats": {"source": c.get("counts") or {}, "target": c.get("stats") or {},
                                 "analysis": (c.get("analysis") or {}).get("counts", {})},
                       "ledger": c.get("ledger") or [], "notes": notes,
                       "warnings": [{"feature": n.get("area", ""), "message": n.get("msg", ""), "context": n.get("level", "")}
                                    for n in notes if n.get("level") in ("error", "warn")],
                       "decisions": [{"rule": k, "action": v} for k, v in (c.get("decisions") or {}).items()],
                       "hits": c.get("hits") or {},
                       "review": c.get("review") or {"items": [], "forced": False},
                       "vpns": c.get("vpns") or [], "errors": c.get("errors") or [],
                       "equivalence": c.get("equivalence"), "capacity": c.get("capacity") or []}, indent=1)
