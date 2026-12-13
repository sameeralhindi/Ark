"""Ark - FortiGate config converter (stdlib only).
Run: python app.py [port]   then open http://localhost:8920 (only this PC can reach it).
Built into Ark.exe by build.bat (launcher.py adds the app window and the tray icon).
Config files hold passwords and keys: they are kept in memory only, never written to disk, never sent anywhere.
"""
import base64, copy, csv, io, json, os, re, secrets, sys, threading, zipfile
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, quote, unquote
import analyze, batch, cliadd, convert, errors, limits, names, project, report, sanitize, migrate, model, snippet, support

APP = "Ark"
VERSION = "2026.12.13.01"     # bump on every release (date + number); a newer exe replaces an older running copy
FROZEN = getattr(sys, "frozen", False)
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
ASSETS = getattr(sys, "_MEIPASS", HERE)
QUIT_KEY_FILE = os.path.join(HERE, ".ark-key")    # only a copy started from this folder may stop this one
MAX_UPLOAD = 60 * 1024 * 1024
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
STATE = {"src": None, "src_name": "", "tgt": None, "tgt_name": "", "result": None, "lock": threading.Lock(),
         "src_vendor": "", "src_raw": b"", "src_model": None, "tgt_vendor": "", "tgt_model": None, "mig": None, "mig_req": None,
         "merge_hist": [], "cmp": {}, "delta": None, "conv_opts": {}, "vpn_key_names": {}, "review": None,
         "hits": {},        # hits: rule key (hit_key) -> count from the last pasted hit counts (ASA, FortiGate, PAN-OS source)
         "src_vdom": "", "errors": None, "batch": None,   # errors: (run, [Err]) from the Export page; batch: last zip
         "tgt_raw": b"", "equiv": None, "tgt_model_name": ""}   # equiv: (run, simulate result); tgt_model_name: capacity


_KEY = secrets.token_hex(16)


def quit_key():
    """Shared secret in the exe's folder, so a newer copy started there can ask this one to quit."""
    try:
        with open(QUIT_KEY_FILE) as f:
            return f.read().strip()
    except OSError:
        try:
            with open(QUIT_KEY_FILE, "w") as f:
                f.write(_KEY)
        except OSError:
            pass                                    # read-only folder: updates just will not take over this copy
        return _KEY


def decode(data):
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def raw_in(vendor, data):
    """The upload as the vendor's read() takes it: bytes for a Sophos .tar / Huawei .zip, else decoded text."""
    return data if vendor in migrate.BYTES_IN else decode(data)


NOT_RECOGNISED = ("Not recognised as a firewall configuration: FortiGate backup, Sophos Firewall export, Cisco ASA "
                  "running-config, PAN-OS XML or set output, Huawei USG display current-configuration, SonicWall .exp or CLI.")


def safe_name(s):
    """ASCII-only fallback name for the Content-Disposition header (the full name goes in filename*)."""
    return re.sub(r"[^A-Za-z0-9.\-]+", "_", s or "").strip("_") or "fortigate"


class H(BaseHTTPRequestHandler):
    server_version = APP

    def log_message(self, *a):
        pass

    def send(self, obj, code=200, ctype="application/json", extra=()):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def file(self, text, name, ctype="text/plain; charset=utf-8"):
        data = text if isinstance(text, bytes) else text.encode("utf-8")
        disp = f"attachment; filename=\"{safe_name(name)}\"; filename*=UTF-8''{quote(name)}"
        self.send(data, ctype=ctype, extra=(("Content-Disposition", disp),))

    def xlsx(self, data, name):
        if data is None:
            return self.send({"error": "Excel export needs the openpyxl package"}, 500)
        return self.file(data, name, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    def local(self):
        """Only this PC, and only pages served by this app (stops other web pages and DNS tricks)."""
        if self.client_address[0] not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return False
        host = (self.headers.get("Host") or "").split(":")[0].strip("[]").lower()
        return host in ("localhost", "127.0.0.1", "::1")

    def do_GET(self):
        if not self.local():
            return self.send({"error": "refused"}, 403)
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path in ("/", "/index.html"):
            with open(os.path.join(ASSETS, "index.html"), "rb") as f:
                return self.send(f.read(), ctype="text/html; charset=utf-8")
        if u.path in ("/logo.svg",):
            with open(os.path.join(ASSETS, "logo.svg"), "rb") as f:
                return self.send(f.read(), ctype="image/svg+xml")
        if u.path in ("/guide", "/guide.html"):           # bundled technician guide (print from the browser)
            with open(os.path.join(ASSETS, "guide.html"), "rb") as f:
                return self.send(f.read(), ctype="text/html; charset=utf-8")
        if u.path == "/api/version":
            return self.send({"app": APP, "version": VERSION})
        if u.path == "/api/state":
            return self.send({"src": STATE["src_name"] if STATE["src"] else "", "tgt": STATE["tgt_name"] if STATE["tgt"] else "",
                              "converted": bool(STATE["result"])})
        if u.path == "/api/session":                 # the page was refreshed: hand back what is loaded
            with STATE["lock"]:
                return self.send(session_payload())
        if u.path == "/api/routes":                  # ASA source: routes that decide rule destination interfaces
            with STATE["lock"]:
                try:
                    return self.send(routes_payload(asa_model()))
                except ValueError as e:
                    return self.send({"error": str(e)}, 400)
        if u.path == "/api/support":
            with STATE["lock"]:
                src, tgt = q.get("src", ""), q.get("tgt", "")
                loaded = src == STATE["src_vendor"] and (STATE["src"] is not None or STATE["src_model"] is not None)
                try:
                    return self.send({"rows": support.rows(src, tgt, support_counts() if loaded else None)})
                except ValueError as e:
                    return self.send({"error": str(e)}, 400)
        if u.path.startswith("/api/download/"):
            with STATE["lock"]:
                try:
                    return self.download(u.path.rsplit("/", 1)[1], q)
                except ValueError as e:
                    return self.send({"error": str(e)}, 400)
        self.send({"error": "not found"}, 404)

    def download(self, what, q):
        r, src = STATE["result"], STATE["src"]
        if what.isdigit() and (q.get("mig") == "1" or q.get("delta") == "1"):   # a file made by a migration / a delta
            files = ((STATE["mig"] or {}).get("files") if q.get("mig") == "1" else STATE["delta"]) or []
            i = int(what)
            if i >= len(files):
                return self.send({"error": "convert first"}, 400)
            f = files[i]
            ctype = "application/x-tar" if f["name"].endswith(".tar") else ("application/xml" if f["name"].endswith(".xml") else "text/plain; charset=utf-8")
            return self.file(f["content"], f["name"], ctype)
        host = "fortigate"
        if src is not None:
            g = src.table("system global")
            host = (g.get1("hostname") if g else "") or src.head.get("model", "fortigate")
        if what == "source":                                   # the old firewall's file, with the edits made in Ark
            if not STATE["src_raw"]:
                return self.send({"error": "Load the old firewall's file first."}, 400)
            base, dot, ext = STATE["src_name"].rpartition(".")
            nm = f"{base} (edited).{ext}" if dot else f"{STATE['src_name'] or 'config'} (edited).conf"
            return self.file(STATE["src_raw"], nm, "application/octet-stream")
        if what == "batch.zip":
            if not STATE["batch"]:
                return self.send({"error": "Run a batch first."}, 400)
            return self.file(STATE["batch"], "Ark batch.zip", "application/zip")
        if what in ("report.json", "ledger.csv", "all.zip", "vpn-keys.csv") or (what == "report.html" and q.get("kind")):
            return self.feature_download(what, q)
        if what == "summary.xlsx" and src is not None:
            return self.xlsx(report.workbook(convert.summary(src)), f"{host} summary.xlsx")
        if what == "analysis.xlsx":                     # F9: any source vendor
            m = source_model()
            return self.xlsx(report.analysis_workbook(analysis(), m),
                             f"{host if src is not None else m.get('hostname') or 'firewall'} rule analysis.xlsx")
        if r is None:
            return self.send({"error": "convert first"}, 400)
        tm, tv = r["tgt"]["model"], r["tgt"]["version"]
        if what == "conf-a":
            return self.file(r["conf"] if r["mode"] == "source" else r["conf_alt"], f"{host} for {tm} (A - FortiGate upgrades it).conf")
        if what == "conf-b":
            return self.file(r["conf"] if r["mode"] == "target" else r["conf_alt"], f"{host} for {tm} (B - written for {tv}).conf")
        if what == "cli":
            ids = set(filter(None, (q.get("ids") or "").split(",")))
            text = report.cli_text(r, ids, host)
            return self.file(text, f"{host} CLI for {tm} {tv}.txt")
        if what == "report.html":
            return self.file(report.html(r, convert.summary(src), host), f"{host} migration report.html", "text/html; charset=utf-8")
        self.send({"error": "not found"}, 404)

    def feature_download(self, what, q):
        post = q.get("kind", "post" if (STATE["mig"] or STATE["result"]) else "pre") == "post"
        c = report_ctx("post" if post else "pre")
        host = c["meta"]["hostname"] or "firewall"
        if what == "report.html":
            return self.file(report_html(c), f"{host} {'migration' if post else 'pre-migration'} report.html", "text/html; charset=utf-8")
        if what == "report.json":
            return self.file(report.report_json(c), f"{host} report.json", "application/json")
        if what == "ledger.csv":
            return self.file(report.ledger_csv(c["ledger"], q.get("status")), f"{host} ledger.csv", "text/csv; charset=utf-8")
        if what == "vpn-keys.csv":
            return self.file(report.vpn_csv(c["vpns"]), f"{host} vpn-keys.csv", "text/csv; charset=utf-8")
        return self.file(zip_all(c), f"{host} Ark export.zip", "application/zip")

    def do_POST(self):
        if not self.local() or self.headers.get("Sec-Fetch-Site") == "cross-site" or self.headers.get("X-Ark") != "1":
            return self.send({"error": "refused"}, 403)
        u = urlparse(self.path)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_UPLOAD:
            return self.send({"error": "That file is too big (60 MB limit)."}, 413)
        data = self.rfile.read(n)
        if u.path == "/api/quit":
            try:
                key = json.loads(data or b"{}").get("key", "")
            except ValueError:
                key = ""
            if not secrets.compare_digest(str(key), quit_key()):
                return self.send({"error": "refused"}, 403)
            self.send({"ok": True})
            threading.Timer(0.3, lambda: os._exit(0)).start()
            return
        try:
            with STATE["lock"]:
                return self.post(u, data)
        except ValueError as e:
            return self.send({"error": str(e)}, 400)
        except Exception as e:                       # never show a stack trace; say what failed
            return self.send({"error": f"Something went wrong while reading the file ({type(e).__name__}: {e})."}, 500)

    def post(self, u, data):
        name = unquote(self.headers.get("X-Name", ""))[:200]
        if u.path == "/api/source":
            STATE["src_edits"] = 0
            return self.send(load_src(data, name))
        if u.path in ("/api/snippet", "/api/snippet/save", "/api/source/admin-pw", "/api/source/append"):
            try:
                body = json.loads(data or b"{}")
            except ValueError:
                raise ValueError("Bad request.") from None
            return self.send(edit_src(u.path, body))
        if u.path == "/api/vdom":                     # FortiGate multi-VDOM: the model path reads this VDOM (FGT -> FGT engine: all)
            body = json.loads(data or b"{}")
            v = str(body.get("vdom") or "") if isinstance(body, dict) else ""
            if STATE["src_vendor"] != "fortigate":
                raise ValueError("VDOMs are for a FortiGate source.")
            if v not in migrate.module("fortigate").vdoms(STATE["src_raw"]):
                raise ValueError(f"VDOM {v or '(none)'} is not in this file.")
            STATE.update(src_vdom=v, src_model=None, mig=None, mig_req=None, merge_hist=[], delta=None, review=None,
                         hits={}, hit_aces={})
            m = source_model()
            return self.send({"vendor": "fortigate", **scopes(), **({"msummary": msummary(m)} if STATE["src"] is None else {})})
        if u.path == "/api/target":
            vendor = migrate.detect(data)
            if not vendor:
                raise ValueError(NOT_RECOGNISED)
            STATE.update(tgt_name=name, result=None, mig=None, mig_req=None, tgt_vendor=vendor, tgt_model=None, tgt=None, review=None,
                         tgt_raw=data, equiv=None, tgt_model_name="")
            if vendor == "fortigate" and decode(data).lstrip("﻿").startswith("#config-version="):
                c = convert.load(decode(data), name)
                STATE.update(tgt=c)
                out = {"vendor": vendor, "target": target_payload(c)}
                if STATE["src"] is not None and STATE["merge_hist"]:   # FGT -> FGT engine copies the file: merges cannot apply
                    out["merges_undone"] = len(STATE["merge_hist"])
                    STATE.update(merge_hist=[], src_model=None)       # the model is read again, unmerged, when needed
                if STATE["src"] is not None:
                    out["ports"] = ports_payload()
                return self.send(out)
            STATE["tgt_model"] = migrate.read(vendor, raw_in(vendor, data), name)
            return self.send({"vendor": vendor, "target": generic_target()})
        if u.path == "/api/target-vendor":            # new box chosen by vendor only, no backup of it loaded
            v = str(json.loads(data or b"{}").get("vendor", ""))
            if v in migrate.LATER:
                raise ValueError(f"{migrate.VENDORS[v][1]} support comes in a later version of Ark.")
            if v not in migrate.VENDORS:
                raise ValueError("Unknown vendor.")
            STATE.update(tgt_vendor=v, tgt=None, tgt_model=None, tgt_name="", result=None, mig=None, mig_req=None, review=None,
                         tgt_raw=b"", equiv=None, tgt_model_name="")
            return self.send({"vendor": v, "target": generic_target()})
        if u.path == "/api/mapinfo":                  # cross-vendor: what the port-mapping page needs
            m = source_model()
            tg = generic_target() if STATE["tgt"] is None else dict(target_payload(STATE["tgt"]), vendor="fortigate")
            keys, secs = migrate.live(STATE["src_vendor"], STATE["tgt_vendor"], engine=False)   # /api/migrate: model path
            return self.send({"rows": migrate.interface_rows(m), "default": migrate.default_ifmap(m, STATE["tgt_vendor"], [p["name"] for p in tg["ports"]],
                                                                                              bool(tg.get("generic"))),
                              "target": tg, "zones": migrate.ZONES.get(STATE["tgt_vendor"], []), "live": {"options": sorted(keys), "sections": secs}})
        if u.path == "/api/migrate":
            if not STATE["tgt_vendor"]:
                raise ValueError("Choose the new firewall first.")
            body = json.loads(data or b"{}")
            if not isinstance(body, dict) or not isinstance(body.get("ifmap") or {}, dict):
                raise ValueError("ifmap must map interface names to {port, zone}.")
            ifmap = {str(k): {"port": str(v.get("port") or "")[:60], "zone": str(v.get("zone") or "")[:60],
                              "nameif": str(v.get("nameif") or "")[:48], "level": map_level(k, v.get("level")),
                              **({"auto_zone": True} if v.get("auto_zone") is True else {})}   # zone made by Auto-create zones
                     for k, v in (body.get("ifmap") or {}).items() if isinstance(v, dict)}
            for k, v in ifmap.items():                   # a line break in a port name would add a command to a script
                for f in ("port", "nameif"):
                    if re.search(r"[\s\x00-\x1f\x7f]", v[f]):
                        raise ValueError(f"Interface map {k}: {f} must not hold spaces or control characters.")
            opts = {k: body.get(k) for k in ("hostname", "implicit_permit", "any_mode") if k in body}
            raw = body.get("opts") if body.get("opts") is not None else {}
            migrate.check(raw)
            src = source_model()
            fb = raw.get("fallback_iface") or ""
            tg = generic_target() if STATE["tgt"] is None else target_payload(STATE["tgt"])
            if fb and fb not in {p["name"] for p in tg["ports"]} | {v["port"] for v in ifmap.values()}:
                raise ValueError(f"Fallback port {fb} is not a port of the new firewall.")
            keys, warn = vpn_keys(body.get("vpn_keys"))
            dec = body.get("decisions") if body.get("decisions") is not None else {}
            if not isinstance(dec, dict) or any(v not in ("as_is", "disabled", "skip") for v in dec.values()):
                raise ValueError("decisions must map rule ids to as_is, disabled or skip.")
            dec = {str(k)[:300]: v for k, v in dec.items()}                  # ASA rule ids hold the ACL name
            if STATE["src_vendor"] == "asa":             # reader options: read the file again when they changed
                if raw.get("extra_routes") is not None:
                    migrate.check_routes(raw["extra_routes"], {i["name"] for i in src["interfaces"]})
                src = reread(migrate.read_opts({**src["read_opts"], **{k: raw[k] for k in migrate.READ_OPTS if raw.get(k) is not None}}))
                raw = dict(raw, extra_routes=src["read_opts"]["extra_routes"])
            r = migrate.run(src, STATE["tgt_vendor"], ifmap, {**raw, **opts}, keys, dec)
            r["capacity"], cap = capacity(body.get("model"), src)
            r["notes"] = warn + cap + r["notes"]
            STATE.update(mig=r, mig_req={"ifmap": ifmap, **opts, "opts": r["options"], "decisions": dec}, review=None,
                         vpn_key_names=r["vpn_keys"])         # names only: keys are never kept after the run
            return self.send(mig_payload(r))
        if u.path == "/api/capacity":                 # target model -> limits.check on the source model (Map page, support panel)
            body = json.loads(data or b"{}")
            if not STATE["tgt_vendor"]:
                raise ValueError("Choose the new firewall first.")
            rows, _ = capacity(body.get("model") if isinstance(body, dict) else None, capacity_model())
            return self.send({"vendor": STATE["tgt_vendor"], "model": STATE["tgt_model_name"], "rows": rows})
        if u.path == "/api/equivalence":              # sampled traffic check: source rules vs the re-read output
            run, files = run_files()
            ifmap = (STATE["mig_req"] or {}).get("ifmap") if run is STATE["mig"] else {a: {"port": b} for a, b in run["map"].items()}
            if run is not STATE["mig"]:
                files = files[1:2]                          # FortiGate to FortiGate: file B, written for the new firmware
            m = source_model()
            res = migrate.equivalence(m, STATE["tgt_vendor"], files, ifmap, vdom=m.get("vdom") or "",
                                      ledger=run.get("ledger"))
            STATE["equiv"] = (run, res)
            return self.send(dict(res, target=STATE["tgt_vendor"]))
        if u.path in ("/api/rename", "/api/rename/undo"):   # bulk rename of the source objects; undo shares the merge history
            if STATE["src"] is not None and STATE["tgt"] is not None:
                raise ValueError("Renaming applies to conversions through the neutral model; FortiGate to FortiGate keeps "
                                 "the old names.")
            m, hist = source_model(), STATE["merge_hist"]
            if u.path == "/api/rename":
                body = json.loads(data or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("Send {kind, mode, a, b, only?, preview?}.")
                req = {"kind": str(body.get("kind") or ""), "mode": str(body.get("mode") or ""), "a": str(body.get("a") or "")[:200],
                       "b": str(body.get("b") or "")[:200], "vendor": STATE["tgt_vendor"] or None}
                only = body.get("only")
                if only is not None:
                    if not isinstance(only, list):
                        raise ValueError("only must be a list of names.")
                    req["only"] = [str(x) for x in only]
                if body.get("preview") is True:               # the same rename on a copy: nothing changes
                    mp = names.bulk_rename(copy.deepcopy(m), **req)
                    return self.send({"map": mp, "applied": False})
                n = len(hist)
                mp = names.bulk_rename(m, history=hist, **req)
                if len(hist) > n:
                    hist[-1]["req"] = req                     # replayed after a re-read (ASA options) or a project open
            else:
                h = hist[-1] if hist else None
                if not h or not h.get("renamed"):
                    raise ValueError("The last change was not a rename: undo merges on the Duplicates tab.")
                analyze.undo(m, hist)
                mp = {b: a for a, b in h["renamed"]["map"].items()}
            STATE.update(mig=None, equiv=None)              # an earlier output no longer matches the source
            return self.send({"map": mp, "applied": True, "history": analyze.merged(hist), "renames": renames_done(hist),
                              "last_op": last_op(hist), "msummary": msummary(m) if STATE["src"] is None else None})
        if u.path == "/api/project/save":             # the whole migration in one DPAPI-encrypted file (never VPN keys)
            body = json.loads(data or b"{}")
            if not isinstance(body, dict) or not STATE["src_raw"]:
                raise ValueError("Load the old firewall's file first.")
            pw = body.get("password") or None
            if pw is not None and (not isinstance(pw, str) or len(pw) > 200):
                raise ValueError("password: up to 200 characters.")
            ui = body.get("ui") if isinstance(body.get("ui"), dict) else {}      # UI_KEYS only: never the typed VPN keys
            blob = project.save(project_state(ui), pw)
            host = re.sub(r"[^A-Za-z0-9._-]+", "_", source_model().get("hostname") or "firewall")[:60]
            return self.file(blob, f"{host}.arkproj", "application/octet-stream")
        if u.path == "/api/project/open":
            body = json.loads(data or b"{}")
            if not isinstance(body, dict) or not isinstance(body.get("data"), str):
                raise ValueError("Send {data: the .arkproj file as base64, password?}.")
            try:
                raw = base64.b64decode(body["data"], validate=True)
            except ValueError:
                raise ValueError("This is not an Ark project file (.arkproj).") from None
            st = project.load(raw, body.get("password") or None)
            if not isinstance(st, dict) or st.get("ark") != PROJECT_V or not isinstance(st.get("src"), dict):
                raise ValueError("This is not an Ark project file (.arkproj), or it was made by a newer Ark.")
            return self.send({"ui": project_restore(st), "session": session_payload()})
        if u.path == "/api/review":                   # F4 gate answers for the report; memory only, cleared by the next run
            if STATE["mig"] is None and STATE["result"] is None:
                raise ValueError("Convert first.")
            body = json.loads(data or b"{}")
            items = body.get("items")
            if (not isinstance(items, list) or len(items) > 50000 or not all(isinstance(i, dict) for i in items)
                    or any(i.get("choice") not in ("fixed", "accept") for i in items if i.get("choice"))):
                raise ValueError("items must be a list of {key, level, kind, name, msg, choice: fixed|accept|'', note}.")
            STATE["review"] = {"forced": body.get("forced") is True, "items": [
                {k: str(i.get(k) or "")[:200 if k == "note" else 1000] for k in ("key", "level", "kind", "name", "msg", "choice", "note")}
                for i in items]}
            return self.send({"ok": True})
        if u.path == "/api/hitcounts":               # raw pasted counters of the source vendor; counts go on the source rules
            v = STATE["src_vendor"]
            if v not in HITS:
                raise ValueError("Hit counts are for a Cisco ASA, FortiGate or Palo Alto source.")
            m, aces = source_model(), {}
            mod = migrate.module(v)
            got = mod.parse_hitcounts(decode(data), aces) if v == "asa" else \
                mod.parse_hitcounts(decode(data), m.get("vdom") or "root") if v == "fortigate" else mod.parse_hitcounts(decode(data))
            if not got:
                raise ValueError(f"No hit counts found: paste {HITS[v][0]}.")
            if not {hit_key(v, r) for r in m["rules"]} & set(got):   # another device: keep the counts loaded before
                raise ValueError(f"None of the pasted counts belongs to a rule of this file ({HITS[v][1]}); "
                                 "the earlier hit counts were kept.")
            STATE["hits"], STATE["hit_aces"] = got, aces
            return self.send(apply_hits(m))
        if u.path == "/api/errors":                   # what the new box printed on load -> output line, object, fix
            body = json.loads(data or b"{}")
            if not isinstance(body, dict) or not isinstance(body.get("text"), str) or not body["text"].strip():
                raise ValueError("text: paste what the new firewall printed when the output was loaded.")
            if len(body["text"]) > 2_000_000:              # parse runs under the lock: keep one paste bounded
                raise ValueError("The pasted text is over 2 MB: paste the part with the errors.")
            v = str(body.get("vendor") or STATE["tgt_vendor"])
            if v not in errors.VENDORS:
                raise ValueError("vendor must be one of " + ", ".join(errors.VENDORS) + ".")
            run, files = run_files()
            rows = errors.parse(v, body["text"], files, run.get("ledger") or [])
            link_ledger(rows, run.get("ledger") or [])
            STATE["errors"] = (run, rows)                # for the post report while this run stands
            return self.send({"vendor": v, "errors": rows, "matched": sum(1 for x in rows if x["line"]),
                              "unmatched": sum(1 for x in rows if x["level"] == "unmatched")})
        if u.path == "/api/batch":                    # many sources -> one target vendor, one zip (batch.py)
            body = json.loads(data or b"{}")
            fs = body.get("files") if isinstance(body, dict) else None
            if not isinstance(fs, list) or not fs or len(fs) > 200 or not all(isinstance(f, dict) and isinstance(f.get("data"), str) for f in fs):
                raise ValueError("files must be a list of 1 to 200 {name, data (base64)}.")
            if body.get("ifmap") is not None and not isinstance(body["ifmap"], str):
                raise ValueError("ifmap must be the text of an ark-ifmap.txt.")
            files = [(str(f.get("name") or "file")[:200], base64.b64decode(f["data"], validate=True)) for f in fs]
            z = batch.run(files, str(body.get("target") or ""), body.get("ifmap") or None, body.get("opts") or {})
            STATE["batch"] = z
            zf = zipfile.ZipFile(io.BytesIO(z))
            rows = list(csv.DictReader(io.StringIO(zf.read("summary.csv").decode("utf-8"))))
            unused = zf.read(batch.UNUSED).decode("utf-8").splitlines()[1:] if batch.UNUSED in zf.namelist() else []
            return self.send({"summary": rows, "size": len(z), "url": "/api/download/batch.zip", "unused_map": unused})
        if u.path == "/api/merge-suggestions":        # rules that could be one (info only; nothing is merged)
            items, info = analyze.merge_suggestions(source_model(), budget=10)
            return self.send({"items": items, **info})
        if u.path == "/api/rule-diff":                # before / after per rule of the last cross-vendor run
            if STATE["mig"] is None:
                raise ValueError("Before / after needs a conversion through the neutral model: convert first "
                                 "(FortiGate to FortiGate copies the old rules as they are).")
            body = json.loads(data or b"{}")
            ids = body.get("ids") if isinstance(body, dict) else None
            if ids is not None and not isinstance(ids, list):
                raise ValueError("ids must be a list of rule ids.")
            rows = analyze.rule_diff(source_model(), STATE["mig"], (STATE["mig_req"] or {}).get("ifmap"), STATE["tgt_vendor"])
            want = None if ids is None else {str(i) for i in ids}
            return self.send({"rules": [x for x in rows if want is None or str(x["id"]) in want]})
        if u.path == "/api/routes":
            m = asa_model()
            body = json.loads(data or b"{}")
            rts = migrate.check_routes(body.get("extra_routes") if isinstance(body, dict) else None,
                                       {i["name"] for i in m["interfaces"]})
            was = {str(r["id"]): (r["src_if"], r["dst_if"]) for r in m["rules"]}
            m = reread(dict(m["read_opts"], extra_routes=rts))
            now = {str(r["id"]): (r["src_if"], r["dst_if"]) for r in m["rules"]}
            return self.send(dict(routes_payload(m), changed_rules=sum(was.get(k) != now.get(k) for k in was.keys() | now.keys())))
        if u.path == "/api/analyze":
            body = json.loads(data or b"{}")
            return self.send(analysis(bool(body.get("by_name"))))
        if u.path in ("/api/merge", "/api/merge/undo"):
            if STATE["src"] is not None and STATE["tgt"] is not None:
                raise ValueError("Merging applies to conversions through the neutral model; FortiGate to FortiGate keeps "
                                 "the old file as it is.")
            m, hist = source_model(), STATE["merge_hist"]
            if u.path == "/api/merge":
                sets = json.loads(data or b"{}").get("sets")
                if not isinstance(sets, list) or not all(isinstance(x, dict) for x in sets):
                    raise ValueError("sets must be a list of {kind, keep, remove}.")
                done, skipped = analyze.merge(m, sets, hist)
            else:
                if hist and hist[-1].get("renamed"):       # mirror /api/rename/undo: never undo a rename from here
                    raise ValueError("The last change was a bulk rename: undo it with Undo rename first.")
                done, skipped = analyze.undo(m, hist), []
            STATE.update(mig=None, equiv=None)              # an earlier output no longer matches the source
            return self.send({"merged": sum(len(x["removed"]) for x in done), "history": analyze.merged(hist),
                              "skipped": skipped, "analyze": analysis()})
        if u.path == "/api/compare":
            slot = self.headers.get("X-Slot", "")
            if slot not in ("a", "b"):
                raise ValueError("X-Slot must be a or b.")
            vendor = migrate.detect(data)
            if not vendor:
                raise ValueError(NOT_RECOGNISED)
            cmp, other = STATE["cmp"], STATE["cmp"].get("b" if slot == "a" else "a")
            if other and other["vendor"] != vendor:                 # refused before the slot changes
                raise ValueError("Compare two backups of the same vendor.")
            cmp[slot] = {"vendor": vendor, "name": name,
                         "model": migrate.read(vendor, raw_in(vendor, data), name)}
            cmp.pop("diff", None)
            if not other:
                return self.send({"slot": slot, "vendor": vendor, "name": name, "waiting": "b" if slot == "a" else "a"})
            rows, counts = analyze.diff(cmp["a"]["model"], cmp["b"]["model"])
            cmp["diff"] = rows
            return self.send({"diff": rows, "counts": counts, "a": cmp["a"]["name"], "b": cmp["b"]["name"]})
        if u.path == "/api/compare/export":
            cmp, tv = STATE["cmp"], STATE["tgt_vendor"]
            if "a" not in cmp or "b" not in cmp:
                raise ValueError("Load both files to compare first.")
            if not tv:
                raise ValueError("Choose the new firewall first.")
            keys = json.loads(data or b"{}").get("keys") or []
            if not isinstance(keys, list) or not all(isinstance(k, list) and len(k) == 2 for k in keys):
                raise ValueError("keys must be a list of [kind, key].")
            if not keys:
                raise ValueError("Tick at least one change to export.")
            known = {(x["kind"], str(x["key"])) for x in cmp.get("diff") or []}
            miss = [f"{k} {v}" for k, v in keys if (k, str(v)) not in known]
            if miss:
                raise ValueError("Not in the comparison: " + ", ".join(miss[:5]) + ".")
            if not (STATE["mig_req"] or {}).get("ifmap") and STATE["result"] is None:
                raise ValueError("Map the interfaces and convert once first: the delta uses that interface map.")
            b = cmp["b"]["model"]
            sub, dels = analyze.delta(cmp["a"]["model"], b, keys)
            req = STATE["mig_req"] or {}
            r = migrate.run(sub, tv, last_ifmap(b), dict(req.get("opts") or {}, discard_unref=False))  # changed objects stay
            want = {(k, str(v)) for k, v in keys}            # a changed rule is added again: its old copy stays
            chg = [x for x in cmp["diff"] if x["kind"] == "rule" and x["status"] == "changed" and (x["kind"], str(x["key"])) in want]
            files = r["files"] + [{"name": "deletions.txt", "kind": "script",
                                   "content": analyze.deletions_text(dels, tv, b.get("hostname", ""), chg)}]
            STATE["delta"] = files
            note = {"level": "info", "area": "compare", "msg": "Only the ticked changes are written. What they use is taken "
                    "to be on the target already (from the earlier run) and is not written again."}
            picked = {str(v) for _, v in keys}               # notes and rows about the ticked items (and every error)
            said = {id(n) for ns in migrate._mentions(r["notes"], picked).values() for n in ns}
            return self.send({"files": [dict(f, url=f"/api/download/{i}?delta=1") for i, f in enumerate(mig_payload(r | {"files": files})["files"])],
                              "notes": [note] + [n for n in r["notes"] if n["level"] == "error" or id(n) in said],
                              "deleted": len(dels), "ledger": [x for x in r["ledger"] if not x["reason"].startswith("already on the target")]})
        if u.path == "/api/sanitize":                  # nothing is kept: the clean copy goes straight back to the page
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if data[257:262] == b"ustar":              # Sophos export .tar: clean its Entities.xml
                data = sanitize.sophos_xml_from_tar(data) or b""
                if not data:
                    raise ValueError("No Entities.xml inside that .tar file.")
                name = re.sub(r"\.tar$", "", name, flags=re.I) + " Entities.xml"
            elif data[:4] == b"PK\x03\x04":        # Huawei vrpcfg.zip: clean the .cfg inside
                data = sanitize.cfg_from_zip(data) or b""
                if not data:
                    raise ValueError("No .cfg file inside that .zip file.")
                name = re.sub(r"\.zip$", "", name, flags=re.I) + ".cfg"
            words = [w for w in re.split(r"[,;\n]", q.get("words", "")) if w.strip()][:50]
            text, vendor, stats = sanitize.sanitize(decode(data), "", ips=q.get("pub") != "0", private_ips=q.get("priv") != "0",
                                                    names=q.get("names") != "0", comments=q.get("comments") != "0", words=words)
            base, dot, ext = name.rpartition(".")
            return self.send({"text": text, "vendor": vendor, "stats": stats,
                              "name": (f"{base} (sanitized).{ext}" if dot else f"{name} (sanitized).txt")})
        if u.path == "/api/clear":
            reset()
            return self.send({"ok": True})
        if u.path == "/api/convert":
            if STATE["src"] is None or STATE["tgt"] is None:
                raise ValueError("Load both files first.")
            body = json.loads(data or b"{}")
            mapping = {str(k): str(v or "") for k, v in (body.get("mapping") or {}).items()}
            opts = {"header": "target" if body.get("header") == "target" else "source", "hostname": str(body.get("hostname") or "")[:35]}
            raw = body.get("opts") if body.get("opts") is not None else {}
            migrate.check(raw)
            co, warn = migrate.applied("fortigate", "fortigate", raw)
            r = convert.convert(STATE["src"].text, STATE["tgt"].text, mapping, {**co, **opts})
            r["capacity"], cap = capacity(body.get("model"), capacity_model())
            r["issues"] = [dict(n, fix=n.get("fix", "")) for n in warn + cap] + r["issues"]
            STATE.update(result=r, request={"mapping": mapping, "hostname": opts["hostname"], "opts": co}, conv_opts=co, review=None)
            return self.send(result_payload(r))
        self.send({"error": "not found"}, 404)


def session_payload():
    """What is loaded, for a refreshed page (GET /api/session) and an opened project."""
    out = {"edits": STATE.get("src_edits", 0)}
    if STATE["src"] is not None:
        out["summary"] = fgt_summary(STATE["src"])
    if STATE["tgt"] is not None:
        out["target"] = target_payload(STATE["tgt"])
    if STATE["src"] is not None and STATE["tgt"] is not None:
        out["ports"] = ports_payload()
    if STATE["result"] is not None:
        out["result"] = result_payload(STATE["result"])
        out["request"] = STATE.get("request") or {}
    if STATE["src"] is None and STATE["src_model"] is not None:
        out["msummary"] = msummary(STATE["src_model"])
    out["src_vendor"], out["tgt_vendor"] = STATE["src_vendor"], STATE["tgt_vendor"]
    if STATE["tgt_vendor"] and STATE["tgt"] is None:
        out["target"] = generic_target()
    if STATE["merge_hist"]:
        out["merged"] = analyze.merged(STATE["merge_hist"])
    if STATE["mig"] is not None:
        out["mig"] = mig_payload(STATE["mig"])
        out["mig_req"] = STATE["mig_req"]
    if STATE["src_raw"]:
        out.update(scopes())
    if STATE["src_model"] is not None:
        out["hits"] = {str(r["id"]): r["hits"] for r in STATE["src_model"]["rules"] if r.get("hits") is not None}
    out["tgt_model_name"] = STATE["tgt_model_name"]
    out["renames_done"], out["last_op"] = renames_done(STATE["merge_hist"]), last_op(STATE["merge_hist"])
    return out


def load_src(data, name, read_opts=None):
    """Read an old-firewall upload into STATE -> what the page needs (also after an edit in Ark: read_opts = the ASA
    reader options the session had, so extra routes and the ASA switches survive a save)."""
    vendor = migrate.detect(data)
    if not vendor:
        raise ValueError(NOT_RECOGNISED)
    STATE.update(src_name=name, result=None, mig=None, mig_req=None, src_vendor=vendor, src_raw=data, src_model=None,
                 merge_hist=[], delta=None, vpn_key_names={}, review=None, hits={}, hit_aces={}, src_vdom="", equiv=None)
    if vendor == "fortigate" and decode(data).lstrip("\ufeff").startswith("#config-version="):
        c = convert.load(decode(data), name)
        STATE.update(src=c)
        out = {"vendor": vendor, "summary": fgt_summary(c), **scopes()}
        if STATE["tgt"] is not None:
            out["ports"] = ports_payload()
    else:
        m = migrate.read(vendor, raw_in(vendor, data), name,
                         read_opts if vendor == "asa" and isinstance(read_opts, dict) else None)
        STATE.update(src=None, src_model=m)
        out = {"vendor": vendor, "msummary": msummary(m), **scopes()}
    return dict(out, edits=STATE.get("src_edits", 0))


def edit_src(path, body):
    """Summary item CLI: show it, save an edit, strip admin passwords, append new CLI. Edits re-read the file, so the
    summary and the migration use the edited file; the download is the edited file."""
    if not STATE["src_raw"]:
        raise ValueError("Load the old firewall's file first.")
    if not isinstance(body, dict):
        raise ValueError("Bad request.")
    vendor, raw = STATE["src_vendor"], STATE["src_raw"]
    text, kind = snippet.as_text(raw)
    if path == "/api/snippet":
        spans, hint, alt = [], str(body.get("hint") or ""), body.get("alt")
        names = [alt, body.get("name")]                  # alt first: an ASA interface's port, not its nameif
        if hint == "mr":                                 # a rule: by its name; ASA / FortiGate by its id; never a file line
            names = [] if vendor == "asa" else [alt] if vendor == "fortigate" else [body.get("name")]
            if vendor == "asa" and alt not in (None, ""):
                spans = snippet.asa_ace(text, str(alt))
        for n in names:
            if n not in (None, ""):
                spans = snippet.find(text, kind, vendor, str(n), hint)
                if spans:
                    break
        if not spans and hint != "mr":                   # a bulk-renamed name is not in the file: look up what it was
            for n in names:
                o = orig_name(n)
                if o is not None and (spans := snippet.find(text, kind, vendor, o, hint)):
                    break
        derived = False
        terms = body.get("terms")
        if not spans and isinstance(terms, list) and all(isinstance(t, str) for t in terms):
            spans, derived = snippet.uses(text, terms), True
        sec = next((x[2] for x in spans if x[2]), "")
        return {"spans": [[s, e, c] for s, e, c in spans], "text": "".join(text[s:e] for s, e, _ in spans), "section": sec,
                "kind": kind, "vendor": vendor, "derived": derived and bool(spans)}
    if vendor != "fortigate" and path != "/api/snippet/save":
        raise ValueError("This works on a FortiGate backup.")
    if path == "/api/snippet/save":
        spans = body.get("spans")
        if not isinstance(spans, list) or not spans or not all(isinstance(x, list) and len(x) == 3 and isinstance(x[0], int) and isinstance(x[1], int) for x in spans):
            raise ValueError("spans must be a list of [start, end, section].")
        spans = [(s, e, str(c)) for s, e, c in spans]
        if any(not 0 <= s <= e <= len(text) for s, e, _ in spans) or any(spans[i][1] > spans[i + 1][0] for i in range(len(spans) - 1)):
            raise ValueError("The file changed since this item was opened. Open it again.")
        old, ed = (str(body.get(k) or "").replace("\r\n", "\n") for k in ("old", "text"))
        if "\r\n" in "".join(text[s:e] for s, e, _ in spans if s <= e <= len(text)):    # a CRLF file stays CRLF
            old, ed = old.replace("\n", "\r\n"), ed.replace("\n", "\r\n")
        new = snippet.apply(text, spans, old, ed)
        bad = snippet.xml_error(new) if vendor in ("sophos", "paloalto") and new.lstrip("\ufeff \r\n").startswith("<") else ""
        if bad:
            raise ValueError(f"Not saved: {bad}. Your file is unchanged.")
    elif path == "/api/source/admin-pw":
        new, n = snippet.strip_admin_passwords(text)
        if not n:
            raise ValueError("No admin password in this file.")
    else:
        add = str(body.get("text") or "").replace("\r\n", "\n").strip("\n")
        if not add.strip():
            raise ValueError("Nothing to add.")
        if migrate.module("fortigate").vdoms(raw):
            raise ValueError("Adding to a multi-VDOM backup is not supported: paste it into the VDOM on the box.")
        try:
            new = cliadd.merge(text, add)           # an existing object / group is merged, never defined twice
        except ValueError as e:
            raise ValueError(f"Not added: {e}. Your file is unchanged.") from None
    edits, nm, keep = STATE.get("src_edits", 0), STATE["src_name"], dict(STATE)
    try:
        out = load_src(snippet.to_raw(new, kind, raw), nm, (keep.get("src_model") or {}).get("read_opts"))
        keep_session(keep, out)
    except Exception as e:                      # broken CLI: the whole session back as it was (run, merges, hits) and say why
        STATE.clear()
        STATE.update(keep)
        raise ValueError(f"Not saved, the edited file can't be read: {str(e).rstrip('.')}. Your file is unchanged.") from None
    STATE["src_edits"] = out["edits"] = edits + 1
    if path == "/api/source/admin-pw":
        out["removed"] = n
    return out


def orig_name(n):
    """A name after the bulk renames -> the name it has in the file (None when it was not renamed)."""
    if n in (None, ""):
        return None
    o = str(n)
    for h in reversed(STATE["merge_hist"]):
        if h.get("renamed"):
            o = next((k for k, v in h["renamed"]["map"].items() if v == o), o)
    return o if o != str(n) else None


def keep_session(keep, out):
    """After an edit re-read the file (load_src): the chosen VDOM, merges / bulk renames and pasted hit counts back,
    and the page told (renames_done, last_op, merged, hits) like session_payload."""
    vd = keep.get("src_vdom") or ""
    if vd and STATE["src_vendor"] == "fortigate" and vd in migrate.module("fortigate").vdoms(STATE["src_raw"]):
        STATE.update(src_vdom=vd, src_model=None)
        out.update(scopes())
    STATE.update(hits=keep.get("hits") or {}, hit_aces=keep.get("hit_aces") or {})
    if STATE["hits"]:                                    # before the replay: each undo snapshot then keeps the hits
        apply_hits(source_model())
    ops = [op(h) for h in keep.get("merge_hist") or []]
    if ops and not (STATE["src"] is not None and STATE["tgt"] is not None):    # FGT -> FGT engine copies the file as it is
        STATE["merge_hist"] = replay(source_model(), ops)
    if STATE["merge_hist"]:
        out["merged"] = analyze.merged(STATE["merge_hist"])
    if STATE["src_model"] is not None:
        out["hits"] = {str(r["id"]): r["hits"] for r in STATE["src_model"]["rules"] if r.get("hits") is not None}
    out["renames_done"], out["last_op"] = renames_done(STATE["merge_hist"]), last_op(STATE["merge_hist"])


def reset():
    """Forget everything loaded (/api/clear, and before a project is opened)."""
    STATE.update(src=None, src_name="", tgt=None, tgt_name="", result=None, src_vendor="", src_raw=b"", src_model=None,
                 tgt_vendor="", tgt_model=None, mig=None, mig_req=None, merge_hist=[], cmp={}, delta=None,
                 conv_opts={}, vpn_key_names={}, review=None, hits={}, hit_aces={}, src_vdom="", errors=None,
                 batch=None, tgt_raw=b"", equiv=None, tgt_model_name="", src_edits=0)


def fgt_summary(c):
    """convert.summary of a FortiGate backup plus the model's BGP / OSPF and IPv6 routes (Summary > Routing)."""
    s = convert.summary(c)
    try:
        m = source_model()
        s["routing"] = {"bgp": m.get("bgp"), "ospf": m.get("ospf"),
                        "routes6": [r for r in m["routes"] if model.family(r.get("dst")) == 6]}
    except Exception:                                  # extra lines only: the summary never fails because of them
        s["routing"] = None
    return s


def capacity_model():
    """The model the capacity check counts. FortiGate to FortiGate copies every VDOM, so a multi-VDOM backup counts all
    of them (lists summed, interfaces once by name); the model path converts the chosen VDOM only."""
    m = source_model()
    vd = migrate.module("fortigate").vdoms(STATE["src_raw"]) if STATE["src"] is not None and STATE["tgt"] is not None else []
    if len(vd) < 2:
        return m
    each = [migrate.read("fortigate", STATE["src"].text, STATE["src_name"], {"vdom": v}) for v in vd]
    tot = {k: [x for mm in each for x in mm.get(k) or []] for k in model.LISTS}
    tot["interfaces"] = list({i["name"]: i for mm in each for i in mm["interfaces"]}.values())
    return dict(m, **tot)


def capacity(name, m):
    """(limits.check rows, review notes) for the new box's model typed on the Map page (None keeps the last name).
    Over a published limit -> error note (action required); near it / over a vendor default -> info. No model: no notes."""
    if name is not None:
        if not isinstance(name, str) or len(name) > 60 or re.search(r"[\x00-\x1f\x7f]", name):
            raise ValueError("model: the new firewall's model name, up to 60 characters.")
        STATE["tgt_model_name"] = name.strip()
    tv, mn = STATE["tgt_vendor"], STATE["tgt_model_name"]
    if not tv:
        return [], []
    rows = limits.check(m, tv, mn)
    notes = [{"level": "error" if x["level"] == "error" else "info", "area": "capacity", "kind": "capacity", "name": x["item"],
              "msg": f"Capacity: {x['count']} {x['item'].replace('_', ' ')} for {mn}, " +
                     ("over its limit of " if x["level"] == "error" else "near or over the limit of ") + f"{x['limit']}"
                     + (f" ({x['note']})" if x.get("note") else "") + ".",
              "fix": "Merge duplicates, leave unused objects out or choose a bigger model." if x["level"] == "error" else ""}
             for x in rows if mn and x["level"] in ("error", "warn")]
    return rows, notes


def op(h):
    """A merge-history entry as what made it: a bulk rename request or merge sets (replayed after a re-read)."""
    if h.get("req"):
        return {"rename": h["req"]}
    return {"merge": [{"kind": x["kind"], "keep": x["keep"], "remove": x["removed"]} for x in h["merged"]]}


def replay(m, ops):
    """Merges and bulk renames applied again, in order, to a freshly read source model -> its new history."""
    hist = []
    for o in ops:
        try:
            if isinstance(o.get("rename"), dict):
                n = len(hist)
                names.bulk_rename(m, history=hist, **{k: o["rename"].get(k) for k in ("kind", "mode", "a", "b", "vendor", "only")})
                if len(hist) > n:
                    hist[-1]["req"] = o["rename"]
            elif isinstance(o.get("merge"), list):
                analyze.merge(m, o["merge"], hist)
        except (ValueError, TypeError) as e:
            model.note(m, "warn", "Merge", f"A merge or rename could not be applied again after the file was re-read: {e}")
    return hist


def renames_done(hist):
    return [h["renamed"] for h in hist if h.get("renamed")]


def last_op(hist):
    """What an undo would take back: "rename", "merge" or "" (one history for both)."""
    return "" if not hist else "rename" if hist[-1].get("renamed") else "merge"


PROJECT_V = 1                  # project file layout version (inside the encrypted part)
UI_KEYS = ("ifmap", "opts", "decisions", "resolved", "autoZones", "map", "host", "header", "tmodel", "dupKeep")


def project_state(ui):
    """Everything needed to pick the migration up again: both files, VDOM / reader options, merges and renames (as the
    requests that made them), hit counts, the new box's model and the page's choices. Never typed VPN keys."""
    m = source_model()
    return {"ark": PROJECT_V, "app": VERSION,
            "src": {"name": STATE["src_name"], "raw": STATE["src_raw"], "vdom": STATE["src_vdom"], "read_opts": m.get("read_opts")},
            "tgt": {"name": STATE["tgt_name"], "vendor": STATE["tgt_vendor"], "raw": STATE["tgt_raw"]},
            "ops": [op(h) for h in STATE["merge_hist"]], "edits": STATE.get("src_edits", 0),
            "hits": {str(r["id"]): r["hits"] for r in m["rules"] if r.get("hits") is not None},
            "tgt_model_name": STATE["tgt_model_name"], "ui": clean_ui(ui)}


def clean_ui(ui):
    """The page keys a project keeps (UI_KEYS); opts only as migration options (migrate.OPTION_KEYS), so nothing typed
    elsewhere on the page (a VPN key) can ride along. Applied on save and on open."""
    ui = {k: ui[k] for k in UI_KEYS if k in ui} if isinstance(ui, dict) else {}
    if "opts" in ui:
        ui["opts"] = {k: v for k, v in ui["opts"].items() if k in migrate.OPTION_KEYS} if isinstance(ui["opts"], dict) else {}
    return ui


def project_restore(st):
    """STATE from an opened project (files read again; merges, renames, hit counts applied again) -> the page's part."""
    src, tgt = st["src"], st.get("tgt") if isinstance(st.get("tgt"), dict) else {}
    raw = src.get("raw") if isinstance(src.get("raw"), bytes) else b""
    vendor = migrate.detect(raw)
    if not vendor:
        raise ValueError("The project holds no readable firewall file.")
    keep = dict(STATE)                                   # the loaded session comes back if the project cannot be read
    try:
        return _restore(st, src, tgt, raw, vendor)
    except Exception:
        STATE.clear()
        STATE.update(keep)
        raise


def _restore(st, src, tgt, raw, vendor):
    reset()
    STATE.update(src_name=str(src.get("name") or ""), src_vendor=vendor, src_raw=raw, src_vdom=str(src.get("vdom") or ""))
    if vendor == "fortigate" and decode(raw).lstrip("\ufeff").startswith("#config-version="):
        STATE["src"] = convert.load(decode(raw), STATE["src_name"])
    elif vendor != "fortigate":
        STATE["src_model"] = migrate.read(vendor, raw_in(vendor, raw), STATE["src_name"],
                                          src.get("read_opts") if vendor == "asa" and isinstance(src.get("read_opts"), dict) else None)
    traw = tgt.get("raw") if isinstance(tgt.get("raw"), bytes) else b""
    tv = migrate.detect(traw) if traw else str(tgt.get("vendor") or "")
    if traw and tv:
        STATE.update(tgt_vendor=tv, tgt_raw=traw, tgt_name=str(tgt.get("name") or ""))
        if tv == "fortigate" and decode(traw).lstrip("\ufeff").startswith("#config-version="):
            STATE["tgt"] = convert.load(decode(traw), STATE["tgt_name"])
        else:
            STATE["tgt_model"] = migrate.read(tv, raw_in(tv, traw), STATE["tgt_name"])
    elif tv in migrate.VENDORS:
        STATE["tgt_vendor"] = tv
    m = source_model()
    hits = st.get("hits") if isinstance(st.get("hits"), dict) else {}
    for r in m["rules"]:                                 # before the replay: each undo snapshot then keeps the hits
        r["hits"] = hits.get(str(r["id"]))
    STATE["hits"] = {hit_key(vendor, r): r["hits"] for r in m["rules"] if r["hits"] is not None}
    if not (STATE["src"] is not None and STATE["tgt"] is not None):          # FGT -> FGT engine copies the file as it is
        STATE["merge_hist"] = replay(m, [o for o in st.get("ops") or [] if isinstance(o, dict)])
    STATE["tgt_model_name"] = str(st.get("tgt_model_name") or "")[:60]
    e = st.get("edits")
    STATE["src_edits"] = e if isinstance(e, int) and e > 0 else 0
    return clean_ui(st.get("ui"))


def map_level(name, v):
    """ifmap security level: None when unset (the writer then keeps the source level), else an int; the writer
    clamps it to 0-100 with a note."""
    if v is None or v == "":
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ValueError(f"Interface map {name}: security level must be a number from 0 to 100.")


def source_model():
    if STATE["src_model"] is None:
        if STATE["src_vendor"] != "fortigate" or not STATE["src_raw"]:
            raise ValueError("Load the old firewall's file first.")
        text = STATE["src"].text if STATE["src"] is not None else decode(STATE["src_raw"])
        STATE["src_model"] = migrate.read("fortigate", text, STATE["src_name"], {"vdom": STATE["src_vdom"]})
    return STATE["src_model"]


def scopes():
    """VDOMs of a FortiGate backup ({vdoms, vdom: the one the model path reads}) or the security contexts of an ASA
    system config ({contexts}); {} for a single-VDOM / single-context file or another vendor."""
    v, raw = STATE["src_vendor"], STATE["src_raw"]
    if v == "fortigate":
        names = migrate.module(v).vdoms(raw)
        return {"vdoms": names, "vdom": source_model().get("vdom", "")} if names else {}
    if v == "asa":
        names = migrate.module(v).contexts(raw)
        return {"contexts": names} if names else {}
    return {}


# Hit counts per source vendor: (what to paste, what matches a rule). docs/research/hitcounts.md
HITS = {"asa": ("the output of 'show access-list' (lines with hitcnt=)", "ACL name and line"),
        "fortigate": ("'diagnose firewall iprope show 100004 <policy ids>', the REST monitor JSON "
                      "(/api/v2/monitor/firewall/policy) or the policy list CSV export", "policy id"),
        "paloalto": ("'show rule-hit-count vsys vsys-name vsys1 rule-base security rules all' or its XML API answer",
                     "rule name")}


def hit_key(vendor, r):
    """A source rule's key in parse_hitcounts' answer: ASA (acl, line), FortiGate policy id, PAN-OS rule name."""
    return (r.get("acl"), r.get("line")) if vendor == "asa" else str(r["id"]) if vendor == "fortigate" else r.get("name")


def asa_model():
    if STATE["src_vendor"] != "asa":
        raise ValueError("Hit counts and the route table are for a Cisco ASA source.")
    return source_model()


def apply_hits(m):
    """The last pasted hit counts onto the source rules (hit_key) -> /api/hitcounts payload."""
    v, got, aces, out, bad = STATE["src_vendor"], STATE["hits"], STATE.get("hit_aces") or {}, {}, []
    ace_key = migrate.module("asa").ace_key
    for r in m["rules"]:
        k = hit_key(v, r)
        r["hits"] = got.get(k)
        if r["hits"] is not None and k in aces and r.get("ace") and ace_key(aces[k]) != ace_key(r["ace"]):
            r["hits"] = None                             # ASA: same ACL and line, another ACE: a paste from another config
            bad.append(str(r["id"]))
        if r["hits"] is not None:
            out[str(r["id"])] = r["hits"]
    used = {hit_key(v, r) for r in m["rules"]}
    return {"matched": len(out), "unmatched": sum(k not in used for k in got), "rules": out, "mismatched": bad}


def reread(ro):
    """The ASA source read again with reader options ro (merges and hit counts applied again); the same model when
    ro is what it was read with. An earlier output no longer matches it."""
    m = source_model()
    if m.get("read_opts") == ro:
        return m
    new = migrate.read("asa", decode(STATE["src_raw"]), STATE["src_name"], ro)
    apply_hits(new)                                      # before the replay: each undo snapshot then keeps the hits
    STATE["merge_hist"] = replay(new, [op(h) for h in STATE["merge_hist"]])
    STATE.update(src_model=new, mig=None, review=None)
    return new


def routes_payload(m):
    import asa
    row = lambda r, s: {"dst": r.get("dst") or "", "gateway": r.get("gateway") or "", "interface": r.get("interface") or "", "source": s}
    return {"routes": [row(r, "connected") for r in asa.connected_routes(m)] + [row(r, "added" if r.get("extra") else "file")
                                                                                for r in m["routes"]],
            "guessed": sum(1 for r in m["rules"] if r.get("guessed"))}


def msummary(m):
    return dict(m, counts=model.counts(m), rows=migrate.interface_rows(m), file=STATE["src_name"])


def generic_target():
    v = STATE["tgt_vendor"]
    if STATE["tgt_model"] is not None:
        tm = STATE["tgt_model"]
        ports = [{"name": i["name"] if v != "asa" else (i.get("physical_port") or i["name"]), "speed": "", "in": i.get("zone") or "", "ip": i["ip"]}
                 for i in tm["interfaces"] if i["kind"] == "physical"]
        return {"vendor": v, "label": migrate.VENDORS[v][1], "model": tm.get("model") or migrate.VENDORS[v][1], "version": tm.get("version", ""),
                "build": "", "hostname": tm.get("hostname", ""), "ports": ports, "switch_ports": [], "file": STATE["tgt_name"]}
    return {"vendor": v, "label": migrate.VENDORS[v][1], "model": migrate.VENDORS[v][1], "version": "", "build": "", "hostname": "",
            "ports": [{"name": n, "speed": "", "in": "", "ip": ""} for n in migrate.DEFAULT_PORTS.get(v, [])], "switch_ports": [],
            "file": "", "generic": True}


PREVIEW = 120000          # characters of each output file sent to the page (Copy fetches the whole file when longer)


def mig_payload(r):
    files = []
    for f in r["files"]:
        c = f["content"]
        prev = c[:PREVIEW] if isinstance(c, str) else ""
        files.append({"name": f["name"], "kind": f.get("kind", ""), "size": len(c if isinstance(c, bytes) else c.encode("utf-8")),
                      "preview": prev, **({"truncated": True} if isinstance(c, str) and len(c) > PREVIEW else {})})
    return {"files": files, "notes": r["notes"], "stats": r["stats"], "problems": r["problems"][:200],
            "ledger": r.get("ledger", []), "renames": r.get("renames", {}), "options": r.get("options", {}),
            "vpn_keys": r.get("vpn_keys", {}), "report_ready": bool(r.get("report_ready")), "marks": r.get("marks", [])[:5000],
            "capacity": r.get("capacity", [])}


def result_payload(r):
    return {k: r[k] for k in ("issues", "changes", "cli", "mode", "map", "src", "tgt")} | {"lines": r["conf"].count("\n"),
                                                                                         "ledger": r.get("ledger", []),
                                                                                         "capacity": r.get("capacity", [])}


def target_payload(c):
    g = c.table("system global")
    return {"model": c.head.get("model"), "version": c.head.get("version"), "build": c.head.get("build"),
            "hostname": g.get1("hostname") if g else "", "ports": convert.target_ports(c),
            "switch_ports": sorted(convert.switch_ports(c), key=convert._natkey), "file": STATE["tgt_name"]}


def ports_payload():
    src, tgt = STATE["src"], STATE["tgt"]
    keys, secs = migrate.live("fortigate", "fortigate")
    return {"suggest": convert.suggest(src, tgt), "target": target_payload(tgt), "live": {"options": sorted(keys), "sections": secs}}


# ---- official-tool features (docs/features-api.md) ------------------------------------------------------
def sophos_tags():
    """Root entity tag -> count of the loaded Sophos export (for the support panel counts)."""
    raw = STATE["src_raw"] or b""
    if raw[257:262] == b"ustar":
        raw = sanitize.sophos_xml_from_tar(raw) or b""
    text = raw.decode("utf-8-sig", "replace")
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):           # same XXE refusal as the reader
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}
    out = {}
    for e in root:
        out[e.tag] = out.get(e.tag, 0) + 1
    return out


def support_counts():
    c = support.model_counts(source_model())
    if STATE["src"] is not None:
        return {**support.fgt_counts(STATE["src"]), **c}
    if STATE["src_vendor"] == "sophos":
        return {**support.sophos_counts(sophos_tags()), **c}
    if STATE["src_vendor"] == "asa":
        return {**c, **support.asa_counts(decode(STATE["src_raw"]))}
    return c


def fgt_schedules():
    """One-time schedules of a loaded FortiGate backup: name -> {"end": "YYYY-MM-DD"} (for 'expired')."""
    out = {}
    for e in STATE["src"].entries("firewall schedule onetime") if STATE["src"] is not None else []:
        d = re.search(r"(\d{4})/(\d{1,2})/(\d{1,2})", " ".join(e.get("end") or []))
        if d:
            out[e.name] = {"end": f"{d.group(1)}-{int(d.group(2)):02d}-{int(d.group(3)):02d}"}
    return out


def fgt_vpn_keys():
    """(tunnels whose key the backup holds encrypted, tunnels with a clear-text key). Values are never read out."""
    enc, plain = set(), set()
    for e in STATE["src"].entries("vpn ipsec phase1-interface") if STATE["src"] is not None else []:
        v = e.get("psksecret") or []
        if v:
            (enc if v[0] == "ENC" else plain).add(e.name)
    return enc, plain


def analysis(by_name=False):
    return analyze.analyze(source_model(), by_name, schedules=fgt_schedules() if STATE["src"] is not None else None)


def vpn_keys(raw):
    """Pre-shared keys typed by the engineer: memory only, checked here; problems name the tunnel, never the key."""
    if raw is None:
        return {}, []
    if not isinstance(raw, dict):
        raise ValueError("vpn_keys must map tunnel names to keys.")
    keys, warn = {}, []
    for t, k in raw.items():
        if not isinstance(k, str) or not k:
            continue
        t = str(t)[:64]
        if len(k) < 5 or len(k) > 128 or k != k.strip() or re.search(r"[\x00-\x1f\x7f]", k):
            raise ValueError(f"VPN key for {t}: 5 to 128 characters, no leading or trailing spaces, no line breaks or "
                             "control characters.")
        if len(k) < 12:
            warn.append({"level": "warn", "area": "vpn", "msg": f"VPN key for {t} is shorter than 12 characters."})
        keys[t] = k
    return keys, warn


def last_ifmap(m):
    """Interface map of the last run (cross-vendor map, or the FortiGate port map), else Ark's first guess."""
    if (STATE["mig_req"] or {}).get("ifmap"):
        return STATE["mig_req"]["ifmap"]
    if STATE["result"] is not None:
        mp = STATE["result"]["map"]
        return {i["name"]: {"port": mp.get(i["name"], i["name"])} for i in m["interfaces"] if mp.get(i["name"], i["name"])}
    tg = generic_target()
    return migrate.default_ifmap(m, STATE["tgt_vendor"], [p["name"] for p in tg["ports"]], bool(tg.get("generic")))


def report_ctx(kind):
    m = source_model()
    sv, tv, mig, res = STATE["src_vendor"], STATE["tgt_vendor"], STATE["mig"], STATE["result"]
    if kind == "pre":
        mig = res = None                                  # the pre-migration report shows the source only
    elif mig is None and res is None:
        raise ValueError("Convert first.")
    if kind == "pre" and not tv:
        raise ValueError("Load the new firewall (or choose its vendor) first.")
    run = mig if mig is not None else res
    led = (run or {}).get("ledger") if run is not None else list(m.get("ledger") or [])
    enc, plain = fgt_vpn_keys()
    names = migrate.VENDORS
    ifmap = (STATE["mig_req"] or {}).get("ifmap") if mig is not None else \
        ({a: {"port": b} for a, b in res["map"].items()} if res is not None else {})
    counts = support_counts()
    return {"kind": kind, "meta": {"ark": VERSION, "src_vendor": sv, "tgt_vendor": tv, "src_label": names.get(sv, ("", sv))[1],
                                   "tgt_label": names.get(tv, ("", tv))[1], "hostname": m.get("hostname") or "",
                                   "model": m.get("model") or "", "version": m.get("version") or "", "file": STATE["src_name"],
                                   "tgt_file": STATE["tgt_name"]},
            "counts": model.counts(m), "counts_extra": counts, "stats": (mig or {}).get("stats", {}),
            "support": support.rows(sv, tv, counts) if (sv, tv) in support.SUPPORT else [],
            "options": (mig or {}).get("options") or (STATE["conv_opts"] if res is not None else {}),
            "ifmap": ifmap or {}, "ledger": led or [], "renames": (mig or {}).get("renames") or {},
            "merged": analyze.merged(STATE["merge_hist"]), "decisions": ((STATE["mig_req"] or {}).get("decisions") or {}) if mig is not None else {},
            "notes": (mig or {}).get("notes") if mig is not None else list(m.get("notes") or []),
            "analysis": analysis(), "unparsed": list(m.get("unparsed") or []),
            "hits": {str(r["id"]): r["hits"] for r in m["rules"] if r.get("hits") is not None},
            "vpns": report.vpn_rows(m, STATE["vpn_key_names"] if mig is not None else {}, enc, plain),
            "review": STATE["review"] if kind == "post" else None,
            "errors": STATE["errors"][1] if kind == "post" and STATE["errors"] and STATE["errors"][0] is run else [],
            "secrets": [x for x in convert.secret_list(STATE["src"]) if x["field"] != "psksecret"][:500]
            if STATE["src"] is not None and tv != "fortigate" else [],
            "diff": STATE["cmp"].get("diff") or [],
            "equivalence": STATE["equiv"][1] if kind == "post" and STATE["equiv"] and STATE["equiv"][0] is run else None,
            "capacity": (run or {}).get("capacity") or (capacity(None, capacity_model())[0] if STATE["tgt_model_name"] else [])}


def report_html(c):
    res = STATE["result"]
    if c["kind"] == "post" and STATE["mig"] is None and res is not None:  # FortiGate to FortiGate: its own report plus the ledger
        g = STATE["src"].table("system global")
        host = (g.get1("hostname") if g else "") or STATE["src"].head.get("model", "fortigate")
        return report.html(res, convert.summary(STATE["src"]), host).replace("</body>", report.sections(c) + "</body>")
    return report.mig_html(c)


def fgt_files(res, host):
    """FortiGate to FortiGate output as [{name, content}]: file A, file B, the CLI script."""
    tm, tv = res["tgt"]["model"], res["tgt"]["version"]
    return [{"name": f"{host} for {tm} (A - FortiGate upgrades it).conf", "content": res["conf"] if res["mode"] == "source" else res["conf_alt"]},
            {"name": f"{host} for {tm} (B - written for {tv}).conf", "content": res["conf"] if res["mode"] == "target" else res["conf_alt"]},
            {"name": f"{host} CLI for {tm} {tv}.txt", "content": report.cli_text(res, set(), host)}]


def run_files():
    """(the current run, its output files [{name, content}]) for errors.parse."""
    if STATE["mig"] is not None:
        return STATE["mig"], STATE["mig"]["files"]
    res = STATE["result"]
    if res is None:
        raise ValueError("Convert first: device errors are matched to Ark's output.")
    return res, fgt_files(res, source_model().get("hostname") or "firewall")


def link_ledger(rows, led):
    """Each Err gets ref = {kind, name, status} of the ledger row it concerns (by target or source name), else None."""
    by = {}
    for x in led:
        for k in (x.get("target"), x.get("name")):
            if k:
                by.setdefault((x["kind"], str(k)), x)
                by.setdefault(("", str(k)), x)
    for e in rows:
        x = (by.get((e["kind"], e["name"])) or by.get(("", e["name"]))) if e["name"] else None
        e["ref"] = {"kind": x["kind"], "name": x["name"], "status": x["status"]} if x else None


def zip_all(c):
    """Every output file plus reports and lists, built in memory."""
    buf, mig, res = io.BytesIO(), STATE["mig"], STATE["result"]
    host = c["meta"]["hostname"] or "firewall"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in mig["files"] if mig is not None else fgt_files(res, host) if res is not None else []:
            z.writestr(f["name"], f["content"])
        z.writestr("report.html", report_html(c))
        z.writestr("report.json", report.report_json(c))
        z.writestr("ledger.csv", report.ledger_csv(c["ledger"]))
        for name, st in (("not-converted.csv", report.NOT_CONVERTED), ("changed.csv", ("changed", "partial")),
                         ("disabled.csv", ("disabled",)), ("not-carried.csv", ("skipped",))):
            z.writestr(name, report.ledger_csv(c["ledger"], ",".join(st)))
        z.writestr("names-map.csv", report.names_csv(c["renames"]))
        z.writestr("unparsed-lines.txt", report.unparsed_txt(c["unparsed"]))
        z.writestr("ark-ifmap.txt", report.ifmap_txt(c["ifmap"]))
    return buf.getvalue()


def serve(port):
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8920
    print(f"{APP} {VERSION} running: http://localhost:{port}   (Ctrl+C to stop)")
    serve(port)


if __name__ == "__main__":
    main()
