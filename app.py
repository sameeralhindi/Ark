"""Ark - FortiGate config converter (stdlib only).
Run: python app.py [port]   then open http://localhost:8920 (only this PC can reach it).
Built into Ark.exe by build.bat (launcher.py adds the app window and the tray icon).
Config files hold passwords and keys: they are kept in memory only, never written to disk, never sent anywhere.
"""
import json, os, re, secrets, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, quote, unquote
import convert, report, sanitize, migrate, model

APP = "Ark"
VERSION = "2026.12.03.02"     # bump on every release (date + number); a newer exe replaces an older running copy
FROZEN = getattr(sys, "frozen", False)
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
ASSETS = getattr(sys, "_MEIPASS", HERE)
QUIT_KEY_FILE = os.path.join(HERE, ".ark-key")    # only a copy started from this folder may stop this one
MAX_UPLOAD = 60 * 1024 * 1024
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
STATE = {"src": None, "src_name": "", "tgt": None, "tgt_name": "", "result": None, "lock": threading.Lock(),
         "src_vendor": "", "src_raw": b"", "src_model": None, "tgt_vendor": "", "tgt_model": None, "mig": None, "mig_req": None}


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
        if u.path == "/api/version":
            return self.send({"app": APP, "version": VERSION})
        if u.path == "/api/state":
            return self.send({"src": STATE["src_name"] if STATE["src"] else "", "tgt": STATE["tgt_name"] if STATE["tgt"] else "",
                              "converted": bool(STATE["result"])})
        if u.path == "/api/session":                 # the page was refreshed: hand back what is loaded
            with STATE["lock"]:
                out = {}
                if STATE["src"] is not None:
                    out["summary"] = convert.summary(STATE["src"])
                if STATE["tgt"] is not None:
                    out["target"] = target_payload(STATE["tgt"])
                if STATE["src"] is not None and STATE["tgt"] is not None:
                    out["ports"] = ports_payload()
                if STATE["result"] is not None:
                    out["result"] = result_payload(STATE["result"])
                    out["request"] = STATE.get("request") or {}
                if STATE["src_vendor"] and STATE["src_vendor"] != "fortigate" and STATE["src_model"] is not None:
                    out["msummary"] = msummary(STATE["src_model"])
                out["src_vendor"], out["tgt_vendor"] = STATE["src_vendor"], STATE["tgt_vendor"]
                if STATE["tgt_vendor"] and STATE["tgt"] is None:
                    out["target"] = generic_target()
                if STATE["mig"] is not None:
                    out["mig"] = mig_payload(STATE["mig"])
                    out["mig_req"] = STATE["mig_req"]
                return self.send(out)
        if u.path.startswith("/api/download/"):
            return self.download(u.path.rsplit("/", 1)[1], q)
        self.send({"error": "not found"}, 404)

    def download(self, what, q):
        r, src = STATE["result"], STATE["src"]
        if what.isdigit() and q.get("mig") == "1":             # a file made by a cross-vendor migration
            files = (STATE["mig"] or {}).get("files") or []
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
        if what == "summary.xlsx" and src is not None:
            data = report.workbook(convert.summary(src))
            if data is None:
                return self.send({"error": "Excel export needs the openpyxl package"}, 500)
            return self.file(data, f"{host} summary.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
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
            vendor = migrate.detect(data)
            if not vendor:
                raise ValueError("Not recognised as a FortiGate backup, a Cisco ASA running-config or a Sophos Firewall export.")
            STATE.update(src_name=name, result=None, mig=None, src_vendor=vendor, src_raw=data, src_model=None)
            if vendor == "fortigate" and decode(data).lstrip("﻿").startswith("#config-version="):
                c = convert.load(decode(data), name)
                STATE.update(src=c)
                out = {"vendor": vendor, "summary": convert.summary(c)}
                if STATE["tgt"] is not None:
                    out["ports"] = ports_payload()
                return self.send(out)
            m = migrate.read(vendor, data if vendor == "sophos" else decode(data), name)
            STATE.update(src=None, src_model=m)
            return self.send({"vendor": vendor, "msummary": msummary(m)})
        if u.path == "/api/target":
            vendor = migrate.detect(data)
            if not vendor:
                raise ValueError("Not recognised as a FortiGate backup, a Cisco ASA running-config or a Sophos Firewall export.")
            STATE.update(tgt_name=name, result=None, mig=None, tgt_vendor=vendor, tgt_model=None, tgt=None)
            if vendor == "fortigate" and decode(data).lstrip("﻿").startswith("#config-version="):
                c = convert.load(decode(data), name)
                STATE.update(tgt=c)
                out = {"vendor": vendor, "target": target_payload(c)}
                if STATE["src"] is not None:
                    out["ports"] = ports_payload()
                return self.send(out)
            STATE["tgt_model"] = migrate.read(vendor, data if vendor == "sophos" else decode(data), name)
            return self.send({"vendor": vendor, "target": generic_target()})
        if u.path == "/api/target-vendor":            # new box chosen by vendor only, no backup of it loaded
            v = str(json.loads(data or b"{}").get("vendor", ""))
            if v not in migrate.VENDORS:
                raise ValueError("Unknown vendor.")
            STATE.update(tgt_vendor=v, tgt=None, tgt_model=None, tgt_name="", result=None, mig=None)
            return self.send({"vendor": v, "target": generic_target()})
        if u.path == "/api/mapinfo":                  # cross-vendor: what the port-mapping page needs
            m = source_model()
            tg = generic_target() if STATE["tgt"] is None else dict(target_payload(STATE["tgt"]), vendor="fortigate")
            return self.send({"rows": migrate.interface_rows(m), "default": migrate.default_ifmap(m, STATE["tgt_vendor"], [p["name"] for p in tg["ports"]]),
                              "target": tg, "zones": migrate.SOPHOS_ZONES})
        if u.path == "/api/migrate":
            if not STATE["tgt_vendor"]:
                raise ValueError("Choose the new firewall first.")
            body = json.loads(data or b"{}")
            ifmap = {str(k): {"port": str(v.get("port") or "")[:60], "zone": str(v.get("zone") or "")[:60],
                              "nameif": str(v.get("nameif") or "")[:48], "level": int(v.get("level") or 0) if str(v.get("level") or "0").lstrip("-").isdigit() else 0}
                     for k, v in (body.get("ifmap") or {}).items() if isinstance(v, dict)}
            opts = {k: body.get(k) for k in ("hostname", "implicit_permit", "any_mode") if k in body}
            r = migrate.run(source_model(), STATE["tgt_vendor"], ifmap, opts)
            STATE.update(mig=r, mig_req={"ifmap": ifmap, **opts})
            return self.send(mig_payload(r))
        if u.path == "/api/sanitize":                  # nothing is kept: the clean copy goes straight back to the page
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if data[257:262] == b"ustar":              # Sophos export .tar: clean its Entities.xml
                data = sanitize.sophos_xml_from_tar(data) or b""
                if not data:
                    raise ValueError("No Entities.xml inside that .tar file.")
                name = re.sub(r"\.tar$", "", name, flags=re.I) + " Entities.xml"
            words = [w for w in re.split(r"[,;\n]", q.get("words", "")) if w.strip()][:50]
            text, vendor, stats = sanitize.sanitize(decode(data), "", ips=q.get("pub") != "0", private_ips=q.get("priv") != "0",
                                                    names=q.get("names") != "0", comments=q.get("comments") != "0", words=words)
            base, dot, ext = name.rpartition(".")
            return self.send({"text": text, "vendor": vendor, "stats": stats,
                              "name": (f"{base} (sanitized).{ext}" if dot else f"{name} (sanitized).txt")})
        if u.path == "/api/clear":
            STATE.update(src=None, src_name="", tgt=None, tgt_name="", result=None, src_vendor="", src_raw=b"", src_model=None,
                         tgt_vendor="", tgt_model=None, mig=None, mig_req=None)
            return self.send({"ok": True})
        if u.path == "/api/convert":
            if STATE["src"] is None or STATE["tgt"] is None:
                raise ValueError("Load both files first.")
            body = json.loads(data or b"{}")
            mapping = {str(k): str(v or "") for k, v in (body.get("mapping") or {}).items()}
            opts = {"header": "target" if body.get("header") == "target" else "source", "hostname": str(body.get("hostname") or "")[:35]}
            r = convert.convert(STATE["src"].text, STATE["tgt"].text, mapping, opts)
            STATE["result"], STATE["request"] = r, {"mapping": mapping, "hostname": opts["hostname"]}
            return self.send(result_payload(r))
        self.send({"error": "not found"}, 404)


def source_model():
    if STATE["src_model"] is None:
        if STATE["src_vendor"] != "fortigate" or STATE["src"] is None:
            raise ValueError("Load the old firewall's file first.")
        STATE["src_model"] = migrate.read("fortigate", STATE["src"].text, STATE["src_name"])
    return STATE["src_model"]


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


def mig_payload(r):
    files = []
    for f in r["files"]:
        c = f["content"]
        prev = c[:120000] if isinstance(c, str) else ""
        files.append({"name": f["name"], "kind": f.get("kind", ""), "size": len(c if isinstance(c, bytes) else c.encode("utf-8")), "preview": prev})
    return {"files": files, "notes": r["notes"], "stats": r["stats"], "problems": r["problems"][:200]}


def result_payload(r):
    return {k: r[k] for k in ("issues", "changes", "cli", "mode", "map", "src", "tgt")} | {"lines": r["conf"].count("\n")}


def target_payload(c):
    g = c.table("system global")
    return {"model": c.head.get("model"), "version": c.head.get("version"), "build": c.head.get("build"),
            "hostname": g.get1("hostname") if g else "", "ports": convert.target_ports(c),
            "switch_ports": sorted(convert.switch_ports(c), key=convert._natkey), "file": STATE["tgt_name"]}


def ports_payload():
    src, tgt = STATE["src"], STATE["tgt"]
    return {"suggest": convert.suggest(src, tgt), "target": target_payload(tgt)}


def serve(port):
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8920
    print(f"{APP} {VERSION} running: http://localhost:{port}   (Ctrl+C to stop)")
    serve(port)


if __name__ == "__main__":
    main()
