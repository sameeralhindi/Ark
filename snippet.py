"""The loaded file's own lines for one Summary item (show, edit, save), for every source vendor.

as_text(raw) turns the upload into editable text (Sophos .tar -> Entities.xml, Huawei .zip -> the .cfg, SonicWall .exp ->
one key=value per line); find() gives the spans of an item in that text; apply() puts edited text back into the upload.
"""
import base64, html, io, re, tarfile, urllib.parse, zipfile

# Summary table id -> FortiGate config sections its rows live in (the page sends the table id)
FGT_HINTS = {
    "if": ("system interface",), "ov-if": ("system interface",), "zn": ("system zone",), "rt": ("router static",),
    "rt6": ("router static6",), "pr": ("router policy",), "dh": ("system dhcp server",),
    "pol": ("firewall policy", "firewall policy6"), "shp": ("firewall shaping-policy",), "lip": ("firewall local-in-policy",),
    "ips": ("vpn ipsec phase1-interface", "vpn ipsec phase2-interface"), "ad": ("firewall address", "firewall address6"),
    "ag": ("firewall addrgrp", "firewall addrgrp6"), "sv": ("firewall service custom",), "sg": ("firewall service group",),
    "vip": ("firewall vip", "firewall vip6", "firewall vipgrp"), "ipp": ("firewall ippool", "firewall ippool6"),
    "us": ("user local",), "ug": ("user group",), "adm": ("system admin",), "sslp": ("vpn ssl web portal",),
}


def _decode(b):
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def _exp_b64(raw):
    """SonicWall .exp: base64 of key=value&... (or None when the bytes are not that)."""
    t = raw.strip()
    if not t or b"\n" in t[:200] or b"=" in t[:40].rstrip(b"="):
        return None
    try:
        s = base64.b64decode(t + b"=" * (-len(t) % 4)).decode("utf-8")
    except Exception:
        return None
    return s if re.match(r"[A-Za-z_][\w]*=", s) else None


def as_text(raw):
    """(editable text, container kind): kind is plain, tar, zip or exp."""
    if raw[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            m = next((x for x in t.getmembers() if x.name.rsplit("/", 1)[-1] == "Entities.xml"), None)
            if m is None:
                raise ValueError("No Entities.xml inside that .tar file.")
            return _decode(t.extractfile(m).read()), "tar"
    if raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            n = next((x for x in z.namelist() if x.lower().endswith(".cfg")), None)
            if n is None:
                raise ValueError("No .cfg file inside that .zip file.")
            return _decode(z.read(n)), "zip"
    s = _exp_b64(raw)
    if s is not None:
        return "\n".join(urllib.parse.unquote(p) for p in s.split("&") if p) + "\n", "exp"
    return _decode(raw), "plain"


def to_raw(text, kind, orig):
    """Edited text back into the upload's own container."""
    if kind == "plain":
        return text.encode("utf-8")
    if kind == "exp":
        pairs = [ln.split("=", 1) for ln in text.splitlines() if "=" in ln]
        s = "&".join(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in pairs) + "&"
        return base64.b64encode(s.encode("utf-8"))
    out = io.BytesIO()
    if kind == "tar":
        with tarfile.open(fileobj=io.BytesIO(orig)) as src, tarfile.open(fileobj=out, mode="w") as dst:
            for m in src.getmembers():
                data = src.extractfile(m).read() if m.isfile() else None
                if m.name.rsplit("/", 1)[-1] == "Entities.xml":
                    data = text.encode("utf-8")
                    m.size = len(data)
                dst.addfile(m, io.BytesIO(data) if data is not None else None)
    else:
        with zipfile.ZipFile(io.BytesIO(orig)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
            n = next(x for x in src.namelist() if x.lower().endswith(".cfg"))
            for i in src.infolist():
                dst.writestr(i, text.encode("utf-8") if i.filename == n else src.read(i.filename))
    return out.getvalue()


def _lines(text):
    lines = text.splitlines(keepends=True)
    offs, p = [], 0
    for ln in lines:
        offs.append(p)
        p += len(ln)
    return lines, offs


def _unq(s):
    s = s.strip()
    if len(s) > 1 and s[0] == s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


def fgt_blocks(text):
    """Every edit ... next block: {section, name, start, end} (section = the nearest config above it)."""
    out, stack = [], []
    lines, offs = _lines(text)
    for ln, pos in zip(lines, offs):
        s = ln.strip()
        if s.startswith("config "):
            stack.append(("c", s[7:]))
        elif s == "end":
            while stack and stack[-1][0] != "c":       # an unclosed edit: close it with its config
                stack.pop()
            if stack:
                stack.pop()
        elif s.startswith("edit "):
            sec = next((x[1] for x in reversed(stack) if x[0] == "c"), "")
            vd = next((x[1] for x in stack if x[0] == "e" and x[3] == "vdom"), "")    # inside which VDOM
            stack.append(("e", _unq(s[5:]), pos, sec, vd))
        elif s == "next" and stack and stack[-1][0] == "e":
            _, n, st, sec, vd = stack.pop()
            out.append({"section": sec, "name": n, "start": st, "end": pos + len(ln), "vdom": vd})
    return out


def _fgt(text, name, hint):
    secs = FGT_HINTS.get(hint, ())
    blocks = [b for b in fgt_blocks(text) if b["section"] != "vdom"]       # `config vdom` / `edit root` is never an item
    hit = [b for b in blocks if b["name"] == name and (not secs or b["section"] in secs)]
    if not hit and secs:
        hit = [b for b in blocks if b["name"] == name]
    if hint == "ips":                                   # a tunnel shows its phase 2 selectors too
        p1 = re.compile(r'^\s*set phase1name "?' + re.escape(name) + r'"?\s*$', re.M)
        hit += [b for b in blocks if b["section"] == "vpn ipsec phase2-interface" and b not in hit and p1.search(text, b["start"], b["end"])]
    # the same name in two VDOMs is two places: the section says which, so a save never merges them
    return [(b["start"], b["end"], b["section"] + (f" (VDOM {b['vdom']})" if b["vdom"] else "")) for b in hit]


def _indent(ln):
    return len(ln) - len(ln.lstrip(" \t"))


def _block(lines, offs, i, total):
    j = i + 1
    while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > _indent(lines[i])):
        j += 1
    while j > i + 1 and not lines[j - 1].strip():
        j -= 1
    return offs[i], offs[j] if j < len(lines) else total


def _cli(text, name, line, pan_set, deep=4):
    """Line-oriented configs (ASA, Huawei, SonicWall CLI, PAN-OS set): the line that defines the item plus what is
    indented under it. A definition names the item early on its line; references sit deeper or later."""
    lines, offs = _lines(text)
    if line and 0 < line <= len(lines):
        return [_block(lines, offs, line - 1, len(text)) + ("",)]
    pat = re.compile(r'(?:^|\s)("?)' + re.escape(name) + r'\1(?=\s|$)')
    cands = []
    for i, ln in enumerate(lines):
        m = pat.search(ln)
        if not m or ln.lstrip().startswith(("!", "#", ":")) and not ln.strip().startswith("#config"):
            continue
        before = ln[:m.start()].split()
        if pan_set:
            if len(before) > deep or "rulebase" in before and before[-1] != "rules":
                continue
        elif len(before) > 3:
            continue
        cands.append(i)
    if not cands:                                        # e.g. ASA "nameif outside": the block it sits in
        for i, ln in enumerate(lines):
            if pat.search(ln) and _indent(ln) and len(ln[:pat.search(ln).start()].split()) <= 1:
                k = i
                while k > 0 and _indent(lines[k]) >= _indent(ln):
                    k -= 1
                return [_block(lines, offs, k, len(text)) + ("",)]
        return []
    low = min(_indent(lines[i]) for i in cands)
    return [_block(lines, offs, i, len(text)) + ("",) for i in cands if _indent(lines[i]) == low]


_TAG = re.compile(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<!.*?>|<(/?)([\w:.-]+)([^>]*?)(/?)>", re.S)


def _xml(text, name):
    """PAN-OS XML: the <entry name="..."> nearest the top; Sophos: the entity (root child) whose <Name> is the item."""
    esc = {name, html.escape(name, quote=False), html.escape(name, quote=True)}
    attr = re.compile(r'\bname\s*=\s*(["\'])(' + "|".join(re.escape(e) for e in esc) + r')\1')
    stack, hits = [], []
    for m in _TAG.finditer(text):
        close, tag, attrs, selfc = m.groups()
        if not tag:
            continue
        if close:
            if not stack:
                continue
            t, st, at, d = stack.pop()
            if attr.search(at):
                hits.append((d, st, m.end()))
            elif d == 1:
                nm = re.search(r"<Name>(.*?)</Name>", text[st:m.end()], re.S)
                if nm and nm.group(1).strip() in esc:
                    hits.append((d, st, m.end()))
        elif selfc:
            if attr.search(attrs):
                hits.append((len(stack), m.start(), m.end()))
        else:
            stack.append((tag, m.start(), attrs, len(stack)))
    if not hits:
        return []
    low = min(h[0] for h in hits)
    return [(s, e, "") for d, s, e in sorted(hits, key=lambda h: h[1]) if d == low][:1 if low > 1 else None]


def _exp(text, name):
    """SonicWall .exp: every key_N=... line of the object whose value is the name (same key family, same N)."""
    lines, offs = _lines(text)
    for ln in lines:
        m = re.match(r"([a-z]+)\w*?_(\d+)=(.*)$", ln.rstrip("\n"))
        if m and urllib.parse.unquote(m.group(3)) == name:
            fam, n = m.group(1), m.group(2)
            keep = re.compile(re.escape(fam) + r"\w*?_" + n + "=")
            return [(o, o + len(x), "") for x, o in zip(lines, offs) if keep.match(x)]
    return []


def uses(text, terms):
    """Lines holding every term as a word: where Ark took an object it made itself (an ASA inline host or port)."""
    terms = [t for t in terms if t][:5]
    if not terms:
        return []
    pats = [re.compile(r"(?<![\w.:/-])" + re.escape(t) + r"(?![\w.:/-])") for t in terms]
    lines, offs = _lines(text)
    return [(o, o + len(ln), "") for ln, o in zip(lines, offs) if all(p.search(ln) for p in pats)][:40]


def _whole_lines(text, spans):
    out = []
    for s, e, sec in spans:
        ls = text.rfind("\n", 0, s) + 1
        s = ls if not text[ls:s].strip() else s
        if e < len(text) and text[e - 1] != "\n":
            nl = text.find("\n", e)
            e = nl + 1 if nl >= 0 and not text[e:nl].strip() else e
        out.append((s, e, sec))
    return out


def find(text, kind, vendor, name, hint="", line=None):
    """[(start, end, section)] of the item in the editable text, file order, never overlapping."""
    name = str(name or "")
    if not name and not line:
        return []
    if kind == "exp" or vendor == "sonicwall" and re.match(r"\s*[A-Za-z_]\w*=", text):    # .exp, or its decoded pairs
        spans = _exp(text, name)
    elif vendor == "fortigate":
        spans = _fgt(text, name, hint)
    elif text.lstrip("﻿ \r\n").startswith("<"):
        spans = _xml(text, name) if not line else []
        spans = spans or (_cli(text, name, line, False) if line else [])
    else:
        spans = _cli(text, name, line, vendor == "paloalto")
        if not spans and vendor == "paloalto" and not line:     # set network interface ethernet ethernet1/2 layer3 units ...
            spans = _cli(text, name, None, True, 8)
    spans = sorted(set(_whole_lines(text, spans)))
    out = []
    for s in spans:
        if not out or s[0] >= out[-1][1]:
            out.append(s)
    return out


def _split_edits(new):
    """FortiGate edit text -> its edit ... next blocks (split where an edit line sits at the first line's indent)."""
    lines = new.splitlines(keepends=True)
    if not lines:
        return []
    ind = _indent(lines[0])
    out = []
    for ln in lines:
        if ln.strip().startswith("edit ") and _indent(ln) == ind or not out:
            out.append("")
        out[-1] += ln
    return out


def apply(text, spans, old, new):
    """Edited text in place of the spans. old must still match. Spans of one section: all removed, the new text where the
    first one was. Spans of several sections (an address and an address6, a tunnel's phase 1 and phase 2): each edit block
    goes back to its own place, so the block count must stay the same."""
    if "".join(text[s:e] for s, e, *_ in spans) != old:
        raise ValueError("The file changed since this item was opened. Open it again.")
    if new == old:
        return text
    if new and not new.endswith("\n"):
        new += "\n"
    secs = {x[2] for x in spans if len(x) > 2}
    parts = [new] + [""] * (len(spans) - 1)
    if len(secs) > 1:
        parts = _split_edits(new)
        if len(parts) != len(spans):
            raise ValueError(f"These lines come from {len(spans)} places in the file ({', '.join(sorted(secs))}): keep "
                             f"{len(spans)} edit blocks, or open the items one by one.")
    out, last = [], 0
    for k, (s, e, *_) in enumerate(spans):
        out += [text[last:s], parts[k]]
        last = e
    out.append(text[last:])
    return "".join(out)


def strip_admin_passwords(text):
    """FortiGate: every set password / old-password line under config system admin removed -> (text, admins changed)."""
    blocks = [b for b in fgt_blocks(text) if b["section"] == "system admin"]
    pw = re.compile(r"^[ \t]*set (?:password|old-password) .*\n?", re.M)
    out, last, n = [], 0, 0
    for b in blocks:
        body = text[b["start"]:b["end"]]
        new = pw.sub("", body)
        n += new != body
        out += [text[last:b["start"]], new]
        last = b["end"]
    out.append(text[last:])
    return "".join(out), n


def _selftest():
    fg = ('#config-version=FG100E-7.0.19\nconfig system admin\n    edit "admin"\n        set accprofile "super_admin"\n'
          '        set password ENC SH2abc\n    next\nend\nconfig firewall address\n    edit "web 1"\n        set subnet 10.0.0.1 255.255.255.255\n'
          '    next\nend\nconfig vpn ipsec phase2-interface\n    edit "p2"\n        set phase1name "T1"\n    next\nend\n')
    sp = find(fg, "plain", "fortigate", "web 1", "ad")
    assert len(sp) == 1 and fg[sp[0][0]:sp[0][1]].startswith('    edit "web 1"') and fg[sp[0][0]:sp[0][1]].endswith("next\n")
    old = fg[sp[0][0]:sp[0][1]]
    t2 = apply(fg, sp, old, old.replace("10.0.0.1", "10.0.0.2"))
    assert "10.0.0.2" in t2 and t2.count("edit") == fg.count("edit")
    t3, n = strip_admin_passwords(fg)
    assert n == 1 and "set password" not in t3 and 'set accprofile "super_admin"' in t3
    asa = "object network WEB\n host 10.0.0.1\nobject-group network G\n network-object object WEB\naccess-list A extended permit ip any object WEB\n"
    sp = find(asa, "plain", "asa", "WEB")
    assert len(sp) == 1 and asa[sp[0][0]:sp[0][1]] == "object network WEB\n host 10.0.0.1\n"
    pan = "set address WEB ip-netmask 10.0.0.1/32\nset address WEB description x\nset rulebase security rules R1 destination WEB\n"
    assert [pan[s:e] for s, e, _ in find(pan, "plain", "paloalto", "WEB")] == ["set address WEB ip-netmask 10.0.0.1/32\n", "set address WEB description x\n"]
    sx = "<Configuration>\n<IPHost transactionid=\"\">\n  <Name>WEB</Name>\n  <IPAddress>10.0.0.1</IPAddress>\n</IPHost>\n<FirewallRule><Name>R</Name><Host>WEB</Host></FirewallRule>\n</Configuration>\n"
    sp = find(sx, "plain", "sophos", "WEB")
    assert len(sp) == 1 and sx[sp[0][0]:sp[0][1]].startswith("<IPHost") and "10.0.0.1" in sx[sp[0][0]:sp[0][1]]
    raw = base64.b64encode(b"addrObjId_1=WEB&addrObjIp1_1=10.0.0.1&addrObjId_2=DB&")
    t, k = as_text(raw)
    assert k == "exp" and [t[s:e] for s, e, _ in find(t, k, "sonicwall", "WEB")] == ["addrObjId_1=WEB\n", "addrObjIp1_1=10.0.0.1\n"]
    assert as_text(to_raw(t.replace("10.0.0.1", "10.0.0.9"), k, raw))[0] == t.replace("10.0.0.1", "10.0.0.9")


if __name__ == "__main__":
    _selftest()
    print("snippet ok")
