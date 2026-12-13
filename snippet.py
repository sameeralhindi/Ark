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
    "mr": ("firewall policy", "firewall policy6"),       # model rule row: found by its policy id, in these sections only
    "ad4": ("firewall address",), "ad6": ("firewall address6",),          # the address row's family (the page sends it)
    "sc": ("firewall schedule onetime", "firewall schedule recurring", "firewall schedule group"),
    "as": ("user ldap", "user radius", "user tacacs+"), "ce": ("vpn certificate local", "vpn certificate ca"),
    "ce:local": ("vpn certificate local",), "ce:CA": ("vpn certificate ca",),
    # nested edits: "parent > section" (sdm by its seq, sdr by its id, sslr by its place in the list: the page sends alt)
    "sdm": ("system sdwan > members", "system virtual-wan-link > members"), "sdr": ("system sdwan > service", "system virtual-wan-link > service"),
    "sdh": ("system sdwan > health-check", "system virtual-wan-link > health-check"),
    "sslr": ("vpn ssl settings > authentication-rule",), "bgpn": ("router bgp > neighbor",), "ospfa": ("router ospf > area",),
}


def _enc(b):
    """The file's own encoding, so a save writes every byte it did not change back as it was."""
    try:
        b.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        return "latin-1"


def _decode(b):
    return b.decode(_enc(b))


def _tar_member(t):
    """The member sophos.py reads: a regular file named Entities.xml (any case), at most 512 MB."""
    m = next((x for x in t.getmembers() if x.isfile() and x.name.replace("\\", "/").rsplit("/", 1)[-1].lower() == "entities.xml"), None)
    if m is None or m.size > 512 * 1024 * 1024:
        raise ValueError("No Entities.xml inside that .tar file.")
    return m


def _zip_member(z):
    """The member huawei.py reads: the first .cfg or .txt (else the first member), under 64 MB."""
    names = [n for n in z.namelist() if n.lower().endswith((".cfg", ".txt"))] or z.namelist()
    if not names or z.getinfo(names[0]).file_size >= 64 * 2 ** 20:
        raise ValueError("No .cfg file inside that .zip file.")
    return names[0]


_BRK = re.compile(r"[\\\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")


def _exp_line(p):
    """One .exp pair as a text line; a value holding a line break (%0D%0A) shows it as \\r \\n (a backslash doubled),
    so it stays one line and to_raw can put the break back."""
    v = urllib.parse.unquote(p)
    if len(v.splitlines()) > 1 or v.splitlines(keepends=True) != v.splitlines():
        k, _, v = v.partition("=")
        v = k + "=" + _BRK.sub(lambda m: {"\\": "\\\\", "\r": "\\r", "\n": "\\n"}.get(m.group(), f"\\u{ord(m.group()):04x}"), v)
    return v


def _exp_unesc(v):
    return re.sub(r"\\(\\|r|n|u[0-9a-fA-F]{4})", lambda m: {"\\": "\\", "r": "\r", "n": "\n"}.get(m.group(1)) or chr(int(m.group(1)[1:], 16)), v)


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
            return _decode(t.extractfile(_tar_member(t)).read()), "tar"
    if raw[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            return _decode(z.read(_zip_member(z))), "zip"
    s = _exp_b64(raw)
    if s is not None:
        return "\n".join(_exp_line(p) for p in s.split("&") if p) + "\n", "exp"
    return _decode(raw), "plain"


_CAP = 200 * 2 ** 20          # all members of a .tar / .zip together, uncompressed


def to_raw(text, kind, orig):
    """Edited text back into the upload's own container."""
    if kind == "plain":
        return text.encode(_enc(orig))
    if kind == "exp":
        s0 = _exp_b64(orig) or ""
        back, esc = {}, set()
        for p in s0.split("&"):
            ln = _exp_line(p)
            back.setdefault(ln, p)                       # an unchanged line goes back as its original pair, byte for byte
            if ln != urllib.parse.unquote(p):
                esc.add(ln.split("=", 1)[0])             # keys shown with \\r \\n escapes
        pairs = []
        for ln in text.splitlines():
            if ln in back and ln:
                pairs.append(back[ln])
            elif "=" in ln:
                k, v = ln.split("=", 1)
                pairs.append(f"{k}={urllib.parse.quote(_exp_unesc(v) if k in esc else v, safe='')}")
        s = "&".join(pairs) + ("&" if s0.endswith("&") or not s0 else "")
        return orig if s == s0 else base64.b64encode(s.encode("utf-8"))
    out, cap = io.BytesIO(), _CAP                        # every member is read back in: refuse a bomb before reading
    if kind == "tar":
        with tarfile.open(fileobj=io.BytesIO(orig)) as src, tarfile.open(fileobj=out, mode="w") as dst:
            mem = _tar_member(src)
            if sum(m.size for m in src.getmembers() if m.isfile()) > cap:
                raise ValueError("That .tar holds over 200 MB: it can't be rewritten here.")
            for m in src.getmembers():
                data = src.extractfile(m).read() if m.isfile() else None
                if m is mem:
                    data = text.encode(_enc(data))
                    m.size = len(data)
                dst.addfile(m, io.BytesIO(data) if data is not None else None)
    else:
        with zipfile.ZipFile(io.BytesIO(orig)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
            n = _zip_member(src)
            if any(i.file_size >= 64 * 2 ** 20 for i in src.infolist()) or sum(i.file_size for i in src.infolist()) > cap:
                raise ValueError("That .zip holds a file over 64 MB or over 200 MB in all: it can't be rewritten here.")
            for i in src.infolist():
                d = src.read(i.filename)
                dst.writestr(i, text.encode(_enc(d)) if i.filename == n else d)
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
            path = " > ".join([x[1] for x in stack if x[0] == "c"][-2:])               # "system sdwan > members"
            stack.append(("e", _unq(s[5:]), pos, sec, vd, stack[:1] == [("c", "global")], path))   # or under config global
        elif s == "next" and stack and stack[-1][0] == "e":
            _, n, st, sec, vd, gl, path = stack.pop()
            out.append({"section": sec, "name": n, "start": st, "end": pos + len(ln), "vdom": vd, "global": gl, "path": path})
    return out


def _nest(b):
    """The block's section; a nested edit names its parents ("system sdwan > members"), never config global / vdom."""
    p = [x for x in b["path"].split(" > ") if x not in ("global", "vdom")]
    return " > ".join(p) if len(p) > 1 else b["section"]


def _fgt(text, name, hint):
    pf = hint.startswith(("pf:", "as:"))                 # a profile / auth server row: its kind is its section
    secs = (hint[3:],) if pf else FGT_HINTS.get(hint, ())
    blocks = [b for b in fgt_blocks(text) if b["section"] != "vdom"]       # `config vdom` / `edit root` is never an item
    if hint == "sslr":                                   # shortcut: the summary rule rows carry no id, so the Nth rule; first VDOM's list
        rules = [b for b in blocks if b["path"] in secs]
        hit = [rules[int(name) - 1]] if name.isdigit() and 0 < int(name) <= len(rules) else []
    else:
        hit = [b for b in blocks if b["name"] == name and (not secs or b["section"] in secs or b["path"] in secs)]
    if not hit and secs and not pf and not name.isdigit() and " > " not in secs[0]:    # never every `edit 1` of the file
        hit = [b for b in blocks if b["name"] == name]
    if hint == "ips":                                   # a tunnel shows its phase 2 selectors too
        p1 = re.compile(r'^\s*set phase1name "?' + re.escape(name) + r'"?\s*$', re.M)
        hit += [b for b in blocks if b["section"] == "vpn ipsec phase2-interface" and b not in hit and p1.search(text, b["start"], b["end"])]
    # the same name in two VDOMs is two places: the section says which (VDOM X / global), so a save never merges them
    return [(b["start"], b["end"], _nest(b) + (f" (VDOM {b['vdom']})" if b["vdom"] else " (global)" if b["global"] else ""))
            for b in hit]


def _indent(ln):
    return len(ln) - len(ln.lstrip(" \t"))


def _block(lines, offs, i, total):
    j = i + 1
    while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > _indent(lines[i])):
        j += 1
    while j > i + 1 and not lines[j - 1].strip():
        j -= 1
    return offs[i], offs[j] if j < len(lines) else total


def _cli(text, name, pan_set, deep=4, keep=None, want=None):
    """Line-oriented configs (ASA, Huawei, SonicWall CLI, PAN-OS set): the line that defines the item plus what is
    indented under it. A definition names the item early on its line; references sit deeper or later."""
    lines, offs = _lines(text)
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
        if keep is None or keep(ln):
            cands.append(i)
    if not cands and keep is not None:
        return []
    if not cands:                                        # e.g. ASA "nameif outside": the block it sits in
        for i, ln in enumerate(lines):
            if pat.search(ln) and _indent(ln) and len(ln[:pat.search(ln).start()].split()) <= 1:
                k = i
                while k > 0 and _indent(lines[k]) >= _indent(ln):
                    k -= 1
                return [_block(lines, offs, k, len(text)) + ("",)]
        return []
    blks = [(i, _block(lines, offs, i, len(text))) for i in cands]
    blks = [(i, b) for i, b in blks if want is None or want(*b)]     # rule / not a rule, before the lowest indent is picked
    low = min((_indent(lines[i]) for i, _ in blks), default=0)
    return [b + ("",) for i, b in blks if _indent(lines[i]) == low]


_TAG = re.compile(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<!.*?>|<(/?)([\w:.-]+)([^>]*?)(/?)>", re.S)


def _xml(text, name, want=None):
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
    hits = [h for h in hits if want is None or want(h[1], h[2])]      # rule / not a rule, before the lowest depth is picked
    if not hits:
        return []
    low = min(h[0] for h in hits)
    return [(s, e, "") for d, s, e in sorted(hits, key=lambda h: h[1]) if d == low][:1 if low > 1 else None]


_NAMEKEY = re.compile(r"([A-Za-z]\w*?)(?:Id|Name|_name)_(\d+)=(.*)$")     # addrObjId_N, policyName_N, iface_name_N ...


def _exp(text, name, hint=""):
    """SonicWall .exp: every key_N=... line of the object whose name key (..Id_N / ..Name_N / iface_name_N, never a type
    or flag field) holds the name. Family = the name key's prefix (addrObj, addrObjV6, svcObj ...), the longest that fits;
    a V6 key (policyActionV6_N) is never in a v4 family. Rules (hint mr) match policy name keys only, other rows never."""
    lines, offs = _lines(text)
    keys = [re.match(r"([A-Za-z]\w*?)_(\d+)=", x) for x in lines]
    named = [_NAMEKEY.match(x.rstrip("\r\n")) for x in lines]
    fams = {m.group(1) for m in named if m}

    def fam(k):
        return max((f for f in fams if k.startswith(f) and ("V6" in k) == ("V6" in f)), key=len, default=None)

    for m in named:
        if m and (hint == "mr") == m.group(1).startswith("policy") and urllib.parse.unquote(m.group(3)) == name:
            f, n = m.group(1), m.group(2)
            return [(o, o + len(x), "") for x, o, k in zip(lines, offs, keys) if k and k.group(2) == n and fam(k.group(1)) == f]
    m = re.fullmatch(r"(v6-)?(\d+)", name) if hint == "mr" else None    # a rule with no name: its id (N or v6-N) is its index
    if m:
        return [(o, o + len(x), "") for x, o, k in zip(lines, offs, keys)
                if k and k.group(2) == m.group(2) and k.group(1).startswith("policy") and ("V6" in k.group(1)) == bool(m.group(1))]
    return []


def asa_ace(text, rid):
    """ASA rule id ACL:N (or ACL@iface:N) -> the access-list line asa.py numbered N: entries of that ACL counted in file
    order, remarks included, an explicit 'line N' taken as is; a remark is never a rule."""
    acl, _, n = str(rid).rpartition(":")
    acl = acl.split("@")[0]
    if not acl or not n.isdigit():
        return []
    lines, offs = _lines(text)
    cnt = 0
    for ln, o in zip(lines, offs):
        t = ln.split()
        if t[:2] == ["ipv6", "access-list"]:
            t = t[1:]
        if len(t) < 3 or t[0] != "access-list" or t[1] != acl or ln[:1].isspace():
            continue
        cnt += 1
        rest = t[2:]
        k = cnt
        if rest[0] == "line" and len(rest) > 2 and rest[1].isdigit():
            k, rest = int(rest[1]), rest[2:]
        if k == int(n):
            return [] if rest[0] == "remark" else [(o, o + len(ln), "")]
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


def _is_rule(text, s, e, vendor):
    head = text[s:e].lstrip()
    if head.startswith("<"):
        if vendor == "sophos":
            return bool(re.match(r"<FirewallRule\b", head))
        return text.rfind("<rules>", 0, s) > text.rfind("</rules>", 0, s)     # PAN-OS XML: an entry inside <rules>
    if vendor == "huawei":
        return head.startswith("rule name ")
    first = head.split("\n", 1)[0]
    if first.rstrip().endswith("{"):                    # PAN-OS brace: a block right inside a `rules {` block
        ls = text.rfind("\n", 0, s) + 1
        ind = _indent(text[ls:e])
        up = next((ln for ln in reversed(text[:ls].splitlines()) if ln.strip() and _indent(ln) < ind), "")
        return up.strip() == "rules {"
    return " rules " in first                                               # PAN-OS set: ... rulebase security rules NAME


def find(text, kind, vendor, name, hint=""):
    """[(start, end, section)] of the item in the editable text, file order, never overlapping; spans of a line
    vendor (section "") that touch are one span."""
    name = str(name or "")
    if not name:
        return []
    if kind == "exp" or vendor == "sonicwall" and re.match(r"\s*[A-Za-z_]\w*=", text):    # .exp, or its decoded pairs
        spans = _exp(text, name, hint)
    elif vendor == "fortigate":
        spans = _fgt(text, name, hint)
    else:      # a rule row finds a rule, never an object of the same name; any other row never a rule
        want = (lambda s, e: _is_rule(text, s, e, vendor) == (hint == "mr")) if vendor in ("huawei", "paloalto", "sophos") else None
        if text.lstrip("﻿ \r\n").startswith("<"):
            spans = _xml(text, name, want)
        else:
            keep = (lambda ln: ln.lstrip().startswith("rule name ")) if hint == "mr" and vendor == "huawei" else None
            spans = _cli(text, name, vendor == "paloalto", keep=keep, want=want)
            if not spans and vendor == "paloalto":     # set network interface ethernet ethernet1/2 layer3 units ...
                spans = _cli(text, name, True, 8, want=want)
    spans = sorted(set(_whole_lines(text, spans)))
    out = []
    for s in spans:
        if out and s[0] == out[-1][1] and s[2] == out[-1][2] == "":
            out[-1] = (out[-1][0], s[1], "")
        elif not out or s[0] >= out[-1][1]:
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
    """Edited text in place of the spans. old must still match. Text is never moved between places: with several spans,
    FortiGate puts each edit block back in its own place (same block count); line vendors give each span back as many
    lines as it had (same total line count), else refuse. Empty text deletes every span."""
    if "".join(text[s:e] for s, e, *_ in spans) != old:
        raise ValueError("The file changed since this item was opened. Open it again.")
    if new == old:
        return text
    if new and not new.endswith("\n"):
        new += "\n"
    secs = {x[2] for x in spans if len(x) > 2 and x[2]}
    parts = [new] + [""] * (len(spans) - 1)
    if len(spans) > 1 and new and secs:
        parts = _split_edits(new)
        if len(parts) != len(spans):
            raise ValueError(f"These lines come from {len(spans)} places in the file ({', '.join(sorted(secs))}): keep "
                             f"{len(spans)} edit blocks, or open the items one by one.")
    elif len(spans) > 1 and new:
        cnt = [len(text[s:e].splitlines()) for s, e, *_ in spans]
        lines = new.splitlines(keepends=True)
        if len(lines) != sum(cnt):
            raise ValueError(f"These lines are in {len(spans)} places ({' + '.join(map(str, cnt))} lines): keep "
                             f"{sum(cnt)} lines, or edit the file on the box.")
        parts, k = [], 0
        for c in cnt:                                    # each place gets back as many lines as it had
            parts.append("".join(lines[k:k + c]))
            k += c
    out, last = [], 0
    for k, (s, e, *_) in enumerate(spans):
        out += [text[last:s], parts[k]]
        last = e
    out.append(text[last:])
    return "".join(out)


def xml_error(text):
    """Why edited Sophos / PAN-OS XML would not read ("" when fine): the readers do not raise, they read nothing."""
    import xml.etree.ElementTree as ET
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):          # refused unparsed, as the readers do (XXE)
        return "the XML has a DOCTYPE/ENTITY declaration"
    try:
        ET.fromstring(text.lstrip("\ufeff"))
    except ET.ParseError as e:
        return f"not valid XML ({e})"
    return ""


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
    assert [pan[s:e] for s, e, _ in find(pan, "plain", "paloalto", "WEB")] == ["set address WEB ip-netmask 10.0.0.1/32\nset address WEB description x\n"]   # touching lines: one span
    sx = "<Configuration>\n<IPHost transactionid=\"\">\n  <Name>WEB</Name>\n  <IPAddress>10.0.0.1</IPAddress>\n</IPHost>\n<FirewallRule><Name>R</Name><Host>WEB</Host></FirewallRule>\n</Configuration>\n"
    sp = find(sx, "plain", "sophos", "WEB")
    assert len(sp) == 1 and sx[sp[0][0]:sp[0][1]].startswith("<IPHost") and "10.0.0.1" in sx[sp[0][0]:sp[0][1]]
    raw = base64.b64encode(b"addrObjId_1=WEB&addrObjIp1_1=10.0.0.1&addrObjId_2=DB&")
    t, k = as_text(raw)
    assert k == "exp" and [t[s:e] for s, e, _ in find(t, k, "sonicwall", "WEB")] == ["addrObjId_1=WEB\naddrObjIp1_1=10.0.0.1\n"]
    assert as_text(to_raw(t.replace("10.0.0.1", "10.0.0.9"), k, raw))[0] == t.replace("10.0.0.1", "10.0.0.9")


if __name__ == "__main__":
    _selftest()
    print("snippet ok")
