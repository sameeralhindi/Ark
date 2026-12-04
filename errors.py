"""What the new box said when Ark's output was loaded -> the output line and object it refused, a cause and a fix.

parse(vendor, text, files, ledger=()) -> [Err]
  vendor  "fortigate" | "paloalto" | "asa" | "sophos" | "huawei" | "sonicwall"
  text    the box's answer: a pasted console session (echoed commands + errors), FortiGate
          'diagnose debug config-error-log read', a PAN-OS commit/validate result, a Sophos API/import response
  files   the output files Ark produced, [{name, content}] (bytes contents such as the Sophos .tar are skipped);
          a line in both a numbered part and the combined script is matched to the part
  ledger  optional: migrate.run()'s ledger rows; a missing object Ark left out or renamed gets its row in the fix
Err = {level: error|warning|info|unmatched, raw: the box's lines ("\\n"-joined), line: int|None (1-based, in file),
       file: str, command: the refused command (the output line when found, else as echoed/rebuilt), kind: rule|address|
       addr_group|service|svc_group|nat|route|interface|zone|vpn|schedule|other|"", name: object name on the box,
       reason, fix, mark: Ark's own Error/Warning mark(s) right above that object ("" if none)}
A console echo is matched to the output in paste order (so the n-th 'edit 0' or 'quit' is the right one); errors attach
to the command echoed before them. Lines that are neither a known error, an echo of the output nor known progress text
are kept as level "unmatched" (never dropped). Pre-shared keys, passwords, hashes and ENC blobs are masked in every
field, also where the box repeats the value ('before 'X'').
Formats and sources: docs/research/device-errors.md.
"""
import html, re
import names

VENDORS = ("fortigate", "paloalto", "asa", "sophos", "huawei", "sonicwall")

# Echoed command after the box's prompt: 'FGT (policy) # set ...', 'asa(config)# ...', '[USG-policy-security] ...',
# 'admin@PA-VM# set ...', 'config(C0EAE4)# ...' / 'admin@C0EAE4> configure'.
PROMPT = {"fortigate": r"[\w.\-]+(?: \([^)]*\))? [#$] ?(.*)",
          "asa": r"[\w.\-/]+(?:\([^)]*\))?[#>] ?(.*)",
          "huawei": r"(?:HRP_[MS])?[<\[][^\]>]*[\]>] ?(.*)",
          "paloalto": r"[\w.\-]+@[\w.\-()]+[#>] ?(.*)",
          "sonicwall": r"(?:[\w.\-@]*\([^)]*\)#|[\w.\-]+@[\w.\-]+>) ?(.*)",
          "sophos": r"(?!)"}
PROMPT = {k: re.compile(v) for k, v in PROMPT.items()}
# The box's own error/warning lines (first line of a block); later lines of the block are taken as they come.
ERR = {"fortigate": r"(?i)return code -?\d+|parse error|not found in datasource|node_check_object|must be set|"
                    r"object check|\berror\b|\bfail",
       "asa": r"(?i)^((ERROR|WARNING|INFO):|%)",
       "huawei": r"(?i)^(Error|Warning|Info):",
       "paloalto": r"(?i)^(Invalid syntax|Server error|Unknown command|\W*(Error|Warning):)",
       "sonicwall": r"(?i)^(%|Error\b|E_[A-Z_]+)",
       "sophos": r"(?!)"}
ERR = {k: re.compile(v) for k, v in ERR.items()}
GENERIC = re.compile(r"(?i)\b(error|fail(ed|ure)?|invalid|not found|does ?n[o']t exist|already exists?|duplicate|"
                     r"not allowed|not supported|refused|denied|conflict|exceed)")
NOISE = re.compile(r"(?i)^([-=.*\s]+|\[edit[^\]]*\]|commit job \d+.*|validation job \d+.*|[.\d%\s]+|"
                   r"configuration committed successfully.*|validation succeeded.*|entering configuration mode.*|"
                   r"exiting configuration mode.*|use ctrl\+c.*|validation errors?:|details:|\(module: \w+\)|"
                   r"cryptochecksum.*|\[ok\]|building configuration.*|\d+ bytes copied.*|enter system view.*|"
                   r".*continue\? ?\[y/n\].*|now saving.*|save the configuration successfully.*|"
                   r"%?\s*(applying changes|changes (made|committed|applied)|no changes).*|<\?xml.*|"
                   r"(</?[\w:]+(?:\s[^>]*)?/?>\s*)+)$")       # \s: no backtracking between name and attributes
CARET = re.compile(r"^\s*\^\s*$")
LEVEL = re.compile(r"(?i)^\W*(warning|info)\b")
FGT_LOG = re.compile(r'^(?:>>>\s*)?(?P<cmd>"?[\w-]+"(?:\s*"[^"]*")*)\s*@\s*(?P<path>[^\s:]*):\s*(?P<msg>.*\S)')
# keyword, optional type token ('password 7 X', 'pre-shared-key cipher X', 'psksecret ENC X'), then the secret itself;
# also the quoted config-error-log form '"psksecret" "X"'
MASK = re.compile(r'(?i)\b(psksecret|pre-shared-key|password|passwd|passphrase|shared-secret|secret|phash|psk)("?\s+"?)'
                  r'((?:(?:[05789]|cipher|simple|irreversible-cipher|encrypted|hex|key|ENC)"?\s+"?)?)("[^"]*"|[^\s"]+)'
                  r'|\bENC\s+\S+|<(PSK|Password|PreSharedKey|Secret)>[^<]*')
MARK = re.compile(r"^\s*(?:#|!|<!--)\s*(?:Ark:\s*)?(Error|Warning):\s*(.*?)\s*(?:-->)?\s*$", re.I)
GONE = re.compile(r"not written|not converted|not created|cannot be written|could not be written|left out", re.I)
OTHER = re.compile(r"(Address|Service|VIP|Route|Zone|IPsec|NAT|Rule|Interface|Schedule|Policy)\b")

N = r'(?P<n>"[^"]+"|\S+)'
HEAD = {   # (pattern on the object's first line, kind); n = the name
    "asa": [(rf"object network {N}", "address"), (rf"object service {N}", "service"),
            (rf"object-group network {N}", "addr_group"), (rf"object-group service {N}", "svc_group"),
            (rf"access-list {N}", "rule"), (rf"access-group {N}", "rule"), (rf"interface {N}", "interface"),
            (r"nat \((?P<n>[^)]+)\)", "nat"), (r"route (?P<n>\S+ \S+ \S+)", "route"), (rf"time-range {N}", "schedule"),
            (rf"(?:tunnel-group|crypto map|group-policy) {N}", "vpn"), (r"crypto\b", "vpn")],
    "huawei": [(rf"interface {N}", "interface"), (rf"firewall zone (?:name )?{N}", "zone"),
               (rf"ip address-set {N} type group", "addr_group"), (rf"ip address-set {N}", "address"),
               (rf"ip service-set {N} type group", "svc_group"), (rf"ip service-set {N}", "service"),
               (rf"rule name {N}", "rule"), (rf"nat (?:address-group|server) {N}", "nat"),
               (r"ip route-static (?P<n>\S+ \S+)", "route"), (rf"time-range {N}", "schedule"),
               (rf"(?:ike (?:peer|proposal)|ipsec (?:policy|proposal)|acl number) {N}", "vpn"),
               (r"security-policy", "rule"), (r"nat-policy", "nat")],
    "paloalto": [(rf"set rulebase security rules {N}", "rule"), (rf"set rulebase nat rules {N}", "nat"),
                 (rf"set address-group {N}", "addr_group"), (rf"set address {N}", "address"),
                 (rf"set service-group {N}", "svc_group"), (rf"set service {N}", "service"), (rf"set zone {N}", "zone"),
                 (rf"set network interface (?:ethernet|aggregate-ethernet|tunnel units|vlan units|loopback units) {N}",
                  "interface"),
                 (rf"set network virtual-router \S+ routing-table ip static-route {N}", "route"),
                 (rf"set network (?:ike gateway|tunnel ipsec|ike crypto-profiles \S+) {N}", "vpn"),
                 (rf"set schedule {N}", "schedule")],
    "sonicwall": [(rf"address-object (?:ipv4|ipv6|fqdn|mac) {N}", "address"), (rf"address-group (?:ipv4|ipv6) {N}", "addr_group"),
                  (rf"service-object {N}", "service"), (rf"service-group {N}", "svc_group"), (r"access-rule\b", "rule"),
                  (r"nat-policy\b", "nat"), (r"route-policy\b", "route"), (rf"interface {N}", "interface"),
                  (rf"zone {N}", "zone"), (rf"vpn policy \S+ \S+ {N}", "vpn"), (rf"schedule {N}", "schedule")],
}
HEAD = {k: [(re.compile(p), kind) for p, kind in v] for k, v in HEAD.items()}
FGT_KIND = {"system interface": "interface", "system zone": "zone", "firewall address": "address",
            "firewall addrgrp": "addr_group", "firewall service custom": "service", "firewall service group": "svc_group",
            "firewall policy": "rule", "firewall vip": "nat", "firewall vipgrp": "nat", "firewall ippool": "nat",
            "firewall central-snat-map": "nat", "router static": "route", "vpn ipsec phase1-interface": "vpn",
            "vpn ipsec phase2-interface": "vpn", "firewall schedule recurring": "schedule",
            "firewall schedule onetime": "schedule"}
SOPHOS_KIND = {"IPHost": "address", "FQDNHost": "address", "IPHostGroup": "addr_group", "FQDNHostGroup": "addr_group",
               "Services": "service", "ServiceGroup": "svc_group", "FirewallRule": "rule", "NATRule": "nat",
               "Interface": "interface", "VLAN": "interface", "LAG": "interface", "Alias": "interface", "Zone": "zone",
               "UnicastRoute": "route", "IPSecConnection": "vpn", "VPNIPSecConnection": "vpn", "Schedule": "schedule"}

# (cause, pattern on the box's text, reason, fix); first match wins, so specific causes come first.
CAUSES = [
    ("ref", r"not found in datasource|entry not found|(?:error|code) -3\b|not a valid reference|does ?n[o']t exist|"
            r"unknown object|is not found|no such|can ?not (?:be )?found|^\W*not found\b",
     "{v} does not exist on the box",
     "Make sure {v} exists before this line: paste the parts in README order; if Ark left it out or renamed it (see the "
     "ledger), create it or correct the name, then paste the line again."),
    ("duplicate", r"already exists?|duplicate|same name|same parameter|name (?:is )?already (?:in use|used)|"
                  r"(?:error|code) -(?:5|15)\b",
     "{v} already exists on the box",
     "Same object: skip this line. Another object: rename it in Ark or delete/merge the box's copy, then paste again."),
    ("in_use", r"node_check_object|already (?:used|added|in use|bound|a member|in )|in use|used by|another zone|"
               r"other zone|referred by another|being used|(?:error|code) -(?:23|553)\b|conflicts? with",
     "{v} is already used elsewhere (a zone, switch, another interface or object holds it)",
     "Free it first (take it out of the zone/switch/object that holds it) or map another port, then paste the line "
     "again."),
    ("max", r"maximum number|max(?:imum)? (?:number of )?entries|limit (?:is )?(?:reached|exceeded)|"
            r"maximum limit|(?:error|code) -4\b|table (?:is )?full",
     "the box's table is full",
     "Delete unused entries (Ark: Analyze, merge duplicates, discard unreferenced) or use a model with bigger limits."),
    ("too_long", r"too long|exceeds? (?:the )?max|max(?:imum)? length|invalid length|(?:error|code) -1\b",
     "a name or value is longer than the box allows",
     "Shorten it (Ark writes {vendor} names up to {lim} characters) here and in every line that names it, then paste "
     "again."),
    ("incomplete", r"incomplete command|must be set|empty values?|(?:error|code) -56\b",
     "a required value is missing or the line was cut while pasting",
     "Paste the whole line again (wider terminal; PAN-OS: set cli scripting-mode on) and fill the required field."),
    ("unsupported", r"command parse error|(?:error|code) -61\b|not as expected|invalid input detected|"
                    r"unrecognized command|invalid syntax|not an allowed keyword|unexpected here|no matching command|"
                    r"does not match|not (?:a )?supported|not compatible|unknown command|invalid xml|ambiguous|"
                    r"too many parameters|extra text|"
                    r"(?:error|code) 1\b",
     "the box's firmware does not accept this command or keyword{at}",
     "Check the line with ? on the box (its firmware differs from what Ark wrote for); change the keyword or set it in "
     "the GUI."),
    ("value", r"invalid|value parse error|wrong (?:parameter|type)|(?:error|code) -(?:8|651)\b|validation failed|"
              r"not valid|out of (?:range|bounds)|illegal|overlap",
     "the box refused the value{at}",
     "Check the value (address/mask, port range, name characters, keyword) and any object it names, then paste "
     "again."),
    ("permission", r"permission denied|(?:error|code) -37\b|non config mode|not in config|authentication fail|"
                   r"privilege|not editable|read only",
     "no permission, or not in configuration mode",
     "Use a read-write admin and enter configuration mode (FortiGate: the VDOM; ASA: configure terminal; Huawei: "
     "system-view; PAN-OS: configure), then paste again."),
    ("entity", r"could not be performed on entity",
     "the box refused this entity without saying why",
     "Read the box's /log/apiparser.log (advanced shell) for the field it refused; usual causes: an object, zone or port "
     "it names is missing on this model, or a value this firmware does not take. Fix it in Entities.xml, import again."),
    ("commit", r"commit failed|partially|could not be performed",
     "the box did not apply everything", "Fix the errors listed with it, then commit/import again."),
]
CAUSES = [(c, re.compile(p, re.I), r, f) for c, p, r, f in CAUSES]
VALUE = [re.compile(p) for p in (r"before '([^']+)'", r"for (?:interface-name|name) (\S+)",
                                 r"object(?:-group)? \(?([^\s()]+)\)? does not exist", r"\(([^)\s]+)\) does not exist",
                                 r"'([^'^]+)'", r'"([^"]+)"')]


def _norm(s):
    return " ".join(s.replace('"', "").split())


def _toks(s):
    return [a or b for a, b in re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)', s)]


def _unq(s):
    return html.unescape(s.strip().strip('"'))


def _ind(s):
    return len(s) - len(s.lstrip())


def _mask(s):
    return MASK.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}***" if m.group(1) else
                    ("ENC ***" if m.group(0)[:3].upper() == "ENC" else f"<{m.group(5)}>***"), s)


def _secrets(*lines):
    """The secret values in these command lines, so the box's echo of one ('before 'X'', '"X"') is masked too."""
    out = set()
    for s in lines:
        for m in MASK.finditer(s or ""):
            v = m.group(4) if m.group(1) else m.group(0)[3:] if m.group(0)[:3].upper() == "ENC" else m.group(0).split(">", 1)[1]
            v = v.strip().strip('"')
            if len(v) >= 3:
                out.add(v)
    return out


def _clean(err, sec):
    """Masks every text field of an Err: keyword forms, then each secret value wherever the box repeated it."""
    for k in ("raw", "command", "name", "reason", "fix", "mark"):
        s = _mask(err[k])
        for x in sorted(sec, key=len, reverse=True):
            s = s.replace(x, "***")
        err[k] = s
    return err


def _comment(s):
    return s.lstrip().startswith(("#", "!", "<!--"))


class _Index:
    """The output files, line by line, and where each command line sits (for paste-order matching)."""

    def __init__(self, files, vendor=""):
        files = sorted((f for f in files or () if isinstance(f.get("content"), str)),   # numbered parts before the
                       key=lambda f: not re.match(r"\d", f.get("name", "")))           # combined file: both map to parts
        self.files = [(f.get("name", ""), f["content"].splitlines()) for f in files]
        self.by, self.own, self.cur = {}, {}, (0, -1)
        for fi, (_, lines) in enumerate(self.files):
            stack = []                                   # (indent, name) of the objects this line sits in
            for li, s in enumerate(lines):
                if not s.strip() or _comment(s):
                    continue
                k = _norm(s)
                self.by.setdefault(k, []).append((fi, li))
                if vendor not in ("fortigate", "huawei"):
                    continue
                ind, closes = _ind(s), k in ("next", "quit", "exit")
                own = stack[-1][1] if closes and stack and stack[-1][0] == ind else None   # 'next' ends its 'edit X'
                while stack and stack[-1][0] >= ind:
                    stack.pop()
                n = _owner(vendor, s.strip())
                if n:
                    stack.append((ind, n))
                own = own or (stack[-1][1] if stack else None)
                if own:
                    self.own.setdefault((k, own), []).append((fi, li))

    def find(self, cmd, ctx=""):
        """(file index, line index) of this command: the next one after the last match in that file, else the first.
        ctx: the box's prompt context ('FGT (LAN) #' -> LAN, '[USG-policy-security-rule-R1]'): when it names the object
        a line sits in, only that object's copies of the line are candidates."""
        k = _norm(cmd)
        hits = self.by.get(k)
        if not hits:
            return None
        if ctx and len(hits) > 1:                        # Huawei: the name is the prompt's tail after a '-'
            near = next((self.own[(k, c)] for c in [ctx] + [ctx[i + 1:] for i, x in enumerate(ctx) if x == "-"]
                         if (k, c) in self.own), None)
            hits = near or hits
        fi, li = self.cur
        self.cur = next((h for h in hits if h[0] == fi and h[1] > li), None) or \
            next((h for h in hits if h[0] == fi), None) or hits[0]
        return self.cur

    def prefix(self, cmd):
        """First line that starts with this command (PAN-OS validation paths name the object, not the whole line)."""
        k = _norm(cmd)
        for fi, (_, lines) in enumerate(self.files):
            for li, s in enumerate(lines):
                n = _norm(s)
                if n == k or n.startswith(k + " "):
                    return fi, li
        return None


def _owner(vendor, s):
    """The object name a line opens (FortiGate 'edit X', Huawei 'rule name X' / 'ip address-set X ...'), else None."""
    if vendor == "fortigate":
        t = _toks(s)
        return t[1] if t[:1] == ["edit"] and len(t) > 1 else None
    for rx, _ in HEAD["huawei"]:
        m = rx.match(s)
        if m and m.groupdict().get("n"):
            return _unq(m.group("n"))
    return None


def _chain(lines, i):
    """[(index, line)] from line i outwards through the lines it is indented under."""
    out, ind = [(i, lines[i])], _ind(lines[i])
    for j in range(i - 1, -1, -1):
        s = lines[j]
        if ind == 0:
            break
        if s.strip() and not _comment(s) and _ind(s) < ind:
            out.append((j, s))
            ind = _ind(s)
    return out


def _fgt_key(chain):
    """FortiOS config path of a line as config-error-log prints it (without the VDOM): firewall.policy.3."""
    parts = []
    for _, s in reversed(chain):
        t = _toks(s)
        if t[:1] == ["config"]:
            parts += t[1:]
        elif t[:1] == ["edit"] and len(t) > 1:
            parts.append(t[1])
    return ".".join(parts)


def _obj(vendor, lines, i):
    """(kind, name, index of the object's first line) of output line i."""
    s = lines[i].strip()
    if vendor == "sophos":
        h = next((j for j in range(i, -1, -1) if re.match(r"  <\w", lines[j])), None)
        if h is None:
            return "", "", i
        tag = re.match(r"\s*<(\w+)", lines[h]).group(1)
        end = next((j for j in range(h + 1, len(lines)) if lines[j].startswith(f"  </{tag}")), len(lines))
        n = next((re.search(r"<Name>(.*?)</Name>", x) for x in lines[h:end] if "<Name>" in x), None)
        return SOPHOS_KIND.get(tag, "other"), _unq(n.group(1)) if n else "", h
    if vendor == "paloalto":
        for rx, kind in HEAD["paloalto"]:
            m = rx.match(s)
            if m:
                key, h = _norm(m.group(0)) + " ", i
                while h > 0 and (_norm(lines[h - 1]) + " ").startswith(key):
                    h -= 1
                return kind, _unq(m.group("n")), h
        return "other", "", i
    chain = _chain(lines, i)
    if vendor == "fortigate":
        cfg = next(((j, x) for j, x in reversed(chain) if x.strip().startswith("config ")), None)
        ed = next(((j, x) for j, x in chain if x.strip().startswith("edit ")), None)
        if s == "next":                                  # 'next' closes the 'edit' at its own indent
            ed = next(((j, lines[j]) for j in range(i - 1, -1, -1) if _ind(lines[j]) == _ind(lines[i])
                       and lines[j].strip().startswith("edit ")), None)
        kind = FGT_KIND.get(" ".join(_toks(cfg[1])[1:]), "other") if cfg else "other"
        name = (_toks(ed[1]) + [""])[1] if ed else ""
        if ed and name.isdigit():                        # 'edit 0': the policy's name or the route's dst says which
            for x in lines[ed[0] + 1:]:
                t = _toks(x)
                if t[:1] in (["next"], ["end"]):
                    break
                if t[:2] in (["set", "name"], ["set", "dst"]) and len(t) > 2:
                    name = " ".join(t[2:])
                    break
        return kind, name, (ed or cfg or (i,))[0]
    # innermost object line first; SonicWall: the block's first line only ('    zone LAN' inside it looks like one)
    for j, x in chain[-1:] if vendor == "sonicwall" else chain:
        for rx, kind in HEAD[vendor]:
            m = rx.match(x.strip())
            if not m:
                continue
            name = _unq(m.groupdict().get("n") or "")
            if vendor == "huawei" and kind == "rule" and any(y.startswith("nat-policy") for _, y in chain):
                kind = "nat"
            elif vendor == "asa" and kind == "nat" and j != chain[-1][0]:
                name = _unq((HEAD["asa"][0][0].match(chain[-1][1]) or m).group("n"))     # object NAT: the object
            elif vendor == "asa" and kind == "rule":     # the rule's own name is its first remark: '<name>_#<id>'
                acl = m.group("n")
                k = j + 1 if lines[j].startswith(f"access-list {acl} remark ") else j    # the refused line is a remark
                while k > 0 and lines[k - 1].startswith(f"access-list {acl} remark "):
                    k -= 1
                    r = lines[k].split(" remark ", 1)[1]
                    if not r.startswith("Ark:"):
                        name = r.split()[0]
                return kind, name, k
            elif vendor == "sonicwall" and kind in ("rule", "nat", "route"):
                for y in lines[j + 1:]:
                    if _ind(y) == 0:
                        break
                    if y.strip().startswith("name "):
                        name = _unq(y.strip()[5:])
                        break
            return kind, name, j
    return "other", "", chain[-1][0]


def _marks(lines, h, name=""):
    """Ark's Error/Warning marks directly above the object's first line. Marks about other objects Ark did not write
    ('Address X ... not written') sit there too (where they would have been): the scan stops at the first one."""
    out = []
    for j in range(h - 1, -1, -1):
        m = MARK.match(lines[j])
        if not m or (GONE.search(m.group(2)) and OTHER.match(m.group(2)) and not (name and name in m.group(2))):
            break
        out.append(f"{m.group(1).capitalize()}: {m.group(2)}")
    return " | ".join(reversed(out))


def _value(text, echo, caret):
    for rx in VALUE:
        m = rx.search(text)
        if m:
            return m.group(1).strip(".,;: ")
    if echo and caret is not None:                       # the token the box's '^' points at
        a = echo.rfind(" ", 0, min(caret, len(echo) - 1) + 1) + 1
        b = echo.find(" ", a)
        return echo[a:b if b > 0 else None].strip('"')
    return ""


def _finish(vendor, ix, r, led=None):
    """Raw record {level, lines, cmd, echo, caret, hit} -> Err."""
    text, cmd, hit = "\n".join(r["lines"]), r.get("cmd") or "", r.get("hit")
    err = {"level": r["level"], "raw": _mask(text), "line": None, "file": "", "command": _mask(cmd.strip()),
           "kind": "", "name": "", "reason": "", "fix": "", "mark": ""}
    if r["level"] == "unmatched":
        err["reason"] = "Not recognised: neither an error Ark knows nor a line of its output."
        return err
    lines = None
    if hit:
        fname, lines = ix.files[hit[0]]
        err.update(file=fname, line=hit[1] + 1, command=_mask(lines[hit[1]].strip()))
        err["kind"], err["name"], h = _obj(vendor, lines, hit[1])
        err["mark"] = _marks(lines, h, err["name"])
    elif cmd and vendor in HEAD:
        k, n, _ = _obj(vendor, [cmd.strip()], 0)
        err["kind"], err["name"] = "" if k == "other" else k, n
    elif cmd.startswith("<"):                            # a Sophos entity the output does not hold
        err["kind"] = SOPHOS_KIND.get(cmd[1:].split(">")[0], "other")
    if _comment(cmd):
        err.update(level="info", reason="The console refused an Ark comment line: nothing was changed.",
                   fix="Nothing to do (or paste the numbered parts, which have no comment lines).")
        return err
    if err["level"] == "info":
        err["reason"] = "Information from the box."
        return err
    cause = next(((c, rs, fx) for c, rx, rs, fx in CAUSES if rx.search(r.get("msg") or text)), None)
    if not cause:
        err["reason"] = "The box refused this line." if err["level"] == "error" else "The box warned about this line."
        err["fix"] = "Read the message, fix the line in the file and paste it again." if err["level"] == "error" \
            else "Check that the result is what you wanted."
        return err
    c, rs, fx = cause
    v = r.get("value") or _value(r.get("msg") or text, r.get("echo"), r.get("caret"))
    if vendor == "sophos":                               # the answer names no value: the entity is the one refused
        v = v or (err["name"] if c == "duplicate" else "")
    elif not v and c == "ref" and cmd and not cmd.strip().startswith(("config", "edit")):
        v = (_toks(cmd) or [""])[-1]                     # 'source-address address-set X': the object is the last word
    lim = names.limit(vendor, err["kind"] if err["kind"] in names.LIMITS.get(vendor, {}) else "default")
    fmt = {"v": v or "the object it names", "at": f" (at '{v}')" if v else "", "vendor": vendor, "lim": lim}
    reason = rs.format(**fmt)
    err["reason"] = (reason if v and rs.startswith("{v}") else reason[0].upper() + reason[1:]) + "."
    err["fix"] = fx.format(**fmt)
    x = (led or {}).get(v) if c == "ref" else None
    if x and x.get("status") != "converted":            # Ark left it out or renamed it: say so
        err["fix"] += f" Ark's ledger: {x.get('kind', '')} {x.get('name', '')} {x.get('status', '')}" + \
            (f": {x['reason']}" if x.get("reason") else "") + "."
    if vendor == "fortigate" and c == "in_use" and v:
        err["fix"] += f" Find what holds it: diagnose sys cmdb refcnt show system.interface.name {v}"
    if lines and vendor != "sophos" and r["level"] == "error" and hit[1] + 1 < len(lines) \
            and _ind(lines[hit[1] + 1]) > _ind(lines[hit[1]]):
        err["fix"] += " This line opens an object: its sub-lines failed too or went to the previous object; paste the " \
                      "whole object again."
    return err


def _fgt_log(m, ix):
    """One config-error-log line -> raw record; the line is found by the config path and the command words."""
    c = m.group("cmd")
    toks = re.findall(r'"([^"]*)"', c if c.startswith('"') else '"' + c)     # also the cut form 'config" "firewall x"'
    path, k, best = m.group("path").split(".", 1)[1] if "." in m.group("path") else "", _norm(" ".join(toks)), None
    for fi, (_, lines) in enumerate(ix.files):
        for li, s in enumerate(lines):
            n = _norm(s)
            if n != k and not n.startswith(k + " "):
                continue
            key = _fgt_key(_chain(lines, li))
            score = 2 if key == path else 1 if path.startswith(key.rsplit(".", 1)[0]) else 0
            if best is None or score > best[0]:
                best = (score, (fi, li))
    cmd = " ".join(f'"{t}"' if " " in t else t for t in toks)
    val = " ".join(toks[2:] if toks[:1] in (["set"], ["unset"], ["append"]) else toks[1:])    # what it named
    return {"level": "error", "lines": [m.group(0)], "msg": m.group("msg"), "value": val, "cmd": cmd,
            "hit": best and best[1]}


def _pan_path(t, ix):
    """'rulebase -> security -> rules -> R -> source 'X' is not a valid reference' -> the 'set rulebase ...' line."""
    segs = [x.strip() for x in re.sub(r"(?i)^\W*(validation error:|error:)?\s*", "", t).split("->")]
    while segs and segs[0] in ("devices", "vsys", "shared", ""):
        segs = segs[2:] if segs[0] in ("devices", "vsys") else segs[1:]
    q = [f'"{x}"' if " " in x else x for x in segs[:-1]]
    field = (segs[-1].split() or [""])[0] if segs else ""
    cmd = " ".join(["set"] + q + ([field] if field else []))
    hit = ix.prefix(cmd) or (q and ix.prefix(" ".join(["set"] + q)))
    return {"level": "error", "lines": [t], "cmd": cmd, "hit": hit or None}


def _cli(vendor, text, ix):
    recs, cur, pend, caret = [], {}, None, None
    for raw in text.splitlines():
        s, t = raw.rstrip(), raw.strip()
        if not t or NOISE.match(t):
            continue
        if vendor == "fortigate" and FGT_LOG.match(t):
            pend = None
            recs.append(_fgt_log(FGT_LOG.match(t), ix))
            continue
        if vendor == "paloalto" and "->" in t and not t.lower().startswith("server error"):
            pend = None
            recs.append(_pan_path(t, ix))
            continue
        if CARET.match(s):
            caret = s.index("^")
            continue
        pm = PROMPT[vendor].fullmatch(s)
        if (pm and pm.group(1).strip()) or (not pm and _norm(t) in ix.by) or _comment(t):
            cmd = pm.group(1) if pm else t
            ctx = re.search(r"[\[(<]([^\])>]*)[\])>][^\[(<]*$", s[:pm.start(1)]) if pm else None
            cur, pend, caret = {"cmd": cmd, "echo": s, "hit": None if _comment(cmd) else
                                ix.find(cmd, ctx.group(1).strip() if ctx else "")}, None, None
            continue
        if pm:                                           # a bare prompt
            continue
        if pend is None and not (ERR[vendor].search(t) or GENERIC.search(t)):
            recs.append({"level": "unmatched", "lines": [t]})
            continue
        lv = LEVEL.match(t)
        lv = lv.group(1).lower() if lv else "error"
        if pend is not None:
            pend["lines"].append(t)
            if pend["level"] != "error" and lv != "info":
                pend["level"] = lv
            continue
        pend = dict(cur, level=lv, lines=[t], caret=caret)
        recs.append(pend)
    return recs


# Sophos API status codes (docs.sophos.com .../api/apiContentPage.html): (from, to, the documented message)
SOPHOS_CODE = [(201, 215, "Operation partially successful."), (500, 500, "Operation could not be performed on Entity."),
               (501, 501, "Configuration parameters validation failed."),
               (502, 502, "Entity having same name already exists."),
               (503, 503, "Entity having same parameter details already exists."),
               (504, 510, "Deleting entity referred by another entity."), (511, 520, "Operation failed."),
               (521, 521, "XML Request not compatible with current API version."),
               (522, 525, "Maximum limit reached for entity."), (526, 526, "Record does not exist."),
               (528, 528, "Trying to update default entities which are not editable."),
               (529, 529, "Invalid XML request for entity/entities."),
               (530, 530, "API Version not supported for specific entity."),
               (599, 599, "Not having privilege to add/modify configuration.")]
STATUS = re.compile(r'<(?P<tag>\w+)\b[^>]*>\s*<Status\b[^>]*?code="(?P<code>\d+)"[^>]*>(?P<msg>[^<]*)</Status>')
LOGIN = re.compile(r"(?i)<Login>\s*<status>([^<]*)</status>\s*</Login>")      # [^<]: linear on any paste


def _sophos(text, ix):
    """API/import response: <Entity><Status code="..">..</Status></Entity> per entity, in request order."""
    recs, seen, tops, names_ = [], {}, {}, {}
    for fi, (_, lines) in enumerate(ix.files):
        for li, s in enumerate(lines):
            m = re.match(r"  <(\w+)[\s>/]", s)
            if m:
                tops.setdefault(m.group(1), []).append((fi, li))
            m = re.search(r"<Name>([^<]*)</Name>", s)
            if m:
                names_.setdefault(m.group(1), (fi, li))
    login = LOGIN.search(text)
    if login and "fail" in login.group(1).lower():
        recs.append({"level": "error", "lines": [login.group(0)]})
    for m in STATUS.finditer(text):
        tag, code = m.group("tag"), int(m.group("code"))
        n = seen[tag] = seen.get(tag, 0) + 1
        if code in (200, 202, 216):
            continue
        hits = tops.get(tag, [])
        doc = next((t for lo, hi, t in SOPHOS_CODE if lo <= code <= hi), "")   # the box may answer a key: Message.X
        recs.append({"level": "warning" if 200 < code < 300 else "error", "lines": [" ".join(m.group(0).split())],
                     "msg": f"{m.group('msg').strip()} ({doc})", "cmd": f"<{tag}> #{n}",
                     "hit": hits[n - 1] if n <= len(hits) else None})
    rest = STATUS.sub("", LOGIN.sub("", text))
    for t in (x.strip() for x in rest.splitlines()):
        if not t or NOISE.match(t):
            continue
        if not GENERIC.search(t):
            recs.append({"level": "unmatched", "lines": [t]})
            continue
        q = re.search(r"""['"]([^'"]+)['"]""", t)        # an import log line naming the entity
        hit = q and names_.get(html.escape(q.group(1), False))
        lv = LEVEL.match(t)
        recs.append({"level": lv.group(1).lower() if lv else "error", "lines": [t], "hit": hit or None})
    return recs


def parse(vendor, text, files=(), ledger=()):
    if vendor not in VENDORS:
        raise ValueError(f"unknown vendor {vendor!r}")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    ix = _Index(files, vendor)
    recs = _sophos(text or "", ix) if vendor == "sophos" else _cli(vendor, text or "", ix)
    out = []                                             # one Err per refused line: the box's lines about it joined
    for r in recs:
        p = out[-1] if out else None
        if p and r["level"] != "unmatched" and p["level"] != "unmatched" and r.get("hit") == p.get("hit") \
                and (r.get("hit") or r.get("cmd")) and r.get("cmd") == p.get("cmd"):
            p["lines"] += r["lines"]
            continue
        out.append(dict(r, lines=list(r["lines"])))
    led = {k: x for x in ledger or () for k in (x.get("target"), x.get("name")) if k}
    return [_clean(_finish(vendor, ix, r, led), _secrets(r.get("cmd"), r.get("hit") and ix.files[r["hit"][0]][1][r["hit"][1]]))
            for r in out]
