"""FortiOS backup (.conf) parser and writer.

parse(text) -> Node tree that keeps every line, so write(tree) gives the same text back.
A Node is one of:
  kind 'root'   : children
  kind 'config' : name ("firewall address"), children
  kind 'edit'   : name (unquoted), children
  kind 'line'   : cmd (set/unset/append/select/...), key, vals [(value, was_quoted)], raw (original text, may span lines)
  kind 'other'  : raw text (header comments "#config-version=..." and anything not understood, kept verbatim)
"""
import re


class Node:
    __slots__ = ("kind", "name", "children", "cmd", "key", "vals", "raw", "parent", "quoted")

    def __init__(self, kind, name="", parent=None):
        self.kind, self.name, self.parent = kind, name, parent
        self.children, self.cmd, self.key, self.vals, self.raw, self.quoted = [], "", "", [], None, False

    # ---- navigation helpers -------------------------------------------------
    def path(self):
        """Config path of this node, e.g. 'system interface' or 'system sdwan members' (edit names left out)."""
        parts, n = [], self
        while n is not None and n.kind != "root":
            if n.kind == "config":
                parts.append(n.name)
            n = n.parent
        return " ".join(reversed(parts))

    def get(self, key):
        """First value list of 'set key ...' directly under this node, or None."""
        for c in self.children:
            if c.kind == "line" and c.cmd == "set" and c.key == key:
                return [v for v, _ in c.vals]
        return None

    def get1(self, key, default=""):
        v = self.get(key)
        return v[0] if v else default

    def block(self, name):
        for c in self.children:
            if c.kind == "config" and c.name == name:
                return c
        return None

    def edits(self):
        return [c for c in self.children if c.kind == "edit"]

    def lines(self):
        return [c for c in self.children if c.kind == "line"]

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def set(self, key, vals, quote=True):
        """Replace (or add) 'set key vals'. vals: list of strings."""
        for c in self.children:
            if c.kind == "line" and c.cmd == "set" and c.key == key:
                c.vals, c.raw = [(v, quote) for v in vals], None
                return c
        n = Node("line", parent=self)
        n.cmd, n.key, n.vals = "set", key, [(v, quote) for v in vals]
        i = max([k + 1 for k, c in enumerate(self.children) if c.kind == "line"] or [0])
        self.children.insert(i, n)
        return n

    def remove_line(self, key):
        self.children = [c for c in self.children if not (c.kind == "line" and c.key == key)]


# ---- tokenizer ------------------------------------------------------------------
def tokens(s):
    """Split a (possibly multi-line) command into [(value, quoted)]. Returns None if a quote is still open."""
    out, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch in " \t\r\n":
            i += 1
        elif ch in "\"'":
            q, buf, i = ch, [], i + 1
            while True:
                if i >= n:
                    return None
                c = s[i]
                if c == "\\" and i + 1 < n:
                    buf.append(s[i + 1])
                    i += 2
                elif c == q:
                    i += 1
                    break
                else:
                    buf.append(c)
                    i += 1
            out.append(("".join(buf), True))
        else:
            j = i
            while j < n and s[j] not in " \t\r\n":
                if s[j] == "\\" and j + 1 < n:
                    j += 2
                else:
                    j += 1
            out.append((re.sub(r"\\(.)", r"\1", s[i:j]), False))
            i = j
    return out


def quote(v):
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def fmt_val(v, q):
    if q or v == "" or re.search(r"[\s\"'\\]", v):
        return quote(v)
    return v


# ---- parser ---------------------------------------------------------------------
def parse(text):
    root = Node("root")
    cur = root
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        stripped = raw.strip()
        if not stripped:
            o = Node("other", parent=cur)
            o.raw = raw
            cur.children.append(o)
            continue
        if stripped.startswith("#"):
            o = Node("other", parent=cur)
            o.raw = raw
            cur.children.append(o)
            continue
        toks = tokens(stripped)
        buf = raw
        while toks is None and i < len(lines):          # quoted value continues on the next lines (certificates, keys)
            buf += "\n" + lines[i]
            i += 1
            toks = tokens(buf.strip())
        if toks is None:                                 # unterminated quote at end of file: keep text as-is
            o = Node("other", parent=cur)
            o.raw = buf
            cur.children.append(o)
            continue
        word = toks[0][0] if toks else ""
        if word == "config" and len(toks) >= 2:
            n = Node("config", " ".join(v for v, _ in toks[1:]), cur)
            n.raw = raw
            cur.children.append(n)
            cur = n
        elif word == "edit" and len(toks) >= 2 and cur.kind == "config":
            n = Node("edit", toks[1][0], cur)
            n.quoted = toks[1][1]
            n.raw = raw
            cur.children.append(n)
            cur = n
        elif word == "next" and cur.kind == "edit":
            cur = cur.parent
        elif word == "end" and cur.kind in ("config", "edit"):
            if cur.kind == "edit":                       # tolerate a missing 'next'
                cur = cur.parent
            cur = cur.parent
        else:
            n = Node("line", parent=cur)
            n.cmd = word
            n.key = toks[1][0] if len(toks) > 1 else ""
            n.vals = toks[2:]
            n.raw = buf
            cur.children.append(n)
    return root


# ---- writer ---------------------------------------------------------------------
def write(node, depth=0, out=None, strip=None):
    """Text for a node. strip(line_node) -> True drops that line (e.g. uuid)."""
    top = out is None
    out = [] if top else out
    ind = "    " * depth
    if node.kind == "root":
        for c in node.children:
            write(c, 0, out, strip)
    elif node.kind == "other":
        out.append(node.raw)
    elif node.kind == "line":
        if strip and strip(node):
            return "" if top else None
        if node.raw is not None:                         # unchanged line: original text, re-indented to where it sits now
            out.append(ind + node.raw.lstrip(" \t"))
        else:
            out.append(ind + " ".join([node.cmd] + ([node.key] if node.key else []) + [fmt_val(v, q) for v, q in node.vals]))
    elif node.kind == "config":
        out.append(ind + (node.raw.strip() if node.raw is not None else "config " + node.name))
        for c in node.children:
            write(c, depth + 1, out, strip)
        out.append(ind + "end")
    elif node.kind == "edit":
        nm = quote(node.name) if node.quoted else node.name
        out.append(ind + (node.raw.strip() if node.raw is not None else "edit " + nm))
        for c in node.children:
            write(c, depth + 1, out, strip)
        out.append(ind + "next")
    return "\n".join(out) + "\n" if top else None


# ---- header ---------------------------------------------------------------------
HEADER = re.compile(r"#config-version=([A-Z0-9_-]+?)-(\d+\.\d+(?:\.\d+)?)-FW-build(\d+)-(\d+):opmode=(\d+):vdom=(\d+)(?::user=(.*))?")


def header(root):
    """{'model','version','build','date','vdom','user','raw'} from the first #config-version line, or {}."""
    for c in root.children:
        if c.kind == "other" and c.raw.startswith("#config-version="):
            m = HEADER.match(c.raw.strip())
            if m:
                return {"model": m.group(1), "version": m.group(2), "build": m.group(3), "date": m.group(4),
                        "opmode": m.group(5), "vdom": m.group(6), "user": m.group(7) or "", "raw": c.raw.strip()}
            return {"raw": c.raw.strip()}
    return {}


def top(root, name):
    """Top-level 'config <name>' block (single-VDOM layout), or None."""
    for c in root.children:
        if c.kind == "config" and c.name == name:
            return c
    return None
