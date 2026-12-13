"""FortiGate CLI applied into a single-VDOM backup the way the box would: an existing edit is merged (set replaces,
append adds members, unset removes), a new edit goes inside its section, a new section goes at the end."""
import re

from snippet import _unq

TOK = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')


def _close(lines, i):
    """Index of the end / next that closes the config / edit opened at lines[i] (last line when unclosed)."""
    depth = 0
    for j in range(i, len(lines)):
        w = lines[j].split(None, 1)[0] if lines[j].strip() else ""
        if w in ("config", "edit"):
            depth += 1
        elif w in ("end", "next"):
            depth -= 1
            if not depth:
                return j
    return len(lines) - 1


def _segments(lines):
    """Lines of one block level -> [[kind, key, lines]]: kind config / edit (key = name), set (key = attribute), other."""
    out, i = [], 0
    while i < len(lines):
        t = TOK.findall(lines[i])
        w = t[0] if t else ""
        if w in ("config", "edit"):
            j = _close(lines, i)
            out.append([w, " ".join(t[1:]) if w == "config" else _unq(" ".join(t[1:])), lines[i:j + 1]])
            i = j + 1
            continue
        out.append([w if w in ("set", "unset", "append") else "other", t[1] if len(t) > 1 else "", [lines[i]]])
        i += 1
    return out


def _render(lines, depth, unit, nl):
    out = []
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if s in ("end", "next"):
            depth -= 1
        out.append(unit * max(depth, 0) + s + nl)
        if s.startswith(("config ", "edit ")):
            depth += 1
    return out


def _merge(inner, add, depth, unit, nl):
    """Existing block lines (without its own config / edit and end / next) with the add lines of the same level."""
    segs = _segments(inner)
    for kind, key, lines in _segments(add):
        hit = next((s for s in segs if s[0] == ("set" if kind in ("set", "unset", "append") else kind) and s[1] == key
                    and kind != "other"), None)
        if kind == "unset":
            if hit:
                segs.remove(hit)
            continue
        if kind == "append" and hit:
            old = TOK.findall(hit[2][0])
            have, extra = {_unq(x) for x in old[2:]}, []
            for x in TOK.findall(lines[0])[2:]:
                if _unq(x) not in have:
                    have.add(_unq(x))
                    extra.append(x)
            ln = hit[2][0]
            end = ln[len(ln.rstrip("\r\n")):] or nl
            hit[2] = [ln.rstrip("\r\n") + "".join(" " + x for x in extra) + end]
            continue
        if kind == "append":                             # nothing to append to: it is the whole value
            lines = ["set" + lines[0].strip()[6:]]
        new = _render(lines, depth, unit, nl)
        if hit and kind == "set":
            ln = hit[2][0]
            hit[2] = [ln[:len(ln) - len(ln.lstrip(" \t"))] + new[0].lstrip(" \t")]
        elif hit and kind in ("edit", "config"):         # a section, nested table or edit: merged, same rules
            body = _merge(hit[2][1:-1], lines[1:-1], depth + 1, unit, nl)
            hit[2] = hit[2][:1] + body + hit[2][-1:]
        else:
            segs.append([kind, key, new])
    return [ln for s in segs for ln in s[2]]


def check(add):
    """ValueError unless every config has its end, every edit its next and no edit / set sits outside a config."""
    stack = []
    for n, ln in enumerate(add, 1):
        t = TOK.findall(ln)
        w = t[0] if t else ""
        if w in ("edit", "set", "unset", "append") and not stack:
            raise ValueError(f"Line {n}: '{w}' outside any config block")
        if w == "edit" and stack[-1] == "edit":
            raise ValueError(f"Line {n}: 'edit' before the 'next' of the edit above")
        if w in ("config", "edit"):
            stack.append(w)
        elif w in ("end", "next"):
            if not stack or stack[-1] != ("config" if w == "end" else "edit"):
                raise ValueError(f"Line {n}: '{w}' without its " + ("config" if w == "end" else "edit"))
            stack.pop()
    if stack:
        raise ValueError("A 'config' has no 'end'" if stack[-1] == "config" else "An 'edit' has no 'next'")


def merge(text, add):
    """text (a single-VDOM FortiGate backup) with the CLI in add applied -> new text, the file's line ending kept.
    ValueError (check) when add is not balanced."""
    check(add.replace("\r\n", "\n").splitlines())
    nl = "\r\n" if "\r\n" in text else "\n"
    unit = next((ln[:len(ln) - len(ln.lstrip(" \t"))] for ln in text.splitlines() if ln[:1] in (" ", "\t") and ln.strip()), "    ")
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += nl
    return "".join(_merge(lines, add.replace("\r\n", "\n").splitlines(), 0, unit, nl))


def _selftest():
    base = 'config firewall addrgrp\r\n    edit "g"\r\n        set member "a" "b"\r\n        set comment "x"\r\n    next\r\nend\r\n'
    out = merge(base, 'config firewall addrgrp\nedit "g"\nappend member "b" "c"\nunset comment\nnext\nedit "h"\nset member "a"\nnext\nend\n'
                      'config firewall address\nedit "c"\nset subnet 10.0.0.1 255.255.255.255\nnext\nend')
    assert out == ('config firewall addrgrp\r\n    edit "g"\r\n        set member "a" "b" "c"\r\n    next\r\n'
                   '    edit "h"\r\n        set member "a"\r\n    next\r\nend\r\n'
                   'config firewall address\r\n    edit "c"\r\n        set subnet 10.0.0.1 255.255.255.255\r\n    next\r\nend\r\n'), out


if __name__ == "__main__":
    _selftest()
    print("ok")
