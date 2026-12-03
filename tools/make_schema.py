"""Build schema/fortios_schema.json from a clone of fortinet-ansible-dev/ansible-galaxy-fortios-collection.
Usage: python -I make_schema.py <clone-dir>      (module files are only parsed as text/AST, never imported)
Also provides valid(path, key, version) -> True/False/None (None = unknown path/key).

Version semantics (from plugins/module_utils/fortios/fortios.py): v_range = list of [start, end],
both inclusive, end "" = still present; a missing v_range means supported everywhere.
Default range omitted from output ("v" absent) == [["v6.0.0",""]].
"""
import ast, json, os, re, subprocess, sys

DEFAULT = [["v6.0.0", ""]]
SRC = "https://github.com/fortinet-ansible-dev/ansible-galaxy-fortios-collection"


def _assign_dict(tree, name):
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and getattr(n.targets[0], "id", None) == name:
            return ast.literal_eval(n.value)


def _cli_path(tree):
    """(group, table) from the first fos.set("grp","tbl", ...) call."""
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "set"
                and getattr(n.func.value, "id", None) == "fos" and len(n.args) >= 2
                and all(isinstance(a, ast.Constant) for a in n.args[:2])):
            return n.args[0].value, n.args[1].value


def _train(v):
    return tuple(int(x) for x in v.lstrip("v").split(".")[:2])


def _vr(node):
    """Ranges are snapshots of specific releases (e.g. ends at v7.0.12, v7.4.2), not real removal patches.
    So an end followed by a gap/nothing in a LATER minor train is extended to cover its whole train (X.Y.99).
    shortcut: a feature really removed mid-train is treated as present until the train ends."""
    v = node.get("v_range")
    if not v or v == DEFAULT:
        return None
    out = []
    for i, (s, e) in enumerate(v):
        if e and (i + 1 == len(v) or _train(v[i + 1][0]) > _train(e)):
            e = "v%d.%d.99" % _train(e)
        out.append([s, e])
    return None if out == DEFAULT else out


def _walk(paths, path, schema):
    """schema = dict node with children; registers path and recurses."""
    ent = paths.setdefault(path, {"keys": {}})
    ent["table"] = schema.get("type") == "list"
    if _vr(schema):
        ent["v"] = _vr(schema)
    for name, ch in schema["children"].items():
        cli = name.replace("_", "-")
        t = ch.get("type")
        kids = ch.get("children")
        if kids and t == "dict":
            _walk(paths, path + " " + cli, ch)
        elif kids and t == "list":
            if len(kids) == 1 and not next(iter(kids.values())).get("children"):
                # list of {name}: plain multi-value `set key "a" "b"` (usually object references)
                k = {"t": "l", "multi": True, "ref": True}
                if _vr(ch):
                    k["v"] = _vr(ch)
                ent["keys"][cli] = k
            else:
                _walk(paths, path + " " + cli, ch)
        else:
            k = {"t": "e" if ch.get("options") and t == "string" else (t or "s")[0]}
            if t == "list":
                k["t"] = "l"
                k["multi"] = True
            if _vr(ch):
                k["v"] = _vr(ch)
            ent["keys"][cli] = k


def build(clone):
    mods = os.path.join(clone, "plugins", "modules")
    paths = {}
    for f in sorted(os.listdir(mods)):
        if not (f.startswith("fortios_") and f.endswith(".py")):
            continue
        tree = ast.parse(open(os.path.join(mods, f), encoding="utf-8").read())
        sch = _assign_dict(tree, "versioned_schema")
        cp = _cli_path(tree)
        if not sch or not cp or "children" not in sch:
            continue
        p = (cp[0].replace(".", " ") + " " + cp[1]).strip()
        _walk(paths, p, sch)
    sha = subprocess.run(["git", "-C", clone, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"source": SRC + " @ " + sha, "paths": paths}


def _num(v):
    a = v.lstrip("v").split(".")
    return int(a[0]) * 10000 + int(a[1]) * 100 + int(a[2])


def _in(vr, version):
    return any(_num(s) <= _num(version) and (e == "" or _num(version) <= _num(e)) for s, e in (vr or DEFAULT))


def valid(path, key, version, schema=None):
    """True/False if key is valid for version in path; None if path/key unknown. key=None checks the path itself."""
    schema = schema or _load()
    p = schema["paths"].get(path)
    if p is None:
        return None
    if not _in(p.get("v"), version):
        return False
    if key is None:
        return True
    k = p["keys"].get(key)
    return None if k is None else _in(k.get("v"), version)


_cache = None


def _load():
    global _cache
    if _cache is None:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schema", "fortios_schema.json")) as fh:
            _cache = json.load(fh)
    return _cache


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schema", "fortios_schema.json")
    s = build(sys.argv[1])
    with open(out, "w") as fh:
        json.dump(s, fh, separators=(",", ":"), sort_keys=True)
    assert valid("firewall policy", "srcintf", "v7.4.11", s) is True
    assert valid("firewall policy", "nope", "v7.4.11", s) is None
    print(len(s["paths"]), "paths", os.path.getsize(out), "bytes")
