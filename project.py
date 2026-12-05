"""Ark project files (.arkproj): the whole migration state in one encrypted file, for this Windows user only.

save(state_dict, password=None) -> bytes      load(data: bytes, password=None) -> state_dict
state_dict is whatever the app keeps (source/target file bytes, ifmap, options, decisions, resolved items, merges,
hit counts, extra routes, renames...): JSON values plus bytes (any depth). Every "vpn_keys" entry is removed before
saving at any depth - typed VPN keys never reach the disk.
File = b"ARKPROJ1" + flag (b"P" password, b"-" none) + 16-byte salt + DPAPI blob of zlib(JSON).
DPAPI (CryptProtectData, user scope) ties the file to this Windows user on this PC; a password, when given, is
stretched with PBKDF2 and passed as DPAPI's optional entropy, so the file also needs it. Every failure is a ValueError
whose message tells the engineer what to do (wrong password / other user or PC / not an Ark project).
"""
import base64, ctypes, hashlib, json, os, sys, zlib

MAGIC, SALT = b"ARKPROJ1", 16
SECRET = "vpn_keys"
NTE_BAD_KEY_STATE = 0x8009000B        # DPAPI: the blob belongs to another user / machine (master key not found)
ERROR_INVALID_DATA = 0xD              # DPAPI: right user, wrong entropy (password)


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(b):
    buf = ctypes.create_string_buffer(b, len(b))
    return _Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf     # keep buf alive with the blob


def _dpapi(data, entropy, protect):
    if sys.platform != "win32":
        raise ValueError("Ark projects are encrypted with Windows DPAPI and can only be saved or opened on Windows.")
    crypt, kernel = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    fn.restype, kernel.LocalFree.argtypes = ctypes.c_int, [ctypes.c_void_p]
    (src, k1), out = _blob(data), _Blob()
    ent, k2 = _blob(entropy) if entropy else (None, None)
    ok = fn(ctypes.byref(src), None, ctypes.byref(ent) if ent else None, None, None,
            0x1, ctypes.byref(out))                       # 0x1 CRYPTPROTECT_UI_FORBIDDEN; user scope (no LOCAL_MACHINE)
    if not ok:
        return None, ctypes.GetLastError() & 0xFFFFFFFF
    try:
        return ctypes.string_at(out.pbData, out.cbData), 0
    finally:
        kernel.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _entropy(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000) if password else b""


def _clean(v):
    """JSON-ready copy: bytes -> {"__b64__": ...}, "vpn_keys" dropped at every depth."""
    if isinstance(v, (bytes, bytearray)):
        return {"__b64__": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, dict):
        return {str(k): _clean(x) for k, x in v.items() if k != SECRET}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    if isinstance(v, (set, frozenset)):
        return [_clean(x) for x in sorted(v, key=str)]
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    raise ValueError(f"Cannot save a {type(v).__name__} in a project file.")


def _back(v):
    if isinstance(v, dict):
        if set(v) == {"__b64__"}:
            return base64.b64decode(v["__b64__"])
        return {k: _back(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_back(x) for x in v]
    return v


def save(state, password=None):
    salt = os.urandom(SALT)
    raw = zlib.compress(json.dumps(_clean(state or {}), separators=(",", ":")).encode("utf-8"), 6)
    blob, err = _dpapi(raw, _entropy(password, salt), True)
    if blob is None:
        raise ValueError(f"Windows could not encrypt the project (error 0x{err:08X}).")
    return MAGIC + (b"P" if password else b"-") + salt + blob


def load(data, password=None):
    data = bytes(data or b"")
    if not data.startswith(MAGIC) or len(data) <= len(MAGIC) + 1 + SALT:
        raise ValueError("This is not an Ark project file (.arkproj).")
    flag, salt, blob = data[8:9], data[9:9 + SALT], data[9 + SALT:]
    if flag == b"P" and not password:
        raise ValueError("This project is protected with a password: enter it to open the project.")
    raw, err = _dpapi(blob, _entropy(password if flag == b"P" else None, salt), False)
    if raw is None:
        if err == NTE_BAD_KEY_STATE:
            raise ValueError("This project was saved by another Windows user or on another PC and can only be opened "
                             "there (Windows DPAPI). Open it on that PC, or start a new project from the source file.")
        if flag == b"P" and err == ERROR_INVALID_DATA:
            raise ValueError("Wrong password for this project.")
        raise ValueError(f"The project file is damaged, or was saved by another Windows user or on another PC "
                         f"(Windows error 0x{err:08X}).")
    try:
        return _back(json.loads(zlib.decompress(raw).decode("utf-8")))
    except (zlib.error, ValueError) as e:
        raise ValueError(f"The project file is damaged ({type(e).__name__}).") from None
