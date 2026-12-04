"""Make a firewall config safe to share: remove secrets, scramble IP addresses, replace names and comments.

Works on FortiGate backups (.conf), Cisco ASA running-configs (.txt/.cfg), Sophos Firewall exports (Entities.xml,
or the .tar export that contains it), PAN-OS XML / set / brace output, Huawei USG configurations (.cfg, or the
vrpcfg.zip that holds one) and SonicWall settings exports (.exp, decoded or not) or E-CLI text. Runs only on this PC.

IP addresses are scrambled with a prefix-preserving keyed mapping (like Crypto-PAn): two addresses in the same
subnet stay in the same (fake) subnet, so the file still converts the same way. Private addresses stay private
(10.x stays 10.x, 172.16-31.x stays in that block, 192.168.x stays 192.168.x). The last octet is kept, so
/24-and-smaller networks keep their exact shape. Masks, 0.0.0.0, loopback, multicast and link-local are left alone.
The key is random for every run, so nobody can map the fake addresses back.
"""
import base64, binascii, hashlib, hmac, io, ipaddress, re, secrets, tarfile, zipfile

IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)
FG_SERIAL = re.compile(r"\b(F[GWSPAKMV][A-Z0-9]{2,4}[A-Z]{2}\d{8,})\b")
SECRET_WORDS = r"(?:password|passwd|psksecret|psksecret-remote|secret|secondary-secret|tertiary-secret|passphrase|" \
               r"private-key|auth-pwd|priv-pwd|auth-password|priv-password|md5-key|community|pre-shared-key|" \
               r"authentication-key|key-string|server-key|sso-password|ldap-password)"
# PAN-OS leaves / set keywords holding a secret: IKE/IPsec keys (<pre-shared-key><key>, manual-key ... key), admin and
# local-user hashes, RADIUS/TACACS/LDAP secrets, SNMP communities and v3 passwords, certificate private keys.
PAN_SECRETS = r"key|phash|password|passwd|secret|passphrase|bind-password|private-key|authpwd|privpwd|" \
              r"snmp-community-string|community"
# SonicWall prefs keys holding a secret (by name: the .exp key list is not documented); 'bypass' / 'passthrough' are not.
SW_SECRET = re.compile(r"(?i)(?<!by)pass(?!thr)|secret|psk|pwd|community|(?:shared|auth|enc|priv(?:ate)?|manual)_?key")


class Sanitizer:
    def __init__(self, ips=True, private_ips=True, names=True, comments=True, words=(), key=None):
        self.key = key or secrets.token_bytes(32)
        self.ips, self.private_ips, self.names, self.comments = ips, private_ips, names, comments
        self.words = sorted({w.strip() for w in words if len(w.strip()) >= 2}, key=len, reverse=True)
        self.ipmap, self.namemap, self.stats = {}, {}, {"secrets": 0, "certificates": 0, "ips": 0, "names": 0,
                                                         "comments": 0, "emails": 0, "words": 0, "serials": 0}

    # ---- IP addresses ----------------------------------------------------------------
    def _bit(self, prefix_bits):
        return hmac.new(self.key, prefix_bits.encode(), hashlib.sha256).digest()[0] & 1

    def ip(self, s):
        """Fake address for s (same input -> same output; same prefix -> same fake prefix)."""
        if s in self.ipmap:
            return self.ipmap[s]
        try:
            a = ipaddress.IPv4Address(s)
        except ValueError:
            return s
        n = int(a)
        if (a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified or n >> 24 == 255
                or n >> 24 == 0 or is_mask(s)):
            return s
        private = a.is_private
        if private and not self.private_ips or not private and not self.ips:
            return s
        keep = 8 if (n >> 24) == 10 else 12 if (n >> 20) == 0xAC1 else 16 if (n >> 16) == 0xC0A8 else \
            10 if (n >> 22) == 0x191 else 0                   # 10/8, 172.16/12, 192.168/16, 100.64/10
        bits = format(n, "032b")
        out = bits[:keep]
        for i in range(keep, 24):                            # prefix-preserving flips; last octet kept
            out += str(int(bits[i]) ^ self._bit(bits[:i]))
        out += bits[24:]
        r = str(ipaddress.IPv4Address(int(out, 2)))
        if not private:                                      # a public address must not turn into a special one
            b = ipaddress.IPv4Address(r)
            if b.is_private or b.is_multicast or b.is_loopback or b.is_reserved or b.is_link_local or int(b) >> 24 in (0, 255):
                r = str(ipaddress.IPv4Address((int(b) & 0x00FFFFFF) | (45 << 24)))   # 45.x.x.x: ordinary public space
        self.ipmap[s] = r
        self.stats["ips"] += 1
        return r

    def ips_in(self, text):
        return IPV4.sub(lambda m: self.ip(m.group(0)) if all(int(x) < 256 for x in m.groups()) else m.group(0), text)

    # ---- names, words ------------------------------------------------------------------
    def fake(self, kind, real):
        k = (kind, real)
        if k not in self.namemap:
            n = sum(1 for x in self.namemap if x[0] == kind) + 1
            self.namemap[k] = {"host": f"FW-{n:02d}", "user": f"user{n:02d}", "domain": f"example{n}.local"}.get(kind, f"{kind}{n}")
            self.stats["names"] += 1
        return self.namemap[k]

    def scrub_words(self, text):
        for w in self.words:
            text, c = re.subn(re.escape(w), "CUSTOMER", text, flags=re.I)
            self.stats["words"] += c
        return text

    def finish(self, text):
        if self.names:
            def em(m):
                self.stats["emails"] += 1
                return f"{self.fake('user', m.group(0).split('@')[0])}@example.com"
            text = EMAIL.sub(em, text)
            text, c = FG_SERIAL.subn(lambda m: "FGVM" + "0" * (len(m.group(1)) - 4), text)
            self.stats["serials"] += c
        if self.ips or self.private_ips:
            text = self.ips_in(text)
        return self.scrub_words(text)

    # ---- per vendor --------------------------------------------------------------------
    def pem(self, text):
        def rep(m):
            self.stats["certificates"] += 1
            return f"-----BEGIN {m.group(1)}-----\nSANITIZED\n-----END {m.group(1)}-----"
        return PEM.sub(rep, text)

    def fortigate(self, text):
        text = self.pem(text)
        users = set()
        cur = []
        for line in text.split("\n"):                        # collect local user and admin names first
            s = line.strip()
            if s.startswith("config "):
                cur.append(s)
            elif s == "end" and cur:
                cur.pop()
            elif s.startswith("edit ") and cur and cur[-1] in ("config user local", "config system admin"):
                users.add(s[5:].strip().strip('"'))
        out, skip = [], False
        for line in text.split("\n"):
            s = line.strip()
            if skip:                                         # rest of a multi-line value that was replaced
                skip = _quotes(line) % 2 == 0
                continue
            if _quotes(line) % 2 and re.match(r'\s*set (' + SECRET_WORDS + r'|comments?|description|alias|remark|hostname) ', line):
                skip = True                                  # this value goes on over the next lines: they go too
            m = re.match(r'(\s*set )(' + SECRET_WORDS + r')\s+(.*)$', line)
            if m and m.group(3) not in ("enable", "disable"):
                line = m.group(1) + m.group(2) + (' ENC SANITIZED' if m.group(3).startswith("ENC") else ' "SANITIZED"')
                self.stats["secrets"] += 1
            elif re.match(r'\s*set (comments?|description|alias|remark) ', line) and self.comments:
                line = re.sub(r'(set \S+ ).*$', r'\1"comment"', line)
                self.stats["comments"] += 1
            elif self.names and re.match(r'\s*set (hostname|alias) ', line):
                line = re.sub(r'(set \S+ ).*$', lambda m: m.group(1) + '"' + self.fake("host", s) + '"', line)
            out.append(line)
        text = "\n".join(out)
        if self.names:
            for u in sorted(users, key=len, reverse=True):
                if u in ("admin",):
                    continue
                text = re.sub(r'(?<=")' + re.escape(u) + r'(?=")', self.fake("user", u), text)
        return self.finish(text)

    def asa(self, text):
        text = self.pem(text)
        out, in_cert = [], False
        users = set(re.findall(r"^username (\S+)", text, re.M))
        for line in text.split("\n"):
            s = line.strip()
            if re.match(r"crypto ca certificate chain", s) or re.match(r"certificate( ca)? [0-9a-f]+$", s):
                out.append(line)
                in_cert = s.startswith("certificate")
                continue
            if in_cert:
                if s == "quit":
                    in_cert = False
                    out.append(line)
                else:
                    self.stats["certificates"] += 1 if not out[-1].strip().startswith("SANITIZED") else 0
                    if not out[-1].strip().startswith("SANITIZED"):
                        out.append("  SANITIZED")
                continue
            new = re.sub(r"\b(password|pre-shared-key|key|community|secret|authentication-key|key-string)\s+(\S+)(\s+(encrypted|pbkdf2|nt-encrypted))?",
                         lambda m: (self._count("secrets"), f"{m.group(1)} SANITIZED{m.group(3) or ''}")[1], line)
            if self.comments and re.match(r"\s*(description|remark)\b", line) or re.match(r"access-list \S+ remark ", s) and self.comments:
                new = re.sub(r"\b(description|remark)\b.*$", r"\1 comment", new)
                self.stats["comments"] += 1
            if self.names:
                new = re.sub(r"^(hostname|domain-name)\s+(\S+)", lambda m: f"{m.group(1)} " + self.fake("host" if m.group(1) == "hostname" else "domain", m.group(2)), new)
            out.append(new)
        text = "\n".join(out)
        if self.names:
            for u in sorted(users, key=len, reverse=True):
                text = re.sub(r"(?<![\w.-])" + re.escape(u) + r"(?![\w.-])", self.fake("user", u), text)
        return self.finish(text)

    def sophos(self, text):
        text = self.pem(text)
        def secret(m):
            self.stats["secrets"] += 1
            return f"<{m.group(1)}>SANITIZED</{m.group(1)}>"
        text = re.sub(r"<((?:\w*)(?:Password|Passphrase|PSK|PreSharedKey|Secret|PrivateKey|Community|SharedSecret|Key))>(.*?)</\1>",
                      secret, text, flags=re.S)
        if self.comments:
            def com(m):
                self.stats["comments"] += 1
                return f"<{m.group(1)}>comment</{m.group(1)}>"
            text = re.sub(r"<(Description|Comment)>([^<]+)</\1>", com, text)
        if self.names:
            text = re.sub(r"<(HostName|Hostname|DeviceName)>([^<]+)</\1>", lambda m: f"<{m.group(1)}>{self.fake('host', m.group(2))}</{m.group(1)}>", text)
            for u in set(re.findall(r"<Username>([^<]+)</Username>", text)):
                text = text.replace(f">{u}<", f">{self.fake('user', u)}<")
        return self.finish(text)

    def _count(self, k):
        self.stats[k] += 1

    def _secret(self, m):
        """Regex match (prefix, value) -> prefix + SANITIZED; counted once per value."""
        if m.group(2).strip('"') != "SANITIZED":
            self.stats["secrets"] += 1
        return m.group(1) + "SANITIZED"

    def paloalto(self, text):
        """XML leaves (<key>, <phash>, <password>, <secret>...), set and brace output (... key X, phash X, secret X)."""
        text = self.pem(text)
        leaf = r"[ \t]+)(\"[^\"\n]*\"|[^\s;\"]+)(?=[ \t]*;?[ \t]*$)"   # set / brace: the value ends the line
        text = re.sub(r"(<(?:" + PAN_SECRETS + r")>)([^<]+)(?=</)", self._secret, text)
        text = re.sub(r"((?<![\w<-])(?:" + PAN_SECRETS + r")" + leaf, self._secret, text, flags=re.M)
        if self.comments:
            def com(m):
                self.stats["comments"] += 1
                return m.group(1) + ("comment" if m.group(1).endswith(">") else '"comment"')
            text = re.sub(r"(<(?:description|comment)>)[^<]+(?=</)", com, text)
            text = re.sub(r"((?<![\w<-])(?:description|comment)" + leaf, com, text, flags=re.M)
        if self.names:
            text = re.sub(r"(<hostname>)([^<]+)(?=</)|((?<![\w<-])hostname" + leaf,
                          lambda m: (m.group(1) or m.group(3)) + self.fake("host", (m.group(2) or m.group(4)).strip('"')),
                          text, flags=re.M)
        return self.finish(text)

    def huawei(self, text):
        """VRP: %^%#...%^%# ciphertext anywhere; the value after cipher / irreversible-cipher / simple / plain, after a
        bare pre-shared-key / shared-key / password / authentication-key, and SNMP community read|write."""
        text = self.pem(text)
        text = re.sub(r"%\^%#.*?%\^%#|%\$%\$.*?%\$%\$|%@%@.*?%@%@|%#%#.*?%#%#",
                      lambda m: (self._count("secrets"), "SANITIZED")[1], text)
        kw = r"(?:cipher|irreversible-cipher|simple|plain)\b"
        text = re.sub(r"((?<![\w-])" + kw + r"[ \t]+)(?!" + kw + r")(\S+)", self._secret, text)
        text = re.sub(r"((?<![\w-])(?:pre-shared-key|shared-key|password|authentication-key)[ \t]+)(?!" + kw + r")(\S+)"
                      r"(?=[ \t]*$)", self._secret, text, flags=re.M)        # a bare value ends the line
        text = re.sub(r"((?<![\w-])community[ \t]+(?:read|write)[ \t]+)(?!" + kw + r")(\S+)", self._secret, text)
        if self.comments:
            text, c = re.subn(r"^([ \t]*description[ \t]+).*$", r"\1comment", text, flags=re.M)
            self.stats["comments"] += c
        if self.names:
            text = re.sub(r"^([ \t]*sysname[ \t]+)(\S+)", lambda m: m.group(1) + self.fake("host", m.group(2)), text, flags=re.M)
            for u in sorted(set(re.findall(r"^[ \t]*local-user (\S+)", text, re.M)) - {"admin"}, key=len, reverse=True):
                text = re.sub(r"(?<![\w.@-])" + re.escape(u) + r"(?![\w.@-])", self.fake("user", u), text)
        return self.finish(text)

    def sonicwall(self, text):
        """.exp (base64 of key=value&...): decoded, values of keys naming a secret replaced (SW_SECRET), encoded again;
        decoded key=value text the same; E-CLI: the rest of a shared-secret / password / secret / community line."""
        t = text.strip()
        if len(t) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=\r\n]+&*", t):
            body = re.sub(r"\s+", "", t).rstrip("&")
            try:
                plain = base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                raise ValueError("The .exp file is not valid base64; nothing was saved.") from None
            return base64.b64encode(self.finish(self._sw_pairs(plain)).encode("utf-8")).decode("ascii") + t[len(t.rstrip("&")):]
        if re.search(r"(?:^|[&\n])[A-Za-z]\w*_\d+=", text[:200000]):
            return self.finish(self._sw_pairs(text))
        text = self.pem(text)
        text = re.sub(r"((?<![\w-])(?:shared-secret|password|secret|community|passphrase|pre-shared-key)[ \t]+)(\S.*)$",
                      self._secret, text, flags=re.M)
        if self.comments:
            text, c = re.subn(r"^([ \t]*comment[ \t]+).*$", r'\1"comment"', text, flags=re.M)
            self.stats["comments"] += c
        if self.names:
            text = re.sub(r"^([ \t]*firewall-name[ \t]+)(\S+)", lambda m: m.group(1) + self.fake("host", m.group(2).strip('"')),
                          text, flags=re.M)
        return self.finish(text)

    def _sw_pairs(self, text):
        """SonicWall prefs key=value pairs ('&' or line separated, URL-encoded values)."""
        def pair(m):
            k, v = m.group(2), m.group(3)
            if v and SW_SECRET.search(k):
                self.stats["secrets"] += 1
                v = "SANITIZED"
            elif v and self.comments and re.search(r"(?i)comment", k):
                self.stats["comments"] += 1
                v = "comment"
            elif v and self.names and k == "firewallName":
                v = self.fake("host", v)
            return f"{m.group(1)}{k}={v}"
        return re.sub(r"(^|[&\n])([A-Za-z][\w.\-]*)=([^&\n]*)", pair, text)


def _quotes(line):
    """Unescaped double quotes in a line (an odd count means a quoted value continues on the next line)."""
    return len(re.findall(r'(?<!\\)"', line))


def is_mask(s):
    """255.255.255.0 / 0.0.0.255 style masks (contiguous ones or contiguous zeros)."""
    try:
        n = int(ipaddress.IPv4Address(s))
    except ValueError:
        return False
    b = format(n, "032b")
    return bool(re.fullmatch(r"1*0*", b) or re.fullmatch(r"0*1*", b))


def detect(text):
    import migrate                                       # the same detection as loading a file for a migration
    return migrate.detect(text)


def cfg_from_zip(data):
    """The first .cfg file of a Huawei vrpcfg.zip (or None)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            n = next((i for i in z.infolist() if i.filename.lower().endswith(".cfg") and i.file_size < 64 << 20), None)
            return z.read(n) if n else None
    except (zipfile.BadZipFile, OSError):
        return None


def sophos_xml_from_tar(data):
    """Entities.xml from a Sophos export .tar (or None)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.lower().endswith("entities.xml"):
                    return t.extractfile(m).read()
    except tarfile.TarError:
        return None
    return None


def sanitize(text, vendor="", **opts):
    """-> (clean text, vendor, stats). vendor is detected when not given."""
    vendor = vendor or detect(text)
    if not vendor:
        raise ValueError("Not recognised as a FortiGate, Cisco ASA, Sophos, PAN-OS, Huawei USG or SonicWall configuration.")
    s = Sanitizer(**opts)
    out = getattr(s, vendor)(text)
    leftovers = [w for w in ("BEGIN RSA PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY", "BEGIN PRIVATE KEY") if w in out]
    if leftovers:
        raise ValueError("A private key could not be removed; nothing was saved.")
    return out, vendor, s.stats


if __name__ == "__main__":                              # self-check
    s = Sanitizer(key=b"k" * 32)
    a, b, c = s.ip("10.85.20.5"), s.ip("10.85.20.9"), s.ip("10.85.21.5")
    assert a.startswith("10.") and a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0] and a.endswith(".5")
    assert a.rsplit(".", 1)[0] != c.rsplit(".", 1)[0] and s.ip("255.255.255.0") == "255.255.255.0"
    assert s.ip("192.168.1.99").startswith("192.168.") and not ipaddress.IPv4Address(s.ip("1.2.3.4")).is_private
    t, v, st = sanitize('#config-version=FG100E-7.0.19-FW-build0696-1:opmode=0:vdom=0:user=admin\nconfig system global\n'
                        '    set hostname "HQ-FW1"\nend\nconfig user local\n    edit "jdoe"\n        set passwd ENC abc==\n    next\nend\n'
                        'config firewall address\n    edit "x"\n        set comment "Acme server"\n        set subnet 1.2.3.4 255.255.255.255\n    next\nend\n',
                        words=["Acme"])
    assert "abc==" not in t and "HQ-FW1" not in t and "1.2.3.4" not in t and "jdoe" not in t and "Acme" not in t, t
    assert "255.255.255.255" in t and st["secrets"] == 1
    t, v, st = sanitize('#config-version=FG100E-7.0.19-FW-build0696-1:opmode=0:vdom=0:user=admin\nconfig firewall address\n'
                        '    edit "y"\n        set comment "two\nlines here"\n        set subnet 10.1.1.0 255.255.255.0\n    next\nend\n')
    assert "lines here" not in t and 'set comment "comment"' in t and "set subnet" in t, t
    t, v, st = sanitize('<config version="11.1.0"><devices><entry name="localhost.localdomain"><deviceconfig><system>'
                        '<hostname>HQ-PA</hostname></system></deviceconfig><network><ike><gateway><entry name="g"><authentication>'
                        '<pre-shared-key><key>-AQ==SeCrEt1</key></pre-shared-key></authentication></entry></gateway></ike>'
                        '</network></entry></devices><mgt-config><users><entry name="admin"><phash>$5$hash2</phash></entry>'
                        '</users></mgt-config></config>')
    assert v == "paloalto" and "SeCrEt1" not in t and "hash2" not in t and "HQ-PA" not in t and st["secrets"] == 2, t
    t, v, st = sanitize("set deviceconfig system hostname HQ-PA\nset network ike gateway g authentication pre-shared-key key "
                        "-AQ==SeCrEt1\nset mgt-config users admin phash $5$hash2\nset address a ip-netmask 10.0.0.0/24\n")
    assert v == "paloalto" and "SeCrEt1" not in t and "hash2" not in t and "pre-shared-key key SANITIZED" in t, t
    t, v, st = sanitize("#\n sysname USG-HQ\n#\nike peer p\n pre-shared-key cipher %^%#AbC123%^%#\n#\nfirewall zone trust\n"
                        " add interface GigabitEthernet1/0/1\n#\nsnmp-agent community read cipher %^%#XyZ%^%# acl 2000\n"
                        "snmp-agent community write public2\n#\naaa\n local-user bob password irreversible-cipher $1a$Hh$\n#\n"
                        "security-policy\n rule name r1\n  action permit\n#\n")
    assert v == "huawei" and not re.search(r"AbC123|XyZ|public2|\$1a\$|USG-HQ|\bbob\b", t) and st["secrets"] == 4, (t, st)
    assert "acl 2000" in t and "add interface GigabitEthernet1/0/1" in t, t
    plain = "buildNum=7.0.1&firewallName=HQ-SW&ipsecSharedSecret_0=TopSecret9&bridge_bypass_on_reboot=on&addrObjId_0=X0+IP&" \
            "addrObjType_0=1&addrObjIp1_0=10.1.2.3&policyComment_0=Acme+rule&&"
    exp = base64.b64encode(plain.rstrip("&").encode()).decode() + "&&"
    t, v, st = sanitize(exp, words=["Acme"])
    back = base64.b64decode(t.rstrip("&")).decode()
    assert v == "sonicwall" and t.endswith("&&") and "TopSecret9" not in back and "HQ-SW" not in back, back
    assert "bridge_bypass_on_reboot=on" in back and "addrObjIp1_0=10.1.2.3" not in back and st["secrets"] == 1, back
    t, v, st = sanitize("address-object ipv4 a\n    host 10.1.1.1\nexit\naddress-object ipv4 b\n    host 10.1.1.2\nexit\n"
                        "vpn policy site-to-site p\n    shared-secret Abc123x Abc123x\nexit\n")
    assert v == "sonicwall" and "Abc123x" not in t and "shared-secret SANITIZED" in t, t
    print("sanitize self-check ok")
