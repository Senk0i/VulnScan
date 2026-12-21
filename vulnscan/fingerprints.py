"""Turn raw banners / probe responses into (service, software+version) identifications."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Software
from .products import PRODUCTS

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 81: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2181: "zookeeper", 2375: "docker", 3000: "http",
    3128: "http-proxy", 3306: "mysql", 3389: "ms-wbt-server", 5000: "http", 5432: "postgresql",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes", 8000: "http",
    8080: "http-proxy", 8443: "https-alt", 8888: "http", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}

_DISTROS = [
    (r"ubuntu", "Ubuntu"), (r"debian|deb\d+u\d+|\+deb", "Debian"), (r"raspbian", "Raspbian"),
    (r"\.el\d|\bel\d+\b|rhel|red ?hat|centos|rocky|alma", "RHEL-family"), (r"amzn", "Amazon Linux"),
    (r"suse", "SUSE"), (r"alpine", "Alpine"), (r"freebsd", "FreeBSD"), (r"fedora", "Fedora"),
    (r"fips", "vendor FIPS build"),
]


@dataclass
class Ident:
    service: str
    software: list[Software] = field(default_factory=list)
    banner: str | None = None
    title: str | None = None


def split_version(text: str) -> tuple[str | None, str]:
    """'1.0.2k-fips' -> ('1.0.2k', 'fips'); '8.2p1' -> ('8.2p1', '')."""
    m = re.match(r"\s*(\d+(?:\.\d+)*(?:[a-z]+\d*)?)(.*)", text or "", re.I)
    if not m:
        return None, text or ""
    return m.group(1), m.group(2).strip(" -_+~.()")


def detect_distro(text: str) -> str | None:
    for rx, name in _DISTROS:
        if re.search(rx, text or "", re.I):
            return name
    return None


def make_software(product: str | None, display: str | None, version_text: str | None = None,
                  raw: str | None = None, extra: str = "") -> Software:
    version, rest = split_version(version_text) if version_text else (None, "")
    entry = PRODUCTS.get(product) if product else None
    return Software(
        name=display or (entry.name if entry else (product or "unknown")),
        product=product if entry else None,
        version=version,
        raw=raw,
        distro=detect_distro(f"{rest} {extra}"),
        cpes=list(entry.cpe) if entry else [],
    )


def _first_line(data: bytes) -> str:
    text = data.decode("latin-1", "replace")
    for line in text.splitlines():
        clean = "".join(ch for ch in line if ch.isprintable()).strip()
        if clean:
            return clean[:200]
    return ""


# (service, regex, product key, display name) - first group, if any, is the version
_BANNER_SIGS = [
    ("ssh", r"^SSH-[\d.]+-OpenSSH[_-](\S+)\s*(.*)", "openssh", "OpenSSH"),
    ("ssh", r"^SSH-[\d.]+-dropbear[_-]?(\S*)", "dropbear", "Dropbear SSH"),
    ("ftp", r"vsFTPd (\d[\w.]*)", "vsftpd", "vsftpd"),
    ("ftp", r"ProFTPD (\d[\w.]*)", "proftpd", "ProFTPD"),
    ("ftp", r"FileZilla Server(?: version)? (\d[\w.]*)", "filezilla-server", "FileZilla Server"),
    ("ftp", r"Pure-FTPd", "pure-ftpd", "Pure-FTPd"),
    ("ftp", r"Microsoft FTP Service", "iis", "Microsoft IIS FTP"),
    ("smtp", r"^220.*?\bExim (\d[\w.]*)", "exim", "Exim"),
    ("smtp", r"^220.*?\bPostfix", "postfix", "Postfix"),
    ("smtp", r"^220.*?Sendmail (\d[\w.]*)", "sendmail", "Sendmail"),
    ("pop3", r"^\+OK.*Dovecot", "dovecot", "Dovecot"),
    ("imap", r"^\* OK.*Dovecot", "dovecot", "Dovecot"),
]
_BANNER_SIGS = [(s, re.compile(rx, re.I | re.M), p, d) for s, rx, p, d in _BANNER_SIGS]

SMTP_PORTS = {25, 465, 587, 2525}


def identify_banner(data: bytes, port: int) -> Ident | None:
    if not data:
        return None
    first = _first_line(data)
    if data[:1] == b"\xff":
        return Ident("telnet", banner=first or "(telnet negotiation)")
    text = data.decode("latin-1", "replace")
    for service, rx, product, display in _BANNER_SIGS:
        m = rx.search(text)
        if not m:
            continue
        version = m.group(1) if m.groups() and m.group(1) else None
        extra = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
        if service == "ftp" and port in SMTP_PORTS:
            continue
        return Ident(service, [make_software(product, display, version, raw=first, extra=extra)], first)
    if text.startswith("SSH-"):
        m = re.match(r"SSH-[\d.]+-(\S+)", text)
        sw = make_software(None, m.group(1) if m else "unknown SSH", None, raw=first)
        return Ident("ssh", [sw], first)
    if text.startswith("220"):
        svc = "smtp" if port in SMTP_PORTS or re.search(r"SMTP", text, re.I) else "ftp"
        return Ident(svc, banner=first)
    if text.startswith("+OK"):
        return Ident("pop3", banner=first)
    if text.startswith("* OK"):
        return Ident("imap", banner=first)
    m = re.match(r"RFB (\d{3}\.\d{3})", text)
    if m:
        return Ident("vnc", banner=first)
    return None


def identify_mysql(data: bytes) -> Ident | None:
    # MySQL/MariaDB greeting: 3-byte length, seq 0, protocol 10, null-terminated version string
    if len(data) < 6 or data[3] != 0:
        return None
    if data[4] == 0x0A:
        end = data.find(b"\x00", 5)
        if end == -1:
            return None
        ver = data[5:end].decode("latin-1", "replace")
        if not re.match(r"\d", ver):
            return None
        if "mariadb" in ver.lower():
            ver2 = re.sub(r"^5\.5\.5-", "", ver)
            return Ident("mysql", [make_software("mariadb", "MariaDB", ver2, raw=ver, extra=ver2)], ver)
        return Ident("mysql", [make_software("mysql", "MySQL", ver, raw=ver, extra=ver)], ver)
    if data[4] == 0xFF and (b"MySQL" in data or b"MariaDB" in data or b"not allowed to connect" in data):
        msg = data[7:].decode("latin-1", "replace")
        product = "mariadb" if "MariaDB" in msg else "mysql"
        return Ident("mysql", [make_software(product, None, None, raw=msg[:120])], msg[:120])
    return None


def identify_redis(data: bytes) -> Ident | None:
    text = data.decode("latin-1", "replace")
    m = re.search(r"redis_version:([\d.]+)", text)
    if m:
        return Ident("redis", [make_software("redis", "Redis", m.group(1), raw=f"redis_version:{m.group(1)}")],
                     "INFO server answered without authentication")
    if text.startswith(("-NOAUTH", "-DENIED", "-ERR")):
        return Ident("redis", [make_software("redis", "Redis", None, raw=_first_line(data))], _first_line(data))
    return None


def identify_memcached(data: bytes) -> Ident | None:
    m = re.match(rb"VERSION (\S+)", data)
    if m:
        v = m.group(1).decode()
        return Ident("memcached", [make_software("memcached", "Memcached", v, raw=f"VERSION {v}")], f"VERSION {v}")
    return None


# Server-header token name -> (product key, display name)
_HTTP_TOKENS = {
    "apache": ("apache-http-server", "Apache httpd"), "nginx": ("nginx", "nginx"),
    "microsoft-iis": ("iis", "Microsoft IIS"), "lighttpd": ("lighttpd", "lighttpd"),
    "openssl": ("openssl", "OpenSSL"), "php": ("php", "PHP"), "openresty": ("openresty", "OpenResty"),
    "werkzeug": ("werkzeug", "Werkzeug"), "gunicorn": ("gunicorn", "Gunicorn"),
    "python": ("python", "Python"), "squid": ("squid", "Squid"), "jetty": ("jetty", "Eclipse Jetty"),
}
_IGNORE_TOKENS = {"mod_ssl", "mod_fcgid", "mod_wsgi", "mod_perl", "perl", "dav", "svn", "mod_jk"}


def _software_from_header(value: str, seen: set[str]) -> list[Software]:
    out: list[Software] = []
    distro_hint = value  # "(Ubuntu)" etc. applies to every component in the header
    tokens = re.findall(r"([A-Za-z][\w\-]*)/(\d[\w.\-]*)", value)
    m = re.search(r"Jetty\((\d[\w.]*)\)", value)
    if m:
        tokens.append(("jetty", m.group(1)))
    if not tokens:
        bare = re.match(r"\s*([A-Za-z][\w\-]*)", value)
        if bare:
            tokens = [(bare.group(1), "")]
    for name, ver in tokens:
        key = name.lower()
        if key in _IGNORE_TOKENS or key in seen:
            continue
        seen.add(key)
        product, display = _HTTP_TOKENS.get(key, (None, name))
        out.append(make_software(product, display, ver or None, raw=value.strip(), extra=f"{ver} {distro_hint}"))
    return out


def identify_http(data: bytes) -> Ident | None:
    text = data.decode("latin-1", "replace")
    if not text.startswith("HTTP/"):
        return None
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), v.strip())
    seen: set[str] = set()
    software: list[Software] = []
    if "server" in headers:
        software += _software_from_header(headers["server"], seen)
    if "x-powered-by" in headers:
        software += _software_from_header(headers["x-powered-by"], seen)
    m = re.search(r"Apache Tomcat/(\d[\w.]*)", body)
    if m and "tomcat" not in seen:
        software.append(make_software("tomcat", "Apache Tomcat", m.group(1), raw=m.group(0)))
    if "x-aspnet-version" in headers:
        software.append(make_software(None, "ASP.NET", headers["x-aspnet-version"], raw="X-AspNet-Version"))
    title = None
    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if t:
        title = " ".join(t.group(1).split())[:100] or None
    banner = lines[0] + (f" | Server: {headers['server']}" if "server" in headers else "")
    return Ident("http", software, banner, title)


def guess_service(port: int) -> str:
    return COMMON_PORTS.get(port, "unknown")
