"""Catalog of known products: how to find their latest version and how NVD names them (CPE)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    name: str
    cpe: tuple[str, ...] = ()           # NVD "vendor:product" pairs (all are queried)
    eol: str | None = None              # endoflife.date slug (release branches + EOL dates)
    github: tuple[str, str, str] | None = None  # (repo, tag regex, version format) for latest release
    static_latest: str | None = None    # fallback when no live source exists
    cpe_update_re: str | None = None    # splits "8.2p1" into CPE version "8.2" + update "p1"
    aliases: tuple[str, ...] = ()       # lowercase names nmap / users may use
    feed: str | None = None             # live latest-version feed: chrome | edge | ghrelease:<owner/repo>
    # device audit: regexes matched against installed-program names (group 1, if any, is the version)
    win: str | None = None
    linux: str | None = None
    mac: str | None = None
    version_parts: int | None = None    # keep only N version components ("0.81.0.0" -> "0.81")


PRODUCTS: dict[str, Product] = {
    "openssh": Product("OpenSSH", ("openbsd:openssh",),
                       github=("openssh/openssh-portable", r"^V_(\d+)_(\d+)_P(\d+)$", "{0}.{1}p{2}"),
                       cpe_update_re=r"^(\d+(?:\.\d+)*)(p\d+)$", aliases=("openssh",)),
    "dropbear": Product("Dropbear SSH", ("dropbear_ssh_project:dropbear_ssh", "matt_johnston:dropbear_ssh_server"),
                        github=("mkj/dropbear", r"^DROPBEAR_(\d+)\.(\d+)$", "{0}.{1}"),
                        aliases=("dropbear sshd", "dropbear")),
    "apache-http-server": Product("Apache httpd", ("apache:http_server",), eol="apache-http-server",
                                  aliases=("apache httpd", "apache")),
    "nginx": Product("nginx", ("f5:nginx", "nginx:nginx"), eol="nginx", aliases=("nginx",)),
    "openresty": Product("OpenResty", ("openresty:openresty",), aliases=("openresty",)),
    "iis": Product("Microsoft IIS", ("microsoft:internet_information_services",),
                   aliases=("microsoft iis httpd", "microsoft-iis", "microsoft ftpd")),
    "lighttpd": Product("lighttpd", ("lighttpd:lighttpd",),
                        github=("lighttpd/lighttpd1.4", r"^lighttpd-(\d+)\.(\d+)\.(\d+)$", "{0}.{1}.{2}"),
                        aliases=("lighttpd",)),
    "tomcat": Product("Apache Tomcat", ("apache:tomcat",), eol="tomcat", aliases=("apache tomcat",)),
    "jetty": Product("Eclipse Jetty", ("eclipse:jetty",), eol="eclipse-jetty", aliases=("jetty",)),
    "openssl": Product("OpenSSL", ("openssl:openssl",), eol="openssl", aliases=("openssl",)),
    "php": Product("PHP", ("php:php",), eol="php", aliases=("php",)),
    "python": Product("Python", ("python:python",), eol="python", aliases=("python",)),
    "werkzeug": Product("Werkzeug", ("palletsprojects:werkzeug",), aliases=("werkzeug", "werkzeug httpd")),
    "gunicorn": Product("Gunicorn", ("gunicorn:gunicorn",), aliases=("gunicorn",)),
    "squid": Product("Squid", ("squid-cache:squid",), aliases=("squid http proxy", "squid")),
    "vsftpd": Product("vsftpd", ("vsftpd_project:vsftpd", "beasts:vsftpd"), static_latest="3.0.5", aliases=("vsftpd",)),
    "proftpd": Product("ProFTPD", ("proftpd:proftpd",), eol="proftpd",
                       cpe_update_re=r"^(\d+(?:\.\d+)*)([a-z]\w*)$", aliases=("proftpd",)),
    "pure-ftpd": Product("Pure-FTPd", ("pureftpd:pure-ftpd",), aliases=("pure-ftpd",)),
    "unbound": Product("Unbound", ("nlnetlabs:unbound",),
                       github=("NLnetLabs/unbound", r"^release-(\d+)\.(\d+)\.(\d+)$", "{0}.{1}.{2}"),
                       aliases=("unbound",)),
    "bind": Product("ISC BIND", ("isc:bind",), eol="bind", aliases=("isc bind", "bind")),
    "dnsmasq": Product("dnsmasq", ("thekelleys:dnsmasq",), aliases=("dnsmasq",)),
    "filezilla-server": Product("FileZilla Server", ("filezilla-project:filezilla_server",),
                                aliases=("filezilla ftpd", "filezilla server")),
    "exim": Product("Exim", ("exim:exim",), eol="exim", aliases=("exim smtpd", "exim")),
    "postfix": Product("Postfix", ("postfix:postfix",), eol="postfix", aliases=("postfix smtpd", "postfix")),
    "sendmail": Product("Sendmail", ("sendmail:sendmail",), aliases=("sendmail",)),
    "dovecot": Product("Dovecot", ("dovecot:dovecot",), aliases=("dovecot imapd", "dovecot pop3d", "dovecot")),
    "mysql": Product("MySQL", ("oracle:mysql",), eol="mysql", aliases=("mysql",)),
    "mariadb": Product("MariaDB", ("mariadb:mariadb",), eol="mariadb", aliases=("mariadb",)),
    "postgresql": Product("PostgreSQL", ("postgresql:postgresql",), eol="postgresql",
                          aliases=("postgresql db", "postgresql")),
    "redis": Product("Redis", ("redis:redis",), eol="redis", aliases=("redis key-value store", "redis")),
    "memcached": Product("Memcached", ("memcached:memcached",), eol="memcached", aliases=("memcached",)),
    "mongodb": Product("MongoDB", ("mongodb:mongodb",), eol="mongodb", aliases=("mongodb",)),
    "samba": Product("Samba", ("samba:samba",), eol="samba", aliases=("samba smbd", "samba")),

    # ---- desktop / device software (used by the device audit)
    "chrome": Product("Google Chrome", ("google:chrome",), eol="chrome", feed="chrome",
                      win=r"^Google Chrome$", linux=r"^google-chrome-stable$", mac=r"^Google Chrome$"),
    "edge": Product("Microsoft Edge", ("microsoft:edge_chromium",), feed="edge",
                    win=r"^Microsoft Edge$", linux=r"^microsoft-edge-stable$", mac=r"^Microsoft Edge$"),
    "firefox": Product("Mozilla Firefox", ("mozilla:firefox",), eol="firefox",
                       win=r"^Mozilla Firefox\b(?!.*ESR)", linux=r"^firefox$", mac=r"^Firefox$"),
    "thunderbird": Product("Mozilla Thunderbird", ("mozilla:thunderbird",),
                           win=r"^Mozilla Thunderbird", linux=r"^thunderbird$", mac=r"^Thunderbird$"),
    "7-zip": Product("7-Zip", ("7-zip:7-zip",), feed="ghrelease:ip7z/7zip", win=r"^7-Zip\b",
                     linux=r"^7zip$", version_parts=2),
    "vlc": Product("VLC media player", ("videolan:vlc_media_player",),
                   github=("videolan/vlc", r"^(\d+)\.(\d+)\.(\d+)$", "{0}.{1}.{2}"),
                   win=r"^VLC media player", linux=r"^vlc$", mac=r"^VLC$"),
    "notepad++": Product("Notepad++", ("notepad-plus-plus:notepad\\+\\+",), eol="notepad-plus-plus",
                         win=r"^Notepad\+\+"),
    "putty": Product("PuTTY", ("putty:putty", "simon_tatham:putty"), win=r"^PuTTY release", linux=r"^putty$",
                     version_parts=2),
    "winscp": Product("WinSCP", ("winscp:winscp",), win=r"^WinSCP\b"),
    "wireshark": Product("Wireshark", ("wireshark:wireshark",), eol="wireshark",
                         win=r"^Wireshark\b", linux=r"^wireshark(?:-qt)?$", mac=r"^Wireshark$"),
    "virtualbox": Product("Oracle VirtualBox", ("oracle:vm_virtualbox",), eol="virtualbox",
                          win=r"^Oracle (?:VM )?VirtualBox\b", linux=r"^virtualbox(?:-\d+\.\d+)?$", mac=r"^VirtualBox$"),
    "vscode": Product("Visual Studio Code", ("microsoft:visual_studio_code",), feed="ghrelease:microsoft/vscode",
                      win=r"^Microsoft Visual Studio Code\b", linux=r"^code$", mac=r"^(?:Visual Studio )?Code$"),
    "docker-desktop": Product("Docker Desktop", ("docker:desktop",), win=r"^Docker Desktop$", mac=r"^Docker$"),
    "nmap": Product("Nmap", ("nmap:nmap",), github=("nmap/nmap", r"^v(\d+)\.(\d+)$", "{0}.{1}"), win=r"^Nmap\b", linux=r"^nmap$"),
    "npcap": Product("Npcap", ("nmap:npcap",), win=r"^Npcap\b"),
    "keepass": Product("KeePass", ("keepass:keepass",), win=r"^KeePass Password Safe"),
    "keepassxc": Product("KeePassXC", ("keepassxc:keepassxc",), feed="ghrelease:keepassxreboot/keepassxc",
                         win=r"^KeePassXC$", linux=r"^keepassxc$", mac=r"^KeePassXC$"),
    "openvpn-client": Product("OpenVPN", ("openvpn:openvpn",), eol="openvpn", win=r"^OpenVPN \d", linux=r"^openvpn$"),
    "openvpn-connect": Product("OpenVPN Connect", ("openvpn:connect",), win=r"^OpenVPN Connect", mac=r"^OpenVPN Connect$"),
    "winrar": Product("WinRAR", ("rarlab:winrar",), win=r"^WinRAR\b", version_parts=2),
    "teamviewer": Product("TeamViewer", ("teamviewer:teamviewer",), win=r"^TeamViewer\b", linux=r"^teamviewer$",
                          mac=r"^TeamViewer$"),
    "anydesk": Product("AnyDesk", ("anydesk:anydesk",), win=r"^AnyDesk\b", linux=r"^anydesk$", mac=r"^AnyDesk$"),
    "zoom": Product("Zoom Workplace", ("zoom:workplace_desktop", "zoom:meetings"),
                    win=r"^Zoom(?: Workplace)?\b", linux=r"^zoom$", mac=r"^zoom\.us$", version_parts=3),
    "acrobat-reader": Product("Adobe Acrobat Reader", ("adobe:acrobat_reader_dc", "adobe:acrobat_reader"),
                              win=r"^Adobe Acrobat(?: Reader)?\b", mac=r"^Adobe Acrobat Reader"),
    "python-win": Product("Python", ("python:python",), eol="python",
                          win=r"^Python (\d+\.\d+\.\d+) \((?:64|32)-bit\)$", linux=r"^python3\.(?:\d+)$",
                          mac=r"^Python (\d+\.\d+)$"),
    "nodejs": Product("Node.js", ("nodejs:node.js",), eol="nodejs", win=r"^Node\.js$", linux=r"^nodejs$"),
    "git": Product("Git", ("git-scm:git",), eol="git", win=r"^Git(?: version [\d.]+)?$", linux=r"^git$"),
    "powershell": Product("PowerShell 7", ("microsoft:powershell",), eol="powershell", win=r"^PowerShell 7",
                          linux=r"^powershell$", version_parts=3),
    "dotnet": Product(".NET Runtime", ("microsoft:.net",), eol="dotnet",
                      win=r"^Microsoft \.NET Runtime - (\d+\.\d+\.\d+)", linux=r"^dotnet-runtime-\d+\.\d+$"),
    "temurin": Product("Eclipse Temurin JDK", ("eclipse:temurin",), eol="eclipse-temurin",
                       win=r"^Eclipse Temurin (?:JDK|JRE) with Hotspot (\d+\.\d+\.\d+)"),
    "oracle-jdk": Product("Oracle Java JDK", ("oracle:jdk",), eol="oracle-jdk",
                          win=r"^Java(?:\(TM\))? SE Development Kit (\d+\.\d+\.\d+)"),
    "mysql-win": Product("MySQL Server", ("oracle:mysql",), eol="mysql", win=r"^MySQL Server \d"),
    "postgresql-win": Product("PostgreSQL", ("postgresql:postgresql",), eol="postgresql", win=r"^PostgreSQL \d+\b"),
    "openssl-win": Product("OpenSSL (standalone)", ("openssl:openssl",), eol="openssl", win=r"^OpenSSL\b"),
    "sudo": Product("sudo", ("sudo_project:sudo",),
                    github=("sudo-project/sudo", r"^v(\d+)\.(\d+)\.(\d+)(p\d+)?$", "{0}.{1}.{2}{3}"),
                    cpe_update_re=r"^(\d+(?:\.\d+)*)(p\d+)$", linux=r"^sudo$"),
    "curl": Product("curl", ("haxx:curl",), feed="ghrelease:curl/curl", linux=r"^curl$"),
    "linux-kernel": Product("Linux kernel", (), eol="linux"),
}

# Linux package names for the server products above (device audit)
_LINUX_PKGS = {
    "openssh": r"^openssh-server$", "openssl": r"^openssl$", "apache-http-server": r"^(?:apache2|httpd)$",
    "nginx": r"^nginx(?:-core)?$", "samba": r"^samba$", "vsftpd": r"^vsftpd$", "proftpd": r"^proftpd(?:-core|-basic)?$",
    "exim": r"^exim4?(?:-daemon-light|-daemon-heavy)?$", "postfix": r"^postfix$", "mysql": r"^mysql-server(?:-core-\d+\.\d+)?$",
    "mariadb": r"^mariadb-server(?:-core)?$", "postgresql": r"^postgresql-\d+$", "redis": r"^redis(?:-server)?$",
    "memcached": r"^memcached$", "php": r"^php\d+\.\d+-cli$", "dovecot": r"^dovecot-core$",
}
import re as _re  # noqa: E402


def _platform_regex(p: Product, key: str, plat: str) -> str | None:
    if plat == "windows":
        return p.win
    if plat == "macos":
        return p.mac
    return p.linux or _LINUX_PKGS.get(key)


def match_installed(items: list[dict], plat: str) -> list:
    """Turn an installed-program list [{name, version, publisher}] into Software for catalogued products."""
    from .fingerprints import make_software, split_version
    out, seen = [], set()
    pats = [(k, p, _re.compile(rx, _re.I)) for k, p in PRODUCTS.items() if (rx := _platform_regex(p, k, plat))]
    for it in items:
        name, raw_ver = it.get("name", ""), it.get("version", "") or ""
        for key, p, rx in pats:
            m = rx.search(name)
            if not m:
                continue
            text = m.group(1) if m.groups() and m.group(1) else raw_ver
            ver, _ = split_version(text)
            if not ver:
                mm = _re.search(r"\d+(?:\.\d+)+", text or "")
                ver = mm.group(0) if mm else None
            if ver and p.version_parts:
                ver = ".".join(ver.split(".")[: p.version_parts])
            if (key, ver) in seen:
                break
            seen.add((key, ver))
            sw = make_software(key, None, ver, raw=f"{name} {raw_ver}".strip(),
                               extra=raw_ver if plat == "linux" else "")
            out.append(sw)
            break
    return out


def find_product(name: str) -> str | None:
    """Map a free-text product name (from nmap or the user) to a catalog key."""
    n = name.strip().lower()
    if n in PRODUCTS:
        return n
    for key, p in PRODUCTS.items():
        if n == p.name.lower() or n in p.aliases:
            return key
    # loose match: "Apache httpd 2.4" / "OpenSSH (protocol 2.0)"
    for key, p in PRODUCTS.items():
        for alias in sorted(p.aliases, key=len, reverse=True):
            if n.startswith(alias):
                return key
    return None
