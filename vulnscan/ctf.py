"""CTF enumeration (`-T ctf`): the boring first 15 minutes on a box, automated.

For every web port: robots.txt, HTML comments, login forms, a short list of common paths, exposed .git / .env,
hostnames to add to the hosts file, and flag-shaped strings. Plus nmap's share / anonymous-login scripts when
nmap is installed, and a list of suggested next commands per service.

It only reads and reports. Nothing is exploited, brute-forced or written, and suggested commands are never run.
Text from the target is untrusted: it is stripped of control characters before display and never placed
in a suggested command unless it matches a strict pattern.
"""
from __future__ import annotations

import asyncio
import re
import secrets
from urllib.parse import urljoin, urlsplit

from .models import HostResult, PortResult, Risk
from .scanner import _exchange, quiet_resets
from .targets import Target

MAX_TARGETS = 8
WEB_PARALLEL = 10

# Short on purpose: things that are often there on CTF boxes. The next-step commands cover big wordlists.
PATHS = """admin admin.php administrator api api/v1 app assets backup backup.zip backup.tar.gz backup.sql backups bak
blog cgi-bin/ cms config config.php config.php.bak console contact css dashboard data database db debug dev
development docs download downloads files flag flag.txt graphql hidden home images img include includes index.html
index.php index.php.bak info.php install js login login.php logs manager/html manual notes notes.txt old panel
phpinfo.php phpmyadmin/ portal private public readme.md README.md register robots.txt secret secret.txt secrets
server-info server-status shell.php sitemap.xml static staging swagger swagger-ui.html swagger.json test test.php
tmp todo.txt upload upload.php uploads user users users.txt web.config wordpress wp-admin/ wp-content/ wp-login.php
.bash_history .DS_Store .env .git/HEAD .htpasswd .svn/entries .well-known/security.txt actuator actuator/env""".split()

# Reported only when the content proves it (servers often answer 200 or 403 to any dotfile)
PROOF = {".git/HEAD": re.compile(rb"^(ref: |[0-9a-f]{40})"), ".env": re.compile(rb"^[A-Za-z_][A-Za-z0-9_]*=", re.M),
         ".htpasswd": re.compile(rb"^[^\s:<]+:\S{8,}", re.M), ".DS_Store": re.compile(rb"^\x00\x00\x00\x01Bud1"),
         ".svn/entries": re.compile(rb"^\d+\s"), ".bash_history": re.compile(rb"^(?!\s*<)[ -~]+$", re.M)}

NSE_SCRIPTS = ["ftp-anon", "smb-enum-shares", "smb-os-discovery", "smb2-security-mode", "nfs-showmount",
               "ldap-rootdse", "ssl-cert", "ssh-auth-methods"]
_NSE_TITLE = {"ftp-anon": "Anonymous FTP file listing", "smb-enum-shares": "SMB shares",
              "smb-os-discovery": "SMB host information", "smb2-security-mode": "SMB signing",
              "nfs-showmount": "NFS exports", "ldap-rootdse": "LDAP directory information",
              "ssh-auth-methods": "SSH login methods"}

# (?<![.#\w-]) and no ':' / ';' keep CSS such as ".flag{color:red}" out
_FLAG = re.compile(r"(?<![.#\w-])(?:flag|htb|thm|\w{0,12}ctf\w{0,8})\{[^{}\s<>:;]{3,120}\}", re.I)
_LAB_HOST = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:htb|thm|vl|ctf|lab|box|local|offsec)\b", re.I)
_HOSTNAME = re.compile(r"^(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$")


def clean(text: str, limit: int = 1500) -> str:
    """Untrusted text -> printable, bounded (no terminal escape sequences)."""
    text = "".join(ch for ch in text.replace("\r", "").replace("\t", " ") if ch == "\n" or ch.isprintable())
    return text if len(text) <= limit else text[:limit] + " ..."


def lead(title: str, detail: str = "", port: int | None = None, severity: str = "INFO", rid: str = "ctf-lead") -> Risk:
    return Risk(rid, severity, clean(title, 200).replace("\n", " "), clean(detail), "", port, "ctf")


def is_web(p: PortResult) -> bool:
    svc = p.service.rstrip("?").lower()
    return p.protocol == "tcp" and (("http" in svc and "ncacn" not in svc) or bool(p.title))


# ------------------------------------------------------------------ HTTP
class Response:
    def __init__(self, raw: bytes):
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", lines[0])
        self.status = int(m.group(1)) if m else 0
        self.headers: dict[str, str] = {}
        for line in lines[1:]:
            k, sep, v = line.partition(":")
            if sep:
                self.headers.setdefault(k.strip().lower(), v.strip())
        self.text = self.body.decode("utf-8", "replace")

    @property
    def location(self) -> str:
        return self.headers.get("location", "")


class Web:
    def __init__(self, ip: str, p: PortResult, host: str, timeout: float):
        self.ip, self.port, self.host, self.timeout = ip, p.port, host, timeout
        self.tls = p.tls or p.service.startswith("https")
        self.sem = asyncio.Semaphore(WEB_PARALLEL)

    @property
    def url(self) -> str:
        default = 443 if self.tls else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http{'s' if self.tls else ''}://{host}" + ("" if self.port == default else f":{self.port}")

    async def get(self, path: str, max_bytes: int = 65536) -> Response | None:
        netloc = self.url.split("://", 1)[1]
        req = (f"GET /{path.lstrip('/')} HTTP/1.0\r\nHost: {netloc}\r\nUser-Agent: Mozilla/5.0 (vulnscan)\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode()
        # Small lab servers drop connections when busy: try again before calling a page missing
        for attempt in range(3):
            if attempt:
                await asyncio.sleep(0.5 * attempt)
            async with self.sem:
                data, _ = await _exchange(self.ip, self.port, req, max(self.timeout * 2, 5), self.tls,
                                          None if self.host == self.ip else self.host, max_bytes=max_bytes, idle=2)
            if data:
                r = Response(data)
                return r if r.status else None
        return None


def looks_real(path: str, r: Response | None, base: Response | None) -> bool:
    """Is this answer different from what the server says for a page that can't exist (soft 404)?"""
    if r is None or r.status in (400, 404, 410, 429, 501, 502, 503, 504):
        return False
    if path in PROOF:
        return r.status == 200 and bool(PROOF[path].search(r.body[:4096]))
    if base is None or r.status != base.status:
        return True
    if r.status in (301, 302, 303, 307, 308):
        # "/x -> /x/" is a real directory; "/x -> /login" for everything is a catch-all
        return urlsplit(r.location).path.rstrip("/") == "/" + path.rstrip("/")
    if r.status in (401, 403):
        return False
    return abs(len(r.body) - len(base.body)) > max(60, len(base.body) // 10)


def page_leads(r: Response, port: int, where: str) -> list[Risk]:
    """Leads that can be read off one page."""
    out = []
    comments = [c.strip() for c in re.findall(r"<!--(.*?)-->", r.text, re.S)]
    comments = [c for c in comments if c and not c.startswith(("[if", "<![endif"))][:10]
    if comments:
        out.append(lead(f"HTML comments on {where}", "\n".join(c[:300] for c in comments), port))
    if re.search(r"<input[^>]+type=[\"']?password", r.text, re.I):
        out.append(lead(f"Login form on {where}", "Try default credentials for the product, and anything found "
                        "elsewhere on the box.", port))
    if re.search(r"<input[^>]+type=[\"']?file", r.text, re.I):
        out.append(lead(f"File upload form on {where}", "Check what file types it accepts and where they end up.", port))
    m = re.search(r"<meta[^>]+name=[\"']?generator[\"']?[^>]+content=[\"']([^\"']{2,80})", r.text, re.I)
    if m:
        out.append(lead(f"Site is built with {m.group(1)}", "", port))
    return out


def flags_in(text: str) -> list[str]:
    return list(dict.fromkeys(m.group(0) for m in _FLAG.finditer(text)))[:5]


async def enum_web(ip: str, p: PortResult, host: str, timeout: float) -> tuple[list[Risk], set[str], dict]:
    """(leads, hostnames, facts for next steps)"""
    web = Web(ip, p, host, timeout)
    out: list[Risk] = []
    names: set[str] = set()
    facts: dict = {"url": web.url, "found": []}
    home = await web.get("")
    if home is None:
        return out, names, facts

    # Boxes usually redirect to a name like box.htb: note it, then look at the site under that name.
    target = urlsplit(home.location).hostname if home.location else None
    if target and target != host and _HOSTNAME.match(target):
        names.add(target)
        web.host = target
        facts["url"] = web.url
        home = await web.get("") or home
    elif home.status in (301, 302, 303, 307, 308):
        dest = urlsplit(urljoin(web.url + "/", home.location))
        if dest.hostname == web.host and dest.port in (None, web.port):
            home = await web.get(dest.path + (f"?{dest.query}" if dest.query else "")) or home

    names |= {m.group(0).lower() for m in _LAB_HOST.finditer(home.text)}
    out += page_leads(home, p.port, "the home page")
    seen_flags = {f: "/" for f in flags_in(home.text + "\n" + "\n".join(home.headers.values()))}
    if home.headers.get("x-powered-by"):
        out.append(lead(f"X-Powered-By: {home.headers['x-powered-by']}", "", p.port))
    if home.status == 401:
        out.append(lead("Web login required (HTTP 401)", home.headers.get("www-authenticate", ""), p.port))

    base = await web.get(f"{secrets.token_hex(8)}")
    results = await asyncio.gather(*(web.get(path) for path in PATHS))
    listing = []
    for path, r in zip(PATHS, results):
        if not looks_real(path, r, base):
            continue
        facts["found"].append(path)
        for f in flags_in(r.text):
            seen_flags.setdefault(f, "/" + path)
        if path == "robots.txt":
            rules = [ln.strip() for ln in r.text.splitlines() if re.match(r"\s*(dis)?allow\s*:|\s*#", ln, re.I)]
            if rules:
                out.append(lead("robots.txt lists paths", "\n".join(rules[:30]), p.port))
            continue
        if path in PROOF:
            title = {".git/HEAD": "Git repository exposed (.git)", ".env": "Secrets file exposed (.env)",
                     ".htpasswd": "Password hashes exposed (.htpasswd)"}.get(path, f"Hidden file exposed ({path})")
            out.append(lead(title, "Download it: it can hold source code, credentials and history.", p.port, "HIGH"))
            continue
        extra = f" -> {r.location}" if r.location else ""
        if re.search(r"<title>\s*(Index of|Directory listing)", r.text, re.I):
            extra += "  (directory listing)"
        listing.append(f"/{path}  [{r.status}, {len(r.body)} bytes]{extra}")
        if r.status == 200 and path not in ("index.html", "index.php"):
            out += [x for x in page_leads(r, p.port, "/" + path) if not x.title.startswith("Site is built")]
    lost = [path for path, r in zip(PATHS, results) if r is None]
    if lost:
        out.append(lead(f"{len(lost)} of {len(PATHS)} paths got no answer", "The server may be overloaded. Check these "
                        "yourself: " + " ".join("/" + x for x in lost[:40]), p.port))
    if listing:
        out.append(lead(f"{len(listing)} interesting path(s) found", "\n".join(listing), p.port))
    for f, where in seen_flags.items():
        out.append(lead(f"Possible flag: {f}", f"Found on {facts['url']}{where}", p.port, "HIGH", "ctf-flag"))
    return out, names, facts


# ------------------------------------------------------------------ nmap scripts
def script_leads(scripts: dict) -> tuple[list[Risk], set[str]]:
    """{(port or None, script id): output} -> leads and hostnames"""
    out, names = [], set()
    for (port, sid), text in sorted(scripts.items(), key=lambda kv: (kv[0][0] or 0, kv[0][1])):
        body = clean("\n".join(ln.rstrip() for ln in text.strip("\n").splitlines()), 1500)
        if not body.strip() or re.match(r"\s*(ERROR|false|Could not negotiate)", body):
            continue
        if sid == "ssl-cert":
            names |= {n.lower() for n in re.findall(r"(?:DNS:|commonName=)([A-Za-z0-9.-]+)", text)}
            continue
        if sid in _NSE_TITLE:
            names |= {m.group(0).lower() for m in _LAB_HOST.finditer(body)}
            out.append(lead(_NSE_TITLE[sid], body, port))
    return out, names


# ------------------------------------------------------------------ suggested commands
def _word(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._ -]", "", text or "").strip(" -")[:60]


def next_steps(h: HostResult, web: dict[int, dict], names: list[str]) -> list[dict]:
    """Suggested commands (Kali tool names), most useful first. Shown only, never run."""
    ip, out, once = h.ip, [], set()
    domain = names[0] if names else "DOMAIN"

    def add(why: str, cmd: str, port: int | None = None, key: str | None = None) -> None:
        if (key or cmd) not in once:
            once.add(key or cmd)
            out.append({"port": port, "why": why, "cmd": cmd})

    if names:
        add("Add the box's hostname(s) to your hosts file", f"echo '{ip} {' '.join(names)}' | sudo tee -a /etc/hosts")
    for p in h.ports:
        n, svc = p.port, p.service.rstrip("?").lower()
        ids = {r.id for r in p.risks}
        if n in web:
            url, found = web[n]["url"], web[n]["found"]
            if ".git/HEAD" in found:
                add("Download the exposed Git repository", f"git-dumper {url}/.git/ loot", n)
            if any(x.startswith(("wp-", "wordpress")) for x in found):
                add("Enumerate WordPress users and plugins", f"wpscan --url {url} --enumerate u,vp", n)
            add("Search for more pages with a big wordlist",
                f"gobuster dir -u {url} -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,txt,html,bak", n)
            host = urlsplit(url).hostname or ""
            if host in names:
                add("Look for subdomains (virtual hosts)", f"ffuf -u {url} -H 'Host: FUZZ.{host}' "
                    "-w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -ac", n)
        elif svc == "ftp" or n == 21:
            if "ftp-anon" in ids:
                add("Download everything from anonymous FTP", f"wget -m ftp://anonymous:anonymous@{ip}:{n}/", n)
            else:
                add("Try FTP logins you find elsewhere", f"ftp {ip} {n}", n)
        elif svc.startswith("ssh"):
            add("Log in once you have credentials or a key", f"ssh -p {n} USER@{ip}", n)
        elif n in (139, 445) or svc.startswith(("microsoft-ds", "netbios-ssn")):
            add("List SMB shares without a password", f"smbclient -N -L //{ip}/", n, "smb1")
            add("Enumerate SMB users, groups and policies", f"enum4linux-ng -A {ip}", n, "smb2")
        elif n in (111, 2049) or svc in ("nfs", "nfs_acl", "rpcbind"):
            add("List NFS exports, then mount them", f"showmount -e {ip}", n)
        elif n in (389, 636, 3268, 3269) or svc.startswith("ldap"):
            add("Read the LDAP naming contexts", f"ldapsearch -x -H ldap://{ip} -s base namingcontexts", n)
        elif n == 88 or svc.startswith("kerberos"):
            add("Domain controller: check a user list for AS-REP roasting",
                f"impacket-GetNPUsers {domain}/ -dc-ip {ip} -usersfile users.txt -no-pass", n)
        elif n == 53 and svc.startswith(("domain", "dns")):
            add("Try a DNS zone transfer", f"dig axfr @{ip} {domain}", 53)
        elif p.protocol == "udp" and n == 161:
            add("Dump SNMP (processes, users, software)", f"snmpwalk -v2c -c public {ip}", n)
        elif svc.startswith("smtp") or n == 25:
            add("Check which usernames exist", f"smtp-user-enum -M VRFY -U users.txt -t {ip} -p {n}", n)
        elif n in (5985, 5986) or svc.startswith("wsman"):
            add("WinRM shell once you have credentials", f"evil-winrm -i {ip} -u USER -p PASSWORD", n)
        elif n == 3389 or svc.startswith("ms-wbt"):
            add("Remote desktop once you have credentials", f"xfreerdp /v:{ip}:{n} /u:USER", n)
        elif n == 6379 or svc.startswith("redis"):
            add("Look through Redis", f"redis-cli -h {ip} -p {n}", n)
        elif "mysql" in svc or "mariadb" in svc:
            add("Try MySQL logins", f"mysql -h {ip} -P {n} -u root -p", n)
        elif svc.startswith("postgres") or n == 5432:
            add("Try PostgreSQL logins", f"psql -h {ip} -p {n} -U postgres", n)
        elif svc.startswith("ms-sql") or n == 1433:
            add("Try SQL Server logins", f"impacket-mssqlclient USER@{ip} -port {n}", n)
        elif svc.startswith("mongo") or n == 27017:
            add("Look through MongoDB", f"mongosh mongodb://{ip}:{n}", n)
        elif svc == "rsync" or n == 873:
            add("List rsync modules", f"rsync --list-only rsync://{ip}:{n}/", n)
        elif n == 2375:
            add("List containers on the open Docker API", f"docker -H tcp://{ip}:{n} ps -a", n)
        elif p.protocol == "tcp" and "msrpc" not in svc and "ncacn" not in svc and n < 49152:
            add("Unrecognised service: connect and see what it says", f"nc -nv {ip} {n}", n)
    # searchsploit for identified versions, the ones with the scariest CVEs first
    sws = [(p.port, s) for p in h.ports for s in p.software if s.version]
    sws.sort(key=lambda x: (x[1].kev_count(), x[1].max_epss(), x[1].max_score()), reverse=True)
    for port, s in sws[:6]:
        m = re.match(r"\d+(?:\.\d+)*", s.version)
        name = _word(s.name)
        if m and name:
            add(f"Look for public exploits for {name} {m.group(0)}", f"searchsploit {name} {m.group(0)}", port)
    return out


# ------------------------------------------------------------------ entry point
def check_targets(targets: list[Target]) -> None:
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"the CTF template is for single boxes (max {MAX_TARGETS} targets, got {len(targets)}). "
                         "Use the discovery template to find the box first.")


async def _enumerate(hosts: list[HostResult], hostnames: dict[str, str], timeout: float, on_progress) -> dict:
    quiet_resets()
    jobs = [(h, p) for h in hosts for p in h.ports if is_web(p)]
    if on_progress:
        on_progress("ctf", 0, len(jobs), "Enumerating web servers")
    done, results = 0, {}

    async def one(h: HostResult, p: PortResult) -> None:
        nonlocal done
        try:
            leads, names, facts = await enum_web(h.ip, p, hostnames.get(h.ip) or h.ip, timeout)
        except Exception as e:  # noqa: BLE001 - one odd web server must not lose the others
            leads, names, facts = [lead("Web enumeration failed on this port", str(e), p.port)], set(), None
        p.risks += leads
        if facts:
            results[(h.ip, p.port)] = (names, facts)
        done += 1
        if on_progress:
            on_progress("ctf", done, len(jobs), "Enumerating web servers")

    await asyncio.gather(*(one(h, p) for h, p in jobs))
    return results


def assess(hosts: list[HostResult], targets: list[Target], scripts: dict[str, dict] | None = None,
           timeout: float = 1.5, on_progress=None) -> None:
    """Add leads and next steps to every host. Run after risks.assess and the CVE analysis."""
    hostnames = {t.ip: t.hostname for t in targets if t.hostname}
    results = asyncio.run(_enumerate(hosts, hostnames, timeout, on_progress))
    for h in hosts:
        leads, names = script_leads((scripts or {}).get(h.ip, {}))
        by_port = {p.port: p for p in h.ports if p.protocol == "tcp"}
        for r in leads:
            (by_port[r.port].risks if r.port in by_port else h.risks).append(r)
        web = {}
        for (ip, port), (found_names, facts) in results.items():
            if ip == h.ip:
                names |= found_names
                web[port] = facts
        known = (hostnames.get(h.ip) or "").lower()
        ordered = sorted((n for n in names if n != known and _HOSTNAME.match(n)), key=lambda n: (n.count("."), n))[:8]
        if ordered:
            h.risks.append(lead("Hostname(s) for the hosts file: " + ", ".join(ordered),
                                "The box refers to itself by name. Websites often only work under that name."))
        h.next_steps = next_steps(h, web, ordered)
