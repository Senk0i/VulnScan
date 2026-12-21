"""Risky-service checks: dangerous configurations that matter regardless of software version.

Every check is a single harmless handshake or read-only request (for example a SOCKS greeting,
an FTP "anonymous" login attempt, a VNC security-type list, or a TLS handshake). Nothing is
relayed through proxies, written, or brute-forced.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import re
import socket
import ssl
import tempfile

from .intel import is_public
from .models import HostResult, PortResult, Risk
from .scanner import _exchange, _tls_context, quiet_resets

SOCKS_PORTS = {1080, 1081, 1085, 7890, 7891, 9050, 9150, 10808}
# Default ports of offensive frameworks' team servers / listeners
C2_PORTS = {50050: "Cobalt Strike team server", 31337: "Sliver multiplayer / Back Orifice",
            40056: "Havoc team server", 4444: "Metasploit default handler", 5000: None, 1337: "common backdoor port"}
C2_PORTS = {k: v for k, v in C2_PORTS.items() if v}
C2_TLS_PORTS = {50050, 31337, 40056, 7443, 8443, 443, 4444}
_C2_CERT = re.compile(r"cobalt ?strike|major cobalt|advancedpentesting|metasploit|meterpreter|\bcovenant\b|"
                      r"\bmythic\b|\bsliver\b|\bhavoc\b|poshc2|powershell ?empire|brute ?ratel|\bmerlin\b|"
                      r"\bnighthawk\b|\bbadger\b|\bdeimos\b|\bvillain\b", re.I)
# A shell prompt sent unprompted: "Microsoft Windows [Version", "C:\Windows\system32>", "root@box:~# ", "sh-5.1$ "
_SHELL = re.compile(r"^(Microsoft Windows \[Version|\(c\) Microsoft Corporation)|^[A-Z]:\\[^<>]{0,80}>\s*$|"
                    r"^[\w.\-]+@[\w.\-]+:[~/][^\s]*\s?[#$]\s*$|^(sh|bash|zsh)-\d[\d.]*[#$]\s*$|uid=\d+\(\w+\) gid=|"
                    r"^PS [A-Z]:\\[^>]*>\s*$|^#\s*$", re.M)


def _adb_packet() -> bytes:
    import struct
    payload = b"host::\x00"
    cmd = 0x4E584E43  # "CNXN"
    return struct.pack("<6I", cmd, 0x01000000, 256 * 1024, len(payload), sum(payload) & 0xFFFFFFFF,
                       cmd ^ 0xFFFFFFFF) + payload
PROXY_PORTS = {3128, 3129, 8000, 8080, 8081, 8118, 8123, 8888, 9090}
VNC_PORTS = set(range(5900, 5911))
_PROXY_MARK = re.compile(rb"^(via|x-squid|proxy-|x-cache)|squid|privoxy|tinyproxy|mitmproxy|ccproxy|proxy", re.I | re.M)


def _unknown(p: PortResult) -> bool:
    return p.service.endswith("?") or p.service in ("unknown", "tcpwrapped")


async def _open(ip: str, port: int, timeout: float):
    return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)


async def _close(writer) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except Exception:
        pass


# ------------------------------------------------------------------ individual checks
async def check_socks(ip: str, p: PortResult, timeout: float) -> Risk | None:
    data, _ = await _exchange(ip, p.port, b"\x05\x01\x00", timeout, idle=0.4, max_bytes=16)
    if not data or len(data) < 2 or data[0] != 5:
        return None
    if data[1] == 0:
        return Risk("open-socks", "HIGH", "Open SOCKS5 proxy (no password)",
                    "Any device on the network can route traffic through this host, hiding where it came from. "
                    "Often a forgotten proxy/VPN app or a compromised IoT device.",
                    "Turn the proxy off, or require a username and password and bind it to 127.0.0.1.", p.port)
    if data[1] == 2:
        return Risk("socks-auth", "INFO", "SOCKS5 proxy (password required)",
                    "A SOCKS proxy is running and requires authentication.",
                    "Make sure you know what runs it; close it if unused.", p.port)
    return None


async def check_http_proxy(ip: str, p: PortResult, timeout: float) -> Risk | None:
    probe = b"CONNECT vulnscan-proxy-test.invalid:443 HTTP/1.1\r\nHost: vulnscan-proxy-test.invalid:443\r\n\r\n"
    data, _ = await _exchange(ip, p.port, probe, max(timeout, 3), idle=0.5, max_bytes=4096)
    m = re.match(rb"HTTP/1\.[01] (\d{3})", data or b"")
    if not m:
        return None
    code = int(m.group(1))
    if code == 407:
        return Risk("proxy-auth", "INFO", "HTTP proxy (password required)",
                    "An HTTP proxy is running and requires authentication.", "Close it if unused.", p.port)
    if code == 200 or (code in (500, 502, 503, 504) and _PROXY_MARK.search(data)):
        return Risk("open-proxy", "HIGH", "Open HTTP proxy",
                    f"The service accepted a CONNECT request (HTTP {code}): anyone on the network can relay "
                    "traffic through it.", "Restrict the proxy to trusted clients or require authentication.", p.port)
    return None


async def check_ftp(ip: str, p: PortResult, timeout: float) -> list[Risk]:
    out = [Risk("ftp-cleartext", "LOW", "FTP sends passwords unencrypted",
                "Plain FTP transmits logins and files in clear text.", "Use SFTP or FTPS instead.", p.port)]
    try:
        reader, writer = await _open(ip, p.port, timeout)
    except (OSError, asyncio.TimeoutError):
        return out

    async def reply() -> int:
        while True:
            line = await asyncio.wait_for(reader.readline(), max(timeout, 3))
            if not line:
                return 0
            m = re.match(rb"(\d{3})([ -])", line)
            if m and m.group(2) == b" ":
                return int(m.group(1))

    try:
        if await reply() == 220:
            writer.write(b"USER anonymous\r\n")
            await writer.drain()
            code = await reply()
            if code == 331:
                writer.write(b"PASS anonymous@example.com\r\n")
                await writer.drain()
                code = await reply()
            if code == 230:
                out.insert(0, Risk("ftp-anon", "MEDIUM", "Anonymous FTP login allowed",
                                   "Anyone can log in without a password and read (possibly write) files.",
                                   "Disable anonymous access (e.g. anonymous_enable=NO in vsftpd).", p.port))
            writer.write(b"QUIT\r\n")
            await writer.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        await _close(writer)
    return out


async def check_vnc(ip: str, p: PortResult, timeout: float) -> Risk | None:
    try:
        reader, writer = await _open(ip, p.port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        hello = await asyncio.wait_for(reader.readexactly(12), max(timeout, 3))
        if not hello.startswith(b"RFB "):
            return None
        minor = int(hello[8:11] or b"3")
        writer.write(b"RFB 003.008\n" if minor >= 7 else b"RFB 003.003\n")
        await writer.drain()
        if minor >= 7:
            n = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            types = set(await asyncio.wait_for(reader.readexactly(n), timeout)) if n else set()
        else:
            types = {int.from_bytes(await asyncio.wait_for(reader.readexactly(4), timeout), "big")}
        if 1 in types:
            return Risk("vnc-noauth", "CRITICAL", "VNC remote desktop with no password",
                        "Anyone who can reach this port can see and control the screen.",
                        "Set a VNC password (or disable VNC) and restrict it to trusted addresses.", p.port)
        return Risk("vnc", "LOW", "VNC remote desktop reachable",
                    "VNC is password protected but exposed; VNC passwords are often short and brute-forceable.",
                    "Restrict it with the firewall or tunnel it over SSH/VPN.", p.port)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError):
        return None
    finally:
        await _close(writer)


async def check_redis(ip: str, p: PortResult, timeout: float) -> Risk | None:
    data, _ = await _exchange(ip, p.port, b"PING\r\n", max(timeout, 2), idle=0.4, max_bytes=256)
    if data and data.startswith(b"+PONG"):
        return Risk("redis-noauth", "HIGH", "Redis without a password",
                    "Anyone on the network can read and change all data, and Redis can be abused to write files "
                    "(a common route to full takeover).",
                    "Set requirepass / ACLs and bind Redis to 127.0.0.1.", p.port)
    return None


async def check_http_json(ip: str, p: PortResult, timeout: float, path: str, marker: bytes) -> bool:
    req = f"GET {path} HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode()
    data, _ = await _exchange(ip, p.port, req, max(timeout, 3), tls=p.tls, max_bytes=16384)
    return bool(data and data.startswith(b"HTTP/") and b" 200 " in data.split(b"\r\n", 1)[0] and marker in data)


def _decode_cert(der: bytes) -> dict:
    """Parse a DER certificate with CPython's built-in decoder (needs a file)."""
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _tls_facts(ip: str, port: int, timeout: float) -> tuple[dict, str | None, str | None]:
    """(certificate, negotiated version, old version accepted or None)."""
    cert, version, old = {}, None, None
    try:
        with socket.create_connection((ip, port), timeout=max(timeout, 3)) as s:
            with _tls_context().wrap_socket(s) as ss:
                version = ss.version()
                der = ss.getpeercert(binary_form=True)
                if der:
                    cert = _decode_cert(der)
    except (OSError, ssl.SSLError, ValueError):
        return cert, version, old
    try:
        ctx = _tls_context()
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection((ip, port), timeout=max(timeout, 3)) as s:
            with ctx.wrap_socket(s) as ss:
                old = ss.version()
    except (OSError, ssl.SSLError, ValueError):
        pass
    return cert, version, old


def _cn(name) -> str:
    for rdn in name or ():
        for k, v in rdn:
            if k == "commonName":
                return v
    return ""


def _name_text(name) -> str:
    return ", ".join(f"{k}={v}" for rdn in (name or ()) for k, v in rdn)


async def check_tls(ip: str, p: PortResult, timeout: float) -> list[Risk]:
    cert, version, old = await asyncio.to_thread(_tls_facts, ip, p.port, timeout)
    out: list[Risk] = []
    certtext = f"{_name_text(cert.get('subject'))} / {_name_text(cert.get('issuer'))}"
    if cert:
        p.cert = f"{_cn(cert.get('subject')) or _name_text(cert.get('subject'))[:60]} | serial {cert.get('serialNumber', '?')} " \
                 f"| expires {cert.get('notAfter', '?')}"
    m = _C2_CERT.search(certtext)
    if m:
        out.append(Risk("c2-cert", "CRITICAL", f"TLS certificate of a C2 / hacking framework ('{m.group(0)}')",
                        f"The certificate ({certtext[:200]}) matches the default of an offensive security framework. "
                        "Unless you run a pentest lab, this host is likely a command-and-control server.",
                        "Investigate the host: who runs it, and which devices connect to it. Isolate it if unexpected.",
                        p.port, "threat"))
    if cert.get("serialNumber", "").upper().lstrip("0") == "8BB00EE":
        out.append(Risk("c2-cert", "CRITICAL", "Default Cobalt Strike certificate (serial 8BB00EE)",
                        "This is the certificate Cobalt Strike ships with: a strong sign of a C2 server.",
                        "Investigate and isolate the host.", p.port, "threat"))
    if version and not p.tls_version:
        p.tls, p.tls_version = True, version
    if old:
        out.append(Risk("tls-old", "MEDIUM", f"Accepts outdated {old.replace('v', ' ')}",
                        "TLS 1.0/1.1 have known weaknesses and are disabled in all modern browsers.",
                        "Allow only TLS 1.2 and 1.3 (update the device firmware/server config).", p.port))
    if cert.get("notAfter"):
        try:
            expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
        except ValueError:
            expires = None
        if expires:
            days = (expires - dt.datetime.now(dt.timezone.utc)).days
            cn = _cn(cert.get("subject"))
            label = f"certificate{f' for {cn}' if cn else ''}"
            if days < 0:
                out.append(Risk("tls-expired", "MEDIUM", "TLS certificate expired",
                                f"The {label} expired on {expires:%Y-%m-%d} ({-days} days ago). Users learn to click "
                                "through warnings, which makes interception easy to miss.",
                                "Renew the certificate (or update the device so it generates a new one).", p.port))
            elif days <= 30:
                out.append(Risk("tls-expiring", "LOW", f"TLS certificate expires in {days} days",
                                f"The {label} expires on {expires:%Y-%m-%d}.", "Renew it before it lapses.", p.port))
        if cert.get("subject") and cert.get("subject") == cert.get("issuer"):
            out.append(Risk("tls-selfsigned", "INFO", "Self-signed TLS certificate",
                            "Normal for routers and home devices, but browsers can't verify you're talking to the "
                            "real device.", "Nothing needed on a home network; use a trusted certificate on servers.",
                            p.port))
    return out


# ------------------------------------------------------------------ static rules (no extra traffic)
def _threat_static(p: PortResult) -> list[Risk]:
    out = []
    svc = p.service.rstrip("?").lower()
    banner = (p.banner or "")[:500]
    if svc in ("bindshell", "shell") or _SHELL.search(banner):
        out.append(Risk("bind-shell", "CRITICAL", "Command shell open with no login (backdoor)",
                        f"Connecting to this port gives a shell prompt straight away ({banner[:60]!r}). Legitimate "
                        "software never does this; it is how many backdoors and exploit payloads work.",
                        "Treat the device as compromised: disconnect it from the network and investigate or reinstall.",
                        p.port, "threat"))
    if p.port in C2_PORTS and (_unknown(p) or p.tls or svc.endswith("ssl")):
        out.append(Risk("c2-port", "HIGH", f"Open port used by hacking tools ({C2_PORTS[p.port]})",
                        f"Port {p.port} is the default for {C2_PORTS[p.port]}, and the service here doesn't identify "
                        "itself as anything ordinary.",
                        "Find which program listens on it; close it if it isn't something you set up.", p.port, "threat"))
    if svc.startswith("irc") or p.port in (6666, 6667, 6697):
        out.append(Risk("irc", "MEDIUM", "IRC server/port open",
                        "IRC is rarely used on home or office devices but is a classic botnet command channel.",
                        "Check what runs it; remove it if unexpected.", p.port, "threat"))
    return out


async def check_adb(ip: str, p: PortResult, timeout: float) -> Risk | None:
    data, _ = await _exchange(ip, p.port, _adb_packet(), max(timeout, 3), idle=0.5, max_bytes=4096)
    if not data or len(data) < 4:
        return None
    if data[:4] == b"CNXN":
        info = data[24:].split(b"\x00")[0].decode("ascii", "replace")[:120]
        return Risk("adb-open", "CRITICAL", "Android Debug Bridge open without authorisation",
                    "Anyone on the network can install apps and run commands on this Android device "
                    f"({info or 'device'}). Worms such as ADB.Miner spread this way, and it is often left on by "
                    "malware-infected TV boxes.",
                    "Turn off 'ADB debugging' / 'Network debugging' in Developer options.", p.port, "threat")
    if data[:4] == b"AUTH":
        return Risk("adb-auth", "MEDIUM", "Android Debug Bridge (network debugging) enabled",
                    "ADB over the network is on, though it asks for authorisation.",
                    "Turn off network/ADB debugging in Developer options when not in use.", p.port)
    return None


def _static(p: PortResult) -> list[Risk]:
    svc, port = p.service.rstrip("?"), p.port
    names = " ".join(sw.name.lower() for sw in p.software)
    if svc.startswith("telnet") or (port == 23 and _unknown(p)):
        return [Risk("telnet", "HIGH", "Telnet login open",
                     "Telnet sends usernames and passwords in clear text and is a favourite target of IoT botnets "
                     "(Mirai and successors) that try default passwords.",
                     "Disable Telnet; use SSH if remote login is needed.", port)]
    if port == 2323:
        return [Risk("telnet", "HIGH", "Telnet (alternate port) open",
                     "Port 2323 is a common alternate Telnet port targeted by IoT botnets.", "Disable it.", port)]
    if svc.startswith(("mongod", "mongodb")) or port == 27017:
        return [Risk("mongodb", "MEDIUM", "MongoDB reachable from the network",
                     "Unauthenticated MongoDB instances are routinely wiped and ransomed.",
                     "Enable authorization and bind to 127.0.0.1 unless remote access is required.", port)]
    if "mysql" in svc or "mariadb" in names or "mysql" in names or svc.startswith(("postgres", "ms-sql")) or port in (1433, 5432):
        return [Risk("db-exposed", "LOW", "Database reachable from the network",
                     "Databases should normally only accept connections from the application server.",
                     "Bind it to 127.0.0.1 or firewall the port.", port)]
    if svc.startswith(("ms-wbt", "rdp")) or port == 3389:
        return [Risk("rdp", "LOW", "Remote Desktop reachable",
                     "RDP is a top target for password guessing; make sure it's never forwarded to the internet.",
                     "Allow it only from trusted addresses, require NLA and strong passwords.", port)]
    if svc.startswith("memcache") or port == 11211:
        return [Risk("memcached", "MEDIUM", "Memcached reachable (no authentication)",
                     "Memcached has no access control: anyone can read or flush the cache.",
                     "Bind it to 127.0.0.1.", port)]
    return []


async def _check_port(ip: str, p: PortResult, timeout: float) -> None:
    risks = _threat_static(p) + _static(p)
    svc = p.service.rstrip("?").lower()
    names = " ".join(sw.name.lower() for sw in p.software)
    try:
        if p.port in SOCKS_PORTS or "socks" in svc or _unknown(p):
            r = await check_socks(ip, p, timeout)
            if r:
                risks.append(r)
        if (p.port in PROXY_PORTS or "proxy" in svc or any(x in names for x in ("squid", "privoxy", "tinyproxy"))) \
                and not any(r.id == "open-socks" for r in risks):
            r = await check_http_proxy(ip, p, timeout)
            if r:
                risks.append(r)
        if svc == "ftp" or (p.port == 21 and _unknown(p)):
            risks += await check_ftp(ip, p, timeout)
        if p.port in VNC_PORTS or svc.startswith("vnc"):
            r = await check_vnc(ip, p, timeout)
            if r:
                risks.append(r)
        if p.port == 6379 or svc.startswith("redis") or (_unknown(p) and not risks):
            r = await check_redis(ip, p, timeout)
            if r:
                risks.append(r)
        if p.port == 2375 or "docker" in svc:
            if await check_http_json(ip, p, timeout, "/version", b"ApiVersion"):
                risks.append(Risk("docker-api", "CRITICAL", "Docker API open without authentication",
                                  "Anyone on the network can start containers with full access to the host.",
                                  "Disable the TCP socket or protect it with TLS client certificates.", p.port))
        if p.port == 9200 or "elasticsearch" in svc + names:
            if await check_http_json(ip, p, timeout, "/", b'"cluster_name"'):
                risks.append(Risk("elastic-noauth", "HIGH", "Elasticsearch without authentication",
                                  "All indexed data can be read and deleted by anyone on the network.",
                                  "Enable Elasticsearch security (xpack.security.enabled).", p.port))
        if p.port in (5555, 5037) or "adb" in svc or (p.port == 5555 and _unknown(p)):
            r = await check_adb(ip, p, timeout)
            if r:
                risks.append(r)
        if p.tls or "https" in svc or "ssl" in svc or p.port in (993, 995, 465, 636) or p.port in C2_TLS_PORTS:
            risks += await check_tls(ip, p, timeout)
    except Exception:  # a misbehaving service must never break the scan
        pass
    p.risks = sorted(risks, key=lambda r: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(r.severity))


def threat_host_risks(h: HostResult, intel) -> list[Risk]:
    """Host-level threat indicators; run after the port checks and the OS guess."""
    out = []
    if intel is not None and is_public(h.ip):
        for hit in intel.lookup(h.ip):
            out.append(Risk("intel-" + hit.source.split()[0].lower(), hit.severity, f"Listed by {hit.source}: {hit.label}",
                            f"{h.ip} appears in the {hit.source} threat feed. Don't trust services on this host, and "
                            "check whether any of your devices connect to it.",
                            "Block the address on your router/firewall and look for devices that talk to it.",
                            None, "threat"))
    port_ids = {r.id for p in h.ports for r in p.risks}
    family = h.os.family if h.os else ""
    if port_ids & {"open-socks", "open-proxy"} and family in ("Smart device", "Phone/tablet", "Network device",
                                                             "IP camera", "Game console"):
        what = h.os.name if h.os else "device"
        out.append(Risk("proxyware", "HIGH", "Possible proxy-botnet infection",
                        f"An open proxy on a {what} is a hallmark of residential-proxy malware (e.g. the BadBox 2.0 "
                        "botnet on Android TV boxes and streaming sticks), which rents your internet connection "
                        "to criminals. It can also be a 'bandwidth sharing' app you installed on purpose.",
                        "Check the device's installed apps for VPN, proxy or 'earn money' apps and remove unknown ones; "
                        "if the proxy stays, factory-reset the device or replace it if it's an off-brand box.",
                        None, "threat"))
    return out


def host_risks(h: HostResult) -> list[Risk]:
    out = []
    if any(t.startswith("InternetGatewayDevice") or t.startswith("WANConnectionDevice") for t in h.upnp):
        out.append(Risk("upnp-igd", "MEDIUM", "UPnP port forwarding is enabled on the router",
                        "Any program or device on your network (including malware) can open ports on your router to "
                        "the internet without asking.",
                        "Turn off UPnP in the router's settings unless a game console or app really needs it."))
    return out


async def _assess(hosts: list[HostResult], timeout: float, on_progress) -> None:
    quiet_resets()
    sem = asyncio.Semaphore(48)
    jobs = [(h.ip, p) for h in hosts for p in h.ports]
    done = 0

    async def one(ip, p):
        nonlocal done
        async with sem:
            await _check_port(ip, p, timeout)
        done += 1
        if on_progress:
            on_progress("risks", done, len(jobs), "Checking for risky services")

    await asyncio.gather(*(one(ip, p) for ip, p in jobs))


def assess(hosts: list[HostResult], timeout: float = 1.5, on_progress=None, intel=None) -> None:
    """Fill port.risks and host.risks for every host. Run after OS fingerprinting.

    intel: an intel.Intel instance to check public IPs against threat feeds (None = skip)."""
    if any(h.ports for h in hosts):
        asyncio.run(_assess(hosts, timeout, on_progress))
    for h in hosts:
        known = {r.id for r in h.risks}
        h.risks += [r for r in host_risks(h) + threat_host_risks(h, intel) if r.id not in known]
