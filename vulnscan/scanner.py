"""Native asyncio engine: TCP connect scan + banner grabbing / protocol probes."""
from __future__ import annotations

import asyncio
import ssl
import sys
import warnings

from .fingerprints import (Ident, guess_service, identify_banner, identify_http, identify_memcached,
                           identify_mysql, identify_redis, _first_line)
from .models import HostResult, PortResult, Risk
from .targets import Target

TLS_HTTP_PORTS = {443, 2083, 4443, 6443, 8443, 9443, 10443}
TLS_BANNER_PORTS = {465, 636, 993, 995}
HTTP_PORTS = {80, 81, 591, 2082, 2375, 3000, 3128, 5000, 5984, 8000, 8008, 8080, 8081, 8086,
              8088, 8888, 9000, 9090, 9200, 10000}
WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _tls_context() -> ssl.SSLContext:
    """Accept any certificate and old protocol versions - we are fingerprinting, not trusting."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ValueError, ssl.SSLError):
            pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


_TLS = _tls_context()


async def _exchange(ip: str, port: int, payload: bytes | None, timeout: float, tls: bool = False,
                    sni: str | None = None, max_bytes: int = 8192, idle: float = 0.7):
    """Connect, optionally send payload, collect the reply.

    Returns (data, tls_version); data is None if the connection / handshake failed.
    """
    loop = asyncio.get_running_loop()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=_TLS if tls else None,
                                    server_hostname=(sni or None) if tls else None),
            timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
        return None, None
    tls_version = None
    if tls:
        obj = writer.get_extra_info("ssl_object")
        tls_version = obj.version() if obj else None
    data = b""
    try:
        if payload:
            writer.write(payload)
            await writer.drain()
        deadline = loop.time() + timeout
        while len(data) < max_bytes:
            wait = deadline - loop.time()
            if data:
                wait = min(wait, idle)
            if wait <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(4096), wait)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError):
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except Exception:
            pass
    return data, tls_version


def _probe_plan(port: int) -> list[tuple[str, bool]]:
    if port in TLS_HTTP_PORTS:
        return [("http", True), ("http", False)]
    if port in TLS_BANNER_PORTS:
        return [("banner", True), ("banner", False)]
    if port in HTTP_PORTS:
        return [("http", False), ("http", True)]
    if port == 6379:
        return [("redis", False)]
    if port == 11211:
        return [("memcached", False)]
    return [("banner", False), ("http", False), ("http", True)]


def _http_request(host: str) -> bytes:
    return (f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (vulnscan)\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n").encode()


async def fingerprint(ip: str, port: int, timeout: float, hostname: str | None) -> PortResult:
    result = PortResult(port=port)
    host_header = hostname or (f"[{ip}]" if ":" in ip else ip)
    for kind, tls in _probe_plan(port):
        ident: Ident | None = None
        if kind == "banner":
            data, tv = await _exchange(ip, port, None, max(timeout, 2.5), tls, hostname)
            if data:
                ident = identify_mysql(data) or identify_banner(data, port)
        elif kind == "http":
            data, tv = await _exchange(ip, port, _http_request(host_header), max(timeout * 2, 3), tls,
                                       hostname, max_bytes=65536)
            if data:
                ident = identify_http(data) or identify_banner(data, port)
        elif kind == "redis":
            data, tv = await _exchange(ip, port, b"INFO server\r\n", max(timeout, 2.5))
            if data:
                ident = identify_redis(data)
        else:  # memcached
            data, tv = await _exchange(ip, port, b"version\r\n", max(timeout, 2.5))
            if data:
                ident = identify_memcached(data)

        if data and not result.banner:
            result.banner = _first_line(data) or None
        if ident:
            result.service = ("https" if ident.service == "http" else ident.service + "s") if tls else ident.service
            result.software = ident.software
            result.banner = ident.banner or result.banner
            result.title = ident.title
            result.tls, result.tls_version = tls, tv
            if tv in WEAK_TLS:
                result.notes.append(f"Weak TLS protocol negotiated: {tv}")
            return result
        if tls and tv:
            result.tls, result.tls_version = True, tv
    result.service = guess_service(port) + "?"
    return result


async def _is_open(ip: str, port: int, timeout: float, sem: asyncio.Semaphore) -> bool | None:
    """True = open, False = refused/unreachable, None = timed out (filtered, or a lost SYN)."""
    async with sem:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except asyncio.TimeoutError:
            return None
        except OSError:
            return False
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except Exception:
            pass
        return True


def tarpit_limit(nports: int) -> int | None:
    """Open-port count from which a host is treated as a tarpit (None = scan too small to tell)."""
    return max(25, int(nports * 0.6)) if nports >= 30 else None


def tarpit_risk(n_open: int, nports: int) -> Risk:
    return Risk("tarpit", "INFO", f"Answers on {n_open} of {nports} scanned ports (tarpit / honeypot / proxy firewall)",
                "Almost every port 'opened', which real hosts never do: a firewall, tarpit or honeypot is answering "
                "for it. Deep checks were skipped on this host to save time and avoid fake results.",
                "If this is your own device, check its firewall or IDS settings.")


def collapse_tarpits(hosts: list[HostResult], nports: int) -> None:
    """Same circuit breaker for results that came from nmap."""
    limit = tarpit_limit(nports)
    for h in hosts:
        if limit and len(h.ports) >= limit:
            n = len(h.ports)
            h.ports, h.tarpit = [], True
            h.risks.append(tarpit_risk(n, nports))


def _progress(msg: str, quiet: bool):
    if not quiet:
        sys.stderr.write("\r" + msg.ljust(70))
        sys.stderr.flush()


def _socket_limit() -> int:
    """Sockets we may open at once. Past the OS limit every connect fails and open ports would look closed."""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        return max(32, soft - 64) if soft > 0 else 4096
    except (ImportError, OSError, ValueError):   # Windows
        return 4096


def quiet_resets() -> None:
    """Windows' proactor loop logs a traceback when a probed service resets the connection; ignore those."""
    loop = asyncio.get_running_loop()

    def handler(lp, context):
        if isinstance(context.get("exception"), (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        lp.default_exception_handler(context)
    loop.set_exception_handler(handler)


async def scan(targets: list[Target], ports: list[int], timeout: float = 1.5, concurrency: int = 400,
               quiet: bool = False, on_progress=None, deep: bool = True) -> list[HostResult]:
    quiet_resets()
    """on_progress(stage, done, total, detail) replaces the console progress line when given."""
    def report(stage: str, done_: int, total: int, detail: str):
        if on_progress:
            on_progress(stage, done_, total, detail)
        else:
            _progress(f"[{stage}] {done_}/{total} {detail}", quiet)

    concurrency = min(concurrency, _socket_limit())
    sem = asyncio.Semaphore(concurrency)
    pairs = [(t, p) for t in targets for p in ports]
    open_pairs: list[tuple[Target, int]] = []
    chunk = 1000 if on_progress else 5000
    report("scan", 0, len(pairs), "probes")
    timed_out: list[tuple[Target, int]] = []
    for i in range(0, len(pairs), chunk):
        batch = pairs[i:i + chunk]
        flags = await asyncio.gather(*(_is_open(t.ip, p, timeout, sem) for t, p in batch))
        open_pairs += [pair for pair, ok in zip(batch, flags) if ok]
        timed_out += [pair for pair, ok in zip(batch, flags) if ok is None]
        report("scan", min(i + chunk, len(pairs)), len(pairs), f"probes, {len(open_pairs)} open")

    # Windows resends a lost SYN only after ~1s, so on busy Wi-Fi an open port can time out.
    # Re-check timeouts with a longer wait, but only on hosts that are clearly up (have an open port).
    live = {t.ip for t, _ in open_pairs}
    retry = [(t, p) for t, p in timed_out if t.ip in live]
    if retry:
        report("scan", len(pairs), len(pairs), f"probes, re-checking {len(retry)} slow port(s)")
        flags = await asyncio.gather(*(_is_open(t.ip, p, max(timeout * 2, 3.0), sem) for t, p in retry))
        open_pairs += [pair for pair, ok in zip(retry, flags) if ok]

    # Circuit breaker: a host that "opens" most ports is a firewall/tarpit/honeypot spoofing SYN-ACKs.
    counts: dict[str, int] = {}
    for t, _ in open_pairs:
        counts[t.ip] = counts.get(t.ip, 0) + 1
    limit = tarpit_limit(len(ports))
    tarpits = {ip: n for ip, n in counts.items() if limit and n >= limit}
    open_pairs = [pair for pair in open_pairs if pair[0].ip not in tarpits]

    fp_sem = asyncio.Semaphore(min(concurrency, 64))
    done = 0

    async def fp(t: Target, p: int):
        nonlocal done
        if not deep:  # sweep only: open/closed plus the usual service name for the port
            done += 1
            return t, PortResult(port=p, service=guess_service(p) + "?")
        async with fp_sem:
            r = await fingerprint(t.ip, p, timeout, t.hostname)
        done += 1
        report("fingerprint", done, len(open_pairs), "services")
        return t, r

    report("fingerprint", 0, len(open_pairs), "services")
    fps = await asyncio.gather(*(fp(t, p) for t, p in open_pairs))
    if not quiet and not on_progress:
        sys.stderr.write("\r" + " " * 70 + "\r")

    hosts: dict[str, HostResult] = {}
    for t, r in fps:
        hosts.setdefault(t.ip, HostResult(t.label, t.ip)).ports.append(r)
    for t in targets:
        if t.ip in tarpits:
            hosts[t.ip] = HostResult(t.label, t.ip, tarpit=True, risks=[tarpit_risk(tarpits[t.ip], len(ports))])
    ordered = []
    for t in targets:
        if t.ip in hosts:
            hosts[t.ip].ports.sort(key=lambda x: x.port)
            ordered.append(hosts[t.ip])
    return ordered
