"""Targeted UDP checks for the services attackers care about (a full UDP scan is far too slow).

One standard query per service, all hosts at once on one socket, ~3 seconds in total:

  DNS 53        open recursive resolver (on public IPs) and the server version (version.bind)
  TFTP 69       server reachable without authentication
  NTP 123       mode 6 control queries / mode 7 monlist (amplification, info leak), ntpd version
  SNMP 161      default community strings 'public' / 'private' (read-only GET of sysDescr)
  IPMI 623      server management controller reachable (RAKP password-hash disclosure)
  Memcached     UDP stats (DDoS amplification)

Every probe is a read-only request that a normal client would send; nothing is changed or written.
"""
from __future__ import annotations

import os
import random
import select
import socket
import struct
import time

from .models import HostResult, PortResult, Risk

UDP_PORTS = {53: "dns", 69: "tftp", 123: "ntp", 161: "snmp", 623: "ipmi", 11211: "memcached"}


def _is_lan(ip: str) -> bool:
    from .discovery import _is_lan as lan
    return lan(ip)


# ------------------------------------------------------------------ packet builders
def _dns_query(qid: int, name: str, qtype: int, qclass: int, rd: bool) -> bytes:
    head = struct.pack(">HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return head + q + struct.pack(">HH", qtype, qclass)


def _ber(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + content


def _ber_int(v: int) -> bytes:
    return _ber(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


SYS_DESCR_OID = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])          # 1.3.6.1.2.1.1.1.0


def snmp_get(community: str, request_id: int, version: int = 1) -> bytes:
    """SNMP v1 (version=0) / v2c (version=1) GetRequest for sysDescr.0."""
    varbind = _ber(0x30, _ber(0x06, SYS_DESCR_OID) + b"\x05\x00")
    pdu = _ber(0xA0, _ber_int(request_id) + _ber_int(0) + _ber_int(0) + _ber(0x30, varbind))
    return _ber(0x30, _ber_int(version) + _ber(0x04, community.encode()) + pdu)


def _ber_walk(data: bytes, out: list, depth: int = 0) -> None:
    i = 0
    while i < len(data) and depth < 12:
        tag = data[i]
        if i + 1 >= len(data):
            return
        n = data[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(data[i:i + k], "big")
            i += k
        val = data[i:i + n]
        i += n
        if tag in (0x30, 0xA2) or (tag & 0x20):     # constructed: recurse
            _ber_walk(val, out, depth + 1)
        else:
            out.append((tag, val))


def parse_snmp(data: bytes) -> tuple[int | None, str | None]:
    """(request-id, sysDescr) from a GetResponse; (None, None) if it isn't one."""
    if b"\xa2" not in data[:40]:
        return None, None
    leaves: list = []
    try:
        _ber_walk(data, leaves)
    except (IndexError, ValueError):
        return None, None
    ints = [int.from_bytes(v, "big", signed=True) for t, v in leaves if t == 0x02 and v]
    strings = [v for t, v in leaves if t == 0x04]
    req = ints[1] if len(ints) >= 2 else None        # version, request-id, error-status, error-index
    descr = strings[-1].decode("utf-8", "replace").strip() if len(strings) >= 2 else None
    return req, descr


TFTP_RRQ = b"\x00\x01" + b"vulnscan-probe-does-not-exist.txt\x00octet\x00"
NTP_CLIENT = b"\x1b" + b"\x00" * 47
NTP_READVAR = struct.pack(">BBHHHHH", 0x16, 2, 1, 0, 0, 0, 0)          # mode 6, opcode 2 = read variables
NTP_MONLIST = b"\x17\x00\x03\x2a" + b"\x00" * 4                          # mode 7, MON_GETLIST_1
IPMI_AUTHCAP = bytes.fromhex("0600ff07000000000000000000092018c88100388e04b5")   # RMCP Get Channel Auth Capabilities
MEMCACHED_STATS = b"\x00\x01\x00\x00\x00\x01\x00\x00stats\r\n"


def parse_dns(data: bytes) -> dict | None:
    if len(data) < 12:
        return None
    qid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if not flags & 0x8000:
        return None
    info = {"id": qid, "ra": bool(flags & 0x0080), "rcode": flags & 0xF, "answers": an, "txt": None}
    if an:
        try:
            from .discovery import _dns_name
            off = 12
            for _ in range(qd):
                _, off = _dns_name(data, off)
                off += 4
            _, off = _dns_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            rdata = data[off + 10:off + 10 + rdlen]
            if rtype == 16 and rdata:
                info["txt"] = rdata[1:1 + rdata[0]].decode("utf-8", "replace")
        except (struct.error, IndexError, ValueError):
            pass
    return info


# ------------------------------------------------------------------ the sweep
def _socket() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    if os.name == "nt" and hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            s.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass
    s.bind(("", 0))
    return s


def probe(ips: list[str], wait_s: float = 3.0) -> dict[str, list[PortResult]]:
    """Send every probe to every IP, collect answers for wait_s seconds."""
    ips = [ip for ip in dict.fromkeys(ips) if ":" not in ip]      # IPv4 only
    if not ips:
        return {}
    base = random.randint(0x1000, 0x7000)
    ids = {"dns_rec": base, "dns_ver": base + 1, "snmp_public": base + 2, "snmp_private": base + 3}
    packets = [
        (53, _dns_query(ids["dns_rec"], "example.com", 1, 1, rd=True)),
        (53, _dns_query(ids["dns_ver"], "version.bind", 16, 3, rd=False)),
        (69, TFTP_RRQ), (123, NTP_CLIENT), (123, NTP_READVAR), (123, NTP_MONLIST),
        (161, snmp_get("public", ids["snmp_public"])), (161, snmp_get("private", ids["snmp_private"])),
        (623, IPMI_AUTHCAP), (11211, MEMCACHED_STATS),
    ]
    raw: dict[str, list[tuple[int, bytes]]] = {}
    s = _socket()
    try:
        for ip in ips:
            for port, pkt in packets:
                try:
                    s.sendto(pkt, (ip, port))
                except OSError:
                    pass
            time.sleep(0.002)          # be gentle on big ranges
        end = time.monotonic() + wait_s
        wanted = set(ips)
        while (left := end - time.monotonic()) > 0:
            r, _, _ = select.select([s], [], [], left)
            if not r:
                break
            try:
                data, (src, sport) = s.recvfrom(65535)
            except OSError:
                continue
            if src in wanted:
                raw.setdefault(src, []).append((sport, data))
    finally:
        s.close()
    return {ip: _interpret(ip, answers, ids) for ip, answers in raw.items() if answers}


def _interpret(ip: str, answers: list[tuple[int, bytes]], ids: dict) -> list[PortResult]:
    public = not _is_lan(ip)
    ports: dict[int, PortResult] = {}

    def port(n: int) -> PortResult:
        if n not in ports:
            ports[n] = PortResult(port=n, protocol="udp", service=UDP_PORTS.get(n, "unknown"))
        return ports[n]

    def risk(n: int, rid: str, sev: str, title: str, detail: str, fix: str) -> None:
        p = port(n)
        if not any(r.id == rid for r in p.risks):
            p.risks.append(Risk(rid, sev, title + " (UDP)", detail, fix, port=n))

    for sport, data in answers:
        if sport == 53:
            d = parse_dns(data)
            if not d:
                continue
            p = port(53)
            if d["id"] == ids["dns_ver"] and d["txt"]:
                p.banner = f"version.bind: {d['txt']}"
                from .fingerprints import make_software
                low = d["txt"].lower()
                for key, needle in (("unbound", "unbound"), ("bind", "bind"), ("dnsmasq", "dnsmasq")):
                    if needle in low:
                        import re
                        m = re.search(r"(\d+(?:\.\d+)+\S*)", d["txt"])
                        if m and not p.software:
                            try:
                                p.software.append(make_software(key, None, m.group(1), raw=d["txt"]))
                            except Exception:
                                pass
                        break
            if d["id"] == ids["dns_rec"] and d["ra"] and d["rcode"] == 0 and d["answers"] and public:
                risk(53, "dns-open-resolver", "HIGH", "Open DNS resolver",
                     "Answers recursive DNS queries for anyone on the internet: it can be abused for DNS "
                     "amplification DDoS attacks and cache poisoning.",
                     "Allow recursion only for your own networks (e.g. 'allow-recursion' / 'access-control').")
        elif sport == 123:
            mode = data[0] & 0x7 if data else 0
            p = port(123)
            if mode == 4:
                p.notes.append("NTP time server")
            elif mode == 6:
                text = data[12:].decode("ascii", "replace")
                import re
                m = re.search(r'version="([^"]+)"', text)
                if m:
                    p.banner = m.group(1)
                risk(123, "ntp-mode6", "MEDIUM" if public else "LOW", "NTP control queries answered",
                     "ntpd answers mode 6 (ntpq) queries, which reveal its version and configuration and can "
                     "be used for traffic amplification.", "Add 'restrict default noquery' to ntp.conf.")
            elif mode == 7:
                risk(123, "ntp-monlist", "HIGH" if public else "MEDIUM", "NTP monlist enabled",
                     "Answers 'monlist' requests (CVE-2013-5211): a tiny request returns a large reply, the "
                     "classic NTP amplification DDoS vector.",
                     "Upgrade ntpd (4.2.7+) or add 'disable monitor' / 'restrict default noquery'.")
        elif sport == 161:
            rid, descr = parse_snmp(data)
            if rid is None:
                continue
            p = port(161)
            if descr:
                p.banner = f"sysDescr: {descr[:200]}"
            if rid == ids["snmp_private"]:
                risk(161, "snmp-private", "HIGH", "SNMP accepts the default community 'private'",
                     "'private' is the factory default and is often read-WRITE: anyone on the network may be "
                     "able to change the device's configuration. It also discloses: " + (descr or "device details")[:120],
                     "Change the community strings, or switch to SNMPv3 with authentication; block UDP 161.")
            elif rid == ids["snmp_public"]:
                risk(161, "snmp-public", "HIGH" if public else "MEDIUM", "SNMP accepts the default community 'public'",
                     "Anyone can read the device's details (system description, interfaces, routes, sometimes "
                     "users and running processes): " + (descr or "")[:120],
                     "Disable SNMP if unused, change the community string, or use SNMPv3.")
        elif sport == 623 and len(data) >= 4 and data[0] == 0x06:
            risk(623, "ipmi", "HIGH", "IPMI (server management controller) reachable",
                 "IPMI 2.0 gives a password hash of any valid user to anyone who asks (RAKP), and BMCs often "
                 "have default credentials or 'cipher 0' authentication bypass. A BMC controls the whole server.",
                 "Put BMC / iLO / iDRAC interfaces on an isolated management network; never expose UDP 623.")
        elif sport == 11211 and b"STAT " in data[:64]:
            risk(11211, "memcached-udp", "HIGH" if public else "MEDIUM", "Memcached answers over UDP",
                 "Memcached over UDP is the largest known DDoS amplifier (up to 50,000x), and its data is "
                 "readable without authentication.", "Start memcached with '-U 0' (disable UDP) and bind it to localhost.")
        elif len(data) >= 4 and data[:2] in (b"\x00\x05", b"\x00\x03"):      # TFTP ERROR / DATA, any source port
            port(69).banner = "TFTP " + ("error: " + data[4:60].split(b"\x00")[0].decode("ascii", "replace")
                                         if data[:2] == b"\x00\x05" else "data")
            risk(69, "tftp", "MEDIUM", "TFTP server reachable",
                 "TFTP has no authentication: anyone can download (and often upload) files - typically device "
                 "configurations and firmware, which may contain passwords.",
                 "Disable TFTP when not in use, or restrict it to the hosts that need it.")
    return sorted(ports.values(), key=lambda p: p.port)


def assess(hosts: list[HostResult], extra_ips: list[str] | None = None, wait_s: float = 3.0,
           on_progress=None) -> None:
    """Probe every known-up host (and extra_ips, e.g. a single target) and attach UDP results."""
    by_ip = {h.ip: h for h in hosts}
    ips = [h.ip for h in hosts if not h.tarpit] + list(extra_ips or [])
    if on_progress:
        on_progress("udp", 0, len(ips), "Checking UDP services (DNS, SNMP, NTP, IPMI, TFTP)")
    for ip, results in probe(ips, wait_s).items():
        h = by_ip.get(ip)
        if h is None:
            h = HostResult(ip, ip)
            hosts.append(h)
            by_ip[ip] = h
        existing = {(p.port, p.protocol) for p in h.ports}
        tcp_software = {s.name.lower() for p in h.ports for s in p.software}
        for p in results:
            if (p.port, p.protocol) in existing:
                continue
            # The same daemon often listens on TCP too (DNS): don't count its CVEs twice
            dup = [s for s in p.software if s.name.lower() in tcp_software]
            if dup:
                p.software = [s for s in p.software if s not in dup]
                p.notes.append(f"Same {dup[0].name} as on TCP - see that port for version / CVEs.")
            h.ports.append(p)
