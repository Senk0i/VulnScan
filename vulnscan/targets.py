"""Target (host / IP / CIDR) and port-spec parsing."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

# Ports most likely to expose a fingerprintable, version-bearing service.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 636,
    873, 993, 995, 1080, 1433, 1521, 1723, 2049, 2082, 2083, 2181, 2375, 3000, 3128, 3306, 3389,
    4443, 5000, 5432, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8086, 8088,
    8443, 8888, 9000, 9090, 9200, 9300, 9443, 10000, 11211, 27017,
]

# Default ports of C2 frameworks, backdoors, proxies, botnet channels, miners and remote-debug services
C2_PORTS = [1080, 1081, 1337, 2323, 3128, 3333, 4444, 4445, 5037, 5555, 5556, 6666, 6667, 6697, 7443, 7777,
            8000, 8080, 8443, 8888, 9001, 9050, 9150, 10808, 12345, 14444, 20000, 31337, 40056, 50050, 54321]

NAMED_PORTS = {"top": TOP_PORTS, "c2": C2_PORTS, "all": list(range(1, 65536))}
MAX_HOSTS = 65536


@dataclass
class Target:
    label: str   # what the user typed (hostname) or the IP
    ip: str
    hostname: str | None = None  # used for HTTP Host header / TLS SNI


def parse_ports(spec: str | None) -> list[int]:
    """'top', 'all', 'c2', 'none', '22,80,8000-8100', or a mix like 'top,c2,9999'."""
    if not spec or spec == "top":
        return list(TOP_PORTS)
    if spec in ("-", "all"):
        return list(range(1, 65536))
    if spec == "none":
        return []
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip().lower()
        if not part:
            continue
        if part in NAMED_PORTS:
            ports.update(NAMED_PORTS[part])
        elif "-" in part:
            lo, hi = part.split("-", 1)
            lo_i, hi_i = int(lo or 1), int(hi or 65535)
            if lo_i > hi_i:
                lo_i, hi_i = hi_i, lo_i
            ports.update(range(lo_i, hi_i + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"port out of range: {bad[0]}")
    return sorted(ports)


def compress_ports(ports: list[int]) -> str:
    """[1,2,3,8] -> '1-3,8' (for nmap's -p)."""
    out, start, prev = [], None, None
    for p in sorted(ports):
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(out)


def expand_targets(specs: list[str]) -> list[Target]:
    targets: list[Target] = []
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.num_addresses > MAX_HOSTS:
                raise ValueError(f"{spec} has {net.num_addresses} addresses (max {MAX_HOSTS})")
            hosts = list(net) if net.num_addresses <= 2 else list(net.hosts())
            targets.extend(Target(str(h), str(h)) for h in hosts)
            continue
        try:
            ipaddress.ip_address(spec)
            targets.append(Target(spec, spec))
            continue
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(spec, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as e:
            raise ValueError(f"cannot resolve {spec}: {e}") from e
        v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
        ip = v4[0] if v4 else infos[0][4][0]
        targets.append(Target(spec, ip, hostname=spec))
    # de-duplicate by IP, keep first label
    seen, unique = set(), []
    for t in targets:
        if t.ip not in seen:
            seen.add(t.ip)
            unique.append(t)
    return unique
