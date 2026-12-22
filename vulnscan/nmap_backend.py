"""Optional engine: run `nmap -sV` (much larger fingerprint database) and parse its XML."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

from .fingerprints import _software_from_header, detect_distro, make_software
from .models import HostResult, PortResult
from .products import find_product
from .targets import Target, compress_ports


def _is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def nmap_path() -> str | None:
    found = shutil.which("nmap")
    if found:
        return found
    for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
        if os.path.exists(p):
            return p
    return None


def _run(cmd: list[str], on_start=None) -> ET.Element:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            errors="replace", creationflags=flags)
    if on_start:
        on_start(proc)
    stdout, stderr = proc.communicate()
    if proc.returncode != 0 and not stdout.strip():
        raise RuntimeError(f"nmap failed: {stderr.strip()[:300] or 'stopped'}")
    try:
        return ET.fromstring(stdout)
    except ET.ParseError as e:      # killed half-way, or crashed
        raise RuntimeError(f"nmap stopped early: {stderr.strip()[:300] or e}") from e


def scan_two_phase(targets: list[Target], ports: list[int], on_start=None, os_out: dict | None = None,
                   scripts: list[str] | None = None, script_out: dict | None = None,
                   on_phase=None) -> list[HostResult]:
    """Fast sweep of every port, then -sV (and scripts) only on the ports that are open."""
    from .scanner import tarpit_limit, tarpit_risk
    exe = nmap_path()
    if not exe:
        raise RuntimeError("nmap not found on PATH")
    root = _run([exe, "-n", "-Pn", "--open", "-T4", "--min-rate", "1000", "-oX", "-", "-p", compress_ports(ports)]
                + [t.ip for t in targets], on_start)
    limit = tarpit_limit(len(ports))
    found: dict[str, list[int]] = {}
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address[@addrtype='ipv6']")
        if addr is not None:
            found[addr.get("addr")] = [int(p.get("portid")) for p in host.findall("ports/port")
                                       if p.find("state") is not None and p.find("state").get("state") == "open"]
    results = []
    for t in targets:
        open_ports = found.get(t.ip, [])
        if limit and len(open_ports) >= limit:
            results.append(HostResult(t.label, t.ip, tarpit=True, risks=[tarpit_risk(len(open_ports), len(ports))]))
        elif open_ports:
            if on_phase:
                on_phase(f"Identifying {len(open_ports)} open port(s) on {t.label}")
            results += scan([t], open_ports, on_start=on_start, os_out=os_out, scripts=scripts, script_out=script_out)
    return results


def scan(targets: list[Target], ports: list[int], timing: int = 4, on_start=None, os_out: dict | None = None,
         scripts: list[str] | None = None, script_out: dict | None = None) -> list[HostResult]:
    """on_start(popen) receives the running nmap process (so a caller can kill it).
    If os_out is a dict and we have admin rights, nmap -O runs and os_out[ip] = (name, accuracy).
    scripts: NSE script names to run; script_out[ip][(port or None, script)] = output text."""
    exe = nmap_path()
    if not exe:
        raise RuntimeError("nmap not found on PATH")
    cmd = [exe, "-sV", "-Pn", "--open", f"-T{timing}", "-oX", "-", "-p", compress_ports(ports)]
    if os_out is not None and _is_admin():
        cmd += ["-O", "--osscan-guess"]
    if scripts:
        cmd += ["--script", ",".join(scripts), "--script-timeout", "60s"]
    cmd += [t.hostname or t.ip for t in targets]
    root = _run(cmd, on_start)
    by_ip = {t.ip: t for t in targets}
    by_name = {t.hostname: t for t in targets if t.hostname}

    results: list[HostResult] = []
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:  # Element truthiness depends on children, so no `or` here
            addr = host.find("address[@addrtype='ipv6']")
        ip = addr.get("addr") if addr is not None else "?"
        hn = host.find("hostnames/hostname[@type='user']")
        t = by_ip.get(ip) or (by_name.get(hn.get("name")) if hn is not None else None)
        hr = HostResult(t.label if t else ip, ip)
        match = host.find("os/osmatch")
        if os_out is not None and match is not None:
            os_out[ip] = (match.get("name", "?"), int(match.get("accuracy", "0") or 0))
        if script_out is not None:
            found = script_out.setdefault(ip, {})
            for s in host.findall("hostscript/script"):
                found[(None, s.get("id"))] = s.get("output") or ""
            for port in host.findall("ports/port"):
                for s in port.findall("script"):
                    found[(int(port.get("portid")), s.get("id"))] = s.get("output") or ""
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            pr = PortResult(port=int(port.get("portid")), protocol=port.get("protocol", "tcp"))
            if svc is not None:
                tunnel = svc.get("tunnel") == "ssl"
                name = svc.get("name", "unknown")
                pr.service = ("https" if name == "http" else f"{name}/ssl") if tunnel else name
                pr.tls = tunnel
                product, version = svc.get("product"), svc.get("version")
                extra = " ".join(filter(None, [svc.get("extrainfo"), version]))
                pr.banner = " ".join(filter(None, [product, version, svc.get("extrainfo")])) or None
                if product and version and "mariadb" in version.lower():
                    # MariaDB announces itself as "MySQL 5.5.5-10.3.27-MariaDB-..."
                    product, version = "MariaDB", re.sub(r"^5\.5\.5-", "", version)
                if product:
                    key = find_product(product)
                    sw = make_software(key, None if key else product, version, raw=pr.banner, extra=extra)
                    if not sw.cpes:
                        for cpe in svc.findall("cpe"):
                            parts = (cpe.text or "").split(":")
                            if len(parts) >= 4 and parts[1] == "/a":
                                sw.cpes = [f"{parts[2]}:{parts[3]}"]
                                break
                    sw.distro = sw.distro or detect_distro(extra)
                    pr.software.append(sw)
                    # extrainfo often lists more components: "(Ubuntu) OpenSSL/1.0.2k PHP/7.2.24"
                    if svc.get("extrainfo"):
                        seen = {key or product.lower()}
                        for extra_sw in _software_from_header(svc.get("extrainfo"), seen):
                            if extra_sw.version and extra_sw.product and extra_sw.product != key:
                                pr.software.append(extra_sw)
            hr.ports.append(pr)
        if hr.ports:
            results.append(hr)
    return results
