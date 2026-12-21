"""Remote OS fingerprinting from TTL, open-port patterns and service banners (plus nmap -O if available)."""
from __future__ import annotations

import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .models import HostResult, OsGuess

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# OpenSSH package version -> Ubuntu LTS release that ships it
_UBUNTU_BY_OPENSSH = {"7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04",
                      "9.6p1": "24.04", "10.2p1": "26.04"}
_DEBIAN_TAG = re.compile(r"deb(\d+)u\d+", re.I)
_NETWORK_KW = re.compile(r"router|routeros|mikrotik|tp-?link|netgear|linksys|asus ?wrt|unifi|ubiquiti|pfsense|"
                         r"opnsense|openwrt|dd-wrt|fortinet|fortigate|cisco|juniper|sonicwall|draytek|zyxel|"
                         r"huawei|arris|technicolor|sagemcom|fritz!?box|eero|gateway", re.I)
_PRINTER_KW = re.compile(r"laserjet|officejet|deskjet|brother|epson|canon|xerox|lexmark|kyocera|ricoh|"
                         r"printer|print server", re.I)
_NAS_KW = re.compile(r"synology|diskstation|qnap|truenas|freenas|unraid|readynas", re.I)
_CAMERA_KW = re.compile(r"hikvision|dahua|ip ?camera|netcam|axis communications|reolink", re.I)


def ping_ttl(ip: str, timeout: float = 1.5) -> int | None:
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout))), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 4,
                             creationflags=_NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"ttl[=:]\s*(\d+)", out, re.I)
    return int(m.group(1)) if m else None


def _initial_ttl(ttl: int) -> int:
    return 64 if ttl <= 64 else 128 if ttl <= 128 else 255


class _Score:
    def __init__(self):
        self.points: dict[str, float] = {}
        self.names: dict[str, str] = {}
        self.evidence: list[str] = []

    def add(self, family: str, pts: float, why: str, name: str | None = None):
        self.points[family] = self.points.get(family, 0) + pts
        if name and (family not in self.names or len(name) > len(self.names[family])):
            self.names[family] = name
        if why not in self.evidence:
            self.evidence.append(why)


# MAC vendor -> (family, label, points). Points stay modest: a vendor says who built the network chip.
_VENDOR_HINTS = [
    (r"^apple", "macOS/iOS", "Apple device", 4),
    (r"amazon", "Smart device", "Amazon device (Echo / Fire TV / Kindle / Ring)", 4),
    (r"^google", "Smart device", "Google device (Chromecast / Nest / Pixel)", 4),
    (r"sonos|roku|ring\b|wyze|ecobee|signify|philips lighting|lifx|tuya|espressif|shelly|aura home|"
     r"nanoleaf|arlo|meross|tp-link smart|ezviz|blink", "Smart device", None, 4),
    (r"nintendo|sony interactive|microsoft.*xbox|valve", "Game console", None, 4),
    (r"brother|seiko epson|canon|lexmark|kyocera|xerox|ricoh", "Printer", None, 3),
    (r"synology|qnap", "NAS", None, 5),
    (r"hikvision|dahua|reolink|axis comm|amcrest", "IP camera", None, 5),
    (r"nokia|arris|sagemcom|technicolor|ubiquiti|netgear|tp-link|mikrotik|cisco|juniper|zyxel|eero|"
     r"askey|actiontec|commscope|calix|huawei|zte|avm|draytek|fortinet|sercomm", "Network device", None, 3),
    (r"raspberry", "Linux", "Raspberry Pi", 5),
    (r"samsung", "Smart device", "Samsung device (phone / TV)", 2),
    (r"hon hai|foxconn|intel corporate|realtek|liteon|azurewave|murata|qualcomm|mediatek|rivet|killer",
     "Computer", "PC, laptop or console (common Wi-Fi/Ethernet chip maker)", 1),
]
_NAME_HINTS = [
    (r"iphone|ipad|ipod", "macOS/iOS", "iPhone / iPad", 6),
    (r"macbook|imac|mac-?mini|mac-?studio|-mbp\b|\bmbp", "macOS/iOS", "macOS", 6),
    (r"apple-?tv|homepod", "macOS/iOS", "Apple TV / HomePod (tvOS)", 6),
    (r"android|galaxy|pixel|oneplus|redmi|moto", "Phone/tablet", "Android phone/tablet", 6),
    (r"^(desktop|laptop)-[a-z0-9]{5,}", "Windows", "Windows", 6),
    (r"chromecast|google-?home|nest", "Smart device", "Google Cast device", 6),
    (r"echo|fire-?tv|kindle|amazon", "Smart device", "Amazon device", 5),
    (r"printer|laserjet|officejet|epson|brother", "Printer", "Printer", 6),
    (r"xbox|playstation|ps[45]|switch", "Game console", None, 5),
    (r"raspberrypi", "Linux", "Raspberry Pi", 6),
]


def _device_hints(host: HostResult, s: "_Score") -> None:
    if host.vendor:
        for rx, fam, label, pts in _VENDOR_HINTS:
            if re.search(rx, host.vendor, re.I):
                s.add(fam, pts, f"Network chip made by {host.vendor}", label)
                break
    if host.random_mac:
        s.add("Phone/tablet", 2, "Private (randomised) MAC address, typical of phones, tablets and laptops",
              "Phone, tablet or laptop")
    for name in host.names:
        for rx, fam, label, pts in _NAME_HINTS:
            if re.search(rx, name, re.I):
                s.add(fam, pts, f"Device name '{name}'", label)
                break
    text = " ".join([host.model or ""] + host.upnp)
    if re.search(r"InternetGatewayDevice|WANDevice", text):
        s.add("Network device", 6, "Announces itself as an internet gateway over UPnP", "Router / gateway")
    if re.search(r"MediaRenderer", text) and not host.is_self:
        s.add("Smart device", 3, "UPnP media player (TV, speaker or streaming box)", "TV / media player")
    if re.search(r"Printer", text):
        s.add("Printer", 6, "UPnP printer", "Printer")
    if host.model:
        for kw, fam in ((_PRINTER_KW, "Printer"), (_NAS_KW, "NAS"), (_CAMERA_KW, "IP camera"),
                        (_NETWORK_KW, "Network device")):
            if kw.search(host.model):
                s.add(fam, 6, f"UPnP model: {host.model}", f"{fam} ({host.model})")
                break
    if re.search(r"Windows", " ".join(host.upnp)):
        s.add("Windows", 4, "UPnP server string names Windows")


def guess_os(host: HostResult, ttl: int | None, nmap_os: tuple[str, int] | None = None) -> OsGuess:
    s = _Score()
    version: str | None = None
    distro_slug: str | None = None

    if nmap_os:
        name, acc = nmap_os
        fam = ("Windows" if "windows" in name.lower() else "macOS/iOS" if re.search(r"mac ?os|ios|apple", name, re.I)
               else "BSD" if "bsd" in name.lower() else "Linux" if "linux" in name.lower() else "Network device")
        s.add(fam, 3 + acc / 20, f"nmap OS detection: {name} ({acc}%)", name)

    if ttl is not None:
        init = _initial_ttl(ttl)
        if init == 64:
            s.add("Linux", 2, f"TTL {ttl} (starts at 64: Linux/Unix/macOS)")
            s.add("macOS/iOS", 1, f"TTL {ttl} (starts at 64: Linux/Unix/macOS)")
            s.add("BSD", 1, f"TTL {ttl} (starts at 64: Linux/Unix/macOS)")
        elif init == 128:
            s.add("Windows", 3, f"TTL {ttl} (starts at 128: Windows)")
        else:
            s.add("Network device", 2.5, f"TTL {ttl} (starts at 255: router/switch/Solaris)")

    if host.is_self:
        import platform
        s.add({"Windows": "Windows", "Darwin": "macOS/iOS"}.get(platform.system(), "Linux"), 20,
              "This is the computer running the scan")
    _device_hints(host, s)

    ports = {p.port for p in host.ports}
    win_ports = ports & {135, 139, 445, 3389, 5985, 5986}
    if win_ports:
        s.add("Windows", min(2 * len(win_ports), 5), f"Windows service ports open: {sorted(win_ports)}")
    apple = ports & {548, 62078, 3689}
    if apple:
        s.add("macOS/iOS", 4, f"Apple service ports open: {sorted(apple)}")
    if 9100 in ports or 515 in ports:
        s.add("Printer", 4, "Printer ports open (9100/515)")
    if 23 in ports:
        s.add("Network device", 1, "Telnet open (common on routers/switches)")

    for p in host.ports:
        text = " ".join(filter(None, [p.banner, p.title] + [sw.raw or "" for sw in p.software]))
        for sw in p.software:
            if sw.distro in ("Ubuntu", "Debian", "RHEL-family", "Fedora", "SUSE", "Alpine", "Amazon Linux", "Raspbian"):
                name = {"RHEL-family": "Linux (RHEL family)"}.get(sw.distro, f"Linux ({sw.distro})")
                s.add("Linux", 5, f"{sw.name} is a {sw.distro} package", name)
                if sw.product == "openssh" and sw.version:
                    m = _DEBIAN_TAG.search(sw.raw or "")
                    if sw.distro in ("Debian", "Raspbian") and m:
                        version, distro_slug = m.group(1), "debian"
                    elif sw.distro == "Ubuntu" and sw.version in _UBUNTU_BY_OPENSSH:
                        version, distro_slug = _UBUNTU_BY_OPENSSH[sw.version], "ubuntu"
            elif sw.distro == "FreeBSD":
                s.add("BSD", 5, f"{sw.name} is a FreeBSD build", "FreeBSD")
            if sw.product == "iis" or (sw.name or "").startswith(("Microsoft", "ASP.NET")):
                s.add("Windows", 4, f"{sw.name} only runs on Windows")
        if re.search(r"\bWin(32|64)\b|Microsoft-HTTPAPI|Microsoft ESMTP|Windows", text):
            s.add("Windows", 3, f"Windows named in port {p.port} banner")
        if re.search(r"Darwin|macOS|Mac OS X", text):
            s.add("macOS/iOS", 4, f"macOS named in port {p.port} banner", "macOS")
        for kw, fam, pts in ((_PRINTER_KW, "Printer", 5), (_NAS_KW, "NAS", 5), (_CAMERA_KW, "IP camera", 5),
                             (_NETWORK_KW, "Network device", 4)):
            m = kw.search(p.title or "") or kw.search(p.banner or "")
            if m:
                s.add(fam, pts, f"Port {p.port} identifies as '{m.group(0)}'", f"{fam} ({m.group(0)})")
                break
        if p.service.startswith("ssh") and not p.software:
            s.add("Network device", 1, "SSH server without OpenSSH banner")

    if not s.points:
        return OsGuess(family="Unknown", name="Unknown", confidence="none", ttl=ttl, evidence=["No OS evidence"])
    ranked = sorted(s.points.items(), key=lambda kv: kv[1], reverse=True)
    fam, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    conf = "high" if top >= 7 and top - second >= 3 else "medium" if top >= 4 and top > second else "low"
    name = s.names.get(fam, fam)
    if distro_slug and fam == "Linux":
        name = f"{'Ubuntu' if distro_slug == 'ubuntu' else 'Debian'} {version}"
    g = OsGuess(family=fam, name=name, confidence=conf, ttl=ttl,
                hops=(_initial_ttl(ttl) - ttl) if ttl is not None else None, evidence=s.evidence)
    if distro_slug and fam == "Linux":
        g.version, g.eol_slug = version, distro_slug
    return g


def fingerprint_hosts(hosts: list[HostResult], checker=None, nmap_os: dict[str, tuple[str, int]] | None = None,
                      timeout: float = 1.5) -> None:
    """Fill host.os for every host (pings run in parallel)."""
    if not hosts:
        return
    with ThreadPoolExecutor(max_workers=min(32, len(hosts))) as pool:
        ttls = list(pool.map(lambda h: ping_ttl(h.ip, timeout), hosts))
    for host, ttl in zip(hosts, ttls):
        host.os = guess_os(host, ttl, (nmap_os or {}).get(host.ip))
        if checker is not None and host.os.eol_slug and host.os.version:
            checker.os_support(host.os)
