"""Local-network device discovery.

Finds every device on a private (LAN) range, even ones with no open ports, and identifies it:
  * ARP table        -> MAC address (everything on your subnet answers ARP, firewalled or not)
  * MAC vendor       -> maker, from Wireshark's OUI database (cached for 30 days)
  * NetBIOS (137)    -> Windows / Samba computer names
  * mDNS (5353)      -> Apple / Android / Linux ".local" names
  * reverse DNS      -> names your router hands out
  * UPnP/SSDP (1900) -> model and manufacturer of routers, TVs, speakers, printers

All probes are single read-only queries; nothing is logged in to or changed.
"""
from __future__ import annotations

import ipaddress
import os
import re
import select
import socket
import struct
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlparse

from .cache import FetchError, fetch_text
from .models import HostResult, Risk

MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
MAX_DISCOVERY_HOSTS = 4096
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _is_lan(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and (a.is_private or a.is_link_local) and not a.is_loopback


# ------------------------------------------------------------------ MAC vendors
_VENDORS: dict[int, dict[str, str]] | None = None
_SUFFIX = re.compile(r"[,.]?\s+(inc\.?|incorporated|co\.?,?\s*ltd\.?|ltd\.?|limited|llc|corp\.?|corporation|gmbh.*|"
                     r"s\.?a\.?|ag|b\.?v\.?|pty|plc|oy|ab|kg|& co\.?.*)$", re.I)


def _clean_vendor(name: str) -> str:
    name = name.strip().rstrip(",. ")
    for _ in range(3):
        new = _SUFFIX.sub("", name).rstrip(",. ")
        if new == name:
            break
        name = new
    return name


def load_vendors(offline: bool = False) -> dict[int, dict[str, str]]:
    global _VENDORS
    if _VENDORS is not None:
        return _VENDORS
    table: dict[int, dict[str, str]] = {24: {}, 28: {}, 36: {}}
    try:
        text = fetch_text(MANUF_URL, offline=offline,
                          validate=lambda t: sum(1 for ln in t.splitlines()[:5000]
                                                 if re.match(r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}", ln)) > 1000)
    except FetchError:
        text = ""
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        prefix, _, bits = parts[0].strip().partition("/")
        hexpre = prefix.replace(":", "").replace("-", "").upper()
        nbits = int(bits) if bits else len(hexpre) * 4
        if nbits not in table:
            continue
        long_name = (parts[2] if len(parts) > 2 else parts[1]).strip() or parts[1].strip()
        table[nbits][hexpre[: nbits // 4]] = _clean_vendor(long_name)
    _VENDORS = table
    return table


def vendor_for(mac: str, offline: bool = False) -> str | None:
    hexmac = mac.replace(":", "").replace("-", "").upper()
    table = load_vendors(offline)
    for bits in (36, 28, 24):
        v = table.get(bits, {}).get(hexmac[: bits // 4])
        if v:
            return v
    return None


def is_random_mac(mac: str) -> bool:
    """Locally administered bit set: a privacy (randomised) address, used by modern phones/laptops."""
    try:
        return bool(int(mac.replace(":", "").replace("-", "")[1], 16) & 2)
    except (ValueError, IndexError):
        return False


def _norm_mac(mac: str) -> str | None:
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    try:
        octets = [int(p, 16) for p in parts]
    except ValueError:
        return None
    if octets[0] & 1 or all(o == 0 for o in octets) or all(o == 255 for o in octets):
        return None  # multicast / broadcast / empty
    return ":".join(f"{o:02X}" for o in octets)


# ------------------------------------------------------------------ ARP table
def arp_table() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        if os.name == "nt":
            text = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=15,
                                  creationflags=_NO_WINDOW).stdout
            for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", text):
                m = _norm_mac(mac)
                if m:
                    out[ip] = m
        elif os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as f:
                next(f, None)
                for line in f:
                    cols = line.split()
                    if len(cols) >= 4 and cols[2] != "0x0":
                        m = _norm_mac(cols[3])
                        if m:
                            out[cols[0]] = m
        else:
            text = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=15).stdout
            for ip, mac in re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", text):
                m = _norm_mac(mac)
                if m:
                    out[ip] = m
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def local_ips() -> set[str]:
    ips: set[str] = set()
    try:
        ips |= {ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        pass
    try:  # the address used for the default route (no packet is sent)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return ips


# ------------------------------------------------------------------ tiny DNS helpers
def _dns_name(data: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    for _ in range(64):
        if off >= len(data):
            break
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | data[off + 1]
            jumped = True
            continue
        labels.append(data[off + 1: off + 1 + n].decode("utf-8", "replace"))
        off += n + 1
    return ".".join(labels), (end if jumped else off)


def _dns_query(name: str, qtype: int, qclass: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"
    return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, qclass)


def _parse_ptr(data: bytes) -> str | None:
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        off = 12
        for _ in range(qd):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name, _ = _dns_name(data, off)
                return name
            off += rdlen
    except (struct.error, IndexError):
        pass
    return None


_NB_QUERY = (struct.pack(">HHHHHH", 0x5653, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00"
             + struct.pack(">HH", 0x21, 1))


def _parse_nbstat(data: bytes) -> tuple[str | None, str | None]:
    """NetBIOS node status reply -> (computer name, MAC)."""
    try:
        _, off = _dns_name(data, 12)
        off += 10                     # type, class, ttl, rdlength
        count = data[off]
        off += 1
        name = None
        for _ in range(count):
            n = data[off:off + 15].decode("ascii", "replace").strip()
            suffix, flags = data[off + 15], struct.unpack(">H", data[off + 16:off + 18])[0]
            if name is None and suffix == 0 and not flags & 0x8000 and n:
                name = n
            off += 18
        mac = _norm_mac("-".join(f"{b:02x}" for b in data[off:off + 6])) if len(data) >= off + 6 else None
        return name, mac
    except (struct.error, IndexError):
        return None, None


_SSDP = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
         b"MX: 1\r\nST: ssdp:all\r\n\r\n")


def _udp_socket() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    if os.name == "nt" and hasattr(socket, "SIO_UDP_CONNRESET"):
        try:  # don't let ICMP "port unreachable" from one host abort receiving from the others
            s.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass
    s.bind(("", 0))
    return s


def udp_sweep(ips: list[str], wait_s: float = 2.5) -> dict[str, dict]:
    """Send NetBIOS, mDNS and SSDP queries to every IP and collect what answers.

    Also makes the OS resolve each address via ARP, which is how silent devices get found."""
    found: dict[str, dict] = {}
    socks = {"nb": _udp_socket(), "mdns": _udp_socket(), "ssdp": _udp_socket()}
    try:
        for i, ip in enumerate(ips):
            rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            for kind, payload, port in (("nb", _NB_QUERY, 137), ("mdns", _dns_query(rev, 12), 5353),
                                        ("ssdp", _SSDP, 1900)):
                try:
                    socks[kind].sendto(payload, (ip, port))
                except OSError:
                    pass
            if i % 32 == 31:
                time.sleep(0.01)   # pace a little so the ARP queue doesn't overflow on big ranges
        deadline = time.monotonic() + wait_s
        by_sock = {s: k for k, s in socks.items()}
        while (left := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select(list(socks.values()), [], [], left)
            for s in ready:
                try:
                    data, (src, _) = s.recvfrom(65535)
                except OSError:
                    continue
                if src not in ips:
                    continue
                entry = found.setdefault(src, {})
                kind = by_sock[s]
                if kind == "nb":
                    entry["netbios"] = _parse_nbstat(data)
                elif kind == "mdns":
                    name = _parse_ptr(data)
                    if name:
                        entry["mdns"] = name
                else:
                    text = data.decode("utf-8", "replace")
                    hdr = {k.strip().lower(): v.strip() for k, _, v in
                           (ln.partition(":") for ln in text.split("\r\n")[1:]) if v}
                    ss = entry.setdefault("ssdp", {"server": None, "location": None, "st": set()})
                    ss["server"] = ss["server"] or hdr.get("server")
                    loc = hdr.get("location")
                    if loc and urlparse(loc).hostname == src and not ss["location"]:
                        ss["location"] = loc
                    if hdr.get("st"):
                        ss["st"].add(hdr["st"])
    finally:
        for s in socks.values():
            s.close()
    return found


# ------------------------------------------------------------------ names & UPnP
def _short_name(name: str) -> str:
    name = name.rstrip(".")
    for suffix in (".local", ".lan", ".home", ".localdomain", ".attlocal.net", ".home.arpa"):
        if name.lower().endswith(suffix):
            return name[: -len(suffix)]
    return name


def _reverse_dns(ips: list[str], limit_s: float = 5.0) -> dict[str, str]:
    out: dict[str, str] = {}
    if not ips:
        return out
    pool = ThreadPoolExecutor(max_workers=min(32, len(ips)))

    def look(ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            return
        if name and name != ip and not re.search(r"\d+[-.]\d+[-.]\d+[-.]\d+", name):
            out[ip] = name

    futures = [pool.submit(look, ip) for ip in ips]
    wait(futures, timeout=limit_s)
    pool.shutdown(wait=False, cancel_futures=True)
    return dict(out)


def _upnp_description(url: str) -> dict:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vulnscan"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            body = resp.read(300_000)
        root = ET.fromstring(body)
    except Exception:
        return {}
    dev = next((el for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "device"), None)
    if dev is None:
        return {}
    info = {}
    for child in dev:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType") and child.text:
            info[tag] = child.text.strip()
    return info


def _model_string(info: dict) -> str | None:
    words: list[str] = []
    for key in ("manufacturer", "modelName", "modelNumber"):
        for w in (info.get(key) or "").split():
            if w.lower() not in (x.lower() for x in words):
                words.append(w)
    return " ".join(words) or None


# ------------------------------------------------------------------ entry point
def discover(hosts: list[HostResult], targets, offline: bool = False, on_progress=None) -> list[HostResult]:
    """Add every live device in the private ranges of `targets` to `hosts` and identify each one.

    Hosts outside private ranges are left as they are. Returns the merged list sorted by address."""
    cand = [t for t in targets if _is_lan(t.ip)][:MAX_DISCOVERY_HOSTS]
    if not cand:
        return hosts
    report = on_progress or (lambda *a: None)
    ips = [t.ip for t in cand]
    ipset = set(ips)
    report("discover", 0, 3, "Asking devices for their names")
    sweep = udp_sweep(ips)
    arp = arp_table()
    me = local_ips() & ipset

    by_ip = {h.ip: h for h in hosts}
    label = {t.ip: t.label for t in cand}
    alive = ({ip for ip in arp if ip in ipset} | set(sweep) | me | {h.ip for h in hosts if h.ip in ipset})
    for ip in alive:
        if ip not in by_ip:
            by_ip[ip] = HostResult(label[ip], ip)

    report("discover", 1, 3, "Looking up names and makers")
    load_vendors(offline)
    rdns = _reverse_dns(sorted(alive))
    locations = {ip: e["ssdp"]["location"] for ip, e in sweep.items() if e.get("ssdp", {}).get("location")}
    descs: dict[str, dict] = {}
    if locations:
        with ThreadPoolExecutor(max_workers=min(16, len(locations))) as pool:
            descs = dict(zip(locations, pool.map(_upnp_description, locations.values())))

    report("discover", 2, 3, "Identifying devices")
    for ip in alive:
        h = by_ip[ip]
        e = sweep.get(ip, {})
        nb_name, nb_mac = e.get("netbios") or (None, None)
        h.mac = h.mac or arp.get(ip) or nb_mac
        if ip in me:
            h.is_self = True
            h.seen_by.append("this computer")
            _add_name(h, socket.gethostname())
        if h.mac:
            h.random_mac = is_random_mac(h.mac)
            h.vendor = None if h.random_mac else vendor_for(h.mac, offline)
        if ip in arp:
            h.seen_by.append("ARP")
        if h.ports:
            h.seen_by.append("open ports")
        if nb_name:
            _add_name(h, nb_name)
            h.seen_by.append("NetBIOS")
        if e.get("mdns"):
            _add_name(h, _short_name(e["mdns"]))
            h.seen_by.append("mDNS")
        if ip in rdns:
            _add_name(h, _short_name(rdns[ip]))
            h.seen_by.append("DNS")
        ss = e.get("ssdp")
        if ss:
            h.seen_by.append("UPnP")
            info = descs.get(ip, {})
            if info.get("friendlyName"):
                _add_name(h, info["friendlyName"], "UPnP")
            software_host = "windows" in (ss["server"] or "").lower() or "MediaServer" in info.get("deviceType", "")
            if not software_host:  # a media-sharing app on a PC is not the device's model
                h.model = _model_string(info) or h.model
            types = {st.split(":")[-2] + ":" + st.split(":")[-1] for st in ss["st"]
                     if st.startswith("urn:") and ":device:" in st}
            if info.get("deviceType"):
                parts = info["deviceType"].split(":")
                types.add(":".join(parts[-2:]))
            h.upnp = sorted(types) + ([ss["server"]] if ss["server"] else [])
    report("discover", 3, 3, "")
    return sorted(by_ip.values(), key=lambda h: (not _is_ip(h.ip), _ip_key(h.ip)))


_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _add_name(h: HostResult, name: str | None, source: str = "") -> None:
    name = (name or "").strip().strip(":").strip()
    if _EMAIL.search(name):
        # e.g. Windows Media Player sharing announces "PC-NAME: you@example.com:" to the whole LAN
        name = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", name).strip().strip(":").strip()
        if not any(r.id == "email-broadcast" for r in h.risks):
            h.risks.append(Risk("email-broadcast", "LOW", "Broadcasts an email address to the network",
                                f"The {source or 'device'} name includes an email address, so every device on this "
                                "network (and anyone on the same Wi-Fi) can read it. It is masked in this report.",
                                "On Windows: turn off media streaming / 'Stream my media' in Windows Media Player, or "
                                "rename the media library so it doesn't include your account."))
    if name and name.lower() not in (n.lower() for n in h.names):
        h.names.append(name)


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _ip_key(s: str):
    try:
        a = ipaddress.ip_address(s)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)
