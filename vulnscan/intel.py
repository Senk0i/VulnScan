"""Threat-intelligence IP feeds (free, no API key), cached for 12 hours.

  C2IntelFeeds   - C2 servers (Cobalt Strike, Sliver, Metasploit...) seen in the last 30 days
  Feodo Tracker  - botnet C2 servers (abuse.ch): Emotet, QakBot, Dridex, Pikabot...
  Emerging Threats compromised hosts - machines known to be compromised and attacking others
  IPsum level 3  - IPs listed on 3+ public blocklists (mostly scanners / brute-forcers)

A file named custom-iocs.txt next to the cache folder (one IP per line, optional ",label") is
also loaded, so you can add your own indicators.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .cache import CACHE_DIR, FetchError, fetch_text

TTL = 12 * 3600


@dataclass
class Hit:
    severity: str        # CRITICAL | HIGH | MEDIUM
    source: str
    label: str


FEEDS = [
    ("C2IntelFeeds", "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
     "csv", "CRITICAL", "Command-and-control (C2) server"),
    ("abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
     "feodo", "CRITICAL", "Botnet C2 server"),
    ("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
     "plain", "HIGH", "Known compromised host"),
    ("IPsum (3+ blocklists)", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
     "plain", "MEDIUM", "Listed as malicious on 3+ blocklists (attacker / scanner)"),
]
_IP = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})")


def _looks_like_feed(text: str) -> bool:
    """At least a few IP lines and not an HTML error page."""
    if text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        return False
    return sum(1 for line in text.splitlines()[:2000] if _IP.match(line)) >= 5


def _looks_like_json_list(text: str) -> bool:
    try:
        return isinstance(json.loads(text), list)
    except ValueError:
        return False


class Intel:
    def __init__(self, offline: bool = False):
        self.offline = offline
        self.db: dict[str, list[Hit]] = {}
        self.loaded: list[str] = []
        self.errors: list[str] = []
        self._done = False

    def load(self) -> "Intel":
        if self._done:
            return self
        self._done = True
        for name, url, kind, sev, label in FEEDS:
            try:
                text = fetch_text(url, ttl=TTL, offline=self.offline, source=name,
                                  validate=_looks_like_feed if kind != "feodo" else _looks_like_json_list)
            except FetchError as e:
                self.errors.append(f"{name}: {e}")
                continue
            n = 0
            if kind == "feodo":
                try:
                    rows = json.loads(text)
                except ValueError:
                    rows = []
                for r in rows:
                    ip = r.get("ip_address")
                    if ip:
                        malware = r.get("malware") or "botnet"
                        self._add(ip, Hit(sev, name, f"{label} ({malware}, port {r.get('port')}, last online "
                                                     f"{r.get('last_online') or '?'})"))
                        n += 1
            else:
                for line in text.splitlines():
                    if line.startswith("#"):
                        continue
                    m = _IP.match(line)
                    if not m:
                        continue
                    extra = line.split(",", 1)[1].strip() if kind == "csv" and "," in line else ""
                    self._add(m.group(1), Hit(sev, name, extra or label))
                    n += 1
            if n:
                self.loaded.append(name)
        # VulnScan-data/custom-iocs.txt for the portable exe, otherwise inside the cache folder
        custom = (CACHE_DIR.parent if CACHE_DIR.name == "cache" else CACHE_DIR) / "custom-iocs.txt"
        if custom.exists():
            for line in custom.read_text("utf-8", errors="replace").splitlines():
                m = _IP.match(line)
                if m and not line.lstrip().startswith("#"):
                    note = line.split(",", 1)[1].strip() if "," in line else "Custom indicator"
                    self._add(m.group(1), Hit("CRITICAL", "custom-iocs.txt", note))
            self.loaded.append("custom-iocs.txt")
        return self

    def _add(self, ip: str, hit: Hit) -> None:
        hits = self.db.setdefault(ip, [])
        if not any(h.source == hit.source for h in hits):
            hits.append(hit)

    def lookup(self, ip: str) -> list[Hit]:
        self.load()
        return sorted(self.db.get(ip, []), key=lambda h: ["CRITICAL", "HIGH", "MEDIUM"].index(h.severity))

    def describe(self) -> str:
        return f"{len(self.db):,} malicious IPs from {', '.join(self.loaded) or 'no feeds (offline?)'}"


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


_SHARED: Intel | None = None
_LOCK = __import__("threading").Lock()


def shared(offline: bool = False) -> Intel:
    """One loaded copy per process (the GUI runs scans in threads)."""
    global _SHARED
    with _LOCK:
        if _SHARED is None or _SHARED.offline != offline:
            _SHARED = Intel(offline)
        return _SHARED.load()
