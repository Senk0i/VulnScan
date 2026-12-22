"""Scan templates (like Nessus policies): a named bundle of ports and checks with a description.

The speed tiers follow the usual tool trade-offs: a quick connect sweep (RustScan-style) for open
ports, handing off to deep fingerprinting (nmap -sV style) only where the template asks for it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Template:
    id: str
    name: str
    description: str
    eta: str                 # rough time for a home /24 network
    ports: str               # port spec (see targets.parse_ports)
    fingerprint: bool = True  # identify services/versions (deep) - False = open/closed only
    cve: bool = True
    discovery: bool = True
    risks: bool = True       # risky-service + C2 / malware checks
    os: bool = True
    udp: bool = True         # targeted UDP checks (DNS, SNMP, NTP, IPMI, TFTP, memcached)
    engine: str = "auto"     # auto | native | nmap
    two_phase: bool = False  # sweep ports first, then identify services only on the open ones
    ctf: bool = False        # web / share enumeration and suggested next steps (ctf.py)
    history: bool = True     # save to scan history and compare with the last scan

    def to_dict(self) -> dict:
        return asdict(self)


TEMPLATES: list[Template] = [
    Template("discovery", "Host discovery",
             "Lists every device on the network (maker, name, likely type) without scanning ports. "
             "Use it to see what's connected.",
             "~15 s", "none", fingerprint=False, cve=False, risks=False, udp=False, engine="native"),
    Template("quick", "Quick port sweep",
             "Fast sweep of ~60 common ports showing what's open, plus device discovery. No version or CVE "
             "lookups - good for a first look.",
             "~30 s", "top", fingerprint=False, cve=False, risks=False, udp=False, engine="native"),
    Template("basic", "Basic network scan",
             "The recommended default: common ports, service versions, outdated software, CVEs with exploit "
             "likelihood, risky services (incl. SNMP/DNS/NTP/IPMI over UDP), threat indicators and OS detection.",
             "1-3 min", "top"),
    Template("threat", "Threat hunt / C2 sweep",
             "Looks for signs of compromise: C2 team servers, backdoor shells, open proxies, ADB, IRC/miner "
             "ports and IPs on threat-intel feeds. Skips CVE lookups to stay fast.",
             "~1 min", "top,c2", cve=False),
    Template("full", "Full vulnerability scan",
             "Every TCP port (1-65535) with version detection, CVEs and all checks. Thorough but slow - best "
             "for one or a few hosts.",
             "5-20 min per host", "all", engine="auto"),
    Template("ctf", "CTF box",
             "For Hack The Box, TryHackMe and similar: every TCP port, versions and CVEs, web paths, robots.txt, "
             "page comments, hostnames, anonymous shares, possible flags, and suggested next commands. Aim it at one box.",
             "2-5 min per box", "all", discovery=False, two_phase=True, ctf=True, history=False),
]
BY_ID = {t.id: t for t in TEMPLATES}
DEFAULT = "basic"


def get(template_id: str | None) -> Template:
    return BY_ID.get(template_id or DEFAULT, BY_ID[DEFAULT])
