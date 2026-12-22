from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


@dataclass
class CVE:
    id: str
    score: float | None
    severity: str
    cvss_version: str | None
    published: str | None
    description: str
    kev: bool = False              # listed in CISA Known Exploited Vulnerabilities
    kev_ransomware: bool = False   # KEV says it is used in ransomware campaigns
    epss: float | None = None      # FIRST EPSS: probability (0-1) of exploitation in the next 30 days
    epss_percentile: float | None = None

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"


@dataclass
class Software:
    name: str                      # display name, e.g. "OpenSSH"
    product: str | None = None     # catalog key, e.g. "openssh" (None if unknown product)
    version: str | None = None     # cleaned version, e.g. "8.2p1"
    raw: str | None = None         # the text it was detected from
    distro: str | None = None      # e.g. "Ubuntu" when the build is a distro package
    cpes: list[str] = field(default_factory=list)  # "vendor:product" pairs used for NVD
    # filled in by analysis
    status: str = "UNKNOWN"        # LATEST | SUPPORTED | OUTDATED | EOL | UNKNOWN
    latest: str | None = None
    branch_latest: str | None = None
    eol_date: str | None = None
    notes: list[str] = field(default_factory=list)
    cves: list[CVE] = field(default_factory=list)
    cve_error: str | None = None
    cve_checked: bool = False      # False when CVE lookup was skipped

    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name

    def severity_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for c in self.cves:
            counts[c.severity if c.severity in counts else "NONE"] += 1
        return counts

    def kev_count(self) -> int:
        return sum(1 for c in self.cves if c.kev)

    def max_epss(self) -> float:
        return max((c.epss or 0.0 for c in self.cves), default=0.0)

    def max_score(self) -> float:
        return max((c.score or 0.0 for c in self.cves), default=0.0)


RISK_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


@dataclass
class Risk:
    """A dangerous configuration found by an active check (independent of software versions)."""
    id: str
    severity: str                   # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    detail: str = ""
    fix: str = ""
    port: int | None = None         # None = host-level finding
    category: str = "exposure"      # exposure (risky setup) | threat (malware / C2 / compromise) | ctf (lead)


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    service: str = "unknown"
    software: list[Software] = field(default_factory=list)
    banner: str | None = None
    title: str | None = None
    tls: bool = False
    tls_version: str | None = None
    notes: list[str] = field(default_factory=list)
    risks: list[Risk] = field(default_factory=list)
    cert: str | None = None         # "CN=... | serial ... | expires ..." (used to spot certificate changes)


@dataclass
class OsGuess:
    family: str                     # Windows | Linux | macOS/iOS | BSD | Network device | Printer | NAS | ...
    name: str                       # best description, e.g. "Ubuntu 20.04" or "Windows"
    confidence: str                 # high | medium | low | none
    ttl: int | None = None
    hops: int | None = None
    evidence: list[str] = field(default_factory=list)
    version: str | None = None      # release, when known (e.g. "20.04")
    eol_slug: str | None = None     # endoflife.date product for the release
    status: str = "UNKNOWN"         # SUPPORTED | EOL | UNKNOWN
    eol_date: str | None = None
    latest: str | None = None


@dataclass
class HostResult:
    target: str
    ip: str
    ports: list[PortResult] = field(default_factory=list)
    os: OsGuess | None = None
    # device discovery (local networks)
    mac: str | None = None
    vendor: str | None = None
    random_mac: bool = False        # locally administered = privacy/randomised address (phones, laptops)
    names: list[str] = field(default_factory=list)       # from reverse DNS, NetBIOS, mDNS
    model: str | None = None        # from UPnP, e.g. "Nokia XS-2426X-A"
    upnp: list[str] = field(default_factory=list)        # UPnP device types / server strings
    seen_by: list[str] = field(default_factory=list)     # ARP, NetBIOS, mDNS, UPnP, ports
    is_self: bool = False           # the machine running the scan
    tarpit: bool = False            # answers on (almost) every port: firewall/honeypot - deep checks skipped
    risks: list[Risk] = field(default_factory=list)      # host-level findings
    next_steps: list[dict] = field(default_factory=list)  # CTF template: {"port", "why", "cmd"} suggestions

    def all_risks(self) -> list[Risk]:
        return sorted(self.risks + [r for p in self.ports for r in p.risks], key=lambda r: RISK_ORDER.index(r.severity))

    def display_name(self) -> str | None:
        return self.names[0] if self.names else None


@dataclass
class Check:
    """One security-configuration check from the device audit."""
    id: str
    title: str
    status: str                     # FAIL | WARN | PASS | INFO | SKIP
    detail: str = ""
    fix: str = ""
    category: str = "General"


@dataclass
class DeviceInfo:
    hostname: str
    platform: str                   # windows | linux | macos
    os_name: str                    # "Windows 11 Pro"
    os_version: str                 # "26H2" / "24.04" / "15.1"
    build: str = ""                 # "10.0.26300.10253" / kernel
    arch: str = ""
    user: str = ""
    is_admin: bool = False
    uptime_days: float | None = None
    last_update: str | None = None  # most recent OS patch date if known
    os_status: str = "UNKNOWN"      # SUPPORTED | EOL | UNKNOWN
    os_eol_date: str | None = None
    os_latest: str | None = None
    os_notes: list[str] = field(default_factory=list)


@dataclass
class ListeningPort:
    port: int
    address: str
    process: str = ""
    pid: int | None = None
    exposed: bool = True            # listening on all interfaces (not just localhost)
    service: PortResult | None = None


@dataclass
class AuditResult:
    device: DeviceInfo
    software: list[Software] = field(default_factory=list)   # only catalogued apps
    inventory_count: int = 0                                 # all installed programs seen
    checks: list[Check] = field(default_factory=list)
    listening: list[ListeningPort] = field(default_factory=list)
    duration: float = 0.0
