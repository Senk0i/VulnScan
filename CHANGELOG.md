# Changelog

## 1.3.0 (2026-12-22)

### Added
- **CTF template** (`-T ctf`, GUI card, portable menu) for Hack The Box, TryHackMe and similar boxes. Sweeps all
  65,535 TCP ports, then identifies only the open ones. Reports leads: common web paths, `robots.txt`, HTML
  comments, login and upload forms, exposed `.git` / `.env`, hostnames for the hosts file, flag-shaped strings
  and, with nmap, anonymous FTP listings, SMB shares, NFS exports and LDAP info. Ends with suggested next
  commands per service. Nothing is exploited or brute-forced, and the commands are never run for you.

### Fixed
- The built-in scanner stays under the system's open-socket limit, so low limits (macOS defaults to 256) no
  longer make open ports look closed.

## 1.2.0 (2026-12-20)

Self-maintaining release: VulnScan keeps finding new CVEs on its own, and degrades gracefully (with a
visible warning) instead of breaking when a data source goes down or changes.

### Added
- **EPSS exploit-prediction scores** (FIRST.org, no key) on every CVE: the chance it gets exploited in the
  next 30 days. CVEs are ranked known-exploited (KEV) first, then likely-to-be-exploited, then by CVSS, and
  the "Fix first" list flags software with CVEs at 10%+ EPSS.
- **Targeted UDP checks** in the Basic, Threat and Full templates (~3 s for a whole /24): SNMP default
  communities `public` / `private`, open DNS resolvers and DNS server versions, NTP monlist / mode 6,
  exposed IPMI (BMC), TFTP and memcached over UDP. `--no-udp` to skip. Unbound, BIND and dnsmasq are now
  version- and CVE-checked.
- **`vulnscan --doctor`** (menu option 4 in the portable runner): tests every live data source and that
  its answers still parse.
- **Data health warnings** in the console, HTML / Markdown reports and the GUI when a source was stale or
  unreachable during a scan, so outdated results are never silent.
- **Offline test suite** (`py -m unittest discover -s tests`) and **GitHub Actions**: CI on Windows / Linux /
  macOS for Python 3.10-3.14, automatic exe + pyz builds and release on every version tag, and a weekly
  data-source health check that opens an issue if a source breaks (and closes it when it recovers).

### Changed
- Every download is retried with backoff, checked for the expected format before it replaces the cached
  copy, and falls back to the last good copy on any error (including an API that moved).
- CISA KEV falls back to CISA's GitHub mirror; endoflife.date falls back to its v1 API.
- A rejected or revoked NVD API key no longer breaks CVE lookups: VulnScan continues without it and says so.
- An error in one scan stage (discovery, UDP, OS, risks, CVEs, history) is reported and skipped instead of
  ending the scan.

## 1.1.0 (2026-12-20)

### Added
- **Scan templates** (Nessus-style): Host discovery, Quick port sweep, Basic network scan, Threat hunt / C2
  sweep and Full vulnerability scan, each with a description and expected time. Card picker in the GUI,
  `-T` / `--list-templates` on the CLI, a menu in the portable runner. New `c2` port set (`-p top,c2`).
- **C2 / malware detection on the network:** threat-intel feeds (C2IntelFeeds, Feodo Tracker, Emerging Threats,
  IPsum, plus your own `custom-iocs.txt`), default C2 certificates and team-server ports, bind-shell prompts,
  exposed ADB, IRC botnet ports, and the proxy-botnet pattern (open proxy on an IoT device).
- **Threat hunting in the device audit:** connections to known-bad IPs, malicious command lines (including
  decoded `-EncodedCommand` payloads), unsigned programs in Temp/Downloads, persistence (Run keys, tasks,
  services, WMI), active Defender detections, hosts file and proxy tampering; Linux fileless / `/tmp` /
  fake-kernel-thread processes and persistence.
- **Scan history and diffs:** every scan saved to a local SQLite database; the next scan reports new devices,
  opened ports, version and certificate changes, new and resolved findings (CLI, reports, GUI panel).
- **Tarpit / honeypot circuit breaker:** hosts that answer on most ports are flagged and skipped.
- **Markdown report** (`--md`, GUI download) with a ranked "Fix first" table.

### Changed
- Ports that time out are retried with a longer timeout on hosts that are up (fewer missed ports).
- Audit score weights threat-hunting results double.

### Fixed
- Defender detections whose file is already gone are no longer reported as active.
- The tools that launched the audit (terminal, IDE) are no longer flagged as suspicious processes.

## 1.0.0

First release: port scanning (built-in or nmap), version / EOL checks, NVD CVE mapping with CISA KEV, browser
GUI, device audit, portable exe, OS fingerprinting, device discovery and risky-service checks.
