# Changelog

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
