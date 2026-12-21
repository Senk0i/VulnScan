# VulnScan

A network and device security scanner in the spirit of nmap and Nessus. For every device and service it finds,
it answers the questions a raw port list doesn't:

- **Is this version outdated or end-of-life?** It checks live release data: `LATEST`, `OUTDATED -> x.y.z`, `EOL`.
- **Which CVEs affect it?** NVD lookups for that exact product/version, ranked by CVSS, with CISA
  **Known Exploited Vulnerabilities** (and ransomware use) flagged.
- **Is it set up dangerously?** Open proxies, VNC without a password, Telnet, unauthenticated Redis/Docker, expired TLS...
- **Does anything look compromised?** C2 team servers, backdoor shells, proxy botnets, hosts on threat-intel blocklists.
- **What changed since last time?** New devices, newly opened ports, changed versions and certificates.

Pure Python 3.10+, **no dependencies**. If `nmap` is installed it is used for service detection (larger
fingerprint database); otherwise a built-in asyncio scanner grabs banners and sends protocol probes.

> Only scan networks and devices you own or have written permission to test.

**Current version: 1.1.0** (see [CHANGELOG.md](CHANGELOG.md)).

## Quick start

```powershell
py -m vulnscan.web                                   # browser GUI on http://127.0.0.1:8765
py -m vulnscan 192.168.1.0/24                        # scan your network (Basic template)
py -m vulnscan 192.168.1.0/24 -T threat --md report.md   # C2 / malware sweep, Markdown report
py -m vulnscan audit --html device.html              # audit THIS computer
```

Or double-click `Start VulnScan.bat` (GUI) or `dist\VulnScan.exe` (portable menu).

## Scan templates

Like Nessus policies: pick a scan type in the GUI (cards with a description and expected time), with
`-T NAME` on the command line, or from the portable menu. The fast templates do a quick connect sweep only;
the deeper ones hand open ports to full fingerprinting (nmap `-sV` or the built-in probes), the same idea as
RustScan handing off to nmap.

| Template | What it does | Time (home /24) |
|---|---|---|
| `discovery`: Host discovery | Every device on the network (maker, name, likely type), no port scan | ~15 s |
| `quick`: Quick port sweep | ~60 common ports, open/closed only, plus discovery. No version/CVE lookups | ~30 s |
| `basic`: Basic network scan *(default)* | Common ports, versions, outdated software, CVEs, risky services, threats, OS | 1-3 min |
| `threat`: Threat hunt / C2 sweep | Common ports + C2/backdoor/proxy/botnet ports, threat-intel checks, no CVEs | ~1 min |
| `full`: Full vulnerability scan | All 65,535 TCP ports with every check. Best for one or a few hosts | 5-20 min / host |

`py -m vulnscan --list-templates` prints the list. Options like `-p` or `--no-cve` still override a template.

## Threat and C2 detection

### On the network

| Indicator | How it's detected |
|---|---|
| Host on a threat-intel feed | Public IPs checked against C2IntelFeeds, abuse.ch Feodo Tracker, Emerging Threats compromised IPs and IPsum (~20,000 IPs, refreshed every 12 h, no API key) |
| C2 team server | TLS certificates with known default C2 values (e.g. Cobalt Strike's default cert), default team-server ports (50050, 31337, 40056...) |
| Backdoor / bind shell | A port that greets with a shell prompt (`C:\>`, `root@host:~#`, `uid=0(root)`) |
| Proxy botnet | An open, password-less proxy on a smart / IoT device: the BadBox 2.0 / residential-proxy pattern |
| Exposed Android debugging | ADB handshake on 5555 (common on infected TV boxes) |
| Botnet channels | IRC ports |

Add your own indicators in `custom-iocs.txt` (one IP per line, `#` comments), next to the cache.
`--no-intel` skips the feeds; `--no-risks` skips all of these checks.

### On this device (audit)

The device audit includes a **Threat hunting** section (it counts double in the score):

- Live connections to known C2 / malware IPs (same feeds as above).
- Processes with malicious command lines: PowerShell download cradles, AMSI bypasses and in-memory loaders,
  including those hidden in `-EncodedCommand` (decoded and inspected, so legitimate tools that use encoded
  commands aren't flagged), `mshta`/`rundll32`/`regsvr32` abuse, `curl | sh`.
- Unsigned programs running from Temp, Downloads, Public or the Recycle Bin.
- Persistence: Run keys, Startup folders, non-Microsoft scheduled tasks, auto-start services, WMI event subscriptions.
- Microsoft Defender detections that are still active, tampered hosts file, unexpected proxy settings.
- Linux: deleted / in-memory executables, programs in `/tmp` or `/dev/shm`, processes disguised as kernel
  threads, `ld.so.preload`, suspicious cron / systemd / shell-startup entries. macOS: LaunchAgents/Daemons.

Skip it with `audit --no-hunt`.

## Change tracking (scan history)

Every network scan is saved to a local SQLite database (`history.db` in the cache folder). The next scan of
the same target shows **only what changed**:

```
Changes since last scan (2026-12-20 22:40): 3
  HIGH   192.168.1.50 (Raspberry Pi): port 8080 opened (nginx 1.18.0)
  MEDIUM 192.168.1.1:443 TLS certificate changed (was ... now ...)
  MEDIUM New device: 192.168.1.77 (Espressif)
```

Tracked: new / gone devices, a different device on the same IP (MAC change), ports opened or closed,
version changes, replaced TLS certificates, new and resolved findings. Scans of different depth are compared
fairly (a quick sweep doesn't report "versions changed" just because it didn't check them). The GUI shows a
**What changed** panel. `--no-history` turns it off.

## Noise control

- **Tarpit / honeypot circuit breaker:** if a host "opens" most of the scanned ports (a firewall, tarpit or
  honeypot answering for everything), it's flagged once and skipped instead of fingerprinting hundreds of
  fake services.
- **Verification before deep checks:** only ports that complete a full TCP handshake are fingerprinted, and
  ports that time out are retried with a longer timeout on hosts that are clearly up.
- **CVE matching only where the product is actually vulnerable**, not merely listed as a platform; software
  whose version is hidden gets `UNKNOWN` instead of every CVE the product ever had.

## Reports

- Console, **HTML**, **JSON** (normalized, every field) and **Markdown** (`--md FILE`).
- The Markdown report opens with a **Fix first** table ranking threats, critical/high exposures,
  known-exploited CVEs, end-of-life and outdated software, then the changes since the last scan, then
  per-host details. It pastes cleanly into a ticket or GitHub issue.
- The GUI offers HTML, Markdown and JSON downloads for each scan.

## Portable runner (USB-friendly)

`dist\VulnScan.exe` is a single file that needs nothing installed. Double-click it for a menu:

1. **Audit this device**: OS support and patches, installed apps (version, EOL, CVEs), security settings,
   listening services and threat hunting. Writes HTML + JSON and opens the report.
2. **Scan a network**: choose a template, enter a target; HTML + Markdown reports.
3. **Open the browser interface**
4. **Restart as administrator**: a few audit checks need it.

Reports, the lookup cache, scan history and GUI settings go in a `VulnScan-data` folder next to the exe.
After one online run, `--offline` works without internet. Command-line use works too:
`.\VulnScan.exe scan 192.168.1.0/24 -T threat`, `.\VulnScan.exe audit`, `.\VulnScan.exe gui`.

On Linux and macOS use `dist/vulnscan.pyz` (Python 3.10+): `python3 vulnscan.pyz`. Rebuild both with `.\build.ps1`.

> SmartScreen or antivirus may warn about an unsigned PyInstaller exe. This is a common false positive;
> rebuild it from source with `build.ps1` if in doubt.

### What the device audit checks

| Area | Windows | Linux | macOS |
|---|---|---|---|
| OS support / EOL | ✔ (release + edition) | ✔ (Ubuntu, Debian, RHEL, Fedora, Mint…) | ✔ |
| Missing patches | Windows Update search + last update date | apt / dnf security updates, reboot-required | softwareupdate |
| Installed apps → version, EOL, CVEs | ~35 common apps (browsers, 7-Zip, Python, Java, VPN/remote tools…) | server packages, sudo, curl, kernel | /Applications |
| Protection | Firewall, Defender/AV, tamper protection, UAC, BitLocker, Secure Boot | firewall, ASLR, auto-updates | Firewall, FileVault, SIP, Gatekeeper |
| Accounts | Guest, auto-logon password, password policy, admins, WDigest, LSA protection | UID-0 accounts, empty passwords, sudo NOPASSWD, docker group | |
| Network | SMBv1, RDP/NLA, LLMNR, SMB signing, shares, PowerShell 2, Remote Registry | SSH root/password login | |
| Privilege escalation | unquoted service paths, AlwaysInstallElevated | dangerous SUID binaries, world-writable /etc files, readable shadow | |
| Threat hunting | connections, processes, persistence, WMI, Defender, hosts file | processes, persistence, preload, hosts file | LaunchAgents, processes |
| Listening services | fingerprinted locally and CVE-checked | same | same |

Windows and Linux (Ubuntu) are tested; the macOS checks are written but not yet run on a Mac.
Scores run 0-100 (A-F).

## Device discovery and OS fingerprinting

On private ranges VulnScan lists **every device**, including phones, speakers and TVs with no open ports,
using ARP (MAC address), the Wireshark OUI list (maker; randomised "private" MACs are labelled), NetBIOS,
mDNS, reverse DNS and UPnP (names and models). Each host gets an OS / device-type guess with a confidence
level and evidence: TTL, port patterns, banners, maker and UPnP data, plus nmap's `-O` when run as administrator.

### Risky-service checks

Each check is one harmless handshake: nothing is relayed, written or brute-forced.

| Finding | Severity |
|---|---|
| VNC with no password, Docker API open, bind shell, exposed ADB | Critical |
| Open SOCKS5 / HTTP proxy, Telnet, Redis / Elasticsearch without auth, C2 ports / certificates | High |
| Anonymous FTP, MongoDB / Memcached reachable, expired TLS cert, TLS 1.0/1.1, UPnP port mapping on the router | Medium |
| Plain FTP, RDP / databases reachable, cert expiring within 30 days, email address broadcast in a device name | Low |

## Browser GUI

`py -m vulnscan.web` (or `Start VulnScan.bat`) opens http://127.0.0.1:8765. **Network scan**: enter a
target, pick a template card, press **Scan**: live progress, summary tiles, threat and risk cards, a
"What changed" panel, per-service rows with CVE details, and report downloads. **This device** runs the
audit. **Settings** stores your NVD API key.

The GUI listens on 127.0.0.1 only, its API requires a per-run token embedded in the page, and it checks the
Host header, so other computers and websites can't drive it.

## Command line

| Option | Meaning |
|---|---|
| `-T discovery\|quick\|basic\|threat\|full` | scan template (default `basic`); `--list-templates` |
| `-p top\|c2\|all\|22,80,8000-8100` | ports (mix freely: `top,c2,9999`); overrides the template |
| `--engine auto\|native\|nmap` | `auto` uses nmap if installed |
| `-t 1.5` / `-c 400` | connect timeout and parallel connections |
| `--no-cve` / `--no-os` / `--no-discovery` / `--no-risks` / `--no-intel` / `--no-history` | turn parts off |
| `--offline` | cached data only |
| `--nvd-key KEY` | NVD API key (or env `NVD_API_KEY`) |
| `--json` / `--html` / `--md FILE` | save reports |
| `--lookup PRODUCT VERSION` | no scan: check one product/version |

### NVD API key

Without a key the NVD allows 5 requests per 30 s (~6 s per new product/version). A free key
(https://nvd.nist.gov/developers/request-an-api-key) makes it about 10x faster. Paste it into **Settings** in
the GUI (saved to `gui-settings.json` in the cache folder, outside the project) or set `NVD_API_KEY`.
Lookups are cached in `~/.cache/vulnscan` (`VULNSCAN_CACHE` to change it).

## Privacy and publishing

Scan results describe your network, so they stay on your machine:

- The NVD key, scan history, reports, GUI settings and custom IOCs live in `~/.cache/vulnscan` or
  `VulnScan-data/`, and `.gitignore` excludes them (plus `reports/`, `*.db`, build output).
- Email addresses that devices broadcast in their names are masked (`j***@example.com`) in every report.
- The only outbound requests are to public data sources: NVD, CISA KEV, endoflife.date, GitHub releases,
  the Wireshark OUI list and the threat-intel feeds. Scan targets and results are never uploaded.

## How it works

1. **Discover and scan:** ARP / NetBIOS / mDNS / SSDP discovery, TCP connect scan (no admin needed) or nmap.
2. **Fingerprint:** banners, HTTP(S) headers, protocol probes (Redis, Memcached, MySQL...), TLS certificates.
3. **Assess:** risky-service and C2 checks, threat-intel lookups, OS / device-type guess.
4. **Analyze:** release data from [endoflife.date](https://endoflife.date) and GitHub; NVD 2.0 CVEs by CPE
   (version ranges), cross-checked against CISA KEV.
5. **Compare and report:** diff against the last scan, then console / HTML / JSON / Markdown.

Supported products for version + CVE checks include OpenSSH, Dropbear, Apache, nginx, IIS, lighttpd, Tomcat,
OpenSSL, PHP, Python, Squid, vsftpd, ProFTPD, Exim, Postfix, Dovecot, MySQL, MariaDB, PostgreSQL, Redis,
MongoDB, Samba, Unbound and more (`vulnscan/products.py`). With nmap, anything nmap reports a CPE for gets CVE matching.

## Limitations

- **Distro backports:** Ubuntu/Debian/RHEL patch without changing the upstream version, so matches are flagged
  with a note. Confirm them with the distro's security tracker.
- **Version-based matching:** a CVE match means "this version is in the affected range", not "exploitable here".
- **Threat detection is heuristic:** a hit is a lead to investigate, not proof; a clean result isn't a guarantee.
- TCP only (UDP is used for discovery, not port scanning). Devices that are asleep won't appear.

## License

[MIT](LICENSE): free to use, modify and share, **as long as you give credit**. Keep the copyright notice
(`Copyright (c) 2026 Senk0i`) in copies or substantial parts of the code, and please link back to
https://github.com/Senk0i/VulnScan if you build on it.

Use it only on networks and devices you are authorized to test.
