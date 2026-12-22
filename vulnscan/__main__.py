"""Command-line interface:  py -m vulnscan <targets> [options]"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

from . import __version__, cache, ctf, discovery, history, intel, nmap_backend, osfp, report, risks, scanner, templates, udp
from .analysis import analyze, analyze_software
from .cve import CveLookup
from .fingerprints import make_software
from .products import PRODUCTS, find_product
from .targets import expand_targets, parse_ports
from .versions import VersionChecker

EPILOG = """examples:
  py -m vulnscan audit --html device.html     (audit THIS device)
  py -m vulnscan gui                          (browser interface)
  py -m vulnscan 192.168.1.10
  py -m vulnscan scanme.nmap.org -p 22,80,443
  py -m vulnscan 10.0.0.0/24 -p 1-1024 --html report.html --json report.json
  py -m vulnscan 192.168.1.0/24 -T threat     (C2 / malware sweep; --list-templates for all)
  py -m vulnscan 192.168.1.0/24 --md report.md (Markdown, fix-first; each run shows what changed)
  py -m vulnscan --lookup openssh 8.2p1        (no scan: just check a product/version)
  py -m vulnscan 10.10.11.5 -T ctf --md box.md (CTF box: all ports, web enumeration, next steps)
  py -m vulnscan --doctor                      (test that every CVE / version data source still works)

Only scan systems you own or have written permission to test.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnscan", formatter_class=argparse.RawDescriptionHelpFormatter,
                                description="Port scanner that flags outdated services and maps them to CVEs.",
                                epilog=EPILOG)
    p.add_argument("targets", nargs="*", help="hostnames, IPs or CIDR ranges")
    p.add_argument("-T", "--template", metavar="NAME",
                   help="scan template: discovery | quick | basic (default) | threat | full | ctf  (see --list-templates)")
    p.add_argument("--list-templates", action="store_true", help="describe the scan templates and exit")
    p.add_argument("--doctor", action="store_true",
                   help="test every online data source (NVD, CISA KEV, EPSS, endoflife.date, feeds...) and exit")
    p.add_argument("-p", "--ports", default=None,
                   help="'top' (~60 common ports), 'c2', 'all', or a list like 22,80,8000-8100 (overrides the template)")
    p.add_argument("--engine", choices=["auto", "native", "nmap"], default="auto",
                   help="auto = nmap -sV if installed, else the built-in scanner")
    p.add_argument("-t", "--timeout", type=float, default=1.5, help="connect timeout in seconds (default 1.5)")
    p.add_argument("-c", "--concurrency", type=int, default=400, help="parallel connections (default 400)")
    p.add_argument("--no-cve", action="store_true", help="skip NVD CVE lookups (version checks only)")
    p.add_argument("--no-os", action="store_true", help="skip OS fingerprinting")
    p.add_argument("--no-discovery", action="store_true",
                   help="don't list devices without open ports (ARP / MAC vendor / names on local networks)")
    p.add_argument("--no-risks", action="store_true",
                   help="skip risky-service and C2/malware checks (open proxies, Telnet, VNC, backdoor shells, C2 certs...)")
    p.add_argument("--no-udp", action="store_true",
                   help="skip the targeted UDP checks (DNS, SNMP, NTP, IPMI, TFTP, memcached)")
    p.add_argument("--no-intel", action="store_true",
                   help="don't check public IPs against threat-intel feeds (known C2 / botnet / compromised hosts)")
    p.add_argument("--offline", action="store_true", help="use only cached lookup data, no internet")
    p.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"),
                   help="NVD API key (or set NVD_API_KEY) - raises the rate limit 10x")
    p.add_argument("--max-cves", type=int, default=5, help="CVEs to list per service (0 = all, default 5)")
    p.add_argument("--banners", action="store_true", help="also print the raw banner for each port")
    p.add_argument("--json", metavar="FILE", help="write a JSON report")
    p.add_argument("--html", metavar="FILE", help="write an HTML report")
    p.add_argument("--md", metavar="FILE", help="write a Markdown report (fix-first priorities at the top)")
    p.add_argument("--no-history", action="store_true",
                   help="don't save this scan to the local history or compare it with the last one")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    p.add_argument("--lookup", nargs=2, metavar=("PRODUCT", "VERSION"),
                   help=f"check one product/version without scanning. Known products: {', '.join(sorted(PRODUCTS))}")
    p.add_argument("--version", action="version", version=f"vulnscan {__version__}")
    return p


def run_lookup(args, checker, cves) -> int:
    name, version = args.lookup
    key = find_product(name)
    if not key:
        print(f"Unknown product '{name}'. Known: {', '.join(sorted(PRODUCTS))}", file=sys.stderr)
        return 2
    sw = make_software(key, None, version, raw=f"{name} {version} (manual lookup)")
    analyze_software([sw], checker, cves, args.quiet)
    from .models import HostResult, PortResult
    report.print_console([HostResult("manual lookup", "-", [PortResult(port=0, service="-", software=[sw])])],
                         max_cves=args.max_cves)
    return 0


def audit_main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="vulnscan audit", description="Audit THIS device: OS support, installed "
                                "software versions + CVEs, security settings and listening services.")
    p.add_argument("--no-cve", action="store_true", help="skip NVD CVE lookups")
    p.add_argument("--no-updates", action="store_true", help="skip the (slow) pending OS updates check")
    p.add_argument("--no-services", action="store_true", help="don't fingerprint local listening services")
    p.add_argument("--offline", action="store_true", help="use only cached lookup data")
    p.add_argument("--no-hunt", action="store_true",
                   help="skip threat hunting (malicious connections, suspicious processes, persistence)")
    p.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"))
    p.add_argument("--max-cves", type=int, default=3)
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--html", metavar="FILE")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")
    args = p.parse_args(argv)
    report.enable_color(not args.no_color)
    from . import audit_report, local_audit

    def prog(stage, done, total, detail=""):
        if not args.quiet:
            sys.stderr.write("\r" + f"[{stage}] {detail}"[:78].ljust(78))
            sys.stderr.flush()

    cves = None if args.no_cve else CveLookup(api_key=args.nvd_key, offline=args.offline, quiet=True,
                                              on_wait=lambda s: prog("nvd", 0, 0, f"NVD rate limit, waiting {s:.0f}s"))
    try:
        result = local_audit.audit(VersionChecker(offline=args.offline), cves, check_updates=not args.no_updates,
                                   scan_services=not args.no_services, on_progress=prog,
                                   hunt_threats=not args.no_hunt, offline=args.offline)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    if not args.quiet:
        sys.stderr.write("\r" + " " * 78 + "\r")
    audit_report.print_audit(result, args.max_cves)
    if args.json:
        import json
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(audit_report.to_dict(result), f, indent=2)
        print(f"\nJSON report: {os.path.abspath(args.json)}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(audit_report.render_audit_html(result))
        print(f"HTML report: {os.path.abspath(args.html)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "audit":
        return audit_main(argv[1:])
    if argv and argv[0] == "gui":
        from . import web
        return web.main(argv[1:])
    if argv and argv[0] == "scan":
        argv = argv[1:]
    args = build_parser().parse_args(argv)
    report.enable_color(not args.no_color)
    if args.doctor:
        from . import doctor
        return doctor.run()
    if args.list_templates:
        for t in templates.TEMPLATES:
            print(report.c(f"{t.id:<10}", "bold") + f" {t.name}  ({t.eta})" + (" [default]" if t.id == templates.DEFAULT else ""))
            print(f"           {t.description}\n")
        return 0
    if args.template and args.template not in templates.BY_ID:
        print(f"error: unknown template '{args.template}'. Choose from: {', '.join(templates.BY_ID)}", file=sys.stderr)
        return 2
    tpl = templates.get(args.template)
    # a template switches checks off; explicit flags can only switch more off
    if args.ports is None:
        args.ports = tpl.ports
    args.no_cve = args.no_cve or not tpl.cve
    args.no_discovery = args.no_discovery or not tpl.discovery
    args.no_risks = args.no_risks or not tpl.risks
    args.no_os = args.no_os or not tpl.os
    args.no_udp = args.no_udp or not tpl.udp
    if args.engine == "auto" and tpl.engine != "auto":
        args.engine = tpl.engine
    checker = VersionChecker(offline=args.offline)
    cves = None if args.no_cve else CveLookup(api_key=args.nvd_key, offline=args.offline, quiet=args.quiet)

    if args.lookup:
        return run_lookup(args, checker, cves)
    if not args.targets:
        build_parser().print_help()
        return 2

    try:
        targets = expand_targets(args.targets)
        ports = parse_ports(args.ports)
        if tpl.ctf:
            ctf.check_targets(targets)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    engine = args.engine
    if engine == "auto":
        engine = "nmap" if nmap_backend.nmap_path() else "native"
    if not ports or not tpl.fingerprint:
        engine = "native"   # discovery-only and sweep-only templates don't need nmap
    if not args.quiet:
        print(report.c(f"vulnscan {__version__}", "bold") + f"  [{tpl.name}]"
              + f"  {len(targets)} host(s) x {len(ports)} port(s), engine: {engine}", file=sys.stderr)

    started = time.monotonic()
    nmap_os: dict = {}
    nse: dict = {}      # nmap script results (CTF template)
    try:
        if engine == "nmap" and tpl.two_phase:
            say = (lambda m: None) if args.quiet else (lambda m: print(report.c(f"[nmap] {m}", "grey"), file=sys.stderr))
            say(f"Sweeping {len(ports)} port(s)")
            hosts = nmap_backend.scan_two_phase(targets, ports, os_out=nmap_os, on_phase=say, script_out=nse,
                                                scripts=ctf.NSE_SCRIPTS if tpl.ctf else None)
        elif engine == "nmap":
            hosts = nmap_backend.scan(targets, ports, os_out=nmap_os)
            scanner.collapse_tarpits(hosts, len(ports))
        else:
            hosts = asyncio.run(scanner.scan(targets, ports, args.timeout,
                                             max(args.concurrency, 1000) if tpl.two_phase else args.concurrency, args.quiet,
                                             deep=tpl.fingerprint))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    scan_secs = time.monotonic() - started

    def prog(stage, done, total, detail=""):
        if not args.quiet:
            sys.stderr.write("\r" + f"[{stage}] {done}/{total} {detail}"[:78].ljust(78))
            sys.stderr.flush()

    warnings: list[str] = []

    def stage(name, fn, *a, **kw):
        """Optional stages must never take the whole scan down: warn and carry on."""
        try:
            return fn(*a, **kw)
        except KeyboardInterrupt:
            raise
        except Exception as e:  # noqa: BLE001
            warnings.append(f"{name} step failed and was skipped ({type(e).__name__}: {e})")
            return None

    if not args.no_discovery:
        hosts = stage("Device discovery", discovery.discover, hosts, targets, offline=args.offline,
                      on_progress=prog) or hosts
    if not args.no_udp:
        single = [t.ip for t in targets] if len(targets) <= 16 else []
        stage("UDP checks", udp.assess, hosts, extra_ips=single, on_progress=prog)
    if not args.no_os:
        stage("OS fingerprinting", osfp.fingerprint_hosts, hosts, checker, nmap_os, timeout=args.timeout)
    if not args.no_risks:
        stage("Risk checks", risks.assess, hosts, args.timeout, on_progress=prog,
              intel=None if args.no_intel else intel.Intel(offline=args.offline))
    if not args.quiet:
        sys.stderr.write("\r" + " " * 78 + "\r")
    stage("Version / CVE analysis", analyze, hosts, checker, cves, args.quiet)
    if tpl.ctf:
        stage("CTF enumeration", ctf.assess, hosts, targets, nse, args.timeout, on_progress=prog)
        if not args.quiet:
            sys.stderr.write("\r" + " " * 78 + "\r")
    if cves is not None and cves.key_problem:
        warnings.append(cves.key_problem)
    report.print_console(hosts, max_cves=args.max_cves, show_banners=args.banners)
    if not args.quiet:
        print(report.c(f"\nScan {scan_secs:.1f}s, total {time.monotonic() - started:.1f}s", "grey"))

    cache.save_health()
    meta = {"targets": args.targets, "ports": args.ports, "engine": engine, "template": tpl.id,
            "summary": report.summary(hosts), "data_health": cache.health_problems(), "warnings": warnings}
    report.print_health(meta["data_health"], warnings)
    if not args.no_history and tpl.history:
        meta["changes"] = stage("Scan history", history.record, args.targets, tpl.id, args.ports, hosts,
                                meta["summary"], udp=not args.no_udp)
        report.print_changes(meta["changes"])
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(report.render_markdown(hosts, meta))
        print(f"Markdown report: {os.path.abspath(args.md)}")
    if args.json:
        report.write_json(args.json, hosts, meta)
        print(f"JSON report: {os.path.abspath(args.json)}")
    if args.html:
        report.write_html(args.html, hosts, meta)
        print(f"HTML report: {os.path.abspath(args.html)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
