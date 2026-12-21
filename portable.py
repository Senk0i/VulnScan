"""Portable entry point: VulnScan.exe (Windows, PyInstaller) or vulnscan.pyz (any OS with Python 3.10+).

No arguments  -> interactive menu (double-click friendly). Default action audits this device and opens an
                 HTML report in the browser.
With args     -> same as the CLI:  VulnScan.exe audit | VulnScan.exe scan <target> | VulnScan.exe gui
Lookup data (NVD, release info) is cached in a VulnScan-data folder next to the program, so a USB stick
carries its cache along and `--offline` works on machines without internet.
"""
from __future__ import annotations

import datetime as dt
import os
import sys
import webbrowser
from pathlib import Path


def _home_dir() -> Path:
    if getattr(sys, "frozen", False):                 # PyInstaller exe
        return Path(sys.executable).resolve().parent
    here = Path(__file__).resolve()
    for parent in here.parents:                         # running from inside a .pyz
        if parent.suffix == ".pyz":
            return parent.parent
    return here.parent


def _data_dir() -> Path:
    for base in (_home_dir() / "VulnScan-data", Path.home() / "VulnScan-data"):
        try:
            (base / "cache").mkdir(parents=True, exist_ok=True)
            probe = base / ".write-test"
            probe.write_text("x")
            probe.unlink()
            return base
        except OSError:
            continue
    return Path.home()


DATA = _data_dir()
os.environ.setdefault("VULNSCAN_CACHE", str(DATA / "cache"))   # must be set before vulnscan.cache is imported

from vulnscan import __version__  # noqa: E402
from vulnscan.__main__ import main as cli_main  # noqa: E402
from vulnscan.local_audit import current_platform, is_admin  # noqa: E402


def _reports_dir() -> Path:
    d = DATA / "reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _stamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M")


def _open(path: Path) -> None:
    try:
        webbrowser.open(path.resolve().as_uri())
    except Exception:
        pass


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return "q"


def _relaunch_as_admin() -> bool:
    if os.name != "nt":
        print("Re-run with: sudo " + " ".join(sys.argv))
        return False
    import ctypes
    exe = sys.executable
    params = "" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return rc > 32


def run_audit() -> None:
    import socket
    out = _reports_dir() / f"audit-{socket.gethostname()}-{_stamp()}.html"
    cli_main(["audit", "--html", str(out), "--json", str(out.with_suffix(".json"))])
    _open(out)


def run_scan() -> None:
    from vulnscan import templates
    print("\n  Scan type:")
    for i, t in enumerate(templates.TEMPLATES, 1):
        print(f"   [{i}] {t.name:<24} {t.eta:>18}" + ("  (default)" if t.id == templates.DEFAULT else ""))
        print(f"       {t.description}")
    default = [t.id for t in templates.TEMPLATES].index(templates.DEFAULT) + 1
    pick = _ask(f"\n  Choose [{default}]: ") or str(default)
    if pick.lower() == "q":
        return
    tpl = templates.TEMPLATES[int(pick) - 1] if pick.isdigit() and 1 <= int(pick) <= len(templates.TEMPLATES) \
        else templates.get(None)
    target = _ask("\n  Target (IP, domain or CIDR, e.g. 192.168.1.0/24): ")
    if not target or target.lower() == "q":
        return
    safe = "".join(ch if ch.isalnum() or ch in "-." else "_" for ch in target)[:50]
    out = _reports_dir() / f"scan-{safe}-{tpl.id}-{_stamp()}.html"
    cli_main(["scan", *target.split(), "-T", tpl.id, "--html", str(out), "--md", str(out.with_suffix(".md"))])
    _open(out)


def menu() -> int:
    plat = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}[current_platform()]
    while True:
        admin = is_admin()
        print()
        print("  ============================================")
        print(f"   VulnScan {__version__}  -  portable security scanner")
        print("  ============================================")
        print(f"   Device: {plat}   " + ("running as administrator" if admin else "NOT elevated (some checks limited)"))
        print(f"   Reports & cache: {DATA}")
        print()
        print("   [1] Audit this device  (OS, patches, apps + CVEs, settings)")
        print("   [2] Scan a network (discovery, quick, basic, threat hunt, full)")
        print("   [3] Open the browser interface")
        print("   [4] Check data sources (CVE, exploit and version feeds)")
        if not admin:
            print("   [A] Restart as administrator for a full audit")
        print("   [Q] Quit")
        choice = _ask("\n  Choose [1]: ").lower() or "1"
        try:
            if choice == "1":
                run_audit()
            elif choice == "2":
                run_scan()
            elif choice == "3":
                cli_main(["gui"])
            elif choice == "4":
                cli_main(["--doctor"])
            elif choice == "a" and not admin:
                if _relaunch_as_admin():
                    return 0
            elif choice in ("q", "quit", "exit"):
                return 0
            else:
                continue
        except KeyboardInterrupt:
            print("\n  (stopped)")
        except SystemExit:
            pass
        _ask("\n  Press Enter to return to the menu...")


def run() -> int:
    if len(sys.argv) > 1:
        return cli_main(sys.argv[1:]) or 0
    return menu()


if __name__ == "__main__":
    sys.exit(run())
