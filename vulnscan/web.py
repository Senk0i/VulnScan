"""Browser GUI for VulnScan.

    py -m vulnscan.web            # opens http://127.0.0.1:8765 in your browser

The server listens on 127.0.0.1 only. Every API call needs a per-run token that is embedded in
the page, and requests must use a localhost Host header, so other websites you visit cannot
start scans through it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import socket

from . import (__version__, audit_report, cache, ctf, discovery, history, intel, local_audit, nmap_backend, osfp, report,
               risks, scanner, templates, udp)
from .analysis import Cancelled, analyze
from .cache import CACHE_DIR
from .cve import CveLookup
from .targets import expand_targets, parse_ports
from .versions import VersionChecker

TOKEN = secrets.token_urlsafe(24)


def load_page() -> str:
    """Works from a folder, a .pyz zip archive and a PyInstaller exe alike."""
    import pkgutil
    data = pkgutil.get_data("vulnscan", "web_ui.html")
    if data is None:
        data = Path(__file__).with_name("web_ui.html").read_bytes()
    return data.decode("utf-8")
SETTINGS_FILE = CACHE_DIR / "gui-settings.json"
MAX_GUI_HOSTS = 1024
MAX_JOBS_KEPT = 30


# ---------------------------------------------------------------- settings
def load_settings() -> dict:
    try:
        return json.loads(SETTINGS_FILE.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(data), "utf-8")


def nvd_key() -> str | None:
    return load_settings().get("nvd_key") or os.environ.get("NVD_API_KEY") or None


# ---------------------------------------------------------------- jobs
class Job:
    def __init__(self, params: dict):
        self.id = uuid.uuid4().hex[:12]
        self.params = params
        self.created = time.time()
        self.finished: float | None = None
        self.state = "running"          # running | done | error | cancelled
        self.stage = "starting"         # resolve | scan | fingerprint | nmap | analyze
        self.done = 0
        self.total = 0
        self.detail = ""
        self.error: str | None = None
        self.engine: str | None = None
        self.hosts = []
        self.audit = None
        self.result: dict | None = None
        self.cancel = threading.Event()
        self.proc = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.task: asyncio.Task | None = None
        self.lock = threading.Lock()

    def progress(self, stage: str, done: int, total: int, detail: str = "") -> None:
        with self.lock:
            self.stage, self.done, self.total, self.detail = stage, done, total, detail

    def stop(self) -> None:
        self.cancel.set()
        if self.proc is not None:
            try:
                self.proc.kill()
            except OSError:
                pass
        if self.loop is not None and self.task is not None:
            try:
                self.loop.call_soon_threadsafe(self.task.cancel)
            except RuntimeError:  # loop already closed
                pass

    def snapshot(self, with_result: bool = False) -> dict:
        with self.lock:
            snap = {
                "id": self.id, "kind": self.params.get("kind", "scan"),
                "target": self.params["target"], "ports": self.params["ports"],
                "engine": self.engine or self.params["engine"], "cve": self.params["cve"],
                "state": self.state, "stage": self.stage, "done": self.done, "total": self.total,
                "detail": self.detail, "error": self.error, "created": self.created,
                "elapsed": (self.finished or time.time()) - self.created,
            }
            if self.result is not None:
                snap["summary"] = summarize(self.result)
                if with_result:
                    snap["result"] = self.result
            return snap


def summarize(result: dict) -> dict:
    if result.get("summary"):
        return result["summary"]
    sws =[sw for h in result["hosts"] for p in h["ports"] for sw in p["software"]]
    sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    kev = 0
    for sw in sws:
        for c in sw["cves"]:
            if c["severity"] in sev:
                sev[c["severity"]] += 1
            kev += 1 if c["kev"] else 0
    return {
        "hosts": len(result["hosts"]),
        "open_ports": sum(len(h["ports"]) for h in result["hosts"]),
        "software": len(sws),
        "outdated": sum(1 for s in sws if s["status"] in ("OUTDATED", "EOL")),
        "eol": sum(1 for s in sws if s["status"] == "EOL"),
        "critical": sev["CRITICAL"], "high": sev["HIGH"], "medium": sev["MEDIUM"], "low": sev["LOW"],
        "kev": kev,
    }


JOBS: dict[str, Job] = {}
JOBS_LOCK = threading.Lock()


def run_audit_job(job: Job) -> None:
    p = job.params
    try:
        job.engine = "device audit"
        cves = None
        if p["cve"]:
            cves = CveLookup(api_key=nvd_key(), quiet=True,
                             on_wait=lambda s: job.progress("analyze", job.done, job.total,
                                                            f"NVD rate limit - waiting {s:.0f}s"))
        res = local_audit.audit(VersionChecker(), cves, check_updates=p["updates"], on_progress=job.progress,
                                should_stop=job.cancel.is_set)
        with job.lock:
            job.audit, job.result, job.state = res, audit_report.to_dict(res), "done"
    except Cancelled:
        job.state = "cancelled"
    except Exception as e:
        job.state = "cancelled" if job.cancel.is_set() else "error"
        job.error = str(e) or e.__class__.__name__
    finally:
        job.finished = time.time()


def run_job(job: Job) -> None:
    if job.params.get("kind") == "audit":
        return run_audit_job(job)
    p = job.params
    cache.reset_health()
    try:
        job.progress("resolve", 0, 1, p["target"])
        targets = expand_targets([t for t in p["target"].replace(",", " ").split() if t])
        if not targets:
            raise ValueError("enter an IP address, domain or CIDR range")
        if len(targets) > MAX_GUI_HOSTS:
            raise ValueError(f"{len(targets)} hosts is too many for one scan (max {MAX_GUI_HOSTS})")
        ports = parse_ports(p["ports"])
        tpl = templates.get(p.get("template"))
        if tpl.ctf:
            ctf.check_targets(targets)
        engine = p["engine"]
        if engine == "auto":
            engine = "nmap" if nmap_backend.nmap_path() else "native"
        if not ports or not tpl.fingerprint:
            engine = "native"
        job.engine = engine

        nmap_os: dict = {}
        nse: dict = {}
        if engine == "nmap":
            job.progress("nmap", 0, 0, f"nmap -sV on {len(targets)} host(s), {len(ports)} port(s)")

            def keep(proc):
                job.proc = proc
                if job.cancel.is_set():
                    proc.kill()

            if tpl.two_phase:
                hosts = nmap_backend.scan_two_phase(targets, ports, on_start=keep, os_out=nmap_os, script_out=nse,
                                                    scripts=ctf.NSE_SCRIPTS if tpl.ctf else None,
                                                    on_phase=lambda m: job.progress("nmap", 0, 0, m))
            else:
                hosts = nmap_backend.scan(targets, ports, on_start=keep, os_out=nmap_os)
                scanner.collapse_tarpits(hosts, len(ports))
        else:
            async def main():
                job.loop, job.task = asyncio.get_running_loop(), asyncio.current_task()
                if job.cancel.is_set():
                    raise asyncio.CancelledError()
                return await scanner.scan(targets, ports, p["timeout"], 1000 if tpl.two_phase else 400, quiet=True,
                                          on_progress=job.progress, deep=tpl.fingerprint)
            hosts = asyncio.run(main())
        if job.cancel.is_set():
            raise Cancelled()

        warnings: list[str] = []

        def stage(name, fn, *a, **kw):
            """Optional steps must never take the whole scan down: warn and carry on."""
            try:
                return fn(*a, **kw)
            except (Cancelled, asyncio.CancelledError):
                raise
            except Exception as e:  # noqa: BLE001
                if job.cancel.is_set():
                    raise Cancelled() from e
                warnings.append(f"{name} step failed and was skipped ({type(e).__name__}: {e})")
                return None

        if tpl.discovery:
            hosts = stage("Device discovery", discovery.discover, hosts, targets, on_progress=job.progress) or hosts
        if job.cancel.is_set():
            raise Cancelled()
        if tpl.udp:
            stage("UDP checks", udp.assess, hosts, extra_ips=[t.ip for t in targets] if len(targets) <= 16 else [],
                  on_progress=job.progress)
        checker = VersionChecker()
        job.progress("os", 0, len(hosts), "Fingerprinting operating systems")
        if tpl.os:
            stage("OS fingerprinting", osfp.fingerprint_hosts, hosts, checker, nmap_os, timeout=p["timeout"])
        if job.cancel.is_set():
            raise Cancelled()
        if tpl.risks:
            stage("Risk checks", risks.assess, hosts, p["timeout"], on_progress=job.progress, intel=intel.Intel())
        cves = None
        if p["cve"]:
            cves = CveLookup(api_key=nvd_key(), quiet=True,
                             on_wait=lambda s: job.progress("analyze", job.done, job.total,
                                                            f"NVD rate limit - waiting {s:.0f}s"))
        stage("Version / CVE analysis", analyze, hosts, checker, cves, quiet=True, on_progress=job.progress,
              should_stop=job.cancel.is_set)
        if tpl.ctf:
            if job.cancel.is_set():
                raise Cancelled()
            stage("CTF enumeration", ctf.assess, hosts, targets, nse, p["timeout"], on_progress=job.progress)
        if cves is not None and cves.key_problem:
            warnings.append(cves.key_problem)
        cache.save_health()
        meta = {"targets": [p["target"]], "ports": p["ports"], "engine": engine, "template": tpl.id,
                "summary": report.summary(hosts), "data_health": cache.health_problems(),
                "warnings": warnings}
        meta["health_lines"] = report.health_lines(meta["data_health"], warnings)
        if tpl.history:
            meta["changes"] = stage("Scan history", history.record, p["target"].replace(",", " ").split(), tpl.id,
                                    p["ports"], hosts, meta["summary"], udp=tpl.udp)
        result = report.to_dict(hosts, meta)
        with job.lock:
            job.hosts, job.result, job.state = hosts, result, "done"
    except (Cancelled, asyncio.CancelledError):
        job.state = "cancelled"
    except Exception as e:  # report every failure to the page
        job.state = "cancelled" if job.cancel.is_set() else "error"
        job.error = str(e) or e.__class__.__name__
    finally:
        job.finished = time.time()
        job.proc = job.loop = job.task = None


def start_job(params: dict) -> Job:
    job = Job(params)
    with JOBS_LOCK:
        JOBS[job.id] = job
        for old in sorted(JOBS.values(), key=lambda j: j.created)[:-MAX_JOBS_KEPT]:
            if old.state != "running":
                del JOBS[old.id]
    threading.Thread(target=run_job, args=(job,), daemon=True, name=f"scan-{job.id}").start()
    return job


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    server_version = f"VulnScanGUI/{__version__}"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # -- helpers
    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def _token_ok(self, query: dict) -> bool:
        given = self.headers.get("X-VulnScan-Token") or (query.get("token") or [""])[0]
        return secrets.compare_digest(given, TOKEN)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100_000:
            raise ValueError("request too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _route(self, method: str):
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        url = urlparse(self.path)
        query = parse_qs(url.query)
        parts = [x for x in url.path.split("/") if x]

        if method == "GET" and url.path in ("/", "/index.html"):
            page = load_page().replace("__VULNSCAN_TOKEN__", TOKEN)
            csp = ("default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                   "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            return self._send(200, page.encode(), "text/html; charset=utf-8", {"Content-Security-Policy": csp})
        if not parts or parts[0] != "api":
            return self._json(404, {"error": "not found"})
        if not self._token_ok(query):
            return self._json(403, {"error": "bad token"})

        if method == "GET" and parts == ["api", "info"]:
            return self._json(200, {"version": __version__, "nmap": bool(nmap_backend.nmap_path()),
                                    "nvd_key": bool(nvd_key()), "max_hosts": MAX_GUI_HOSTS,
                                    "hostname": socket.gethostname(), "platform": local_audit.current_platform(),
                                    "admin": local_audit.is_admin(),
                                    "templates": [t.to_dict() for t in templates.TEMPLATES]})
        if method == "POST" and parts == ["api", "audit"]:
            if any(j.state == "running" and j.params.get("kind") == "audit" for j in JOBS.values()):
                return self._json(409, {"error": "a device audit is already running"})
            body = self._body()
            job = start_job({"kind": "audit", "target": f"This device ({socket.gethostname()})", "ports": "-",
                             "engine": "audit", "cve": bool(body.get("cve", True)),
                             "updates": bool(body.get("updates", True)), "timeout": 1.5})
            return self._json(201, job.snapshot())
        if method == "POST" and parts == ["api", "settings"]:
            body = self._body()
            settings = load_settings()
            key = (body.get("nvd_key") or "").strip()
            if key:
                settings["nvd_key"] = key
            elif "nvd_key" in body:
                settings.pop("nvd_key", None)
            save_settings(settings)
            return self._json(200, {"nvd_key": bool(nvd_key())})
        if method == "GET" and parts == ["api", "scans"]:
            with JOBS_LOCK:
                jobs = sorted(JOBS.values(), key=lambda j: j.created, reverse=True)
            return self._json(200, [j.snapshot() for j in jobs])
        if method == "POST" and parts == ["api", "scans"]:
            body = self._body()
            target = str(body.get("target") or "").strip()
            ports = str(body.get("ports") or "top").strip()
            engine = body.get("engine") if body.get("engine") in ("auto", "native", "nmap") else "auto"
            if not target:
                return self._json(400, {"error": "enter an IP address, domain or CIDR range"})
            try:
                parse_ports(ports)
            except ValueError as e:
                return self._json(400, {"error": f"ports: {e}"})
            if engine == "nmap" and not nmap_backend.nmap_path():
                return self._json(400, {"error": "nmap is not installed"})
            timeout = min(max(float(body.get("timeout") or 1.5), 0.3), 10.0)
            tpl_id = str(body.get("template") or templates.DEFAULT)
            job = start_job({"target": target[:2000], "ports": ports, "engine": engine,
                             "template": tpl_id if tpl_id in templates.BY_ID else templates.DEFAULT,
                             "cve": bool(body.get("cve", True)), "timeout": timeout})
            return self._json(201, job.snapshot())

        job = JOBS.get(parts[2]) if len(parts) >= 3 and parts[1] == "scans" else None
        if job is None:
            return self._json(404, {"error": "scan not found"})
        if method == "GET" and len(parts) == 3:
            return self._json(200, job.snapshot(with_result=True))
        if method == "POST" and parts[3:] == ["cancel"]:
            job.stop()
            return self._json(200, job.snapshot())
        if method == "DELETE" and len(parts) == 3:
            if job.state == "running":
                return self._json(409, {"error": "stop the scan first"})
            with JOBS_LOCK:
                JOBS.pop(job.id, None)
            return self._json(200, {"deleted": job.id})
        if method == "GET" and parts[3:] in (["report.html"], ["report.json"], ["report.md"]):
            if job.result is None:
                return self._json(409, {"error": "scan not finished"})
            name = socket.gethostname() + "-audit" if job.audit is not None else job.params["target"]
            safe = "".join(ch if ch.isalnum() or ch in "-." else "_" for ch in name)[:60]
            stamp = time.strftime("%Y%m%d-%H%M", time.localtime(job.created))
            if parts[3] == "report.html":
                body = (audit_report.render_audit_html(job.audit) if job.audit is not None
                        else report.render_html(job.hosts, job.result)).encode()
                ctype, ext = "text/html; charset=utf-8", "html"
            elif parts[3] == "report.md":
                if job.audit is not None:
                    return self._json(404, {"error": "Markdown is available for network scans"})
                body, ctype, ext = report.render_markdown(job.hosts, job.result).encode(), "text/markdown; charset=utf-8", "md"
            else:
                body, ctype, ext = json.dumps(job.result, indent=2).encode(), "application/json", "json"
            return self._send(200, body, ctype,
                              {"Content-Disposition": f'attachment; filename="vulnscan-{safe}-{stamp}.{ext}"'})
        return self._json(404, {"error": "not found"})

    def _safe_route(self, method: str):
        try:
            self._route(method)
        except (ValueError, json.JSONDecodeError) as e:
            self._json(400, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._safe_route("GET")

    def do_POST(self):
        self._safe_route("POST")

    def do_DELETE(self):
        self._safe_route("DELETE")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vulnscan.web", description="VulnScan browser GUI")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    args = ap.parse_args(argv)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    url = f"http://127.0.0.1:{args.port}/"
    print(f"VulnScan GUI running at {url}  (Ctrl+C to stop)", flush=True)
    if not args.no_browser:
        threading.Timer(0.6, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for job in list(JOBS.values()):
            job.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
