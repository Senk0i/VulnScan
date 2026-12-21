"""Scan history in a local SQLite database, and "what changed since last time" diffs.

Each network scan stores a compact snapshot (devices, open ports, service versions, certificates,
findings). The next scan of the same target is compared with it, so you see only what's new: a
device that joined, a port that opened, a version that changed, a certificate that was replaced.

The database lives next to the cache (VulnScan-data/history.db for the portable exe) and never
leaves the machine.
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from dataclasses import asdict, dataclass

from .cache import CACHE_DIR
from .models import HostResult
from .targets import parse_ports


def db_path():
    base = CACHE_DIR.parent if CACHE_DIR.name == "cache" else CACHE_DIR
    return base / "history.db"


@dataclass
class Change:
    kind: str        # new-device | gone-device | port-opened | port-closed | version | cert | new-finding | fixed | os
    severity: str    # HIGH | MEDIUM | LOW | INFO  (how much attention it deserves)
    ip: str
    text: str

    def to_dict(self) -> dict:
        return asdict(self)


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("""CREATE TABLE IF NOT EXISTS scans (
                     id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT NOT NULL, target TEXT NOT NULL,
                     template TEXT, ports TEXT, summary TEXT, snapshot TEXT NOT NULL)""")
    con.execute("CREATE INDEX IF NOT EXISTS scans_target ON scans(target, id)")
    return con


def target_key(targets: list[str]) -> str:
    return " ".join(sorted(t.strip().lower() for t in targets if t.strip()))


def snapshot(hosts: list[HostResult]) -> dict:
    snap = {}
    for h in hosts:
        snap[h.ip] = {
            "mac": h.mac, "vendor": h.vendor, "name": h.names[0] if h.names else None,
            "os": h.os.name if h.os and h.os.family != "Unknown" else None,
            "ports": {(str(p.port) if p.protocol == "tcp" else f"{p.port}/{p.protocol}"): {"service": p.service, "software": [sw.label() for sw in p.software],
                                    "cert": p.cert} for p in h.ports},
            "findings": sorted({f"{r.severity}|{r.title}" + (f" (port {r.port})" if r.port else "")
                                for r in h.all_risks() if r.severity != "INFO"}),
        }
    return snap


def _label(ip: str, s: dict) -> str:
    bits = [x for x in (s.get("name"), s.get("vendor")) if x]
    return f"{ip} ({', '.join(bits)})" if bits else ip


def diff(old: dict, new: dict, old_ports: list[int], new_ports: list[int],
         versions: bool = True, findings: bool = True, udp: bool = False) -> list[Change]:
    """versions / findings / udp: False when one of the two scans didn't check them (e.g. a quick sweep)."""
    out: list[Change] = []
    common_ports = set(old_ports) & set(new_ports)

    def compared(port: str) -> bool:     # was this port checked by both scans?
        return udp if "/" in port else int(port) in common_ports

    for ip, n in new.items():
        o = old.get(ip)
        if o is None:
            out.append(Change("new-device", "MEDIUM", ip, f"New device: {_label(ip, n)}"
                              + (f" with {len(n['ports'])} open port(s)" if n["ports"] else "")))
            continue
        if o.get("mac") and n.get("mac") and o["mac"] != n["mac"]:
            out.append(Change("mac", "MEDIUM", ip, f"{ip}: different device now uses this address "
                              f"({o.get('vendor') or o['mac']} -> {n.get('vendor') or n['mac']})"))
        for port, pn in n["ports"].items():
            po = o["ports"].get(port)
            if po is None:
                if compared(port):
                    what = ", ".join(pn["software"]) or pn["service"]
                    out.append(Change("port-opened", "HIGH", ip, f"{_label(ip, n)}: port {port} opened ({what})"))
                continue
            if not versions:
                continue
            if po["software"] != pn["software"] and po["software"] and pn["software"]:
                out.append(Change("version", "MEDIUM", ip, f"{ip}:{port} changed: {', '.join(po['software']) or '?'} -> "
                                                            f"{', '.join(pn['software']) or '?'}"))
            if po.get("cert") and pn.get("cert") and po["cert"] != pn["cert"]:
                out.append(Change("cert", "MEDIUM", ip, f"{ip}:{port} TLS certificate changed (was {po['cert'][:70]}; "
                                                         f"now {pn['cert'][:70]})"))
        for port in o["ports"]:
            if port not in n["ports"] and compared(port):
                out.append(Change("port-closed", "INFO", ip, f"{_label(ip, n)}: port {port} closed"))
        if not findings:
            continue
        for f in sorted(set(n["findings"]) - set(o["findings"])):
            sev, title = f.split("|", 1)
            out.append(Change("new-finding", "HIGH" if sev in ("CRITICAL", "HIGH") else "MEDIUM", ip,
                              f"{_label(ip, n)}: new finding - {sev} {title}"))
        for f in sorted(set(o["findings"]) - set(n["findings"])):
            out.append(Change("fixed", "INFO", ip, f"{_label(ip, n)}: resolved - {f.split('|', 1)[1]}"))
    for ip, o in old.items():
        if ip not in new:
            out.append(Change("gone-device", "INFO", ip, f"No longer seen: {_label(ip, o)}"))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    return sorted(out, key=lambda c: (order[c.severity], c.ip))


def record(targets: list[str], template: str, ports_spec: str, hosts: list[HostResult], summary: dict,
           udp: bool = False) -> dict:
    """Store this scan and compare with the previous scan of the same target.

    Returns {"previous": iso time or None, "changes": [Change dicts]}."""
    snap = snapshot(hosts)
    key = target_key(targets)
    now = dt.datetime.now().isoformat(timespec="seconds")
    try:
        con = _connect()
    except sqlite3.Error as e:
        return {"previous": None, "changes": [], "error": str(e)}
    with con:
        row = con.execute("SELECT started, ports, snapshot, template FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
                          (key,)).fetchone()
        con.execute("INSERT INTO scans(started, target, template, ports, summary, snapshot) VALUES (?,?,?,?,?,?)",
                    (now, key, template, (ports_spec or "") + ("+udp" if udp else ""), json.dumps(summary),
                     json.dumps(snap)))
    con.close()
    if not row:
        return {"previous": None, "changes": []}
    prev_time, prev_ports, prev_snap, prev_tpl = row
    from . import templates
    a, b = templates.get(prev_tpl), templates.get(template)
    try:
        prev_udp = (prev_ports or "").endswith("+udp")
        prev_ports = (prev_ports or "").removesuffix("+udp")
        changes = diff(json.loads(prev_snap), snap, parse_ports(prev_ports or a.ports), parse_ports(ports_spec or b.ports),
                       versions=a.fingerprint and b.fingerprint, findings=a.risks and b.risks, udp=udp and prev_udp)
    except (ValueError, KeyError, TypeError, AttributeError):
        changes = []
    return {"previous": prev_time, "changes": [c.to_dict() for c in changes]}


def list_scans(target: str | None = None, limit: int = 30) -> list[dict]:
    try:
        con = _connect()
    except sqlite3.Error:
        return []
    q = "SELECT id, started, target, template, summary FROM scans"
    args: tuple = ()
    if target:
        q += " WHERE target = ?"
        args = (target_key([target]),)
    rows = con.execute(q + " ORDER BY id DESC LIMIT ?", args + (limit,)).fetchall()
    con.close()
    return [{"id": r[0], "started": r[1], "target": r[2], "template": r[3], "summary": json.loads(r[4] or "{}")}
            for r in rows]
