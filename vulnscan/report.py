"""Console, JSON and HTML reports."""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import sys
from dataclasses import asdict

from . import __version__
from .models import HostResult, Software

_COLORS = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
           "grey": "90", "bold": "1", "bred": "1;31"}
USE_COLOR = True

STATUS_COLOR = {"LATEST": "green", "SUPPORTED": "green", "OUTDATED": "yellow", "EOL": "bred", "UNKNOWN": "grey"}
SEV_COLOR = {"CRITICAL": "bred", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "NONE": "grey"}


def enable_color(enabled: bool) -> None:
    global USE_COLOR
    USE_COLOR = enabled and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if USE_COLOR and os.name == "nt":
        try:  # turn on ANSI escape handling in the Windows console
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                k32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            USE_COLOR = False


def c(text: str, color: str) -> str:
    return f"\033[{_COLORS[color]}m{text}\033[0m" if USE_COLOR and color in _COLORS else text


def _pad(text: str, width: int, color: str | None = None) -> str:
    text = text if len(text) <= width else text[: width - 1] + "~"
    padded = text.ljust(width)
    return c(padded, color) if color else padded


def status_text(sw: Software) -> str:
    if sw.status == "OUTDATED":
        target = sw.branch_latest or sw.latest
        return f"OUTDATED -> {target}" if target else "OUTDATED"
    if sw.status == "EOL":
        return f"EOL (latest {sw.latest})" if sw.latest else "EOL"
    if sw.status == "SUPPORTED":
        return "OK (patched branch)"
    return sw.status


def cve_summary(sw: Software) -> tuple[str, str]:
    if sw.cve_error:
        return "lookup failed", "grey"
    if not sw.version or not sw.cpes:
        return "-", "grey"
    if not sw.cve_checked:
        return "not checked", "grey"
    if not sw.cves:
        return "0", "green"
    counts = sw.severity_counts()
    parts = [f"{counts[s]} {s[:4].lower()}" for s in ("CRITICAL", "HIGH") if counts[s]]
    text = f"{len(sw.cves)}" + (f" ({', '.join(parts)})" if parts else "")
    if sw.kev_count():
        text += f" {sw.kev_count()} KEV"
    worst = next((s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[s]), "NONE")
    return text, SEV_COLOR[worst]


def os_line(g, color: bool = False) -> str:
    conf = {"high": "high confidence", "medium": "medium confidence", "low": "low confidence"}.get(g.confidence, "no evidence")
    text = f"OS: {g.name}" + (f" ({g.family})" if g.family not in g.name else "") + f"  [{conf}]"
    if g.ttl is not None:
        text += f"  TTL {g.ttl}" + (f", ~{g.hops} hop(s)" if g.hops else "")
    status = ""
    if g.status == "EOL":
        status = f"  END-OF-LIFE since {g.eol_date}" if g.eol_date else "  END-OF-LIFE"
    elif g.status == "SUPPORTED":
        status = f"  supported until {g.eol_date}" if g.eol_date else "  supported"
    if not color:
        return text + status
    return c(text, "cyan") + (c(status, "bred" if g.status == "EOL" else "green") if status else "")


RISK_COLOR = {"CRITICAL": "bred", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "grey"}


def device_line(h: HostResult) -> str:
    """'Amazon Technologies | 00:11:22:33:44:55 | Kitchen-Echo' (empty when nothing is known)."""
    parts = []
    if h.is_self:
        parts.append("this computer")
    if h.model:
        parts.append(h.model)
    if h.random_mac:
        parts.append("private MAC (phone/tablet/laptop)")
    elif h.vendor:
        parts.append(h.vendor)
    if h.mac:
        parts.append(h.mac)
    parts += h.names[:2]
    return " | ".join(parts)   # ASCII: older Windows consoles mangle "·"


def summary(hosts: list[HostResult]) -> dict:
    sws = [sw for h in hosts for p in h.ports for sw in p.software]
    sev = {s: sum(sw.severity_counts()[s] for sw in sws) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    rk = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    threats = 0
    threat_hosts = 0
    for h in hosts:
        hr = h.all_risks()
        for r in hr:
            rk[r.severity] += r.category != "ctf"
            threats += r.category == "threat" and r.severity != "INFO"
        threat_hosts += any(r.category == "threat" and r.severity != "INFO" for r in hr)
    return {"devices": len(hosts), "hosts": sum(1 for h in hosts if h.ports),
            "open_ports": sum(len(h.ports) for h in hosts), "software": len(sws),
            "outdated": sum(1 for s in sws if s.status in ("OUTDATED", "EOL")),
            "eol": sum(1 for s in sws if s.status == "EOL"),
            "critical": sev["CRITICAL"], "high": sev["HIGH"], "medium": sev["MEDIUM"], "low": sev["LOW"],
            "kev": sum(s.kev_count() for s in sws),
            "risks": rk, "risk_total": rk["CRITICAL"] + rk["HIGH"] + rk["MEDIUM"] + rk["LOW"],
            "threats": threats, "threat_hosts": threat_hosts}


def print_console(hosts: list[HostResult], max_cves: int = 5, show_banners: bool = False) -> None:
    if not hosts:
        print(c("No devices or open ports found.", "yellow"))
        return
    quiet_devices = [h for h in hosts if not h.ports and not h.risks]
    for host in hosts:
        if host in quiet_devices:
            continue
        title = host.target if host.target == host.ip else f"{host.target} ({host.ip})"
        print()
        print(c(f"Host: {title}", "bold") + c(f"   {len(host.ports)} open port(s)", "grey"))
        if device_line(host):
            print("  " + c("Device: ", "grey") + device_line(host))
        if host.os:
            print("  " + os_line(host.os, color=True))
            if show_banners:
                for ev in host.os.evidence:
                    print(c(f"     - {ev}", "grey"))
        print(c(f"{'PORT':<10}{'SERVICE':<14}{'SOFTWARE':<20}{'VERSION':<14}{'STATUS':<26}CVEs", "bold"))
        for p in host.ports:
            port = f"{p.port}/{p.protocol}"
            rows = p.software or [None]
            for i, sw in enumerate(rows):
                left = _pad(port if i == 0 else "", 10) + _pad(p.service if i == 0 else "", 14)
                if sw is None:
                    print(left + c(p.banner[:60] if p.banner else "-", "grey"))
                    continue
                cv, cv_color = cve_summary(sw)
                print(left + _pad(sw.name, 20) + _pad(sw.version or "?", 14)
                      + _pad(status_text(sw), 26, STATUS_COLOR.get(sw.status)) + c(cv, cv_color))
            if show_banners and p.banner:
                print(" " * 24 + c(p.banner[:100], "grey"))

        details = [(p, sw) for p in host.ports for sw in p.software
                   if sw.cves or sw.notes or sw.status in ("OUTDATED", "EOL") or sw.cve_error]
        port_notes = [(p, n) for p in host.ports for n in p.notes]
        risks = host.all_risks()
        if details or port_notes or risks:
            print(c("\n  Findings", "bold"))
        for r in risks:
            where = f"[{r.port}/tcp] " if r.port else "[host] "
            if r.category == "ctf":
                print(f"  {where}" + c(f"LEAD     {r.title}", "bred" if r.severity == "HIGH" else "cyan"))
                for line in r.detail.splitlines():
                    print(c(f"           {line}", "grey"))
                continue
            tag = c("THREAT ", "magenta") if r.category == "threat" else ""
            print(f"  {where}" + tag + c(f"{r.severity:<8} {r.title}", RISK_COLOR[r.severity]))
            if r.severity != "INFO":
                print(c(f"           {r.detail}", "grey"))
                if r.fix:
                    print(f"           Fix: {r.fix}")
        for p, note in port_notes:
            print(f"  [{p.port}/{p.protocol}] " + c(note, "yellow"))
        for p, sw in details:
            print(f"\n  [{p.port}/{p.protocol}] " + c(sw.label(), "bold") + (c(f"  ({sw.raw})", "grey") if sw.raw else ""))
            if sw.status in ("OUTDATED", "EOL", "SUPPORTED", "LATEST"):
                line = f"Status : {sw.status}"
                if sw.branch_latest and sw.branch_latest != sw.version:
                    line += f" - latest in this branch is {sw.branch_latest}"
                if sw.latest and sw.latest != sw.branch_latest:
                    line += f"; newest release is {sw.latest}"
                print("    " + c(line, STATUS_COLOR.get(sw.status, "grey")))
            for note in sw.notes:
                print("    " + c("Note   : ", "yellow") + note)
            if sw.cve_error:
                print("    " + c(f"CVE lookup error: {sw.cve_error}", "grey"))
            if sw.cves:
                shown = sw.cves if max_cves <= 0 else sw.cves[:max_cves]
                print(f"    CVEs   : {len(sw.cves)} mapped" + (f" (top {len(shown)} by exploitation/score)" if len(shown) < len(sw.cves) else ""))
                for cve in shown:
                    score = f"{cve.score:>4}" if cve.score is not None else " n/a"
                    tag = c(" [KEV" + (", ransomware" if cve.kev_ransomware else "") + "]", "magenta") if cve.kev else ""
                    ep = _pad(epss_text(cve), 9, "red" if (cve.epss or 0) >= 0.1 else "grey")
                    desc = cve.description.replace("\n", " ")
                    desc = desc if len(desc) <= 80 else desc[:77] + "..."
                    print(f"      {cve.id:<16} {score} " + _pad(cve.severity, 9, SEV_COLOR.get(cve.severity)) + ep + tag + f" {desc}")
        if host.next_steps:
            print(c("\n  Suggested next steps", "bold"))
            for s in host.next_steps:
                print(f"  {'[' + str(s['port']) + '] ' if s['port'] else ''}{s['why']}")
                print(c(f"      {s['cmd']}", "cyan"))
    if quiet_devices:
        print(c(f"\nOther devices ({len(quiet_devices)}, no open ports among those scanned)", "bold"))
        print(c(f"  {'ADDRESS':<17}{'MAC':<19}{'MAKER':<30}{'NAME':<24}LIKELY", "bold"))
        for h in quiet_devices:
            maker = "private MAC" if h.random_mac else (h.model or h.vendor or "?")
            likely = h.os.name if h.os and h.os.family != "Unknown" else "-"
            print(f"  {h.ip:<17}{h.mac or '-':<19}" + _pad(maker, 30) + _pad(", ".join(h.names) or "-", 24) + likely)
    _print_summary(hosts)


def _print_summary(hosts: list[HostResult]) -> None:
    s = summary(hosts)
    rk = s["risks"]
    print(c("\nSummary", "bold"))
    print(f"  {s['devices']} device(s), {s['hosts']} with open ports, {s['open_ports']} open port(s), "
          f"{s['software']} software component(s) identified")
    risk_parts = [c(f"{rk[k]} {k.lower()}", RISK_COLOR[k]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if rk[k]]
    print("  Threat indicators (C2 / malware / compromise): "
          + (c(f"{s['threats']} on {s['threat_hosts']} device(s)", "bred") if s["threats"] else c("none found", "green")))
    print("  Risky services: " + (", ".join(risk_parts) if risk_parts else c("none found", "green")))
    print(f"  " + c(f"{s['outdated']} outdated", "yellow" if s['outdated'] else "green") + f" ({s['eol']} end-of-life), "
          + c(f"{s['critical']} critical", "bred" if s['critical'] else "green") + " / "
          + c(f"{s['high']} high", "red" if s['high'] else "green")
          + " CVE matches, " + c(f"{s['kev']} in CISA KEV", "magenta" if s['kev'] else "green"))


def epss_text(cve) -> str:
    """'EPSS 97%': chance this CVE is exploited in the wild in the next 30 days (FIRST.org)."""
    if cve.epss is None:
        return ""
    pct = cve.epss * 100
    return f"EPSS {pct:.0f}%" if pct >= 1 else f"EPSS {pct:.1f}%" if pct >= 0.1 else "EPSS <0.1%"


def health_lines(problems: dict, warnings: list[str] | None = None) -> list[str]:
    """Plain-language warnings about data sources that were stale / unreachable during this scan."""
    out = []
    for name, h in sorted((problems or {}).items()):
        if h["state"] == "stale":
            age = f"{h['age_days']:.0f} day(s) old" if h.get("age_days") is not None else "old"
            out.append(f"{name}: couldn't refresh, used saved data ({age}). Results may miss the newest issues. "
                       f"Reason: {h['error']}")
        else:
            out.append(f"{name}: unreachable and no saved copy - related checks were skipped. Reason: {h['error']}")
    return out + list(warnings or [])


def print_health(problems: dict, warnings: list[str] | None = None) -> None:
    lines = health_lines(problems, warnings)
    if not lines:
        return
    print(c("\nData / health warnings", "bold"))
    for line in lines:
        print("  " + c("! ", "yellow") + line)
    print(c("  Run 'vulnscan --doctor' to test every data source.", "grey"))


CHANGE_COLOR = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "grey"}


def print_changes(changes: dict | None) -> None:
    """'What changed since the last scan of this target' (from history.record)."""
    if not changes:
        return
    if not changes.get("previous"):
        print(c("\nChanges: first scan of this target saved - the next scan will show what changed.", "grey"))
        return
    items = changes.get("changes", [])
    when = changes["previous"].replace("T", " ")
    if not items:
        print(c(f"\nChanges since last scan ({when}): ", "bold") + c("nothing changed", "green"))
        return
    print(c(f"\nChanges since last scan ({when}): {len(items)}", "bold"))
    for ch in items[:40]:
        print("  " + c(f"{ch['severity']:<7}", CHANGE_COLOR.get(ch["severity"], "grey")) + ch["text"])
    if len(items) > 40:
        print(c(f"  ... and {len(items) - 40} more (see the JSON report)", "grey"))


def priorities(hosts: list[HostResult]) -> list[tuple[int, str, str]]:
    """High-value targets, most urgent first: (rank, where, what). Lower rank = act sooner."""
    out = []
    for h in hosts:
        label = h.display_name() or h.model or ("" if h.random_mac else h.vendor)
        name = h.ip + (f" ({label})" if label and label != h.ip else "")
        for r in h.all_risks():
            if r.category == "ctf" or (r.severity in ("INFO", "LOW") and r.category != "threat"):
                continue
            rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 4, "LOW": 6, "INFO": 7}[r.severity]
            if r.category == "threat":
                rank = max(0, rank - 1)
            where = f"{name}:{r.port}" if r.port else name
            out.append((rank, r.severity, where, ("THREAT - " if r.category == "threat" else "") + r.title))
        for p in h.ports:
            for sw in p.software:
                where = f"{name}:{p.port}"
                likely = [x for x in sw.cves if (x.epss or 0) >= 0.1]
                if sw.kev_count():
                    out.append((1, "CRITICAL", where, f"{sw.label()} has {sw.kev_count()} actively exploited CVE(s) (CISA KEV)"))
                elif likely:
                    top = max(likely, key=lambda x: x.epss)
                    out.append((2, "HIGH", where, f"{sw.label()}: {len(likely)} CVE(s) likely to be exploited soon "
                                                  f"({top.id}, {epss_text(top)})"))
                elif sw.severity_counts()["CRITICAL"]:
                    out.append((2, "HIGH", where, f"{sw.label()} has {sw.severity_counts()['CRITICAL']} critical CVE(s)"))
                if sw.status == "EOL":
                    out.append((3, "HIGH", where, f"{sw.label()} is end-of-life (no more security fixes)"))
                elif sw.status == "OUTDATED":
                    out.append((5, "MEDIUM", where, f"{sw.label()} is outdated (latest {sw.branch_latest or sw.latest})"))
    return sorted(out)


def render_markdown(hosts: list[HostResult], meta: dict) -> str:
    """Readable report for notes, tickets or a GitHub issue: priorities first, details after."""
    s = summary(hosts)
    md = [f"# VulnScan report", "",
          f"*{dt.datetime.now().strftime('%Y-%m-%d %H:%M')} | targets: {', '.join(meta.get('targets', []))} | "
          f"template: {meta.get('template', '-')} | engine: {meta.get('engine', '-')} | vulnscan {__version__}*", "",
          f"**{s['devices']} devices, {s['open_ports']} open ports, {s['threats']} threat indicator(s), "
          f"{s['risk_total']} risky service finding(s), {s['outdated']} outdated, "
          f"{s['critical']} critical CVEs, {s['kev']} known-exploited.**", ""]
    hl = health_lines(meta.get("data_health"), meta.get("warnings"))
    if hl:
        md += ["> **Data warnings**", ">"] + [f"> - {x}" for x in hl] + [""]
    pri = priorities(hosts)
    md += ["## Fix first", ""]
    if pri:
        md += ["| # | Severity | Where | Finding |", "|---|---|---|---|"]
        md += [f"| {i} | {sev} | `{w}` | {t.replace('|', '/')} |" for i, (_, sev, w, t) in enumerate(pri[:30], 1)]
    else:
        md.append("Nothing urgent found.")
    ch = meta.get("changes")
    if ch and ch.get("previous"):
        md += ["", f"## Changes since {ch['previous'].replace('T', ' ')}", ""]
        md += [f"- **{x['severity']}** {x['text']}" for x in ch["changes"]] or ["- Nothing changed."]
    md += ["", "## Hosts", ""]
    for h in hosts:
        if not h.ports and not h.risks:
            continue
        md.append(f"### {h.ip}" + (f" - {device_line(h)}" if device_line(h) else ""))
        if h.os:
            md.append(f"*{os_line(h.os)}*")
        md.append("")
        if h.ports:
            md += ["| Port | Service | Software | Status | CVEs |", "|---|---|---|---|---|"]
            for p in h.ports:
                for sw in p.software or [None]:
                    if sw is None:
                        md.append(f"| {p.port}/{p.protocol} | {p.service} | - | - | - |")
                    else:
                        md.append(f"| {p.port}/{p.protocol} | {p.service} | {sw.label()} | {status_text(sw)} | "
                                  f"{cve_summary(sw)[0]} |")
            md.append("")
        for r in h.all_risks():
            if r.category == "ctf":
                md.append(f"- **LEAD** {'port ' + str(r.port) + ': ' if r.port else ''}{r.title}")
                if r.detail:
                    md += [""] + ["      " + line for line in r.detail.splitlines()] + [""]
                continue
            md.append(f"- **{'THREAT ' if r.category == 'threat' else ''}{r.severity}** "
                      f"{'port ' + str(r.port) + ': ' if r.port else ''}{r.title}. {r.detail}"
                      + (f" *Fix: {r.fix}*" if r.fix else ""))
        if h.next_steps:
            md += ["", "#### Suggested next steps", ""]
            for s in h.next_steps:
                md += [f"- {'Port ' + str(s['port']) + ': ' if s['port'] else ''}{s['why']}", "", f"      {s['cmd']}", ""]
        md.append("")
    quiet = [h for h in hosts if not h.ports and not h.risks]
    if quiet:
        md += ["## Other devices", "", "| Address | MAC | Maker | Name |", "|---|---|---|---|"]
        md += [f"| {h.ip} | {h.mac or '-'} | {'private MAC' if h.random_mac else (h.model or h.vendor or '?')} | "
               f"{', '.join(h.names) or '-'} |" for h in quiet]
    return "\n".join(md) + "\n"


def to_dict(hosts: list[HostResult], meta: dict) -> dict:
    return {"tool": f"vulnscan {__version__}", "generated": dt.datetime.now().isoformat(timespec="seconds"),
            **meta, "hosts": [asdict(h) for h in hosts]}


def write_json(path: str, hosts: list[HostResult], meta: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_dict(hosts, meta), f, indent=2)


_CSS = """
body{font-family:Segoe UI,system-ui,sans-serif;margin:2rem;color:#1d2433;background:#f6f7f9}
h1{margin:0 0 .2rem}.meta{color:#667;margin-bottom:1.5rem}
.host{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1.25rem}
table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #eceef2;vertical-align:top}
th{background:#f0f2f5}.pill{display:inline-block;padding:.05rem .5rem;border-radius:999px;font-size:.8rem;font-weight:600}
.LATEST,.SUPPORTED{background:#ddf4e4;color:#17663a}.OUTDATED{background:#fff1cc;color:#7a5600}.EOL{background:#fbdada;color:#9b1c1c}.UNKNOWN{background:#eceef2;color:#555}
.CRITICAL{color:#9b1c1c;font-weight:700}.HIGH{color:#c2410c;font-weight:600}.MEDIUM{color:#a16207}.LOW{color:#0e7490}
.kev{background:#f3e8ff;color:#6b21a8}details{margin:.3rem 0}summary{cursor:pointer}.note{color:#7a5600;font-size:.85rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f0f2f5;padding:.35rem .6rem;border-radius:6px;margin:.25rem 0;font-size:.85rem}
.cves td{font-size:.85rem}.muted{color:#778}
.risk{border-left:4px solid #999;background:#fafbfc;padding:.45rem .7rem;margin:.4rem 0;font-size:.9rem}
.r-CRITICAL{border-color:#9b1c1c}.r-HIGH{border-color:#c2410c}.r-MEDIUM{border-color:#ca8a04}.r-LOW{border-color:#0e7490}.r-INFO{border-color:#bbb}
"""


_KEV_PILL = "<span class='pill kev'>KEV</span> "


def write_html(path: str, hosts: list[HostResult], meta: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(hosts, meta))


def render_html(hosts: list[HostResult], meta: dict) -> str:
    e = html.escape
    out = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>VulnScan report</title><style>{_CSS}</style></head><body>",
           "<h1>VulnScan report</h1>",
           f"<div class='meta'>Generated {e(dt.datetime.now().strftime('%Y-%m-%d %H:%M'))} &middot; "
           f"targets: {e(', '.join(meta.get('targets', [])))} &middot; engine: {e(meta.get('engine', ''))}</div>"]
    if not hosts:
        out.append("<p>No devices or open ports found.</p>")
    hl = health_lines(meta.get("data_health"), meta.get("warnings"))
    if hl:
        out.append("<div class='host' style='border-color:#ca8a04'><h2>Data warnings</h2>"
                   + "".join(f"<div class='risk r-MEDIUM'>{e(x)}</div>" for x in hl) + "</div>")
    ch = meta.get("changes")
    if ch and ch.get("previous"):
        items = "".join(f"<div class='risk r-{'INFO' if x['severity'] == 'INFO' else x['severity']}'>{e(x['text'])}</div>"
                        for x in ch["changes"]) or "<p class='muted'>Nothing changed.</p>"
        out.append(f"<div class='host'><h2>Changes since {e(ch['previous'].replace('T', ' '))}</h2>{items}</div>")
    quiet = [h for h in hosts if not h.ports and not h.risks]
    for h in hosts:
        if h in quiet:
            continue
        title = h.target if h.target == h.ip else f"{h.target} ({h.ip})"
        os_html = ""
        if h.os:
            os_html = (f"<p class='muted' title='{e('; '.join(h.os.evidence))}'>{e(os_line(h.os))}</p>")
        if device_line(h):
            os_html = f"<p class='muted'>Device: {e(device_line(h))}</p>" + os_html
        for r in h.all_risks():
            where = f"Port {r.port}: " if r.port else ""
            if r.category == "ctf":
                os_html += (f"<div class='risk r-{r.severity}'><b>LEAD</b> {e(where + r.title)}"
                            + (f"<pre>{e(r.detail)}</pre>" if r.detail else "") + "</div>")
                continue
            os_html += (f"<div class='risk r-{r.severity}'><b>{'THREAT ' if r.category == 'threat' else ''}{r.severity}</b> {e(where + r.title)}"
                        f"<div class='muted'>{e(r.detail)}</div>" + (f"<div><b>Fix:</b> {e(r.fix)}</div>" if r.fix else "") + "</div>")
        if h.next_steps:
            os_html += "<details open><summary><b>Suggested next steps</b></summary>" + "".join(
                f"<div class='muted'>{'Port ' + str(s['port']) + ': ' if s['port'] else ''}{e(s['why'])}</div>"
                f"<pre>{e(s['cmd'])}</pre>" for s in h.next_steps) + "</details>"
        if not h.ports:
            out.append(f"<div class='host'><h2>{e(title)}</h2>{os_html}</div>")
            continue
        out.append(f"<div class='host'><h2>{e(title)}</h2>{os_html}<table><tr><th>Port</th><th>Service</th><th>Software</th>"
                   "<th>Version</th><th>Status</th><th>CVEs</th></tr>")
        for p in h.ports:
            rows = p.software or [None]
            for i, sw in enumerate(rows):
                port_cells = (f"<td>{p.port}/{p.protocol}</td><td>{e(p.service)}</td>" if i == 0 else "<td></td><td></td>")
                if sw is None:
                    out.append(f"<tr>{port_cells}<td colspan='4' class='muted'>{e(p.banner or '-')}</td></tr>")
                    continue
                cv, _ = cve_summary(sw)
                extra = "".join(f"<div class='note'>{e(n)}</div>" for n in sw.notes + (p.notes if i == 0 else []))
                cve_html = e(cv)
                if sw.cves:
                    rows_html = "".join(
                        f"<tr><td><a href='{c_.url}'>{c_.id}</a></td><td class='{c_.severity}'>{c_.score if c_.score is not None else 'n/a'} {c_.severity}</td>"
                        f"<td class='muted' title='Chance of exploitation in the next 30 days (FIRST EPSS)'>{e(epss_text(c_))}</td>"
                        f"<td>{_KEV_PILL if c_.kev else ''}{e(c_.description[:300])}</td></tr>"
                        for c_ in sw.cves)
                    cve_html = f"<details><summary>{e(cv)}</summary><table class='cves'>{rows_html}</table></details>"
                out.append(f"<tr>{port_cells}<td>{e(sw.name)}{extra}</td><td>{e(sw.version or '?')}</td>"
                           f"<td><span class='pill {sw.status}'>{e(status_text(sw))}</span></td><td>{cve_html}</td></tr>")
        out.append("</table></div>")
    if quiet:
        out.append(f"<div class='host'><h2>Other devices ({len(quiet)})</h2><p class='muted'>Found on the network, "
                   "but none of the scanned ports are open.</p><table><tr><th>Address</th><th>MAC</th><th>Maker</th>"
                   "<th>Name</th><th>Likely</th></tr>")
        for h in quiet:
            maker = "Private MAC (phone/tablet/laptop)" if h.random_mac else (h.model or h.vendor or "?")
            likely = h.os.name if h.os and h.os.family != "Unknown" else "-"
            out.append(f"<tr><td>{e(h.ip)}{' (this computer)' if h.is_self else ''}</td><td>{e(h.mac or '-')}</td>"
                       f"<td>{e(maker)}</td><td>{e(', '.join(h.names) or '-')}</td><td>{e(likely)}</td></tr>")
        out.append("</table></div>")
    out.append("<p class='muted'>Version-based matching: distro packages may carry backported fixes. "
               "Verify findings before acting on them.</p></body></html>")
    return "".join(out)
