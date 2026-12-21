"""Console and HTML output for the device audit."""
from __future__ import annotations

import datetime as dt
import html
from dataclasses import asdict

from . import __version__
from .models import AuditResult
from .report import STATUS_COLOR, _pad, c, cve_summary, status_text

CHECK_COLOR = {"FAIL": "bred", "WARN": "yellow", "PASS": "green", "INFO": "cyan", "SKIP": "grey"}


def score(r: AuditResult) -> tuple[int, str]:
    s = 100
    for ch in r.checks:
        weight = {"FAIL": 12, "WARN": 4}.get(ch.status, 0)
        s -= weight * (2 if ch.category == "Threat hunting" else 1)  # signs of compromise count double
    for sw in r.software:
        s -= {"EOL": 6, "OUTDATED": 3}.get(sw.status, 0)
        s -= min(sw.kev_count(), 2) * 5
    s = max(0, min(100, s))
    grade = "A" if s >= 85 else "B" if s >= 70 else "C" if s >= 55 else "D" if s >= 40 else "F"
    return s, grade


def summary(r: AuditResult) -> dict:
    sc, grade = score(r)
    sev = {"CRITICAL": 0, "HIGH": 0}
    for sw in r.software:
        counts = sw.severity_counts()
        sev["CRITICAL"] += counts["CRITICAL"]
        sev["HIGH"] += counts["HIGH"]
    return {"score": sc, "grade": grade,
            "fail": sum(1 for x in r.checks if x.status == "FAIL"),
            "threats": sum(1 for x in r.checks if x.category == "Threat hunting" and x.status in ("FAIL", "WARN")),
            "warn": sum(1 for x in r.checks if x.status == "WARN"),
            "passed": sum(1 for x in r.checks if x.status == "PASS"),
            "apps": len(r.software), "installed": r.inventory_count,
            "outdated": sum(1 for s in r.software if s.status in ("OUTDATED", "EOL")),
            "critical": sev["CRITICAL"], "high": sev["HIGH"],
            "kev": sum(s.kev_count() for s in r.software),
            "exposed_ports": sum(1 for lp in r.listening if lp.exposed)}


def to_dict(r: AuditResult) -> dict:
    return {"tool": f"vulnscan {__version__}", "type": "device-audit",
            "generated": dt.datetime.now().isoformat(timespec="seconds"),
            "summary": summary(r), **asdict(r)}


def print_audit(r: AuditResult, max_cves: int = 3) -> None:
    d = r.device
    sm = summary(r)
    grade_color = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "bred"}[sm["grade"]]
    print()
    print(c(f"Device audit: {d.hostname}", "bold") + c(f"   ({r.duration:.0f}s)", "grey"))
    print(f"  {d.os_name} {d.os_version}  build {d.build}  {d.arch}")
    print(f"  user {d.user} " + ("(administrator)" if d.is_admin else c("(not elevated: some checks limited)", "yellow")))
    if d.os_status == "EOL":
        print("  " + c(f"OS support: END-OF-LIFE since {d.os_eol_date}", "bred"))
    elif d.os_status == "SUPPORTED":
        print("  " + c(f"OS support: supported until {d.os_eol_date}", "green"))
    if d.last_update:
        print(f"  Last OS update: {d.last_update}")
    print("  Security score: " + c(f"{sm['score']}/100 ({sm['grade']})", grade_color)
          + c(f"   {sm['fail']} failed, {sm['warn']} warnings, {sm['passed']} passed", "grey"))

    issues = [x for x in r.checks if x.status in ("FAIL", "WARN")]
    if issues:
        print(c("\n  Fix these", "bold"))
        for x in issues:
            print(f"  {c(f'[{x.status}]', CHECK_COLOR[x.status])} {x.title}" + c(f"  ({x.category})", "grey"))
            if x.detail:
                print(c(f"         {x.detail[:220]}", "grey"))
            if x.fix:
                print(f"         Fix: {x.fix}")

    print(c(f"\n  Software ({len(r.software)} recognised of {r.inventory_count} installed)", "bold"))
    if r.software:
        print(c(f"  {'NAME':<24}{'VERSION':<18}{'STATUS':<26}CVEs", "bold"))
        for sw in r.software:
            cv, cv_color = cve_summary(sw)
            print("  " + _pad(sw.name, 24) + _pad(sw.version or "?", 18)
                  + _pad(status_text(sw), 26, STATUS_COLOR.get(sw.status)) + c(cv, cv_color))
        for sw in r.software:
            top = [x for x in sw.cves if x.kev or x.severity == "CRITICAL"][:max_cves]
            if top:
                print(c(f"\n  {sw.label()}", "bold"))
                for x in top:
                    tag = c(" [EXPLOITED]", "magenta") if x.kev else ""
                    desc = x.description.replace("\n", " ")
                    print(f"    {x.id:<16} {x.score or 'n/a':>4} {x.severity:<9}{tag} {desc[:80]}{'...' if len(desc) > 80 else ''}")

    passed = [x for x in r.checks if x.status in ("PASS", "INFO")]
    if passed:
        print(c("\n  Other checks", "bold"))
        for x in passed:
            print(f"  {c(f'[{x.status}]', CHECK_COLOR[x.status])} {x.title}" + (c(f" - {x.detail[:120]}", "grey") if x.status == "INFO" and x.detail else ""))


_CSS = """
*{box-sizing:border-box}body{font-family:"Segoe UI",system-ui,sans-serif;margin:0;background:#f4f6fa;color:#1c2333}
.wrap{max-width:1100px;margin:0 auto;padding:32px 24px 60px}
h1{margin:0;font-size:26px}h2{font-size:18px;margin:34px 0 12px}
.meta{color:#667089;margin-top:4px}
.head{display:flex;gap:24px;align-items:center;background:#fff;border:1px solid #dfe3ec;border-radius:14px;padding:22px 26px}
.ring{width:104px;height:104px;border-radius:50%;display:grid;place-items:center;flex:none}
.ring>div{width:84px;height:84px;border-radius:50%;background:#fff;display:grid;place-items:center;text-align:center}
.ring b{font-size:28px;line-height:1}.ring span{font-size:12px;color:#667089}
.facts{display:grid;grid-template-columns:auto 1fr;gap:3px 14px;font-size:14px}.facts dt{color:#667089}.facts dd{margin:0}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:14px}
.tile{background:#fff;border:1px solid #dfe3ec;border-radius:12px;padding:12px 14px}.tile b{font-size:24px;display:block}
.tile span{color:#667089;font-size:12.5px}
.check{background:#fff;border:1px solid #dfe3ec;border-left:5px solid #ccc;border-radius:10px;padding:12px 16px;margin-bottom:8px}
.check.FAIL{border-left-color:#e11d48}.check.WARN{border-left-color:#eab308}.check.PASS{border-left-color:#16a34a}.check.INFO{border-left-color:#0ea5e9}.check.SKIP{border-left-color:#94a3b8}
.check h3{margin:0;font-size:15px;display:flex;gap:10px;align-items:center}.check p{margin:5px 0 0;color:#475069;font-size:13.5px}
.check .fix{color:#1c2333}.check .fix b{color:#0f766e}
.st{font-size:11px;font-weight:700;padding:2px 8px;border-radius:6px}.st.FAIL{background:#ffe4e6;color:#be123c}.st.WARN{background:#fef9c3;color:#854d0e}
.st.PASS{background:#dcfce7;color:#166534}.st.INFO{background:#e0f2fe;color:#075985}.st.SKIP{background:#f1f5f9;color:#475569}
.cat{margin-left:auto;color:#8a93a8;font-size:12px;font-weight:500}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dfe3ec;border-radius:12px;overflow:hidden;font-size:14px}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #edf0f5;vertical-align:top}th{background:#f8fafc;font-size:12.5px;color:#556}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.LATEST,.SUPPORTED{background:#dcfce7;color:#166534}.OUTDATED{background:#fef9c3;color:#854d0e}.EOL{background:#ffe4e6;color:#be123c}.UNKNOWN{background:#f1f5f9;color:#475569}
.CRITICAL{color:#be123c;font-weight:700}.HIGH{color:#c2410c;font-weight:600}.MEDIUM{color:#a16207}.LOW{color:#0369a1}
.kev{background:#f3e8ff;color:#6b21a8;font-size:11px;font-weight:700;padding:1px 6px;border-radius:5px}
details summary{cursor:pointer;color:#334}.note{font-size:12.5px;color:#854d0e;margin-top:3px}
.cves td{font-size:13px;border-bottom:1px solid #f1f3f7}.mono{font-family:Consolas,monospace;font-size:13px}.muted{color:#8a93a8}
footer{margin-top:40px;color:#8a93a8;font-size:12.5px}
"""


def render_audit_html(r: AuditResult) -> str:
    e = html.escape
    d = r.device
    sm = summary(r)
    col = {"A": "#16a34a", "B": "#65a30d", "C": "#eab308", "D": "#f97316", "F": "#e11d48"}[sm["grade"]]
    deg = int(sm["score"] * 3.6)
    os_state = (f"<span class='pill EOL'>End of life since {e(d.os_eol_date or '?')}</span>" if d.os_status == "EOL" else
                f"<span class='pill SUPPORTED'>Supported until {e(d.os_eol_date or '?')}</span>" if d.os_status == "SUPPORTED" else
                "<span class='pill UNKNOWN'>Support status unknown</span>")
    o = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
         f"<title>Device audit - {e(d.hostname)}</title><style>{_CSS}</style></head><body><div class='wrap'>",
         f"<div class='head'><div class='ring' style='background:conic-gradient({col} {deg}deg,#e5e9f0 0)'>"
         f"<div><div><b style='color:{col}'>{sm['grade']}</b><br><span>{sm['score']}/100</span></div></div></div>"
         f"<div style='flex:1'><h1>{e(d.hostname)}</h1><div class='meta'>Device audit &middot; "
         f"{dt.datetime.now().strftime('%Y-%m-%d %H:%M')} &middot; VulnScan {__version__}</div>"
         f"<dl class='facts' style='margin-top:12px'><dt>System</dt><dd>{e(d.os_name)} {e(d.os_version)} "
         f"<span class='muted'>({e(d.build)}, {e(d.arch)})</span> {os_state}</dd>"
         f"<dt>Last OS update</dt><dd>{e(d.last_update or 'unknown')}</dd>"
         f"<dt>Audited as</dt><dd>{e(d.user)} {'(administrator)' if d.is_admin else '<span class=muted>(not elevated - some checks limited)</span>'}</dd>"
         + (f"<dt>Uptime</dt><dd>{d.uptime_days} days</dd>" if d.uptime_days is not None else "") + "</dl></div></div>",
         "<div class='tiles'>"
         f"<div class='tile'><b style='color:#be123c'>{sm['fail']}</b><span>failed checks</span></div>"
         f"<div class='tile'><b style='color:#a16207'>{sm['warn']}</b><span>warnings</span></div>"
         f"<div class='tile'><b>{sm['outdated']}</b><span>outdated / EOL apps</span></div>"
         f"<div class='tile'><b style='color:#be123c'>{sm['critical']}</b><span>critical CVEs in apps</span></div>"
         f"<div class='tile'><b style='color:#6b21a8'>{sm['kev']}</b><span>actively exploited CVEs</span></div></div>"]

    def check_html(x):
        return (f"<div class='check {x.status}'><h3><span class='st {x.status}'>{x.status}</span>{e(x.title)}"
                f"<span class='cat'>{e(x.category)}</span></h3>"
                + (f"<p>{e(x.detail)}</p>" if x.detail else "")
                + (f"<p class='fix'><b>Fix:</b> {e(x.fix)}</p>" if x.fix else "") + "</div>")

    issues = [x for x in r.checks if x.status in ("FAIL", "WARN")]
    o.append("<h2>Fix these first</h2>" + ("".join(check_html(x) for x in issues) if issues
                                           else "<p class='muted'>No failed checks or warnings.</p>"))

    o.append(f"<h2>Installed software <span class='muted' style='font-weight:400;font-size:14px'>"
             f"{len(r.software)} recognised of {r.inventory_count} installed programs</span></h2>")
    if r.software:
        o.append("<table><tr><th>Application</th><th>Version</th><th>Status</th><th>Known CVEs</th></tr>")
        for sw in r.software:
            cv, _ = cve_summary(sw)
            notes = "".join(f"<div class='note'>{e(n)}</div>" for n in sw.notes)
            cve_cell = e(cv)
            if sw.cves:
                rows = "".join(
                    f"<tr><td class='mono'><a href='{x.url}'>{x.id}</a></td><td class='{x.severity}'>{x.score if x.score is not None else 'n/a'} {x.severity}</td>"
                    f"<td>{'<span class=kev>EXPLOITED</span> ' if x.kev else ''}{e(x.description[:260])}</td></tr>" for x in sw.cves[:60])
                cve_cell = f"<details><summary>{e(cv)}</summary><table class='cves'>{rows}</table></details>"
            target = (f"<div class='muted' style='font-size:12.5px'>latest {e(sw.branch_latest or sw.latest)}</div>"
                      if sw.status in ("OUTDATED", "EOL") and (sw.branch_latest or sw.latest) else "")
            o.append(f"<tr><td>{e(sw.name)}<div class='muted' style='font-size:12px'>{e(sw.raw or '')}</div>{notes}</td>"
                     f"<td class='mono'>{e(sw.version or '?')}</td><td><span class='pill {sw.status}'>{e(status_text(sw))}</span>{target}</td>"
                     f"<td>{cve_cell}</td></tr>")
        o.append("</table>")

    if r.listening:
        o.append("<h2>Listening network ports</h2><table><tr><th>Port</th><th>Address</th><th>Process</th><th>Reachable from network</th><th>Service</th></tr>")
        for lp in r.listening:
            svc = ""
            if lp.service:
                svc = e(lp.service.service) + (f" &middot; {e(lp.service.software[0].label())}" if lp.service.software else "")
            o.append(f"<tr><td class='mono'>{lp.port}</td><td class='mono'>{e(lp.address)}</td><td>{e(lp.process)}</td>"
                     f"<td>{'yes' if lp.exposed else '<span class=muted>localhost only</span>'}</td><td>{svc}</td></tr>")
        o.append("</table>")

    ok = [x for x in r.checks if x.status not in ("FAIL", "WARN")]
    if ok:
        o.append("<h2>Other checks</h2>" + "".join(check_html(x) for x in ok))
    o.append("<footer>Software CVEs are matched by version number; Linux distro packages and some vendors backport fixes. "
             "Treat findings as leads to verify. Generated by VulnScan.</footer></div></body></html>")
    return "".join(o)
