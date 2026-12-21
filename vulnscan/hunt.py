"""Threat hunting on this device: signs of malware, C2 beacons and persistence.

Read-only. Looks at live network connections (checked against threat-intel feeds), running
processes, programs that start automatically, and well-known tampering spots. Each finding is a
lead to investigate, not proof: legitimate software occasionally trips a heuristic.
"""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import plistlib
import re
import subprocess

from .intel import Intel, is_public
from .models import Check

CAT = "Threat hunting"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

C2_REMOTE_PORTS = {4444: "Metasploit", 50050: "Cobalt Strike team server", 31337: "Sliver / Back Orifice",
                   40056: "Havoc", 1337: "common backdoor", 6666: "IRC (botnets)", 6667: "IRC (botnets)",
                   3333: "crypto-mining pool", 5555: "crypto-mining pool / ADB", 14444: "Monero mining pool",
                   45700: "Monero mining pool"}

# Command lines that download-and-run, hide, or decode payloads (Windows LOLBins and Unix one-liners)
SUSP_CMD = [
    (re.compile(r"\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)", re.I), "mshta running a remote/inline script"),
    (re.compile(r"\brundll32(\.exe)?\b.*(javascript:|https?:)", re.I), "rundll32 running a script or URL"),
    (re.compile(r"\bregsvr32(\.exe)?\b.*(/i:\s*https?:|scrobj)", re.I), "regsvr32 'Squiblydoo' script loading"),
    (re.compile(r"\bcertutil(\.exe)?\b.*(-urlcache|-decode)", re.I), "certutil used to download or decode files"),
    (re.compile(r"\bbitsadmin(\.exe)?\b.*/transfer", re.I), "bitsadmin downloading a file"),
    (re.compile(r"\b[wc]script(\.exe)?\b.*\\(temp|appdata|users\\public|downloads)\\.*\.(js|jse|vbs|vbe|wsf)\b", re.I),
     "Script running from a temporary/user folder"),
    (re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|da|z)?sh\b", re.I), "Downloads a script and pipes it to a shell"),
    (re.compile(r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh", re.I), "Decodes base64 and runs it"),
    (re.compile(r"/dev/tcp/\d|\bnc(at)?\b[^\n]*\s-e\s|\bsocat\b.*exec:|python[23]?\s+-c\s+.*socket.*(dup2|subprocess)",
                re.I), "Reverse-shell command"),
]
_HIDDEN_PS = re.compile(r"powershell.*\s-w(indowstyle)?\s+h(idden)?\b", re.I)

SUSP_DIR_WIN = re.compile(r"\\(AppData\\Local\\Temp|Windows\\Temp|Users\\Public|\$Recycle\.Bin|PerfLogs|"
                          r"Windows\\Tasks|Windows\\Fonts|Downloads)\\|\\AppData\\Roaming\\[^\\]+\.(exe|dll|scr)$|"
                          r"\\ProgramData\\[^\\]+\.(exe|dll|scr)$", re.I)
SUSP_DIR_UNIX = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/run/shm/|/Users/Shared/|/private/tmp/)")

BAD_TOOLS = re.compile(r"^(mimikatz|xmrig|xmr-stak|nheqminer|cpuminer|minerd|kdevtmpfsi|kinsing|rubeus|sharphound|"
                       r"lazagne|pwdump|wce|gsecdump|procdump64?|nanodump|beacon|meterpreter|cobaltstrike)(\.exe)?$", re.I)
TUNNEL_TOOLS = re.compile(r"^(nc|nc64|ncat|plink|chisel|ngrok|frpc|gost|ligolo(-ng)?|rsocx|revsocks|socat)(\.exe)?$",
                          re.I)
SECURITY_DOMAINS = re.compile(r"windowsupdate|update\.microsoft|defender|smartscreen|symantec|norton|mcafee|"
                              r"kaspersky|eset|avast|avg\.com|bitdefender|malwarebytes|sophos|trendmicro|f-secure|"
                              r"crowdstrike|sentinelone|virustotal", re.I)
BIG_DOMAINS = re.compile(r"(^|\.)(google|microsoft|microsoftonline|live|outlook|office|apple|icloud|facebook|paypal|"
                         r"amazon|github|chase|wellsfargo|bankofamerica|citi|steam(community|powered)|discord)\.", re.I)


def _run(cmd: list[str], timeout: float = 60) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                              creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _ps_json(script: str, timeout: float = 180):
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                "$ProgressPreference='SilentlyContinue'; " + script], timeout).strip()
    try:
        return json.loads(out) if out else None
    except ValueError:
        return None


def _as_list(v) -> list:
    return [] if v is None else v if isinstance(v, list) else [v]


_ENC = re.compile(r"(powershell|pwsh)(\.exe)?\"?\s.*?\s-e(c|nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", re.I)
_PS_NET = re.compile(r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
                     r"invoke-restmethod|\birm\b|bitstransfer|\bhttps?://", re.I)
_PS_EXEC = re.compile(r"\biex\b|invoke-expression|\|\s*&|scriptblock\]::create", re.I)
_PS_LOADER = re.compile(r"reflection\.assembly\]::load|\[reflection\.assembly\]::load|virtualalloc|"
                        r"getdelegateforfunctionpointer|amsiutils|amsiinitfailed", re.I)


def _ps_malicious(script: str) -> str | None:
    """Download cradle (fetch + execute) or in-memory loader / AMSI bypass. Decoding alone is not enough."""
    if _PS_LOADER.search(script):
        return "PowerShell in-memory loader / AMSI bypass"
    if _PS_NET.search(script) and _PS_EXEC.search(script):
        return "PowerShell download cradle (fetches code from the internet and runs it)"
    return None


def _decode_ps(cmd: str) -> str | None:
    """PowerShell -EncodedCommand payloads are base64 UTF-16LE; return the decoded script."""
    m = _ENC.search(cmd or "")
    if not m:
        return None
    import base64
    try:
        return base64.b64decode(m.group(4) + "=" * (-len(m.group(4)) % 4)).decode("utf-16-le", "replace")
    except ValueError:
        return None


def _cmd_flags(cmd: str) -> list[str]:
    hits = [why for rx, why in SUSP_CMD if rx.search(cmd)]
    if re.search(r"powershell|pwsh", cmd, re.I):
        why = _ps_malicious(cmd)
        if why:
            hits.append(why)
    decoded = _decode_ps(cmd)
    if decoded is not None:
        # Many legitimate tools use -EncodedCommand; judge the hidden script itself.
        why = _ps_malicious(decoded)
        if why:
            hits.append(f"{why} [hidden in -EncodedCommand]: {_short(decoded, 90)}")
        elif _HIDDEN_PS.search(cmd) and re.search(r"\s-(nop|noprofile)\b", cmd, re.I) and \
                not re.search(r"\s-noni|\s-noninteractive", cmd, re.I):
            hits.append("Hidden-window encoded PowerShell (classic malware launcher pattern)")
    return hits


def _short(s: str, n: int = 160) -> str:
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 3] + "..."


# ================================================================ connections (all platforms)
def _connection_checks(conns: list[dict], intel: Intel | None) -> list[Check]:
    """conns: [{ip, port, process}] for established connections."""
    out: list[Check] = []
    public = [c for c in conns if is_public(c["ip"])]
    if intel is None:
        return out
    intel.load()
    if not intel.loaded:
        out.append(Check("intel", "Threat-intel feeds unavailable", "SKIP",
                         "Couldn't download the malicious-IP feeds (offline?), so live connections weren't checked.",
                         "Run once with internet access; the feeds are cached for 12 hours.", CAT))
        return out
    bad: dict[str, dict] = {}
    for c in public:
        hits = intel.lookup(c["ip"])
        if hits:
            e = bad.setdefault(c["ip"], {"hits": hits, "procs": set(), "ports": set()})
            e["procs"].add(c.get("process") or "?")
            e["ports"].add(c["port"])
    for ip, e in sorted(bad.items(), key=lambda kv: ["CRITICAL", "HIGH", "MEDIUM"].index(kv[1]["hits"][0].severity)):
        top = e["hits"][0]
        status = "FAIL" if top.severity in ("CRITICAL", "HIGH") else "WARN"
        procs = ", ".join(sorted(e["procs"]))
        out.append(Check(f"c2-conn-{ip}", f"Connected to a known malicious server: {ip}", status,
                         f"{procs} has a live connection to {ip} (port {', '.join(map(str, sorted(e['ports'])))}). "
                         f"{top.source}: {top.label}." + (f" Also listed by {', '.join(h.source for h in e['hits'][1:])}."
                                                         if len(e["hits"]) > 1 else ""),
                         f"If you don't recognise '{procs}', disconnect from the network, end the process, and scan "
                         "with Microsoft Defender Offline / Malwarebytes. Block the IP in your firewall.", CAT))
    odd = [c for c in public if c["port"] in C2_REMOTE_PORTS and c["ip"] not in bad]
    if odd:
        out.append(Check("c2-ports", f"{len(odd)} connection(s) on ports used by hacking tools or miners", "WARN",
                         "; ".join(f"{c.get('process') or '?'} -> {c['ip']}:{c['port']} ({C2_REMOTE_PORTS[c['port']]})"
                                   for c in odd[:6]),
                         "Check that you know each program; these ports are defaults for C2 frameworks, IRC botnets "
                         "and crypto-mining pools.", CAT))
    if not bad:
        out.append(Check("c2-conn", "No connections to known malicious servers", "PASS",
                         f"{len(public)} live internet connection(s) checked against {intel.describe()}.", "", CAT))
    return out


# ================================================================ Windows
_WIN_HUNT = r"""
$o = [ordered]@{}
try { $o.conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object RemoteAddress,RemotePort,OwningProcess) } catch {}
try { $o.procs = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine) } catch {}
$run = @()
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
  try { $p = Get-ItemProperty -Path $k -ErrorAction Stop; foreach ($n in $p.PSObject.Properties) { if ($n.Name -notlike 'PS*') { $run += [pscustomobject]@{ Where = ($k -replace '^(HK..):\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\','$1 '); Name = $n.Name; Command = "$($n.Value)" } } } } catch {}
}
foreach ($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") {
  try { Get-ChildItem -Path $d -File -ErrorAction Stop | Where-Object Name -ne 'desktop.ini' | ForEach-Object { $t = $_.FullName; if ($_.Extension -eq '.lnk') { try { $s = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName); $t = "$($s.TargetPath) $($s.Arguments)" } catch {} }; $run += [pscustomobject]@{ Where = 'Startup folder'; Name = $_.Name; Command = $t } } } catch {}
}
try { Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object { $t = $_; foreach ($a in $t.Actions) { if ($a.Execute) { $run += [pscustomobject]@{ Where = 'Scheduled task'; Name = "$($t.TaskPath)$($t.TaskName)"; Command = "$($a.Execute) $($a.Arguments)" } } } } } catch {}
try { Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName } | ForEach-Object { $run += [pscustomobject]@{ Where = 'Service'; Name = $_.Name; Command = "$($_.PathName)" } } } catch {}
$o.autoruns = $run
try { $o.wmi = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop | Select-Object Name,CommandLineTemplate,ScriptText) } catch { $o.wmi_error = "$($_.Exception.Message)" }
try { $o.det = @(Get-MpThreatDetection -ErrorAction Stop | Select-Object ThreatID,ProcessName,@{n='When';e={$_.InitialDetectionTime.ToString('yyyy-MM-dd')}},ActionSuccess,@{n='Res';e={"$($_.Resources | Select-Object -First 1)"}}) } catch { $o.det_error = "$($_.Exception.Message)" }
try { $o.thr = @(Get-MpThreat -ErrorAction Stop | Select-Object ThreatID,ThreatName,SeverityID,IsActive) } catch {}
try { $o.winhttp = (netsh winhttp show proxy) -join "`n" } catch {}
$o | ConvertTo-Json -Depth 4 -Compress
"""


def _exe_from_command(cmd: str) -> str | None:
    cmd = os.path.expandvars((cmd or "").strip())
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    m = re.match(r"(.+?\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js))\b", cmd, re.I)
    return m.group(1) if m else cmd.split(" ")[0]


def _signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    paths = [p for p in dict.fromkeys(paths) if p and os.path.isfile(p)][:60]
    if not paths:
        return {}
    plist = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
    rows = _ps_json(f"@({plist}) | ForEach-Object {{ try {{ $s = Get-AuthenticodeSignature -FilePath $_ -ErrorAction Stop; "
                    "[pscustomobject]@{P=$_; S=\"$($s.Status)\"; N=\"$($s.SignerCertificate.Subject)\"} } catch {} } | "
                    "ConvertTo-Json -Compress", 120)
    out = {}
    for r in _as_list(rows):
        cn = re.search(r"CN=\"?([^,\"]+)", r.get("N") or "")
        out[r["P"].lower()] = (r.get("S") or "", cn.group(1) if cn else "")
    return out


def _windows(intel: Intel | None, admin: bool) -> list[Check]:
    data = _ps_json(_WIN_HUNT, 240) or {}
    out: list[Check] = []
    procs = _as_list(data.get("procs"))
    by_pid = {p.get("ProcessId"): p for p in procs}
    me = os.getpid()
    # Skip ourselves, our helpers, and the chain of programs that launched this audit (terminal, IDE...):
    # whatever started VulnScan is what the user is running it from.
    mine = {me} | {p["ProcessId"] for p in procs if p.get("ParentProcessId") == me}
    cur = by_pid.get(me)
    for _ in range(12):
        if not cur or not cur.get("ParentProcessId") or cur["ParentProcessId"] in mine:
            break
        mine.add(cur["ParentProcessId"])
        cur = by_pid.get(cur["ParentProcessId"])

    # --- live connections
    conns = []
    for c in _as_list(data.get("conns")):
        p = by_pid.get(c.get("OwningProcess")) or {}
        conns.append({"ip": c.get("RemoteAddress", ""), "port": int(c.get("RemotePort") or 0),
                      "process": p.get("Name") or f"pid {c.get('OwningProcess')}", "path": p.get("ExecutablePath")})
    out += _connection_checks(conns, intel)
    net_pids = {c.get("OwningProcess") for c in _as_list(data.get("conns")) if is_public(c.get("RemoteAddress", ""))}

    # --- running processes
    bad_cmd, tools, tunnels, susp_paths = [], [], [], []
    for p in procs:
        if p.get("ProcessId") in mine:
            continue
        name, cmd, path = p.get("Name") or "", p.get("CommandLine") or "", p.get("ExecutablePath") or ""
        for why in _cmd_flags(cmd):
            bad_cmd.append(f"{name} (pid {p['ProcessId']}): {why} - {_short(cmd, 120)}")
        if BAD_TOOLS.match(name):
            tools.append(f"{name} (pid {p['ProcessId']}) {path}")
        elif TUNNEL_TOOLS.match(name):
            tunnels.append(f"{name} (pid {p['ProcessId']}) {_short(cmd, 100)}")
        if path and SUSP_DIR_WIN.search(path):
            susp_paths.append(p)

    # --- autostart entries
    autoruns = _as_list(data.get("autoruns"))
    bad_auto, auto_paths = [], []
    for a in autoruns:
        cmd = a.get("Command") or ""
        for why in _cmd_flags(cmd):
            bad_auto.append(f"{a.get('Where')} '{a.get('Name')}': {why} - {_short(cmd, 120)}")
        if _HIDDEN_PS.search(cmd) and not _cmd_flags(cmd):
            bad_auto.append(f"{a.get('Where')} '{a.get('Name')}': hidden PowerShell window - {_short(cmd, 120)}")
        exe = _exe_from_command(cmd)
        if exe and SUSP_DIR_WIN.search(exe):
            auto_paths.append((a, exe))

    sigs = _signatures([p.get("ExecutablePath") for p in susp_paths] + [e for _, e in auto_paths])

    def unsigned(path: str) -> bool:
        st = sigs.get((path or "").lower(), ("", ""))[0]
        return st not in ("Valid",)

    temp_procs = [p for p in susp_paths if unsigned(p.get("ExecutablePath"))]
    if temp_procs:
        lines = [f"{p.get('Name')} (pid {p.get('ProcessId')}){' [internet connection]' if p.get('ProcessId') in net_pids else ''}"
                 f": {p.get('ExecutablePath')}" for p in temp_procs[:8]]
        talking = any(p.get("ProcessId") in net_pids for p in temp_procs)
        out.append(Check("temp-procs", f"{len(temp_procs)} unsigned program(s) running from temporary or public folders",
                         "FAIL" if talking else "WARN",
                         "Malware usually runs from Temp, Downloads, Public or the Recycle Bin, without a digital "
                         "signature. " + "; ".join(lines),
                         "Check each file (right-click > Properties, or upload it to virustotal.com). End and delete "
                         "anything you don't recognise, then run a full antivirus scan.", CAT))
    if bad_cmd:
        out.append(Check("susp-cmd", f"{len(bad_cmd)} running process(es) with a suspicious command line", "FAIL",
                         "; ".join(bad_cmd[:5]),
                         "These are classic 'living off the land' malware techniques. Identify the parent program, "
                         "end the process and run a full antivirus scan.", CAT))
    if tools:
        out.append(Check("bad-tools", "Hacking tool or crypto-miner running", "FAIL", "; ".join(tools[:5]),
                         "Unless you're doing authorised security testing, end it and scan the device.", CAT))
    if tunnels:
        out.append(Check("tunnels", "Remote-access / tunnelling tool running", "WARN", "; ".join(tunnels[:5]),
                         "Tools like ncat, plink, ngrok or chisel can expose this PC to the internet; make sure you "
                         "started them yourself.", CAT))

    auto_unsigned = [(a, e) for a, e in auto_paths if unsigned(e)]
    if bad_auto:
        out.append(Check("susp-autorun", f"{len(bad_auto)} startup entr(y/ies) run suspicious commands", "FAIL",
                         "; ".join(bad_auto[:5]),
                         "Remove the entry (Task Scheduler, Registry Run key or Startup folder) and scan the device.", CAT))
    if auto_unsigned:
        out.append(Check("temp-autorun", f"{len(auto_unsigned)} unsigned program(s) start automatically from "
                                         "temporary/user folders", "WARN",
                         "; ".join(f"{a.get('Where')} '{a.get('Name')}': {e}" for a, e in auto_unsigned[:6]),
                         "Legitimate software rarely auto-starts from these folders. Verify each one.", CAT))
    third = [a for a in autoruns if a.get("Where") != "Service"]
    if not bad_auto and not auto_unsigned:
        out.append(Check("autoruns", "No suspicious programs set to start automatically", "PASS",
                         f"Checked {len(autoruns)} startup entries (Run keys, Startup folders, "
                         f"{sum(1 for a in third if a.get('Where') == 'Scheduled task')} non-Microsoft scheduled tasks, "
                         "auto-start services).", "", CAT))

    # --- WMI persistence
    wmi = [w for w in _as_list(data.get("wmi")) if w.get("Name") not in ("SCM Event Log Consumer", "BVTConsumer")]
    if wmi:
        detail = "; ".join(f"{w.get('Name')}: {_short(w.get('CommandLineTemplate') or w.get('ScriptText') or '', 100)}"
                           for w in wmi[:4])
        evil = any(_cmd_flags((w.get("CommandLineTemplate") or "") + " " + (w.get("ScriptText") or "")) for w in wmi)
        out.append(Check("wmi-persist", f"{len(wmi)} WMI event subscription(s) found", "FAIL" if evil else "WARN",
                         "WMI event consumers run code automatically and are a favourite hiding place for fileless "
                         "malware. " + detail,
                         "If you don't recognise them, remove with: Get-CimInstance -Namespace root/subscription "
                         "-ClassName __EventConsumer | Remove-CimInstance (as admin), then scan.", CAT))
    elif data.get("wmi_error") and not admin:
        out.append(Check("wmi-persist", "WMI persistence not checked", "SKIP", "Needs administrator rights.", "", CAT))

    # --- Defender history
    names = {t.get("ThreatID"): t for t in _as_list(data.get("thr"))}
    dets = _as_list(data.get("det"))
    if dets:
        recent, active = [], []
        for d in dets:
            t = names.get(d.get("ThreatID"), {})
            label = f"{t.get('ThreatName') or 'threat ' + str(d.get('ThreatID'))} ({d.get('When')}, {_short(d.get('Res') or '', 80)})"
            res = re.sub(r"^\w+:_", "", d.get("Res") or "")     # "file:_C:\path" -> "C:\path"
            gone = bool(res) and re.match(r"^[A-Za-z]:\\", res) and not os.path.exists(res)
            if (t.get("IsActive") or d.get("ActionSuccess") is False) and not gone:
                active.append(label)
            elif (dt.date.today() - dt.date.fromisoformat(d.get("When") or "1970-01-01")).days <= 30:
                recent.append(label)
        if active:
            out.append(Check("defender-active", "Microsoft Defender found malware it could not remove", "FAIL",
                             "; ".join(active[:5]), "Open Windows Security > Virus & threat protection > Protection "
                             "history and take action; run a Microsoft Defender Offline scan.", CAT))
        if recent:
            out.append(Check("defender-recent", f"Defender blocked {len(recent)} threat(s) in the last 30 days", "WARN",
                             "; ".join(recent[:5]), "Find out how they got here (download, USB, email) so it doesn't "
                             "happen again.", CAT))
        if not active and not recent:
            out.append(Check("defender-hist", "No recent malware detections", "PASS",
                             f"Defender's history has {len(dets)} older, resolved detection(s).", "", CAT))
    elif data.get("det_error"):
        out.append(Check("defender-hist", "Defender detection history not available", "SKIP",
                         _short(data["det_error"], 120) + ("" if admin else " (try running as administrator)"), "", CAT))
    else:
        out.append(Check("defender-hist", "No malware detections in Microsoft Defender's history", "PASS", "", "", CAT))

    out += _hosts_file_checks(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts"))

    # --- proxy settings (banking trojans and adware love these)
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            def val(n):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return None
            enabled, server, pac = val("ProxyEnable"), val("ProxyServer"), val("AutoConfigURL")
    except OSError:
        enabled = server = pac = None
    if enabled and server:
        local = re.match(r"^(https?=)?(127\.|localhost|\[?::1)", server or "")
        out.append(Check("proxy", f"System proxy is set: {server}", "INFO" if local else "WARN",
                         "All browser traffic goes through this proxy." + (" It's on this PC (often a dev/debug tool "
                         "like Fiddler, or a VPN app)." if local else " Malware sets proxies to read or alter your "
                         "web traffic."), "If you didn't set it: Settings > Network & internet > Proxy > turn it off.", CAT))
    if pac:
        out.append(Check("proxy-pac", "Proxy auto-config script is set", "WARN", f"AutoConfigURL = {pac}",
                         "Normal on company PCs; on a personal PC remove it in Settings > Network & internet > Proxy.", CAT))
    wh = data.get("winhttp") or ""
    if wh and "Direct access" not in wh and re.search(r"Proxy Server", wh, re.I):
        out.append(Check("winhttp-proxy", "System-wide WinHTTP proxy is set", "WARN", _short(wh, 160),
                         "Reset it with: netsh winhttp reset proxy (as admin) if you didn't set it.", CAT))
    return out


def _hosts_file_checks(path: str) -> list[Check]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    blocked_sec, redirected, blocks = [], [], 0
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        ip, names = parts[0], parts[1:]
        sink = ip in ("0.0.0.0", "127.0.0.1", "::1", "::", "0")
        for n in names:
            if n.lower() in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"):
                continue
            if sink:
                blocks += 1
                if SECURITY_DOMAINS.search(n):
                    blocked_sec.append(n)
            elif BIG_DOMAINS.search(n) or SECURITY_DOMAINS.search(n):
                redirected.append(f"{n} -> {ip}")
    out = []
    if blocked_sec:
        out.append(Check("hosts-av", f"Hosts file blocks {len(blocked_sec)} security/update site(s)", "FAIL",
                         ", ".join(blocked_sec[:8]) + ". Malware does this to stop antivirus and Windows updates.",
                         f"Remove those lines from {path} (as admin) and run a full scan.", CAT))
    if redirected:
        out.append(Check("hosts-redirect", "Hosts file redirects well-known sites", "FAIL", "; ".join(redirected[:6]) +
                         ". This sends you to a different server than the real site (used for phishing / interception).",
                         f"Remove those lines from {path} unless you added them on purpose.", CAT))
    if not blocked_sec and not redirected:
        out.append(Check("hosts", "Hosts file looks clean", "PASS",
                         f"{blocks} blocking entr(y/ies) (normal for ad-blocking)." if blocks else "No custom entries.",
                         "", CAT))
    return out


# ================================================================ Linux
def _readlink(p: str) -> str | None:
    try:
        return os.readlink(p)
    except OSError:
        return None


def _linux(intel: Intel | None, admin: bool) -> list[Check]:
    out: list[Check] = []
    conns = []
    for line in _run(["ss", "-tnpH", "state", "established"]).splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        peer = cols[3]
        ip, _, port = peer.rpartition(":")
        proc = re.search(r'\(\("([^"]+)"', line)
        conns.append({"ip": ip.strip("[]").removeprefix("::ffff:"), "port": int(port) if port.isdigit() else 0,
                      "process": proc.group(1) if proc else "?"})
    out += _connection_checks(conns, intel)

    deleted, tmp_exec, fake_kthread, miners, bad_cmd = [], [], [], [], []
    me = os.getpid()
    for d in glob.glob("/proc/[0-9]*"):
        pid = int(d.rsplit("/", 1)[1])
        if pid == me:
            continue
        exe = _readlink(f"{d}/exe")
        try:
            with open(f"{d}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            with open(f"{d}/comm") as f:
                comm = f.read().strip()
        except OSError:
            continue
        if exe is None:
            continue  # kernel thread or not ours to read
        label = f"{comm} (pid {pid})"
        if exe.startswith("/memfd:") or "(deleted)" in exe:
            real = exe.replace(" (deleted)", "")
            if exe.startswith("/memfd:") or SUSP_DIR_UNIX.match(real) or not os.path.exists(real):
                if not exe.startswith("/memfd:") and os.path.exists(real):
                    continue
                if exe.startswith("/memfd:") or SUSP_DIR_UNIX.match(real):
                    deleted.append(f"{label}: {exe}")
                elif not re.match(r"^/(usr|bin|sbin|lib|opt|snap)/", real):
                    deleted.append(f"{label}: {exe}")
        elif SUSP_DIR_UNIX.match(exe):
            tmp_exec.append(f"{label}: {exe}")
        argv0 = cmd.split(" ", 1)[0]
        if argv0.startswith("[") and argv0.endswith("]"):
            fake_kthread.append(f"{label} shows as '{cmd}' but runs {exe}")
        if BAD_TOOLS.match(comm) or BAD_TOOLS.match(os.path.basename(exe.replace(" (deleted)", ""))):
            miners.append(f"{label}: {exe}")
        for why in _cmd_flags(cmd):
            bad_cmd.append(f"{label}: {why} - {_short(cmd, 120)}")
    if deleted:
        out.append(Check("fileless", f"{len(deleted)} process(es) running from a deleted or in-memory file", "FAIL",
                         "; ".join(deleted[:5]) + ". Malware deletes its file after starting to avoid detection.",
                         "Inspect with: ls -l /proc/<pid>/exe and cat /proc/<pid>/cmdline; kill it and look for "
                         "how it started (cron, systemd, .bashrc).", CAT))
    if tmp_exec:
        out.append(Check("tmp-exec", f"{len(tmp_exec)} program(s) running from /tmp or /dev/shm", "FAIL",
                         "; ".join(tmp_exec[:5]), "Legitimate software doesn't run from temp folders. Investigate, kill "
                         "and remove it; mount /tmp with noexec.", CAT))
    if fake_kthread:
        out.append(Check("fake-kthread", "Process disguised as a kernel thread", "FAIL", "; ".join(fake_kthread[:5]),
                         "Real kernel threads have no executable. This is a common rootkit/miner trick: investigate.", CAT))
    if miners:
        out.append(Check("bad-tools", "Crypto-miner or hacking tool running", "FAIL", "; ".join(miners[:5]),
                         "Kill it, find how it started, and rotate passwords/SSH keys.", CAT))
    if bad_cmd:
        out.append(Check("susp-cmd", f"{len(bad_cmd)} process(es) with a suspicious command line", "FAIL",
                         "; ".join(bad_cmd[:5]), "Investigate the parent process and kill it if unexpected.", CAT))
    if not (deleted or tmp_exec or fake_kthread or miners or bad_cmd):
        out.append(Check("procs", "No suspicious processes found", "PASS",
                         "Checked for programs in /tmp or /dev/shm, deleted/in-memory executables, fake kernel threads, "
                         "miners and reverse shells" + ("" if admin else " (only your own processes: run with sudo to "
                                                                          "check all)") + ".", "", CAT))

    pre = (open("/etc/ld.so.preload").read().strip() if os.path.exists("/etc/ld.so.preload") else "")
    if pre:
        out.append(Check("ld-preload", "/etc/ld.so.preload is in use", "FAIL",
                         f"Loads into every program: {_short(pre, 120)}. Userland rootkits (e.g. Jynx, Azazel) use this.",
                         "Unless you know why it's there, inspect the library and remove the file.", CAT))

    cron_files = ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/crontabs/*") + \
        glob.glob("/var/spool/cron/*")
    cron_bad = []
    texts = []
    for f in cron_files:
        try:
            if os.path.isfile(f):
                texts.append((f, open(f, errors="replace").read()))
        except OSError:
            pass
    texts.append(("crontab -l", _run(["crontab", "-l"], 10)))
    unit_files = glob.glob("/etc/systemd/system/*.service") + glob.glob(os.path.expanduser("~/.config/systemd/user/*.service"))
    for f in unit_files:
        try:
            texts.append((f, open(f, errors="replace").read()))
        except OSError:
            pass
    for shell_rc in (os.path.expanduser("~/.bashrc"), os.path.expanduser("~/.profile"), "/etc/profile", "/etc/rc.local"):
        try:
            texts.append((shell_rc, open(shell_rc, errors="replace").read()))
        except OSError:
            pass
    for f, text in texts:
        for line in text.splitlines():
            if line.strip().startswith("#"):
                continue
            why = _cmd_flags(line)
            if re.search(r"ExecStart=\s*(/tmp/|/dev/shm/|/var/tmp/)", line):
                why.append("service runs from a temp folder")
            if why:
                cron_bad.append(f"{f}: {why[0]} - {_short(line, 110)}")
    if cron_bad:
        out.append(Check("persist", f"{len(cron_bad)} suspicious startup / cron entr(y/ies)", "FAIL", "; ".join(cron_bad[:5]),
                         "Remove the entry, kill the process it starts, and check for other changes.", CAT))
    else:
        out.append(Check("persist", "No suspicious cron jobs, services or shell startup lines", "PASS",
                         f"Checked {len(texts)} files.", "", CAT))
    out += _hosts_file_checks("/etc/hosts")
    return out


# ================================================================ macOS
def _mac(intel: Intel | None, admin: bool) -> list[Check]:
    out: list[Check] = []
    conns = []
    for line in _run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"]).splitlines()[1:]:
        m = re.search(r"->\[?([\d.a-f:]+?)\]?:(\d+)", line)
        if m:
            conns.append({"ip": m.group(1), "port": int(m.group(2)), "process": line.split()[0]})
    out += _connection_checks(conns, intel)
    bad = []
    plists = (glob.glob(os.path.expanduser("~/Library/LaunchAgents/*.plist")) + glob.glob("/Library/LaunchAgents/*.plist")
              + glob.glob("/Library/LaunchDaemons/*.plist"))
    for f in plists:
        try:
            with open(f, "rb") as fh:
                pl = plistlib.load(fh)
        except Exception:
            continue
        args = pl.get("ProgramArguments") or [pl.get("Program") or ""]
        cmd = " ".join(str(a) for a in args)
        why = _cmd_flags(cmd) + (["runs from a temp/shared folder"] if SUSP_DIR_UNIX.match(str(args[0])) else [])
        if why:
            bad.append(f"{os.path.basename(f)}: {why[0]} - {_short(cmd, 110)}")
    if bad:
        out.append(Check("persist", f"{len(bad)} suspicious launch agent(s)/daemon(s)", "FAIL", "; ".join(bad[:5]),
                         "Unload with launchctl bootout and delete the plist if you don't recognise it.", CAT))
    else:
        out.append(Check("persist", "No suspicious launch agents or daemons", "PASS",
                         f"Checked {len(plists)} launch items.", "", CAT))
    out += _hosts_file_checks("/etc/hosts")
    return out


# ================================================================ entry point
def hunt(plat: str, admin: bool, intel: Intel | None) -> list[Check]:
    try:
        if plat == "windows":
            return _windows(intel, admin)
        if plat == "linux":
            return _linux(intel, admin)
        return _mac(intel, admin)
    except Exception as e:  # never let hunting break the rest of the audit
        return [Check("hunt-error", "Threat hunting failed", "SKIP", f"{e.__class__.__name__}: {e}", "", CAT)]
