"""On-device audit: OS support status, installed software (versions + CVEs), security settings and
listening services. Works without admin/root; some checks are skipped or limited without it."""
from __future__ import annotations

import asyncio
import datetime as dt
import getpass
import glob
import json
import os
import platform
import re
import socket
import subprocess
import time

from . import scanner
from .analysis import analyze_software
from .fingerprints import detect_distro, make_software, split_version
from .models import AuditResult, Check, DeviceInfo, ListeningPort, Software
from .products import match_installed

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server",
               3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
               9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 2375: "Docker API"}


# ---------------------------------------------------------------- helpers
def _run(cmd: list[str], timeout: float = 60) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                              creationflags=_NO_WINDOW, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _ps_json(script: str, timeout: float = 120):
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                "$ProgressPreference='SilentlyContinue'; " + script], timeout)
    out = out.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _days_since(date_str: str | None) -> int | None:
    try:
        return (dt.date.today() - dt.date.fromisoformat(date_str[:10])).days
    except (TypeError, ValueError):
        return None


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def current_platform() -> str:
    s = platform.system().lower()
    return "windows" if s == "windows" else "macos" if s == "darwin" else "linux"


def is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ================================================================ WINDOWS
def _reg(root_name: str, path: str, name: str, default=None, view64: bool = True):
    import winreg
    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[root_name]
    access = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if view64 else winreg.KEY_WOW64_32KEY)
    try:
        with winreg.OpenKey(root, path, 0, access) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


def _reg_key_exists(root_name: str, path: str) -> bool:
    import winreg
    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[root_name]
    try:
        winreg.CloseKey(winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
        return True
    except OSError:
        return False


_WIN_SCRIPT = r"""
$o = [ordered]@{}
try { $o.fw = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,@{n='In';e={"$($_.DefaultInboundAction)"}}) } catch {}
try { $o.mp = Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge } catch {}
try { $o.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState) } catch {}
try { $o.users = @(Get-LocalUser -ErrorAction Stop | Select-Object Name,Enabled,PasswordRequired,@{n='Sid';e={"$($_.SID)"}}) } catch {}
try { $o.admins = @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) } catch {}
try { $o.services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,DisplayName,PathName,StartMode,State) } catch {}
try {
  $l = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess)
  $names = @{}; foreach ($p in ($l.OwningProcess | Sort-Object -Unique)) { try { $names["$p"] = (Get-Process -Id $p -ErrorAction Stop).ProcessName } catch {} }
  $o.listen = $l; $o.pnames = $names
} catch {}
try { $o.shares = @(Get-SmbShare -ErrorAction Stop | Select-Object Name,Path) } catch {}
try { $o.bitlocker = (New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
try { $o.netacct = (net accounts 2>$null) -join "`n" } catch {}
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $n = $s.GetTotalHistoryCount()
  if ($n -gt 0) { $o.wuhist = @($s.QueryHistory(0, [Math]::Min($n, 60)) | Where-Object { $_.ResultCode -eq 2 } | Select-Object -First 15 @{n='Date';e={$_.Date.ToString('yyyy-MM-dd')}},Title) }
} catch {}
try { $o.qfe = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,@{n='Date';e={$_.InstalledOn.ToString('yyyy-MM-dd')}}) } catch {}
$o | ConvertTo-Json -Depth 4 -Compress
"""

_WIN_PENDING = r"""
try {
  $r = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  @($r.Updates | ForEach-Object { [pscustomobject]@{ Title = $_.Title; Severity = "$($_.MsrcSeverity)"; Security = [bool]($_.Categories | Where-Object { $_.Name -match 'Security' }) } }) | ConvertTo-Json -Compress -Depth 3
} catch { '{"error":"' + ($_.Exception.Message -replace '"','') + '"}' }
"""


def _windows_device(admin: bool) -> DeviceInfo:
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    build = int(_reg("HKLM", cv, "CurrentBuild", "0") or 0)
    ubr = _reg("HKLM", cv, "UBR", 0)
    product = _reg("HKLM", cv, "ProductName", "Windows") or "Windows"
    if build >= 22000:
        product = product.replace("Windows 10", "Windows 11")
    display = _reg("HKLM", cv, "DisplayVersion") or _reg("HKLM", cv, "ReleaseId") or ""
    try:
        import ctypes
        uptime = ctypes.windll.kernel32.GetTickCount64() / 86400000
    except Exception:
        uptime = None
    return DeviceInfo(hostname=socket.gethostname(), platform="windows", os_name=product, os_version=display,
                      build=f"10.0.{build}.{ubr}", arch=platform.machine(), user=getpass.getuser(),
                      is_admin=admin, uptime_days=round(uptime, 1) if uptime is not None else None)


def _windows_os_support(dev: DeviceInfo, checker) -> None:
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    edition = _reg("HKLM", cv, "EditionID", "") or ""
    server = (_reg("HKLM", cv, "InstallationType", "") or "") == "Server"
    build = dev.build.split(".")[2] if dev.build.count(".") >= 2 else ""
    if server:
        slug, ids = "windows-server", []
    else:
        major = "11" if build and int(build) >= 22000 else "10"
        kind = "e" if re.search(r"Enterprise|Education", edition, re.I) else "w"
        v = dev.os_version.lower()
        slug, ids = "windows", [f"{major}-{v}-{kind}", f"{major}-{v}"]
    c = checker.cycle(slug, ids) if ids else None
    if c is None and build:  # fall back to matching the build number
        try:
            for cyc in checker._endoflife(slug):
                if str(cyc.get("latest", "")).endswith(f".{build}") or str(cyc.get("latest", "")) == f"10.0.{build}":
                    if "-e" in str(cyc.get("cycle")) and not re.search(r"Enterprise|Education", edition, re.I):
                        continue
                    c = cyc
                    break
        except Exception:
            c = None
    _apply_cycle(dev, c)


def _apply_cycle(dev: DeviceInfo, c: dict | None) -> None:
    if not c:
        dev.os_notes.append("Could not match this OS release to a support calendar.")
        return
    from .versions import _eol_reached
    reached, date = _eol_reached(c.get("eol"))
    dev.os_status = "EOL" if reached else "SUPPORTED"
    dev.os_eol_date = date
    dev.os_latest = c.get("latest")


def _windows_software() -> tuple[list[dict], int]:
    import winreg
    items: dict[str, dict] = {}
    roots = [("HKLM", winreg.KEY_WOW64_64KEY), ("HKLM", winreg.KEY_WOW64_32KEY), ("HKCU", 0)]
    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for root_name, view in roots:
        root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[root_name]
        try:
            key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    sub = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, sub) as sk:
                        def val(n):
                            try:
                                return str(winreg.QueryValueEx(sk, n)[0])
                            except OSError:
                                return ""
                        name = val("DisplayName").strip()
                        if not name or val("SystemComponent") == "1" or val("ParentKeyName"):
                            continue
                        items.setdefault(name.lower(), {"name": name, "version": val("DisplayVersion").strip(),
                                                        "publisher": val("Publisher").strip()})
                except OSError:
                    continue
    return list(items.values()), len(items)


def _windows_checks(data: dict, dev: DeviceInfo, pending) -> list[Check]:
    C: list[Check] = []
    add = lambda *a, **k: C.append(Check(*a, **k))  # noqa: E731

    # --- OS & patching
    if dev.os_status == "EOL":
        add("os-eol", "Operating system is end-of-life", "FAIL",
            f"{dev.os_name} {dev.os_version} stopped receiving security updates on {dev.os_eol_date}.",
            "Upgrade to a supported Windows release.", "Updates")
    elif dev.os_status == "SUPPORTED":
        add("os-eol", "Operating system is supported", "PASS",
            f"{dev.os_name} {dev.os_version} gets security updates until {dev.os_eol_date}.", "", "Updates")
    dates = [h.get("Date") for h in _as_list(data.get("wuhist")) + _as_list(data.get("qfe")) if h.get("Date")]
    last = max(dates) if dates else None
    dev.last_update = last
    age = _days_since(last)
    if age is None:
        add("updates-age", "Last Windows update date", "INFO", "Could not read the update history.", "", "Updates")
    elif age > 45:
        add("updates-age", "Windows has not been updated recently", "FAIL",
            f"Last successful update was {age} days ago ({last}). Monthly security fixes are missing.",
            "Open Settings > Windows Update and install all updates.", "Updates")
    elif age > 31:
        add("updates-age", "Windows update is overdue", "WARN", f"Last successful update {age} days ago ({last}).",
            "Run Windows Update.", "Updates")
    else:
        add("updates-age", "Windows updates are recent", "PASS", f"Last successful update {age} days ago ({last}).", "", "Updates")
    if pending is not None:
        if isinstance(pending, dict) and pending.get("error"):
            add("updates-pending", "Pending updates", "SKIP", f"Windows Update search failed: {pending['error']}", "", "Updates")
        else:
            ups = _as_list(pending)
            sec = [u for u in ups if u.get("Security") or u.get("Severity") in ("Critical", "Important")]
            if sec:
                add("updates-pending", f"{len(sec)} security update(s) waiting to install", "FAIL",
                    "; ".join(u["Title"] for u in sec[:6]) + (" ..." if len(sec) > 6 else ""),
                    "Install them from Settings > Windows Update.", "Updates")
            elif ups:
                add("updates-pending", f"{len(ups)} non-security update(s) available", "WARN",
                    "; ".join(u["Title"] for u in ups[:4]), "Install them from Windows Update.", "Updates")
            else:
                add("updates-pending", "No pending Windows updates", "PASS", "", "", "Updates")
    wu_start = _reg("HKLM", r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start")
    if wu_start == 4:
        add("wu-disabled", "Windows Update service is disabled", "FAIL", "wuauserv start type is Disabled.",
            "Set the Windows Update service back to Manual.", "Updates")
    if _reg("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate") == 1:
        add("wu-policy", "Automatic updates are turned off by policy", "WARN", "NoAutoUpdate=1", "Remove the policy.", "Updates")

    # --- Protection
    fw = _as_list(data.get("fw"))
    if fw:
        off = [p["Name"] for p in fw if not p.get("Enabled")]
        if off:
            add("firewall", "Windows Firewall is off for some networks", "FAIL", f"Disabled profiles: {', '.join(off)}.",
                "Turn the firewall on in Windows Security > Firewall & network protection.", "Protection")
        else:
            add("firewall", "Windows Firewall is on", "PASS", "Domain, Private and Public profiles are enabled.", "", "Protection")
    else:
        add("firewall", "Windows Firewall", "SKIP", "Could not read firewall profiles.", "", "Protection")

    mp, avs = data.get("mp"), _as_list(data.get("av"))
    third = []
    for a in avs:
        state = int(a.get("productState") or 0)
        enabled = ((state >> 8) & 0xFF) in (0x10, 0x11)
        if enabled and "defender" not in (a.get("displayName") or "").lower():
            third.append(a.get("displayName"))
    if mp and mp.get("RealTimeProtectionEnabled"):
        age = mp.get("AntivirusSignatureAge")
        if isinstance(age, int) and age > 7:
            add("av", "Antivirus definitions are out of date", "WARN", f"Microsoft Defender signatures are {age} days old.",
                "Update Defender in Windows Security.", "Protection")
        else:
            add("av", "Real-time antivirus protection is on", "PASS",
                "Microsoft Defender real-time protection is enabled" + (", tamper protection on." if mp.get("IsTamperProtected") else "."),
                "", "Protection")
        if mp.get("IsTamperProtected") is False:
            add("tamper", "Defender tamper protection is off", "WARN", "Malware can switch Defender off.",
                "Turn on Tamper Protection in Windows Security > Virus & threat protection settings.", "Protection")
    elif third:
        add("av", "Third-party antivirus is active", "PASS", ", ".join(third), "", "Protection")
    elif mp is not None:
        add("av", "Real-time antivirus protection is OFF", "FAIL", "Defender real-time protection is disabled and no other antivirus was found.",
            "Turn on real-time protection in Windows Security.", "Protection")
    else:
        add("av", "Antivirus status", "SKIP", "Could not query antivirus status.", "", "Protection")

    lua = _reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1)
    cpba = _reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin", 5)
    if lua == 0:
        add("uac", "User Account Control (UAC) is disabled", "FAIL", "EnableLUA=0: every program runs with full admin rights.",
            "Re-enable UAC (EnableLUA=1) and reboot.", "Protection")
    elif cpba == 0:
        add("uac", "UAC elevates admins without asking", "FAIL", "ConsentPromptBehaviorAdmin=0.",
            "Set UAC to 'Notify me' in User Account Control settings.", "Protection")
    else:
        add("uac", "User Account Control is on", "PASS", "", "", "Protection")

    bl = data.get("bitlocker")
    if bl in (1, 3, 5):
        add("bitlocker", "System drive is encrypted (BitLocker)", "PASS", "C: is protected.", "", "Protection")
    elif bl == 2:
        add("bitlocker", "System drive is not encrypted", "WARN", "BitLocker is off for C:. A stolen device exposes all data.",
            "Turn on BitLocker / Device encryption in Settings > Privacy & security.", "Protection")
    else:
        add("bitlocker", "Drive encryption", "INFO", "BitLocker status could not be determined.", "", "Protection")

    sb = _reg("HKLM", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if sb == 1:
        add("secureboot", "Secure Boot is on", "PASS", "", "", "Protection")
    elif sb == 0:
        add("secureboot", "Secure Boot is off", "WARN", "Boot-level malware (bootkits) is not blocked.",
            "Enable Secure Boot in the UEFI/BIOS settings.", "Protection")

    # --- Credentials & accounts
    if _reg("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential") == 1:
        add("wdigest", "WDigest stores passwords in clear text", "FAIL", "UseLogonCredential=1 lets tools like Mimikatz read plain passwords from memory.",
            "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential to 0.", "Accounts")
    ppl = _reg("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
    if ppl == 0:
        add("lsa", "LSA protection is disabled", "WARN", "RunAsPPL=0: credential-theft tools can read LSASS memory.",
            "Enable Local Security Authority protection in Windows Security > Device security > Core isolation.", "Accounts")
    elif ppl in (1, 2):
        add("lsa", "LSA protection is on", "PASS", "", "", "Accounts")
    wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    if str(_reg("HKLM", wl, "AutoAdminLogon", "0")) == "1":
        has_pw = _reg("HKLM", wl, "DefaultPassword") is not None
        add("autologon", "Automatic logon is enabled", "FAIL" if has_pw else "WARN",
            "Windows signs in automatically" + (" and the password is stored in the registry in clear text." if has_pw else "."),
            "Turn off automatic sign-in (netplwiz) and delete the DefaultPassword registry value.", "Accounts")
    users = _as_list(data.get("users"))
    for u in users:
        if u.get("Sid", "").endswith("-501") and u.get("Enabled"):
            add("guest", "Guest account is enabled", "FAIL", "Anyone can sign in as Guest.", "Run: net user Guest /active:no", "Accounts")
    nopw = [u["Name"] for u in users if u.get("Enabled") and u.get("PasswordRequired") is False and not u.get("Sid", "").endswith("-501")]
    if nopw:
        add("nopw", "Accounts that may have no password", "WARN", f"PasswordRequired is false for: {', '.join(nopw)}.",
            "Make sure each account has a strong password (net user <name> /passwordreq:yes).", "Accounts")
    admins = _as_list(data.get("admins"))
    if admins:
        me = dev.user.lower()
        is_me = any(a.lower().endswith("\\" + me) for a in admins)
        add("admins", f"{len(admins)} administrator account(s)", "INFO",
            ", ".join(admins) + (". You are using an administrator account for daily work; a standard account limits what malware can do." if is_me else "."),
            "", "Accounts")
    acct = data.get("netacct") or ""
    m = re.search(r"Minimum password length:\s+(\d+)", acct)
    if m and int(m.group(1)) < 8:
        add("pwlen", "Weak minimum password length", "WARN", f"Local accounts may use passwords of {m.group(1)} characters.",
            "Set a minimum length of at least 12 (net accounts /minpwlen:12).", "Accounts")
    m = re.search(r"Lockout threshold:\s+(\S+)", acct)
    if m and m.group(1).lower() == "never":
        add("lockout", "No account lockout", "WARN", "Local passwords can be guessed without limit.",
            "Set a lockout threshold (net accounts /lockoutthreshold:10).", "Accounts")

    # --- Network exposure
    if _reg_key_exists("HKLM", r"SYSTEM\CurrentControlSet\Services\mrxsmb10") and \
            _reg("HKLM", r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", 4) != 4:
        add("smb1", "SMBv1 is enabled", "FAIL", "SMBv1 is the protocol abused by WannaCry/EternalBlue.",
            "Turn off 'SMB 1.0/CIFS File Sharing Support' in Windows Features.", "Network")
    elif _reg("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") == 1:
        add("smb1", "SMBv1 server is enabled", "FAIL", "SMB1=1 on the file-sharing server.", "Set SMB1 to 0 and reboot.", "Network")
    else:
        add("smb1", "SMBv1 is disabled", "PASS", "", "", "Network")
    ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
    if _reg("HKLM", ts, "fDenyTSConnections", 1) == 0:
        nla = _reg("HKLM", ts + r"\WinStations\RDP-Tcp", "UserAuthentication", 1)
        if nla == 0:
            add("rdp", "Remote Desktop is on without Network Level Authentication", "FAIL",
                "Attackers can reach the Windows login screen before authenticating (BlueKeep-style attacks).",
                "Require NLA in System > Remote Desktop > Advanced settings, or turn RDP off.", "Network")
        else:
            add("rdp", "Remote Desktop is enabled", "WARN", "RDP is a common brute-force target. NLA is on.",
                "Turn it off if you don't need it, and never expose port 3389 to the internet.", "Network")
    if _reg("HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 1) != 0:
        add("llmnr", "LLMNR name resolution is enabled", "WARN",
            "On shared networks an attacker can answer LLMNR lookups and capture password hashes (Responder).",
            "Disable via policy: Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution.", "Network")
    if _reg("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature", 1) == 0 \
            and any(int(x.get("LocalPort", 0)) == 445 for x in _as_list(data.get("listen"))):
        add("smbsign", "SMB signing is not required", "WARN", "Allows SMB relay attacks against this PC.",
            "Set 'Microsoft network server: Digitally sign communications (always)' to Enabled.", "Network")
    if _reg("HKLM", r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion") == "2.0":
        add("ps2", "PowerShell 2.0 is installed", "WARN", "Attackers use it to bypass script logging and AMSI.",
            "Remove 'Windows PowerShell 2.0' in Windows Features.", "Network")
    shares = [s for s in _as_list(data.get("shares")) if not str(s.get("Name", "")).endswith("$")]
    if shares:
        add("shares", f"{len(shares)} shared folder(s)", "WARN",
            ", ".join(f"{s['Name']} ({s.get('Path')})" for s in shares), "Remove shares you don't need and check their permissions.", "Network")

    # --- Privilege escalation classics
    for root in ("HKLM", "HKCU"):
        pass
    if _reg("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated") == 1 and \
            _reg("HKCU", r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated") == 1:
        add("aie", "AlwaysInstallElevated is on", "FAIL", "Any user can install an MSI package that runs as SYSTEM.",
            "Set AlwaysInstallElevated to 0 in both HKLM and HKCU Installer policies.", "Privilege escalation")
    unq = []
    services = _as_list(data.get("services"))
    for s in services:
        p = (s.get("PathName") or "").strip()
        if not p or p.startswith('"') or p.lower().startswith(("c:\\windows\\", "\\systemroot", "%systemroot%")):
            continue
        exe = re.split(r"\.exe\b", p, maxsplit=1, flags=re.I)[0]
        if " " in exe and s.get("StartMode") != "Disabled":
            unq.append(f"{s.get('Name')}: {p}")
    if unq:
        add("unquoted", f"{len(unq)} service(s) with unquoted paths", "WARN",
            "Exploitable only if a normal user can write to one of the parent folders (not the case with "
            "default Program Files permissions), but worth fixing: " + "; ".join(unq[:5]),
            "Wrap each service's ImagePath in quotes (HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>).", "Privilege escalation")
    else:
        add("unquoted", "No unquoted service paths", "PASS", "", "", "Privilege escalation")
    rr = [s for s in services if s.get("Name") == "RemoteRegistry" and s.get("State") == "Running"]
    if rr:
        add("remreg", "Remote Registry service is running", "WARN", "Allows remote reading of the registry.",
            "Stop it and set it to Disabled unless you need it.", "Network")
    return C


def _windows_listening(data: dict) -> list[ListeningPort]:
    names = data.get("pnames") or {}
    out: dict[int, ListeningPort] = {}
    for x in _as_list(data.get("listen")):
        port, addr, pid = int(x.get("LocalPort", 0)), str(x.get("LocalAddress", "")), x.get("OwningProcess")
        exposed = addr not in ("127.0.0.1", "::1")
        lp = out.get(port)
        if lp is None:
            out[port] = ListeningPort(port, addr, names.get(str(pid), ""), pid, exposed)
        elif exposed and not lp.exposed:
            lp.address, lp.exposed = addr, True
    return sorted(out.values(), key=lambda p: p.port)


# ================================================================ LINUX
def _os_release() -> dict:
    data = {}
    for line in (_read("/etc/os-release") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k] = v.strip().strip('"')
    return data


def _linux_device(admin: bool) -> DeviceInfo:
    rel = _os_release()
    up = None
    try:
        up = round(float((_read("/proc/uptime") or "0").split()[0]) / 86400, 1)
    except ValueError:
        pass
    return DeviceInfo(hostname=socket.gethostname(), platform="linux", os_name=rel.get("NAME", "Linux"),
                      os_version=rel.get("VERSION_ID", ""), build=platform.release(), arch=platform.machine(),
                      user=getpass.getuser(), is_admin=admin, uptime_days=up)


_LINUX_EOL_SLUG = {"ubuntu": "ubuntu", "debian": "debian", "rhel": "rhel", "fedora": "fedora", "linuxmint": "linuxmint",
                   "rocky": "rocky-linux", "almalinux": "almalinux", "centos": "centos", "opensuse-leap": "opensuse",
                   "alpine": "alpine", "amzn": "amazon-linux", "kali": "kali", "pop": "pop-os", "raspbian": "debian"}


def _linux_os_support(dev: DeviceInfo, checker) -> None:
    rel = _os_release()
    slug = _LINUX_EOL_SLUG.get(rel.get("ID", "").lower())
    if not slug:
        dev.os_notes.append(f"No support calendar for {rel.get('ID')}.")
        return
    v = dev.os_version
    ids = [v, v.split(".")[0], ".".join(v.split(".")[:2])]
    _apply_cycle(dev, checker.cycle(slug, ids))


def _strip_pkg_version(v: str) -> str:
    v = re.sub(r"^\d+:", "", v)          # epoch
    return v


def _linux_packages() -> tuple[list[dict], int]:
    out = _run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Status}\n"], 60)
    items = []
    if out:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and "installed" in parts[2] and "not-installed" not in parts[2]:
                items.append({"name": parts[0], "version": _strip_pkg_version(parts[1]), "publisher": "dpkg"})
    else:
        out = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], 60)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                items.append({"name": parts[0], "version": parts[1], "publisher": "rpm"})
    return items, len(items)


def _sshd_settings() -> dict[str, str]:
    """First value wins, like sshd; follows Include lines."""
    seen: dict[str, str] = {}

    def parse(path: str, depth: int = 0):
        text = _read(path)
        if text is None or depth > 3:
            return
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("match "):
                break  # settings after Match apply conditionally; stop like a simple parser
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            k, v = parts[0].lower(), parts[1].strip()
            if k == "include":
                for pat in v.split():
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    for f in sorted(glob.glob(pat)):
                        parse(f, depth + 1)
            else:
                seen.setdefault(k, v.lower())
    parse("/etc/ssh/sshd_config")
    return seen


_GTFO_SUID = {"find", "vim", "vi", "nano", "python", "python3", "perl", "bash", "sh", "dash", "zsh", "less", "more",
              "nmap", "awk", "gawk", "cp", "mv", "env", "tar", "zip", "gdb", "node", "ruby", "php", "lua", "tee",
              "dd", "docker", "busybox", "socat", "wget", "curl", "rsync", "git", "openssl", "base64", "xxd"}


def _linux_checks(dev: DeviceInfo, admin: bool, check_updates: bool) -> list[Check]:
    C: list[Check] = []
    add = lambda *a, **k: C.append(Check(*a, **k))  # noqa: E731
    if dev.os_status == "EOL":
        add("os-eol", "Linux release is end-of-life", "FAIL", f"{dev.os_name} {dev.os_version} stopped getting security updates on {dev.os_eol_date}.",
            "Upgrade to a supported release.", "Updates")
    elif dev.os_status == "SUPPORTED":
        add("os-eol", "Linux release is supported", "PASS", f"{dev.os_name} {dev.os_version} is supported until {dev.os_eol_date}.", "", "Updates")

    if check_updates:
        if os.path.exists("/usr/bin/apt"):
            out = _run(["apt", "list", "--upgradable"], 120)
            ups = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
            sec = [l for l in ups if "-security" in l]
            if sec:
                add("updates-pending", f"{len(sec)} security update(s) available", "FAIL",
                    ", ".join(l.split("/")[0] for l in sec[:12]) + (" ..." if len(sec) > 12 else ""),
                    "Run: sudo apt update && sudo apt upgrade", "Updates")
            elif ups:
                add("updates-pending", f"{len(ups)} package update(s) available", "WARN",
                    ", ".join(l.split("/")[0] for l in ups[:10]), "Run: sudo apt update && sudo apt upgrade", "Updates")
            else:
                add("updates-pending", "No pending package updates", "PASS",
                    "Based on the last 'apt update'; run it to refresh the package lists.", "", "Updates")
        elif os.path.exists("/usr/bin/dnf"):
            res = subprocess.run(["dnf", "-q", "check-update", "--security"], capture_output=True, text=True)
            if res.returncode == 100:
                n = len([l for l in res.stdout.splitlines() if l.strip() and not l.startswith(" ")])
                add("updates-pending", f"{n} security update(s) available", "FAIL", "", "Run: sudo dnf upgrade --security", "Updates")
            elif res.returncode == 0:
                add("updates-pending", "No pending security updates", "PASS", "", "", "Updates")
    if os.path.exists("/var/run/reboot-required"):
        add("reboot", "A reboot is needed to finish updates", "WARN", "/var/run/reboot-required exists: patched kernel/libraries are not active yet.",
            "Reboot the machine.", "Updates")
    auto = _read("/etc/apt/apt.conf.d/20auto-upgrades")
    if auto is not None:
        if re.search(r'Unattended-Upgrade\s+"1"', auto):
            add("autoupd", "Automatic security updates are on", "PASS", "", "", "Updates")
        else:
            add("autoupd", "Automatic security updates are off", "WARN", "unattended-upgrades is not enabled.",
                "Run: sudo dpkg-reconfigure -plow unattended-upgrades", "Updates")

    # firewall
    ufw = _read("/etc/ufw/ufw.conf")
    fwd = _run(["systemctl", "is-active", "firewalld"], 10).strip() == "active"
    if fwd:
        add("firewall", "Firewall (firewalld) is active", "PASS", "", "", "Protection")
    elif ufw is not None and re.search(r"^ENABLED=yes", ufw, re.M):
        add("firewall", "Firewall (ufw) is enabled", "PASS", "", "", "Protection")
    elif admin and _run(["nft", "list", "ruleset"], 10).strip():
        add("firewall", "nftables rules are loaded", "INFO", "Check that they restrict inbound traffic.", "", "Protection")
    else:
        add("firewall", "No host firewall detected", "WARN", "Neither ufw nor firewalld is active" + ("" if admin else " (run as root to inspect nftables/iptables)") + ".",
            "Enable one: sudo ufw enable", "Protection")
    aslr = (_read("/proc/sys/kernel/randomize_va_space") or "").strip()
    if aslr and aslr != "2":
        add("aslr", "ASLR is weakened", "WARN", f"kernel.randomize_va_space={aslr} (should be 2).", "sysctl -w kernel.randomize_va_space=2", "Protection")

    # SSH
    if os.path.exists("/etc/ssh/sshd_config"):
        s = _sshd_settings()
        root = s.get("permitrootlogin", "prohibit-password")
        if root == "yes":
            add("ssh-root", "SSH allows root login with a password", "FAIL", "PermitRootLogin yes", "Set PermitRootLogin no (or prohibit-password).", "Network")
        else:
            add("ssh-root", "SSH root password login is blocked", "PASS", f"PermitRootLogin {root}", "", "Network")
        if s.get("passwordauthentication", "yes") == "yes":
            add("ssh-pw", "SSH accepts passwords", "WARN", "Password logins can be brute-forced.",
                "Use SSH keys and set PasswordAuthentication no.", "Network")
        if s.get("permitemptypasswords") == "yes":
            add("ssh-empty", "SSH permits empty passwords", "FAIL", "", "Set PermitEmptyPasswords no.", "Network")

    # accounts
    passwd = _read("/etc/passwd") or ""
    uid0 = [l.split(":")[0] for l in passwd.splitlines() if l.count(":") >= 3 and l.split(":")[2] == "0" and not l.startswith("root:")]
    if uid0:
        add("uid0", "Extra accounts with root privileges (UID 0)", "FAIL", ", ".join(uid0), "Remove or change their UID.", "Accounts")
    try:
        if os.stat("/etc/passwd").st_mode & 0o002:
            add("passwd-perm", "/etc/passwd is world-writable", "FAIL", "Any user can add a root account.", "chmod 644 /etc/passwd", "Privilege escalation")
        if not admin and os.access("/etc/shadow", os.R_OK):
            add("shadow-perm", "/etc/shadow is readable by normal users", "FAIL", "Password hashes can be stolen and cracked.", "chmod 640 /etc/shadow", "Privilege escalation")
    except OSError:
        pass
    shadow = _read("/etc/shadow") if admin else None
    if shadow:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
        if empty:
            add("emptypw", "Accounts with an empty password", "FAIL", ", ".join(empty), "Set a password or lock them (passwd -l).", "Accounts")
    groups = _run(["id", "-nG"], 10).split()
    if "docker" in groups:
        add("docker-group", "Your user is in the docker group", "WARN", "docker group membership is equivalent to root.",
            "Remove users who don't need it, or use rootless Docker.", "Privilege escalation")
    sudo_l = _run(["sudo", "-n", "-l"], 10)
    if "NOPASSWD" in sudo_l:
        lines = [l.strip() for l in sudo_l.splitlines() if "NOPASSWD" in l]
        add("sudo-nopw", "sudo without a password", "WARN", "; ".join(lines[:4]),
            "Remove NOPASSWD rules you don't need (visudo).", "Privilege escalation")

    # SUID binaries and writable config
    suid = _run(["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
                 "-maxdepth", "1", "-perm", "-4000", "-type", "f"], 30).split()
    bad = sorted({p for p in suid if re.sub(r"[\d.]+$", "", os.path.basename(p)) in _GTFO_SUID})
    if bad:
        add("suid", "Dangerous SUID programs", "FAIL", "These can be used to become root: " + ", ".join(bad),
            "Remove the SUID bit: sudo chmod u-s <file>", "Privilege escalation")
    else:
        add("suid", "No dangerous SUID programs", "PASS", f"{len(suid)} SUID programs checked.", "", "Privilege escalation")
    ww = _run(["find", "/etc", "-xdev", "-type", "f", "-perm", "-0002"], 30).split()
    if ww:
        add("etc-ww", "World-writable files in /etc", "FAIL", ", ".join(ww[:8]), "chmod o-w <file>", "Privilege escalation")
    return C


def _linux_listening() -> list[ListeningPort]:
    out = _run(["ss", "-ltnpH"], 15)
    res: dict[int, ListeningPort] = {}
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        addr, _, port = local.rpartition(":")
        try:
            port_i = int(port)
        except ValueError:
            continue
        addr = addr.strip("[]").split("%")[0]
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        exposed = not (addr.startswith("127.") or addr == "::1")
        lp = res.get(port_i)
        if lp is None:
            res[port_i] = ListeningPort(port_i, addr, m.group(1) if m else "", int(m.group(2)) if m else None, exposed)
        elif exposed:
            lp.exposed, lp.address = True, addr
    return sorted(res.values(), key=lambda p: p.port)


# ================================================================ macOS (basic)
def _mac_device(admin: bool) -> DeviceInfo:
    ver = _run(["sw_vers", "-productVersion"], 10).strip()
    return DeviceInfo(hostname=socket.gethostname(), platform="macos", os_name="macOS", os_version=ver,
                      build=_run(["sw_vers", "-buildVersion"], 10).strip(), arch=platform.machine(),
                      user=getpass.getuser(), is_admin=admin)


def _mac_software() -> tuple[list[dict], int]:
    import plistlib
    items = []
    for app in glob.glob("/Applications/*.app") + glob.glob(os.path.expanduser("~/Applications/*.app")):
        try:
            with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
                pl = plistlib.load(f)
            items.append({"name": pl.get("CFBundleName") or os.path.basename(app)[:-4],
                          "version": str(pl.get("CFBundleShortVersionString", "")), "publisher": pl.get("CFBundleIdentifier", "")})
        except Exception:
            continue
    return items, len(items)


def _mac_checks(dev: DeviceInfo, check_updates: bool) -> list[Check]:
    C: list[Check] = []
    add = lambda *a, **k: C.append(Check(*a, **k))  # noqa: E731
    if dev.os_status == "EOL":
        add("os-eol", "macOS version is no longer supported", "FAIL", f"macOS {dev.os_version} no longer gets security updates.", "Upgrade macOS.", "Updates")
    elif dev.os_status == "SUPPORTED":
        add("os-eol", "macOS version is supported", "PASS", "", "", "Updates")
    if dev.os_latest and dev.os_version and dev.os_version != dev.os_latest:
        add("os-patch", "macOS patch available", "WARN", f"Installed {dev.os_version}, latest in this version is {dev.os_latest}.",
            "Install it from System Settings > General > Software Update.", "Updates")
    fw = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], 10)
    add("firewall", "Application firewall", "PASS" if "enabled" in fw.lower() else "WARN", fw.strip() or "unknown",
        "" if "enabled" in fw.lower() else "Turn it on in System Settings > Network > Firewall.", "Protection")
    fv = _run(["fdesetup", "status"], 10)
    add("filevault", "FileVault disk encryption", "PASS" if "On" in fv else "WARN", fv.strip() or "unknown",
        "" if "On" in fv else "Turn on FileVault in System Settings > Privacy & Security.", "Protection")
    sip = _run(["csrutil", "status"], 10)
    add("sip", "System Integrity Protection", "PASS" if "enabled" in sip else "FAIL", sip.strip() or "unknown",
        "" if "enabled" in sip else "Re-enable SIP from Recovery mode (csrutil enable).", "Protection")
    gk = _run(["spctl", "--status"], 10)
    add("gatekeeper", "Gatekeeper", "PASS" if "enabled" in gk else "FAIL", gk.strip() or "unknown",
        "" if "enabled" in gk else "Run: sudo spctl --master-enable", "Protection")
    auto = _run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"], 10).strip()
    if auto == "0":
        add("autoupd", "Automatic update checks are off", "WARN", "", "Enable them in Software Update settings.", "Updates")
    if check_updates:
        out = _run(["softwareupdate", "-l"], 180)
        items = [l.strip() for l in out.splitlines() if l.strip().startswith("* Label:")]
        if items:
            add("updates-pending", f"{len(items)} macOS update(s) available", "FAIL", "; ".join(i[9:] for i in items[:6]),
                "Install them from Software Update.", "Updates")
        elif "No new software available" in out:
            add("updates-pending", "No pending macOS updates", "PASS", "", "", "Updates")
    return C


def _mac_listening() -> list[ListeningPort]:
    out = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], 20)
    res: dict[int, ListeningPort] = {}
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 9:
            continue
        addr, _, port = cols[8].rpartition(":")
        try:
            p = int(port)
        except ValueError:
            continue
        exposed = addr not in ("127.0.0.1", "[::1]", "localhost")
        if p not in res or exposed:
            res[p] = ListeningPort(p, addr, cols[0], int(cols[1]) if cols[1].isdigit() else None, exposed)
    return sorted(res.values(), key=lambda x: x.port)


# ================================================================ common
def _listening_checks(listening: list[ListeningPort]) -> list[Check]:
    C = []
    risky = [lp for lp in listening if lp.exposed and lp.port in RISKY_PORTS]
    if risky:
        C.append(Check("risky-ports", f"{len(risky)} sensitive service(s) reachable from the network", "WARN",
                       ", ".join(f"{RISKY_PORTS[lp.port]} on {lp.port}" + (f" ({lp.process})" if lp.process else "") for lp in risky),
                       "Bind them to 127.0.0.1, block them in the firewall, or turn them off if unused.", "Network"))
    exposed = [lp for lp in listening if lp.exposed]
    C.append(Check("listening", f"{len(exposed)} port(s) open to the network", "INFO",
                   ", ".join(f"{lp.port}" + (f" {lp.process}" if lp.process else "") for lp in exposed[:40]), "", "Network"))
    return C


def _fingerprint_listening(listening: list[ListeningPort], timeout: float = 1.5) -> None:
    targets = [lp for lp in listening if lp.port < 49152 and lp.process.lower() not in
               ("svchost", "lsass", "wininit", "services", "spoolsv", "system")][:80]
    if not targets:
        return

    async def run():
        scanner.quiet_resets()
        sem = asyncio.Semaphore(32)

        async def one(lp):
            async with sem:
                host = "127.0.0.1" if lp.address in ("0.0.0.0", "::", "*", "127.0.0.1", "") or ":" not in lp.address and not lp.address[0].isdigit() else lp.address
                if host.startswith("::") or host == "::1":
                    host = "::1"
                lp.service = await scanner.fingerprint(host, lp.port, timeout, None)
        await asyncio.gather(*(one(lp) for lp in targets))
    asyncio.run(run())


def audit(checker, cves, check_updates: bool = True, scan_services: bool = True, on_progress=None,
          should_stop=None, hunt_threats: bool = True, offline: bool = False) -> AuditResult:
    """Run the full device audit. on_progress(stage, done, total, detail)."""
    started = time.monotonic()
    prog = on_progress or (lambda *a: None)
    plat = current_platform()
    admin = is_admin()

    prog("system", 0, 1, "Reading system information")
    if plat == "windows":
        dev = _windows_device(admin)
        _windows_os_support(dev, checker)
    elif plat == "linux":
        dev = _linux_device(admin)
        _linux_os_support(dev, checker)
    else:
        dev = _mac_device(admin)
        major = dev.os_version.split(".")[0]
        c = checker.cycle("macos", [major, ".".join(dev.os_version.split(".")[:2])])
        _apply_cycle(dev, c)

    prog("software", 0, 1, "Listing installed software")
    if plat == "windows":
        inv, count = _windows_software()
    elif plat == "linux":
        inv, count = _linux_packages()
    else:
        inv, count = _mac_software()
    software = match_installed(inv, plat)
    if plat == "linux":
        kern = platform.release()
        kv = re.match(r"(\d+\.\d+(?:\.\d+)?)", kern)
        if kv:
            k = make_software("linux-kernel", "Linux kernel", kv.group(1), raw=kern)
            k.distro = dev.os_name  # distro kernels are maintained by the distro, not upstream
            software.append(k)

    prog("checks", 0, 1, "Checking security settings")
    listening: list[ListeningPort]
    if plat == "windows":
        data = _ps_json(_WIN_SCRIPT, 180) or {}
        pending = None
        if check_updates:
            prog("updates", 0, 1, "Asking Windows Update for missing patches (can take a minute)")
            pending = _ps_json(_WIN_PENDING, 240)
            if pending is None:
                pending = []
        checks = _windows_checks(data, dev, pending)
        listening = _windows_listening(data)
    elif plat == "linux":
        checks = _linux_checks(dev, admin, check_updates)
        listening = _linux_listening()
    else:
        checks = _mac_checks(dev, check_updates)
        listening = _mac_listening()
    checks += _listening_checks(listening)
    if hunt_threats:
        prog("hunt", 0, 1, "Hunting for malware, C2 connections and persistence")
        from . import hunt, intel
        checks += hunt.hunt(plat, admin, intel.Intel(offline=offline))
    if not admin:
        checks.append(Check("admin", "Audit ran without administrator rights", "INFO",
                            "Some checks were limited. " + ("Right-click VulnScan and choose 'Run as administrator' for a complete audit."
                                                            if plat == "windows" else "Run with sudo for a complete audit."), "", "General"))

    if scan_services and listening:
        prog("services", 0, len(listening), "Identifying listening services")
        _fingerprint_listening(listening)
        for lp in listening:
            if lp.service:
                for sw in lp.service.software:
                    if sw.product and not any(s.product and s.product == sw.product and s.version == sw.version for s in software):
                        sw.raw = f"listening on port {lp.port}" + (f" ({lp.process})" if lp.process else "")
                        software.append(sw)

    analyze_software(software, checker, cves, quiet=True, on_progress=on_progress, should_stop=should_stop)
    if plat == "linux" and dev.os_status == "SUPPORTED":
        for sw in software:
            if sw.distro and sw.status in ("OUTDATED", "EOL"):
                sw.status = "SUPPORTED"
                sw.notes.insert(0, f"Maintained by {dev.os_name} {dev.os_version}, which backports security fixes; "
                                   f"upstream latest is {sw.latest}. Use the pending-updates check, not this version, to judge patching.")
    sev_rank = {"EOL": 0, "OUTDATED": 1}
    software.sort(key=lambda s: (sev_rank.get(s.status, 2), -s.kev_count(), -s.max_score(), s.name.lower()))
    order = {"FAIL": 0, "WARN": 1, "PASS": 3, "INFO": 2, "SKIP": 4}
    checks.sort(key=lambda c: order.get(c.status, 5))
    return AuditResult(device=dev, software=software, inventory_count=count, checks=checks, listening=listening,
                       duration=round(time.monotonic() - started, 1))
