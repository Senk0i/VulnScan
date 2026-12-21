"""`vulnscan --doctor`: check that every online data source still works and still parses.

Each check makes one small live request (bypassing the cache) and verifies the answer has the shape
the parsers expect, so an API change is caught here - and by the weekly GitHub Actions health check -
before it silently degrades scan results. Exit code 0 = all good, 1 = something needs attention.
"""
from __future__ import annotations

import json
import time
import urllib.request

from . import __version__
from .cache import USER_AGENT

T = 45


def _get(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=T) as r:
        return r.read()


def _nvd() -> str:
    from .cve import NVD_URL, _score
    d = json.loads(_get(f"{NVD_URL}?cveId=CVE-2021-44228"))
    c = d["vulnerabilities"][0]["cve"]
    score, sev, ver = _score(c["metrics"])
    assert score and sev == "CRITICAL", f"unexpected score {score} {sev}"
    return f"CVE-2021-44228 -> {score} {sev} (CVSS {ver})"


def _nvd_cpe() -> str:
    from .cve import NVD_URL
    time.sleep(6.5)        # stay under NVD's anonymous rate limit
    d = json.loads(_get(f"{NVD_URL}?cpeName=cpe:2.3:a:openbsd:openssh:7.4:-:*:*:*:*:*:*&resultsPerPage=5"))
    assert d["totalResults"] > 10, "CPE search returned too few results"
    return f"OpenSSH 7.4 -> {d['totalResults']} CVEs"


def _kev() -> str:
    from .cve import KEV_MIRROR, KEV_URL, _valid_kev
    try:
        d, src = json.loads(_get(KEV_URL)), "cisa.gov"
    except Exception:  # noqa: BLE001
        d, src = json.loads(_get(KEV_MIRROR)), "GitHub mirror (cisa.gov failed)"
    assert _valid_kev(d), "catalog shape changed"
    assert any(v["cveID"] == "CVE-2021-44228" for v in d["vulnerabilities"])
    return f"{d['count']} known-exploited CVEs, catalog {d.get('catalogVersion')} via {src}"


def _epss() -> str:
    from .cve import EPSS_URL
    d = json.loads(_get(f"{EPSS_URL}?cve=CVE-2021-44228"))
    p = float(d["data"][0]["epss"])
    assert 0.5 < p <= 1, f"implausible EPSS {p}"
    return f"CVE-2021-44228 -> {p:.1%} chance of exploitation"


def _eol() -> str:
    from .versions import _valid_v0, _valid_v1, v1_to_v0
    try:
        d = json.loads(_get("https://endoflife.date/api/nginx.json"))
        assert _valid_v0(d)
        via = "v0 API"
    except Exception:  # noqa: BLE001
        d = json.loads(_get("https://endoflife.date/api/v1/products/nginx"))
        assert _valid_v1(d)
        d, via = v1_to_v0(d), "v1 API (v0 failed - still works via fallback)"
    assert d[0].get("latest"), "no latest version"
    return f"nginx latest {d[0]['latest']} via {via}"


def _github() -> str:
    d = json.loads(_get("https://api.github.com/repos/openssh/openssh-portable/tags?per_page=5"))
    assert isinstance(d, list) and d and "name" in d[0]
    return f"openssh tags OK ({d[0]['name']})"


def _chrome() -> str:
    d = json.loads(_get("https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions"))
    return f"Chrome stable {d['versions'][0]['version']}"


def _oui() -> str:
    text = _get("https://www.wireshark.org/download/automated/data/manuf").decode("utf-8", "replace")
    n = sum(1 for line in text.splitlines() if len(line) > 8 and line[2] == ":" and line[5] == ":")
    assert n > 10000, f"only {n} vendor lines"
    return f"{n:,} MAC vendor prefixes"


def _feeds() -> str:
    from .intel import FEEDS, _looks_like_feed, _looks_like_json_list
    ok, bad = [], []
    for name, url, kind, *_ in FEEDS:
        try:
            text = _get(url).decode("utf-8", "replace")
            good = _looks_like_json_list(text) if kind == "feodo" else _looks_like_feed(text)
            (ok if good else bad).append(name)
        except Exception as e:  # noqa: BLE001
            bad.append(f"{name} ({e})")
    if bad:
        raise AssertionError(f"{len(ok)}/{len(FEEDS)} OK; failing: {', '.join(bad)}")
    return f"all {len(ok)} threat feeds OK"


CHECKS = [
    ("NVD CVE API", _nvd, True), ("NVD CPE search", _nvd_cpe, True), ("CISA KEV", _kev, True),
    ("FIRST EPSS", _epss, False), ("endoflife.date", _eol, True), ("GitHub releases", _github, False),
    ("Chrome versions", _chrome, False), ("Wireshark OUI", _oui, False), ("Threat-intel feeds", _feeds, False),
]


def run(quiet: bool = False) -> int:
    """Returns 0 if every critical source works, 1 otherwise (non-critical failures only warn)."""
    from .report import c
    print(c(f"vulnscan {__version__} doctor - testing live data sources\n", "bold"))
    failed_critical = 0
    for name, fn, critical in CHECKS:
        t = time.monotonic()
        try:
            detail = fn()
            print(c("  OK   ", "green") + f"{name:<20}" + c(f"{detail}  ({time.monotonic() - t:.1f}s)", "grey"))
        except Exception as e:  # noqa: BLE001
            tag = c("  FAIL ", "red") if critical else c("  WARN ", "yellow")
            failed_critical += critical
            print(tag + f"{name:<20}" + f"{type(e).__name__}: {str(e)[:160]}")
    print()
    if failed_critical:
        print(c(f"{failed_critical} critical source(s) failing. Scans still run using saved data where available.", "red"))
        return 1
    print(c("All critical data sources are working.", "green"))
    return 0
