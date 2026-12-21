"""CVE mapping via the NVD 2.0 API, enriched with CISA's Known Exploited Vulnerabilities list."""
from __future__ import annotations

import re
import sys
import threading
import time
import urllib.parse

from .cache import FetchError, fetch_json
from .models import CVE, Software
from .products import PRODUCTS

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _cpe_escape(value: str) -> str:
    return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", value)


def build_cpe(vendor_product: str, version: str, update_re: str | None = None) -> str:
    ver, upd = version, "*"
    if update_re:
        m = re.match(update_re, version)
        if m:
            ver, upd = m.group(1), m.group(2)
    # cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
    upd = upd if upd == "*" else _cpe_escape(upd)
    return f"cpe:2.3:a:{vendor_product}:{_cpe_escape(ver)}:{upd}:*:*:*:*:*:*"


def _affects(cve: dict, vendor_product: str) -> bool:
    """True if vendor:product is listed as a *vulnerable* component (not just the platform it runs on)."""
    confs = cve.get("configurations")
    if not confs:
        return True  # not analysed yet: keep rather than hide
    needle = f":{vendor_product}:"
    for conf in confs:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable") and needle in m.get("criteria", ""):
                    return True
    return False


def _score(metrics: dict) -> tuple[float | None, str, str | None]:
    for key, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                       ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []
        if arr:
            m = next((x for x in arr if x.get("type") == "Primary"), arr[0])
            data = m.get("cvssData", {})
            sev = (data.get("baseSeverity") or m.get("baseSeverity") or "NONE").upper()
            return data.get("baseScore"), sev, label
    return None, "NONE", None


class CveLookup:
    # Shared by every instance/thread so parallel scans together respect NVD's limit.
    _rate_lock = threading.Lock()
    _last = 0.0

    def __init__(self, api_key: str | None = None, offline: bool = False, quiet: bool = False,
                 on_wait=None):
        self.api_key = api_key
        self.offline = offline
        self.quiet = quiet
        self.on_wait = on_wait  # on_wait(seconds) is called before sleeping for the rate limit
        # NVD public rate limit: 5 requests / 30 s without a key, 50 / 30 s with one
        self.delay = 0.7 if api_key else 6.5
        self._kev: dict[str, bool] | None = None

    def _throttle(self):
        with CveLookup._rate_lock:
            wait = CveLookup._last + self.delay - time.monotonic()
            if wait > 0:
                if self.on_wait:
                    self.on_wait(wait)
                elif not self.quiet:
                    sys.stderr.write(f"\r[nvd] rate limit, waiting {wait:.0f}s (set NVD_API_KEY to go faster)".ljust(70))
                    sys.stderr.flush()
                time.sleep(wait)
            CveLookup._last = time.monotonic()

    def kev(self) -> dict[str, bool]:
        """cveID -> used-in-ransomware flag."""
        if self._kev is None:
            try:
                data = fetch_json(KEV_URL, ttl=86400, offline=self.offline, timeout=60)
                self._kev = {v["cveID"]: v.get("knownRansomwareCampaignUse", "").lower() == "known"
                             for v in data.get("vulnerabilities", [])}
            except FetchError:
                self._kev = {}
        return self._kev

    def _query(self, cpe_name: str) -> list[dict]:
        headers = {"apiKey": self.api_key} if self.api_key else None
        items, start = [], 0
        while True:
            qs = urllib.parse.urlencode({"cpeName": cpe_name, "resultsPerPage": 2000, "startIndex": start})
            url = f"{NVD_URL}?{qs}"
            for attempt in range(4):
                try:
                    data = fetch_json(url, ttl=86400, headers=headers, timeout=60, offline=self.offline,
                                      before_network=self._throttle)
                    break
                except FetchError as e:
                    if e.code in (403, 429, 503) and attempt < 3:
                        time.sleep(10 * (attempt + 1))
                        continue
                    raise
            items += data.get("vulnerabilities", [])
            start += data.get("resultsPerPage", 0) or 2000
            if start >= data.get("totalResults", 0):
                return items

    def lookup(self, sw: Software) -> None:
        if not sw.version or not sw.cpes:
            return
        product = PRODUCTS.get(sw.product) if sw.product else None
        update_re = product.cpe_update_re if product else None
        kev = self.kev()
        found: dict[str, CVE] = {}
        errors = []
        for vp in sw.cpes:
            try:
                vulns = self._query(build_cpe(vp, sw.version, update_re))
            except FetchError as e:
                errors.append(str(e))
                continue
            for item in vulns:
                c = item.get("cve", {})
                cid = c.get("id")
                if not cid or cid in found or c.get("vulnStatus") == "Rejected":
                    continue
                if not _affects(c, vp):  # product only appears as a platform ("running on"), not as vulnerable
                    continue
                score, sev, cvss_ver = _score(c.get("metrics", {}))
                desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                found[cid] = CVE(cid, score, sev, cvss_ver, (c.get("published") or "")[:10] or None,
                                 desc, kev=cid in kev, kev_ransomware=kev.get(cid, False))
        sw.cve_checked = True
        if errors and not found:
            sw.cve_error = "; ".join(errors)
        sw.cves = sorted(found.values(), key=lambda x: (x.kev, x.score or 0, x.id), reverse=True)
        if not self.quiet:
            sys.stderr.write("\r" + " " * 70 + "\r")
