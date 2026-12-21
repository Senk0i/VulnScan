"""Decide whether a detected version is current, outdated or end-of-life."""
from __future__ import annotations

import datetime as dt
import os
import re

from .cache import FetchError, fetch_json
from .models import Software
from .products import PRODUCTS

LATEST, SUPPORTED, OUTDATED, EOL, UNKNOWN = "LATEST", "SUPPORTED", "OUTDATED", "EOL", "UNKNOWN"


def vkey(version: str) -> tuple:
    """Sortable key: '1.0.2k' < '1.0.2l' < '1.1.0'; '8.2p1' < '8.9p1' < '9.0p1'."""
    key = []
    for tok in re.findall(r"\d+|[a-z]+", version.lower()):
        key.append((1, int(tok), "") if tok.isdigit() else (0, 0, tok))
    return tuple(key)


def _valid_v0(d) -> bool:
    return isinstance(d, list) and bool(d) and all(isinstance(c, dict) and "cycle" in c for c in d)


def _valid_v1(d) -> bool:
    return isinstance(d, dict) and isinstance((d.get("result") or {}).get("releases"), list)


def v1_to_v0(d: dict) -> list[dict]:
    """endoflife.date API v1 ({"result": {"releases": [...]}}) -> the v0 list format used here."""
    out = []
    for r in d["result"]["releases"]:
        latest = r.get("latest") or {}
        eol = r.get("eolFrom") or bool(r.get("isEol"))
        out.append({"cycle": r.get("name"), "eol": eol, "latest": latest.get("name"),
                    "lts": bool(r.get("isLts")), "releaseDate": r.get("releaseDate")})
    return out


def _eol_reached(value) -> tuple[bool, str | None]:
    if value is True:
        return True, None
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value) <= dt.date.today(), value
        except ValueError:
            return False, None
    return False, None


def _cycle_matches(version: str, cycle: str) -> bool:
    if version == cycle:
        return True
    if not version.startswith(cycle):
        return False
    nxt = version[len(cycle)]
    return not nxt.isdigit()  # "2.4" matches "2.4.29", "1" must not match "10.3"


class VersionChecker:
    def __init__(self, offline: bool = False):
        self.offline = offline
        self._memo: dict[str, object] = {}

    def _endoflife(self, slug: str):
        """Release cycles in the classic v0 format. Falls back to the v1 API if v0 breaks or disappears."""
        key = f"eol:{slug}"
        if key not in self._memo:
            try:
                self._memo[key] = fetch_json(f"https://endoflife.date/api/{slug}.json", ttl=86400,
                                             offline=self.offline, validate=_valid_v0)
            except FetchError as e:
                try:
                    v1 = fetch_json(f"https://endoflife.date/api/v1/products/{slug}", ttl=86400,
                                    offline=self.offline, validate=_valid_v1)
                except FetchError:
                    raise e from None
                self._memo[key] = v1_to_v0(v1)
        return self._memo[key]

    def _github_latest(self, repo: str, tag_re: str, fmt: str) -> str | None:
        url = f"https://api.github.com/repos/{repo}/tags?per_page=100"
        if url not in self._memo:
            headers = {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else None
            self._memo[url] = fetch_json(url, ttl=86400, headers=headers, offline=self.offline,
                                         validate=lambda d: isinstance(d, list) and all(isinstance(t, dict) for t in d))
        versions = []
        for tag in self._memo[url]:
            m = re.match(tag_re, tag.get("name", ""))
            if m:
                versions.append(fmt.format(*(g or "" for g in m.groups())))
        return max(versions, key=vkey) if versions else None

    def cycle(self, slug: str, cycle_ids: list[str]) -> dict | None:
        """Return the first matching endoflife.date release cycle (or None)."""
        try:
            cycles = self._endoflife(slug)
        except FetchError:
            return None
        by_id = {str(c.get("cycle")).lower(): c for c in cycles}
        for cid in cycle_ids:
            if cid.lower() in by_id:
                return by_id[cid.lower()]
        return None

    def os_support(self, guess) -> None:
        """Fill status / eol_date / latest on an OsGuess (or DeviceInfo-like object via os_cycle())."""
        c = self.cycle(guess.eol_slug, [guess.version])
        if not c:
            return
        reached, date = _eol_reached(c.get("eol"))
        guess.status, guess.eol_date, guess.latest = ("EOL" if reached else "SUPPORTED"), date, c.get("latest")

    def _feed_latest(self, feed: str) -> str | None:
        if feed == "chrome":
            url = "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions"
            data = self._memo.get(url) or fetch_json(url, ttl=21600, offline=self.offline,
                                                     validate=lambda d: isinstance(d, dict) and bool(d.get("versions")))
            self._memo[url] = data
            vs = [v["version"] for v in data.get("versions", []) if isinstance(v, dict) and v.get("version")]
            return max(vs, key=vkey) if vs else None
        if feed == "edge":
            url = "https://edgeupdates.microsoft.com/api/products"
            data = self._memo.get(url) or fetch_json(url, ttl=21600, offline=self.offline,
                                                     validate=lambda d: isinstance(d, list) and bool(d))
            self._memo[url] = data
            for prod in data:
                if prod.get("Product") == "Stable":
                    vs = [r["ProductVersion"] for r in prod.get("Releases", []) if r.get("Platform") == "Windows"]
                    return max(vs, key=vkey) if vs else None
            return None
        if feed.startswith("ghrelease:"):
            repo = feed.split(":", 1)[1]
            url = f"https://api.github.com/repos/{repo}/releases/latest"
            headers = {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else None
            data = self._memo.get(url) or fetch_json(url, ttl=86400, headers=headers, offline=self.offline,
                                                     validate=lambda d: isinstance(d, dict) and "tag_name" in d)
            self._memo[url] = data
            m = re.search(r"\d+(?:\.\d+)+", data.get("tag_name", "").replace("_", "."))
            return m.group(0) if m else None
        return None

    def check(self, sw: Software) -> None:
        product = PRODUCTS.get(sw.product) if sw.product else None
        if not sw.version:
            sw.status = UNKNOWN
            sw.notes.append("Version not disclosed by the service - cannot judge age or map CVEs precisely.")
            return
        if not product:
            sw.status = UNKNOWN
            return
        try:
            if product.eol:
                self._check_eol(sw, product.eol)
                if product.feed and sw.status != "EOL":  # cycles without "latest" (e.g. Chrome)
                    self._check_simple(sw, self._feed_latest(product.feed), product.feed)
            elif product.feed:
                self._check_simple(sw, self._feed_latest(product.feed), product.feed)
            elif product.github:
                self._check_simple(sw, self._github_latest(*product.github), "GitHub release tags")
            elif product.static_latest:
                self._check_simple(sw, product.static_latest, "built-in table")
            else:
                sw.status = UNKNOWN
        except FetchError as e:
            sw.status = UNKNOWN
            sw.notes.append(f"Latest-version lookup failed: {e}")
        except (KeyError, TypeError, ValueError, AttributeError) as e:   # data source changed shape
            sw.status = UNKNOWN
            sw.notes.append(f"Latest-version data had an unexpected format ({type(e).__name__}); skipped.")

    def _check_simple(self, sw: Software, latest: str | None, source: str) -> None:
        if not latest:
            sw.status = UNKNOWN
            return
        sw.latest = latest
        sw.status = OUTDATED if vkey(sw.version) < vkey(latest) else LATEST

    def _check_eol(self, sw: Software, slug: str) -> None:
        try:
            cycles = [c for c in self._endoflife(slug) if c.get("latest")]
        except FetchError as e:
            if e.code == 404:
                sw.status = UNKNOWN
                return
            raise
        if not cycles:
            sw.status = UNKNOWN
            return
        v = sw.version
        overall = max((str(c["latest"]) for c in cycles), key=vkey)
        sw.latest = overall
        match = None
        for c in cycles:
            cyc = str(c["cycle"])
            if _cycle_matches(v, cyc) and (match is None or len(cyc) > len(str(match["cycle"]))):
                match = c
        if match is None:
            oldest = min((str(c["cycle"]) for c in cycles), key=vkey)
            if vkey(v) < vkey(oldest):
                sw.status = EOL
                sw.notes.append(f"Release branch is older than anything still tracked (oldest tracked: {oldest}).")
            else:
                sw.status = LATEST if vkey(v) >= vkey(overall) else OUTDATED
            return
        sw.branch_latest = str(match["latest"])
        reached, date = _eol_reached(match.get("eol"))
        sw.eol_date = date
        if reached:
            sw.status = EOL
            sw.notes.append(f"Branch {match['cycle']} is end-of-life"
                            + (f" since {date}" if date else "") + " - it no longer gets security fixes.")
        elif vkey(v) < vkey(sw.branch_latest):
            sw.status = OUTDATED
        elif vkey(v) < vkey(overall):
            sw.status = SUPPORTED
        else:
            sw.status = LATEST
