"""On-disk cache for every online lookup (NVD, CISA KEV, EPSS, endoflife.date, GitHub, threat feeds...).

Built to keep working when nobody maintains it:
  * transient failures (timeouts, 5xx, 429) are retried with backoff;
  * an answer that doesn't look like the expected data (a moved API, an HTML error page, an empty
    list) is rejected and never overwrites the last good copy;
  * on any failure the last good copy is used, however old, and the source is marked stale;
  * every source's state is recorded (HEALTH, health.json) so reports can say "CVE data is 9 days
    old: NVD unreachable" instead of silently showing outdated results. `vulnscan doctor` tests them all.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import __version__

CACHE_DIR = Path(os.environ.get("VULNSCAN_CACHE", Path.home() / ".cache" / "vulnscan"))
USER_AGENT = f"vulnscan/{__version__} (+https://github.com/Senk0i/VulnScan)"
RETRY_CODES = {429, 500, 502, 503, 504}

# source -> {"state": "ok" | "stale" | "down", "error": str, "age_days": float, "checked": epoch}
HEALTH: dict[str, dict] = {}
_HEALTH_LOCK = threading.Lock()


class FetchError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def source_name(url: str) -> str:
    host = urllib.parse.urlsplit(url).hostname or url
    return {"services.nvd.nist.gov": "NVD (CVEs)", "www.cisa.gov": "CISA KEV",
            "api.first.org": "FIRST EPSS", "endoflife.date": "endoflife.date",
            "api.github.com": "GitHub releases", "www.wireshark.org": "Wireshark OUI list",
            "versionhistory.googleapis.com": "Chrome versions", "edgeupdates.microsoft.com": "Edge versions",
            "feodotracker.abuse.ch": "Feodo Tracker", "rules.emergingthreats.net": "Emerging Threats",
            }.get(host, host)


def _record(url: str, state: str, error: str = "", age: float | None = None, name: str | None = None) -> None:
    name = name or source_name(url)
    with _HEALTH_LOCK:
        prev = HEALTH.get(name)
        # "ok" for one URL of a source must not hide a failure of another URL of the same source
        if prev and prev["state"] != "ok" and state == "ok":
            return
        HEALTH[name] = {"state": state, "error": error[:200],
                        "age_days": round(age / 86400, 1) if age is not None else None, "checked": time.time()}


def reset_health() -> None:
    with _HEALTH_LOCK:
        HEALTH.clear()


def health_problems() -> dict[str, dict]:
    """Sources that were stale or down during this run."""
    with _HEALTH_LOCK:
        return {k: dict(v) for k, v in HEALTH.items() if v["state"] != "ok"}


def save_health() -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with _HEALTH_LOCK:
            (CACHE_DIR / "health.json").write_text(json.dumps(HEALTH, indent=1), "utf-8")
    except OSError:
        pass


def _path(url: str, ext: str) -> Path:
    return CACHE_DIR / (hashlib.sha256(url.encode()).hexdigest() + ext)


def _store(path: Path, text: str) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, "utf-8")
        os.replace(tmp, path)       # atomic: a crash never leaves a half-written cache file
    except OSError:
        pass                        # read-only media etc.: work without caching


def _download(url: str, headers: dict, timeout: float, retries: int,
              before_network: Callable[[], None] | None) -> bytes:
    delay = 2.0
    for attempt in range(retries + 1):
        if before_network:
            before_network()
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code in RETRY_CODES and attempt < retries:
                retry_after = e.headers.get("Retry-After", "") if e.headers else ""
                time.sleep(min(float(retry_after), 60) if retry_after.isdigit() else delay)
                delay *= 2.5
                continue
            raise FetchError(f"HTTP {e.code} from {url.split('?')[0]}", e.code) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < retries:
                time.sleep(delay)
                delay *= 2.5
                continue
            raise FetchError(f"{getattr(e, 'reason', e)} ({url.split('?')[0]})") from e
    raise FetchError(f"no response ({url.split('?')[0]})")


def _fetch(url: str, ext: str, parse: Callable[[bytes | str], Any], ttl: float, headers: dict | None,
           timeout: float, offline: bool, before_network, validate, retries: int, source: str | None):
    path = _path(url, ext)
    stale, stale_age = None, None
    if path.exists():
        try:
            data = parse(path.read_text("utf-8", errors="replace"))
            age = time.time() - path.stat().st_mtime
            if offline or age < ttl:
                return data
            stale, stale_age = data, age
        except (ValueError, OSError):
            pass                     # corrupt cache file: ignore it, refetch
    if offline:
        raise FetchError(f"not in cache (offline mode): {url.split('?')[0]}")

    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    req_headers.update(headers or {})
    try:
        raw = _download(url, req_headers, timeout, retries, before_network)
        text = raw.decode("utf-8", errors="replace")
        try:
            data = parse(text)
        except ValueError as e:
            raise FetchError(f"unexpected response format from {url.split('?')[0]} ({e})") from e
        if validate is not None and not validate(data):
            raise FetchError(f"response from {url.split('?')[0]} doesn't look like the expected data "
                             "(the source may have changed)", code=-1)
    except FetchError as e:
        if stale is not None:
            # Anything - outage, moved API (even a 404 for something that used to exist), garbage -
            # is better answered with the last good data than with nothing.
            _record(url, "stale", str(e), stale_age, source)
            return stale
        # Without a cached copy, a 404 is an answer ("product unknown"), not an outage.
        _record(url, "ok" if e.code == 404 else "down", str(e), name=source)
        raise
    _store(path, text)
    _record(url, "ok", name=source)
    return data


def fetch_json(url: str, ttl: float = 86400, headers: dict | None = None, timeout: float = 30,
               offline: bool = False, before_network: Callable[[], None] | None = None,
               validate: Callable[[Any], bool] | None = None, retries: int = 2, source: str | None = None):
    """Parsed JSON for url: from cache if younger than ttl, else downloaded (with retries).

    validate(data) -> bool rejects answers that parse but aren't what we expect. On any failure
    the last good cached copy is returned (and the source marked stale); without one, FetchError.
    before_network is called right before each real request (used for rate limiting).
    """
    return _fetch(url, ".json", json.loads, ttl, headers, timeout, offline, before_network, validate, retries, source)


def fetch_text(url: str, ttl: float = 30 * 86400, timeout: float = 30, offline: bool = False,
               validate: Callable[[str], bool] | None = None, retries: int = 2, source: str | None = None) -> str:
    """Like fetch_json for plain-text files (OUI list, threat feeds)."""
    return _fetch(url, ".txt", lambda t: t, ttl, None, timeout, offline, None, validate, retries, source)


def fetch_first(urls: list[str], **kw):
    """Try mirrors in order; the first good answer wins (each keeps its own cache)."""
    last: FetchError | None = None
    for u in urls:
        try:
            return fetch_json(u, **kw)
        except FetchError as e:
            last = e
    raise last or FetchError("no URLs")
