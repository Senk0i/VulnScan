"""Small on-disk JSON cache for HTTP lookups (NVD, endoflife.date, GitHub, CISA KEV)."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from . import __version__

CACHE_DIR = Path(os.environ.get("VULNSCAN_CACHE", Path.home() / ".cache" / "vulnscan"))
USER_AGENT = f"vulnscan/{__version__}"


class FetchError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def _path(url: str) -> Path:
    return CACHE_DIR / (hashlib.sha256(url.encode()).hexdigest() + ".json")


def fetch_text(url: str, ttl: float = 30 * 86400, timeout: float = 30, offline: bool = False) -> str:
    """Like fetch_json for large text files (kept as .txt in the cache)."""
    path = CACHE_DIR / (hashlib.sha256(url.encode()).hexdigest() + ".txt")
    if path.exists() and (offline or time.time() - path.stat().st_mtime < ttl):
        return path.read_text("utf-8", errors="replace")
    if offline:
        raise FetchError(f"not in cache (offline mode): {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        if path.exists():
            return path.read_text("utf-8", errors="replace")
        raise FetchError(f"{e} ({url})") from e
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, "utf-8")
    os.replace(tmp, path)
    return text


def fetch_json(url: str, ttl: float = 86400, headers: dict | None = None, timeout: float = 30,
               offline: bool = False, before_network: Callable[[], None] | None = None):
    """Return parsed JSON for url, from cache if younger than ttl seconds.

    offline=True never touches the network. If the network fails and a stale copy exists, the
    stale copy is returned. before_network is called right before a real request (used for
    rate limiting, so cached answers cost nothing).
    """
    path = _path(url)
    stale = None
    if path.exists():
        try:
            data = json.loads(path.read_text("utf-8"))
            if offline or time.time() - path.stat().st_mtime < ttl:
                return data
            stale = data
        except ValueError:
            pass
    if offline:
        raise FetchError(f"not in cache (offline mode): {url}")

    if before_network:
        before_network()
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    req_headers.update(headers or {})
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        if stale is not None and e.code >= 500:
            return stale
        raise FetchError(f"HTTP {e.code} from {url.split('?')[0]}", e.code) from e
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        if stale is not None:
            return stale
        raise FetchError(f"{e} ({url.split('?')[0]})") from e

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), "utf-8")
    os.replace(tmp, path)
    return data
