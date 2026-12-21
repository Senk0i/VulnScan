"""Run version + CVE checks once per unique piece of software and share the results."""
from __future__ import annotations

import sys

from .cve import CveLookup
from .models import HostResult, Software
from .versions import VersionChecker


class Cancelled(Exception):
    pass


def _key(sw: Software):
    return (sw.product or sw.name.lower(), sw.version, tuple(sw.cpes), sw.distro)


def analyze_software(items: list[Software], checker: VersionChecker, cves: CveLookup | None,
                     quiet: bool = False, on_progress=None, should_stop=None) -> None:
    """on_progress(stage, done, total, detail); should_stop() -> True aborts with Cancelled."""
    groups: dict[tuple, list[Software]] = {}
    for sw in items:
        groups.setdefault(_key(sw), []).append(sw)
    for i, group in enumerate(groups.values(), 1):
        if should_stop and should_stop():
            raise Cancelled()
        rep = group[0]
        if on_progress:
            on_progress("analyze", i - 1, len(groups), rep.label())
        elif not quiet:
            sys.stderr.write(f"\r[analyze] {i}/{len(groups)} {rep.label()}".ljust(70))
            sys.stderr.flush()
        checker.check(rep)
        if cves is not None:
            cves.lookup(rep)
        if rep.distro and rep.version and (rep.cves or rep.status in ("OUTDATED", "EOL")):
            rep.notes.append(
                f"{rep.distro} package: distros backport security fixes without changing the upstream "
                "version number, so some of these findings may already be patched. Confirm the exact "
                "package version against the distro's security tracker.")
        for other in group[1:]:
            for attr in ("status", "latest", "branch_latest", "eol_date", "cve_error", "cve_checked"):
                setattr(other, attr, getattr(rep, attr))
            other.notes = list(rep.notes)
            other.cves = rep.cves
    if on_progress:
        on_progress("analyze", len(groups), len(groups), "done")
    elif not quiet:
        sys.stderr.write("\r" + " " * 70 + "\r")


def analyze(hosts: list[HostResult], checker: VersionChecker, cves: CveLookup | None, quiet: bool = False,
            on_progress=None, should_stop=None):
    analyze_software([sw for h in hosts for p in h.ports for sw in p.software], checker, cves, quiet,
                     on_progress, should_stop)
