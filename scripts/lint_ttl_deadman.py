#!/usr/bin/env python3
"""Linter 10: TTL dead-man switch.

* ``contracts/ttl_lease.json``: ``max_days <= 14``,
  ``ttl_expires_at_utc - activated_at_utc <= min(max_days, 14) days`` and
  ``now <= ttl_expires_at_utc`` (``--now`` overrides the clock for tests).
* Every workflow with a ``schedule:`` trigger must check the TTL first: some
  job's first ``run`` step (preceded only by checkout/setup-uv actions) runs
  ``lint_ttl_deadman.py``, and every other job ``needs`` such a job.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import LEASE_REL, Report, load_json, load_yaml, parse_utc, rel, root_from, utc_now  # noqa: E402

NAME = "lint_ttl_deadman"
HARD_MAX_DAYS = 14
SETUP_ACTIONS = ("actions/checkout@", "astral-sh/setup-uv@")


def check_lease(root: Path, now_override: str | None, report: Report) -> None:
    try:
        lease = load_json(root / LEASE_REL)
        start = parse_utc(lease.get("activated_at_utc"))
        end = parse_utc(lease.get("ttl_expires_at_utc"))
        now = parse_utc(now_override) if now_override else utc_now()
    except (OSError, ValueError, AttributeError) as exc:
        report.fail(f"lease unreadable: {exc}")
        return
    max_days = lease.get("max_days")
    if isinstance(max_days, bool) or not isinstance(max_days, int) or not 1 <= max_days <= HARD_MAX_DAYS:
        report.fail(f"max_days must be an integer in [1, {HARD_MAX_DAYS}] (got {max_days!r})")
        max_days = HARD_MAX_DAYS
    if end <= start:
        report.fail("ttl_expires_at_utc must be after activated_at_utc")
    if end - start > timedelta(days=max_days):
        report.fail(f"lease spans {end - start}, more than {max_days} days")
    if now > end:
        report.fail(f"lease expired at {lease['ttl_expires_at_utc']} (now {now.isoformat()}): dead-man tripped")
    else:
        report.note(f"lease valid until {lease['ttl_expires_at_utc']} ({end - now} left)")


def _is_ttl_job(job: Any) -> bool:
    for step in (job.get("steps") or []) if isinstance(job, dict) else []:
        if not isinstance(step, dict):
            return False
        if "run" in step:
            return "lint_ttl_deadman.py" in str(step["run"])
        if not str(step.get("uses", "")).startswith(SETUP_ACTIONS):
            return False
    return False


def check_workflows(root: Path, report: Report) -> None:
    wf_dir = root / ".github" / "workflows"
    for wf in sorted(wf_dir.glob("*.y*ml")) if wf_dir.is_dir() else []:
        where = rel(wf, root)
        try:
            doc = load_yaml(wf)
        except Exception as exc:
            report.fail(f"{where}: unreadable workflow: {exc}")
            continue
        if not isinstance(doc, dict):
            report.fail(f"{where}: workflow is not a mapping")
            continue
        triggers = doc.get("on", doc.get(True))  # YAML 1.1 parses bare `on` as True
        if not (isinstance(triggers, dict) and "schedule" in triggers):
            continue
        jobs = doc.get("jobs") or {}
        ttl_jobs = {name for name, job in jobs.items() if _is_ttl_job(job)}
        if not ttl_jobs:
            report.fail(f"{where}: scheduled workflow has no job that runs lint_ttl_deadman.py first")
            continue
        for name, job in jobs.items():
            if name in ttl_jobs:
                continue
            needs = job.get("needs", []) if isinstance(job, dict) else []
            needs = [needs] if isinstance(needs, str) else needs
            if not ttl_jobs.intersection(needs):
                report.fail(f"{where}: job {name!r} does not depend on the TTL check {sorted(ttl_jobs)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--now", help="override the current time (ISO-8601 UTC, ...Z)")
    args = parser.parse_args(argv)
    root = root_from(args.root)
    report = Report(NAME)
    check_lease(root, args.now, report)
    check_workflows(root, report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
