#!/usr/bin/env python3
"""Idempotently initialize a verifiable-research workspace.

Creates the SEAM-01 directory layout, an empty append-only evidence ledger,
``contracts/workspace.json`` and ``contracts/ttl_lease.json``. Existing files
are never overwritten; a re-run reports what already exists and changes
nothing. A re-run whose settings conflict with ``contracts/workspace.json``
exits 1 instead of silently diverging.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import parse_utc, root_from, utc_now  # noqa: E402

MAX_TTL_DAYS = 14
IP_MODES = ("tier_a_defensive_prior_art", "tier_b_patent_quarantine")
DIRS = (
    "contracts",
    "canonical",
    "scratch/raw_logs",
    "scratch/daily_drafts",
    "scratch/quarantine",
    "evidence_ledger/merkle_checkpoints",
    "canaries",
    "legal",
    ".github/workflows",
)
KEEP = ("scratch/raw_logs", "scratch/daily_drafts", "scratch/quarantine",
        "evidence_ledger/merkle_checkpoints", "canaries", "legal")
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def ttl_days(value: str) -> int:
    days = int(value)
    if not 1 <= days <= MAX_TTL_DAYS:
        raise argparse.ArgumentTypeError(f"--ttl-days must be between 1 and {MAX_TTL_DAYS}")
    return days


def project_name(value: str) -> str:
    if not PROJECT_RE.match(value):
        raise argparse.ArgumentTypeError("--project must be a lowercase slug ([a-z0-9._-], max 64)")
    return value


def _write_new(root: Path, path: Path, text: str, log: list[str]) -> None:
    name = path.relative_to(root).as_posix()
    if path.exists():
        log.append(f"exists   {name}")
        return
    path.write_text(text, encoding="utf-8", newline="\n")
    log.append(f"created  {name}")


def init(root: Path, project: str, days: int, ip_mode: str, activated: str | None,
         deliverable: str | None) -> tuple[int, list[str]]:
    log: list[str] = []
    for d in DIRS:
        path = root / d
        if path.is_dir():
            log.append(f"exists   {d}/")
        else:
            path.mkdir(parents=True)
            log.append(f"created  {d}/")
    for d in KEEP:
        _write_new(root, root / d / ".gitkeep", "", log)
    _write_new(root, root / "evidence_ledger" / "receipts.jsonl", "", log)

    manifest = {"project": project, "ttl_days": days, "ip_mode": ip_mode}
    ws = root / "contracts" / "workspace.json"
    if ws.exists():
        current = json.loads(ws.read_text(encoding="utf-8"))
        if current != manifest:
            log.append(f"CONFLICT contracts/workspace.json: existing {current} != requested {manifest}")
            return 1, log
    _write_new(root, ws, json.dumps(manifest, indent=2) + "\n", log)

    start = parse_utc(activated) if activated else utc_now().replace(microsecond=0)
    lease = {
        "activated_at_utc": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ttl_expires_at_utc": (start + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_days": MAX_TTL_DAYS,
        "bound_deliverable": deliverable or f"{project}-v0.1",
    }
    _write_new(root, root / "contracts" / "ttl_lease.json", json.dumps(lease, indent=2) + "\n", log)
    return 0, log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="workspace root (default: this repo)")
    parser.add_argument("--project", required=True, type=project_name)
    parser.add_argument("--ttl-days", required=True, type=ttl_days)
    parser.add_argument("--ip-mode", required=True, choices=IP_MODES)
    parser.add_argument("--activated-at", help="lease start (ISO-8601 UTC, ...Z); default now")
    parser.add_argument("--bound-deliverable", help="default: <project>-v0.1")
    args = parser.parse_args(argv)
    try:
        code, log = init(root_from(args.root), args.project, args.ttl_days, args.ip_mode,
                         args.activated_at, args.bound_deliverable)
    except ValueError as exc:
        print(f"[init_research_workspace] ERROR: {exc}", file=sys.stderr)
        return 2
    print("\n".join(log))
    print(f"[init_research_workspace] {'OK' if code == 0 else 'CONFLICT'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
