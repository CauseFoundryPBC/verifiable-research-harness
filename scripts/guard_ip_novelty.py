#!/usr/bin/env python3
"""Linter 9: patent-quarantine guard.

When ``contracts/team.yaml`` sets ``patent_shield_mode: tier_b_patent_quarantine``
the repo may not have public remotes (github.com, codeberg.org) or outbound
webhooks (in workflows or ``outbound_webhooks`` in team.yaml), unless
``legal/provisional_filing_receipt.json`` carries a counsel signature
(HMAC-SHA256, key ``VRH_COUNSEL_HMAC_KEY``) whose ``counsel_signed_at_utc``
predates the commit time. ``tier_a_defensive_prior_art`` allows publication.
"""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import (  # noqa: E402
    COUNSEL_KEY_ENV,
    Report,
    env_key,
    git,
    load_json,
    load_team,
    parse_utc,
    rel,
    root_from,
    utc_now,
    verify_signature,
)

NAME = "guard_ip_novelty"
MODES = ("tier_a_defensive_prior_art", "tier_b_patent_quarantine")
PUBLIC_HOST = re.compile(r"(?i)(^|[@/.])(github\.com|codeberg\.org)([:/]|$)")
WEBHOOK = re.compile(
    r"(?i)https?://[^\s'\"]*(hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|webhook)[^\s'\"]*"
)
RECEIPT = Path("legal") / "provisional_filing_receipt.json"


def commit_time(root: Path, override: str | None) -> datetime:
    if override:
        return parse_utc(override)
    try:
        stamp = git(root, "log", "-1", "--format=%cI").strip()
    except RuntimeError:
        stamp = ""
    return datetime.fromisoformat(stamp).astimezone(timezone.utc) if stamp else utc_now()


def exposures(root: Path, team: dict, report: Report) -> list[str]:
    found: list[str] = []
    try:
        remotes = git(root, "remote", "-v").splitlines()
    except RuntimeError as exc:
        report.note(f"no git remotes readable ({exc})")
        remotes = []
    for line in remotes:
        parts = line.split()
        if len(parts) >= 2 and PUBLIC_HOST.search(parts[1]):
            found.append(f"public remote {parts[0]} -> {parts[1]}")
    for hook in team.get("outbound_webhooks") or []:
        found.append(f"outbound webhook in team.yaml: {hook}")
    wf_dir = root / ".github" / "workflows"
    for wf in sorted(wf_dir.glob("*.y*ml")) if wf_dir.is_dir() else []:
        for match in WEBHOOK.finditer(wf.read_text(encoding="utf-8")):
            found.append(f"outbound webhook in {rel(wf, root)}: {match.group(0)}")
    return sorted(set(found))


def counsel_clearance(root: Path, when: datetime, key: bytes | None) -> str | None:
    """Return None when a valid, earlier counsel signature exists, else why not."""
    path = root / RECEIPT
    if not path.is_file():
        return f"{RECEIPT.as_posix()} missing"
    try:
        receipt = load_json(path)
        signed_at = parse_utc(receipt.get("counsel_signed_at_utc"))
    except (ValueError, AttributeError) as exc:
        return f"{RECEIPT.as_posix()} unreadable: {exc}"
    reason = verify_signature(receipt, key)
    if reason:
        return f"counsel signature invalid: {reason}"
    if signed_at >= when:
        return f"counsel signature {signed_at.isoformat()} does not predate commit {when.isoformat()}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--commit-time", help="override commit time (ISO-8601 UTC, ...Z)")
    args = parser.parse_args(argv)
    root = root_from(args.root)
    report = Report(NAME)
    team = load_team(root, report)
    mode = team.get("patent_shield_mode")
    if mode not in MODES:
        report.fail(f"patent_shield_mode {mode!r} is not one of {list(MODES)}")
    elif mode == "tier_b_patent_quarantine":
        found = exposures(root, team, report)
        if found:
            reason = counsel_clearance(root, commit_time(root, args.commit_time), env_key(COUNSEL_KEY_ENV))
            if reason:
                for item in found:
                    report.fail(f"{item} blocked under patent quarantine ({reason})")
            else:
                report.note("public exposure cleared by signed provisional filing receipt")
    else:
        report.note(f"mode {mode}: publication allowed")
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
