#!/usr/bin/env python3
"""Linter 2: every critic audit must be cross-family, read-only and blinded.

For each receipt (or each record in ``--audit-file``): the author and critic
model families must both be allowed and must differ, ``critic.mcp_tools.write``
must be an empty list, ``blinded_input`` must be ``true``, and the critic
payload must contain no model or vendor identity term.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import (  # noqa: E402
    ALLOWED_FAMILIES,
    Report,
    load_ledger,
    load_team,
    root_from,
)

NAME = "check_cross_family"
BLINDING = re.compile(
    r"(?i)\b(claude|anthropic|gemini|google\s+deepmind|gpt-[0-9]|openai|grok|xai|opus|sonnet|fable|neon|hydrogen)\b"
)


def check_record(record: dict[str, Any], label: str, report: Report) -> None:
    author = record.get("author_model_family")
    audit = record.get("critic_audit")
    if not isinstance(audit, dict):
        report.fail(f"{label}: critic_audit missing")
        return
    critic = audit.get("critic_model_family")
    for role, fam in (("author", author), ("critic", critic)):
        if fam not in ALLOWED_FAMILIES:
            report.fail(f"{label}: {role} model family {fam!r} is not an allowed family")
    if author == critic:
        report.fail(f"{label}: author and critic share model family {author!r}")
    critic_cfg = audit.get("critic")
    tools = critic_cfg.get("mcp_tools") if isinstance(critic_cfg, dict) else None
    write = tools.get("write") if isinstance(tools, dict) else None
    if write != []:
        report.fail(f"{label}: critic.mcp_tools.write must be [] (got {write!r})")
    if audit.get("blinded_input") is not True:
        report.fail(f"{label}: blinded_input must be true")
    payload = audit.get("critic_payload")
    if not isinstance(payload, str):
        report.fail(f"{label}: critic_payload missing; blinding cannot be checked")
    else:
        hits = sorted({m.group(0).lower() for m in BLINDING.finditer(payload)})
        if hits:
            report.fail(f"{label}: critic payload leaks identity terms {hits}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--audit-file", help="JSONL of records to check instead of the ledger")
    args = parser.parse_args(argv)
    root = root_from(args.root)
    report = Report(NAME)
    team = load_team(root, report)
    if team and team.get("require_cross_family_critic") is not True:
        report.fail("contracts/team.yaml must set require_cross_family_critic: true")
    ledger = Path(args.audit_file) if args.audit_file else None
    records = load_ledger(root, report, ledger)
    for n, record in enumerate(records, start=1):
        check_record(record, str(record.get("claim_id", f"record #{n}")), report)
    if not records and report.ok:
        report.note("no critic audits recorded yet")
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
