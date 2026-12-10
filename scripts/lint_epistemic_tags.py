#!/usr/bin/env python3
"""Linter 1: empirical claims in canonical Markdown must carry a ledger-backed tag.

A line in ``canonical/**/*.md`` that uses an empirical trigger word must have an
``[EXECUTED_ARTIFACT:CLM-...]`` or ``[PRIMARY_SOURCE:CLM-...]`` tag on the same
line or an adjacent line, and that tag must name a SETTLED receipt of the same
evidence class in ``evidence_ledger/receipts.jsonl``. Bare tags without a claim
id, and tags naming a receipt that does not back them, are violations anywhere.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import Report, load_ledger, rel, root_from  # noqa: E402

NAME = "lint_epistemic_tags"
TRIGGER = re.compile(
    r"(?i)\b(benchmarked|deployed|verified|measured|observed|empirical|live\s+shadow|p99|latency\s+settled|zero\s+drops)\b"
)
TAG = re.compile(r"\[(EXECUTED_ARTIFACT|PRIMARY_SOURCE):(CLM-[A-Z0-9-]+)\]")
BARE_TAG = re.compile(r"\[(EXECUTED_ARTIFACT|PRIMARY_SOURCE)\]")
INLINE_CODE = re.compile(r"`[^`]*`")


def _visible_lines(text: str) -> list[str | None]:
    """Lines with code removed; fenced code lines become None."""
    out: list[str | None] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append(None)
            continue
        out.append(None if in_fence else INLINE_CODE.sub("", line))
    return out


def lint(root: Path, report: Report) -> None:
    backed = {
        r.get("claim_id"): r.get("evidence_class")
        for r in load_ledger(root, report)
        if r.get("status") == "SETTLED"
    }
    canonical = root / "canonical"
    if not canonical.is_dir():
        report.fail("canonical/ directory missing")
        return
    for md in sorted(canonical.rglob("*.md")):
        lines = _visible_lines(md.read_text(encoding="utf-8"))
        where = rel(md, root)
        for idx, line in enumerate(lines):
            if line is None:
                continue
            for bare in BARE_TAG.finditer(line):
                report.fail(f"{where}:{idx + 1}: bare [{bare.group(1)}] tag has no ledger claim id")
            for tag in TAG.finditer(line):
                if backed.get(tag.group(2)) != tag.group(1):
                    report.fail(
                        f"{where}:{idx + 1}: tag [{tag.group(1)}:{tag.group(2)}] is not backed by a "
                        "SETTLED receipt of that evidence class"
                    )
            trigger = TRIGGER.search(line)
            if not trigger:
                continue
            window = [lines[j] for j in (idx - 1, idx, idx + 1) if 0 <= j < len(lines) and lines[j]]
            ok = any(
                backed.get(t.group(2)) == t.group(1) for w in window for t in TAG.finditer(w)
            )
            if not ok:
                report.fail(
                    f"{where}:{idx + 1}: empirical term {trigger.group(0)!r} lacks an adjacent "
                    "ledger-backed [EXECUTED_ARTIFACT:CLM-..] / [PRIMARY_SOURCE:CLM-..] tag"
                )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    args = parser.parse_args(argv)
    report = Report(NAME)
    lint(root_from(args.root), report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
