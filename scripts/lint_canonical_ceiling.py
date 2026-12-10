#!/usr/bin/env python3
"""Linter 3: canonical Markdown stays small, ordered and unambiguous.

* ``sum(tokens(canonical/*.md)) <= 4000`` (cl100k_base via tiktoken, with a
  conservative offline estimate if the encoding cannot be loaded).
* Every date-time in a canonical Markdown file is ISO-8601 UTC (``...Z``) and
  the timestamps in each file never go backwards.
* No duplicate H2/H3 headers within a file.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import Report, count_tokens, parse_utc, rel, root_from  # noqa: E402

NAME = "lint_canonical_ceiling"
MAX_TOKENS = 4000
DATETIME = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?(?!\d)"
)
HEADER = re.compile(r"^(#{2,3})\s+(.+?)\s*#*\s*$")


def lint(root: Path, report: Report, max_tokens: int) -> None:
    canonical = root / "canonical"
    files = sorted(canonical.glob("*.md")) if canonical.is_dir() else []
    if not files:
        report.fail("no canonical/*.md files found")
        return
    total = 0
    for md in files:
        text = md.read_text(encoding="utf-8")
        where = rel(md, root)
        tokens = count_tokens(text)
        total += tokens
        report.note(f"{where}: {tokens} tokens")
        last = None
        seen: dict[str, int] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            header = HEADER.match(line)
            if header:
                key = f"{header.group(1)} {header.group(2).strip().lower()}"
                if key in seen:
                    report.fail(f"{where}:{lineno}: duplicate header {line.strip()!r} (first at line {seen[key]})")
                else:
                    seen[key] = lineno
            for match in DATETIME.finditer(line):
                try:
                    stamp = parse_utc(match.group(0))
                except ValueError as exc:
                    report.fail(f"{where}:{lineno}: {exc}")
                    continue
                if last is not None and stamp < last:
                    report.fail(f"{where}:{lineno}: timestamp {match.group(0)} goes backwards")
                last = stamp
    if total > max_tokens:
        report.fail(f"canonical/*.md total {total} tokens exceeds ceiling {max_tokens}")
    else:
        report.note(f"canonical/*.md total {total} tokens (ceiling {max_tokens})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--max-tokens", type=int, default=MAX_TOKENS)
    args = parser.parse_args(argv)
    report = Report(NAME)
    lint(root_from(args.root), report, args.max_tokens)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
