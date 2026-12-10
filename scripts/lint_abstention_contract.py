#!/usr/bin/env python3
"""Linter 6: abstention is a first-class, correctly scored outcome.

* The receipt schema's ``$defs.abstention_code.enum`` must contain
  NO_VERIFIED_DELTA, ABSTAIN, CANNOT_VERIFY and PREMISE_FALSE.
* ``contracts/team.yaml`` ``abstention_scoring`` must use a confidence
  threshold ``0.75 <= t < 1``, a wrong-answer penalty ``<= -t/(1-t)``
  (Kalai et al. 2025 confidence-target scoring), and a zero abstain reward.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import ABSTENTION_CODES, SCHEMA_REL, Report, load_json, load_team, root_from  # noqa: E402

NAME = "lint_abstention_contract"
MIN_T = 0.75
EPS = 1e-9


def _num(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def lint(root: Path, report: Report) -> None:
    try:
        schema = load_json(root / SCHEMA_REL)
        enum = schema["$defs"]["abstention_code"]["enum"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report.fail(f"receipt schema lacks $defs.abstention_code.enum: {exc!r}")
        enum = []
    missing = [c for c in ABSTENTION_CODES if c not in enum]
    if missing:
        report.fail(f"abstention enum missing {missing}")

    team = load_team(root, report)
    scoring = team.get("abstention_scoring") if team else None
    if not isinstance(scoring, dict):
        report.fail("contracts/team.yaml: abstention_scoring block missing")
        return
    t = _num(scoring.get("confidence_threshold_t"))
    penalty = _num(scoring.get("wrong_answer_penalty"))
    abstain = _num(scoring.get("abstain_reward"))
    if t is None or not (MIN_T <= t < 1):
        report.fail(f"confidence_threshold_t must be in [{MIN_T}, 1) (got {scoring.get('confidence_threshold_t')!r})")
        return
    bound = -t / (1 - t)
    if penalty is None or penalty > bound + EPS:
        report.fail(f"wrong_answer_penalty must be <= -t/(1-t) = {bound:.4f} (got {scoring.get('wrong_answer_penalty')!r})")
    if abstain != 0.0:
        report.fail(f"abstain_reward must be 0 (got {scoring.get('abstain_reward')!r})")
    report.note(f"t={t}, penalty bound {bound:.4f}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    args = parser.parse_args(argv)
    report = Report(NAME)
    lint(root_from(args.root), report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
