#!/usr/bin/env python3
"""Run the SEAM-01 preflight and all ten fail-closed epistemic linters.

Preflight (fails closed):
* paid API keys (ANTHROPIC_API_KEY, GEMINI_API_KEY, XAI_API_KEY) in the
  environment fail the run unless ``--allow-paid-api`` is passed (then warn);
  OPENAI_API_KEY always fails (OpenAI is not an allowed family);
* ``contracts/team.yaml`` must keep ``billing_mode: subscription_and_local_only``
  and ``max_daily_api_spend_usd: 0.00`` and route only to allowed families;
* retired model slugs and the non-existent "SLSA Build L4" level may not
  appear in contracts/, canonical/ or the harness instruction files.

Diff-based linters (memory airlock, diff/chunk budget) run when ``--base`` is
given; otherwise they are reported as SKIPPED, never as passed.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_cross_family  # noqa: E402
import check_diff_chunk_budget  # noqa: E402
import check_memory_airlock  # noqa: E402
import guard_ip_novelty  # noqa: E402
import lint_abstention_contract  # noqa: E402
import lint_canonical_ceiling  # noqa: E402
import lint_epistemic_tags  # noqa: E402
import lint_lineage_dag  # noqa: E402
import lint_mcp_a2a  # noqa: E402
import lint_ttl_deadman  # noqa: E402
from vrh_common import ALLOWED_FAMILIES, Report, load_team, root_from  # noqa: E402

NAME = "preflight"
PAID_KEYS = ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY")
FORBIDDEN_KEYS = ("OPENAI_API_KEY",)
BANNED_TEXT = re.compile(r"(?i)(gemini-4-argon|SLSA\s+Build\s+L4)")
SCAN_DIRS = ("contracts", "canonical")
SCAN_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")


def preflight(root: Path, env: dict[str, str], allow_paid: bool, report: Report) -> None:
    for key in FORBIDDEN_KEYS:
        if env.get(key):
            report.fail(f"{key} is exported; OpenAI is not an allowed model family")
    for key in PAID_KEYS:
        if env.get(key):
            if allow_paid:
                report.note(f"WARNING: {key} exported and --allow-paid-api given; paid API spend possible")
            else:
                report.fail(f"{key} is exported; unset it or pass --allow-paid-api ($0 API budget)")
    team = load_team(root, report)
    if not team:
        return
    if team.get("billing_mode") != "subscription_and_local_only":
        report.fail(f"billing_mode must be 'subscription_and_local_only' (got {team.get('billing_mode')!r})")
    spend = team.get("max_daily_api_spend_usd")
    if isinstance(spend, bool) or not isinstance(spend, (int, float)) or spend != 0:
        report.fail(f"max_daily_api_spend_usd must be 0.00 (got {spend!r})")
    if list(team.get("allowed_model_families") or []) != list(ALLOWED_FAMILIES):
        report.fail(f"allowed_model_families must be exactly {list(ALLOWED_FAMILIES)}")
    routing = team.get("routing") or {}
    routes = list(routing.get("plans") or []) + [routing.get("fallback") or {}]
    if not routing.get("plans") or not routing.get("fallback"):
        report.fail("routing must define plans and a fallback")
    for route in routes:
        fam, model = route.get("family"), str(route.get("model", ""))
        if fam not in ALLOWED_FAMILIES:
            report.fail(f"route {model!r} uses disallowed family {fam!r}")
    paths = [p for d in SCAN_DIRS for p in sorted((root / d).rglob("*")) if p.is_file()]
    paths += [root / f for f in SCAN_FILES if (root / f).is_file()]
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for hit in BANNED_TEXT.finditer(text):
            report.fail(f"{path.relative_to(root).as_posix()}: banned/retired term {hit.group(0)!r}")


def plan(root: Path, args: argparse.Namespace) -> list[tuple[str, Callable[[list[str]], int] | None, list[str]]]:
    r = ["--root", str(root)]
    now = ["--now", args.now] if args.now else []
    diff_steps: list[tuple[str, Callable[[list[str]], int] | None, list[str]]]
    if args.base:
        budget = ["budget", "--base", args.base] + (["--scores", args.scores] if args.scores else [])
        diff_steps = [
            ("check_memory_airlock", check_memory_airlock.main, r + ["--base", args.base, "--actor", args.actor]),
            ("check_diff_chunk_budget:budget", check_diff_chunk_budget.main, r + budget),
        ]
    else:
        diff_steps = [("check_memory_airlock", None, []), ("check_diff_chunk_budget:budget", None, [])]
    return [
        ("lint_ttl_deadman", lint_ttl_deadman.main, r + now),
        ("lint_epistemic_tags", lint_epistemic_tags.main, r),
        ("check_cross_family", check_cross_family.main, r),
        ("lint_canonical_ceiling", lint_canonical_ceiling.main, r),
        diff_steps[0],
        ("lint_lineage_dag", lint_lineage_dag.main, r),
        ("lint_abstention_contract", lint_abstention_contract.main, r),
        diff_steps[1],
        ("check_diff_chunk_budget:workflow", check_diff_chunk_budget.main, r + ["workflow"]),
        ("lint_mcp_a2a", lint_mcp_a2a.main, r),
        ("guard_ip_novelty", guard_ip_novelty.main, r),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--allow-paid-api", action="store_true")
    parser.add_argument("--base", help="git revision for diff-based linters")
    parser.add_argument("--scores", help="critic scores JSON for the diff budget gate")
    parser.add_argument("--actor", default=os.environ.get("VRH_ACTOR", "agent"))
    parser.add_argument("--now", help="override clock for the TTL dead-man (ISO-8601 UTC)")
    args = parser.parse_args(argv)
    root = root_from(args.root)

    pre = Report(NAME)
    preflight(root, dict(os.environ), args.allow_paid_api, pre)
    results = [(NAME, "PASS" if pre.finish() == 0 else "FAIL")]
    for name, fn, fn_args in plan(root, args):
        if fn is None:
            print(f"[{name}] SKIPPED (needs --base)")
            results.append((name, "SKIPPED"))
            continue
        results.append((name, "PASS" if fn(fn_args) == 0 else "FAIL"))
    print("\n== SEAM-01 epistemic gate ==")
    for name, status in results:
        print(f"  {status:<8} {name}")
    failed = [n for n, s in results if s == "FAIL"]
    print(f"== {'FAIL' if failed else 'PASS'}: {len(failed)} failing of {len(results)} ==")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
