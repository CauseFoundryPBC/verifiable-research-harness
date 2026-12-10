#!/usr/bin/env python3
"""Linter 5: receipts form a valid, acyclic, evidence-respecting lineage DAG.

Every receipt must validate against ``contracts/epistemic-claim-receipt.v1.json``,
claim ids must be unique, every ``derived_from`` parent must exist, the graph
must have no cycle, and no EXECUTED_ARTIFACT / PRIMARY_SOURCE receipt may cite
a parent that is HYPOTHESIS_DESIGN or whose status is HYPOTHESIS_ONLY,
QUARANTINED or UNSETTLED_UPSTREAM_REVOKED.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import EVIDENCE_TAGS, SCHEMA_REL, Report, load_json, load_ledger, root_from  # noqa: E402

NAME = "lint_lineage_dag"
TAINTED_CLASSES = {"HYPOTHESIS_DESIGN"}
TAINTED_STATUS = {"HYPOTHESIS_ONLY", "QUARANTINED", "UNSETTLED_UPSTREAM_REVOKED"}


def find_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    WHITE, GREY, BLACK = 0, 1, 2
    color = dict.fromkeys(graph, WHITE)
    for start in sorted(graph):
        if color[start] != WHITE:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        path = [start]
        color[start] = GREY
        while stack:
            node, i = stack[-1]
            parents = graph[node]
            if i < len(parents):
                stack[-1] = (node, i + 1)
                nxt = parents[i]
                if color.get(nxt) == GREY:
                    return path[path.index(nxt):] + [nxt]
                if color.get(nxt) == WHITE:
                    color[nxt] = GREY
                    stack.append((nxt, 0))
                    path.append(nxt)
            else:
                color[node] = BLACK
                stack.pop()
                path.pop()
    return None


def lint(root: Path, report: Report, ledger: Path | None) -> None:
    try:
        validator = Draft202012Validator(load_json(root / SCHEMA_REL))
    except (OSError, ValueError) as exc:
        report.fail(f"cannot load receipt schema: {exc}")
        return
    records = load_ledger(root, report, ledger)
    by_id: dict[str, dict[str, Any]] = {}
    for n, record in enumerate(records, start=1):
        label = str(record.get("claim_id", f"record #{n}"))
        for err in sorted(validator.iter_errors(record), key=lambda e: list(e.path)):
            loc = "/".join(str(p) for p in err.path) or "<root>"
            report.fail(f"{label}: schema violation at {loc}: {err.message}")
        if label in by_id:
            report.fail(f"{label}: duplicate claim_id")
        by_id[label] = record
    graph: dict[str, list[str]] = {}
    for cid, record in by_id.items():
        parents = record.get("derived_from") or []
        parents = [p for p in parents if isinstance(p, str)]
        graph[cid] = [p for p in parents if p in by_id]
        for parent in parents:
            if parent not in by_id:
                report.fail(f"{cid}: derived_from cites unknown claim {parent}")
                continue
            if record.get("evidence_class") in EVIDENCE_TAGS:
                up = by_id[parent]
                if up.get("evidence_class") in TAINTED_CLASSES or up.get("status") in TAINTED_STATUS:
                    report.fail(
                        f"{cid}: {record.get('evidence_class')} cites {parent} "
                        f"({up.get('evidence_class')}/{up.get('status')})"
                    )
    cycle = find_cycle(graph)
    if cycle:
        report.fail("derived_from cycle: " + " -> ".join(cycle))
    report.note(f"{len(by_id)} receipt(s) checked")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--ledger", help="alternate receipts JSONL file")
    args = parser.parse_args(argv)
    report = Report(NAME)
    lint(root_from(args.root), report, Path(args.ledger) if args.ledger else None)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
