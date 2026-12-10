#!/usr/bin/env python3
"""Linter 4: memory airlock between harvesters and settled memory.

Compares the working tree with ``--base`` (a git revision) and fails when:

* the acting role (``--actor`` / ``VRH_ACTOR``) is a harvester role from
  ``contracts/team.yaml`` and any path under ``canonical/`` or
  ``evidence_ledger/`` changed (harvesters are read-only there);
* ``evidence_ledger/receipts.jsonl`` was rewritten or truncated instead of
  appended to, or an appended line lacks a valid HMAC-SHA256 signature
  (key from ``VRH_LEDGER_HMAC_KEY``; no key means fail closed);
* an existing file under ``evidence_ledger/merkle_checkpoints/`` was changed
  or removed (checkpoints are write-once).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import (  # noqa: E402
    LEDGER_KEY_ENV,
    LEDGER_REL,
    Report,
    env_key,
    git,
    load_team,
    root_from,
    verify_signature,
)

NAME = "check_memory_airlock"
RO_PREFIXES = ("canonical/", "evidence_ledger/")
CHECKPOINTS = "evidence_ledger/merkle_checkpoints/"


def changed_paths(root: Path, base: str) -> dict[str, str]:
    """Map path -> status letter (A/M/D/R...) between base and the working tree."""
    changes: dict[str, str] = {}
    for line in git(root, "diff", "--name-status", "--no-renames", base, "--").splitlines():
        status, _, path = line.partition("\t")
        changes[path.strip()] = status.strip()[:1]
    for path in git(root, "ls-files", "--others", "--exclude-standard").splitlines():
        changes.setdefault(path.strip(), "A")
    return changes


def _base_text(root: Path, base: str, path: str) -> str:
    try:
        return git(root, "show", f"{base}:{path}")
    except RuntimeError:
        return ""


def check_ledger(root: Path, base: str, status: str, key: bytes | None, report: Report) -> None:
    ledger = LEDGER_REL.as_posix()
    if status == "D":
        report.fail(f"{ledger} was deleted")
        return
    old = _base_text(root, base, ledger)
    old = old.replace("\r\n", "\n")
    new = (root / LEDGER_REL).read_text(encoding="utf-8").replace("\r\n", "\n")
    if old and not old.endswith("\n"):
        old += "\n"
    if not new.startswith(old):
        report.fail(f"{ledger}: existing lines were edited or removed (ledger is append-only)")
        return
    for offset, line in enumerate(new[len(old):].splitlines(), start=old.count("\n") + 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            report.fail(f"{ledger}:{offset}: appended line is not JSON")
            continue
        reason = verify_signature(record, key) if isinstance(record, dict) else "not an object"
        if reason:
            report.fail(f"{ledger}:{offset}: unsigned direct edit rejected: {reason}")


def evaluate(root: Path, base: str, actor: str, key: bytes | None, report: Report) -> None:
    team = load_team(root, report)
    harvesters = set(team.get("harvester_roles") or ["harvester"])
    try:
        changes = changed_paths(root, base)
    except RuntimeError as exc:
        report.fail(f"cannot compute changes against {base!r}: {exc}")
        return
    for path, status in sorted(changes.items()):
        if actor in harvesters and path.startswith(RO_PREFIXES):
            report.fail(f"{path}: harvester role {actor!r} may not write canonical/ or evidence_ledger/")
        if path.startswith(CHECKPOINTS) and status != "A":
            report.fail(f"{path}: merkle checkpoints are write-once (status {status})")
    if LEDGER_REL.as_posix() in changes:
        check_ledger(root, base, changes[LEDGER_REL.as_posix()], key, report)
    report.note(f"{len(changes)} changed path(s) vs {base} as actor {actor!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    parser.add_argument("--base", default=os.environ.get("VRH_AIRLOCK_BASE", "HEAD"))
    parser.add_argument("--actor", default=os.environ.get("VRH_ACTOR", "agent"))
    args = parser.parse_args(argv)
    report = Report(NAME)
    evaluate(root_from(args.root), args.base, args.actor, env_key(LEDGER_KEY_ENV), report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
