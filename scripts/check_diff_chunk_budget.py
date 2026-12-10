#!/usr/bin/env python3
"""Linter 7: review-budget gate, safe source extraction and container posture.

Subcommands:

``budget``    diff must be <= 65536 bytes, each ``^diff --git`` chunk <= 14336
              bytes, and ``min(critic scores) >= 0.75`` (no scores = fail).
``extract``   SEC-03 safe extraction of a ``git archive`` tarball: rejects
              absolute paths, ``..`` traversal, links, devices and oversize
              archives before extracting with the ``data`` filter.
``workflow``  the gate workflow must extract via ``git archive`` + ``extract``,
              run ``budget``, and run Container 1 with ``--network none
              --read-only --cap-drop=ALL``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vrh_common import Report, git, load_yaml, root_from  # noqa: E402

NAME = "check_diff_chunk_budget"
MAX_DIFF_BYTES = 65536
MAX_CHUNK_BYTES = 14336
MIN_SCORE = 0.75
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 20000
GATE_WORKFLOW = Path(".github") / "workflows" / "epistemic-verification-gate.yml"
CHUNK_SPLIT = re.compile(r"(?m)^(?=diff --git )")
NETWORK_NONE = re.compile(r"--network(?:=|\s+)none\b")


def _scores(raw: Any) -> list[Any]:
    if isinstance(raw, dict):
        raw = raw.get("scores", raw)
    if isinstance(raw, dict):
        return list(raw.values())
    return list(raw) if isinstance(raw, list) else []


def check_budget(diff_text: str, scores_raw: Any, report: Report) -> None:
    data = diff_text.encode("utf-8")
    if len(data) > MAX_DIFF_BYTES:
        report.fail(f"diff is {len(data)} bytes (limit {MAX_DIFF_BYTES})")
    chunks = [c for c in CHUNK_SPLIT.split(diff_text) if c]
    if diff_text.strip() and not diff_text.lstrip().startswith("diff --git "):
        report.fail("input is not a git diff (must start with 'diff --git')")
    for chunk in chunks:
        size = len(chunk.encode("utf-8"))
        if size > MAX_CHUNK_BYTES:
            head = chunk.splitlines()[0][:120]
            report.fail(f"chunk {head!r} is {size} bytes (limit {MAX_CHUNK_BYTES})")
    scores = _scores(scores_raw)
    if not scores:
        report.fail("no critic scores supplied (fail closed)")
        return
    bad = [s for s in scores if isinstance(s, bool) or not isinstance(s, (int, float)) or not 0 <= s <= 1]
    if bad:
        report.fail(f"critic scores must be numbers in [0, 1]: {bad}")
        return
    if min(scores) < MIN_SCORE:
        report.fail(f"min(critic scores) = {min(scores)} < {MIN_SCORE}")
    report.note(f"diff {len(data)} bytes in {len(chunks)} chunk(s); min score {min(scores)}")


def safe_extract(archive: Path, dest: Path, report: Report) -> None:
    if dest.exists() and any(dest.iterdir()):
        report.fail(f"destination {dest} is not empty")
        return
    try:
        tar = tarfile.open(archive, mode="r:*")
    except (OSError, tarfile.TarError) as exc:
        report.fail(f"cannot open archive: {exc}")
        return
    with tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            report.fail(f"archive has {len(members)} members (limit {MAX_MEMBERS})")
        total = 0
        for m in members:
            name = m.name
            parts = PurePosixPath(name).parts
            if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name) or "\\" in name:
                report.fail(f"unsafe absolute/drive path in archive: {name!r}")
            elif ".." in parts:
                report.fail(f"path traversal in archive: {name!r}")
            if m.issym() or m.islnk():
                report.fail(f"link member rejected: {name!r}")
            elif not (m.isfile() or m.isdir()):
                report.fail(f"special member rejected: {name!r}")
            total += max(m.size, 0)
        if total > MAX_ARCHIVE_BYTES:
            report.fail(f"archive expands to {total} bytes (limit {MAX_ARCHIVE_BYTES})")
        if not report.ok:
            return
        dest.mkdir(parents=True, exist_ok=True)
        tar.extractall(dest, filter="data")
        report.note(f"extracted {len(members)} member(s) to {dest}")


def _run_lines(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "run" and isinstance(value, str):
                out.append(value.replace("\\\n", " "))
            else:
                out.extend(_run_lines(value))
    elif isinstance(node, list):
        for item in node:
            out.extend(_run_lines(item))
    return out


def check_workflow(path: Path, report: Report) -> None:
    try:
        wf = load_yaml(path)
    except Exception as exc:  # missing file or bad YAML both fail closed
        report.fail(f"cannot read gate workflow {path}: {exc}")
        return
    runs = "\n".join(_run_lines(wf))
    if "git archive" not in runs or "check_diff_chunk_budget.py extract" not in runs:
        report.fail("workflow must extract sources via 'git archive' + 'check_diff_chunk_budget.py extract'")
    if "check_diff_chunk_budget.py budget" not in runs:
        report.fail("workflow must run 'check_diff_chunk_budget.py budget'")
    docker_runs = [l for l in runs.splitlines() if re.search(r"\bdocker\s+run\b", l)]
    hardened = [
        l for l in docker_runs if NETWORK_NONE.search(l) and "--read-only" in l and "--cap-drop=ALL" in l
    ]
    if not hardened:
        report.fail("Container 1 must run with --network none --read-only --cap-drop=ALL")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="repository root (default: this repo)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("budget")
    src = b.add_mutually_exclusive_group(required=True)
    src.add_argument("--diff", help="path to a unified git diff")
    src.add_argument("--base", help="git revision to diff the working tree against")
    b.add_argument("--scores", help="JSON file with critic scores (list or {'scores': ...})")
    e = sub.add_parser("extract")
    e.add_argument("--archive", required=True)
    e.add_argument("--dest", required=True)
    w = sub.add_parser("workflow")
    w.add_argument("--workflow", help="workflow file (default: the gate workflow)")
    args = parser.parse_args(argv)
    root = root_from(args.root)
    report = Report(f"{NAME}:{args.cmd}")
    if args.cmd == "budget":
        try:
            diff = Path(args.diff).read_text(encoding="utf-8") if args.diff else git(root, "diff", args.base, "--")
        except (OSError, RuntimeError) as exc:
            report.fail(f"cannot read diff: {exc}")
            return report.finish()
        scores: Any = None
        if args.scores:
            try:
                scores = json.loads(Path(args.scores).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                report.fail(f"cannot read scores: {exc}")
        check_budget(diff, scores, report)
    elif args.cmd == "extract":
        safe_extract(Path(args.archive), Path(args.dest), report)
    else:
        check_workflow(Path(args.workflow) if args.workflow else root / GATE_WORKFLOW, report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
