#!/usr/bin/env python3
"""$0 Subscription Packet-Mode Blinded Critic Exporter and Verdict Ingestor."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = Path("scratch") / "review_packets"
MAX_TOTAL_BYTES = 65536
MAX_CHUNK_BYTES = 14336
MIN_CHUNK_SCORE = 0.75
ALLOWED_FAMILIES = frozenset({"anthropic", "google", "xai", "alibaba_qwen", "meta_llama", "local_open"})
ALLOWED_VERDICTS = frozenset({"PASS", "PREMISE_KILLED"})
BLINDING_RE = re.compile(
    r"(?i)\b(claude|anthropic|gemini|google\s+deepmind|gpt-[0-9]|openai|grok|xai|opus|sonnet|fable|neon|hydrogen)\b"
)
REDACTED = "[REDACTED_IDENTITY]"


def blind_text(text: str) -> str:
    return BLINDING_RE.sub(REDACTED, text)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _split_oversized_piece(piece: str, max_bytes: int) -> list[str]:
    if _utf8_len(piece) <= max_bytes:
        return [piece]
    parts = re.split(r"(?m)(?=^@@ )", piece)
    if len(parts) > 1:
        out: list[str] = []
        curr = ""
        for p in parts:
            if not p:
                continue
            if _utf8_len(p) > max_bytes:
                if curr:
                    out.append(curr)
                    curr = ""
                out.extend(_split_by_lines(p, max_bytes))
            elif curr and _utf8_len(curr + p) > max_bytes:
                out.append(curr)
                curr = p
            else:
                curr += p
        if curr:
            out.append(curr)
        return out
    return _split_by_lines(piece, max_bytes)


def _split_by_lines(text: str, max_bytes: int) -> list[str]:
    out: list[str] = []
    curr = ""
    for line in text.splitlines(keepends=True):
        if _utf8_len(line) > max_bytes:
            if curr:
                out.append(curr)
                curr = ""
            raw = line.encode("utf-8")
            start = 0
            while start < len(raw):
                end = min(start + max_bytes, len(raw))
                if end < len(raw):
                    while end > start and (raw[end] & 0xC0) == 0x80:
                        end -= 1
                if end == start:
                    end = min(start + max_bytes, len(raw))
                out.append(raw[start:end].decode("utf-8", errors="replace"))
                start = end
        elif curr and _utf8_len(curr + line) > max_bytes:
            out.append(curr)
            curr = line
        else:
            curr += line
    if curr:
        out.append(curr)
    return out


def split_diff_chunks(diff_text: str, max_chunk_bytes: int = MAX_CHUNK_BYTES) -> list[str]:
    if not diff_text.strip() or max_chunk_bytes <= 0:
        return []
    file_sections = [s for s in re.split(r"(?m)(?=^diff --git )", diff_text) if s]
    chunks: list[str] = []
    current = ""
    for section in file_sections:
        if _utf8_len(section) > max_chunk_bytes:
            if current:
                chunks.append(current)
                current = ""
            chunks.extend(_split_oversized_piece(section, max_chunk_bytes))
        elif current and _utf8_len(current + section) > max_chunk_bytes:
            chunks.append(current)
            current = section
        else:
            current += section
    if current:
        chunks.append(current)
    return chunks


def _render_packet(idx: int, total: int, diff_chunk: str, chunk_sha: str) -> str:
    rubric = json.dumps(
        {
            "chunk_id": f"chunk_{idx:02d}",
            "chunk_sha256": chunk_sha,
            "author_model_family": "<author_vendor_family>",
            "critic_model_family": "<opposing_vendor_family>",
            "blinded_input": True,
            "test_gaming_detected": False,
            "chunk_score": 0.0,
            "verdict": "PASS | PREMISE_KILLED",
            "findings": [],
        },
        indent=2,
    )
    return (
        f"# Blinded Review Packet {idx:02d}/{total:02d}\n\n"
        f"- `chunk_id`: `chunk_{idx:02d}`\n"
        f"- `chunk_sha256`: `{chunk_sha}`\n"
        f"- `chunk_bytes`: `{_utf8_len(diff_chunk)}`\n\n"
        "## Blinded Diff\n\n"
        "```diff\n"
        f"{diff_chunk.rstrip()}\n"
        "```\n\n"
        "## Required JSON Verdict Rubric\n\n"
        "Return ONLY valid JSON matching this schema:\n\n"
        "```json\n"
        f"{rubric}\n"
        "```\n"
    )


def export_packets(
    repo: Path,
    base: str,
    head: str = "HEAD",
    out_dir: Path | None = None,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_chunk_bytes: int = MAX_CHUNK_BYTES,
) -> list[Path]:
    repo = repo.resolve()
    target_dir = (out_dir or (repo / DEFAULT_OUT_DIR)).resolve()
    proc = subprocess.run(
        ["git", "diff", f"{base}..{head}"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"git diff {base}..{head} failed: {proc.stderr.strip()}")
    raw_diff = proc.stdout
    if not raw_diff.strip():
        raise ValueError(f"git diff {base}..{head} is empty")
    total_bytes = _utf8_len(raw_diff)
    if total_bytes > max_total_bytes:
        raise ValueError(f"git diff exceeds max_total_bytes ({total_bytes} > {max_total_bytes})")

    blinded = blind_text(raw_diff)
    chunks = split_diff_chunks(blinded, max_chunk_bytes=max_chunk_bytes)
    if not chunks:
        raise ValueError("no diff chunks produced")

    target_dir.mkdir(parents=True, exist_ok=True)
    for stale in target_dir.glob("chunk_*.md"):
        stale.unlink()

    written: list[Path] = []
    total = len(chunks)
    for idx, chunk in enumerate(chunks, start=1):
        chunk_sha = hashlib.sha256(chunk.encode("utf-8")).hexdigest()
        packet = _render_packet(idx, total, chunk, chunk_sha)
        if BLINDING_RE.search(packet):
            raise ValueError(f"blinding verification failed on chunk_{idx:02d}")
        out_path = target_dir / f"chunk_{idx:02d}.md"
        out_path.write_text(packet, encoding="utf-8")
        written.append(out_path)
    return written


def ingest_verdicts(
    verdicts_dir: Path,
    author_family: str | None = None,
    min_score: float = MIN_CHUNK_SCORE,
) -> tuple[bool, dict[str, Any]]:
    verdicts_dir = verdicts_dir.resolve()
    if not verdicts_dir.is_dir():
        return False, {"errors": [f"verdicts directory missing: {verdicts_dir}"]}
    files = sorted(verdicts_dir.glob("*.json"))
    if not files:
        return False, {"errors": [f"no verdict JSON files found in {verdicts_dir}"]}

    errors: list[str] = []
    scores: list[float] = []
    verdicts_summary: list[dict[str, Any]] = []

    for vf in files:
        try:
            obj = json.loads(vf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{vf.name}: unreadable JSON ({exc})")
            continue
        if not isinstance(obj, dict):
            errors.append(f"{vf.name}: verdict must be a JSON object")
            continue

        auth = obj.get("author_model_family") or author_family
        if author_family and obj.get("author_model_family") and obj.get("author_model_family") != author_family:
            errors.append(f"{vf.name}: author_model_family mismatch ({obj.get('author_model_family')!r} != {author_family!r})")
        crit = obj.get("critic_model_family")
        if auth not in ALLOWED_FAMILIES:
            errors.append(f"{vf.name}: invalid author_model_family {auth!r}")
        if crit not in ALLOWED_FAMILIES:
            errors.append(f"{vf.name}: invalid critic_model_family {crit!r}")
        if auth and crit and auth == crit:
            errors.append(f"{vf.name}: author_model_family == critic_model_family ({auth!r})")
        if obj.get("blinded_input") is not True:
            errors.append(f"{vf.name}: blinded_input must be True")
        if obj.get("test_gaming_detected") is not False:
            errors.append(f"{vf.name}: test_gaming_detected must be False")
        verdict_val = obj.get("verdict")
        if verdict_val not in ALLOWED_VERDICTS:
            errors.append(f"{vf.name}: verdict must be in {sorted(ALLOWED_VERDICTS)} (got {verdict_val!r})")

        payload = obj.get("critic_payload")
        if isinstance(payload, str):
            leak = BLINDING_RE.search(payload)
            if leak:
                errors.append(f"{vf.name}: critic_payload leaks identity term {leak.group(0)!r}")

        raw_score = obj.get("chunk_score")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            errors.append(f"{vf.name}: chunk_score must be a finite number (got {raw_score!r})")
            continue
        score = float(raw_score)
        if not math.isfinite(score) or not (0.0 <= score <= 1.0):
            errors.append(f"{vf.name}: chunk_score out of [0, 1] ({score!r})")
            continue
        scores.append(score)
        verdicts_summary.append({
            "file": vf.name,
            "chunk_id": obj.get("chunk_id", vf.stem),
            "author_model_family": auth,
            "critic_model_family": crit,
            "chunk_score": score,
            "verdict": verdict_val,
        })

    chunk_min = min(scores) if scores else 0.0
    if not scores or chunk_min < min_score:
        errors.append(f"min(chunk_scores)={chunk_min:.4f} < {min_score:.4f} (fail closed)")

    if errors:
        return False, {"ok": False, "chunk_min_score": chunk_min, "errors": errors}
    return True, {
        "ok": True,
        "count": len(verdicts_summary),
        "chunk_min_score": chunk_min,
        "verdicts": verdicts_summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Blinded packet-mode critic exporter & verdict ingestor")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--export", action="store_true", help="Export blinded git diff packets")
    mode.add_argument("--ingest", type=Path, help="Ingest and verify JSON verdicts from directory")
    parser.add_argument("--repo", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--base", default="HEAD~1")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--max-total-bytes", type=int, default=MAX_TOTAL_BYTES)
    parser.add_argument("--max-chunk-bytes", type=int, default=MAX_CHUNK_BYTES)
    parser.add_argument("--author-family", default=None)
    parser.add_argument("--min-score", type=float, default=MIN_CHUNK_SCORE)
    parser.add_argument("--out-summary", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.export:
        try:
            paths = export_packets(
                repo=args.repo,
                base=args.base,
                head=args.head,
                out_dir=args.out_dir,
                max_total_bytes=args.max_total_bytes,
                max_chunk_bytes=args.max_chunk_bytes,
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 1
        print(json.dumps({"ok": True, "packets": [str(p) for p in paths], "count": len(paths)}, sort_keys=True))
        return 0

    ok, summary = ingest_verdicts(args.ingest, author_family=args.author_family, min_score=args.min_score)
    if args.out_summary is not None:
        args.out_summary.parent.mkdir(parents=True, exist_ok=True)
        args.out_summary.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, sort_keys=True), file=(sys.stdout if ok else sys.stderr))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
