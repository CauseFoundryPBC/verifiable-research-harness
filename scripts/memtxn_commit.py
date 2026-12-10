#!/usr/bin/env python3
"""External SQLite WAL transactional commit airlock (memtxn_commit)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import sqlite3
import sys
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_SCHEMA_REL = Path("contracts") / "epistemic-claim-receipt.v1.json"
FALLBACK_SCHEMA_REL = Path("tests") / "fixtures" / "receipt_schema_seam02.json"
LEDGER_REL = Path("evidence_ledger") / "receipts.jsonl"
DRAFTS_REL = Path("scratch") / "daily_drafts"
RAW_LOGS_REL = Path("scratch") / "raw_logs"
QUARANTINE_REL = Path("scratch") / "quarantine"
WAL_DB_REL = Path("evidence_ledger") / "memtxn_wal.sqlite3"

UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
MAX_TTL = timedelta(days=14)
MIN_CHUNK_SCORE = 0.75
ALLOWED_VERDICTS = frozenset({"PASS", "PREMISE_KILLED"})
TAINTED_CLASSES = frozenset({"HYPOTHESIS_DESIGN"})
TAINTED_STATUSES = frozenset({"HYPOTHESIS_ONLY", "QUARANTINED", "UNSETTLED_UPSTREAM_REVOKED", "REVOKED"})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: Any) -> datetime:
    if not isinstance(value, str) or not UTC_RE.match(value):
        raise ValueError(f"invalid UTC ISO-8601 timestamp: {value!r}")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def compute_receipt_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k not in {"receipt_hash_sha256", "signature"}}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def safe_resolve_under(base_dir: Path, rel_path: Any) -> Path:
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        raise ValueError(f"invalid relative path: {rel_path!r}")
    candidate_raw = Path(rel_path)
    if candidate_raw.is_absolute():
        raise ValueError(f"absolute path not allowed: {rel_path!r}")
    base_resolved = base_dir.resolve()
    resolved = (base_resolved / candidate_raw).resolve()
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"path escapes sandbox {base_resolved}: {rel_path!r}") from exc
    return resolved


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
            node, idx = stack[-1]
            parents = graph[node]
            if idx < len(parents):
                stack[-1] = (node, idx + 1)
                nxt = parents[idx]
                if color.get(nxt) == GREY:
                    return path[path.index(nxt) :] + [nxt]
                if color.get(nxt) == WHITE:
                    color[nxt] = GREY
                    stack.append((nxt, 0))
                    path.append(nxt)
            else:
                color[node] = BLACK
                stack.pop()
                path.pop()
    return None


def _resolve_schema_path(root: Path, schema: Path | None) -> Path:
    if schema is not None:
        return schema
    contract = root / CONTRACT_SCHEMA_REL
    if contract.is_file():
        return contract
    return root / FALLBACK_SCHEMA_REL


def _load_existing_ledger(
    ledger_path: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], dict[str, list[str]], dict[str, list[str]], set[str]]:
    claims_by_id: dict[str, dict[str, Any]] = {}
    effective_status: dict[str, str] = {}
    children_map: dict[str, list[str]] = {}
    graph: dict[str, list[str]] = {}
    superseded_ids: set[str] = set()
    if not ledger_path.is_file():
        return claims_by_id, effective_status, children_map, graph, superseded_ids
    text = ledger_path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError(f"ledger line {lineno}: expected JSON object")
        if obj.get("record_type") == "REVOCATION":
            target = obj.get("target_claim_id")
            if isinstance(target, str):
                effective_status[target] = str(obj.get("status", "UNSETTLED_UPSTREAM_REVOKED"))
            continue
        cid = obj.get("claim_id")
        if not isinstance(cid, str):
            raise ValueError(f"ledger line {lineno}: missing claim_id")
        claims_by_id[cid] = obj
        effective_status[cid] = str(obj.get("status", ""))
        parents = [p for p in (obj.get("derived_from") or []) if isinstance(p, str)]
        graph[cid] = parents
        for p in parents:
            children_map.setdefault(p, []).append(cid)
        if obj.get("abstention_code") == "PREMISE_FALSE" and isinstance(obj.get("supersedes_claim_id"), str):
            superseded_ids.add(obj["supersedes_claim_id"])
    return claims_by_id, effective_status, children_map, graph, superseded_ids


def _validate_individual(
    receipt: dict[str, Any],
    validator: Draft202012Validator,
    raw_logs_dir: Path,
) -> list[str]:
    errors: list[str] = []
    for err in sorted(validator.iter_errors(receipt), key=lambda e: list(e.path)):
        loc = "/".join(str(p) for p in err.path) or "<root>"
        errors.append(f"schema violation at {loc}: {err.message}")

    author = receipt.get("author_model_family")
    audit = receipt.get("critic_audit") if isinstance(receipt.get("critic_audit"), dict) else {}
    critic = audit.get("critic_model_family")
    if author and critic and author == critic:
        errors.append(f"author_model_family == critic_model_family ({author!r})")
    if audit.get("blinded_input") is not True:
        errors.append("critic_audit.blinded_input must be True")
    score = audit.get("chunk_min_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(float(score)) or float(score) < MIN_CHUNK_SCORE:
        errors.append(f"critic_audit.chunk_min_score must be >= {MIN_CHUNK_SCORE} (got {score!r})")
    if audit.get("test_gaming_detected") is not False:
        errors.append("critic_audit.test_gaming_detected must be False")
    if audit.get("verdict") not in ALLOWED_VERDICTS:
        errors.append(f"critic_audit.verdict must be in {sorted(ALLOWED_VERDICTS)} (got {audit.get('verdict')!r})")

    try:
        created = parse_utc(receipt.get("created_at_utc"))
        expires = parse_utc(receipt.get("ttl_expires_at_utc"))
        delta = expires - created
        if not (timedelta(0) < delta <= MAX_TTL):
            errors.append(f"TTL delta out of (0, 14d]: {delta}")
    except ValueError as exc:
        errors.append(str(exc))

    declared_hash = receipt.get("receipt_hash_sha256")
    expected_hash = compute_receipt_hash(receipt)
    if not isinstance(declared_hash, str) or not hmac.compare_digest(declared_hash, expected_hash):
        errors.append("receipt_hash_sha256 does not match canonical sorted-JSON SHA-256")

    ev_class = receipt.get("evidence_class")
    status = receipt.get("status")
    if ev_class == "HYPOTHESIS_DESIGN" or status == "HYPOTHESIS_ONLY" or receipt.get("caller_marked_inference") is True:
        errors.append("HYPOTHESIS_OR_INFERENCE_AUTO_QUARANTINE: hypothesis/inference cannot be promoted")

    witness = receipt.get("witness") if isinstance(receipt.get("witness"), dict) else {}
    if ev_class == "PRIMARY_SOURCE":
        try:
            snap_path = safe_resolve_under(raw_logs_dir, witness.get("raw_log_path"))
            if not snap_path.is_file():
                errors.append(f"PRIMARY_SOURCE snapshot missing: {snap_path}")
            else:
                snap_bytes = snap_path.read_bytes()
                snap_sha = hashlib.sha256(snap_bytes).hexdigest()
                if not hmac.compare_digest(snap_sha, str(witness.get("snapshot_sha256", ""))):
                    errors.append("PRIMARY_SOURCE snapshot_sha256 mismatch")
                quote = witness.get("verbatim_quote")
                if not isinstance(quote, str) or not quote:
                    errors.append("PRIMARY_SOURCE verbatim_quote missing or empty")
                elif quote not in snap_bytes.decode("utf-8", errors="replace"):
                    errors.append("PRIMARY_SOURCE verbatim_quote not found verbatim in raw snapshot")
        except ValueError as exc:
            errors.append(f"PRIMARY_SOURCE witness invalid: {exc}")
    elif ev_class == "EXECUTED_ARTIFACT":
        try:
            out_path = safe_resolve_under(raw_logs_dir, witness.get("stdout_path"))
            if not out_path.is_file():
                errors.append(f"EXECUTED_ARTIFACT stdout file missing: {out_path}")
            else:
                out_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
                if not hmac.compare_digest(out_sha, str(witness.get("stdout_sha256", ""))):
                    errors.append("EXECUTED_ARTIFACT stdout_sha256 mismatch")
            exit_code = witness.get("command_exit_code")
            if isinstance(exit_code, bool) or exit_code != 0:
                errors.append(f"EXECUTED_ARTIFACT command_exit_code must be 0 (got {exit_code!r})")
        except ValueError as exc:
            errors.append(f"EXECUTED_ARTIFACT witness invalid: {exc}")

    return errors


def _validate_lineage(
    receipt: dict[str, Any],
    claims_by_id: dict[str, dict[str, Any]],
    effective_status: dict[str, str],
    superseded_ids: set[str],
) -> list[str]:
    errors: list[str] = []
    parents = receipt.get("derived_from")
    if isinstance(parents, list):
        for p in parents:
            if not isinstance(p, str) or p not in claims_by_id:
                errors.append(f"derived_from cites unknown claim {p!r}")
                continue
            up = claims_by_id[p]
            up_status = effective_status.get(p, up.get("status", ""))
            if up.get("evidence_class") in TAINTED_CLASSES or up_status in TAINTED_STATUSES or p in superseded_ids:
                errors.append(
                    f"lineage taint: cites {p} ({up.get('evidence_class')}/{up_status})"
                )

    if receipt.get("abstention_code") == "PREMISE_FALSE" and receipt.get("supersedes_claim_id"):
        sup = receipt["supersedes_claim_id"]
        if sup not in claims_by_id:
            errors.append(f"supersedes_claim_id cites unknown claim {sup!r}")

    return errors


def _collect_transitive_descendants(root_id: str, children_map: dict[str, list[str]]) -> list[str]:
    visited: set[str] = set()
    ordered: list[str] = []
    q: deque[str] = deque(sorted(children_map.get(root_id, [])))
    while q:
        curr = q.popleft()
        if curr in visited:
            continue
        visited.add(curr)
        ordered.append(curr)
        for nxt in sorted(children_map.get(curr, [])):
            if nxt not in visited:
                q.append(nxt)
    return ordered


def _quarantine_failed(
    quarantine_dir: Path,
    candidate_records: list[tuple[Path, Any]],
    report: dict[str, Any],
    remove_from_drafts: bool,
) -> None:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    for idx, (src_path, raw_obj) in enumerate(candidate_records):
        stem = src_path.stem or f"candidate_{idx}"
        q_cand = quarantine_dir / f"{stem}.json"
        if src_path.is_file():
            shutil.copy2(src_path, q_cand)
            if remove_from_drafts:
                src_path.unlink()
        else:
            q_cand.write_text(json.dumps(raw_obj, indent=2, sort_keys=True), encoding="utf-8")
        q_rep = quarantine_dir / f"{stem}.rejection.json"
        q_rep.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    if not candidate_records:
        (quarantine_dir / f"{report['txn_id']}.rejection.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )


def commit_candidates(
    root: Path,
    drafts_dir: Path | None = None,
    ledger_path: Path | None = None,
    raw_logs_dir: Path | None = None,
    quarantine_dir: Path | None = None,
    wal_db_path: Path | None = None,
    schema_path: Path | None = None,
    candidate_paths: list[Path] | None = None,
) -> tuple[bool, dict[str, Any]]:
    root = root.resolve()
    drafts_dir = drafts_dir or (root / DRAFTS_REL)
    ledger_path = ledger_path or (root / LEDGER_REL)
    raw_logs_dir = raw_logs_dir or (root / RAW_LOGS_REL)
    quarantine_dir = quarantine_dir or (root / QUARANTINE_REL)
    wal_db_path = wal_db_path or (root / WAL_DB_REL)
    resolved_schema = _resolve_schema_path(root, schema_path)

    candidates = list(candidate_paths) if candidate_paths is not None else (
        sorted(drafts_dir.glob("*.json")) if drafts_dir.is_dir() else []
    )
    remove_drafts_on_fail = candidate_paths is None
    if not candidates:
        return True, {"committed": 0, "revocations": 0, "claim_ids": []}

    preimage_existed = ledger_path.is_file()
    preimage_bytes = ledger_path.read_bytes() if preimage_existed else None
    preimage_sha256 = hashlib.sha256(preimage_bytes or b"").hexdigest()

    txn_id = f"TXN-{uuid.uuid4().hex[:12]}"
    started_at = utc_now_iso()
    wal_db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(wal_db_path), isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS memtxn_wal ("
        "txn_id TEXT PRIMARY KEY, started_at_utc TEXT NOT NULL, preimage_sha256 TEXT NOT NULL, "
        "status TEXT NOT NULL, promoted_ids TEXT NOT NULL, error_detail TEXT NOT NULL)"
    )
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "INSERT INTO memtxn_wal(txn_id, started_at_utc, preimage_sha256, status, promoted_ids, error_detail) "
        "VALUES (?, ?, ?, 'PENDING', '[]', '')",
        (txn_id, started_at, preimage_sha256),
    )

    loaded_records: list[tuple[Path, Any]] = []
    all_errors: list[dict[str, Any]] = []
    appended_records: list[dict[str, Any]] = []
    promoted_ids: list[str] = []
    revocation_ids: list[str] = []

    try:
        schema_obj = json.loads(resolved_schema.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema_obj)
        validator = Draft202012Validator(schema_obj)
        claims_by_id, effective_status, children_map, graph, superseded_ids = _load_existing_ledger(ledger_path)

        parsed_batch: list[tuple[Path, dict[str, Any], str]] = []
        batch_ids: set[str] = set()
        for cand_path in candidates:
            try:
                raw_obj = json.loads(cand_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                loaded_records.append((cand_path, None))
                all_errors.append({"file": str(cand_path), "errors": [f"unreadable JSON: {exc}"]})
                continue
            loaded_records.append((cand_path, raw_obj))
            if not isinstance(raw_obj, dict):
                all_errors.append({"file": str(cand_path), "errors": ["candidate must be a JSON object"]})
                continue

            cid = str(raw_obj.get("claim_id", cand_path.name))
            errs = _validate_individual(raw_obj, validator, raw_logs_dir)
            if cid in claims_by_id or cid in batch_ids:
                errs.append(f"duplicate claim_id: {cid}")
            batch_ids.add(cid)
            if errs:
                all_errors.append({"file": str(cand_path), "claim_id": cid, "errors": errs})
                continue
            parsed_batch.append((cand_path, raw_obj, cid))

        if all_errors:
            raise ValueError(json.dumps(all_errors))

        for _, raw_obj, cid in parsed_batch:
            claims_by_id[cid] = raw_obj
            effective_status[cid] = str(raw_obj.get("status", ""))
            parents = [p for p in (raw_obj.get("derived_from") or []) if isinstance(p, str)]
            graph[cid] = parents
            for p in parents:
                children_map.setdefault(p, []).append(cid)

        cycle = find_cycle(graph)
        if cycle:
            all_errors.append({
                "file": str(parsed_batch[0][0]),
                "claim_id": parsed_batch[0][2],
                "errors": ["derived_from cycle detected: " + " -> ".join(cycle)],
            })

        for cand_path, raw_obj, cid in parsed_batch:
            errs = _validate_lineage(raw_obj, claims_by_id, effective_status, superseded_ids)
            if errs:
                all_errors.append({"file": str(cand_path), "claim_id": cid, "errors": errs})

        if all_errors:
            raise ValueError(json.dumps(all_errors))

        for cand_path, raw_obj, cid in parsed_batch:
            appended_records.append(raw_obj)
            promoted_ids.append(cid)
            if raw_obj.get("abstention_code") == "PREMISE_FALSE" and raw_obj.get("supersedes_claim_id"):
                sup_id = raw_obj["supersedes_claim_id"]
                superseded_ids.add(sup_id)
                for desc in _collect_transitive_descendants(sup_id, children_map):
                    rev_id = f"REV-{cid}-{desc}"
                    rev_body: dict[str, Any] = {
                        "record_type": "REVOCATION",
                        "revocation_id": rev_id,
                        "target_claim_id": desc,
                        "revoked_by_claim_id": cid,
                        "root_superseded_claim_id": sup_id,
                        "status": "UNSETTLED_UPSTREAM_REVOKED",
                        "created_at_utc": raw_obj["created_at_utc"],
                    }
                    rev_body["receipt_hash_sha256"] = compute_receipt_hash(rev_body)
                    appended_records.append(rev_body)
                    revocation_ids.append(desc)
                    effective_status[desc] = "UNSETTLED_UPSTREAM_REVOKED"

        for cand_path, raw_obj, cid in parsed_batch:
            errs = _validate_lineage(raw_obj, claims_by_id, effective_status, superseded_ids)
            if errs:
                all_errors.append({"file": str(cand_path), "claim_id": cid, "errors": errs})

        if all_errors:
            raise ValueError(json.dumps(all_errors))

        buf = bytearray(preimage_bytes or b"")
        if buf and not buf.endswith(b"\n"):
            buf.extend(b"\n")
        for rec in appended_records:
            buf.extend((json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8"))

        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = ledger_path.parent / f".{ledger_path.name}.{txn_id}.tmp"
        with open(tmp_path, "wb") as fh:
            fh.write(buf)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, ledger_path)

        conn.execute(
            "UPDATE memtxn_wal SET status = 'COMMITTED', promoted_ids = ? WHERE txn_id = ?",
            (json.dumps(promoted_ids), txn_id),
        )
        conn.execute("COMMIT")

        if remove_drafts_on_fail:
            committed_dir = drafts_dir / "committed"
            committed_dir.mkdir(parents=True, exist_ok=True)
            for cand_path in candidates:
                if cand_path.is_file():
                    shutil.move(str(cand_path), str(committed_dir / cand_path.name))

        return True, {
            "txn_id": txn_id,
            "committed": len(promoted_ids),
            "revocations": len(revocation_ids),
            "claim_ids": promoted_ids,
            "revoked_descendants": revocation_ids,
        }
    except Exception as exc:
        conn.execute("ROLLBACK")
        if preimage_existed:
            assert ledger_path.read_bytes() == preimage_bytes, "rollback preimage verification failed"
        else:
            assert not ledger_path.exists(), "rollback non-existence verification failed"

        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR REPLACE INTO memtxn_wal(txn_id, started_at_utc, preimage_sha256, status, promoted_ids, error_detail) "
            "VALUES (?, ?, ?, 'ROLLED_BACK', '[]', ?)",
            (txn_id, started_at, preimage_sha256, str(exc)),
        )
        conn.execute("COMMIT")
        errors_payload = all_errors if all_errors else [{"file": "<transaction>", "errors": [str(exc)]}]
        report = {
            "txn_id": txn_id,
            "timestamp_utc": utc_now_iso(),
            "preimage_sha256": preimage_sha256,
            "rollback_verified": True,
            "errors": errors_payload,
        }
        _quarantine_failed(quarantine_dir, loaded_records, report, remove_drafts_on_fail)
        return False, report
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="External WAL transactional commit airlock")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--drafts-dir", type=Path, default=None)
    parser.add_argument("--ledger", type=Path, default=None)
    parser.add_argument("--raw-logs-dir", type=Path, default=None)
    parser.add_argument("--quarantine-dir", type=Path, default=None)
    parser.add_argument("--wal-db", type=Path, default=None)
    parser.add_argument("--schema", type=Path, default=None)
    parser.add_argument("--candidate", action="append", type=Path, default=None)
    args = parser.parse_args(argv)
    ok, result = commit_candidates(
        root=args.root,
        drafts_dir=args.drafts_dir,
        ledger_path=args.ledger,
        raw_logs_dir=args.raw_logs_dir,
        quarantine_dir=args.quarantine_dir,
        wal_db_path=args.wal_db,
        schema_path=args.schema,
        candidate_paths=args.candidate,
    )
    stream = sys.stdout if ok else sys.stderr
    print(json.dumps(result, sort_keys=True), file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
