"""Shared helpers for the SEAM-01 fail-closed linters.

Every linter exposes ``main(argv: list[str] | None) -> int`` and exits 1 on any
violation. Helpers here never swallow a violation: anything that cannot be read
or parsed is reported as a violation (fail closed).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

ALLOWED_FAMILIES = ("anthropic", "google", "xai", "alibaba_qwen", "meta_llama", "local_open")
EVIDENCE_TAGS = ("EXECUTED_ARTIFACT", "PRIMARY_SOURCE")
ABSTENTION_CODES = ("NO_VERIFIED_DELTA", "ABSTAIN", "CANNOT_VERIFY", "PREMISE_FALSE")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

LEDGER_REL = Path("evidence_ledger") / "receipts.jsonl"
TEAM_REL = Path("contracts") / "team.yaml"
SCHEMA_REL = Path("contracts") / "epistemic-claim-receipt.v1.json"
LEASE_REL = Path("contracts") / "ttl_lease.json"

LEDGER_KEY_ENV = "VRH_LEDGER_HMAC_KEY"
COUNSEL_KEY_ENV = "VRH_COUNSEL_HMAC_KEY"


class Report:
    """Collects violations for one linter and turns them into an exit code."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.violations: list[str] = []
        self.notes: list[str] = []

    def fail(self, message: str) -> None:
        self.violations.append(message)

    def note(self, message: str) -> None:
        self.notes.append(message)

    @property
    def ok(self) -> bool:
        return not self.violations

    def finish(self) -> int:
        for note in self.notes:
            print(f"[{self.name}] note: {note}")
        for violation in self.violations:
            print(f"[{self.name}] VIOLATION: {violation}", file=sys.stderr)
        status = "PASS" if self.ok else f"FAIL ({len(self.violations)} violation(s))"
        print(f"[{self.name}] {status}")
        return 0 if self.ok else 1


def root_from(value: str | None) -> Path:
    return Path(value).resolve() if value else DEFAULT_ROOT


def parse_utc(value: Any) -> datetime:
    if not isinstance(value, str) or not UTC_RE.match(value):
        raise ValueError(f"not an ISO-8601 UTC timestamp ending in 'Z': {value!r}")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def parse_jsonl(text: str) -> list[tuple[int, Any]]:
    """Parse JSONL text; raises ValueError naming the first bad line."""
    records: list[tuple[int, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append((lineno, json.loads(line)))
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: invalid JSON ({exc.msg})") from exc
    return records


def load_ledger(root: Path, report: Report, ledger: Path | None = None) -> list[dict[str, Any]]:
    path = ledger or root / LEDGER_REL
    if not path.is_file():
        report.fail(f"evidence ledger missing: {path.as_posix()}")
        return []
    try:
        rows = parse_jsonl(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        report.fail(f"evidence ledger unreadable: {exc}")
        return []
    records = []
    for lineno, obj in rows:
        if not isinstance(obj, dict):
            report.fail(f"ledger line {lineno}: record is not a JSON object")
            continue
        records.append(obj)
    return records


def load_team(root: Path, report: Report) -> dict[str, Any]:
    path = root / TEAM_REL
    try:
        team = load_yaml(path)
    except (OSError, yaml.YAMLError) as exc:
        report.fail(f"cannot read {TEAM_REL.as_posix()}: {exc}")
        return {}
    if not isinstance(team, dict):
        report.fail(f"{TEAM_REL.as_posix()} is not a mapping")
        return {}
    return team


def canonical_bytes(record: dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hmac_hex(key: bytes, record: dict[str, Any]) -> str:
    return hmac.new(key, canonical_bytes(record), hashlib.sha256).hexdigest()


def sign_record(record: dict[str, Any], key: bytes, key_id: str) -> dict[str, Any]:
    signed = dict(record)
    signed["signature"] = {"alg": "hmac-sha256", "key_id": key_id, "value": hmac_hex(key, record)}
    return signed


def verify_signature(record: dict[str, Any], key: bytes | None) -> str | None:
    """Return None when the record carries a valid signature, else a reason."""
    if key is None:
        return "no signing key available to verify signature (fail closed)"
    sig = record.get("signature")
    if not isinstance(sig, dict):
        return "record is unsigned"
    if sig.get("alg") != "hmac-sha256":
        return f"unsupported signature alg {sig.get('alg')!r}"
    value = sig.get("value")
    if not isinstance(value, str) or not hmac.compare_digest(value, hmac_hex(key, record)):
        return "signature does not verify"
    return None


def env_key(name: str) -> bytes | None:
    value = os.environ.get(name)
    return value.encode("utf-8") if value else None


# --- token counting -------------------------------------------------------

_ENCODER: Any = None


def _encoder() -> Any:
    global _ENCODER
    if _ENCODER is None:
        import tiktoken  # imported lazily: the BPE file may need a one-time fetch

        _ENCODER = tiktoken.get_encoding("cl100k_base")
    return _ENCODER


def estimate_tokens(text: str) -> int:
    """Conservative offline estimate (never lower than a word/punct split)."""
    pieces = len(re.findall(r"\w+|[^\w\s]", text))
    return max(pieces, math.ceil(len(text) / 3))


def count_tokens(text: str) -> int:
    if os.environ.get("VRH_TOKENIZER") == "estimate":
        return estimate_tokens(text)
    try:
        return len(_encoder().encode(text, disallowed_special=()))
    except Exception:  # offline without a cached BPE file: fall back conservatively
        return estimate_tokens(text)


# --- git ------------------------------------------------------------------

def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
