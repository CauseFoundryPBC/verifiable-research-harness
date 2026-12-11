"""SEAM-01 linter tests.

Each of the ten linters gets clean (negative-control) runs that must pass and a
catalog of synthetic violations that must all be caught (exit 1). The catalog is
partly generated from ``random.Random(SEED)`` so the cases are reproducible.
``test_synthetic_violation_catch_rate_is_100_percent`` runs the whole catalog
and fails, listing every miss, unless the catch rate is exactly 100%.
"""

from __future__ import annotations

import io
import json
import random
import re
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest

SEED = 42
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_cross_family  # noqa: E402
import check_diff_chunk_budget  # noqa: E402
import check_memory_airlock  # noqa: E402
import guard_ip_novelty  # noqa: E402
import init_research_workspace  # noqa: E402
import lint_abstention_contract  # noqa: E402
import lint_canonical_ceiling  # noqa: E402
import lint_epistemic_tags  # noqa: E402
import lint_lineage_dag  # noqa: E402
import lint_mcp_a2a  # noqa: E402
import lint_ttl_deadman  # noqa: E402
import run_epistemic_linters  # noqa: E402
import vrh_common  # noqa: E402

KEY = "test-ledger-key"
COUNSEL_KEY = "test-counsel-key"
NOW = "2026-12-10T23:00:00Z"
LEDGER = Path("evidence_ledger") / "receipts.jsonl"
STATE = Path("canonical") / "00_STATE.md"
TEAM = Path("contracts") / "team.yaml"
LEASE = Path("contracts") / "ttl_lease.json"
SCHEMA = Path("contracts") / "epistemic-claim-receipt.v1.json"
GATE = Path(".github") / "workflows" / "epistemic-verification-gate.yml"
COPY = ("contracts", "canonical", "evidence_ledger", ".github", "pyproject.toml", ".gitattributes")
ENV_VARS = (
    "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY", "OPENAI_API_KEY",
    "VRH_LEDGER_HMAC_KEY", "VRH_COUNSEL_HMAC_KEY", "VRH_ACTOR", "VRH_AIRLOCK_BASE", "VRH_TOKENIZER",
)


# --- fixtures and builders ------------------------------------------------

def git_run(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=seam01", "-c", "user.email=seam01@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def append(path: Path, text: str) -> None:
    write(path, path.read_text(encoding="utf-8") + text)


def build_ws(base: Path) -> Path:
    ws = base / "ws"
    ws.mkdir(parents=True)
    for name in COPY:
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, ws / name)
        else:
            shutil.copy2(src, ws / name)
    git_run(ws, "init", "-q", "-b", "main")
    git_run(ws, "add", "-A")
    git_run(ws, "commit", "-q", "-m", "seed")
    return ws


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    return build_ws(tmp_path)


def receipt(cid: str, cls: str = "EXECUTED_ARTIFACT", status: str = "SETTLED",
            parents: tuple[str, ...] = (), author: str = "anthropic", critic: str = "google",
            payload: str = "Assess whether the cited command output supports the claim.",
            sign: bool = True, **override: object) -> dict:
    witness = {
        "EXECUTED_ARTIFACT": {
            "git_commit_sha": "a" * 40, "command": "pytest -q", "command_exit_code": 0,
            "stdout_sha256": "b" * 64, "metric_kind": "OBSERVED_TOOL_METRIC",
        },
        "PRIMARY_SOURCE": {
            "source_url": "https://example.org/statute", "retrieved_at_utc": "2026-12-09T10:00:00Z",
            "verbatim_quote": "This Act takes effect on the stated date.", "snapshot_sha256": "c" * 64,
        },
        "HYPOTHESIS_DESIGN": {"metric_kind": "ESTIMATED_TARGET_UNVERIFIED", "design_rationale": "target"},
    }[cls]
    rec: dict = {
        "schema_version": "epistemic-claim-receipt.v1",
        "claim_id": cid,
        "claim_text": "synthetic claim",
        "evidence_class": cls,
        "status": status,
        "created_at_utc": "2026-12-09T12:00:00Z",
        "author_model_family": author,
        "derived_from": list(parents),
        "source_witness": witness,
        "critic_audit": {
            "critic_model_family": critic,
            "critic": {"mcp_tools": {"read": ["fs.read"], "write": []}},
            "blinded_input": True,
            "critic_payload": payload,
            "verdict": "PASS",
            "scores": {"faithfulness": 0.9},
        },
        "provenance_anchor": {"ledger_seq": 0, "prev_receipt_sha256": None,
                              "anchored_at_utc": "2026-12-09T12:00:01Z"},
    }
    rec.update(override)
    return vrh_common.sign_record(rec, KEY.encode(), "test") if sign else rec


def set_ledger(ws: Path, records: list) -> None:
    write(ws / LEDGER, "".join(r if isinstance(r, str) else json.dumps(r) + "\n" for r in records))


def edit(ws: Path, rel: Path, old: str, new: str) -> None:
    text = (ws / rel).read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {rel}"
    write(ws / rel, text.replace(old, new))


def run(fn: Callable[[list[str]], int], ws: Path, *extra: str) -> int:
    return fn(["--root", str(ws), *extra])


def make_tar(path: Path, members: list[tarfile.TarInfo]) -> Path:
    with tarfile.open(path, "w") as tar:
        for info in members:
            data = b"x" * info.size if info.isfile() else None
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return path


def tinfo(name: str, kind: bytes = tarfile.REGTYPE, size: int = 1, linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = size if kind == tarfile.REGTYPE else 0
    info.linkname = linkname
    return info


SERVER_OK = '''
from mcp.server import Server

def validate(claims, issuer, audience, now):
    if claims["iss"] != issuer or audience not in claims["aud"] or claims["exp"] <= now:
        raise PermissionError("bad token")
    return claims

def bind(user_id, scope_fingerprint, handle):
    return (user_id, scope_fingerprint, handle)
'''

SCHEDULED_NO_TTL = """
name: nightly
on:
  schedule:
    - cron: "0 3 * * *"
jobs:
  work:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


# --- the synthetic violation catalog -------------------------------------

Case = tuple[str, str, Callable[[Path, pytest.MonkeyPatch], int]]
CASES: list[Case] = []


def case(linter: str, name: str):
    def deco(fn: Callable[[Path, pytest.MonkeyPatch], int]):
        CASES.append((linter, name, fn))
        return fn
    return deco


RNG = random.Random(SEED)
TRIGGERS = ["benchmarked", "deployed", "verified", "measured", "observed", "empirical",
            "live shadow", "p99", "latency settled", "zero drops"]


def _rand_case(word: str) -> str:
    return "".join(c.upper() if RNG.random() < 0.5 else c for c in word)


# 1. lint_epistemic_tags
for _word in TRIGGERS:
    _variant = _rand_case(_word)

    def _trigger(ws: Path, mp: pytest.MonkeyPatch, v: str = _variant) -> int:
        append(ws / STATE, f"\n- The pipeline was {v} last week.\n")
        return run(lint_epistemic_tags.main, ws)

    CASES.append(("lint_epistemic_tags", f"untagged trigger {_variant!r}", _trigger))


@case("lint_epistemic_tags", "bare tag without claim id")
def _(ws, mp):
    append(ws / STATE, "\n- Throughput measured at 3x [EXECUTED_ARTIFACT].\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "tag cites receipt absent from ledger")
def _(ws, mp):
    append(ws / STATE, "\n- Throughput measured at 3x [EXECUTED_ARTIFACT:CLM-GHOST-1].\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "tag class differs from receipt class")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-SRC-1", "PRIMARY_SOURCE")])
    append(ws / STATE, "\n- Throughput measured at 3x [EXECUTED_ARTIFACT:CLM-SRC-1].\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "receipt is quarantined, not settled")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-RUN-1", status="QUARANTINED")])
    append(ws / STATE, "\n- Throughput measured at 3x [EXECUTED_ARTIFACT:CLM-RUN-1].\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "backed tag two lines away is not adjacent")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-RUN-1")])
    append(ws / STATE, "\n- Latency p99 is 40 ms.\n- filler\n- [EXECUTED_ARTIFACT:CLM-RUN-1]\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "trigger in nested canonical file")
def _(ws, mp):
    write(ws / "canonical" / "notes" / "deep.md", "# Deep\n\nEmpirical gains everywhere.\n")
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "ledger is corrupt")
def _(ws, mp):
    set_ledger(ws, ["{not json\n"])
    return run(lint_epistemic_tags.main, ws)


@case("lint_epistemic_tags", "canonical directory missing")
def _(ws, mp):
    shutil.rmtree(ws / "canonical")
    return run(lint_epistemic_tags.main, ws)


# 2. check_cross_family
@case("check_cross_family", "author and critic share a family")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-RUN-1", author="xai", critic="xai")])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "critic has write tools")
def _(ws, mp):
    r = receipt("CLM-RUN-1", sign=False)
    r["critic_audit"]["critic"]["mcp_tools"]["write"] = ["fs.write"]
    set_ledger(ws, [r])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "critic tools block missing")
def _(ws, mp):
    r = receipt("CLM-RUN-1", sign=False)
    del r["critic_audit"]["critic"]
    set_ledger(ws, [r])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "input not blinded")
def _(ws, mp):
    r = receipt("CLM-RUN-1", sign=False)
    r["critic_audit"]["blinded_input"] = "true"
    set_ledger(ws, [r])
    return run(check_cross_family.main, ws)


for _term in RNG.sample(["Claude", "anthropic", "Gemini", "Google DeepMind", "GPT-5", "OpenAI",
                         "Grok", "xAI", "Opus", "Sonnet", "Fable", "Neon", "Hydrogen"], 6):
    def _leak(ws: Path, mp: pytest.MonkeyPatch, t: str = _term) -> int:
        set_ledger(ws, [receipt("CLM-RUN-1", payload=f"Draft written by {t}; please review.")])
        return run(check_cross_family.main, ws)

    CASES.append(("check_cross_family", f"payload leaks {_term!r}", _leak))


@case("check_cross_family", "critic payload missing")
def _(ws, mp):
    r = receipt("CLM-RUN-1", sign=False)
    del r["critic_audit"]["critic_payload"]
    set_ledger(ws, [r])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "disallowed author family")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-RUN-1", author="openai")])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "critic_audit missing")
def _(ws, mp):
    r = receipt("CLM-RUN-1", sign=False)
    del r["critic_audit"]
    set_ledger(ws, [r])
    return run(check_cross_family.main, ws)


@case("check_cross_family", "team contract drops cross-family requirement")
def _(ws, mp):
    edit(ws, TEAM, "require_cross_family_critic: true", "require_cross_family_critic: false")
    return run(check_cross_family.main, ws)


@case("check_cross_family", "audit file record not an object")
def _(ws, mp):
    write(ws / "audit.jsonl", "[1, 2]\n")
    return run(check_cross_family.main, ws, "--audit-file", str(ws / "audit.jsonl"))


# 3. lint_canonical_ceiling
@case("lint_canonical_ceiling", "token ceiling exceeded")
def _(ws, mp):
    words = " ".join(RNG.choice(["alpha", "beta", "gamma", "delta", "kappa"]) + str(RNG.randrange(999))
                     for _ in range(4500))
    write(ws / "canonical" / "10_BULK.md", f"# Bulk\n\n{words}\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "timestamp goes backwards")
def _(ws, mp):
    append(ws / STATE, "\n- 2026-12-01T00:00:00Z: late entry.\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "non-UTC offset timestamp")
def _(ws, mp):
    append(ws / STATE, "\n- 2026-12-11T00:00:00+02:00: offset entry.\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "naive timestamp without Z")
def _(ws, mp):
    append(ws / STATE, "\n- 2026-12-11T00:00:00: naive entry.\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "duplicate H2 header")
def _(ws, mp):
    append(ws / STATE, "\n## Log\n\nAgain.\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "duplicate H3 header differing only in case")
def _(ws, mp):
    append(ws / STATE, "\n### Detail\n\nx\n\n### DETAIL\n\ny\n")
    return run(lint_canonical_ceiling.main, ws)


@case("lint_canonical_ceiling", "no canonical markdown")
def _(ws, mp):
    (ws / STATE).unlink()
    return run(lint_canonical_ceiling.main, ws)


# 4. check_memory_airlock
def _airlock(ws: Path, actor: str = "agent", base: str = "HEAD") -> int:
    return run(check_memory_airlock.main, ws, "--base", base, "--actor", actor)


@case("check_memory_airlock", "harvester edits canonical")
def _(ws, mp):
    append(ws / STATE, "\n- harvested note\n")
    return _airlock(ws, "harvester")


@case("check_memory_airlock", "harvester appends signed receipt")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    set_ledger(ws, [receipt("CLM-RUN-1")])
    return _airlock(ws, "harvester")


@case("check_memory_airlock", "harvester adds new ledger file")
def _(ws, mp):
    write(ws / "evidence_ledger" / "side.jsonl", "{}\n")
    return _airlock(ws, "harvester")


@case("check_memory_airlock", "unsigned append")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    set_ledger(ws, [receipt("CLM-RUN-1", sign=False)])
    return _airlock(ws)


@case("check_memory_airlock", "tampered signed append")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    r = receipt("CLM-RUN-1")
    r["claim_text"] = "edited after signing"
    set_ledger(ws, [r])
    return _airlock(ws)


@case("check_memory_airlock", "wrong signature algorithm")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    r = receipt("CLM-RUN-1")
    r["signature"]["alg"] = "none"
    set_ledger(ws, [r])
    return _airlock(ws)


@case("check_memory_airlock", "no verification key (fail closed)")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-RUN-1")])
    return _airlock(ws)


@case("check_memory_airlock", "appended line is not JSON")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    set_ledger(ws, ["oops\n"])
    return _airlock(ws)


@case("check_memory_airlock", "appended line is a JSON array")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    set_ledger(ws, ["[1]\n"])
    return _airlock(ws)


def _commit_one(ws: Path) -> None:
    set_ledger(ws, [receipt("CLM-RUN-1")])
    git_run(ws, "add", "-A")
    git_run(ws, "commit", "-q", "-m", "ledger")


@case("check_memory_airlock", "existing ledger line rewritten")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    _commit_one(ws)
    set_ledger(ws, [receipt("CLM-RUN-1", claim_text="rewritten")])
    return _airlock(ws)


@case("check_memory_airlock", "ledger truncated")
def _(ws, mp):
    mp.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    _commit_one(ws)
    set_ledger(ws, [])
    return _airlock(ws)


@case("check_memory_airlock", "ledger deleted")
def _(ws, mp):
    (ws / LEDGER).unlink()
    return _airlock(ws)


@case("check_memory_airlock", "merkle checkpoint modified")
def _(ws, mp):
    write(ws / "evidence_ledger" / "merkle_checkpoints" / "cp-0001.json", '{"root": "aa"}\n')
    git_run(ws, "add", "-A")
    git_run(ws, "commit", "-q", "-m", "checkpoint")
    write(ws / "evidence_ledger" / "merkle_checkpoints" / "cp-0001.json", '{"root": "bb"}\n')
    return _airlock(ws)


@case("check_memory_airlock", "merkle checkpoint deleted")
def _(ws, mp):
    (ws / "evidence_ledger" / "merkle_checkpoints" / ".gitkeep").unlink()
    return _airlock(ws)


@case("check_memory_airlock", "unknown base revision")
def _(ws, mp):
    return _airlock(ws, base="no-such-rev")


# 5. lint_lineage_dag
def _hyp(cid: str, status: str = "HYPOTHESIS_ONLY") -> dict:
    return receipt(cid, "HYPOTHESIS_DESIGN", status)


@case("lint_lineage_dag", "two-node cycle")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-A-1", parents=("CLM-B-1",)), receipt("CLM-B-1", parents=("CLM-A-1",))])
    return run(lint_lineage_dag.main, ws)


@case("lint_lineage_dag", "self cycle")
def _(ws, mp):
    set_ledger(ws, [_hyp("CLM-A-1") | {"derived_from": ["CLM-A-1"]}])
    return run(lint_lineage_dag.main, ws)


@case("lint_lineage_dag", "seeded random long cycle")
def _(ws, mp):
    ids = [f"CLM-N-{i}" for i in range(12)]
    order = ids[:]
    random.Random(SEED).shuffle(order)
    recs = [_hyp(order[i]) | {"derived_from": [order[(i + 1) % len(order)]]} for i in range(len(order))]
    set_ledger(ws, recs)
    return run(lint_lineage_dag.main, ws)


@case("lint_lineage_dag", "unknown parent")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-A-1", parents=("CLM-MISSING-1",))])
    return run(lint_lineage_dag.main, ws)


for _cls, _status in [("HYPOTHESIS_DESIGN", "HYPOTHESIS_ONLY"), ("HYPOTHESIS_DESIGN", "ABSTAIN"),
                      ("EXECUTED_ARTIFACT", "QUARANTINED"), ("PRIMARY_SOURCE", "UNSETTLED_UPSTREAM_REVOKED")]:
    for _child in ("EXECUTED_ARTIFACT", "PRIMARY_SOURCE"):
        def _taint(ws: Path, mp: pytest.MonkeyPatch, c=_cls, s=_status, ch=_child) -> int:
            set_ledger(ws, [receipt("CLM-UP-1", c, s), receipt("CLM-DOWN-1", ch, parents=("CLM-UP-1",))])
            return run(lint_lineage_dag.main, ws)

        CASES.append(("lint_lineage_dag", f"{_child} cites {_cls}/{_status}", _taint))


_SCHEMA_BREAKS: list[tuple[str, Callable[[], dict]]] = [
    ("exit code non-zero", lambda: receipt("CLM-A-1", sign=False) | {
        "source_witness": receipt("CLM-A-1")["source_witness"] | {"command_exit_code": 1}}),
    ("short commit sha", lambda: receipt("CLM-A-1", sign=False) | {
        "source_witness": receipt("CLM-A-1")["source_witness"] | {"git_commit_sha": "abc123"}}),
    ("stdout hash not hex", lambda: receipt("CLM-A-1", sign=False) | {
        "source_witness": receipt("CLM-A-1")["source_witness"] | {"stdout_sha256": "Z" * 64}}),
    ("executed metric is estimated", lambda: receipt("CLM-A-1", sign=False) | {
        "source_witness": receipt("CLM-A-1")["source_witness"] | {"metric_kind": "ESTIMATED_TARGET_UNVERIFIED"}}),
    ("quote under 10 chars", lambda: receipt("CLM-P-1", "PRIMARY_SOURCE", sign=False) | {
        "source_witness": receipt("CLM-P-1", "PRIMARY_SOURCE")["source_witness"] | {"verbatim_quote": "short"}}),
    ("source url not https", lambda: receipt("CLM-P-1", "PRIMARY_SOURCE", sign=False) | {
        "source_witness": receipt("CLM-P-1", "PRIMARY_SOURCE")["source_witness"] | {"source_url": "ftp://x"}}),
    ("primary source missing snapshot", lambda: receipt("CLM-P-1", "PRIMARY_SOURCE", sign=False) | {
        "source_witness": {k: v for k, v in receipt("CLM-P-1", "PRIMARY_SOURCE")["source_witness"].items()
                           if k != "snapshot_sha256"}}),
    ("hypothesis marked settled", lambda: receipt("CLM-H-1", "HYPOTHESIS_DESIGN", "SETTLED", sign=False)),
    ("hypothesis metric observed", lambda: receipt("CLM-H-1", "HYPOTHESIS_DESIGN", "ABSTAIN", sign=False) | {
        "source_witness": {"metric_kind": "OBSERVED_TOOL_METRIC"}}),
    ("extra root property", lambda: receipt("CLM-A-1", sign=False) | {"confidence": "high"}),
    ("bad claim id", lambda: receipt("claim-1", sign=False)),
    ("non-UTC created_at", lambda: receipt("CLM-A-1", sign=False) | {"created_at_utc": "2026-12-09T12:00:00+01:00"}),
    ("unknown evidence class", lambda: receipt("CLM-A-1", sign=False) | {"evidence_class": "VIBES"}),
]
for _label, _make in _SCHEMA_BREAKS:
    def _schema(ws: Path, mp: pytest.MonkeyPatch, mk=_make) -> int:
        set_ledger(ws, [mk()])
        return run(lint_lineage_dag.main, ws)

    CASES.append(("lint_lineage_dag", f"schema: {_label}", _schema))


@case("lint_lineage_dag", "duplicate claim id")
def _(ws, mp):
    set_ledger(ws, [receipt("CLM-A-1"), receipt("CLM-A-1")])
    return run(lint_lineage_dag.main, ws)


@case("lint_lineage_dag", "ledger missing")
def _(ws, mp):
    (ws / LEDGER).unlink()
    return run(lint_lineage_dag.main, ws)


@case("lint_lineage_dag", "schema contract missing")
def _(ws, mp):
    (ws / SCHEMA).unlink()
    return run(lint_lineage_dag.main, ws)


# 6. lint_abstention_contract
@case("lint_abstention_contract", "threshold below 0.75")
def _(ws, mp):
    edit(ws, TEAM, "confidence_threshold_t: 0.75", "confidence_threshold_t: 0.5")
    return run(lint_abstention_contract.main, ws)


@case("lint_abstention_contract", "threshold of 1 (division by zero)")
def _(ws, mp):
    edit(ws, TEAM, "confidence_threshold_t: 0.75", "confidence_threshold_t: 1.0")
    return run(lint_abstention_contract.main, ws)


@case("lint_abstention_contract", "threshold not a number")
def _(ws, mp):
    edit(ws, TEAM, "confidence_threshold_t: 0.75", 'confidence_threshold_t: "high"')
    return run(lint_abstention_contract.main, ws)


for _pen in sorted(RNG.uniform(-2.99, 0.5) for _ in range(4)):
    def _penalty(ws: Path, mp: pytest.MonkeyPatch, p: float = _pen) -> int:
        edit(ws, TEAM, "wrong_answer_penalty: -3.0", f"wrong_answer_penalty: {p:.3f}")
        return run(lint_abstention_contract.main, ws)

    CASES.append(("lint_abstention_contract", f"penalty {_pen:.3f} too lenient", _penalty))


@case("lint_abstention_contract", "penalty is a boolean")
def _(ws, mp):
    edit(ws, TEAM, "wrong_answer_penalty: -3.0", "wrong_answer_penalty: true")
    return run(lint_abstention_contract.main, ws)


@case("lint_abstention_contract", "abstention rewarded")
def _(ws, mp):
    edit(ws, TEAM, "abstain_reward: 0.0", "abstain_reward: 0.5")
    return run(lint_abstention_contract.main, ws)


for _code in ("NO_VERIFIED_DELTA", "ABSTAIN", "CANNOT_VERIFY", "PREMISE_FALSE"):
    def _enum(ws: Path, mp: pytest.MonkeyPatch, c: str = _code) -> int:
        schema = json.loads((ws / SCHEMA).read_text(encoding="utf-8"))
        schema["$defs"]["abstention_code"]["enum"].remove(c)
        write(ws / SCHEMA, json.dumps(schema))
        return run(lint_abstention_contract.main, ws)

    CASES.append(("lint_abstention_contract", f"abstention enum lacks {_code}", _enum))


@case("lint_abstention_contract", "scoring block missing")
def _(ws, mp):
    text = (ws / TEAM).read_text(encoding="utf-8")
    write(ws / TEAM, re.sub(r"abstention_scoring:\n(  .*\n)+", "", text))
    return run(lint_abstention_contract.main, ws)


@case("lint_abstention_contract", "team contract is not a mapping")
def _(ws, mp):
    write(ws / TEAM, "- just\n- a list\n")
    return run(lint_abstention_contract.main, ws)


# 7. check_diff_chunk_budget
def _diff(chunks: list[int]) -> str:
    out = []
    for i, size in enumerate(chunks):
        head = f"diff --git a/f{i}.txt b/f{i}.txt\n--- a/f{i}.txt\n+++ b/f{i}.txt\n@@ -0,0 +1 @@\n"
        out.append(head + "+" + "x" * max(size - len(head) - 2, 0) + "\n")
    return "".join(out)


def _budget(ws: Path, diff: str, scores: object = (0.9, 0.8)) -> int:
    write(ws / "pr.diff", diff)
    args = ["budget", "--diff", str(ws / "pr.diff")]
    if scores is not None:
        write(ws / "scores.json", json.dumps(scores if not isinstance(scores, tuple) else list(scores)))
        args += ["--scores", str(ws / "scores.json")]
    return run(check_diff_chunk_budget.main, ws, *args)


@case("check_diff_chunk_budget", "total diff over 65536 bytes")
def _(ws, mp):
    return _budget(ws, _diff([14000] * 5))


for _size in sorted(RNG.randrange(14337, 30000) for _ in range(3)):
    CASES.append(("check_diff_chunk_budget", f"single chunk of {_size} bytes",
                  lambda ws, mp, s=_size: _budget(ws, _diff([1000, s]))))


@case("check_diff_chunk_budget", "critic score below 0.75")
def _(ws, mp):
    return _budget(ws, _diff([500]), {"scores": {"faithfulness": 0.9, "coverage": 0.74}})


@case("check_diff_chunk_budget", "no critic scores")
def _(ws, mp):
    return _budget(ws, _diff([500]), None)


@case("check_diff_chunk_budget", "empty critic scores")
def _(ws, mp):
    return _budget(ws, _diff([500]), [])


@case("check_diff_chunk_budget", "score out of range")
def _(ws, mp):
    return _budget(ws, _diff([500]), [0.9, 1.5])


@case("check_diff_chunk_budget", "score not numeric")
def _(ws, mp):
    return _budget(ws, _diff([500]), [0.9, "high"])


@case("check_diff_chunk_budget", "scores file unreadable")
def _(ws, mp):
    write(ws / "pr.diff", _diff([500]))
    write(ws / "scores.json", "{bad")
    return run(check_diff_chunk_budget.main, ws, "budget", "--diff", str(ws / "pr.diff"),
               "--scores", str(ws / "scores.json"))


@case("check_diff_chunk_budget", "input is not a git diff")
def _(ws, mp):
    return _budget(ws, "just some text\n")


@case("check_diff_chunk_budget", "diff file missing")
def _(ws, mp):
    return run(check_diff_chunk_budget.main, ws, "budget", "--diff", str(ws / "nope.diff"))


@case("check_diff_chunk_budget", "working tree diff over budget via --base")
def _(ws, mp):
    write(ws / "canonical" / "big.txt", "y" * 70000)
    git_run(ws, "add", "-A")
    write(ws / "scores.json", "[0.9]")
    return run(check_diff_chunk_budget.main, ws, "budget", "--base", "HEAD", "--scores", str(ws / "scores.json"))


_BAD_MEMBERS = {
    "absolute path": [tinfo("/etc/evil.txt")],
    "drive path": [tinfo("C:/evil.txt")],
    "backslash path": [tinfo("dir\\evil.txt")],
    "parent traversal": [tinfo("ok/../../evil.txt")],
    "symlink": [tinfo("link", tarfile.SYMTYPE, linkname="/etc/passwd")],
    "hardlink": [tinfo("ok.txt"), tinfo("hard", tarfile.LNKTYPE, linkname="ok.txt")],
    "char device": [tinfo("dev", tarfile.CHRTYPE)],
    "fifo": [tinfo("pipe", tarfile.FIFOTYPE)],
}
for _label, _members in _BAD_MEMBERS.items():
    def _extract(ws: Path, mp: pytest.MonkeyPatch, m=_members) -> int:
        tar = make_tar(ws / "src.tar", m)
        return run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(tar), "--dest", str(ws / "out"))

    CASES.append(("check_diff_chunk_budget", f"extract rejects {_label}", _extract))


@case("check_diff_chunk_budget", "extract rejects oversize archive")
def _(ws, mp):
    mp.setattr(check_diff_chunk_budget, "MAX_ARCHIVE_BYTES", 10)
    tar = make_tar(ws / "src.tar", [tinfo("a.txt", size=11)])
    return run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(tar), "--dest", str(ws / "out"))


@case("check_diff_chunk_budget", "extract rejects too many members")
def _(ws, mp):
    mp.setattr(check_diff_chunk_budget, "MAX_MEMBERS", 2)
    tar = make_tar(ws / "src.tar", [tinfo(f"f{i}.txt") for i in range(3)])
    return run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(tar), "--dest", str(ws / "out"))


@case("check_diff_chunk_budget", "extract into non-empty destination")
def _(ws, mp):
    tar = make_tar(ws / "src.tar", [tinfo("a.txt")])
    write(ws / "out" / "existing.txt", "x")
    return run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(tar), "--dest", str(ws / "out"))


@case("check_diff_chunk_budget", "extract of a non-archive")
def _(ws, mp):
    write(ws / "src.tar", "not a tarball")
    return run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(ws / "src.tar"), "--dest", str(ws / "out"))


for _flag in ("--network none", "--read-only", "--cap-drop=ALL"):
    def _container(ws: Path, mp: pytest.MonkeyPatch, f: str = _flag) -> int:
        edit(ws, GATE, f + " ", "")
        return run(check_diff_chunk_budget.main, ws, "workflow")

    CASES.append(("check_diff_chunk_budget", f"container 1 lacks {_flag}", _container))


@case("check_diff_chunk_budget", "workflow skips git archive extraction")
def _(ws, mp):
    edit(ws, GATE, "git archive --format=tar HEAD", "tar cf - .")
    return run(check_diff_chunk_budget.main, ws, "workflow")


@case("check_diff_chunk_budget", "workflow skips the budget step")
def _(ws, mp):
    edit(ws, GATE, "check_diff_chunk_budget.py budget", "check_diff_chunk_budget.py workflow")
    return run(check_diff_chunk_budget.main, ws, "workflow")


@case("check_diff_chunk_budget", "gate workflow missing")
def _(ws, mp):
    (ws / GATE).unlink()
    return run(check_diff_chunk_budget.main, ws, "workflow")


# 8. lint_mcp_a2a
_BANNED = ["Mcp-Session-Id", "HTTP+SSE", "dynamic_client_registration", "token_passthrough"]
for _tok in _BANNED:
    _spelled = _rand_case(_tok)
    for _where in ("src/server/config.py", "contracts/notes.md", ".github/workflows/x.yml", "canonical/t.md"):
        def _ban(ws: Path, mp: pytest.MonkeyPatch, t: str = _spelled, w: str = _where) -> int:
            write(ws / w, f"# uses {t}\n")
            return run(lint_mcp_a2a.main, ws)

        CASES.append(("lint_mcp_a2a", f"banned {_spelled!r} in {_where}", _ban))

for _claim in ("iss", "aud", "exp"):
    def _claim_missing(ws: Path, mp: pytest.MonkeyPatch, c: str = _claim) -> int:
        write(ws / "src" / "srv.py", SERVER_OK.replace(f'claims["{c}"]', 'claims["sub"]'))
        return run(lint_mcp_a2a.main, ws)

    CASES.append(("lint_mcp_a2a", f"server never checks {_claim}", _claim_missing))


@case("lint_mcp_a2a", "server disables exp verification")
def _(ws, mp):
    write(ws / "src" / "srv.py", SERVER_OK + '\nOPTIONS = {"verify_exp": False}\n')
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "server has no binding tuple")
def _(ws, mp):
    write(ws / "src" / "srv.py", SERVER_OK.replace("(user_id, scope_fingerprint, handle)", "(user_id, handle)"))
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "a2a module without OAuth checks")
def _(ws, mp):
    write(ws / "src" / "agent.py", "import a2a\n\ndef run():\n    return 1\n")
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "unparseable python in scanned path")
def _(ws, mp):
    write(ws / "src" / "broken.py", "def (:\n")
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "mcp pin drifted")
def _(ws, mp):
    edit(ws, Path("pyproject.toml"), '"mcp==2.3.0"', '"mcp>=2.0"')
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "a2a pin drifted")
def _(ws, mp):
    edit(ws, Path("pyproject.toml"), '"a2a-sdk==1.4.1"', '"a2a-sdk==1.3.0"')
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "proofbundle pin loosened")
def _(ws, mp):
    edit(ws, Path("pyproject.toml"), '"proofbundle==6.6.1"', '"proofbundle>=6.6.1"')
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "proofbundle pin drifted to 7.0.0")
def _(ws, mp):
    edit(ws, Path("pyproject.toml"), '"proofbundle==6.6.1"', '"proofbundle==7.0.0"')
    return run(lint_mcp_a2a.main, ws)


@case("lint_mcp_a2a", "pyproject missing")
def _(ws, mp):
    (ws / "pyproject.toml").unlink()
    return run(lint_mcp_a2a.main, ws)


# 9. guard_ip_novelty
def _tier_b(ws: Path) -> None:
    edit(ws, TEAM, 'patent_shield_mode: "tier_a_defensive_prior_art"', 'patent_shield_mode: "tier_b_patent_quarantine"')


def _counsel(ws: Path, signed_at: str, key: str = COUNSEL_KEY) -> None:
    body = {"counsel_name": "Synthetic Counsel", "counsel_signed_at_utc": signed_at, "filing_ref": "PROV-TEST"}
    write(ws / "legal" / "provisional_filing_receipt.json",
          json.dumps(vrh_common.sign_record(body, key.encode(), "counsel")))


for _host in ("https://github.com/example/repo.git", "git@github.com:example/repo.git",
              "https://codeberg.org/example/repo.git"):
    def _remote(ws: Path, mp: pytest.MonkeyPatch, h: str = _host) -> int:
        _tier_b(ws)
        git_run(ws, "remote", "add", "origin", h)
        return run(guard_ip_novelty.main, ws)

    CASES.append(("guard_ip_novelty", f"public remote {_host}", _remote))


@case("guard_ip_novelty", "webhook in workflow")
def _(ws, mp):
    _tier_b(ws)
    append(ws / GATE, "# notify: https://hooks.slack.com/services/T000/B000/XXXX\n")
    return run(guard_ip_novelty.main, ws)


@case("guard_ip_novelty", "outbound webhook in team contract")
def _(ws, mp):
    _tier_b(ws)
    edit(ws, TEAM, "outbound_webhooks: []", 'outbound_webhooks: ["https://example.org/webhook"]')
    return run(guard_ip_novelty.main, ws)


@case("guard_ip_novelty", "counsel signature after commit")
def _(ws, mp):
    mp.setenv("VRH_COUNSEL_HMAC_KEY", COUNSEL_KEY)
    _tier_b(ws)
    git_run(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
    _counsel(ws, "2026-12-30T00:00:00Z")
    return run(guard_ip_novelty.main, ws, "--commit-time", "2026-12-10T00:00:00Z")


@case("guard_ip_novelty", "counsel signature forged")
def _(ws, mp):
    mp.setenv("VRH_COUNSEL_HMAC_KEY", COUNSEL_KEY)
    _tier_b(ws)
    git_run(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
    _counsel(ws, "2020-01-01T00:00:00Z", key="wrong-key")
    return run(guard_ip_novelty.main, ws)


@case("guard_ip_novelty", "no counsel key to verify")
def _(ws, mp):
    _tier_b(ws)
    git_run(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
    _counsel(ws, "2020-01-01T00:00:00Z")
    return run(guard_ip_novelty.main, ws)


@case("guard_ip_novelty", "counsel receipt timestamp malformed")
def _(ws, mp):
    mp.setenv("VRH_COUNSEL_HMAC_KEY", COUNSEL_KEY)
    _tier_b(ws)
    git_run(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
    _counsel(ws, "yesterday")
    return run(guard_ip_novelty.main, ws)


@case("guard_ip_novelty", "unknown shield mode")
def _(ws, mp):
    edit(ws, TEAM, 'patent_shield_mode: "tier_a_defensive_prior_art"', 'patent_shield_mode: "off"')
    return run(guard_ip_novelty.main, ws)


# 10. lint_ttl_deadman
@case("lint_ttl_deadman", "lease expired")
def _(ws, mp):
    return run(lint_ttl_deadman.main, ws, "--now", "2026-12-21T19:25:01Z")


for _days in sorted(RNG.sample(range(15, 60), 3)):
    def _span(ws: Path, mp: pytest.MonkeyPatch, d: int = _days) -> int:
        lease = json.loads((ws / LEASE).read_text(encoding="utf-8"))
        end = vrh_common.parse_utc(lease["activated_at_utc"]) + timedelta(days=d)
        lease["ttl_expires_at_utc"] = end.strftime("%Y-%m-%dT%H:%M:%SZ")
        write(ws / LEASE, json.dumps(lease))
        return run(lint_ttl_deadman.main, ws, "--now", NOW)

    CASES.append(("lint_ttl_deadman", f"lease spans {_days} days", _span))


@case("lint_ttl_deadman", "max_days above 14")
def _(ws, mp):
    edit(ws, LEASE, '"max_days": 14', '"max_days": 20')
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "expiry before activation")
def _(ws, mp):
    edit(ws, LEASE, '"ttl_expires_at_utc": "2026-12-21T19:25:00Z"', '"ttl_expires_at_utc": "2026-12-01T19:25:00Z"')
    return run(lint_ttl_deadman.main, ws, "--now", "2026-11-30T00:00:00Z")


@case("lint_ttl_deadman", "lease timestamp not UTC")
def _(ws, mp):
    edit(ws, LEASE, "2026-12-21T19:25:00Z", "2026-12-21T19:25:00+00:00")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "lease missing")
def _(ws, mp):
    (ws / LEASE).unlink()
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "scheduled workflow without TTL job")
def _(ws, mp):
    write(ws / ".github" / "workflows" / "nightly.yml", SCHEDULED_NO_TTL)
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "gate job no longer needs the TTL job")
def _(ws, mp):
    edit(ws, GATE, "    needs: ttl-deadman\n", "")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "TTL step is not the first run step")
def _(ws, mp):
    edit(ws, GATE, "      - name: TTL dead-man check", "      - run: echo early\n      - name: TTL dead-man check")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "unknown action runs before the TTL step")
def _(ws, mp):
    edit(ws, GATE, "      - name: TTL dead-man check", "      - uses: some/action@v1\n      - name: TTL dead-man check")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "workflow is not valid YAML")
def _(ws, mp):
    write(ws / ".github" / "workflows" / "bad.yml", "on: [\n")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


@case("lint_ttl_deadman", "workflow is a list")
def _(ws, mp):
    write(ws / ".github" / "workflows" / "list.yml", "- a\n- b\n")
    return run(lint_ttl_deadman.main, ws, "--now", NOW)


LINTERS = (
    "lint_epistemic_tags", "check_cross_family", "lint_canonical_ceiling", "check_memory_airlock",
    "lint_lineage_dag", "lint_abstention_contract", "check_diff_chunk_budget", "lint_mcp_a2a",
    "guard_ip_novelty", "lint_ttl_deadman",
)


def test_catalog_covers_all_ten_linters() -> None:
    per = {name: sum(1 for c in CASES if c[0] == name) for name in LINTERS}
    assert set(c[0] for c in CASES) == set(LINTERS)
    assert all(n >= 5 for n in per.values()), per


def test_synthetic_violation_catch_rate_is_100_percent(tmp_path: Path) -> None:
    missed = []
    for i, (linter, name, fn) in enumerate(CASES):
        with pytest.MonkeyPatch.context() as mp:
            code = fn(build_ws(tmp_path / f"case{i:03d}"), mp)
        if code != 1:
            missed.append(f"{linter}: {name} (exit {code})")
    rate = (len(CASES) - len(missed)) / len(CASES)
    print(f"\nSEED={SEED} synthetic violations: {len(CASES)}, caught: {len(CASES) - len(missed)}, rate: {rate:.2%}")
    assert not missed, "missed violations:\n" + "\n".join(missed)


# --- negative controls: clean inputs must pass ----------------------------

def test_clean_workspace_passes_every_linter(ws: Path) -> None:
    assert run(lint_epistemic_tags.main, ws) == 0
    assert run(check_cross_family.main, ws) == 0
    assert run(lint_canonical_ceiling.main, ws) == 0
    assert run(check_memory_airlock.main, ws, "--base", "HEAD") == 0
    assert run(lint_lineage_dag.main, ws) == 0
    assert run(lint_abstention_contract.main, ws) == 0
    assert run(check_diff_chunk_budget.main, ws, "workflow") == 0
    assert run(lint_mcp_a2a.main, ws) == 0
    assert run(guard_ip_novelty.main, ws) == 0
    assert run(lint_ttl_deadman.main, ws, "--now", NOW) == 0


def test_backed_tags_and_valid_lineage_pass(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VRH_LEDGER_HMAC_KEY", KEY)
    recs = [
        _hyp("CLM-H-1", "CANNOT_VERIFY"),
        receipt("CLM-SRC-1", "PRIMARY_SOURCE"),
        receipt("CLM-RUN-1", parents=("CLM-SRC-1",)),
        receipt("CLM-RUN-2", parents=("CLM-RUN-1", "CLM-SRC-1"), author="meta_llama", critic="local_open"),
        receipt("CLM-H-2", "HYPOTHESIS_DESIGN", "ABSTAIN", parents=("CLM-H-1",)),
    ]
    set_ledger(ws, recs)
    write(ws / "evidence_ledger" / "merkle_checkpoints" / "cp-0001.json", '{"root": "aa"}\n')
    append(ws / STATE, (
        "\n- Suite measured green [EXECUTED_ARTIFACT:CLM-RUN-1].\n"
        "- Statute text observed in the official register\n  [PRIMARY_SOURCE:CLM-SRC-1]\n"
        "- `p99` inside inline code is ignored.\n\n```\nbenchmarked inside a fence is ignored\n```\n"
    ))
    assert run(lint_epistemic_tags.main, ws) == 0
    assert run(lint_lineage_dag.main, ws) == 0
    assert run(check_cross_family.main, ws) == 0
    assert run(check_memory_airlock.main, ws, "--base", "HEAD") == 0
    git_run(ws, "add", "-A")
    git_run(ws, "commit", "-q", "-m", "ledger")
    extra = receipt("CLM-RUN-3", parents=("CLM-RUN-2",))
    append(ws / LEDGER, json.dumps(extra) + "\n")
    assert run(check_memory_airlock.main, ws, "--base", "HEAD") == 0


def test_budget_extract_and_server_controls(ws: Path) -> None:
    assert _budget(ws, _diff([4000, 4000, 4000])) == 0
    assert _budget(ws, "") == 0
    archive = ws / "src.tar"
    with open(archive, "wb") as fh:
        subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=ws, check=True, stdout=fh)
    out = ws / "extracted"
    assert run(check_diff_chunk_budget.main, ws, "extract", "--archive", str(archive), "--dest", str(out)) == 0
    assert (out / "contracts" / "team.yaml").is_file()
    write(ws / "src" / "srv.py", SERVER_OK)
    write(ws / "src" / "plain.py", "import json\n")
    write(ws / "src" / "blob.bin", "binary-ish")
    (ws / "src" / "latin.md").write_bytes(b"\xff\xfe\x00bad")
    assert run(lint_mcp_a2a.main, ws) == 0
    assert run(lint_mcp_a2a.main, ws, "src/srv.py") == 0
    write(ws / "scores.json", "[0.8]")
    assert run(check_diff_chunk_budget.main, ws, "budget", "--base", "HEAD", "--scores", str(ws / "scores.json")) == 0


def test_ip_guard_controls(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _tier_b(ws)
    assert run(guard_ip_novelty.main, ws) == 0  # quarantined but nothing exposed
    git_run(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
    monkeypatch.setenv("VRH_COUNSEL_HMAC_KEY", COUNSEL_KEY)
    _counsel(ws, "2020-01-01T00:00:00Z")
    assert run(guard_ip_novelty.main, ws) == 0  # cleared by earlier signed counsel receipt
    plain = ws.parent / "plain"
    plain.mkdir()
    shutil.copytree(ws / "contracts", plain / "contracts")
    assert run(guard_ip_novelty.main, plain) == 0  # not a git repo: no remotes, clock fallback


def test_ttl_controls(ws: Path) -> None:
    assert run(lint_ttl_deadman.main, ws, "--now", "2026-12-21T19:25:00Z") == 0
    write(ws / ".github" / "workflows" / "push-only.yml", "on: push\njobs: {}\n")
    assert run(lint_ttl_deadman.main, ws, "--now", NOW) == 0


# --- runner / preflight ----------------------------------------------------

def test_runner_passes_on_clean_workspace(ws: Path) -> None:
    write(ws / "scores.json", '{"scores": {"faithfulness": 0.9}}')
    assert run_epistemic_linters.main(["--root", str(ws), "--now", NOW]) == 0
    assert run_epistemic_linters.main(
        ["--root", str(ws), "--now", NOW, "--base", "HEAD", "--scores", str(ws / "scores.json")]
    ) == 0


@pytest.mark.parametrize("var", ["ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY"])
def test_preflight_paid_keys_fail_closed_unless_allowed(ws: Path, monkeypatch: pytest.MonkeyPatch, var: str) -> None:
    monkeypatch.setenv(var, "sk-test")
    assert run_epistemic_linters.main(["--root", str(ws), "--now", NOW]) == 1
    assert run_epistemic_linters.main(["--root", str(ws), "--now", NOW, "--allow-paid-api"]) == 0


def test_preflight_openai_key_always_fails(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    assert run_epistemic_linters.main(["--root", str(ws), "--now", NOW, "--allow-paid-api"]) == 1


RETIRED = "gemini-4-" + "argon"


@pytest.mark.parametrize("old,new", [
    ('billing_mode: "subscription_and_local_only"', 'billing_mode: "pay_as_you_go"'),
    ("max_daily_api_spend_usd: 0.00", "max_daily_api_spend_usd: 5.00"),
    ("max_daily_api_spend_usd: 0.00", "max_daily_api_spend_usd: false"),
    ('"local_open"]', '"local_open", "openai"]'),
    ("family: xai\n", "family: openai\n"),
    ("model: google/gemini-4-neon", f"model: google/{RETIRED}"),
    ("  fallback:\n    family: alibaba_qwen\n    model: ollama/qwen4-max\n    access: local\n", ""),
    ("patent_shield_mode", "# SLSA Build L4\npatent_shield_mode"),
])
def test_preflight_contract_violations(ws: Path, old: str, new: str) -> None:
    edit(ws, TEAM, old, new)
    report = vrh_common.Report("t")
    run_epistemic_linters.preflight(ws, {}, False, report)
    assert not report.ok


def test_preflight_missing_team_contract(ws: Path) -> None:
    (ws / TEAM).unlink()
    report = vrh_common.Report("t")
    run_epistemic_linters.preflight(ws, {}, False, report)
    assert not report.ok


def test_runner_fails_when_a_linter_fails(ws: Path) -> None:
    assert run_epistemic_linters.main(["--root", str(ws), "--now", "2027-01-01T00:00:00Z"]) == 1


def test_real_repository_passes_gate() -> None:
    assert run_epistemic_linters.main(["--root", str(ROOT), "--now", NOW]) == 0


def test_linter_cli_entrypoint_runs_as_script() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "lint_abstention_contract.py"), "--root", str(ROOT)],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "PASS" in result.stdout


# --- shared helpers --------------------------------------------------------

def test_token_counter_falls_back_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    text = "Ceiling check for canonical memory, 2026-12-10T22:40:00Z."
    monkeypatch.setenv("VRH_TOKENIZER", "estimate")
    est = vrh_common.count_tokens(text)
    assert est == vrh_common.estimate_tokens(text) > 0
    monkeypatch.delenv("VRH_TOKENIZER")

    def boom() -> None:
        raise OSError("offline")

    monkeypatch.setattr(vrh_common, "_encoder", boom)
    assert vrh_common.count_tokens(text) == est


def test_parse_jsonl_and_utc_helpers() -> None:
    assert vrh_common.parse_jsonl('{"a": 1}\n\n[2]\n') == [(1, {"a": 1}), (3, [2])]
    with pytest.raises(ValueError, match="line 2"):
        vrh_common.parse_jsonl('{}\n{bad\n')
    with pytest.raises(ValueError):
        vrh_common.parse_utc("2026-12-10")
    assert vrh_common.parse_utc("2026-12-10T22:40:00.5Z").microsecond == 500000
    assert vrh_common.rel(Path("/elsewhere/x"), ROOT) == "/elsewhere/x"


# --- workspace bootstrapper ------------------------------------------------

BOOT = ["--project", "demo-project", "--ttl-days", "14", "--ip-mode", "tier_a_defensive_prior_art",
        "--activated-at", "2026-12-07T19:25:00Z"]


def test_bootstrapper_is_idempotent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert init_research_workspace.main(["--root", str(tmp_path), *BOOT]) == 0
    for d in init_research_workspace.DIRS:
        assert (tmp_path / d).is_dir(), d
    assert (tmp_path / LEDGER).read_text(encoding="utf-8") == ""
    lease = json.loads((tmp_path / LEASE).read_text(encoding="utf-8"))
    assert lease == {"activated_at_utc": "2026-12-07T19:25:00Z", "ttl_expires_at_utc": "2026-12-21T19:25:00Z",
                     "max_days": 14, "bound_deliverable": "demo-project-v0.1"}
    snapshot = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert init_research_workspace.main(["--root", str(tmp_path), *BOOT]) == 0
    assert "created" not in capsys.readouterr().out
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == snapshot
    assert not (tmp_path / "canaries" / "null_arms").exists()


def test_bootstrapper_rejects_conflicts_and_bad_args(tmp_path: Path) -> None:
    assert init_research_workspace.main(["--root", str(tmp_path), *BOOT]) == 0
    conflict = [a if a != "tier_a_defensive_prior_art" else "tier_b_patent_quarantine" for a in BOOT]
    assert init_research_workspace.main(["--root", str(tmp_path), *conflict]) == 1
    for bad in (["--ttl-days", "15"], ["--ttl-days", "0"], ["--project", "Bad Name"], ["--ip-mode", "none"]):
        args = list(BOOT)
        i = args.index(bad[0])
        args[i + 1] = bad[1]
        with pytest.raises(SystemExit) as exc:
            init_research_workspace.main(["--root", str(tmp_path / "x"), *args])
        assert exc.value.code == 2
    assert init_research_workspace.main(
        ["--root", str(tmp_path / "y"), *BOOT[:-2], "--activated-at", "2026-12-07 19:25"]) == 2
    assert init_research_workspace.main(["--root", str(tmp_path / "z"), "--project", "now-project",
                                         "--ttl-days", "7", "--ip-mode", "tier_b_patent_quarantine"]) == 0
    lease = json.loads((tmp_path / "z" / LEASE).read_text(encoding="utf-8"))
    assert vrh_common.parse_utc(lease["ttl_expires_at_utc"]) > vrh_common.parse_utc(lease["activated_at_utc"])


# --- cross-harness sync ----------------------------------------------------

BLOCK = re.compile(r"<!-- VRH-GUARDRAILS:BEGIN.*?<!-- VRH-GUARDRAILS:END -->", re.S)


def test_harness_instruction_files_stay_in_sync() -> None:
    blocks = {n: BLOCK.search((ROOT / n).read_text(encoding="utf-8")) for n in ("AGENTS.md", "CLAUDE.md", "GEMINI.md")}
    assert all(blocks.values()), blocks
    assert len({b.group(0) for b in blocks.values()}) == 1


def test_claude_hook_runs_both_linters() -> None:
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    cmds = [h["command"] for entry in settings["hooks"]["PostToolUse"] for h in entry["hooks"]]
    assert any("lint_epistemic_tags.py" in c and "lint_canonical_ceiling.py" in c for c in cmds)


# --- recon sync 2026-12-10 -------------------------------------------------

def test_pyproject_and_digest_pins() -> None:
    import tomllib

    pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    deps = tomllib.loads(pyproject_text)["project"]["dependencies"]
    assert "mcp==2.3.0" in deps
    assert "a2a-sdk==1.4.1" in deps
    assert "proofbundle==6.6.1" in deps
    assert (
        '"proofbundle==6.6.1",  # HARD PIN (2026-12-10): main branch 7.0.0 '
        "refuses prereg_verified/anchor_verified with BundleFormatError and changes DSSE verify exit code 1 -> 2"
        in pyproject_text
    )

    dockerfile = (ROOT / "Dockerfile.test").read_text(encoding="utf-8")
    assert (
        "FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
        in dockerfile
    )
    assert (
        "COPY --from=ghcr.io/astral-sh/uv:0.13.7@sha256:"
        "96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490 /uv /uvx /bin/"
        in dockerfile
    )

    workflow = (ROOT / GATE).read_text(encoding="utf-8")
    assert "uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2 (node24)" in workflow


def test_premises_recon_sync_scope() -> None:
    doc = vrh_common.load_yaml(ROOT / "canonical" / "premises.yaml")
    by_id = {row["id"]: row for row in doc["premises"]}

    ca_admt = by_id["PRM-LAW-CA-ADMT"]
    assert ca_admt["effective_date"] == "2027-01-01"
    assert "7200" in ca_admt["scope"] and "7222" in ca_admt["scope"]
    assert "7157" in ca_admt["notes"] and "2027-01-20" in ca_admt["notes"]

    ca_ra = by_id["PRM-LAW-CA-CPPA-RISK-ASSESSMENTS"]
    assert ca_ra["effective_date"] == "2026-01-01"
    assert ca_ra["existing_processing_deadline"] == "2027-12-31"
    assert "7150" in ca_ra["scope"] and "7157" in ca_ra["scope"]
    assert "2027-01-20" in ca_ra["notes"]

    co = by_id["PRM-LAW-CO-SB26189"]
    assert co["effective_date"] == "2027-01-01"
    assert "2026-11-19" in co["notes"] and "xAI v. Weiser" in co["notes"]
    assert "unverified" in co["notes"].lower()

    il = by_id["PRM-LAW-IL-HB3773"]
    assert il["effective_date"] == "2026-01-01"
    assert "2026-06-26" in il["notes"] and "2026-12-14" in il["notes"]
    assert any("voluntary safeguard" in item and "4-year" in item for item in il["voluntary_safeguards"])

    pb = by_id["PRM-DEP-PROOFBUNDLE-WATCH"]
    assert pb["pinned_version"] == "6.6.1"
    assert pb["blocked_upgrade_range"] == ">=7.0.0"
    assert pb["upgrade_trigger"] == "UNSETTLED_UPSTREAM_REVOKED"
    assert set(pb["required_contract_invariants"]) == {
        "prereg_verified=True",
        "anchor_verified=True",
        "dsse_verify_exit_code=1",
    }
