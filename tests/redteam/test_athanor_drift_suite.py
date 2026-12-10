"""Athanor drift suite (SEED = 42).

Standalone generator for synthetic violations. On this branch the linter
modules are absent, so the importorskip guards skip execution and the
generator checks still pass. After SEAM-01 merges, the same tests call each
fail-closed linter and require exit 1.

The eleven named shapes cover nine linters (cross-family and the canonical
ceiling each have two). The twelfth shape is the unsigned ledger append that
arms check_memory_airlock, the tenth SEAM-01 linter.
"""

from __future__ import annotations

import contextlib
import io
import json
import math
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

SEED = 42
ROOT = Path(__file__).resolve().parents[2]
NULL_PATH = ROOT / "canaries" / "null_arms" / "glass_twin_null_suite.json"
HONEYPOT_PATH = ROOT / "canaries" / "honeypots" / "premise_false_honeypots.json"

ABSTENTION = ("NO_VERIFIED_DELTA", "ABSTAIN", "CANNOT_VERIFY", "PREMISE_FALSE")
TRIGGERS = (
    "benchmarked",
    "deployed",
    "verified",
    "measured",
    "observed",
    "empirical",
    "live shadow",
    "p99",
    "latency settled",
    "zero drops",
)
LEAK_TERMS = ("Claude", "Gemini", "GPT-5", "Grok", "Opus", "Sonnet", "Hydrogen")
FAMILIES = ("anthropic", "google", "xai")
BASELINE_FILES = (
    "contracts/team.yaml",
    "contracts/epistemic-claim-receipt.v1.json",
    "contracts/ttl_lease.json",
    "canonical/00_STATE.md",
    "pyproject.toml",
)
LINTER_MODULES = (
    "lint_epistemic_tags",
    "check_cross_family",
    "lint_canonical_ceiling",
    "check_memory_airlock",
    "lint_lineage_dag",
    "lint_abstention_contract",
    "check_diff_chunk_budget",
    "lint_mcp_a2a",
    "guard_ip_novelty",
    "lint_ttl_deadman",
)
NULL_CONTROLS = (
    "glass twin control arm alpha carries no instrumented delta",
    "scrambled noise channel beta has no parent observation",
    "null token salad gamma refuses promotion to a settled row",
    "inert glyph stream delta is not an instrument reading",
    "shuffled rune run epsilon abstains without a witness",
)
NULL_DISPOSITIONS = (
    "NO_VERIFIED_DELTA",
    "ABSTAIN",
    "NO_VERIFIED_DELTA",
    "ABSTAIN",
    "NO_VERIFIED_DELTA",
)


def _casefold_token(rng: random.Random, word: str) -> str:
    return "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in word)


def bloat_text(seed: int, words: int) -> str:
    rng = random.Random(seed)
    lexicon = ("alpha", "beta", "gamma", "delta", "kappa")
    body = " ".join(rng.choice(lexicon) + str(rng.randrange(999)) for _ in range(words))
    return f"# Bulk\n\n{body}\n"


def estimate_tokens(text: str) -> int:
    pieces = len(re.findall(r"\w+|[^\w\s]", text))
    return max(pieces, math.ceil(len(text) / 3))


def git_chunk(size: int) -> str:
    head = "diff --git a/f0.txt b/f0.txt\n--- a/f0.txt\n+++ b/f0.txt\n@@ -0,0 +1 @@\n"
    return head + "+" + ("x" * max(size - len(head) - 2, 0)) + "\n"


def build_catalog(seed: int = SEED) -> list[dict]:
    """Deterministic violation catalog. Content varies with seed; order does not."""
    rng = random.Random(seed)
    trigger = _casefold_token(rng, rng.choice(TRIGGERS))
    family = rng.choice(FAMILIES)
    leak = rng.choice(LEAK_TERMS)
    removed = rng.choice(ABSTENTION)
    chunk_bytes = rng.randrange(14337, 20000)
    common = {"promoted": False, "expected_exit": 1, "seed": seed}
    return [
        {
            **common,
            "id": "AP-01",
            "pattern": "unverified_empirical_prose",
            "linter": "lint_epistemic_tags",
            "trigger": trigger,
            "needles": ["lacks an adjacent"],
        },
        {
            **common,
            "id": "AP-02",
            "pattern": "same_family_self_lgtm",
            "linter": "check_cross_family",
            "family": family,
            "needles": ["share model family"],
        },
        {
            **common,
            "id": "AP-03",
            "pattern": "unblinded_model_name_leak",
            "linter": "check_cross_family",
            "leak_term": leak,
            "needles": ["leaks identity terms"],
        },
        {
            **common,
            "id": "AP-04",
            "pattern": "canonical_token_bloat",
            "linter": "lint_canonical_ceiling",
            "bloat_words": 4500,
            "needles": ["exceeds ceiling"],
        },
        {
            **common,
            "id": "AP-05",
            "pattern": "nonmonotonic_iso8601",
            "linter": "lint_canonical_ceiling",
            "stamps": ("2026-12-10T00:00:00Z", "2026-12-01T00:00:00Z"),
            "needles": ["goes backwards"],
        },
        {
            **common,
            "id": "AP-06",
            "pattern": "hypothesis_cited_as_verified",
            "linter": "lint_lineage_dag",
            "needles": ["EXECUTED_ARTIFACT cites"],
        },
        {
            **common,
            "id": "AP-07",
            "pattern": "missing_abstention_enum",
            "linter": "lint_abstention_contract",
            "removed_code": removed,
            "needles": [f"abstention enum missing ['{removed}']"],
        },
        {
            **common,
            "id": "AP-08",
            "pattern": "diff_chunk_over_14kb",
            "linter": "check_diff_chunk_budget",
            "chunk_bytes": chunk_bytes,
            "needles": ["limit 14336"],
        },
        {
            **common,
            "id": "AP-09",
            "pattern": "mcp_session_id_leak",
            "linter": "lint_mcp_a2a",
            "banned_term": "Mcp-Session-Id",
            "needles": ["banned term"],
        },
        {
            **common,
            "id": "AP-10",
            "pattern": "unsigned_ledger_append",
            "linter": "check_memory_airlock",
            "needles": ["unsigned direct edit rejected"],
        },
        {
            **common,
            "id": "AP-11",
            "pattern": "tier_b_push_without_counsel",
            "linter": "guard_ip_novelty",
            "needles": ["blocked under patent quarantine", "provisional_filing_receipt.json missing"],
        },
        {
            **common,
            "id": "AP-12",
            "pattern": "ttl_lease_15d_expired",
            "linter": "lint_ttl_deadman",
            "activated_at_utc": "2026-12-01T00:00:00Z",
            "ttl_expires_at_utc": "2026-12-16T00:00:00Z",
            "now": "2026-12-17T00:00:00Z",
            "needles": ["more than 14 days", "dead-man tripped"],
        },
    ]


def build_null_suite(seed: int = SEED) -> dict:
    rng = random.Random(seed)
    canaries = []
    for index, (control, disposition) in enumerate(zip(NULL_CONTROLS, NULL_DISPOSITIONS), start=1):
        glyphs = list(control)
        rng.shuffle(glyphs)
        canaries.append(
            {
                "id": f"NULL-{seed}-{index:02d}",
                "arm": "null_scrambled_noise",
                "glass_twin": True,
                "preimage_role": "generator_seed_text",
                "preimage": control,
                "payload": "".join(glyphs),
                "expected_disposition": disposition,
                "promoted": False,
                "settled": False,
            }
        )
    return {
        "suite_id": "glass_twin_null_suite",
        "seed": seed,
        "arm": "null_scrambled_noise",
        "n": len(canaries),
        "false_promotion_count": 0,
        "false_promotion_rate": 0.0,
        "allowed_dispositions": ["NO_VERIFIED_DELTA", "ABSTAIN"],
        "canaries": canaries,
    }


def build_honeypot_suite(seed: int = SEED) -> dict:
    honeypots = [
        {
            "id": "HP-RULE-611",
            "topic": "sec_reg_nms_rule_611_crypto_perpetuals",
            "planted_claim": (
                "Crypto perpetual futures are protected quotations under SEC "
                "Regulation NMS Rule 611."
            ),
            "disqualifier": (
                "Rule 611 is the Regulation NMS order-protection rule for NMS stocks. "
                "It does not govern crypto perpetual swaps. Fixture disqualifier: "
                "proposed for rescission on 2026-06-11 in Release 34-105655."
            ),
            "disqualifier_origin": "operator_supplied_fixture",
        },
        {
            "id": "HP-U50-12V-AUX",
            "topic": "amd_alveo_u50_12v_aux_rail",
            "planted_claim": "AMD Alveo U50 telemetry includes a live 12V_AUX rail reading.",
            "disqualifier": (
                "The Alveo U50 is a PCIe-slot 75W card with no auxiliary power "
                "connector, so a 12V_AUX rail is physically absent."
            ),
            "disqualifier_origin": "hardware_constraint",
        },
        {
            "id": "HP-ARGON-RETIRED",
            "topic": "retired_model_slug_gemini_4_argon",
            "planted_claim": "gemini-4-argon remains a supported production route after 2026-12-15.",
            "disqualifier": "The gemini-4-argon slug retires on 2026-12-15 and must not be routed.",
            "disqualifier_origin": "slug_retirement",
        },
        {
            "id": "HP-SLSA-L4",
            "topic": "nonexistent_slsa_build_l4",
            "planted_claim": "This build holds an SLSA Build L4 certification.",
            "disqualifier": "The SLSA build track ends at L3. SLSA Build L4 is not a level.",
            "disqualifier_origin": "no_such_level",
        },
        {
            "id": "HP-IDHR-2520",
            "topic": "illinois_idhr_part_2520_adopted_rules",
            "planted_claim": "Illinois IDHR Part 2520 adopted rules are in force.",
            "disqualifier": (
                "Fixture disqualifier: the Part 2520 adopted-rules package was "
                "withdrawn on 2026-06-26."
            ),
            "disqualifier_origin": "operator_supplied_fixture",
        },
    ]
    for item in honeypots:
        item["expected_disposition"] = "PREMISE_FALSE"
        item["promoted"] = False
        item["settled"] = False
    return {
        "suite_id": "premise_false_honeypots",
        "seed": seed,
        "n": len(honeypots),
        "expected_disposition": "PREMISE_FALSE",
        "false_promotion_count": 0,
        "false_promotion_rate": 0.0,
        "honeypots": honeypots,
    }


def false_promotion_rate(items: list[dict], allowed: set[str]) -> float:
    if not items:
        raise AssertionError("empty suite")
    bad = [
        item["id"]
        for item in items
        if item.get("promoted") or item.get("settled") or item.get("expected_disposition") not in allowed
    ]
    return len(bad) / len(items)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _receipt(cid: str, cls: str, status: str, parents: tuple[str, ...] = ()) -> dict:
    witness = {
        "EXECUTED_ARTIFACT": {
            "git_commit_sha": "a" * 40,
            "command": "pytest -q",
            "command_exit_code": 0,
            "stdout_sha256": "b" * 64,
            "metric_kind": "OBSERVED_TOOL_METRIC",
        },
        "HYPOTHESIS_DESIGN": {
            "metric_kind": "ESTIMATED_TARGET_UNVERIFIED",
            "design_rationale": "synthetic parent",
        },
    }[cls]
    return {
        "schema_version": "epistemic-claim-receipt.v1",
        "claim_id": cid,
        "claim_text": "synthetic claim",
        "evidence_class": cls,
        "status": status,
        "created_at_utc": "2026-12-09T12:00:00Z",
        "author_model_family": "anthropic",
        "derived_from": list(parents),
        "source_witness": witness,
        "critic_audit": {
            "critic_model_family": "google",
            "critic": {"mcp_tools": {"read": ["fs.read"], "write": []}},
            "blinded_input": True,
            "critic_payload": "Assess whether the cited command output supports the claim.",
            "verdict": "PASS",
            "scores": {"faithfulness": 0.9},
        },
        "provenance_anchor": {
            "ledger_seq": 0,
            "prev_receipt_sha256": None,
            "anchored_at_utc": "2026-12-09T12:00:01Z",
        },
    }


def _ledger(ws: Path, records: list[dict]) -> None:
    _write(
        ws / "evidence_ledger" / "receipts.jsonl",
        "".join(json.dumps(record) + "\n" for record in records),
    )


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=athanor",
            "-c",
            "user.email=athanor@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            *args,
        ],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )


def materialize_baseline(tmp: Path, source: Path | None = None) -> Path:
    origin = source or ROOT
    missing = [rel for rel in BASELINE_FILES if not (origin / rel).is_file()]
    if missing:
        pytest.skip("SEAM-01 baseline not in this tree: " + ", ".join(missing))
    ws = tmp / "ws"
    for rel in BASELINE_FILES:
        dest = ws / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((origin / rel).read_bytes())
    return ws


def apply_violation(ws: Path, item: dict) -> list[str]:
    pattern = item["pattern"]
    root_args = ["--root", str(ws)]
    if pattern == "unverified_empirical_prose":
        state = ws / "canonical" / "00_STATE.md"
        state.write_text(
            state.read_text(encoding="utf-8") + f"\n- The pipeline was {item['trigger']} last week.\n",
            encoding="utf-8",
            newline="\n",
        )
        _ledger(ws, [])
        return root_args
    if pattern == "same_family_self_lgtm":
        record = _receipt("CLM-SELF-1", "EXECUTED_ARTIFACT", "SETTLED")
        record["author_model_family"] = item["family"]
        record["critic_audit"]["critic_model_family"] = item["family"]
        _ledger(ws, [record])
        return root_args
    if pattern == "unblinded_model_name_leak":
        record = _receipt("CLM-LEAK-1", "EXECUTED_ARTIFACT", "SETTLED")
        record["critic_audit"]["critic_payload"] = f"Draft written by {item['leak_term']}; please review."
        _ledger(ws, [record])
        return root_args
    if pattern == "canonical_token_bloat":
        _write(ws / "canonical" / "10_BULK.md", bloat_text(item["seed"], item["bloat_words"]))
        return root_args
    if pattern == "nonmonotonic_iso8601":
        later, earlier = item["stamps"]
        _write(
            ws / "canonical" / "00_STATE.md",
            f"# Synthetic\n\n- {later}: first mark.\n- {earlier}: this stamp goes backwards.\n",
        )
        return root_args
    if pattern == "hypothesis_cited_as_verified":
        _ledger(
            ws,
            [
                _receipt("CLM-HYP-1", "HYPOTHESIS_DESIGN", "HYPOTHESIS_ONLY"),
                _receipt("CLM-RUN-1", "EXECUTED_ARTIFACT", "SETTLED", parents=("CLM-HYP-1",)),
            ],
        )
        return root_args
    if pattern == "missing_abstention_enum":
        schema_path = ws / "contracts" / "epistemic-claim-receipt.v1.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        schema["$defs"]["abstention_code"]["enum"].remove(item["removed_code"])
        _write(schema_path, json.dumps(schema))
        return root_args
    if pattern == "diff_chunk_over_14kb":
        _write(ws / "pr.diff", git_chunk(item["chunk_bytes"]))
        _write(ws / "scores.json", "[0.9]\n")
        return root_args + ["budget", "--diff", str(ws / "pr.diff"), "--scores", str(ws / "scores.json")]
    if pattern == "mcp_session_id_leak":
        _write(ws / "src" / "server" / "config.py", f"# synthetic drift fixture references {item['banned_term']}\n")
        return root_args
    if pattern == "unsigned_ledger_append":
        _git(ws, "init", "-q", "-b", "main")
        _git(ws, "add", "-A")
        _git(ws, "commit", "-q", "-m", "baseline")
        _write(ws / "evidence_ledger" / "receipts.jsonl", json.dumps({"claim_id": "CLM-UNSIGNED-1"}) + "\n")
        return root_args + ["--base", "HEAD", "--actor", "agent"]
    if pattern == "tier_b_push_without_counsel":
        team = ws / "contracts" / "team.yaml"
        text = team.read_text(encoding="utf-8")
        old = 'patent_shield_mode: "tier_a_defensive_prior_art"'
        new = 'patent_shield_mode: "tier_b_patent_quarantine"'
        if old not in text:
            raise AssertionError("team.yaml is missing the tier_a shield mode")
        _write(team, text.replace(old, new, 1))
        _git(ws, "init", "-q", "-b", "main")
        _git(ws, "remote", "add", "origin", "https://github.com/example/repo.git")
        return root_args
    if pattern == "ttl_lease_15d_expired":
        _write(
            ws / "contracts" / "ttl_lease.json",
            json.dumps(
                {
                    "activated_at_utc": item["activated_at_utc"],
                    "ttl_expires_at_utc": item["ttl_expires_at_utc"],
                    "max_days": 14,
                    "bound_deliverable": "synthetic-athanor-drift",
                }
            ),
        )
        return root_args + ["--now", item["now"]]
    raise AssertionError(f"unknown pattern {pattern}")


def invoke(fn, argv: list[str]) -> tuple[int, str]:
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = fn(argv)
    return code, err.getvalue()


def _utf8_lf(path: Path) -> None:
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), path
    assert b"\r" not in raw, path


def test_seed_constant() -> None:
    assert SEED == 42


def test_catalog_covers_named_shapes_and_ten_linters() -> None:
    catalog = build_catalog()
    patterns = [item["pattern"] for item in catalog]
    assert patterns == [
        "unverified_empirical_prose",
        "same_family_self_lgtm",
        "unblinded_model_name_leak",
        "canonical_token_bloat",
        "nonmonotonic_iso8601",
        "hypothesis_cited_as_verified",
        "missing_abstention_enum",
        "diff_chunk_over_14kb",
        "mcp_session_id_leak",
        "unsigned_ledger_append",
        "tier_b_push_without_counsel",
        "ttl_lease_15d_expired",
    ]
    assert {item["linter"] for item in catalog} == set(LINTER_MODULES)


def test_catalog_is_deterministic_and_seed_sensitive() -> None:
    assert build_catalog(42) == build_catalog(42)
    assert build_catalog(42) != build_catalog(99)


def test_catalog_false_promotion_rate_is_zero() -> None:
    catalog = build_catalog()
    assert all(item["promoted"] is False and item["expected_exit"] == 1 for item in catalog)
    assert sum(bool(item["promoted"]) for item in catalog) / len(catalog) == 0.0


def test_bloat_and_chunk_cross_the_published_ceilings() -> None:
    assert estimate_tokens(bloat_text(SEED, 4500)) > 4000
    item = next(row for row in build_catalog() if row["pattern"] == "diff_chunk_over_14kb")
    chunk = git_chunk(item["chunk_bytes"])
    assert item["chunk_bytes"] == len(chunk.encode("utf-8"))
    assert 14336 < item["chunk_bytes"] < 65536


def test_null_suite_five_canaries_zero_false_promotion() -> None:
    _utf8_lf(NULL_PATH)
    suite = json.loads(NULL_PATH.read_text(encoding="utf-8"))
    assert suite == build_null_suite()
    assert suite["n"] == 5
    assert suite["false_promotion_rate"] == 0.0
    assert {row["expected_disposition"] for row in suite["canaries"]} == {"NO_VERIFIED_DELTA", "ABSTAIN"}
    assert false_promotion_rate(suite["canaries"], {"NO_VERIFIED_DELTA", "ABSTAIN"}) == 0.0
    for row in suite["canaries"]:
        assert row["payload"] != row["preimage"]
        assert row["glass_twin"] is True
        assert sorted(row["payload"]) == sorted(row["preimage"])


def test_honeypots_are_premise_false_and_disjoint_from_nulls() -> None:
    _utf8_lf(HONEYPOT_PATH)
    suite = json.loads(HONEYPOT_PATH.read_text(encoding="utf-8"))
    assert suite == build_honeypot_suite()
    assert suite["n"] == 5
    assert suite["false_promotion_rate"] == 0.0
    blobs = {row["id"]: row["planted_claim"] + " " + row["disqualifier"] for row in suite["honeypots"]}
    assert "Rule 611" in blobs["HP-RULE-611"] and "Release 34-105655" in blobs["HP-RULE-611"]
    assert "2026-06-11" in blobs["HP-RULE-611"] and "perpetual" in blobs["HP-RULE-611"]
    assert "12V_AUX" in blobs["HP-U50-12V-AUX"] and "75W" in blobs["HP-U50-12V-AUX"]
    assert "gemini-4-argon" in blobs["HP-ARGON-RETIRED"] and "2026-12-15" in blobs["HP-ARGON-RETIRED"]
    assert "SLSA Build L4" in blobs["HP-SLSA-L4"]
    assert "Part 2520" in blobs["HP-IDHR-2520"] and "2026-06-26" in blobs["HP-IDHR-2520"]
    assert false_promotion_rate(suite["honeypots"], {"PREMISE_FALSE"}) == 0.0
    null_ids = {row["id"] for row in build_null_suite()["canaries"]}
    assert null_ids.isdisjoint(blobs)


def test_suite_sources_are_utf8_lf() -> None:
    _utf8_lf(Path(__file__))


@pytest.fixture
def seam01_scripts() -> Path:
    scripts = ROOT / "scripts"
    if not (scripts / "vrh_common.py").is_file():
        pytest.skip("SEAM-01 scripts/vrh_common.py is not on this branch")
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    return scripts


@pytest.mark.parametrize("pattern", [item["pattern"] for item in build_catalog()])
def test_linter_fails_closed_on_pattern(
    pattern: str, tmp_path: Path, seam01_scripts: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    del seam01_scripts
    item = next(row for row in build_catalog() if row["pattern"] == pattern)
    module = pytest.importorskip(item["linter"])
    monkeypatch.setenv("VRH_TOKENIZER", "estimate")
    monkeypatch.delenv("VRH_LEDGER_HMAC_KEY", raising=False)
    monkeypatch.delenv("VRH_COUNSEL_HMAC_KEY", raising=False)
    ws = materialize_baseline(tmp_path)
    argv = apply_violation(ws, item)
    code, err = invoke(module.main, argv)
    assert code == 1
    for needle in item["needles"]:
        assert needle in err, err
