"""Self-contained deterministic SEAM-02 tests (ReFind MCP, memtxn WAL, Packet Critic)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import scripts.export_review_packets as exporter  # noqa: E402
import scripts.memtxn_commit as memtxn  # noqa: E402
from src.refind_mcp_server import (  # noqa: E402
    MCP_PROTOCOL_VERSION,
    RRF_K,
    ReFindEngine,
    build_mcp_server,
    main as refind_main,
)

SEED = 42
SCHEMA_FIXTURE = ROOT / "tests" / "fixtures" / "receipt_schema_seam02.json"
rng = random.Random(SEED)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _make_receipt(
    claim_id: str,
    *,
    evidence_class: str = "PRIMARY_SOURCE",
    status: str = "SETTLED",
    author_family: str = "google",
    critic_family: str = "anthropic",
    created_at: str = "2026-12-10T10:00:00Z",
    ttl_expires: str = "2026-12-17T10:00:00Z",
    blinded_input: bool = True,
    chunk_min_score: float = 0.88,
    test_gaming_detected: bool = False,
    verdict: str = "PASS",
    derived_from: list[str] | None = None,
    witness: dict[str, Any] | None = None,
    abstention_code: str | None = None,
    supersedes_claim_id: str | None = None,
    caller_marked_inference: bool = False,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "record_type": "CLAIM",
        "claim_id": claim_id,
        "claim_text": f"Verified claim {claim_id} deterministic assertion",
        "evidence_class": evidence_class,
        "status": status,
        "created_at_utc": created_at,
        "ttl_expires_at_utc": ttl_expires,
        "author_model_family": author_family,
        "critic_audit": {
            "critic_model_family": critic_family,
            "blinded_input": blinded_input,
            "chunk_min_score": chunk_min_score,
            "test_gaming_detected": test_gaming_detected,
            "verdict": verdict,
        },
        "witness": witness or {},
        "derived_from": list(derived_from or []),
        "caller_marked_inference": caller_marked_inference,
    }
    if abstention_code is not None:
        rec["abstention_code"] = abstention_code
    if supersedes_claim_id is not None:
        rec["supersedes_claim_id"] = supersedes_claim_id
    rec["receipt_hash_sha256"] = memtxn.compute_receipt_hash(rec)
    return rec


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. ReFind MCP 2026-07-28 Stateless A-RAG Server Tests
# ---------------------------------------------------------------------------


def test_refind_static_guardrails_and_loc() -> None:
    server_path = ROOT / "src" / "refind_mcp_server.py"
    src_text = server_path.read_text(encoding="utf-8")
    assert len(src_text.splitlines()) <= 250

    for mod_path in (
        server_path,
        ROOT / "scripts" / "memtxn_commit.py",
        ROOT / "scripts" / "export_review_packets.py",
    ):
        text = mod_path.read_text(encoding="utf-8")
        low = text.lower()
        for forbidden_sdk in (
            " ".join(("import", "anthropic")),
            " ".join(("import", "openai")),
            "-".join(("google", "genai")),
            ".".join(("google", "genai")),
            "_".join(("xai", "sdk")),
        ):
            assert forbidden_sdk not in low
        for forbidden_proto in (
            "-".join(("mcp", "session", "id")),
            "+".join(("http", "sse")),
            "_".join(("dynamic", "client", "registration")),
            "_".join(("token", "passthrough")),
        ):
            assert forbidden_proto not in low
        for retired in (
            "-".join(("gemini", "4", "argon")),
            " ".join(("slsa", "build", "l4")),
        ):
            assert retired not in low


def test_refind_rrf_ranking_excluded_sessions_and_integrity(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw_logs"
    raw_dir.mkdir()
    (raw_dir / ".gitkeep").write_text("", encoding="utf-8")

    # Session A has strong whole-session density for "quantum latch telemetry".
    s_a = (
        "Intro paragraph about telemetry baselines.\n\n"
        "Quantum latch telemetry measured 12ms p99 latency under load. "
        "Zero drops observed across 1000 frames.\n\n"
        "Telemetry quantum latch confirmation repeated in summary."
    )
    # Session B has a single chunk mention.
    s_b = (
        "Unrelated cooling loop calibration notes.\n\n"
        "Quantum latch telemetry checkpoint logged once."
    )
    p_a = raw_dir / "session_a.log"
    p_b = raw_dir / "session_b.log"
    p_a.write_text(s_a, encoding="utf-8")
    p_b.write_text(s_b, encoding="utf-8")
    sha_a_before = _sha256_bytes(p_a.read_bytes())
    sha_b_before = _sha256_bytes(p_b.read_bytes())

    clock = [datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)]
    db_file = tmp_path / "refind.sqlite3"
    engine = ReFindEngine(raw_dir, db_path=db_file, state_ttl_seconds=60, now_fn=lambda: clock[0])
    assert engine.index_raw_logs() == 2
    assert engine.index_raw_logs() == 0  # idempotent skip when sha256 unchanged
    assert _sha256_bytes(p_a.read_bytes()) == sha_a_before
    assert _sha256_bytes(p_b.read_bytes()) == sha_b_before

    res1 = engine.keyword_search("quantum latch telemetry", user_id="u1", scope_fingerprint="scope-alpha", top_k=5)
    assert res1["protocol_version"] == MCP_PROTOCOL_VERSION
    assert res1["results"]
    top = res1["results"][0]
    expected_rrf = 1.0 / (RRF_K + top["chunk_rank"]) + 1.0 / (RRF_K + top["session_rank"])
    assert top["rrf_score"] == pytest.approx(expected_rrf, rel=1e-12)
    h1 = res1["state_handle"]
    assert len(h1) >= 32

    snip = engine.snippet_search("p99 latency drops", user_id="u1", scope_fingerprint="scope-alpha", state_handle=h1, top_k=3)
    assert snip["results"][0]["chunk_id"] == "session_a.log#c0001"
    assert "12ms p99 latency" in snip["results"][0]["snippet"]
    assert snip["results"][0]["raw_sha256"] == sha_a_before
    h2 = snip["state_handle"]

    # Reading chunk from session_a marks session_a as excluded in the new handle.
    read_res = engine.chunk_read("session_a.log#c0001", user_id="u1", scope_fingerprint="scope-alpha", state_handle=h2)
    assert read_res["integrity_verified"] is True
    assert read_res["raw_sha256"] == sha_a_before
    assert "Quantum latch telemetry measured 12ms" in read_res["text"]
    assert read_res["excluded_sessions"] == ["session_a.log"]
    h3 = read_res["state_handle"]

    # Subsequent search using h3 excludes session_a.log and surfaces session_b.log only.
    res2 = engine.keyword_search("quantum latch telemetry", user_id="u1", scope_fingerprint="scope-alpha", state_handle=h3, top_k=5)
    assert all(item["session_id"] != "session_a.log" for item in res2["results"])
    assert any(item["session_id"] == "session_b.log" for item in res2["results"])

    # Empty query returns empty results cleanly.
    empty_res = engine.keyword_search("!!!", user_id="u1", scope_fingerprint="scope-alpha", state_handle=h3, top_k=5)
    assert empty_res["results"] == []

    # Security: handle binding mismatch (user_id / scope_fingerprint), unknown handle, empty identity, expired TTL.
    with pytest.raises(PermissionError, match="binding mismatch"):
        engine.keyword_search("quantum", user_id="u2", scope_fingerprint="scope-alpha", state_handle=h3)
    with pytest.raises(PermissionError, match="binding mismatch"):
        engine.keyword_search("quantum", user_id="u1", scope_fingerprint="scope-other", state_handle=h3)
    with pytest.raises(PermissionError, match="unknown state handle"):
        engine.keyword_search("quantum", user_id="u1", scope_fingerprint="scope-alpha", state_handle="bogus-handle")
    with pytest.raises(PermissionError, match="required"):
        engine.keyword_search("quantum", user_id="", scope_fingerprint="scope-alpha")
    with pytest.raises(KeyError, match="unknown chunk_id"):
        engine.chunk_read("missing#c0000", user_id="u1", scope_fingerprint="scope-alpha")

    # Expire handle.
    clock[0] = clock[0] + timedelta(seconds=61)
    with pytest.raises(PermissionError, match="expired state handle"):
        engine.keyword_search("quantum", user_id="u1", scope_fingerprint="scope-alpha", state_handle=h3)

    # Tampering raw log fails closed on chunk_read integrity check.
    p_a.write_text(s_a + " TAMPERED", encoding="utf-8")
    with pytest.raises(ValueError, match="integrity verification failed"):
        engine.chunk_read("session_a.log#c0001", user_id="u1", scope_fingerprint="scope-alpha")
    p_a.unlink()
    with pytest.raises(ValueError, match="missing source file"):
        engine.chunk_read("session_a.log#c0001", user_id="u1", scope_fingerprint="scope-alpha")
    engine.close()


def test_refind_mcp_server_tools_and_discover(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    raw_dir = tmp_path / "raw_logs"
    raw_dir.mkdir()
    (raw_dir / "trace.log").write_text("Alpha signal verified.\n\nBeta drift absent.", encoding="utf-8")

    engine = ReFindEngine(raw_dir)
    engine.index_raw_logs()
    disc = engine.server_discover()
    assert disc["protocol_version"] == "2026-07-28"
    assert disc["stateless"] is True
    assert disc["read_only"] is True
    assert disc["tools"] == ["keyword_search", "snippet_search", "chunk_read"]

    server = build_mcp_server(engine)

    async def _exercise() -> tuple[list[Any], Any, Any, Any]:
        tools = await server.list_tools()
        kw = await server.call_tool("keyword_search", {"query": "Alpha", "user_id": "u", "scope_fingerprint": "s"})
        sn = await server.call_tool("snippet_search", {"query": "Alpha", "user_id": "u", "scope_fingerprint": "s"})
        cr = await server.call_tool("chunk_read", {"chunk_id": "trace.log#c0000", "user_id": "u", "scope_fingerprint": "s"})
        return tools, kw, sn, cr

    tools, kw_res, sn_res, cr_res = asyncio.run(_exercise())
    assert [t.name for t in tools] == ["keyword_search", "snippet_search", "chunk_read"]
    assert all(t.annotations and t.annotations.read_only_hint is True for t in tools)
    assert kw_res.is_error is False
    assert sn_res.is_error is False
    assert cr_res.is_error is False
    assert json.loads(cr_res.content[0].text)["integrity_verified"] is True
    engine.close()

    assert refind_main(["--raw-logs", str(raw_dir), "--discover"]) == 0
    cli_disc = json.loads(capsys.readouterr().out)
    assert cli_disc["protocol_version"] == "2026-07-28"


# ---------------------------------------------------------------------------
# 2. memtxn_commit External WAL Airlock & Revocation Cascade Tests
# ---------------------------------------------------------------------------


def _workspace(tmp_path: Path) -> dict[str, Path]:
    ws = {
        "root": tmp_path,
        "drafts": tmp_path / "scratch" / "daily_drafts",
        "raw": tmp_path / "scratch" / "raw_logs",
        "quarantine": tmp_path / "scratch" / "quarantine",
        "ledger": tmp_path / "evidence_ledger" / "receipts.jsonl",
        "wal": tmp_path / "evidence_ledger" / "memtxn_wal.sqlite3",
    }
    for k in ("drafts", "raw", "quarantine"):
        ws[k].mkdir(parents=True, exist_ok=True)
    ws["ledger"].parent.mkdir(parents=True, exist_ok=True)
    return ws


def _run_commit(ws: dict[str, Path], candidate_paths: list[Path] | None = None) -> tuple[bool, dict[str, Any]]:
    return memtxn.commit_candidates(
        root=ws["root"],
        drafts_dir=ws["drafts"],
        ledger_path=ws["ledger"],
        raw_logs_dir=ws["raw"],
        quarantine_dir=ws["quarantine"],
        wal_db_path=ws["wal"],
        schema_path=SCHEMA_FIXTURE,
        candidate_paths=candidate_paths,
    )


def test_memtxn_valid_primary_and_executed_commit(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    snap = ws["raw"] / "primary_01.txt"
    snap_text = "Header line\nExact primary quote: p99=11.4ms across 5000 requests.\nFooter\n"
    snap.write_bytes(snap_text.encode("utf-8"))

    out_log = ws["raw"] / "pytest_out.txt"
    out_text = "5 passed in 0.12s\n"
    out_log.write_bytes(out_text.encode("utf-8"))

    c1 = _make_receipt(
        "CLM-101",
        evidence_class="PRIMARY_SOURCE",
        witness={
            "raw_log_path": "primary_01.txt",
            "snapshot_sha256": _sha256_text(snap_text),
            "verbatim_quote": "Exact primary quote: p99=11.4ms across 5000 requests.",
        },
    )
    c2 = _make_receipt(
        "CLM-102",
        evidence_class="EXECUTED_ARTIFACT",
        derived_from=["CLM-101"],
        witness={
            "stdout_path": "pytest_out.txt",
            "stdout_sha256": _sha256_text(out_text),
            "command_exit_code": 0,
        },
    )
    _write_json(ws["drafts"] / "01.json", c1)
    _write_json(ws["drafts"] / "02.json", c2)

    rc = memtxn.main([
        "--root", str(ws["root"]),
        "--drafts-dir", str(ws["drafts"]),
        "--ledger", str(ws["ledger"]),
        "--raw-logs-dir", str(ws["raw"]),
        "--quarantine-dir", str(ws["quarantine"]),
        "--wal-db", str(ws["wal"]),
        "--schema", str(SCHEMA_FIXTURE),
    ])
    assert rc == 0
    lines = [json.loads(ln) for ln in ws["ledger"].read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert [r["claim_id"] for r in lines] == ["CLM-101", "CLM-102"]
    assert not list(ws["drafts"].glob("*.json"))


def test_memtxn_rejections_rollback_byte_identical_and_quarantine(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    snap = ws["raw"] / "obs.txt"
    snap_text = "Observed baseline: throughput=420 req/s.\n"
    snap.write_bytes(snap_text.encode("utf-8"))
    out_log = ws["raw"] / "exec.txt"
    out_text = "ALL GREEN\n"
    out_log.write_bytes(out_text.encode("utf-8"))

    base_primary = {
        "raw_log_path": "obs.txt",
        "snapshot_sha256": _sha256_text(snap_text),
        "verbatim_quote": "Observed baseline: throughput=420 req/s.",
    }
    seed_claim = _make_receipt("CLM-BASE", witness=base_primary)
    ok, _ = _run_commit(ws, [_write_json(tmp_path / "seed.json", seed_claim)])
    assert ok is True
    preimage = ws["ledger"].read_bytes()

    hyp_claim = _make_receipt("CLM-HYP", evidence_class="HYPOTHESIS_DESIGN", status="HYPOTHESIS_ONLY")
    # Also seed a HYPOTHESIS_DESIGN directly in ledger to test downstream taint rejection.
    with ws["ledger"].open("ab") as fh:
        fh.write((json.dumps(hyp_claim, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
    preimage = ws["ledger"].read_bytes()

    bad_cases: list[tuple[str, dict[str, Any]]] = [
        ("same_family", _make_receipt("CLM-BAD-01", author_family="google", critic_family="google", witness=base_primary)),
        ("ttl_over_14d", _make_receipt("CLM-BAD-02", ttl_expires="2026-12-25T10:00:00Z", witness=base_primary)),
        ("ttl_zero", _make_receipt("CLM-BAD-03", ttl_expires="2026-12-10T10:00:00Z", witness=base_primary)),
        ("unblinded", _make_receipt("CLM-BAD-04", blinded_input=False, witness=base_primary)),
        ("low_score", _make_receipt("CLM-BAD-05", chunk_min_score=0.74, witness=base_primary)),
        ("test_gaming", _make_receipt("CLM-BAD-06", test_gaming_detected=True, witness=base_primary)),
        ("bad_verdict", _make_receipt("CLM-BAD-07", verdict="FAIL", witness=base_primary)),
        ("tampered_quote", _make_receipt("CLM-BAD-08", witness={**base_primary, "verbatim_quote": "Fabricated quote"})),
        ("tampered_snap_sha", _make_receipt("CLM-BAD-09", witness={**base_primary, "snapshot_sha256": "0" * 64})),
        ("path_traversal", _make_receipt("CLM-BAD-10", witness={**base_primary, "raw_log_path": "../secret.txt"})),
        ("nonzero_exit", _make_receipt("CLM-BAD-11", evidence_class="EXECUTED_ARTIFACT", witness={"stdout_path": "exec.txt", "stdout_sha256": _sha256_text(out_text), "command_exit_code": 2})),
        ("tampered_stdout_sha", _make_receipt("CLM-BAD-12", evidence_class="EXECUTED_ARTIFACT", witness={"stdout_path": "exec.txt", "stdout_sha256": "f" * 64, "command_exit_code": 0})),
        ("hypothesis_auto_q", _make_receipt("CLM-BAD-13", evidence_class="HYPOTHESIS_DESIGN", status="HYPOTHESIS_ONLY")),
        ("caller_inference", _make_receipt("CLM-BAD-14", caller_marked_inference=True, witness=base_primary)),
        ("self_cycle", _make_receipt("CLM-BAD-15", derived_from=["CLM-BAD-15"], witness=base_primary)),
        ("cites_hypothesis", _make_receipt("CLM-BAD-16", derived_from=["CLM-HYP"], witness=base_primary)),
        ("cites_unknown", _make_receipt("CLM-BAD-17", derived_from=["CLM-MISSING"], witness=base_primary)),
        ("duplicate_id", _make_receipt("CLM-BASE", witness=base_primary)),
    ]
    # Tampered receipt hash.
    tampered_hash = _make_receipt("CLM-BAD-18", witness=base_primary)
    tampered_hash["receipt_hash_sha256"] = "a" * 64
    bad_cases.append(("tampered_receipt_hash", tampered_hash))
    # Schema violation (missing required claim_text).
    schema_bad = _make_receipt("CLM-BAD-19", witness=base_primary)
    del schema_bad["claim_text"]
    bad_cases.append(("schema_missing_field", schema_bad))

    for idx, (label, rec) in enumerate(bad_cases):
        cand = ws["drafts"] / f"bad_{idx:02d}_{label}.json"
        _write_json(cand, rec)
        rc = memtxn.main([
            "--root", str(ws["root"]),
            "--drafts-dir", str(ws["drafts"]),
            "--ledger", str(ws["ledger"]),
            "--raw-logs-dir", str(ws["raw"]),
            "--quarantine-dir", str(ws["quarantine"]),
            "--wal-db", str(ws["wal"]),
            "--schema", str(SCHEMA_FIXTURE),
        ])
        assert rc == 1, f"{label} unexpectedly passed"
        assert ws["ledger"].read_bytes() == preimage, f"{label} mutated ledger"
        q_cand = ws["quarantine"] / cand.name
        q_rep = ws["quarantine"] / f"{cand.stem}.rejection.json"
        assert q_cand.is_file() and q_rep.is_file()
        rep_obj = json.loads(q_rep.read_text(encoding="utf-8"))
        assert rep_obj["rollback_verified"] is True

    # 2-node cycle in a single batch must also fail with byte-identical rollback.
    cyc_a = _make_receipt("CLM-CYC-A", derived_from=["CLM-CYC-B"], witness=base_primary)
    cyc_b = _make_receipt("CLM-CYC-B", derived_from=["CLM-CYC-A"], witness=base_primary)
    _write_json(ws["drafts"] / "cyc_a.json", cyc_a)
    _write_json(ws["drafts"] / "cyc_b.json", cyc_b)
    ok_cyc, rep_cyc = _run_commit(ws)
    assert ok_cyc is False
    assert ws["ledger"].read_bytes() == preimage
    assert "cycle" in json.dumps(rep_cyc).lower()


def test_memtxn_premise_false_revocation_cascade(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    snap = ws["raw"] / "evidence.txt"
    snap_text = "Premise A observed.\nPremise B derived.\nPremise C derived.\nUnrelated X.\nPremise A refuted.\n"
    snap.write_bytes(snap_text.encode("utf-8"))
    snap_sha = _sha256_text(snap_text)

    def _w(q: str) -> dict[str, Any]:
        return {"raw_log_path": "evidence.txt", "snapshot_sha256": snap_sha, "verbatim_quote": q}

    # Seed CLM-A -> CLM-B -> CLM-C and unrelated CLM-X.
    for cid, parents, quote in [
        ("CLM-A", [], "Premise A observed."),
        ("CLM-B", ["CLM-A"], "Premise B derived."),
        ("CLM-C", ["CLM-B"], "Premise C derived."),
        ("CLM-X", [], "Unrelated X."),
    ]:
        _write_json(ws["drafts"] / f"{cid}.json", _make_receipt(cid, derived_from=parents, witness=_w(quote)))
    ok_seed, res_seed = _run_commit(ws)
    assert ok_seed is True and res_seed["committed"] == 4

    # Commit PREMISE_FALSE superseding CLM-A -> cascades UNSETTLED_UPSTREAM_REVOKED to CLM-B and CLM-C only.
    fix = _make_receipt(
        "CLM-FIX-A",
        verdict="PREMISE_KILLED",
        abstention_code="PREMISE_FALSE",
        supersedes_claim_id="CLM-A",
        witness=_w("Premise A refuted."),
    )
    _write_json(ws["drafts"] / "fix_a.json", fix)
    ok_fix, res_fix = _run_commit(ws)
    assert ok_fix is True
    assert res_fix["revoked_descendants"] == ["CLM-B", "CLM-C"]

    ledger_rows = [json.loads(ln) for ln in ws["ledger"].read_text(encoding="utf-8").splitlines() if ln.strip()]
    revocations = [r for r in ledger_rows if r.get("record_type") == "REVOCATION"]
    assert {r["target_claim_id"] for r in revocations} == {"CLM-B", "CLM-C"}
    assert all(r["status"] == "UNSETTLED_UPSTREAM_REVOKED" for r in revocations)

    # Subsequent candidate citing CLM-C (now UNSETTLED_UPSTREAM_REVOKED) must fail closed.
    preimage = ws["ledger"].read_bytes()
    bad_downstream = _make_receipt("CLM-D", derived_from=["CLM-C"], witness=_w("Premise C derived."))
    _write_json(ws["drafts"] / "d.json", bad_downstream)
    ok_d, rep_d = _run_commit(ws)
    assert ok_d is False
    assert ws["ledger"].read_bytes() == preimage
    assert "UNSETTLED_UPSTREAM_REVOKED" in json.dumps(rep_d)


# ---------------------------------------------------------------------------
# 3. $0 Subscription Packet-Mode Blinded Critic Exporter & Ingestor Tests
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout


def test_export_review_packets_blinding_splitting_and_limits(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")

    (repo / "mod_a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "mod_b.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    # Include all 13 model/vendor identity terms across modified files and >14336 bytes total split across files.
    leaked_comment = (
        "# Authors: Claude, Anthropic, Gemini, Google DeepMind, gpt-4o, OpenAI, "
        "Grok, xAI, Opus, Sonnet, Fable, Neon, Hydrogen.\n"
    )
    lines_a = [leaked_comment] + [f"val_a_{i} = {rng.randint(100, 999)}\n" for i in range(420)]
    lines_b = [leaked_comment] + [f"val_b_{i} = {rng.randint(100, 999)}\n" for i in range(420)]
    (repo / "mod_a.py").write_text("".join(lines_a), encoding="utf-8")
    (repo / "mod_b.py").write_text("".join(lines_b), encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "feature")

    out_dir = tmp_path / "packets"
    rc = exporter.main([
        "--export",
        "--repo", str(repo),
        "--base", "HEAD~1",
        "--head", "HEAD",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    packets = sorted(out_dir.glob("chunk_*.md"))
    assert len(packets) >= 2
    for pkt in packets:
        content = pkt.read_text(encoding="utf-8")
        assert exporter.BLINDING_RE.search(content) is None
        assert exporter.REDACTED in content
        assert "Required JSON Verdict Rubric" in content
        # Verify the diff block inside each chunk respects MAX_CHUNK_BYTES.
        diff_body = content.split("```diff\n", 1)[1].split("\n```", 1)[0]
        assert len(diff_body.encode("utf-8")) <= exporter.MAX_CHUNK_BYTES

    # Oversized total diff (> 65536 bytes) must fail closed (exit 1).
    big_lines = [f"big_var_{i} = 'payload_padding_0123456789abcdef'\n" for i in range(1800)]
    (repo / "big.py").write_text("".join(big_lines), encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "too big")
    assert exporter.main([
        "--export", "--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--out-dir", str(out_dir)
    ]) == 1

    # Bad git ref fails closed (exit 1).
    assert exporter.main([
        "--export", "--repo", str(repo), "--base", "NONEXISTENT_REF", "--out-dir", str(out_dir)
    ]) == 1

    # Single oversized file with multiple hunks and oversized single line splits <= max_chunk_bytes.
    assert exporter.split_diff_chunks("") == []
    hunk_diff = (
        "diff --git a/big.py b/big.py\n"
        "@@ -1,2 +1,200 @@\n" + "".join(f"+line_{i} = '0123456789abcdef'\n" for i in range(180))
        + "@@ -300,2 +300,200 @@\n" + "".join(f"+line_b_{i} = '0123456789abcdef'\n" for i in range(180))
    )
    hunk_chunks = exporter.split_diff_chunks(hunk_diff, max_chunk_bytes=4096)
    assert len(hunk_chunks) >= 3
    assert all(len(c.encode("utf-8")) <= 4096 for c in hunk_chunks)

    long_line_diff = "diff --git a/one.txt b/one.txt\n@@ -1 +1 @@\n+" + ("é" * 5000) + "\n"
    long_chunks = exporter.split_diff_chunks(long_line_diff, max_chunk_bytes=2048)
    assert len(long_chunks) >= 4
    assert all(len(c.encode("utf-8")) <= 2048 for c in long_chunks)

    # Empty diff between identical commits fails closed.
    assert exporter.main([
        "--export", "--repo", str(repo), "--base", "HEAD", "--head", "HEAD", "--out-dir", str(out_dir)
    ]) == 1


def test_ingest_verdicts_cross_family_and_fail_closed(tmp_path: Path) -> None:
    v_ok = tmp_path / "verdicts_ok"
    v_ok.mkdir()
    _write_json(v_ok / "chunk_01.json", {
        "chunk_id": "chunk_01",
        "author_model_family": "google",
        "critic_model_family": "anthropic",
        "blinded_input": True,
        "test_gaming_detected": False,
        "chunk_score": 0.91,
        "verdict": "PASS",
        "critic_payload": "Clean deterministic diff with no identity leakage.",
    })
    _write_json(v_ok / "chunk_02.json", {
        "chunk_id": "chunk_02",
        "author_model_family": "google",
        "critic_model_family": "xai",
        "blinded_input": True,
        "test_gaming_detected": False,
        "chunk_score": 0.75,
        "verdict": "PASS",
    })
    summary_path = tmp_path / "summary.json"
    assert exporter.main(["--ingest", str(v_ok), "--author-family", "google", "--out-summary", str(summary_path)]) == 0
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["ok"] is True
    assert summary["chunk_min_score"] == 0.75

    # min(chunk_scores) < 0.75 must fail closed (exit 1).
    v_low = tmp_path / "verdicts_low"
    v_low.mkdir()
    _write_json(v_low / "chunk_01.json", {
        "author_model_family": "google",
        "critic_model_family": "anthropic",
        "blinded_input": True,
        "test_gaming_detected": False,
        "chunk_score": 0.95,
        "verdict": "PASS",
    })
    _write_json(v_low / "chunk_02.json", {
        "author_model_family": "google",
        "critic_model_family": "anthropic",
        "blinded_input": True,
        "test_gaming_detected": False,
        "chunk_score": 0.74,
        "verdict": "PASS",
    })
    assert exporter.main(["--ingest", str(v_low)]) == 1

    # Same-family, unblinded, test_gaming, leaked critic_payload, missing/empty dirs all fail closed.
    for idx, bad_obj in enumerate([
        {"author_model_family": "google", "critic_model_family": "google", "blinded_input": True, "test_gaming_detected": False, "chunk_score": 0.9, "verdict": "PASS"},
        {"author_model_family": "google", "critic_model_family": "anthropic", "blinded_input": False, "test_gaming_detected": False, "chunk_score": 0.9, "verdict": "PASS"},
        {"author_model_family": "google", "critic_model_family": "anthropic", "blinded_input": True, "test_gaming_detected": True, "chunk_score": 0.9, "verdict": "PASS"},
        {"author_model_family": "google", "critic_model_family": "anthropic", "blinded_input": True, "test_gaming_detected": False, "chunk_score": 0.9, "verdict": "FAIL"},
        {"author_model_family": "google", "critic_model_family": "anthropic", "blinded_input": True, "test_gaming_detected": False, "chunk_score": 0.9, "verdict": "PASS", "critic_payload": "Written by Claude"},
        {"author_model_family": "anthropic", "critic_model_family": "google", "blinded_input": True, "test_gaming_detected": False, "chunk_score": 1.5, "verdict": "PASS"},
        {"author_model_family": "google", "critic_model_family": "anthropic", "blinded_input": True, "test_gaming_detected": False, "chunk_score": "bad", "verdict": "PASS"},
        ["not-an-object"],
    ]):
        d = tmp_path / f"bad_ing_{idx}"
        _write_json(d / "v.json", bad_obj)
        assert exporter.main(["--ingest", str(d), "--author-family", "google"]) == 1

    bad_json_dir = tmp_path / "bad_json_verdicts"
    bad_json_dir.mkdir()
    (bad_json_dir / "broken.json").write_text("{broken", encoding="utf-8")
    assert exporter.main(["--ingest", str(bad_json_dir)]) == 1

    # Empty drafts directory returns 0 with committed == 0.
    ws_empty = _workspace(tmp_path / "ws_empty")
    ok_empty, res_empty = _run_commit(ws_empty)
    assert ok_empty is True and res_empty["committed"] == 0

    empty_dir = tmp_path / "empty_verdicts"
    empty_dir.mkdir()
    assert exporter.main(["--ingest", str(empty_dir)]) == 1
    assert exporter.main(["--ingest", str(tmp_path / "does_not_exist")]) == 1
