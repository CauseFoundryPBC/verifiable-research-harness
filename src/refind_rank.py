"""Pure ReFind ranking helpers: FTS5 session/chunk reciprocal rank fusion and snippet scoring."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

RRF_K = 60
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def query_terms(query: str) -> list[str]:
    return list(dict.fromkeys(t.lower() for t in _TOKEN_RE.findall(query)))


def rank_rrf(conn: sqlite3.Connection, query: str, excluded: set[str], top_k: int) -> list[dict[str, Any]]:
    terms = query_terms(query)
    if not terms or top_k <= 0:
        return []
    fts_query = " OR ".join(terms)
    sess_rows = conn.execute(
        "SELECT session_id FROM sessions_fts WHERE sessions_fts MATCH ? ORDER BY bm25(sessions_fts) ASC, session_id ASC",
        (fts_query,),
    ).fetchall()
    session_ranks: dict[str, int] = {}
    for row in sess_rows:
        if row["session_id"] not in excluded:
            session_ranks[row["session_id"]] = len(session_ranks) + 1
    chunk_rows = conn.execute(
        "SELECT c.chunk_id, c.session_id, c.text, c.chunk_sha256, c.raw_sha256 "
        "FROM chunks_fts f JOIN chunks c ON c.chunk_id = f.chunk_id "
        "WHERE chunks_fts MATCH ? ORDER BY bm25(chunks_fts) ASC, c.chunk_id ASC",
        (fts_query,),
    ).fetchall()
    fallback_r2 = len(session_ranks) + 1
    scored: list[dict[str, Any]] = []
    r1 = 0
    for row in chunk_rows:
        sid = row["session_id"]
        if sid in excluded:
            continue
        r1 += 1
        r2 = session_ranks.get(sid, fallback_r2)
        scored.append({
            "chunk_id": row["chunk_id"], "session_id": sid, "text": row["text"],
            "chunk_sha256": row["chunk_sha256"], "raw_sha256": row["raw_sha256"],
            "chunk_rank": r1, "session_rank": r2, "rrf_score": 1.0 / (RRF_K + r1) + 1.0 / (RRF_K + r2),
        })
    scored.sort(key=lambda x: (-x["rrf_score"], x["chunk_rank"], x["session_rank"], x["chunk_id"]))
    return scored[:top_k]


def best_snippet(text: str, terms: list[str]) -> tuple[str, float]:
    sentences = [s.strip() for s in _SENTENCE_RE.split(text) if s.strip()] or [text.strip()]
    best_s, best_score = sentences[0], -1.0
    for sent in sentences:
        toks = [t.lower() for t in _TOKEN_RE.findall(sent)]
        tok_set = set(toks)
        score = (sum(1 for t in terms if t in tok_set) / len(terms)) + 0.01 * min(sum(toks.count(t) for t in terms), 10) if terms else 0.0
        if score > best_score:
            best_score, best_s = score, sent
    return best_s, best_score
