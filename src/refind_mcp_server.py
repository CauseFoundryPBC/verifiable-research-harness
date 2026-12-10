"""Stateless MCP 2026-07-28 ReFind A-RAG server over SQLite FTS5 + RRF (k=60)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

MCP_PROTOCOL_VERSION = "2026-07-28"
RRF_K = 60
DEFAULT_STATE_TTL_SECONDS = 900
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_CHUNK_RE = re.compile(r"(?:[^\r\n]+(?:\r?\n(?!\r?\n)[^\r\n]+)*)")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")


class ReFindEngine:
    """Read-only FTS5 indexer and session-aware RRF (k=60) A-RAG engine."""

    def __init__(
        self, raw_logs_dir: Path, db_path: Path | str = ":memory:",
        state_ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS, now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.raw_logs_dir = Path(raw_logs_dir)
        self.db_path = str(db_path)
        self.state_ttl_seconds = max(1, int(state_ttl_seconds))
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if self.db_path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(
            "CREATE TABLE IF NOT EXISTS sessions(session_id TEXT PRIMARY KEY, source_path TEXT UNIQUE NOT NULL, sha256 TEXT NOT NULL, raw_text TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS chunks(chunk_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, start_offset INTEGER NOT NULL, end_offset INTEGER NOT NULL, text TEXT NOT NULL, chunk_sha256 TEXT NOT NULL, raw_sha256 TEXT NOT NULL);"
            "CREATE VIRTUAL TABLE IF NOT EXISTS sessions_fts USING fts5(session_id UNINDEXED, text, tokenize='unicode61');"
            "CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(chunk_id UNINDEXED, session_id UNINDEXED, text, tokenize='unicode61');"
            "CREATE TABLE IF NOT EXISTS state_handles(handle TEXT PRIMARY KEY, user_id TEXT NOT NULL, scope_fingerprint TEXT NOT NULL, state_json TEXT NOT NULL, created_at_utc TEXT NOT NULL, expires_at_utc TEXT NOT NULL);"
        )

    def close(self) -> None:
        self.conn.close()

    def index_raw_logs(self) -> int:
        if not self.raw_logs_dir.is_dir():
            return 0
        files = sorted(
            p for p in self.raw_logs_dir.rglob("*")
            if p.is_file() and not any(part.startswith(".") for part in p.relative_to(self.raw_logs_dir).parts)
        )
        indexed = 0
        with self.conn:
            for path in files:
                raw_bytes = path.read_bytes()
                raw_sha = hashlib.sha256(raw_bytes).hexdigest()
                sid = path.relative_to(self.raw_logs_dir).as_posix()
                row = self.conn.execute("SELECT sha256 FROM sessions WHERE session_id = ?", (sid,)).fetchone()
                if row and row["sha256"] == raw_sha:
                    continue
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                self.conn.execute("DELETE FROM sessions_fts WHERE session_id = ?", (sid,))
                self.conn.execute("DELETE FROM chunks_fts WHERE session_id = ?", (sid,))
                self.conn.execute("DELETE FROM chunks WHERE session_id = ?", (sid,))
                self.conn.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?)", (sid, str(path.resolve()), raw_sha, raw_text))
                self.conn.execute("INSERT INTO sessions_fts VALUES (?, ?)", (sid, raw_text))
                for idx, m in enumerate(_CHUNK_RE.finditer(raw_text)):
                    ctext, cid = m.group(0), f"{sid}#c{idx:04d}"
                    c_sha = hashlib.sha256(ctext.encode("utf-8")).hexdigest()
                    self.conn.execute(
                        "INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (cid, sid, idx, m.start(), m.end(), ctext, c_sha, raw_sha),
                    )
                    self.conn.execute("INSERT INTO chunks_fts VALUES (?, ?, ?)", (cid, sid, ctext))
                indexed += 1
        return indexed

    def _resolve_state(self, user_id: str, scope_fingerprint: str, state_handle: str | None) -> dict[str, Any]:
        if not user_id or not scope_fingerprint:
            raise PermissionError("user_id and scope_fingerprint are required")
        if state_handle is None:
            return {"notes": [], "excluded_sessions": [], "last_obs": ""}
        row = self.conn.execute(
            "SELECT user_id, scope_fingerprint, state_json, expires_at_utc FROM state_handles WHERE handle = ?",
            (state_handle,),
        ).fetchone()
        if row is None:
            raise PermissionError("unknown state handle")
        if self._now() >= _parse_utc(row["expires_at_utc"]):
            with self.conn:
                self.conn.execute("DELETE FROM state_handles WHERE handle = ?", (state_handle,))
            raise PermissionError("expired state handle")
        if not (hmac.compare_digest(row["user_id"], user_id) and hmac.compare_digest(row["scope_fingerprint"], scope_fingerprint)):
            raise PermissionError("state handle binding mismatch")
        return json.loads(row["state_json"])

    def _mint_handle(self, user_id: str, scope_fingerprint: str, state: dict[str, Any]) -> tuple[str, str]:
        handle = secrets.token_urlsafe(32)
        now = self._now()
        exp_iso = _utc_iso(now + timedelta(seconds=self.state_ttl_seconds))
        with self.conn:
            self.conn.execute(
                "INSERT INTO state_handles VALUES (?, ?, ?, ?, ?, ?)",
                (handle, user_id, scope_fingerprint, json.dumps(state, sort_keys=True), _utc_iso(now), exp_iso),
            )
        return handle, exp_iso

    def _rank_rrf(self, query: str, excluded: set[str], top_k: int) -> list[dict[str, Any]]:
        terms = list(dict.fromkeys(t.lower() for t in _TOKEN_RE.findall(query)))
        if not terms or top_k <= 0:
            return []
        fts_query = " OR ".join(terms)
        sess_rows = self.conn.execute(
            "SELECT session_id FROM sessions_fts WHERE sessions_fts MATCH ? ORDER BY bm25(sessions_fts) ASC, session_id ASC",
            (fts_query,),
        ).fetchall()
        session_ranks: dict[str, int] = {}
        for row in sess_rows:
            if row["session_id"] not in excluded:
                session_ranks[row["session_id"]] = len(session_ranks) + 1
        chunk_rows = self.conn.execute(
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

    def keyword_search(self, query: str, user_id: str, scope_fingerprint: str, state_handle: str | None = None, top_k: int = 5) -> dict[str, Any]:
        state = self._resolve_state(user_id, scope_fingerprint, state_handle)
        hits = self._rank_rrf(query, set(state["excluded_sessions"]), top_k)
        results = [{k: h[k] for k in ("chunk_id", "session_id", "chunk_rank", "session_rank", "rrf_score", "raw_sha256")} for h in hits]
        state["last_obs"] = f"keyword_search:{query}:{len(results)}"
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state)
        return {"protocol_version": MCP_PROTOCOL_VERSION, "results": results, "excluded_sessions": state["excluded_sessions"], "state_handle": handle, "expires_at_utc": exp}

    def snippet_search(self, query: str, user_id: str, scope_fingerprint: str, state_handle: str | None = None, top_k: int = 5) -> dict[str, Any]:
        state = self._resolve_state(user_id, scope_fingerprint, state_handle)
        terms = list(dict.fromkeys(t.lower() for t in _TOKEN_RE.findall(query)))
        hits = self._rank_rrf(query, set(state["excluded_sessions"]), top_k)
        results: list[dict[str, Any]] = []
        for h in hits:
            sentences = [s.strip() for s in _SENTENCE_RE.split(h["text"]) if s.strip()] or [h["text"].strip()]
            best_s, best_score = sentences[0], -1.0
            for sent in sentences:
                toks = [t.lower() for t in _TOKEN_RE.findall(sent)]
                tok_set = set(toks)
                score = (sum(1 for t in terms if t in tok_set) / len(terms)) + 0.01 * min(sum(toks.count(t) for t in terms), 10) if terms else 0.0
                if score > best_score:
                    best_score, best_s = score, sent
            results.append({"chunk_id": h["chunk_id"], "session_id": h["session_id"], "snippet": best_s, "snippet_score": round(best_score, 6), "rrf_score": h["rrf_score"], "raw_sha256": h["raw_sha256"]})
        state["last_obs"] = f"snippet_search:{query}:{len(results)}"
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state)
        return {"protocol_version": MCP_PROTOCOL_VERSION, "results": results, "excluded_sessions": state["excluded_sessions"], "state_handle": handle, "expires_at_utc": exp}

    def chunk_read(self, chunk_id: str, user_id: str, scope_fingerprint: str, state_handle: str | None = None) -> dict[str, Any]:
        state = self._resolve_state(user_id, scope_fingerprint, state_handle)
        row = self.conn.execute(
            "SELECT c.chunk_id, c.session_id, c.start_offset, c.end_offset, c.text, c.chunk_sha256, c.raw_sha256, s.source_path "
            "FROM chunks c JOIN sessions s ON s.session_id = c.session_id WHERE c.chunk_id = ?",
            (chunk_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown chunk_id: {chunk_id}")
        src = Path(row["source_path"])
        if not src.is_file():
            raise ValueError("raw log integrity verification failed: missing source file")
        raw_bytes = src.read_bytes()
        live_raw_sha = hashlib.sha256(raw_bytes).hexdigest()
        live_slice = raw_bytes.decode("utf-8", errors="replace")[row["start_offset"]:row["end_offset"]]
        live_chunk_sha = hashlib.sha256(live_slice.encode("utf-8")).hexdigest()
        if not (hmac.compare_digest(live_raw_sha, row["raw_sha256"]) and live_slice == row["text"] and hmac.compare_digest(live_chunk_sha, row["chunk_sha256"])):
            raise ValueError("raw log integrity verification failed: hash or text mismatch")
        if row["session_id"] not in state["excluded_sessions"]:
            state["excluded_sessions"].append(row["session_id"])
        state["notes"].append(f"read:{chunk_id}")
        state["last_obs"] = f"chunk_read:{chunk_id}"
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state)
        return {
            "protocol_version": MCP_PROTOCOL_VERSION, "chunk_id": row["chunk_id"], "session_id": row["session_id"],
            "text": row["text"], "chunk_sha256": row["chunk_sha256"], "raw_sha256": row["raw_sha256"],
            "integrity_verified": True, "excluded_sessions": state["excluded_sessions"], "state_handle": handle, "expires_at_utc": exp,
        }

    def server_discover(self) -> dict[str, Any]:
        return {"protocol_version": MCP_PROTOCOL_VERSION, "transport": "stdio", "stateless": True, "methods": ["server/discover", "tools/list", "tools/call"], "tools": ["keyword_search", "snippet_search", "chunk_read"], "read_only": True}


def build_mcp_server(engine: ReFindEngine) -> MCPServer:
    server = MCPServer(name="refind-arag", version="1.0.0", instructions=f"Stateless read-only ReFind A-RAG server ({MCP_PROTOCOL_VERSION})")
    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    for fn in (engine.keyword_search, engine.snippet_search, engine.chunk_read):
        server.add_tool(fn, name=fn.__name__, annotations=ro)
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stateless ReFind A-RAG MCP Server")
    parser.add_argument("--raw-logs", type=Path, default=Path("scratch/raw_logs"))
    parser.add_argument("--db", default=":memory:")
    parser.add_argument("--ttl", type=int, default=DEFAULT_STATE_TTL_SECONDS)
    parser.add_argument("--discover", action="store_true")
    args = parser.parse_args(argv)
    engine = ReFindEngine(args.raw_logs, db_path=args.db, state_ttl_seconds=args.ttl)
    engine.index_raw_logs()
    try:
        if args.discover:
            print(json.dumps(engine.server_discover(), sort_keys=True))
            return 0
        build_mcp_server(engine).run(transport="stdio")
        return 0
    finally:
        engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
