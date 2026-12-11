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

from src.oauth21 import OAuthVerifier
from src.refind_rank import RRF_K, best_snippet, query_terms, rank_rrf

MCP_PROTOCOL_VERSION = "2026-07-28"
DEFAULT_STATE_TTL_SECONDS = 900
_CHUNK_RE = re.compile(r"(?:[^\r\n]+(?:\r?\n(?!\r?\n)[^\r\n]+)*)")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")


def _scope_fingerprint(claims: dict[str, Any]) -> str:
    aud = claims["aud"]
    basis = [claims["iss"], sorted([aud] if isinstance(aud, str) else aud), sorted(set(str(claims.get("scope", "")).split()))]
    return hashlib.sha256(json.dumps(basis, separators=(",", ":")).encode("utf-8")).hexdigest()


class ReFindEngine:
    """Read-only FTS5 indexer and session-aware RRF (k=60) A-RAG engine."""

    def __init__(
        self, raw_logs_dir: Path, db_path: Path | str = ":memory:",
        state_ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS, now_fn: Callable[[], datetime] | None = None,
        verifier: OAuthVerifier | None = None,
    ) -> None:
        self.raw_logs_dir = Path(raw_logs_dir)
        self.db_path = str(db_path)
        self.state_ttl_seconds = max(1, int(state_ttl_seconds))
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self.verifier = verifier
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

    def _principal(self, user_id: str, scope_fingerprint: str, access_token: str | None) -> tuple[str, str, datetime | None]:
        # Server-side identity comes from verified OAuth 2.1 claims when a verifier is configured; the
        # client may not assert a different one. Without a verifier (local stdio, credentials from the
        # environment per MCP) a presented bearer token is refused rather than silently ignored.
        if self.verifier is None:
            if access_token is not None:
                raise PermissionError("bearer token presented but no OAuth verifier is configured")
            return user_id, scope_fingerprint, None
        claims = self.verifier.verify(access_token or "")
        derived = (claims["sub"], _scope_fingerprint(claims))
        if (user_id or derived[0], scope_fingerprint or derived[1]) != derived:
            raise PermissionError("token identity binding mismatch")
        return derived[0], derived[1], datetime.fromtimestamp(claims["exp"], timezone.utc)

    def _resolve_state(self, user_id: str, scope_fingerprint: str, handle: str | None) -> dict[str, Any]:
        if not user_id or not scope_fingerprint:
            raise PermissionError("user_id and scope_fingerprint are required")
        if handle is None:
            return {"notes": [], "excluded_sessions": [], "last_obs": ""}
        row = self.conn.execute(
            "SELECT handle, user_id, scope_fingerprint, state_json, expires_at_utc FROM state_handles WHERE handle = ?", (handle,),
        ).fetchone()
        if row is None:
            raise PermissionError("unknown state handle")
        if self._now() >= _parse_utc(row["expires_at_utc"]):
            with self.conn:
                self.conn.execute("DELETE FROM state_handles WHERE handle = ?", (handle,))
            raise PermissionError("expired state handle")
        bound = (row["user_id"], row["scope_fingerprint"], row["handle"])
        if not all(hmac.compare_digest(a.encode(), b.encode()) for a, b in zip(bound, (user_id, scope_fingerprint, handle))):
            raise PermissionError("state handle binding mismatch")
        return json.loads(row["state_json"])

    def _mint_handle(self, user_id: str, scope_fingerprint: str, state: dict[str, Any], not_after: datetime | None = None) -> tuple[str, str]:
        handle, now = secrets.token_urlsafe(32), self._now()
        expires = now + timedelta(seconds=self.state_ttl_seconds)
        exp_iso = _utc_iso(min(expires, not_after) if not_after else expires)  # never outlive the bearer token
        with self.conn:
            self.conn.execute(
                "INSERT INTO state_handles VALUES (?, ?, ?, ?, ?, ?)",
                (handle, user_id, scope_fingerprint, json.dumps(state, sort_keys=True), _utc_iso(now), exp_iso),
            )
        return handle, exp_iso

    def keyword_search(self, query: str, user_id: str = "", scope_fingerprint: str = "", state_handle: str | None = None, top_k: int = 5, access_token: str | None = None) -> dict[str, Any]:
        user_id, scope_fingerprint, not_after = self._principal(user_id, scope_fingerprint, access_token)
        state = self._resolve_state(user_id, scope_fingerprint, state_handle)
        hits = rank_rrf(self.conn, query, set(state["excluded_sessions"]), top_k)
        results = [{k: h[k] for k in ("chunk_id", "session_id", "chunk_rank", "session_rank", "rrf_score", "raw_sha256")} for h in hits]
        state["last_obs"] = f"keyword_search:{query}:{len(results)}"
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state, not_after)
        return {"protocol_version": MCP_PROTOCOL_VERSION, "results": results, "excluded_sessions": state["excluded_sessions"], "state_handle": handle, "expires_at_utc": exp}

    def snippet_search(self, query: str, user_id: str = "", scope_fingerprint: str = "", state_handle: str | None = None, top_k: int = 5, access_token: str | None = None) -> dict[str, Any]:
        user_id, scope_fingerprint, not_after = self._principal(user_id, scope_fingerprint, access_token)
        state = self._resolve_state(user_id, scope_fingerprint, state_handle)
        terms = query_terms(query)
        hits = rank_rrf(self.conn, query, set(state["excluded_sessions"]), top_k)
        results: list[dict[str, Any]] = []
        for h in hits:
            best_s, best_score = best_snippet(h["text"], terms)
            results.append({"chunk_id": h["chunk_id"], "session_id": h["session_id"], "snippet": best_s, "snippet_score": round(best_score, 6), "rrf_score": h["rrf_score"], "raw_sha256": h["raw_sha256"]})
        state["last_obs"] = f"snippet_search:{query}:{len(results)}"
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state, not_after)
        return {"protocol_version": MCP_PROTOCOL_VERSION, "results": results, "excluded_sessions": state["excluded_sessions"], "state_handle": handle, "expires_at_utc": exp}

    def chunk_read(self, chunk_id: str, user_id: str = "", scope_fingerprint: str = "", state_handle: str | None = None, access_token: str | None = None) -> dict[str, Any]:
        user_id, scope_fingerprint, not_after = self._principal(user_id, scope_fingerprint, access_token)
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
        handle, exp = self._mint_handle(user_id, scope_fingerprint, state, not_after)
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
    parser.add_argument("--oauth-issuer", help="require OAuth 2.1 bearer tokens from this exact issuer")
    parser.add_argument("--oauth-audience", help="this server's canonical resource URI (RFC 8707)")
    parser.add_argument("--oauth-key-env", default="VRH_OAUTH_HS_KEY", help="env var holding the token HMAC key")
    args = parser.parse_args(argv)
    if bool(args.oauth_issuer) != bool(args.oauth_audience):
        parser.error("--oauth-issuer and --oauth-audience must be given together")
    verifier = OAuthVerifier.from_env(args.oauth_issuer, args.oauth_audience, args.oauth_key_env) if args.oauth_issuer else None
    engine = ReFindEngine(args.raw_logs, db_path=args.db, state_ttl_seconds=args.ttl, verifier=verifier)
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
