"""Stdlib-only OAuth 2.1 bearer access-token verification for the ReFind resource server.

Validates JWT access tokens (RFC 9068 profile) with no external or paid SDK:

* ``typ`` must be ``at+jwt`` / ``application/at+jwt``; ``alg`` must be HS256/HS384/HS512
  (``none`` and every other algorithm are rejected) and the HMAC signature must match.
* ``iss`` must exactly equal the configured authorization-server issuer (RFC 9207).
* ``aud`` must contain this server's canonical resource URI (RFC 8707 resource indicators),
  so a token minted for any other resource is refused.
* ``exp`` is mandatory and enforced; ``nbf``/``iat`` are enforced when present; ``sub`` is required.

Tokens are verified and consumed here only. This resource server never forwards a client's
bearer token to any upstream API; upstream calls (none today) would need their own token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
ACCEPTED_TYP = frozenset({"at+jwt", "application/at+jwt"})
MIN_KEY_BYTES = 32
MAX_LEEWAY_SECONDS = 60
_B64URL = re.compile(r"[A-Za-z0-9_-]+")


class TokenError(PermissionError):
    """Raised for any bearer token that fails verification (fail closed)."""


def _b64url_decode(segment: str) -> bytes:
    if not _B64URL.fullmatch(segment):
        raise ValueError("segment is not base64url")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


@dataclass(frozen=True)
class OAuthVerifier:
    issuer: str
    audience: str
    key: bytes = field(repr=False)
    leeway_seconds: int = 30
    now_fn: Callable[[], datetime] | None = None

    def __post_init__(self) -> None:
        if not self.issuer or not self.audience:
            raise ValueError("issuer and audience (canonical resource URI) are required")
        if len(self.key) < MIN_KEY_BYTES:
            raise ValueError(f"HMAC key must be at least {MIN_KEY_BYTES} bytes")
        if not 0 <= self.leeway_seconds <= MAX_LEEWAY_SECONDS:
            raise ValueError(f"leeway_seconds must be within 0..{MAX_LEEWAY_SECONDS}")

    @classmethod
    def from_env(cls, issuer: str, audience: str, key_env: str) -> "OAuthVerifier":
        key = os.environ.get(key_env, "")
        if not key:
            raise ValueError(f"environment variable {key_env} holding the token key is empty")
        return cls(issuer=issuer, audience=audience, key=key.encode("utf-8"))

    def _now(self) -> float:
        return (self.now_fn() if self.now_fn else datetime.now(timezone.utc)).timestamp()

    def verify(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or token.count(".") != 2:
            raise TokenError("malformed bearer token")
        h_seg, p_seg, s_seg = token.split(".")
        try:
            header = json.loads(_b64url_decode(h_seg))
            claims = json.loads(_b64url_decode(p_seg))
            signature = _b64url_decode(s_seg)
        except ValueError as exc:
            raise TokenError("malformed bearer token") from exc
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise TokenError("malformed bearer token")
        if header.get("typ") not in ACCEPTED_TYP:
            raise TokenError("token typ must be at+jwt")
        alg = header.get("alg")
        digest = ALGORITHMS.get(alg) if isinstance(alg, str) else None
        if digest is None:
            raise TokenError("unsupported token alg")
        expected = hmac.new(self.key, f"{h_seg}.{p_seg}".encode("ascii"), digest).digest()
        if not hmac.compare_digest(expected, signature):
            raise TokenError("invalid token signature")
        if not isinstance(claims.get("iss"), str) or not hmac.compare_digest(claims["iss"].encode(), self.issuer.encode()):
            raise TokenError("token issuer mismatch")
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if self.audience not in audiences:
            raise TokenError("token audience mismatch")
        now, leeway = self._now(), self.leeway_seconds
        if not _is_number(claims.get("exp")):
            raise TokenError("token missing exp")
        if now >= claims["exp"] + leeway:
            raise TokenError("token expired")
        for name in ("nbf", "iat"):
            if name in claims and (not _is_number(claims[name]) or claims[name] > now + leeway):
                raise TokenError(f"token {name} is in the future or invalid")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise TokenError("token missing sub")
        return claims
