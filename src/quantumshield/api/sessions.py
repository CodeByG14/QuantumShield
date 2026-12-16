"""Browser sessions — anonymous or linked to an authenticated user."""
from __future__ import annotations

import hashlib
import os
import secrets
from typing import Any

from fastapi import Depends, HTTPException, Request, Response

from quantumshield.api.db import get_pool

COOKIE_NAME = "quantumshield_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 30


def token_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _resolve_raw_token(request: Request) -> str | None:
    """Extract session token from Authorization: Bearer header first, then cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    return request.cookies.get(COOKIE_NAME) or None


def get_local_session(
    request: Request,
    response: Response,
    pool: Any = Depends(get_pool),
) -> dict[str, Any]:
    """Resolve the current session or create a fresh anonymous one.

    Checks Authorization: Bearer header first (for cross-origin production
    clients), then falls back to the session cookie. This ensures the same
    session is returned regardless of which transport the client uses.
    """
    raw_token = _resolve_raw_token(request)

    if raw_token and len(raw_token) <= 256:
        hashed = token_hash(raw_token)
        try:
            with pool.connection() as conn:
                existing = conn.execute(
                    """SELECT session_id, display_name, user_id, created_at, last_seen_at, expires_at
                       FROM local_sessions
                       WHERE token_hash = %s AND (expires_at IS NULL OR expires_at > now())""",
                    (hashed,),
                ).fetchone()
                if existing:
                    updated = conn.execute(
                        """UPDATE local_sessions SET last_seen_at = now()
                           WHERE session_id = %s
                           RETURNING session_id, display_name, user_id, created_at, last_seen_at, expires_at""",
                        (existing["session_id"],),
                    ).fetchone()
                    return updated
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Session storage is temporarily unavailable.") from exc

    # No valid token found — create a fresh anonymous session
    raw_token = secrets.token_urlsafe(32)
    hashed = token_hash(raw_token)
    try:
        with pool.connection() as conn:
            row = conn.execute(
                """INSERT INTO local_sessions (token_hash, expires_at)
                   VALUES (%s, now() + (%s * interval '1 second'))
                   RETURNING session_id, display_name, user_id, created_at, last_seen_at, expires_at""",
                (hashed, SESSION_MAX_AGE_SECONDS),
            ).fetchone()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Could not create a local session.") from exc

    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=os.getenv("QUANTUMSHIELD_COOKIE_SECURE", "false").casefold() == "true",
        samesite="lax",
        path="/",
    )
    return row
