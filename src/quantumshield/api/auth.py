"""Authentication: email/password + Google OAuth, session-based.

Sessions are stored in the existing local_sessions table (migration 003 adds
a user_id column). No JWTs — a secure HttpOnly cookie carries the opaque
session token whose SHA-256 hash is stored in the DB.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
from typing import Any

import bcrypt
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, field_validator

from quantumshield.api.db import get_pool
from quantumshield.api.sessions import COOKIE_NAME, SESSION_MAX_AGE_SECONDS, token_hash

router = APIRouter(prefix="/auth", tags=["auth"])

# ─── Config ───────────────────────────────────────────────────────────────────

GOOGLE_CLIENT_ID     = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
GOOGLE_USERINFO_URL  = "https://www.googleapis.com/oauth2/v3/userinfo"

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ─── Schemas ──────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=8, max_length=128)
    display_name: str | None = Field(default=None, max_length=120)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL_RE.match(v):
            raise ValueError("Invalid email address")
        return v

    @field_validator("display_name")
    @classmethod
    def clean_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        return v or None


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, v: str) -> str:
        return v.strip().lower()


class UserOut(BaseModel):
    user_id: str
    email: str
    display_name: str | None = None
    avatar_url: str | None = None
    created_at: str


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt(rounds=12)).decode()


def _verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode(), hashed.encode())
    except Exception:
        return False


def _create_session(pool: Any, response: Response, user_id: str) -> dict[str, Any]:
    """Create a new session row linked to user_id, set cookie, and return raw token.
    
    Also re-parents any projects from previous sessions of this user to the new
    session, so the user sees all their data regardless of which session created it.
    """
    raw_token = secrets.token_urlsafe(32)
    hashed = token_hash(raw_token)
    with pool.connection() as conn:
        row = conn.execute(
            """INSERT INTO local_sessions (token_hash, user_id, expires_at)
               VALUES (%s, %s, now() + (%s * interval '1 second'))
               RETURNING session_id, display_name, user_id, created_at, last_seen_at, expires_at""",
            (hashed, user_id, SESSION_MAX_AGE_SECONDS),
        ).fetchone()
        new_session_id = row["session_id"]

        # Re-parent all projects from previous sessions of this user to the new session.
        # This ensures the user sees all their data after logging in again.
        conn.execute(
            """UPDATE projects
               SET session_id = %s, updated_at = now()
               WHERE session_id IN (
                   SELECT session_id FROM local_sessions
                   WHERE user_id = %s AND session_id != %s
               )""",
            (new_session_id, user_id, new_session_id),
        )

    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=os.getenv("QUANTUMSHIELD_COOKIE_SECURE", "false").casefold() == "true",
        samesite="lax",
        path="/",
    )
    result = dict(row)
    result["raw_token"] = raw_token
    return result


def _user_out(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "user_id": str(user["user_id"]),
        "email": user["email"],
        "display_name": user.get("display_name"),
        "avatar_url": user.get("avatar_url"),
        "created_at": user["created_at"].isoformat() if hasattr(user.get("created_at"), "isoformat") else str(user.get("created_at", "")),
    }


# ─── Email / password routes ──────────────────────────────────────────────────

@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, response: Response, pool: Any = Depends(get_pool)) -> dict[str, Any]:
    with pool.connection() as conn:
        existing = conn.execute(
            "SELECT user_id FROM users WHERE email = %s", (body.email,)
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")

        hashed_pw = _hash_password(body.password)
        user = conn.execute(
            """INSERT INTO users (email, password_hash, display_name)
               VALUES (%s, %s, %s)
               RETURNING user_id, email, display_name, avatar_url, created_at""",
            (body.email, hashed_pw, body.display_name or body.email.split("@")[0]),
        ).fetchone()

    session = _create_session(pool, response, str(user["user_id"]))
    return {"user": _user_out(user), "session_id": str(session["session_id"]), "session_token": session["raw_token"]}


@router.post("/login")
def login(body: LoginRequest, response: Response, pool: Any = Depends(get_pool)) -> dict[str, Any]:
    with pool.connection() as conn:
        user = conn.execute(
            "SELECT user_id, email, display_name, avatar_url, password_hash, created_at FROM users WHERE email = %s",
            (body.email,),
        ).fetchone()

    if not user or not user["password_hash"]:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not _verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    session = _create_session(pool, response, str(user["user_id"]))
    return {"user": _user_out(user), "session_id": str(session["session_id"]), "session_token": session["raw_token"]}


def _resolve_token(request: Request) -> str | None:
    """Extract session token from Authorization header or cookie, header takes priority."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    return request.cookies.get(COOKIE_NAME) or None


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, pool: Any = Depends(get_pool)) -> None:
    raw_token = _resolve_token(request)
    if raw_token:
        hashed = token_hash(raw_token)
        with pool.connection() as conn:
            conn.execute("DELETE FROM local_sessions WHERE token_hash = %s", (hashed,))
    response.delete_cookie(key=COOKIE_NAME, path="/")


@router.get("/me")
def get_me(request: Request, pool: Any = Depends(get_pool)) -> dict[str, Any]:
    """Return current user if authenticated via Bearer token or cookie."""
    raw_token = _resolve_token(request)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    hashed = token_hash(raw_token)
    with pool.connection() as conn:
        row = conn.execute(
            """SELECT u.user_id, u.email, u.display_name, u.avatar_url, u.created_at
               FROM local_sessions s
               JOIN users u ON u.user_id = s.user_id
               WHERE s.token_hash = %s AND (s.expires_at IS NULL OR s.expires_at > now())""",
            (hashed,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return {"user": _user_out(row)}


# ─── Google OAuth ─────────────────────────────────────────────────────────────

class GoogleTokenRequest(BaseModel):
    access_token: str = Field(min_length=1)


@router.post("/google")
def google_auth(body: GoogleTokenRequest, response: Response, pool: Any = Depends(get_pool)) -> dict[str, Any]:
    """Accept a Google access token from the frontend, fetch user info, upsert user, create session.

    The frontend uses @react-oauth/google with flow='implicit' which gives it
    an access token directly — no server-side code exchange needed.
    """
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured.")

    # Fetch user info with the access token
    try:
        info_resp = httpx.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {body.access_token}"},
            timeout=10,
        )
        info_resp.raise_for_status()
        info = info_resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Google user info fetch failed: {exc}") from exc

    google_id    = info.get("sub")
    email        = info.get("email", "").strip().lower()
    display_name = info.get("name") or info.get("given_name") or email.split("@")[0]
    avatar_url   = info.get("picture")

    if not google_id or not email:
        raise HTTPException(status_code=502, detail="Google did not return email or user ID.")

    # Upsert user
    with pool.connection() as conn:
        user = conn.execute(
            "SELECT user_id, email, display_name, avatar_url, created_at FROM users WHERE google_id = %s",
            (google_id,),
        ).fetchone()

        if not user:
            existing = conn.execute(
                "SELECT user_id FROM users WHERE email = %s", (email,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE users SET google_id = %s, avatar_url = COALESCE(avatar_url, %s), updated_at = now() WHERE user_id = %s",
                    (google_id, avatar_url, existing["user_id"]),
                )
                user = conn.execute(
                    "SELECT user_id, email, display_name, avatar_url, created_at FROM users WHERE user_id = %s",
                    (existing["user_id"],),
                ).fetchone()
            else:
                user = conn.execute(
                    """INSERT INTO users (email, google_id, display_name, avatar_url)
                       VALUES (%s, %s, %s, %s)
                       RETURNING user_id, email, display_name, avatar_url, created_at""",
                    (email, google_id, display_name, avatar_url),
                ).fetchone()

    session = _create_session(pool, response, str(user["user_id"]))
    return {"user": _user_out(user), "session_id": str(session["session_id"]), "session_token": session["raw_token"]}
