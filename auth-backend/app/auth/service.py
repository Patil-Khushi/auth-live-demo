from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import HTTPException, status

from app.auth.schemas import LoginRequest, LoginResponse, TokenData

# ---------------------------------------------------------------------------
# Configuration (sourced from environment; defaults for local dev only)
# ---------------------------------------------------------------------------
SECRET_KEY: str = os.environ["JWT_SECRET_KEY"]
ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))

# ---------------------------------------------------------------------------
# In-process user lookup — replace with a real repository call when the
# users table / DB layer is wired up.  The repository contract is:
#   get_user_by_email(email: str) -> dict | None
# where the dict contains at least {"id", "email", "hashed_password"}.
# ---------------------------------------------------------------------------

try:
    from app.users.repository import get_user_by_email  # type: ignore[import]
except ImportError:  # pragma: no cover — placeholder until repo is implemented
    async def get_user_by_email(email: str) -> dict | None:  # type: ignore[misc]
        return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _verify_password(plain: str, hashed: str) -> bool:
    """Return True when *plain* matches the stored bcrypt *hashed* value."""
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def _create_access_token(subject: str, expires_delta: timedelta) -> str:
    expire = datetime.now(tz=timezone.utc) + expires_delta
    payload = {"sub": subject, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


# ---------------------------------------------------------------------------
# Public service function
# ---------------------------------------------------------------------------

async def login(request: LoginRequest) -> LoginResponse:
    """Authenticate a user by email + password and return a JWT access token.

    NFR-03 enumeration resistance: every failure path raises the same 401
    with the exact message from validation-rules.json.
    """
    _INVALID_CREDENTIALS_DETAIL = {
        "code": "INVALID_CREDENTIALS",
        "message": "Invalid email or password.",
    }

    user: dict | None = await get_user_by_email(request.email)

    # Constant-time branch: always attempt a hash comparison even when the
    # user is not found (prevents timing-based enumeration).
    dummy_hash = "$2b$12$KIXl3mH7mGW/TjPVsb5Y4OqX3nU6d5V7Y8Z1A2B3C4D5E6F7G8H9I"  # noqa: S105 — not a real hash
    stored_hash: str = user["hashed_password"] if user else dummy_hash

    password_ok: bool = _verify_password(request.password, stored_hash)

    if user is None or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_INVALID_CREDENTIALS_DETAIL,
        )

    expires_delta = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = _create_access_token(
        subject=str(user["id"]), expires_delta=expires_delta
    )

    return LoginResponse(
        data=TokenData(
            access_token=access_token,
            token_type="bearer",
            expires_in=int(expires_delta.total_seconds()),
        )
    )
