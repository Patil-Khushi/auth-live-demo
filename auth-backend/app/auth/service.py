from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
from fastapi import HTTPException, status

from app.auth.schemas import LoginRequest, TokenData

# ---------------------------------------------------------------------------
# Configuration (env-driven)
# ---------------------------------------------------------------------------
JWT_SECRET: str = os.environ["JWT_SECRET"]
JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))

# ---------------------------------------------------------------------------
# Error constant — VERBATIM from validation-rules.json (NFR-03 / enumeration
# resistance: the same message is always returned for any login failure).
# ---------------------------------------------------------------------------
_INVALID_CREDENTIALS_MESSAGE = "Invalid email or password."


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _verify_password(plain: str, hashed: str) -> bool:
    """Compare a plaintext password against a bcrypt hash."""
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def _create_access_token(subject: str, extra_claims: dict[str, Any] | None = None) -> tuple[str, int]:
    """Return (encoded_jwt, expires_in_seconds)."""
    expire_seconds = ACCESS_TOKEN_EXPIRE_MINUTES * 60
    now = datetime.now(tz=timezone.utc)
    expire = now + timedelta(seconds=expire_seconds)
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
    }
    if extra_claims:
        payload.update(extra_claims)
    encoded = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return encoded, expire_seconds


# ---------------------------------------------------------------------------
# Public service function
# ---------------------------------------------------------------------------

async def login_user(
    payload: LoginRequest,
    *,
    user_repository: Any,  # injected; avoids circular imports
) -> TokenData:
    """
    Authenticate a user with email + password.

    Raises HTTP 401 with the enumeration-resistant message on any failure.
    """
    # 1. Look up the user by email
    user = await user_repository.get_by_email(payload.email)

    # 2. Enumeration resistance: identical 401 whether user missing or wrong password
    if user is None or not _verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "INVALID_CREDENTIALS",
                    "message": _INVALID_CREDENTIALS_MESSAGE,
                    "details": None,
                }
            },
        )

    # 3. Issue JWT
    access_token, expires_in = _create_access_token(subject=str(user["id"]))

    return TokenData(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
    )
