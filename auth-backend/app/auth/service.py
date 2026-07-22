from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import HTTPException, status

from app.auth.schemas import LoginRequest, TokenResponse, ErrorDetail, ErrorResponse


_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
_JWT_SECRET: str = os.getenv("JWT_SECRET", "change-me-in-production")
_JWT_ALGORITHM: str = "HS256"

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _verify_password(plain: str, hashed: str) -> bool:
    """Compare a plaintext password against a bcrypt hash."""
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def _create_access_token(subject: str, extra_claims: Optional[dict] = None) -> str:
    """Create a short-lived JWT access token."""
    now = datetime.now(tz=timezone.utc)
    expire = now + timedelta(minutes=_ACCESS_TOKEN_EXPIRE_MINUTES)
    payload: dict = {
        "sub": subject,
        "iat": now,
        "exp": expire,
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


# ---------------------------------------------------------------------------
# Dependency-injected user lookup shim
# ---------------------------------------------------------------------------
# The repository layer is expected to supply a callable matching this contract.
# For the auth feature, the router passes the concrete repository function in.


def _invalid_credentials_exception() -> HTTPException:
    """Return a 401 HTTPException with the enumeration-resistant message."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=ErrorResponse(
            error=ErrorDetail(
                code="INVALID_CREDENTIALS",
                message="Invalid email or password.",
            )
        ).model_dump(),
        headers={"WWW-Authenticate": "Bearer"},
    )


# ---------------------------------------------------------------------------
# Public service function
# ---------------------------------------------------------------------------


async def login(
    payload: LoginRequest,
    get_user_by_email,  # callable(email: str) -> dict | None
) -> TokenResponse:
    """Authenticate a user and return an access token.

    Enumeration-resistant: identical error for unknown email and wrong password
    (NFR-03).
    """
    user: Optional[dict] = await get_user_by_email(payload.email)

    if user is None:
        # Still run a dummy check to resist timing attacks.
        bcrypt.checkpw(b"dummy", bcrypt.hashpw(b"dummy", bcrypt.gensalt(rounds=12)))
        raise _invalid_credentials_exception()

    if not _verify_password(payload.password, user["password_hash"]):
        raise _invalid_credentials_exception()

    access_token = _create_access_token(
        subject=str(user["id"]),
        extra_claims={"email": user["email"]},
    )

    return TokenResponse(accessToken=access_token, tokenType="bearer")
