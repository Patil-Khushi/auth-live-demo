from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse

from app.auth.schemas import LoginRequest, TokenResponse
from app.auth.service import login as login_service

# ---------------------------------------------------------------------------
# Lazy import of the repository to avoid circular dependencies at module load.
# The repository module must expose `get_user_by_email(email: str) -> dict | None`.
# ---------------------------------------------------------------------------

router = APIRouter(prefix="/auth", tags=["auth"])


def _get_user_repo():
    """Return the concrete user lookup callable from the repository layer."""
    from app.auth.repository import get_user_by_email  # noqa: PLC0415

    return get_user_by_email


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    operation_id="loginUser",
    summary="Authenticate with email and password",
    responses={
        200: {"model": TokenResponse, "description": "Authentication successful"},
        401: {
            "description": "Invalid credentials",
            "content": {
                "application/json": {
                    "example": {
                        "error": {
                            "code": "INVALID_CREDENTIALS",
                            "message": "Invalid email or password.",
                        }
                    }
                }
            },
        },
        429: {"description": "Too many requests"},
    },
)
async def login(
    payload: LoginRequest,
    get_user_by_email=Depends(_get_user_repo),
) -> TokenResponse:
    """FR-02 / FR-03 — Email + password login returning a JWT access token.

    Rate-limiting is applied at the ASGI middleware layer (NFR-08).
    Enumeration-resistant: unknown email and wrong password produce identical
    401 responses (NFR-03).
    """
    return await login_service(payload, get_user_by_email)
