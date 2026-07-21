from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse

from app.auth.schemas import ErrorDetail, ErrorResponse, LoginRequest, LoginResponse, TokenData
from app.auth.service import login_user

# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
router = APIRouter(prefix="/auth", tags=["auth"])


# ---------------------------------------------------------------------------
# Dependency: user repository
# Kept as a FastAPI dependency so it can be overridden in tests.
# ---------------------------------------------------------------------------

def get_user_repository() -> object:
    """Return the production user repository.

    Import here to avoid module-level circular imports; override in tests.
    """
    from app.users.repository import UserRepository  # noqa: PLC0415

    return UserRepository()


# ---------------------------------------------------------------------------
# POST /auth/login
# operationId: loginUser
# ---------------------------------------------------------------------------

@router.post(
    "/login",
    operation_id="loginUser",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "description": "Invalid credentials",
            "model": ErrorResponse,
        },
        429: {
            "description": "Too many requests",
            "model": ErrorResponse,
        },
    },
    summary="Authenticate with email and password",
)
async def login(
    payload: LoginRequest,
    user_repo: object = Depends(get_user_repository),
) -> LoginResponse:
    """Authenticate a user and return a short-lived JWT access token.

    - Returns 200 with the access token on success.
    - Returns 401 with a generic message on any authentication failure
      (enumeration-resistant — same response whether the email is unknown
      or the password is wrong).
    """
    token_data: TokenData = await login_user(payload, user_repository=user_repo)
    return LoginResponse(data=token_data)
