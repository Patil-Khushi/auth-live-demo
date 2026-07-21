from fastapi import APIRouter, Response, status

from app.auth.schemas import ErrorResponse, LoginRequest, LoginResponse
from app.auth.service import login as login_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    operation_id="loginUser",
    responses={
        401: {
            "description": "Invalid credentials",
            "model": ErrorResponse,
        },
        422: {
            "description": "Validation error",
            "model": ErrorResponse,
        },
    },
)
async def login(
    request: LoginRequest,
    response: Response,
) -> LoginResponse:
    """Authenticate with email and password; returns a JWT access token.

    Corresponds to FR-02 (login) and FR-03 (JWT issuance).
    Enumeration-resistant: identical error for unknown email and wrong password.
    """
    return await login_service(request)
