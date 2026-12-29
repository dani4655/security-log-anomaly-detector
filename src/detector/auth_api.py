"""Public token endpoint for the synthetic demo users."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from detector.auth_log import log_auth_event
from detector.config import get_settings
from detector.rate_limit import client_ip, enforce_rate_limit
from detector.schemas import TokenRequest, TokenResponse
from detector.tokens import issue_access_token
from detector.users import authenticate_user

router = APIRouter(tags=["auth"])


@router.post("/auth/token", response_model=TokenResponse)
def issue_token(body: TokenRequest, request: Request) -> TokenResponse:
    """Issue a short-lived HS256 access token for a synthetic demo user."""

    enforce_rate_limit(request, principal=None)
    user = authenticate_user(body.username, body.password)
    client_host = client_ip(request)
    if user is None:
        log_auth_event(
            "auth_failure",
            reason="invalid_credentials",
            path="/auth/token",
            method="POST",
            username=body.username,
            client_ip=client_host,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    settings = get_settings()
    token = issue_access_token(user.username, user.role, settings=settings)
    return TokenResponse(
        access_token=token,
        expires_in=settings.jwt_ttl_seconds,
        role=user.role,  # type: ignore[arg-type]
        subject=user.username,
    )
