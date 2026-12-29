"""Authenticate a JWT or the service-account API key, then apply RBAC."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from detector.auth_log import log_auth_event
from detector.config import get_settings
from detector.rate_limit import client_ip, enforce_rate_limit
from detector.rbac import Role, enforce_route_role, parse_role
from detector.tokens import TokenError, decode_access_token

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    scheme_name="ApiKey",
    description="Service-account API key. Treated as the admin role.",
)
bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="Bearer",
    description="Short-lived HS256 access token from POST /auth/token.",
)


@dataclass(frozen=True)
class Principal:
    subject: str
    role: Role
    auth_method: str


def require_access(
    request: Request,
    key: str | None = Security(api_key_header),
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> Principal:
    """Accept a Bearer token or the API key, rate-limit, then check the route role."""

    enforce_rate_limit(request, principal=None)
    principal = authenticate_request(request, key=key, credentials=credentials)
    enforce_rate_limit(request, principal=principal.subject, count_ip=False)
    enforce_route_role(request, principal.role, principal.subject)
    return principal


def require_api_key(
    request: Request,
    key: str | None = Security(api_key_header),
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> Principal:
    """Compatibility alias. Existing imports keep working."""

    return require_access(request, key=key, credentials=credentials)


def authenticate_request(
    request: Request,
    *,
    key: str | None,
    credentials: HTTPAuthorizationCredentials | None,
) -> Principal:
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return _principal_from_bearer(request, credentials.credentials)
    if key is not None:
        return _principal_from_api_key(request, key)
    _fail(request, reason="missing_credentials")
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing credentials",
    )


def _principal_from_bearer(request: Request, token: str) -> Principal:
    try:
        claims = decode_access_token(token)
    except TokenError as exc:
        _fail(request, reason=exc.reason, auth_method="jwt")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
        ) from exc
    return Principal(subject=claims.subject, role=parse_role(claims.role), auth_method="jwt")


def _principal_from_api_key(request: Request, key: str) -> Principal:
    expected = get_settings().api_key
    if not _keys_match(key, expected):
        _fail(request, reason="invalid_api_key", auth_method="api_key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    return Principal(subject="service-account", role=Role.ADMIN, auth_method="api_key")


def _keys_match(provided: str, expected: str) -> bool:
    if len(provided) != len(expected):
        return False
    return secrets.compare_digest(provided, expected)


def _fail(request: Request, *, reason: str, auth_method: str | None = None) -> None:
    path = getattr(request.scope.get("route"), "path", request.url.path)
    log_auth_event(
        "auth_failure",
        reason=reason,
        path=path,
        method=request.method,
        auth_method=auth_method,
        client_ip=client_ip(request),
    )
