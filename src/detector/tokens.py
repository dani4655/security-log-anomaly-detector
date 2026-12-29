"""HS256 access tokens for the demo API.

Tokens carry `sub`, `role`, `exp`, `iat`, `aud`, and `iss`. Validation
requires every one of those claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from detector.config import Settings, get_settings

DEFAULT_JWT_SECRET = "demo-jwt-secret-not-for-production"
DEMO_ENVS = frozenset({"demo", "test"})
ALLOWED_ROLES = frozenset({"viewer", "analyst", "admin"})
REQUIRED_CLAIMS = ("exp", "iat", "aud", "iss", "sub", "role")


class TokenError(Exception):
    """Raised when a token cannot be issued or accepted."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    role: str
    issued_at: int
    expires_at: int


def ensure_jwt_secret(settings: Settings | None = None) -> None:
    """Refuse a default or empty JWT secret outside demo and test."""

    current = settings if settings is not None else get_settings()
    if current.app_env in DEMO_ENVS:
        return
    if not current.jwt_secret or current.jwt_secret == DEFAULT_JWT_SECRET:
        raise RuntimeError(
            "JWT_SECRET must be set to a non-default value when APP_ENV is not demo or test"
        )


def issue_access_token(
    subject: str,
    role: str,
    *,
    settings: Settings | None = None,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
) -> str:
    if role not in ALLOWED_ROLES:
        raise TokenError("unknown_role")
    current = settings if settings is not None else get_settings()
    issued = now if now is not None else datetime.now(UTC)
    lifetime = current.jwt_ttl_seconds if ttl_seconds is None else ttl_seconds
    expires = issued + timedelta(seconds=lifetime)
    payload = {
        "sub": subject,
        "role": role,
        "iat": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
        "aud": current.jwt_audience,
        "iss": current.jwt_issuer,
    }
    return jwt.encode(payload, current.jwt_secret, algorithm="HS256")


def decode_access_token(token: str, *, settings: Settings | None = None) -> TokenClaims:
    current = settings if settings is not None else get_settings()
    try:
        payload = jwt.decode(
            token,
            current.jwt_secret,
            algorithms=["HS256"],
            audience=current.jwt_audience,
            issuer=current.jwt_issuer,
            options={"require": list(REQUIRED_CLAIMS)},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenError("invalid_audience") from exc
    except jwt.InvalidIssuerError as exc:
        raise TokenError("invalid_issuer") from exc
    except jwt.MissingRequiredClaimError as exc:
        raise TokenError("missing_claim") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("invalid_token") from exc
    return _claims_from_payload(payload)


def _claims_from_payload(payload: dict[str, Any]) -> TokenClaims:
    subject = payload.get("sub")
    role = payload.get("role")
    issued_at = payload.get("iat")
    expires_at = payload.get("exp")
    if not isinstance(subject, str) or not subject:
        raise TokenError("invalid_subject")
    if role not in ALLOWED_ROLES:
        raise TokenError("unknown_role")
    if not isinstance(issued_at, int) or not isinstance(expires_at, int):
        raise TokenError("invalid_token")
    return TokenClaims(subject=subject, role=role, issued_at=issued_at, expires_at=expires_at)
