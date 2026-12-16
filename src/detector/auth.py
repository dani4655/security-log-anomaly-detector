"""API key check for private routes.

Health, Prometheus metrics, and the OpenAPI docs are public.
"""

from __future__ import annotations

import secrets

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

from detector.config import get_settings

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    scheme_name="ApiKey",
    description="Send the demo API key in the X-API-Key header.",
)


def require_api_key(key: str | None = Security(api_key_header)) -> str:
    expected = get_settings().api_key
    if key is None or not _keys_match(key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    return key


def _keys_match(provided: str, expected: str) -> bool:
    if len(provided) != len(expected):
        return False
    return secrets.compare_digest(provided, expected)
