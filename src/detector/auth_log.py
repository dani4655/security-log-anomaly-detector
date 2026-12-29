"""Structured auth events. Tokens, passwords, and API keys are never logged."""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger("detector.auth")

_REDACTED_KEYS = frozenset(
    {"password", "token", "access_token", "api_key", "authorization", "secret", "jwt"}
)


def log_auth_event(event: str, **fields: Any) -> None:
    payload = {"event": event}
    for key, value in fields.items():
        if key.lower() in _REDACTED_KEYS:
            continue
        payload[key] = value
    logger.warning("auth %s", json.dumps(payload, separators=(",", ":"), default=str))
