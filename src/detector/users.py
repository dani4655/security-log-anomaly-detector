"""Synthetic demo users for local JWT issuance.

Passwords are placeholders for the fictional campus demo. They are not
credentials for any real system.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

PBKDF2_ITERATIONS = 120_000
_DUMMY_SALT = b"glassmere-dummy!!"


@dataclass(frozen=True)
class DemoUser:
    username: str
    role: str
    salt: bytes
    password_hash: bytes


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


def _user(username: str, role: str, password: str, salt: bytes) -> DemoUser:
    return DemoUser(
        username=username,
        role=role,
        salt=salt,
        password_hash=hash_password(password, salt),
    )


DEMO_USERS: dict[str, DemoUser] = {
    "viewer-demo": _user("viewer-demo", "viewer", "glassmere-viewer", b"viewer-demo-salt"),
    "analyst-demo": _user("analyst-demo", "analyst", "glassmere-analyst", b"analyst-demo-slt"),
    "admin-demo": _user("admin-demo", "admin", "glassmere-admin", b"admin-demo-salt!"),
}


def authenticate_user(username: str, password: str) -> DemoUser | None:
    """Return the matching demo user, or None. Always hashes to limit timing leaks."""

    user = DEMO_USERS.get(username)
    salt = user.salt if user is not None else _DUMMY_SALT
    digest = hash_password(password, salt)
    if user is None:
        return None
    if not secrets.compare_digest(digest, user.password_hash):
        return None
    return user
