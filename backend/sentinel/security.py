import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from sentinel.config import get_settings

_hasher = PasswordHasher()
_ALGORITHM = "HS256"
API_KEY_PREFIX = "lsk_"


def hash_secret(value: str) -> str:
    return _hasher.hash(value)


def verify_secret(hashed: str, value: str) -> bool:
    try:
        return _hasher.verify(hashed, value)
    except (VerificationError, InvalidHashError):
        return False


# A fixed hash to compare against when the user does not exist, so a login for an unknown
# e-mail costs the same time as a wrong password (no user enumeration by timing).
DUMMY_HASH = _hasher.hash("not-a-real-password")


def create_access_token(user_id: uuid.UUID, role: str) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_ttl_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        get_settings().jwt_secret,
        algorithms=[_ALGORITHM],
        options={"require": ["exp", "sub"]},
    )


def generate_api_key() -> tuple[str, str]:
    """Return (full key, lookup prefix). The key is shown once; only its hash is stored."""
    prefix = secrets.token_hex(4)
    return f"{API_KEY_PREFIX}{prefix}_{secrets.token_urlsafe(32)}", prefix


def api_key_prefix(key: str) -> str | None:
    if not key.startswith(API_KEY_PREFIX):
        return None
    prefix, sep, _ = key[len(API_KEY_PREFIX) :].partition("_")
    return prefix if sep and len(prefix) == 8 else None


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
