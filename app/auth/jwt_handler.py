"""JWT creation, verification, expiry/revocation checks, and bcrypt hashing."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

import bcrypt
import jwt
from pymongo.errors import DuplicateKeyError

from app.config import Settings
from app.database import utcnow


class TokenError(Exception):
    """Base exception for authentication token failures."""


class TokenExpiredError(TokenError):
    """Raised when a JWT has expired."""


class TokenInvalidError(TokenError):
    """Raised when a JWT is malformed, wrongly signed, or missing claims."""


class TokenRevokedError(TokenError):
    """Raised when a JWT JTI has been revoked."""


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


async def hash_password_async(plain_password: str) -> str:
    """Offload CPU-intensive bcrypt hashing to a worker thread."""
    return await asyncio.to_thread(hash_password, plain_password)


async def verify_password_async(plain_password: str, hashed_password: str) -> bool:
    """Offload CPU-intensive bcrypt verification to a worker thread."""
    return await asyncio.to_thread(verify_password, plain_password, hashed_password)


class RevocationCache:
    """Bounded in-memory cache of revoked JWT JTIs with automatic expiry pruning."""

    def __init__(self) -> None:
        self._revoked: Dict[str, float] = {}

    def add(self, jti: str, expires_at: datetime) -> None:
        self._revoked[jti] = expires_at.timestamp()
        if len(self._revoked) > 5000:
            self.prune()

    def contains(self, jti: str) -> bool:
        exp = self._revoked.get(jti)
        if exp is None:
            return False
        if exp < time.time():
            self._revoked.pop(jti, None)
            return False
        return True

    def prune(self) -> None:
        now = time.time()
        expired = [jti for jti, exp in self._revoked.items() if exp < now]
        for jti in expired:
            self._revoked.pop(jti, None)

    def clear(self) -> None:
        self._revoked.clear()


def _build_token(
    user_id: str,
    email: str,
    role: str,
    token_type: str,
    expires_delta: timedelta,
    settings: Settings,
    jti: Optional[str] = None,
) -> Tuple[str, str, datetime]:
    now = utcnow()
    expires_at = now + expires_delta
    token_jti = jti or str(uuid.uuid4())
    payload: Dict[str, Any] = {
        "sub": user_id,
        "email": email,
        "role": role,
        "type": token_type,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, token_jti, expires_at


def create_access_token(
    user_id: str,
    email: str,
    role: str,
    settings: Settings,
    jti: Optional[str] = None,
) -> Tuple[str, str, datetime]:
    """Create a signed JWT access token."""
    return _build_token(
        user_id=user_id,
        email=email,
        role=role,
        token_type="access",
        expires_delta=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        settings=settings,
        jti=jti,
    )


def create_refresh_token(
    user_id: str,
    email: str,
    role: str,
    settings: Settings,
    jti: Optional[str] = None,
) -> Tuple[str, str, datetime]:
    """Create a signed JWT refresh token."""
    return _build_token(
        user_id=user_id,
        email=email,
        role=role,
        token_type="refresh",
        expires_delta=timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        settings=settings,
        jti=jti,
    )


def decode_token(
    token: str,
    settings: Settings,
    expected_type: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify and decode a JWT, enforcing signature, expiration, and claims."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["sub", "jti", "exp", "type", "role"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("Token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenInvalidError(f"Invalid authentication token: {exc}") from exc

    if expected_type and payload.get("type") != expected_type:
        raise TokenInvalidError(
            f"Invalid token type: expected '{expected_type}', got '{payload.get('type')}'."
        )
    return payload


async def revoke_token(
    db: Any,
    jti: str,
    expires_at: datetime,
    user_id: str,
    reason: str = "logout",
    cache: Optional[RevocationCache] = None,
) -> None:
    """Persist a revoked token JTI in MongoDB and populate the fast cache."""
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if cache is not None:
        cache.add(jti, expires_at)

    if db is None:
        return

    try:
        await db["revoked_tokens"].insert_one(
            {
                "jti": jti,
                "user_id": user_id,
                "reason": reason,
                "revoked_at": utcnow(),
                "expires_at": expires_at,
            }
        )
    except DuplicateKeyError:
        pass


async def is_token_revoked(
    db: Any,
    jti: str,
    cache: Optional[RevocationCache] = None,
) -> bool:
    """Check whether a token JTI has been revoked (cache-first, DB fallback)."""
    if cache is not None and cache.contains(jti):
        return True
    if db is None:
        return False

    doc = await db["revoked_tokens"].find_one({"jti": jti}, {"_id": 1, "expires_at": 1})
    if doc is not None:
        if cache is not None:
            exp = doc.get("expires_at")
            if isinstance(exp, datetime):
                cache.add(jti, exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc))
        return True
    return False
