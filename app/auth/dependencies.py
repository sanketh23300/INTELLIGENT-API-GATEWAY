"""FastAPI dependencies for JWT authentication and RBAC enforcement."""

from __future__ import annotations

from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.auth.jwt_handler import (
    RevocationCache,
    TokenError,
    decode_token,
    is_token_revoked,
)
from app.config import Settings
from app.database import get_db

bearer_scheme = HTTPBearer(auto_error=False)


class AuthenticatedUser(BaseModel):
    """Represents the authenticated caller extracted from a verified JWT."""

    id: str
    email: str
    role: str
    jti: str
    exp: int


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db=Depends(get_db),
) -> AuthenticatedUser:
    """Validate Bearer access JWT, check revocation, and populate request state."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Missing or invalid Authorization header.")

    settings: Settings = request.app.state.settings
    revocation_cache: RevocationCache = request.app.state.revocation_cache

    try:
        payload = decode_token(
            credentials.credentials,
            settings=settings,
            expected_type="access",
        )
    except TokenError as exc:
        raise _unauthorized(str(exc)) from exc

    if await is_token_revoked(db, payload["jti"], cache=revocation_cache):
        raise _unauthorized("Token has been revoked.")

    user = AuthenticatedUser(
        id=str(payload["sub"]),
        email=str(payload.get("email", "")),
        role=str(payload["role"]),
        jti=str(payload["jti"]),
        exp=int(payload["exp"]),
    )

    request.state.user_id = user.id
    request.state.user_email = user.email
    request.state.user_role = user.role
    request.state.token_jti = user.jti
    return user


def require_role(*allowed_roles: str) -> Callable:
    """Dependency factory enforcing RBAC role membership."""

    async def _role_checker(
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Insufficient permissions. Required role: "
                    f"{', '.join(allowed_roles)}."
                ),
            )
        return current_user

    return _role_checker


require_admin = require_role("admin")
