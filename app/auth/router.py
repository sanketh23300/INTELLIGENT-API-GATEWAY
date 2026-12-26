"""Authentication endpoints: register, login, refresh, logout, and profile."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from pymongo.errors import DuplicateKeyError

from app.auth.dependencies import AuthenticatedUser, get_current_user
from app.auth.jwt_handler import (
    RevocationCache,
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password_async,
    is_token_revoked,
    revoke_token,
    verify_password_async,
)
from app.config import Settings
from app.database import get_db, utcnow

router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1)


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = None


class UserResponse(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    created_at: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class MessageResponse(BaseModel):
    message: str


def _serialize_user(doc: dict) -> UserResponse:
    created_at = doc.get("created_at")
    if isinstance(created_at, datetime):
        created_iso = created_at.isoformat()
    else:
        created_iso = str(created_at or "")
    return UserResponse(
        id=str(doc["_id"]),
        email=doc["email"],
        full_name=doc.get("full_name", ""),
        role=doc["role"],
        is_active=bool(doc.get("is_active", True)),
        created_at=created_iso,
    )


def _issue_token_pair(user_doc: dict, settings: Settings) -> TokenResponse:
    user_id = str(user_doc["_id"])
    email = user_doc["email"]
    role = user_doc["role"]
    access_token, _, _ = create_access_token(user_id, email, role, settings)
    refresh_token, _, _ = create_refresh_token(user_id, email, role, settings)
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(user_doc),
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
async def register(payload: RegisterRequest, db=Depends(get_db)) -> UserResponse:
    """Create a standard user account with bcrypt-hashed password."""
    email_normalized = payload.email.lower().strip()
    existing = await db["users"].find_one({"email": email_normalized}, {"_id": 1})
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user_doc = {
        "_id": str(uuid.uuid4()),
        "email": email_normalized,
        "full_name": payload.full_name.strip(),
        "password_hash": await hash_password_async(payload.password),
        "role": "user",  # Prevent privilege escalation via self-registration
        "is_active": True,
        "created_at": utcnow(),
    }
    try:
        await db["users"].insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc

    return _serialize_user(user_doc)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and receive JWT access & refresh tokens",
)
async def login(
    payload: LoginRequest,
    request: Request,
    db=Depends(get_db),
) -> TokenResponse:
    """Verify credentials and issue signed HS256 access/refresh token pair."""
    settings: Settings = request.app.state.settings
    email_normalized = payload.email.lower().strip()
    user_doc = await db["users"].find_one({"email": email_normalized})

    if user_doc is None or not await verify_password_async(
        payload.password, user_doc.get("password_hash", "")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user_doc.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated.",
        )

    request.state.user_id = str(user_doc["_id"])
    request.state.user_email = user_doc["email"]
    request.state.user_role = user_doc["role"]
    return _issue_token_pair(user_doc, settings)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token and issue a new token pair",
)
async def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    db=Depends(get_db),
) -> TokenResponse:
    """Validate refresh token, revoke it (rotation), and issue new tokens."""
    settings: Settings = request.app.state.settings
    cache: RevocationCache = request.app.state.revocation_cache

    try:
        decoded = decode_token(
            payload.refresh_token,
            settings=settings,
            expected_type="refresh",
        )
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    old_jti = decoded["jti"]
    if await is_token_revoked(db, old_jti, cache=cache):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_doc = await db["users"].find_one({"_id": decoded["sub"]})
    if user_doc is None or not user_doc.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expires_at = datetime.fromtimestamp(int(decoded["exp"]), tz=timezone.utc)
    await revoke_token(
        db=db,
        jti=old_jti,
        expires_at=expires_at,
        user_id=str(user_doc["_id"]),
        reason="refresh_rotation",
        cache=cache,
    )

    request.state.user_id = str(user_doc["_id"])
    request.state.user_email = user_doc["email"]
    request.state.user_role = user_doc["role"]
    return _issue_token_pair(user_doc, settings)


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke the active access token (and optional refresh token)",
)
async def logout(
    request: Request,
    payload: Optional[LogoutRequest] = None,
    current_user: AuthenticatedUser = Depends(get_current_user),
    db=Depends(get_db),
) -> MessageResponse:
    """Blacklist current access token JTI (and refresh token if provided)."""
    settings: Settings = request.app.state.settings
    cache: RevocationCache = request.app.state.revocation_cache

    access_exp = datetime.fromtimestamp(current_user.exp, tz=timezone.utc)
    await revoke_token(
        db=db,
        jti=current_user.jti,
        expires_at=access_exp,
        user_id=current_user.id,
        reason="logout",
        cache=cache,
    )

    if payload and payload.refresh_token:
        try:
            decoded_refresh = decode_token(
                payload.refresh_token,
                settings=settings,
                expected_type="refresh",
            )
            if decoded_refresh.get("sub") == current_user.id:
                refresh_exp = datetime.fromtimestamp(
                    int(decoded_refresh["exp"]), tz=timezone.utc
                )
                await revoke_token(
                    db=db,
                    jti=decoded_refresh["jti"],
                    expires_at=refresh_exp,
                    user_id=current_user.id,
                    reason="logout",
                    cache=cache,
                )
        except TokenError:
            pass

    return MessageResponse(message="Successfully logged out and revoked token.")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the authenticated user's profile",
)
async def get_me(
    current_user: AuthenticatedUser = Depends(get_current_user),
    db=Depends(get_db),
) -> UserResponse:
    """Return the profile of the currently authenticated user."""
    user_doc = await db["users"].find_one({"_id": current_user.id})
    if user_doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )
    return _serialize_user(user_doc)
