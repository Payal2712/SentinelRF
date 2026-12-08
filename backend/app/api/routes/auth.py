"""Authentication routes (register, login, profile)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.core.auth import create_access_token, hash_password, verify_password
from backend.app.schemas.models import (
    TokenResponse,
    UserInfo,
    UserLoginRequest,
    UserRegisterRequest,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _issue_token(user: Dict[str, Any], container: AppContainer) -> TokenResponse:
    minutes = container.settings.access_token_expire_minutes
    token = create_access_token(
        payload={"sub": user["user_id"], "username": user["username"], "role": user["role"]},
        secret_key=container.settings.auth_secret_key,
        expires_minutes=minutes,
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=minutes * 60,
        user=UserInfo(
            user_id=user["user_id"],
            username=user["username"],
            role=user["role"],
            created_at=user["created_at"],
        ),
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: UserRegisterRequest,
    container: AppContainer = Depends(get_container),
) -> TokenResponse:
    """Register a new analyst account and return a JWT token."""
    user_record = {
        "user_id": str(uuid.uuid4()),
        "username": payload.username.strip().lower(),
        "password_hash": hash_password(payload.password),
        "role": "analyst",
        "created_at": datetime.now(timezone.utc),
    }
    created = container.repo.create_user(user_record)
    return _issue_token(created, container)


@router.post("/login", response_model=TokenResponse)
def login_user(
    payload: UserLoginRequest,
    container: AppContainer = Depends(get_container),
) -> TokenResponse:
    """Authenticate an existing account and return a JWT token."""
    user = container.repo.get_user_by_username(payload.username.strip().lower())
    if user is None or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    return _issue_token(user, container)


@router.get("/me", response_model=UserInfo)
def get_me(current_user: Dict[str, Any] = Depends(get_current_user)) -> UserInfo:
    """Return the authenticated user's profile."""
    return UserInfo(
        user_id=current_user["user_id"],
        username=current_user["username"],
        role=current_user["role"],
        created_at=current_user["created_at"],
    )
