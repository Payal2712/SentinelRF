"""Dependency container, bootstrap seeding, and JWT authentication dependency."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.core.auth import AuthError, decode_access_token, hash_password
from backend.app.core.config import Settings
from backend.app.core.security import QuarantineCrypto
from backend.app.db.repository import DuplicateUserError, MongoRepository, ScanRepositoryProtocol
from backend.app.services.analysis_copy_service import AnalysisCopyService
from backend.app.services.ml_service import MLInferenceService
from backend.app.services.quarantine_service import QuarantineService
from backend.app.services.scan_service import ScanService
from backend.app.services.signature_engine import SignatureEngine

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class AppContainer:
    """Holds initialized services and repositories attached to app.state."""

    settings: Settings
    repo: ScanRepositoryProtocol
    crypto: QuarantineCrypto
    ml_service: MLInferenceService
    signature_engine: SignatureEngine
    quarantine_service: QuarantineService
    analysis_copy_service: AnalysisCopyService
    scan_service: ScanService


def _seed_bootstrap_admin(settings: Settings, repo: ScanRepositoryProtocol) -> None:
    username = settings.bootstrap_admin_username.strip().lower()
    password = settings.bootstrap_admin_password
    if not username or not password:
        return
    try:
        if repo.get_user_by_username(username) is not None:
            return
        repo.create_user(
            {
                "user_id": str(uuid.uuid4()),
                "username": username,
                "password_hash": hash_password(password),
                "role": "admin",
                "created_at": datetime.now(timezone.utc),
            }
        )
    except DuplicateUserError:
        pass
    except Exception as exc:
        # Avoid crashing startup if DB is temporarily offline during health checks, but log sanitized error.
        logging.getLogger("uvicorn.error").warning(
            "Bootstrap admin check deferred (%s)", type(exc).__name__
        )


def build_container(
    settings: Settings,
    repo: ScanRepositoryProtocol | None = None,
) -> AppContainer:
    """Construct application services from settings and optional repository override."""
    settings.ensure_runtime_directories()
    active_repo: ScanRepositoryProtocol = (
        repo
        if repo is not None
        else MongoRepository(
            uri=settings.mongodb_uri,
            db_name=settings.mongodb_db_name,
        )
    )
    _seed_bootstrap_admin(settings, active_repo)
    crypto = QuarantineCrypto(settings.quarantine_encryption_key)
    ml_service = MLInferenceService(
        model_path=settings.ml_model_path,
        metadata_path=settings.ml_metadata_path,
    )
    signature_engine = SignatureEngine()
    quarantine_service = QuarantineService(
        settings=settings,
        repo=active_repo,
        crypto=crypto,
    )
    analysis_copy_service = AnalysisCopyService(
        settings=settings,
        repo=active_repo,
        crypto=crypto,
        quarantine_service=quarantine_service,
    )
    scan_service = ScanService(
        settings=settings,
        repo=active_repo,
        ml_service=ml_service,
        quarantine_service=quarantine_service,
        signature_engine=signature_engine,
    )
    return AppContainer(
        settings=settings,
        repo=active_repo,
        crypto=crypto,
        ml_service=ml_service,
        signature_engine=signature_engine,
        quarantine_service=quarantine_service,
        analysis_copy_service=analysis_copy_service,
        scan_service=scan_service,
    )


def get_container(request: Request) -> AppContainer:
    """Retrieve AppContainer from FastAPI app state."""
    return request.app.state.container


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    container: AppContainer = Depends(get_container),
) -> Dict[str, Any]:
    """Authenticate Bearer JWT token and return the active user record."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = decode_access_token(
            credentials.credentials, container.settings.auth_secret_key
        )
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = claims.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject.",
        )

    user = container.repo.get_user_by_id(user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user account no longer exists.",
        )
    return user
