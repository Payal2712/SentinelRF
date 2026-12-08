"""Authenticated system status and engine diagnostics endpoint."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import SystemStatusResponse

router = APIRouter(prefix="/system", tags=["System Status"])


@router.get("/status", response_model=SystemStatusResponse)
def get_system_status(
    _: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> SystemStatusResponse:
    """Return real backend configuration, database, ML, and signature engine status (no secrets)."""
    storage_mode = (
        "MongoDB GridFS (Persistent)"
        if container.quarantine_service._use_blob_storage
        else "Local Encrypted Vault"
    )
    return SystemStatusResponse(
        app_name=container.settings.app_name,
        environment=container.settings.app_env,
        debug=container.settings.debug,
        quarantine_storage_mode=storage_mode,
        max_upload_bytes=container.settings.max_upload_bytes,
        rate_limit_per_minute=container.settings.rate_limit_per_minute,
        database_connected=container.repo.ping(),
        ml_model_loaded=container.ml_service.is_loaded,
        ml_evaluation=container.ml_service.metadata or None,
        signature_engines=container.signature_engine.get_engine_status(),
    )
