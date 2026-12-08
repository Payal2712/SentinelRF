"""Health check API route."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.dependencies import AppContainer, get_container
from backend.app.core.config import detect_host_os
from backend.app.schemas.models import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def health_check(container: AppContainer = Depends(get_container)) -> HealthResponse:
    """Report backend, ML model, signature engine, and MongoDB readiness."""
    ml_ok = container.ml_service.is_loaded
    db_ok = container.repo.ping()
    status = "ok" if (ml_ok and db_ok) else "degraded"
    host_os = "cloud-managed" if container.settings.is_production else detect_host_os()
    return HealthResponse(
        status=status,
        app_name=container.settings.app_name,
        host_os=host_os,
        ml_model_loaded=ml_ok,
        database_connected=db_ok,
        signature_engines=container.signature_engine.get_engine_status(),
        prototype_notice=container.ml_service.prototype_notice,
    )
