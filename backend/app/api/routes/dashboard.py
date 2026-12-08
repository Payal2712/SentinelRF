"""Dashboard analytics summary, trends, ML evaluation metrics, and signature status route."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, Query

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import DashboardStatsResponse, ScanRecord

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    recent_limit: int = Query(default=10, ge=1, le=50),
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> DashboardStatsResponse:
    """Return user-scoped aggregate metrics, trends, EMBER metrics, and engine status."""
    owner_scope = None if current_user["role"] == "admin" else current_user["user_id"]
    stats = container.repo.get_dashboard_stats(
        recent_limit=recent_limit,
        owner_id=owner_scope,
    )
    return DashboardStatsResponse(
        total_scans=stats["total_scans"],
        benign_count=stats["benign_count"],
        suspicious_count=stats["suspicious_count"],
        malicious_count=stats["malicious_count"],
        active_quarantined_count=stats["active_quarantined_count"],
        active_analysis_copies_count=stats.get("active_analysis_copies_count", 0),
        risk_distribution=stats["risk_distribution"],
        daily_trends=stats.get("daily_trends", []),
        file_type_breakdown=stats.get("file_type_breakdown", {}),
        scan_source_breakdown=stats.get("scan_source_breakdown", {}),
        recent_security_events=stats.get("recent_security_events", []),
        recent_scans=[ScanRecord(**item) for item in stats["recent_scans"]],
        model_evaluation=container.ml_service.metadata or None,
        signature_engines=container.signature_engine.get_engine_status(),
        prototype_notice=container.ml_service.prototype_notice,
    )
