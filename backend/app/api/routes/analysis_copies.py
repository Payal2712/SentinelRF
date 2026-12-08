"""Independent Ubuntu/cross-platform analysis-copy routes (decoupled from quarantine)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, Query, status

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import (
    AnalysisCopyCreateRequest,
    AnalysisCopyListResponse,
    AnalysisCopyRecord,
)

router = APIRouter(prefix="/analysis-copies", tags=["Independent Analysis Copies"])


@router.post("", response_model=AnalysisCopyRecord, status_code=status.HTTP_201_CREATED)
def create_analysis_copy(
    payload: AnalysisCopyCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> AnalysisCopyRecord:
    """Create an independent encrypted analysis copy from an active quarantine item."""
    record = container.analysis_copy_service.create_from_quarantine(
        source_quarantine_id=payload.source_quarantine_id,
        environment_label=payload.environment_label,
        notes=payload.notes,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return AnalysisCopyRecord(**record)


@router.get("", response_model=AnalysisCopyListResponse)
def list_analysis_copies(
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> AnalysisCopyListResponse:
    """List independent analysis copies scoped to the authenticated user."""
    owner_scope = None if current_user["role"] == "admin" else current_user["user_id"]
    items, total = container.repo.list_analysis_copies(
        limit=limit,
        skip=skip,
        owner_id=owner_scope,
    )
    return AnalysisCopyListResponse(
        items=[AnalysisCopyRecord(**item) for item in items],
        total=total,
    )


@router.delete("/{analysis_copy_id}")
def delete_analysis_copy(
    analysis_copy_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> Dict[str, Any]:
    """Delete an independent analysis copy without affecting any quarantine record."""
    return container.analysis_copy_service.delete_copy(
        analysis_copy_id=analysis_copy_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
