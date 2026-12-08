"""Scan history query and local-deletion audit update routes (authenticated)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import (
    LocalDeletionReportRequest,
    RiskLevel,
    ScanHistoryResponse,
    ScanRecord,
)

router = APIRouter(prefix="/history", tags=["Scan History"])


@router.get("", response_model=ScanHistoryResponse)
def get_scan_history(
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    risk_level: Optional[RiskLevel] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanHistoryResponse:
    """List persisted scan history records scoped to the authenticated user (or all for admin)."""
    owner_scope = None if current_user["role"] == "admin" else current_user["user_id"]
    items, total = container.repo.list_scans(
        limit=limit,
        skip=skip,
        risk_level=risk_level,
        search=search,
        owner_id=owner_scope,
    )
    return ScanHistoryResponse(
        items=[ScanRecord(**item) for item in items],
        total=total,
    )


@router.get("/{scan_id}", response_model=ScanRecord)
def get_scan_by_id(
    scan_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanRecord:
    """Retrieve details for a single scan by scan_id."""
    record = container.repo.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record not found: {scan_id}",
        )
    if current_user["role"] != "admin" and record.get("owner_id") != current_user["user_id"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to access this scan record.",
        )
    return ScanRecord(**record)


@router.post("/{scan_id}/local-deletion", response_model=ScanRecord)
def report_local_original_deletion(
    scan_id: str,
    payload: LocalDeletionReportRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanRecord:
    """Record confirmed original-file deletion status from the Windows Local Protection Agent."""
    record = container.repo.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record not found: {scan_id}",
        )
    if current_user["role"] != "admin" and record.get("owner_id") != current_user["user_id"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to update this scan record.",
        )
    updated = container.repo.update_scan_local_deletion(
        scan_id=scan_id,
        deleted=payload.deleted,
        note=payload.note or (
            "Original local file deleted after verified quarantine storage."
            if payload.deleted
            else "Original local file was not deleted."
        ),
    )
    assert updated is not None
    return ScanRecord(**updated)
