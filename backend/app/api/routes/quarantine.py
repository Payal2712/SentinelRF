"""Encrypted quarantine vault routes (verify, restore, download restored, permanent delete)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import (
    QuarantineActionResponse,
    QuarantineListResponse,
    QuarantineRecord,
    QuarantineSafePreviewResponse,
    QuarantineStatus,
    QuarantineVerifyResponse,
)

router = APIRouter(prefix="/quarantine", tags=["Quarantine Vault"])


@router.get("", response_model=QuarantineListResponse)
def list_quarantined_files(
    status_filter: Optional[QuarantineStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> QuarantineListResponse:
    """List encrypted quarantine records owned by the authenticated user (or all for admin)."""
    owner_scope = None if current_user["role"] == "admin" else current_user["user_id"]
    items, total = container.repo.list_quarantine(
        status=status_filter,
        limit=limit,
        skip=skip,
        owner_id=owner_scope,
    )
    return QuarantineListResponse(
        items=[QuarantineRecord(**item) for item in items],
        total=total,
    )


@router.get("/{quarantine_id}/safe-preview", response_model=QuarantineSafePreviewResponse)
def safe_preview_quarantined_file(
    quarantine_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> QuarantineSafePreviewResponse:
    """Return a non-executing, read-only safe preview (hex header + sanitized text if TEXT)."""
    preview = container.quarantine_service.get_safe_preview(
        quarantine_id=quarantine_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return QuarantineSafePreviewResponse(**preview)


@router.post("/{quarantine_id}/verify", response_model=QuarantineVerifyResponse)
def verify_quarantined_file(
    quarantine_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> QuarantineVerifyResponse:
    """Verify AES-256-GCM tag and SHA-256 integrity of the stored encrypted quarantine blob."""
    proof = container.quarantine_service.verify_quarantined_blob(
        quarantine_id=quarantine_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return QuarantineVerifyResponse(**proof)


@router.post("/{quarantine_id}/restore", response_model=QuarantineActionResponse)
def restore_quarantined_file(
    quarantine_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> QuarantineActionResponse:
    """Decrypt a quarantined file, verify SHA-256 integrity, and restore non-executably."""
    updated = container.quarantine_service.restore_file(
        quarantine_id=quarantine_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return QuarantineActionResponse(
        message="File decrypted, verified via SHA-256, and restored safely (non-executable).",
        record=QuarantineRecord(**updated),
    )


@router.get("/{quarantine_id}/download-restored")
def download_restored_file(
    quarantine_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> Response:
    """Download an already-restored, SHA-256-verified file safely as an attachment."""
    filename, data = container.quarantine_service.read_restored_file_bytes(
        quarantine_id=quarantine_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/{quarantine_id}", response_model=QuarantineActionResponse)
def delete_quarantined_file(
    quarantine_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> QuarantineActionResponse:
    """Permanently delete encrypted quarantine blob, metadata, and scan references."""
    result = container.quarantine_service.delete_file(
        quarantine_id=quarantine_id,
        owner_id=current_user["user_id"],
        is_admin=(current_user["role"] == "admin"),
    )
    return QuarantineActionResponse(**result)
