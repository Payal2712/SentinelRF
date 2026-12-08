"""File upload, URL download, and safe local-directory scanning routes (authenticated)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from backend.app.api.dependencies import AppContainer, get_container, get_current_user
from backend.app.schemas.models import LocalScanRequest, ScanRecord, UrlScanRequest

router = APIRouter(prefix="/scan", tags=["Scanning"])


@router.post("/upload", response_model=ScanRecord, status_code=status.HTTP_200_OK)
def scan_uploaded_file(
    file: UploadFile = File(...),
    source: str = Form(default="upload"),
    auto_quarantine: bool = Form(default=False),
    confirm_scan_id: Optional[str] = Form(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanRecord:
    """Upload a file for safe static inspection (never executed)."""
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a valid filename.",
        )

    try:
        record = container.scan_service.scan_uploaded_stream(
            raw_filename=file.filename,
            stream=file.file,
            owner_id=current_user["user_id"],
            scan_source=source,
            auto_quarantine=auto_quarantine,
            confirm_scan_id=confirm_scan_id,
        )
    finally:
        file.file.close()

    return ScanRecord(**record)


@router.post("/local", response_model=ScanRecord, status_code=status.HTTP_200_OK)
def scan_local_safe_file(
    payload: LocalScanRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanRecord:
    """Safely scan a file inside ALLOWED_SCAN_DIR."""
    record = container.scan_service.scan_local_safe_file(
        payload.relative_path,
        owner_id=current_user["user_id"],
    )
    return ScanRecord(**record)


@router.post("/url", response_model=ScanRecord, status_code=status.HTTP_200_OK)
def scan_file_url(
    payload: UrlScanRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> ScanRecord:
    """Safely download and statically scan a public PDF URL or single-link PDF landing page."""
    record = container.scan_service.scan_url_download(
        payload.url,
        owner_id=current_user["user_id"],
        auto_quarantine=payload.auto_quarantine,
        confirm_scan_id=payload.confirm_scan_id,
        pdf_only=payload.pdf_only,
    )
    return ScanRecord(**record)


@router.get("/safe-files", response_model=List[str])
def list_safe_local_files(
    _: Dict[str, Any] = Depends(get_current_user),
    container: AppContainer = Depends(get_container),
) -> List[str]:
    """List regular non-symlink files inside ALLOWED_SCAN_DIR."""
    base_dir = container.settings.allowed_scan_dir.resolve()
    if not base_dir.is_dir():
        return []

    files: List[str] = []
    for entry in sorted(base_dir.iterdir()):
        if entry.name.startswith(".") or entry.is_symlink() or not entry.is_file():
            continue
        files.append(entry.name)
    return files
