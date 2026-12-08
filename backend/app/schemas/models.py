"""Pydantic v2 models for auth, layered scans, quarantine, analysis copies, and dashboard."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

RiskLevel = Literal[
    "Clean (no threats detected)",
    "Suspicious",
    "High Risk",
    "Critical",
    "Unable to Analyze",
    "Low",
    "Medium",
    "High",
]
ThreatStatus = Literal["Clean", "Suspicious", "Confirmed Threat", "Unable to Analyze"]
Verdict = Literal[
    "Clean",
    "Suspicious",
    "Confirmed Threat",
    "Unable to Analyze",
    "High Risk",
    "Critical",
    "Benign",
    "Malicious",
]
ScanAction = Literal[
    "CLEARED",
    "PENDING_CONFIRMATION",
    "QUARANTINED",
    "QUARANTINE_DELETED",
    "UNABLE_TO_ANALYZE",
]
QuarantineStatus = Literal["QUARANTINED", "RESTORED", "DELETED"]


class UserRegisterRequest(BaseModel):
    """Account registration payload."""

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.@-]+$")
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    """Account sign-in payload."""

    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)


class UserInfo(BaseModel):
    """Public authenticated user profile (never exposes password hash)."""

    user_id: str
    username: str
    role: Literal["admin", "analyst"] = "analyst"
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT Bearer token response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in_seconds: int
    user: UserInfo


class LocalScanRequest(BaseModel):
    """Request body to safely scan a file inside the configured allowed directory."""

    relative_path: str = Field(
        ...,
        min_length=1,
        max_length=260,
        description="Relative path inside ALLOWED_SCAN_DIR (e.g., harmless_sample.txt).",
    )


class UrlScanRequest(BaseModel):
    """Request body to safely download and statically scan a public HTTP/HTTPS file link."""

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public HTTP or HTTPS direct file or PDF download link.",
    )
    auto_quarantine: bool = False
    confirm_scan_id: Optional[str] = None
    pdf_only: bool = True


class LocalDeletionReportRequest(BaseModel):
    """Reported by the authorized Windows Local Protection Agent after explicit confirmation."""

    deleted: bool
    note: str = Field(default="", max_length=400)


class ScanRecord(BaseModel):
    """Schema representing one completed layered static file scan."""

    scan_id: str
    owner_id: str = "system"
    original_filename: str
    file_extension: str
    file_size_bytes: int = Field(ge=0)
    sha256: str
    detected_file_type: str = "UNKNOWN"
    detected_mime: str = "application/octet-stream"
    extension_mismatch: bool = False
    ml_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    risk_level: RiskLevel
    verdict: Verdict
    threat_status: Optional[ThreatStatus] = None
    action_taken: ScanAction
    quarantine_recommended: bool = False
    quarantine_id: Optional[str] = None
    source_url: Optional[str] = None
    url_resolution_note: Optional[str] = None
    original_file_deleted: bool = False
    original_file_note: str = ""
    signature_result: Optional[Dict[str, Any]] = None
    structural_result: Optional[Dict[str, Any]] = None
    ml_result: Optional[Dict[str, Any]] = None
    reasons: List[str] = Field(default_factory=list)
    assessment_summary: str = ""
    features_summary: Dict[str, Any] = Field(default_factory=dict)
    source_os: str = "cloud-managed"
    scan_source: Literal["upload", "local_safe_dir", "url", "windows_agent"] = "upload"
    prototype_notice: str = ""
    scanned_at: datetime


class ScanHistoryResponse(BaseModel):
    """Paginated scan history list."""

    items: List[ScanRecord]
    total: int = Field(ge=0)


class QuarantineRecord(BaseModel):
    """Schema representing an encrypted file in the quarantine vault."""

    quarantine_id: str
    owner_id: str = "system"
    scan_id: str
    original_filename: str
    sha256: str
    encrypted_filename: str
    encryption_algorithm: str = "AES-256-GCM"
    integrity_verified: bool = False
    risk_level: RiskLevel
    status: QuarantineStatus
    scan_source: str = "upload"
    detected_file_type: str = "UNKNOWN"
    original_file_deleted: bool = False
    original_file_note: str = ""
    restored_path: Optional[str] = None
    quarantined_at: datetime
    updated_at: datetime


class QuarantineSafePreviewResponse(BaseModel):
    """Read-only, non-executing safe preview of an encrypted quarantine item."""

    quarantine_id: str
    original_filename: str
    detected_file_type: str
    sha256: str
    byte_size: int = Field(ge=0)
    preview_mode: Literal["text_excerpt", "hex_header_only"]
    hex_dump_preview: str
    text_excerpt: Optional[str] = None
    safety_notice: str


class QuarantineListResponse(BaseModel):
    """Paginated quarantine vault list."""

    items: List[QuarantineRecord]
    total: int = Field(ge=0)


class QuarantineVerifyResponse(BaseModel):
    """Cryptographic verification proof for an encrypted quarantine blob."""

    quarantine_id: str
    sha256: str
    verified: bool
    encryption_algorithm: str = "AES-256-GCM"
    message: str


class QuarantineActionResponse(BaseModel):
    """Response returned after restoring or permanently deleting a quarantined file."""

    message: str
    record: Optional[QuarantineRecord] = None
    deleted_quarantine_id: Optional[str] = None


class AnalysisCopyCreateRequest(BaseModel):
    """Create an independent analysis copy (e.g., for Ubuntu static review)."""

    source_quarantine_id: str = Field(..., min_length=1, max_length=128)
    environment_label: str = Field(default="ubuntu-analysis", min_length=2, max_length=64)
    notes: str = Field(default="", max_length=500)


class AnalysisCopyRecord(BaseModel):
    """Independent analysis copy whose lifecycle is decoupled from Windows quarantine."""

    analysis_copy_id: str
    owner_id: str = "system"
    source_scan_id: str
    source_quarantine_id: str
    original_filename: str
    sha256: str
    risk_level: RiskLevel
    environment_label: str = "ubuntu-analysis"
    notes: str = ""
    encryption_algorithm: str = "AES-256-GCM"
    integrity_verified: bool = True
    status: Literal["ACTIVE"] = "ACTIVE"
    created_at: datetime


class AnalysisCopyListResponse(BaseModel):
    """List of independent analysis copies."""

    items: List[AnalysisCopyRecord]
    total: int = Field(ge=0)


class DashboardStatsResponse(BaseModel):
    """Summary metrics, real trends, ML evaluation metrics, and signature engine status."""

    total_scans: int = Field(ge=0)
    benign_count: int = Field(ge=0)
    suspicious_count: int = Field(ge=0)
    malicious_count: int = Field(ge=0)
    unable_to_analyze_count: int = Field(default=0, ge=0)
    active_quarantined_count: int = Field(ge=0)
    active_analysis_copies_count: int = Field(default=0, ge=0)
    risk_distribution: Dict[str, int]
    daily_trends: List[Dict[str, Any]] = Field(default_factory=list)
    file_type_breakdown: Dict[str, int] = Field(default_factory=dict)
    scan_source_breakdown: Dict[str, int] = Field(default_factory=dict)
    recent_security_events: List[Dict[str, Any]] = Field(default_factory=list)
    recent_scans: List[ScanRecord]
    model_evaluation: Optional[Dict[str, Any]] = None
    signature_engines: Optional[Dict[str, Any]] = None
    prototype_notice: str = ""


class SystemStatusResponse(BaseModel):
    """Authenticated system configuration and security engine diagnostics (no secrets/paths)."""

    app_name: str
    environment: str
    debug: bool
    quarantine_storage_mode: str
    max_upload_bytes: int
    rate_limit_per_minute: int
    database_connected: bool
    ml_model_loaded: bool
    ml_evaluation: Optional[Dict[str, Any]] = None
    signature_engines: Dict[str, Any]


class HealthResponse(BaseModel):
    """API health check response (exposes no secrets or local host paths)."""

    status: Literal["ok", "degraded"]
    app_name: str
    host_os: str
    ml_model_loaded: bool
    ml_model_ready: bool = True
    database_connected: bool
    signature_engines: Optional[Dict[str, Any]] = None
    prototype_notice: str = ""
