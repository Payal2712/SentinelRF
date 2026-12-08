"""Independent analysis-copy service (lifecycle decoupled from Windows quarantine)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from backend.app.core.config import Settings
from backend.app.core.security import (
    QuarantineCrypto,
    QuarantineCryptoError,
    compute_sha256_bytes,
    resolve_safe_path,
    set_non_executable_permissions,
    unlock_owner_write_permission,
)
from backend.app.db.repository import ScanRepositoryProtocol
from backend.app.services.quarantine_service import (
    QuarantineAccessError,
    QuarantineNotFoundError,
    QuarantineService,
)


class AnalysisCopyNotFoundError(LookupError):
    """Raised when an independent analysis copy does not exist."""


class AnalysisCopyService:
    """Stores encrypted analysis copies independently from Windows quarantine records."""

    def __init__(
        self,
        settings: Settings,
        repo: ScanRepositoryProtocol,
        crypto: QuarantineCrypto,
        quarantine_service: QuarantineService,
    ) -> None:
        self._settings = settings
        self._repo = repo
        self._crypto = crypto
        self._quarantine = quarantine_service

    @property
    def _use_blob_storage(self) -> bool:
        mode = self._settings.quarantine_storage_backend
        if mode == "mongodb":
            return True
        if mode == "local":
            return False
        return bool(getattr(self._repo, "supports_blob_storage", False))

    @property
    def _local_analysis_dir(self):
        path = self._settings.storage_root / "analysis_copies"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def _build_aad(analysis_copy_id: str, sha256: str) -> bytes:
        return f"analysis:{analysis_copy_id}:{sha256}".encode("utf-8")

    def create_from_quarantine(
        self,
        source_quarantine_id: str,
        environment_label: str = "ubuntu-analysis",
        notes: str = "",
        owner_id: str = "system",
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """Clone an authenticated quarantine payload into an independent encrypted analysis copy."""
        q_record, plaintext = self._quarantine.read_authenticated_plaintext(
            quarantine_id=source_quarantine_id,
            owner_id=owner_id if not is_admin else None,
            is_admin=is_admin,
        )

        analysis_copy_id = str(uuid.uuid4())
        sha256 = q_record["sha256"]
        aad = self._build_aad(analysis_copy_id, sha256)
        encrypted_blob = self._crypto.encrypt_bytes(plaintext, associated_data=aad)

        if self._use_blob_storage:
            self._repo.save_analysis_blob(analysis_copy_id, encrypted_blob)
            stored = self._repo.read_analysis_blob(analysis_copy_id)
        else:
            dest = resolve_safe_path(self._local_analysis_dir, f"{analysis_copy_id}.enc")
            dest.write_bytes(encrypted_blob)
            set_non_executable_permissions(dest, readonly=True)
            stored = dest.read_bytes()

        verified = self._crypto.decrypt_bytes(stored, associated_data=aad)
        if compute_sha256_bytes(verified) != sha256:
            raise QuarantineCryptoError("Analysis copy SHA-256 verification failed.")

        record = {
            "analysis_copy_id": analysis_copy_id,
            "owner_id": q_record.get("owner_id", owner_id),
            "source_scan_id": q_record["scan_id"],
            "source_quarantine_id": source_quarantine_id,
            "original_filename": q_record["original_filename"],
            "sha256": sha256,
            "risk_level": q_record["risk_level"],
            "environment_label": environment_label.strip() or "ubuntu-analysis",
            "notes": notes.strip(),
            "encryption_algorithm": "AES-256-GCM",
            "integrity_verified": True,
            "status": "ACTIVE",
            "created_at": datetime.now(timezone.utc),
        }
        return self._repo.insert_analysis_copy(record)

    def delete_copy(
        self,
        analysis_copy_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        record = self._repo.get_analysis_copy(analysis_copy_id)
        if record is None:
            raise AnalysisCopyNotFoundError(f"Analysis copy not found: {analysis_copy_id}")
        if not is_admin and owner_id is not None and record.get("owner_id") != owner_id:
            raise QuarantineAccessError("Not authorized to delete this analysis copy.")

        if self._use_blob_storage:
            self._repo.delete_analysis_blob(analysis_copy_id)
        else:
            path = resolve_safe_path(self._local_analysis_dir, f"{analysis_copy_id}.enc")
            if path.is_file():
                unlock_owner_write_permission(path)
                path.unlink()

        self._repo.delete_analysis_copy(analysis_copy_id)
        return {"message": "Independent analysis copy permanently deleted.", "analysis_copy_id": analysis_copy_id}
