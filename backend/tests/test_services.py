"""Unit tests for Module 3: MLInferenceService, QuarantineService, and ScanService."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from backend.app.core.config import Settings
from backend.app.core.security import QuarantineCrypto, QuarantineCryptoError, UnsafePathError
from backend.app.db.repository import InMemoryRepository
from backend.app.services.ml_service import MLInferenceService
from backend.app.services.quarantine_service import (
    QuarantineNotFoundError,
    QuarantineService,
    QuarantineStateError,
)
from backend.app.services.scan_service import EmptyFileError, PayloadTooLargeError, ScanService

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TEST_KEY = "b" * 64


def _build_services(tmp_path: Path, max_upload_bytes: int = 1024 * 1024):
    safe_dir = tmp_path / "safe_test_files"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        max_upload_bytes=max_upload_bytes,
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    settings.ensure_runtime_directories()
    repo = InMemoryRepository()
    crypto = QuarantineCrypto(TEST_KEY)
    ml_service = MLInferenceService(settings.ml_model_path, settings.ml_metadata_path)
    quarantine_service = QuarantineService(settings, repo, crypto)
    scan_service = ScanService(settings, repo, ml_service, quarantine_service)
    return settings, repo, scan_service, quarantine_service


def test_scan_benign_upload_clears_temp_file(tmp_path: Path) -> None:
    settings, repo, scan_service, _ = _build_services(tmp_path)
    benign_bytes = b"College project documentation.\nSafe plain text content.\n" * 10

    result = scan_service.scan_uploaded_stream("notes.txt", io.BytesIO(benign_bytes))
    assert result["verdict"] == "Clean"
    assert result["risk_level"] == "Clean (no threats detected)"
    assert result["action_taken"] == "CLEARED"
    assert result["quarantine_id"] is None
    assert len(result["sha256"]) == 64
    assert list(settings.uploads_temp_dir.iterdir()) == []
    assert repo.get_scan(result["scan_id"]) is not None


def test_scan_suspicious_upload_quarantines_encrypts_restores_and_deletes(tmp_path: Path) -> None:
    settings, repo, scan_service, quarantine_service = _build_services(tmp_path)
    # Harmless synthetic suspicious bytes (disguised MZ header + high entropy + static strings)
    suspicious_bytes = b"MZ" + os.urandom(4096) + b"eval( base64 powershell chmod +x"

    result = scan_service.scan_uploaded_stream(
        "disguised.txt", io.BytesIO(suspicious_bytes), auto_quarantine=True
    )
    assert result["action_taken"] == "QUARANTINED"
    assert result["risk_level"] in {"Suspicious", "High Risk", "Critical"}
    qid = result["quarantine_id"]
    assert qid is not None

    # Temp file cleaned up, encrypted .enc exists and does NOT contain plaintext bytes.
    assert list(settings.uploads_temp_dir.iterdir()) == []
    enc_file = settings.quarantine_dir / f"{qid}.enc"
    assert enc_file.is_file()
    assert b"powershell" not in enc_file.read_bytes()

    # Restore decrypts and verifies SHA-256 integrity.
    restored = quarantine_service.restore_file(qid)
    assert restored["status"] == "RESTORED"
    assert restored["restored_path"] is not None
    assert restored["restored_path"].startswith("restored/")
    restored_path = settings.storage_root / restored["restored_path"]
    assert restored_path.is_file()
    assert restored_path.read_bytes() == suspicious_bytes
    assert not enc_file.exists()

    with pytest.raises(QuarantineStateError):
        quarantine_service.restore_file(qid)

    deleted = quarantine_service.delete_file(qid)
    assert deleted["deleted_quarantine_id"] == qid
    assert repo.get_quarantine(qid) is None


def test_quarantine_tamper_detection_and_missing_id(tmp_path: Path) -> None:
    settings, _, scan_service, quarantine_service = _build_services(tmp_path)
    suspicious_bytes = b"MZ" + os.urandom(2048) + b"eval( base64 powershell"
    result = scan_service.scan_uploaded_stream(
        "tamper_test.txt", io.BytesIO(suspicious_bytes), auto_quarantine=True
    )
    qid = result["quarantine_id"]
    assert qid is not None

    enc_file = settings.quarantine_dir / f"{qid}.enc"
    from backend.app.core.security import unlock_owner_write_permission

    unlock_owner_write_permission(enc_file)
    raw = bytearray(enc_file.read_bytes())
    raw[-5] ^= 0xAA
    enc_file.write_bytes(bytes(raw))

    with pytest.raises(QuarantineCryptoError):
        quarantine_service.restore_file(qid)

    with pytest.raises(QuarantineNotFoundError):
        quarantine_service.delete_file("non-existent-id")


def test_upload_limits_empty_and_local_safe_scan(tmp_path: Path) -> None:
    settings, _, scan_service, _ = _build_services(tmp_path, max_upload_bytes=2048)

    with pytest.raises(EmptyFileError):
        scan_service.scan_uploaded_stream("empty.txt", io.BytesIO(b""))

    with pytest.raises(PayloadTooLargeError):
        scan_service.scan_uploaded_stream("huge.txt", io.BytesIO(b"A" * 5000))
    assert list(settings.uploads_temp_dir.iterdir()) == []

    # Safe local scan inside ALLOWED_SCAN_DIR
    local_file = settings.allowed_scan_dir / "ubuntu_note.txt"
    local_file.write_text("Harmless Ubuntu Linux file check.\n" * 5, encoding="utf-8")
    local_res = scan_service.scan_local_safe_file("ubuntu_note.txt")
    assert local_res["scan_source"] == "local_safe_dir"
    assert local_res["verdict"] == "Clean"
    assert local_file.is_file()

    # Path traversal blocked
    with pytest.raises(UnsafePathError):
        scan_service.scan_local_safe_file("../outside.txt")


def test_mongodb_blob_storage_quarantine_roundtrip(tmp_path: Path) -> None:
    safe_dir = tmp_path / "safe_test_files"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        quarantine_storage_backend="mongodb",
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    settings.ensure_runtime_directories()
    repo = InMemoryRepository()
    crypto = QuarantineCrypto(TEST_KEY)
    ml_service = MLInferenceService(settings.ml_model_path, settings.ml_metadata_path)
    quarantine_service = QuarantineService(settings, repo, crypto)
    scan_service = ScanService(settings, repo, ml_service, quarantine_service)

    payload = b"MZ" + os.urandom(4096) + b"eval( base64 powershell"
    result = scan_service.scan_uploaded_stream(
        "cloud_blob_test.txt", io.BytesIO(payload), auto_quarantine=True
    )
    qid = result["quarantine_id"]
    assert qid is not None
    # Encrypted blob lives in repository blob storage rather than local ephemeral disk.
    assert qid in repo._blobs
    assert list(settings.quarantine_dir.iterdir()) == []

    restored = quarantine_service.restore_file(qid)
    assert restored["status"] == "RESTORED"
    assert qid not in repo._blobs
    assert (settings.storage_root / restored["restored_path"]).read_bytes() == payload
