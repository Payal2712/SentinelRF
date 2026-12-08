"""Unit tests for Module 2: Pydantic schemas and MongoDB/InMemory repository."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from backend.app.db.repository import (
    DatabaseUnavailableError,
    InMemoryRepository,
    MongoRepository,
)
from backend.app.schemas.models import LocalScanRequest, ScanRecord


def _make_scan(scan_id: str, filename: str, risk: str, verdict: str, offset_sec: int = 0) -> dict:
    return {
        "scan_id": scan_id,
        "original_filename": filename,
        "file_extension": ".txt",
        "file_size_bytes": 512,
        "sha256": f"hash-{scan_id}",
        "ml_probability": 0.12 if verdict == "Benign" else 0.88,
        "risk_level": risk,
        "verdict": verdict,
        "action_taken": "CLEARED" if verdict == "Benign" else "QUARANTINED",
        "quarantine_id": None if verdict == "Benign" else f"q-{scan_id}",
        "features_summary": {"shannon_entropy": 4.2},
        "source_os": "ubuntu-linux",
        "scan_source": "upload",
        "prototype_notice": "Educational prototype only.",
        "scanned_at": datetime.now(timezone.utc) + timedelta(seconds=offset_sec),
    }


def test_schema_validation() -> None:
    req = LocalScanRequest(relative_path="harmless.txt")
    assert req.relative_path == "harmless.txt"

    with pytest.raises(ValidationError):
        LocalScanRequest(relative_path="")

    rec = ScanRecord(**_make_scan("s1", "notes.txt", "Low", "Benign"))
    assert rec.verdict == "Benign"


def test_repository_crud_filtering_and_dashboard_stats() -> None:
    repo = InMemoryRepository()
    assert repo.ping() is True

    repo.insert_scan(_make_scan("s1", "notes.txt", "Low", "Benign", offset_sec=1))
    repo.insert_scan(_make_scan("s2", "suspicious.txt", "High", "Malicious", offset_sec=2))
    repo.insert_scan(_make_scan("s3", "check.txt", "Medium", "Suspicious", offset_sec=3))

    now = datetime.now(timezone.utc)
    repo.insert_quarantine(
        {
            "quarantine_id": "q-s2",
            "scan_id": "s2",
            "original_filename": "suspicious.txt",
            "sha256": "hash-s2",
            "encrypted_filename": "q-s2.enc",
            "encryption_algorithm": "AES-256-GCM",
            "risk_level": "High",
            "status": "QUARANTINED",
            "restored_path": None,
            "quarantined_at": now,
            "updated_at": now,
        }
    )

    scans, total = repo.list_scans(risk_level="High")
    assert total == 1
    assert scans[0]["scan_id"] == "s2"

    searched, s_total = repo.list_scans(search="notes")
    assert s_total == 1
    assert searched[0]["original_filename"] == "notes.txt"

    stats = repo.get_dashboard_stats(recent_limit=2)
    assert stats["total_scans"] == 3
    assert stats["benign_count"] == 1
    assert stats["suspicious_count"] == 1
    assert stats["malicious_count"] == 1
    assert stats["active_quarantined_count"] == 1
    assert stats["risk_distribution"] == {
        "Clean (no threats detected)": 1,
        "Suspicious": 1,
        "High Risk": 1,
        "Critical": 0,
    }
    assert len(stats["recent_scans"]) == 2
    assert stats["recent_scans"][0]["scan_id"] == "s3"

    updated = repo.update_quarantine_status("q-s2", "RESTORED", restored_path="storage/restored/x")
    assert updated is not None
    assert updated["status"] == "RESTORED"
    assert repo.get_dashboard_stats()["active_quarantined_count"] == 0


def test_mongo_repository_unreachable_fails_cleanly() -> None:
    # Port 27999 has no server; ensures clean ping=False and DatabaseUnavailableError on write.
    mongo = MongoRepository(
        uri="mongodb://127.0.0.1:27999",
        db_name="test_unreachable",
        server_selection_timeout_ms=200,
    )
    assert mongo.ping() is False
    with pytest.raises(DatabaseUnavailableError):
        mongo.insert_scan(_make_scan("s1", "notes.txt", "Low", "Benign"))
    mongo.close()
