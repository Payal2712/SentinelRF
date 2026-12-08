"""Dedicated end-to-end test for the safe synthetic quarantine and restore workflow."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.core.security import QUARANTINE_MAGIC, compute_sha256_file
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app
from scripts.create_quarantine_fixture import (
    DEFAULT_FIXTURE_PATH,
    write_quarantine_fixture,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_dedicated_synthetic_fixture_quarantine_and_restore_integrity(tmp_path: Path) -> None:
    """Verify synthetic fixture -> scan -> AES-256-GCM quarantine -> restore -> exact SHA-256."""
    # Ensure dedicated synthetic fixture exists (creates only quarantine_synthetic_fixture.txt).
    fixture_path, expected_sha256, expected_size = write_quarantine_fixture(DEFAULT_FIXTURE_PATH)
    original_bytes = fixture_path.read_bytes()

    assert b"SYNTHETIC EDUCATIONAL TEST FIXTURE - NOT REAL MALWARE" in original_bytes
    assert compute_sha256_file(fixture_path) == expected_sha256

    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=fixture_path.parent,
        max_upload_bytes=1024 * 1024,
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    app = create_app(settings=settings, repo=InMemoryRepository())

    with TestClient(app) as client:
        reg = client.post(
            "/api/auth/register",
            json={"username": "qtester", "password": "StrongPassword123"},
        )
        assert reg.status_code == 201
        client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"

        # 1. Upload and scan the harmless synthetic fixture
        upload_res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": (fixture_path.name, original_bytes, "text/plain")},
        )
        assert upload_res.status_code == 200
        scan_data = upload_res.json()

        assert scan_data["original_filename"] == fixture_path.name
        assert scan_data["file_size_bytes"] == expected_size
        assert scan_data["sha256"] == expected_sha256
        assert scan_data["risk_level"] in {"Suspicious", "High Risk", "Critical"}
        assert scan_data["action_taken"] == "QUARANTINED"

        quarantine_id = scan_data["quarantine_id"]
        assert quarantine_id is not None

        # Temp directory must be empty after scanning
        assert list(settings.uploads_temp_dir.iterdir()) == []

        # 2. Verify AES-256-GCM encrypted file in quarantine vault
        enc_path = settings.quarantine_dir / f"{quarantine_id}.enc"
        assert enc_path.is_file()
        enc_bytes = enc_path.read_bytes()
        assert enc_bytes.startswith(QUARANTINE_MAGIC)
        assert b"SYNTHETIC EDUCATIONAL TEST FIXTURE" not in enc_bytes
        assert b"powershell" not in enc_bytes

        # Locked read-only / non-executable permissions
        mode = enc_path.stat().st_mode
        if os.name == "posix":
            assert (mode & 0o777) == 0o400
        else:
            assert not (mode & stat.S_IWRITE)

        # 3. Verify quarantine record via API
        q_list = client.get("/api/quarantine?status=QUARANTINED")
        assert q_list.status_code == 200
        q_items = q_list.json()["items"]
        assert len(q_items) == 1
        assert q_items[0]["quarantine_id"] == quarantine_id
        assert q_items[0]["scan_id"] == scan_data["scan_id"]
        assert q_items[0]["sha256"] == expected_sha256
        assert q_items[0]["encryption_algorithm"] == "AES-256-GCM"
        assert q_items[0]["status"] == "QUARANTINED"

        # 4. Restore file and verify SHA-256 integrity matches original 100%
        restore_res = client.post(f"/api/quarantine/{quarantine_id}/restore")
        assert restore_res.status_code == 200
        restore_body = restore_res.json()
        assert restore_body["record"]["status"] == "RESTORED"
        assert not enc_path.exists()

        restored_rel = restore_body["record"]["restored_path"]
        assert restored_rel.startswith("restored/")
        restored_path = settings.storage_root / restored_rel
        assert restored_path.is_file()
        restored_sha256 = compute_sha256_file(restored_path)
        assert restored_sha256 == expected_sha256
        assert restored_path.read_bytes() == original_bytes
