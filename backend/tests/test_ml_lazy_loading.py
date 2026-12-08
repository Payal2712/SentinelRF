"""Tests for Render 512MB lazy ML loading, thread-safe singleton locking, and fail-closed errors."""

from __future__ import annotations

import concurrent.futures
import io
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app
from backend.app.services.ml_service import MLInferenceService, MLModelUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_minimal_pe_bytes() -> bytes:
    """Create a harmless, non-executing minimal valid 32-bit PE binary in memory."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 28, 0x1000)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 92, 16)
    sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    return bytes(dos) + coff + bytes(opt) + sec + (b"\x90" * 0x200)


def _make_app(tmp_path: Path, model_path: Path | None = None):
    safe_dir = tmp_path / "safe_dir"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        max_upload_bytes=2 * 1024 * 1024,
        ml_model_path=model_path or (PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib"),
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    app = create_app(settings=settings, repo=InMemoryRepository())
    return app, settings


def _auth(client: TestClient, username: str = "lazy_tester") -> None:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"


def test_no_heavy_ml_imports_on_startup() -> None:
    """Verify MLInferenceService startup does not import joblib, numpy, pandas, sklearn, or pefile."""
    code = (
        "import sys; "
        "from backend.app.services.ml_service import MLInferenceService; "
        "svc = MLInferenceService(); "
        "assert svc.is_loaded is False; "
        "assert svc.is_ready is True; "
        "assert svc.metadata.get('feature_count') == 44; "
        "loaded = [m for m in ('joblib', 'pandas', 'sklearn', 'numpy', 'pefile') if m in sys.modules]; "
        "assert not loaded, f'Unexpected eager imports: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"


def test_lazy_loading_only_on_pe_scans(tmp_path: Path) -> None:
    """Non-PE scans leave RF model unloaded; first PE scan loads single instance cleanly."""
    app, _ = _make_app(tmp_path)
    pe_bytes = _make_valid_minimal_pe_bytes()

    with TestClient(app) as client:
        ml_svc = app.state.container.ml_service
        assert ml_svc.is_loaded is False
        assert ml_svc.load_count == 0

        health_before = client.get("/api/health").json()
        assert health_before["status"] == "ok"
        assert health_before["ml_model_loaded"] is False
        assert health_before["ml_model_ready"] is True

        _auth(client)

        # Non-PE scan must NOT trigger RF model load
        txt_res = client.post(
            "/api/scan/upload",
            files={"file": ("notes.txt", b"Ordinary harmless notes.\n" * 5, "text/plain")},
        )
        assert txt_res.status_code == 200
        assert ml_svc.is_loaded is False
        assert ml_svc.load_count == 0

        # First valid PE scan triggers lazy load once
        pe_res_1 = client.post(
            "/api/scan/upload",
            files={"file": ("sample.exe", pe_bytes, "application/octet-stream")},
        )
        assert pe_res_1.status_code == 200
        body1 = pe_res_1.json()
        assert body1["detected_file_type"] == "PE"
        assert body1["ml_result"]["applicable"] is True
        assert ml_svc.is_loaded is True
        assert ml_svc.load_count == 1

        health_after = client.get("/api/health").json()
        assert health_after["ml_model_loaded"] is True

        # Second PE scan reuses already-loaded singleton model
        pe_res_2 = client.post(
            "/api/scan/upload",
            files={"file": ("sample2.exe", pe_bytes, "application/octet-stream")},
        )
        assert pe_res_2.status_code == 200
        assert ml_svc.load_count == 1
        assert pe_res_2.json()["ml_probability"] == body1["ml_probability"]


def test_concurrent_pe_scans_load_single_model_instance(monkeypatch) -> None:
    """Concurrent threads requesting PE analysis must trigger exactly one model load."""
    import joblib

    real_load = joblib.load
    call_counter = 0
    counter_lock = threading.Lock()

    def wrapped_load(*args, **kwargs):
        nonlocal call_counter
        time.sleep(0.05)  # amplify race window across concurrent callers
        with counter_lock:
            call_counter += 1
        return real_load(*args, **kwargs)

    monkeypatch.setattr(joblib, "load", wrapped_load)

    svc = MLInferenceService()
    pe_bytes = _make_valid_minimal_pe_bytes()
    num_threads = 10
    barrier = threading.Barrier(num_threads)

    def worker() -> float:
        barrier.wait(timeout=5.0)
        res = svc.analyze_pe_bytes(pe_bytes)
        return float(res["probability"])

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
        futures = [pool.submit(worker) for _ in range(num_threads)]
        probabilities = [f.result(timeout=30.0) for f in futures]

    assert call_counter == 1
    assert svc.load_count == 1
    assert svc.is_loaded is True
    assert len(set(probabilities)) == 1


def test_model_load_failure_returns_error_and_never_clean(tmp_path: Path) -> None:
    """Missing or corrupted model artifact raises MLModelUnavailableError (HTTP 503), never Clean."""
    pe_bytes = _make_valid_minimal_pe_bytes()

    # 1. Missing model artifact
    missing_path = tmp_path / "does_not_exist.joblib"
    svc_missing = MLInferenceService(model_path=missing_path)
    with pytest.raises(MLModelUnavailableError):
        svc_missing.analyze_pe_bytes(pe_bytes)

    app_missing, _ = _make_app(tmp_path / "app1", model_path=missing_path)
    with TestClient(app_missing) as client:
        _auth(client, "fail_tester1")
        health = client.get("/api/health").json()
        assert health["status"] == "degraded"
        assert health["ml_model_ready"] is False

        res = client.post(
            "/api/scan/upload",
            files={"file": ("app.exe", pe_bytes, "application/octet-stream")},
        )
        assert res.status_code == 503
        assert "failed to load" in res.json()["detail"].lower()

    # 2. Corrupted model artifact
    corrupt_path = tmp_path / "corrupt_model.joblib"
    corrupt_path.write_bytes(b"NOT_A_VALID_JOBLIB_PAYLOAD")
    app_corrupt, _ = _make_app(tmp_path / "app2", model_path=corrupt_path)
    with TestClient(app_corrupt) as client:
        _auth(client, "fail_tester2")
        res = client.post(
            "/api/scan/upload",
            files={"file": ("app.exe", pe_bytes, "application/octet-stream")},
        )
        assert res.status_code == 503
        assert "failed to load" in res.json()["detail"].lower()
