"""End-to-end FastAPI integration tests using TestClient and harmless test files."""

from __future__ import annotations

import io
import os
import socket
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from pypdf import PdfWriter

from backend.app.core.config import Settings
from backend.app.db.repository import DatabaseUnavailableError, InMemoryRepository
from backend.app.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_client(tmp_path: Path, max_upload_bytes: int = 1024 * 1024, repo: Any = None):
    safe_dir = tmp_path / "safe_test_files"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        max_upload_bytes=max_upload_bytes,
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    app = create_app(settings=settings, repo=repo if repo is not None else InMemoryRepository())
    return app, settings


def _login_headers(client: TestClient, username: str = "api_tester") -> dict:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    return {"Authorization": f"Bearer {token}"}


def test_health_and_empty_dashboard(tmp_path: Path) -> None:
    app, _ = _make_client(tmp_path)
    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert body["ml_model_loaded"] is False
        assert body["ml_model_ready"] is True
        assert body["database_connected"] is True

        # Unauthenticated dashboard access must return 401
        assert client.get("/api/dashboard/stats").status_code == 401

        _login_headers(client)
        dash = client.get("/api/dashboard/stats")
        assert dash.status_code == 200
        assert dash.json()["total_scans"] == 0


def test_full_upload_quarantine_history_dashboard_restore_delete_flow(tmp_path: Path) -> None:
    app, settings = _make_client(tmp_path)
    with TestClient(app) as client:
        _login_headers(client)
        # 1. Benign upload
        benign_res = client.post(
            "/api/scan/upload",
            files={"file": ("readme.txt", b"Safe college notes.\n" * 12, "text/plain")},
        )
        assert benign_res.status_code == 200
        benign_data = benign_res.json()
        assert benign_data["verdict"] == "Clean"
        assert benign_data["risk_level"] == "Clean (no threats detected)"
        assert benign_data["action_taken"] == "CLEARED"
        assert benign_data["quarantine_id"] is None

        # 2. Harmless suspicious dummy upload (with traversal filename sanitized safely)
        suspicious_payload = b"MZ" + os.urandom(4096) + b"eval( base64 powershell chmod +x"
        sus_res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": ("../../disguised.txt", suspicious_payload, "application/octet-stream")},
        )
        assert sus_res.status_code == 200
        sus_data = sus_res.json()
        assert sus_data["original_filename"] == "disguised.txt"
        assert sus_data["action_taken"] == "QUARANTINED"
        qid = sus_data["quarantine_id"]
        assert qid is not None
        assert (settings.quarantine_dir / f"{qid}.enc").is_file()

        # 3. History endpoints
        hist = client.get("/api/history?risk_level=Clean%20(no%20threats%20detected)")
        assert hist.status_code == 200
        assert hist.json()["total"] == 1

        detail = client.get(f"/api/history/{sus_data['scan_id']}")
        assert detail.status_code == 200
        assert detail.json()["sha256"] == sus_data["sha256"]

        assert client.get("/api/history/missing-id").status_code == 404

        # 4. Dashboard stats
        dash = client.get("/api/dashboard/stats")
        assert dash.status_code == 200
        dash_data = dash.json()
        assert dash_data["total_scans"] == 2
        assert dash_data["benign_count"] == 1
        assert dash_data["active_quarantined_count"] == 1

        # 5. Quarantine list & restore
        q_list = client.get("/api/quarantine?status=QUARANTINED")
        assert q_list.status_code == 200
        assert q_list.json()["total"] == 1

        # Direct HTTP access to encrypted quarantine files must not exist.
        assert client.get(f"/storage/quarantine/{qid}.enc").status_code == 404

        restore = client.post(f"/api/quarantine/{qid}/restore")
        assert restore.status_code == 200
        assert restore.json()["record"]["status"] == "RESTORED"
        rel_restored = restore.json()["record"]["restored_path"]
        assert rel_restored.startswith("restored/")
        assert ":" not in rel_restored
        restored_file = settings.storage_root / rel_restored
        assert restored_file.read_bytes() == suspicious_payload

        # Double-restore rejected with 409 Conflict
        assert client.post(f"/api/quarantine/{qid}/restore").status_code == 409

        # 6. Permanent delete removes record, blob, and clears scan history quarantine_id
        delete = client.delete(f"/api/quarantine/{qid}")
        assert delete.status_code == 200
        assert delete.json()["deleted_quarantine_id"] == qid
        assert delete.json()["record"] is None
        assert client.get("/api/quarantine").json()["total"] == 0
        assert client.post(f"/api/quarantine/{qid}/verify").status_code == 404


def test_local_safe_scan_and_input_validation_errors(tmp_path: Path) -> None:
    app, settings = _make_client(tmp_path, max_upload_bytes=2048)
    safe_file = settings.allowed_scan_dir / "ubuntu_local_test.txt"
    safe_file.write_text("Safe Ubuntu local directory scan.\n" * 6, encoding="utf-8")

    with TestClient(app) as client:
        _login_headers(client)
        # List safe files
        listing = client.get("/api/scan/safe-files")
        assert listing.status_code == 200
        assert "ubuntu_local_test.txt" in listing.json()

        # Scan local file safely
        local_res = client.post("/api/scan/local", json={"relative_path": "ubuntu_local_test.txt"})
        assert local_res.status_code == 200
        assert local_res.json()["scan_source"] == "local_safe_dir"

        # Path traversal blocked with 400
        assert client.post("/api/scan/local", json={"relative_path": "../secret.txt"}).status_code == 400

        # Missing file -> 404
        assert client.post("/api/scan/local", json={"relative_path": "nope.txt"}).status_code == 404

        # Empty upload -> 400
        assert (
            client.post("/api/scan/upload", files={"file": ("empty.txt", b"", "text/plain")}).status_code
            == 400
        )

        # Oversized upload -> 413
        assert (
            client.post(
                "/api/scan/upload", files={"file": ("big.txt", b"X" * 4096, "text/plain")}
            ).status_code
            == 413
        )


def test_database_unavailable_returns_503(tmp_path: Path) -> None:
    class BrokenRepo(InMemoryRepository):
        def ping(self) -> bool:
            return False

        def get_dashboard_stats(self, recent_limit: int = 10, owner_id: str | None = None):
            raise DatabaseUnavailableError("MongoDB offline")

    app, _ = _make_client(tmp_path, repo=BrokenRepo())
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "degraded"
        assert health.json()["database_connected"] is False

        _login_headers(client)
        dash = client.get("/api/dashboard/stats")
        assert dash.status_code == 503


def test_url_scan_ssrf_blocking_and_safe_download(tmp_path: Path, monkeypatch: Any) -> None:
    app, _ = _make_client(tmp_path, max_upload_bytes=8192)
    with TestClient(app) as client:
        _login_headers(client)
        # Non-HTTP scheme and localhost/private IPs must be blocked with 400.
        assert client.post("/api/scan/url", json={"url": "file:///etc/passwd"}).status_code == 400
        assert (
            client.post("/api/scan/url", json={"url": "http://localhost:8000/test.txt"}).status_code
            == 400
        )
        assert (
            client.post("/api/scan/url", json={"url": "http://127.0.0.1/payload.txt"}).status_code
            == 400
        )
        assert (
            client.post(
                "/api/scan/url", json={"url": "http://169.254.169.254/latest/meta-data"}
            ).status_code
            == 400
        )

        # Mock DNS to a public IP and mock HTTP download response (no network needed).
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
            ],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("huge.zip"):
                return httpx.Response(200, content=b"Z" * 16384)
            pdf_buf = io.BytesIO()
            writer = PdfWriter()
            writer.add_blank_page(width=200, height=200)
            writer.write(pdf_buf)
            return httpx.Response(
                200,
                content=pdf_buf.getvalue(),
                headers={
                    "Content-Type": "application/pdf",
                    "Content-Disposition": 'attachment; filename="remote_doc.pdf"',
                },
            )

        transport = httpx.MockTransport(handler)
        app.state.container.scan_service._http_client_factory = lambda: httpx.Client(
            transport=transport, follow_redirects=False
        )

        ok_res = client.post(
            "/api/scan/url",
            json={"url": "https://example.com/files/remote_doc.pdf"},
        )
        assert ok_res.status_code == 200
        body = ok_res.json()
        assert body["scan_source"] == "url"
        assert body["original_filename"] == "remote_doc.pdf"
        assert body["detected_file_type"] == "PDF"
        assert body["verdict"] == "Clean"

        big_res = client.post(
            "/api/scan/url",
            json={"url": "https://example.com/files/huge.zip"},
        )
        assert big_res.status_code == 413
