"""Tests for FastAPI CORS middleware preflight OPTIONS and API request headers."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app

VERCEL_ORIGIN = "https://sentinel-rf.vercel.app"


def _make_cors_client(tmp_path: Path, cors_origins: str | None = None) -> TestClient:
    safe_dir = tmp_path / "safe_dir"
    safe_dir.mkdir(parents=True, exist_ok=True)
    kwargs = {
        "storage_root": tmp_path / "storage",
        "allowed_scan_dir": safe_dir,
    }
    if cors_origins is not None:
        kwargs["cors_origins"] = cors_origins
    app = create_app(settings=Settings(**kwargs), repo=InMemoryRepository())
    return TestClient(app)


def test_cors_preflight_and_actual_requests_for_vercel_origin(tmp_path: Path) -> None:
    """Verify OPTIONS preflight and GET/POST API responses allow https://sentinel-rf.vercel.app."""
    with _make_cors_client(tmp_path) as client:
        # 1. Preflight OPTIONS for /api/auth/login
        preflight = client.options(
            "/api/auth/login",
            headers={
                "Origin": VERCEL_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, Authorization",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == VERCEL_ORIGIN
        assert preflight.headers.get("access-control-allow-credentials") == "true"
        allowed_methods = {
            m.strip().upper()
            for m in preflight.headers.get("access-control-allow-methods", "").split(",")
            if m.strip()
        }
        assert {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}.issubset(allowed_methods)
        allowed_headers = {
            h.strip().lower()
            for h in preflight.headers.get("access-control-allow-headers", "").split(",")
            if h.strip()
        }
        assert {"content-type", "authorization"}.issubset(allowed_headers)

        # 2. Actual GET /api/health
        health = client.get("/api/health", headers={"Origin": VERCEL_ORIGIN})
        assert health.status_code == 200
        assert health.headers.get("access-control-allow-origin") == VERCEL_ORIGIN
        assert health.headers.get("access-control-allow-credentials") == "true"

        # 3. Actual POST /api/auth/register & /api/auth/login
        reg = client.post(
            "/api/auth/register",
            headers={"Origin": VERCEL_ORIGIN},
            json={"username": "cors_tester", "password": "StrongPassword123"},
        )
        assert reg.status_code == 201
        assert reg.headers.get("access-control-allow-origin") == VERCEL_ORIGIN
        assert reg.headers.get("access-control-allow-credentials") == "true"

        login = client.post(
            "/api/auth/login",
            headers={"Origin": VERCEL_ORIGIN},
            json={"username": "cors_tester", "password": "StrongPassword123"},
        )
        assert login.status_code == 200
        assert login.headers.get("access-control-allow-origin") == VERCEL_ORIGIN
        assert login.headers.get("access-control-allow-credentials") == "true"


def test_cors_blocks_untrusted_origin_and_strips_wildcards(tmp_path: Path) -> None:
    """Verify untrusted origins are rejected and wildcard '*' is never used with credentials."""
    settings = Settings(cors_origins='*, "https://sentinel-rf.vercel.app/", http://localhost:5173')
    assert "*" not in settings.cors_origins_list
    assert VERCEL_ORIGIN in settings.cors_origins_list
    assert "http://localhost:5173" in settings.cors_origins_list

    with _make_cors_client(tmp_path, cors_origins="*, https://sentinel-rf.vercel.app/") as client:
        evil_preflight = client.options(
            "/api/auth/login",
            headers={
                "Origin": "https://untrusted-site.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert evil_preflight.status_code == 400
        assert "access-control-allow-origin" not in evil_preflight.headers

        evil_health = client.get("/api/health", headers={"Origin": "https://untrusted-site.example"})
        assert evil_health.status_code == 200
        assert "access-control-allow-origin" not in evil_health.headers
