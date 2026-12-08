"""Tests for Auth, Rate Limiting, Independent Analysis Copies, and Windows Local Agent."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.windows_agent import (
    AgentSafetyError,
    WindowsProtectionAgent,
    compute_local_sha256,
    validate_authorized_folder,
    validate_user_target_file,
)
from backend.app.core.config import Settings
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app
from scripts.create_quarantine_fixture import build_synthetic_fixture_bytes

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_app(tmp_path: Path, rate_limit_per_minute: int = 120):
    safe_dir = tmp_path / "safe_test_files"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        rate_limit_per_minute=rate_limit_per_minute,
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    return create_app(settings=settings, repo=InMemoryRepository()), settings


def test_auth_isolation_rate_limit_and_independent_analysis_copy_lifecycle(tmp_path: Path) -> None:
    app, settings = _make_app(tmp_path, rate_limit_per_minute=30)
    with TestClient(app) as client:
        # 1. Register user A and user B
        r_a = client.post(
            "/api/auth/register",
            json={"username": "user_alpha", "password": "AlphaPassword123"},
        )
        r_b = client.post(
            "/api/auth/register",
            json={"username": "user_beta", "password": "BetaPassword123"},
        )
        assert r_a.status_code == 201 and r_b.status_code == 201
        tok_a = r_a.json()["access_token"]
        tok_b = r_b.json()["access_token"]

        # 2. User A uploads suspicious fixture -> quarantined & verified
        fixture_bytes = build_synthetic_fixture_bytes()
        scan_res = client.post(
            "/api/scan/upload",
            headers={"Authorization": f"Bearer {tok_a}"},
            data={"auto_quarantine": "true"},
            files={"file": ("fixture.txt", fixture_bytes, "text/plain")},
        )
        assert scan_res.status_code == 200
        scan_data = scan_res.json()
        qid = scan_data["quarantine_id"]
        assert qid is not None
        assert "Browser security does not allow" in scan_data["original_file_note"]

        # 3. User B cannot verify, restore, or delete User A's quarantine item (403)
        assert (
            client.post(
                f"/api/quarantine/{qid}/verify",
                headers={"Authorization": f"Bearer {tok_b}"},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/quarantine/{qid}",
                headers={"Authorization": f"Bearer {tok_b}"},
            ).status_code
            == 403
        )

        # 4. Safe preview (read-only, non-executing) & system status (no secret leakage)
        preview = client.get(
            f"/api/quarantine/{qid}/safe-preview",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert preview.status_code == 200
        p_body = preview.json()
        assert p_body["sha256"] == scan_data["sha256"]
        assert "hex_dump_preview" in p_body

        sys_status = client.get(
            "/api/system/status",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert sys_status.status_code == 200
        assert "quarantine_encryption_key" not in sys_status.text
        assert "auth_secret_key" not in sys_status.text

        dash = client.get(
            "/api/dashboard/stats",
            headers={"Authorization": f"Bearer {tok_a}"},
        ).json()
        assert len(dash["daily_trends"]) >= 1
        assert len(dash["recent_security_events"]) >= 1

        # 5. User A creates an independent Ubuntu analysis copy
        ac_res = client.post(
            "/api/analysis-copies",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "source_quarantine_id": qid,
                "environment_label": "ubuntu-analysis",
                "notes": "Static review copy",
            },
        )
        assert ac_res.status_code == 201
        ac_id = ac_res.json()["analysis_copy_id"]
        assert ac_res.json()["sha256"] == scan_data["sha256"]

        # 5. User A permanently deletes Windows quarantine record -> blob & metadata gone,
        #    but independent Ubuntu analysis copy MUST still remain active!
        del_res = client.delete(
            f"/api/quarantine/{qid}",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert del_res.status_code == 200
        assert not (settings.quarantine_dir / f"{qid}.enc").exists()
        assert (
            client.post(
                f"/api/quarantine/{qid}/verify",
                headers={"Authorization": f"Bearer {tok_a}"},
            ).status_code
            == 404
        )

        ac_list = client.get(
            "/api/analysis-copies",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert ac_list.status_code == 200
        assert ac_list.json()["total"] == 1
        assert ac_list.json()["items"][0]["analysis_copy_id"] == ac_id

        # Independent delete of analysis copy
        assert (
            client.delete(
                f"/api/analysis-copies/{ac_id}",
                headers={"Authorization": f"Bearer {tok_a}"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/analysis-copies",
                headers={"Authorization": f"Bearer {tok_a}"},
            ).json()["total"]
            == 0
        )


def test_rate_limiter_enforces_429(tmp_path: Path) -> None:
    app, _ = _make_app(tmp_path, rate_limit_per_minute=3)
    with TestClient(app) as client:
        for _ in range(3):
            client.post("/api/auth/login", json={"username": "nobody", "password": "Password123"})
        blocked = client.post(
            "/api/auth/login", json={"username": "nobody", "password": "Password123"}
        )
        assert blocked.status_code == 429


def test_windows_agent_safety_confirmation_verified_delete_and_restore(tmp_path: Path) -> None:
    app, settings = _make_app(tmp_path)
    downloads_dir = tmp_path / "UserDownloads"
    downloads_dir.mkdir()
    restore_dest = tmp_path / "UserRestored"
    restore_dest.mkdir()
    audit_log = tmp_path / "agent_logs" / "agent_audit.jsonl"

    # Safety: drive roots and Windows system folders must always be rejected
    with pytest.raises(AgentSafetyError):
        validate_authorized_folder(Path(os.path.splitdrive(str(tmp_path))[0] + os.sep))
    if os.name == "nt":
        with pytest.raises(AgentSafetyError):
            validate_authorized_folder(Path(r"C:\Windows"))
        with pytest.raises(AgentSafetyError):
            validate_user_target_file(Path(r"C:\Windows\System32\cmd.exe"))

    with TestClient(app) as client:
        reg = client.post(
            "/api/auth/register",
            json={"username": "win_agent_user", "password": "AgentPassword123"},
        )
        token = reg.json()["access_token"]

        # TestClient adapts httpx.Client interface; expose base_url + auth cleanly
        class _TestClientAdapter:
            def __init__(self, tc: TestClient) -> None:
                self._tc = tc

            def post(self, url: str, **kwargs):
                path = url.replace("https://threat-protection.test", "")
                return self._tc.post(path, **kwargs)

            def get(self, url: str, **kwargs):
                path = url.replace("https://threat-protection.test", "")
                return self._tc.get(path, **kwargs)

        agent = WindowsProtectionAgent(
            api_base_url="https://threat-protection.test/api",
            token=token,
            audit_log_path=audit_log,
            http_client=_TestClientAdapter(client),  # type: ignore[arg-type]
        )

        # Case 1: User declines deletion -> original stays intact!
        declined_file = downloads_dir / "declined_fixture.txt"
        fixture_bytes = build_synthetic_fixture_bytes()
        expected_sha = compute_local_sha256(declined_file) if declined_file.exists() else None
        declined_file.write_bytes(fixture_bytes)
        expected_sha = compute_local_sha256(declined_file)

        res_decline = agent.scan_and_protect_file(
            declined_file,
            authorized_root=downloads_dir,
            confirm_callback=lambda scan, path: False,
        )
        assert res_decline["original_file_deleted"] is False
        assert declined_file.is_file()

        # Case 2: User confirms -> backend verifies AES-256-GCM + SHA-256 -> original deleted!
        confirmed_file = downloads_dir / "confirmed_fixture.txt"
        confirmed_file.write_bytes(fixture_bytes)

        res_confirm = agent.scan_and_protect_file(
            confirmed_file,
            authorized_root=downloads_dir,
            confirm_callback=lambda scan, path: True,
        )
        assert res_confirm["verified_in_quarantine"] is True
        assert res_confirm["original_file_deleted"] is True
        assert not confirmed_file.exists()

        # Verify scan_history recorded deletion=True
        hist_item = client.get(
            f"/api/history/{res_confirm['scan_id']}",
            headers={"Authorization": f"Bearer {token}"},
        ).json()
        assert hist_item["original_file_deleted"] is True
        assert hist_item["sha256"] == expected_sha

        # Case 3: Restore via agent -> downloads verified file into authorized restore_dest
        restored_out = agent.restore_quarantined_file(
            quarantine_id=res_confirm["quarantine_id"],
            destination_dir=restore_dest,
            confirm_callback=lambda qid, dest: True,
        )
        assert restored_out["restored"] is True
        restored_path = Path(restored_out["path"])
        assert restored_path.is_file()
        assert compute_local_sha256(restored_path) == expected_sha
        assert restored_path.read_bytes() == fixture_bytes

        # Audit log recorded all operations
        lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
        assert len(lines) == 3
        assert lines[1]["original_file_deleted"] is True
        assert lines[2]["action"] == "RESTORE"
