"""Phase 7 validation suite: benign false-positive checks, EICAR, PDF/DOCX/ZIP/Image/PE/URL."""

from __future__ import annotations

import io
import os
import socket
import zipfile
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from pypdf import PdfWriter

from backend.app.core.config import Settings
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app
from ml.scripts.pe_feature_extractor import PE_FEATURE_COLUMNS, extract_pe_features_from_bytes

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_pdf_bytes() -> bytes:
    buf = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.write(buf)
    return buf.getvalue()


def _make_clean_docx_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>',
        )
        zf.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships></Relationships>')
        zf.writestr("word/document.xml", "<w:document><w:body><w:p>Clean report</w:p></w:body></w:document>")
    return buf.getvalue()


def _make_clean_png_bytes() -> bytes:
    # Minimal structurally valid PNG header + IHDR + compressed-like payload + IEND
    return (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + os.urandom(17)
        + b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def _make_clean_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("notes.txt", "Clean archive text document.\n" * 20)
        zf.writestr("data.json", '{"status": "ok"}')
    return buf.getvalue()


def _make_client(tmp_path: Path):
    safe_dir = tmp_path / "safe_test_files"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        max_upload_bytes=2 * 1024 * 1024,
        ml_model_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib",
        ml_metadata_path=PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json",
    )
    app = create_app(settings=settings, repo=InMemoryRepository())
    return app, settings


def _auth(client: TestClient) -> None:
    reg = client.post(
        "/api/auth/register",
        json={"username": "layered_tester", "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"


def test_benign_files_achieve_zero_false_positives(tmp_path: Path) -> None:
    """Ensure valid TXT, PDF, DOCX, ZIP, PNG, and JPEG files are NOT misclassified by PE ML."""
    app, _ = _make_client(tmp_path)
    benign_cases = [
        ("document.txt", b"Quarterly engineering notes mentioning curl and powershell docs.\n" * 5, "TEXT"),
        ("report.pdf", _make_valid_pdf_bytes(), "PDF"),
        ("thesis.docx", _make_clean_docx_bytes(), "DOCX"),
        ("bundle.zip", _make_clean_zip_bytes(), "ZIP"),
        ("diagram.png", _make_clean_png_bytes(), "PNG"),
        ("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + os.urandom(512) + b"\xff\xd9", "JPEG"),
    ]

    with TestClient(app) as client:
        _auth(client)
        for filename, content, expected_type in benign_cases:
            res = client.post(
                "/api/scan/upload",
                files={"file": (filename, content, "application/octet-stream")},
            )
            assert res.status_code == 200, filename
            body = res.json()
            assert body["detected_file_type"] == expected_type, filename
            assert body["risk_level"] == "Clean (no threats detected)", f"False positive on {filename}: {body}"
            assert body["action_taken"] == "CLEARED", filename
            assert body["ml_result"]["applicable"] is False


def test_eicar_signature_detection_separate_from_ml(tmp_path: Path) -> None:
    """Validate harmless EICAR test string triggers YARA Critical signature match."""
    app, _ = _make_client(tmp_path)
    # Constructed harmlessly in parts to validate EICAR signature engine
    eicar_bytes = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    with TestClient(app) as client:
        _auth(client)
        res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": ("eicar.txt", eicar_bytes, "text/plain")},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["risk_level"] == "Critical"
        assert body["action_taken"] == "QUARANTINED"
        assert body["signature_result"]["matched"] is True
        assert any(m["rule"] == "EICAR_Standard_Test_File" for m in body["signature_result"]["yara_matches"])
        assert body["ml_result"]["applicable"] is False


def test_pdf_valid_suspicious_and_invalid_structures(tmp_path: Path) -> None:
    app, _ = _make_client(tmp_path)
    suspicious_pdf = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /JavaScript /JS (app.alert('test')) >>\nendobj\n%%EOF"
    )
    corrupt_pdf = b"NOT_A_PDF_HEADER random text bytes"

    with TestClient(app) as client:
        _auth(client)
        sus_res = client.post(
            "/api/scan/upload",
            files={"file": ("js_action.pdf", suspicious_pdf, "application/pdf")},
        ).json()
        assert sus_res["risk_level"] == "High Risk"
        assert sus_res["structural_result"]["javascript_detected"] is True
        assert sus_res["signature_result"]["matched"] is True

        bad_res = client.post(
            "/api/scan/upload",
            files={"file": ("corrupt.pdf", corrupt_pdf, "application/pdf")},
        ).json()
        assert bad_res["risk_level"] in {"Suspicious", "High Risk"}
        assert bad_res["extension_mismatch"] is True


def test_docx_with_macro_and_external_relationship(tmp_path: Path) -> None:
    app, _ = _make_client(tmp_path)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/vbaProject.bin", b"_VBA_PROJECT AutoOpen WScript.Shell")
        zf.writestr(
            "word/_rels/settings.xml.rels",
            '<?xml version="1.0"?><Relationships><Relationship Id="r1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            'Target="https://example.com/template.dotm" TargetMode="External"/></Relationships>',
        )

    with TestClient(app) as client:
        _auth(client)
        res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": ("macro_doc.docx", buf.getvalue(), "application/octet-stream")},
        ).json()
        assert res["detected_file_type"] == "DOCX"
        assert res["structural_result"]["macros_detected"] is True
        assert res["risk_level"] in {"Suspicious", "High Risk"}
        assert res["action_taken"] == "QUARANTINED"


def test_zip_nested_archive_traversal_and_inner_executables(tmp_path: Path) -> None:
    app, _ = _make_client(tmp_path)

    # 1. Nested archive + inner script
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as inner_zf:
        inner_zf.writestr("runner.ps1", "Write-Output 'test'")

    nested_buf = io.BytesIO()
    with zipfile.ZipFile(nested_buf, "w") as zf:
        zf.writestr("inner.zip", inner_buf.getvalue())

    # 2. ZipSlip path traversal entry
    traversal_buf = io.BytesIO()
    with zipfile.ZipFile(traversal_buf, "w") as zf:
        zf.writestr("../../outside.txt", "traversal check")

    with TestClient(app) as client:
        _auth(client)
        nested_res = client.post(
            "/api/scan/upload",
            files={"file": ("nested.zip", nested_buf.getvalue(), "application/zip")},
        ).json()
        assert nested_res["risk_level"] in {"Suspicious", "High Risk"}
        assert "inner.zip" in nested_res["structural_result"]["nested_archives"]
        assert "runner.ps1" in nested_res["structural_result"]["suspicious_inner_files"]

        trav_res = client.post(
            "/api/scan/upload",
            files={"file": ("zipslip.zip", traversal_buf.getvalue(), "application/zip")},
        ).json()
        assert trav_res["risk_level"] == "High Risk"
        assert "../../outside.txt" in trav_res["structural_result"]["path_traversal_entries"]


def test_mismatched_signatures_and_polyglot_image(tmp_path: Path) -> None:
    app, _ = _make_client(tmp_path)
    png_as_pdf = _make_clean_png_bytes()
    polyglot_png = _make_clean_png_bytes() + b"<script>alert(1)</script>"

    with TestClient(app) as client:
        _auth(client)
        mismatch = client.post(
            "/api/scan/upload",
            files={"file": ("fake.pdf", png_as_pdf, "application/pdf")},
        ).json()
        assert mismatch["detected_file_type"] == "PNG"
        assert mismatch["extension_mismatch"] is True
        assert mismatch["risk_level"] != "Clean (no threats detected)"

        poly = client.post(
            "/api/scan/upload",
            files={"file": ("polyglot.png", polyglot_png, "image/png")},
        ).json()
        assert poly["risk_level"] == "High Risk"


def test_url_scanner_rejects_drive_folders_and_html_pages(tmp_path: Path, monkeypatch: Any) -> None:
    app, _ = _make_client(tmp_path)
    with TestClient(app) as client:
        _auth(client)
        # Google Drive folder & /view preview links rejected immediately
        assert (
            client.post(
                "/api/scan/url",
                json={"url": "https://drive.google.com/drive/folders/1AbCdEfGhIjK"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/scan/url",
                json={"url": "https://drive.google.com/file/d/1AbCdEfGhIjK/view"},
            ).status_code
            == 400
        )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
            ],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("login"):
                return httpx.Response(
                    200,
                    content=b"<!doctype html><html><head><title>Sign in</title></head><body><form><input type='password'/></form></body></html>",
                    headers={"Content-Type": "text/html; charset=utf-8"},
                )
            if request.url.path.endswith("disguised.pdf"):
                # Server lies about Content-Type, but actual body is HTML
                return httpx.Response(
                    200,
                    content=b"<html><body>Please log in to download this document.</body></html>",
                    headers={"Content-Type": "application/pdf"},
                )
            return httpx.Response(
                200,
                content=_make_valid_pdf_bytes(),
                headers={"Content-Type": "application/pdf"},
            )

        app.state.container.scan_service._http_client_factory = lambda: httpx.Client(
            transport=httpx.MockTransport(handler), follow_redirects=False
        )

        assert (
            client.post("/api/scan/url", json={"url": "https://example.com/login"}).status_code
            == 400
        )
        assert (
            client.post(
                "/api/scan/url", json={"url": "https://example.com/disguised.pdf"}
            ).status_code
            == 400
        )

        ok = client.post("/api/scan/url", json={"url": "https://example.com/clean.pdf"})
        assert ok.status_code == 200
        assert ok.json()["risk_level"] == "Clean (no threats detected)"


def test_pe_feature_extractor_and_dashboard_metrics(tmp_path: Path) -> None:
    # Minimal non-executable malformed PE header check + EMBER feature vector completeness
    feats, report = extract_pe_features_from_bytes(b"MZ" + b"\x00" * 120)
    assert set(feats.keys()) == set(PE_FEATURE_COLUMNS)
    assert report["valid_pe"] is False

    app, _ = _make_client(tmp_path)
    with TestClient(app) as client:
        _auth(client)
        dash = client.get("/api/dashboard/stats").json()
        assert dash["model_evaluation"]["dataset"]["holdout_test_samples"] == 20000
        assert dash["model_evaluation"]["holdout_test_metrics"]["roc_auc"] > 0.9
        assert dash["signature_engines"]["yara"]["available"] is True
