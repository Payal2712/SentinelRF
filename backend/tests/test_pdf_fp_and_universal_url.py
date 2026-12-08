"""Verification tests for PDF false-positive reduction, 4-tier statuses, confirm-quarantine, and universal PDF URL scanning."""

from __future__ import annotations

import io
import socket
from pathlib import Path
from typing import List, Tuple

import httpx
from fastapi.testclient import TestClient
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

from backend.app.core.config import Settings
from backend.app.db.repository import InMemoryRepository
from backend.app.main import create_app
from backend.app.services.analyzers.pdf_analyzer import analyze_pdf
from backend.app.services.ml_service import MLInferenceService
from backend.app.services.risk_engine import LayeredDetectionPipeline


def _build_app_client(tmp_path: Path, max_upload_bytes: int = 16384):
    safe_dir = tmp_path / "safe_dir"
    safe_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        app_env="development",
        jwt_secret="test-jwt-secret-key-at-least-32-chars!!",
        storage_root=tmp_path / "storage",
        allowed_scan_dir=safe_dir,
        quarantine_dir=tmp_path / "quarantine",
        restored_dir=tmp_path / "restored",
        uploads_temp_dir=tmp_path / "uploads_tmp",
        rate_limit_per_minute=240,
        max_upload_bytes=max_upload_bytes,
    )
    app = create_app(settings=settings, repo=InMemoryRepository())
    return app, settings


def _auth(client: TestClient, username: str = "pdf_tester") -> None:
    res = client.post(
        "/api/auth/register",
        json={"username": username, "password": "StrongPassword123"},
    )
    assert res.status_code == 201
    client.headers["Authorization"] = f"Bearer {res.json()['access_token']}"


def _make_clean_pdf(
    with_urls: bool = False,
    with_metadata: bool = False,
    with_benign_open_dest: bool = False,
    with_text_keywords: bool = False,
    pages: int = 1,
) -> bytes:
    writer = PdfWriter()
    for idx in range(pages):
        writer.add_blank_page(width=300, height=400)

    if with_metadata:
        writer.add_metadata(
            {
                "/Title": "Annual Research & Compliance Report",
                "/Author": "Threat Protection Engineering Team",
                "/Subject": "Reference: https://example.org/docs/annual-report",
                "/Producer": "Educational Document Pipeline (Clean)",
            }
        )

    if with_urls:
        link_annot = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/Link"),
                NameObject("/Rect"): ArrayObject(),
                NameObject("/A"): DictionaryObject(
                    {
                        NameObject("/S"): NameObject("/URI"),
                        NameObject("/URI"): TextStringObject("https://example.org/research-paper"),
                    }
                ),
            }
        )
        writer.pages[0][NameObject("/Annots")] = ArrayObject([link_annot])

    if with_benign_open_dest:
        # Standard page-fit OpenAction array (not JS or /Launch)
        writer._root_object[NameObject("/OpenAction")] = ArrayObject(
            [writer.pages[0].indirect_reference, NameObject("/Fit")]
        )

    if with_text_keywords:
        # Ordinary visible text content mentioning security keywords in a compressed/encoded stream
        stream_dict = DictionaryObject()
        from pypdf.generic import DecodedStreamObject

        stream = DecodedStreamObject()
        stream.set_data(
            b"BT /F1 12 Tf 72 720 Td (Lesson: JavaScript /JS eval powershell OpenAction strings in plain text) Tj ET"
        )
        writer.pages[0][NameObject("/Contents")] = writer._add_object(stream)

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_pdf_corpus_precision_recall_and_fpr() -> None:
    """Measure false-positive rate, precision, and recall across a benign + risky PDF corpus."""
    benign_aa_writer = PdfWriter()
    benign_aa_writer.add_blank_page(width=200, height=200)
    benign_aa_writer._root_object[NameObject("/AA")] = DictionaryObject(
        {
            NameObject("/WC"): DictionaryObject(
                {
                    NameObject("/S"): NameObject("/Named"),
                    NameObject("/N"): NameObject("/NextPage"),
                }
            )
        }
    )
    benign_aa_buf = io.BytesIO()
    benign_aa_writer.write(benign_aa_buf)

    benign_samples: List[Tuple[str, bytes]] = [
        ("clean_single.pdf", _make_clean_pdf()),
        ("clean_multipage.pdf", _make_clean_pdf(pages=3)),
        ("with_hyperlinks.pdf", _make_clean_pdf(with_urls=True)),
        ("with_metadata_urls.pdf", _make_clean_pdf(with_metadata=True)),
        ("with_page_fit_openaction.pdf", _make_clean_pdf(with_benign_open_dest=True)),
        ("with_js_keywords_in_text.pdf", _make_clean_pdf(with_text_keywords=True)),
        (
            "full_academic_paper.pdf",
            _make_clean_pdf(with_urls=True, with_metadata=True, with_text_keywords=True, pages=4),
        ),
        ("benign_form_aa.pdf", benign_aa_buf.getvalue()),
    ]

    malicious_or_suspicious_samples: List[Tuple[str, bytes, str]] = [
        (
            "js_openaction.pdf",
            (
                b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
                b"2 0 obj\n<< /S /JavaScript /JS (app.alert('test')) >>\nendobj\n%%EOF"
            ),
            "Confirmed Threat",
        ),
        (
            "launch_action.pdf",
            (
                b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\nendobj\n"
                b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
                b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n"
                b"4 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj\n"
                b"trailer\n<< /Root 1 0 R >>\n%%EOF"
            ),
            "Confirmed Threat",
        ),
        (
            "names_js.pdf",
            (
                b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Names << /JavaScript 4 0 R >> >>\nendobj\n"
                b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
                b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n"
                b"4 0 obj\n<< /Names [(init) 5 0 R] >>\nendobj\n"
                b"5 0 obj\n<< /S /JavaScript /JS (var x = 1;) >>\nendobj\n"
                b"trailer\n<< /Root 1 0 R >>\n%%EOF"
            ),
            "Suspicious",
        ),
        (
            "embedded_files.pdf",
            (
                b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 4 0 R >> >>\nendobj\n"
                b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
                b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n"
                b"4 0 obj\n<< /Names [(payload.bin) 5 0 R] >>\nendobj\n"
                b"5 0 obj\n<< /Type /Filespec /F (payload.bin) >>\nendobj\n"
                b"trailer\n<< /Root 1 0 R >>\n%%EOF"
            ),
            "Suspicious",
        ),
    ]

    from backend.app.services.signature_engine import SignatureEngine

    pipeline = LayeredDetectionPipeline(ml_service=MLInferenceService(), signature_engine=SignatureEngine())

    fp = 0
    tn = 0
    for name, content in benign_samples:
        res = pipeline.analyze_bytes(content, display_filename=name)
        if res["threat_status"] == "Clean":
            tn += 1
        else:
            fp += 1

    tp = 0
    fn = 0
    for name, content, expected_status in malicious_or_suspicious_samples:
        res = pipeline.analyze_bytes(content, display_filename=name)
        assert res["threat_status"] == expected_status, f"{name} gave {res['threat_status']}"
        if res["threat_status"] in {"Suspicious", "Confirmed Threat"}:
            tp += 1
        else:
            fn += 1

    fpr = fp / len(benign_samples)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0

    assert fpr == 0.0
    assert precision == 1.0
    assert recall == 1.0
    assert tn == len(benign_samples)
    assert tp == len(malicious_or_suspicious_samples)


def test_unable_to_analyze_and_clamav_freshness() -> None:
    """Encrypted/corrupt PDFs return Unable to Analyze; stale ClamAV signatures are ignored."""
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("secret123")
    enc_buf = io.BytesIO()
    writer.write(enc_buf)

    encrypted_info = analyze_pdf(enc_buf.getvalue())
    assert encrypted_info["structural_status"] == "unable_to_analyze"
    assert encrypted_info["is_encrypted"] is True

    corrupted_info = analyze_pdf(b"%PDF-1.7\ncorrupted_truncated_bytes_without_catalog")
    assert corrupted_info["structural_status"] == "unable_to_analyze"

    class _MockSigEngine:
        def __init__(self, clamav_dict):
            self._clamav = clamav_dict

        def scan_bytes_and_file(self, data: bytes, file_path=None):
            return {
                "matched": bool(self._clamav.get("infected")),
                "yara_matches": [],
                "clamav": self._clamav,
                "engine_status": {"yara": {"available": True}, "clamav": self._clamav},
            }

    # Outdated ClamAV should NOT elevate a benign PDF to Confirmed Threat
    stale_pipeline = LayeredDetectionPipeline(
        ml_service=MLInferenceService(),
        signature_engine=_MockSigEngine(
            {"available": True, "infected": True, "outdated": True, "signature_name": "Stale.Test"}
        ),
    )
    stale_res = stale_pipeline.analyze_bytes(_make_clean_pdf(), display_filename="clean.pdf")
    assert stale_res["threat_status"] == "Clean"

    # Fresh available ClamAV match produces Confirmed Threat
    fresh_pipeline = LayeredDetectionPipeline(
        ml_service=MLInferenceService(),
        signature_engine=_MockSigEngine(
            {"available": True, "infected": True, "outdated": False, "signature_name": "Fresh.Test"}
        ),
    )
    fresh_res = fresh_pipeline.analyze_bytes(_make_clean_pdf(), display_filename="clean.pdf")
    assert fresh_res["threat_status"] == "Confirmed Threat"
    assert fresh_res["risk_level"] == "Critical"


def test_explicit_quarantine_confirmation_flow(tmp_path: Path) -> None:
    """Clean/Unable-to-Analyze never quarantine; Suspicious/Confirmed Threat require confirmation."""
    app, settings = _build_app_client(tmp_path, max_upload_bytes=65536)

    clean_pdf = _make_clean_pdf(with_urls=True, with_metadata=True, with_text_keywords=True)
    js_pdf = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /JavaScript /JS (app.alert('demo')) >>\nendobj\n%%EOF"
    )
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("pw")
    enc_buf = io.BytesIO()
    writer.write(enc_buf)

    with TestClient(app) as client:
        _auth(client, "confirm_tester")

        # Clean PDF never quarantines even if auto_quarantine=true
        clean_res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": ("clean_with_links.pdf", clean_pdf, "application/pdf")},
        ).json()
        assert clean_res["threat_status"] == "Clean"
        assert clean_res["action_taken"] == "CLEARED"
        assert clean_res["quarantine_id"] is None

        # Encrypted PDF returns Unable to Analyze and never quarantines
        enc_res = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true"},
            files={"file": ("locked.pdf", enc_buf.getvalue(), "application/pdf")},
        ).json()
        assert enc_res["threat_status"] == "Unable to Analyze"
        assert enc_res["action_taken"] == "UNABLE_TO_ANALYZE"
        assert enc_res["quarantine_id"] is None

        # Threat PDF defaults to PENDING_CONFIRMATION before user confirms
        pending = client.post(
            "/api/scan/upload",
            files={"file": ("js_action.pdf", js_pdf, "application/pdf")},
        ).json()
        assert pending["threat_status"] == "Confirmed Threat"
        assert pending["action_taken"] == "PENDING_CONFIRMATION"
        assert pending["quarantine_recommended"] is True
        assert pending["quarantine_id"] is None
        assert len(pending["reasons"]) >= 1

        # Confirm quarantine updates record and encrypts into AES-256-GCM vault
        confirmed = client.post(
            "/api/scan/upload",
            data={"auto_quarantine": "true", "confirm_scan_id": pending["scan_id"]},
            files={"file": ("js_action.pdf", js_pdf, "application/pdf")},
        ).json()
        assert confirmed["scan_id"] == pending["scan_id"]
        assert confirmed["action_taken"] == "QUARANTINED"
        assert confirmed["quarantine_id"] is not None
        assert (settings.quarantine_dir / f"{confirmed['quarantine_id']}.enc").is_file()


def test_universal_pdf_url_scanner_cases(tmp_path: Path, monkeypatch) -> None:
    """Validate extensionless PDFs, single-link HTML pages, logins, disguised HTML, non-PDFs, oversized, and SSRF."""
    app, _ = _build_app_client(tmp_path, max_upload_bytes=16384)
    clean_pdf = _make_clean_pdf(with_urls=True, with_metadata=True)

    def fake_dns(host, port, type=0):
        if host in {"internal.evil", "localhost", "127.0.0.1"}:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_dns)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/download" and request.url.query == b"id=123":
            return httpx.Response(
                200,
                content=clean_pdf,
                headers={"Content-Type": "application/pdf"},
            )
        if path == "/reports/annual-report":
            return httpx.Response(
                200,
                content=clean_pdf,
                headers={"Content-Type": "application/octet-stream"},
            )
        if path == "/landing-single":
            html = (
                b"<!doctype html><html><head><title>Research Paper</title></head>"
                b"<body><h1>Whitepaper</h1><a href='/reports/annual-report' type='application/pdf'>Download PDF</a></body></html>"
            )
            return httpx.Response(200, content=html, headers={"Content-Type": "text/html"})
        if path == "/landing-multi":
            html = (
                b"<html><body><a href='/a.pdf'>Part A</a><a href='/b.pdf'>Part B</a></body></html>"
            )
            return httpx.Response(200, content=html, headers={"Content-Type": "text/html"})
        if path == "/login-gate":
            html = (
                b"<html><head><title>Sign in</title></head><body><input type='password'/>"
                b"<a href='/reports/annual-report'>PDF</a></body></html>"
            )
            return httpx.Response(200, content=html, headers={"Content-Type": "text/html"})
        if path == "/fake.pdf":
            return httpx.Response(
                200,
                content=b"<!doctype html><html><body>Error 404</body></html>",
                headers={"Content-Type": "application/pdf"},
            )
        if path == "/notes.txt":
            return httpx.Response(
                200,
                content=b"Plain text file, not a PDF.",
                headers={"Content-Type": "text/plain"},
            )
        if path == "/huge.pdf":
            return httpx.Response(
                200,
                content=b"%PDF-1.7\n" + b"0" * 30000,
                headers={"Content-Type": "application/pdf"},
            )
        if path == "/ssrf-redirect":
            return httpx.Response(
                302,
                headers={"Location": "http://127.0.0.1/secret.pdf"},
            )
        return httpx.Response(404)

    with TestClient(app) as client:
        app.state.container.scan_service._http_client_factory = lambda: httpx.Client(
            transport=httpx.MockTransport(handler), follow_redirects=False
        )
        _auth(client, "url_tester")

        # 1. Extensionless query-string PDF URL
        r1 = client.post("/api/scan/url", json={"url": "https://example.org/download?id=123"})
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["detected_file_type"] == "PDF"
        assert b1["original_filename"] == "download.pdf"
        assert b1["threat_status"] == "Clean"

        # 2. Extensionless path PDF URL
        r2 = client.post("/api/scan/url", json={"url": "https://example.org/reports/annual-report"})
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["original_filename"] == "annual-report.pdf"
        assert b2["threat_status"] == "Clean"

        # 3. Single public PDF link on HTML landing page
        r3 = client.post("/api/scan/url", json={"url": "https://example.org/landing-single"})
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["original_filename"] == "annual-report.pdf"
        assert b3["source_url"] == "https://example.org/reports/annual-report"
        assert "Resolved single public PDF link" in (b3.get("url_resolution_note") or "")

        # 4. Rejections
        assert client.post("/api/scan/url", json={"url": "https://example.org/landing-multi"}).status_code == 400
        assert client.post("/api/scan/url", json={"url": "https://example.org/login-gate"}).status_code == 400
        assert client.post("/api/scan/url", json={"url": "https://example.org/fake.pdf"}).status_code == 400
        assert client.post("/api/scan/url", json={"url": "https://example.org/notes.txt"}).status_code == 400
        assert client.post("/api/scan/url", json={"url": "https://example.org/huge.pdf"}).status_code == 413
        assert client.post("/api/scan/url", json={"url": "https://example.org/ssrf-redirect"}).status_code == 400


def test_synthetic_suspicious_pdf_fixture_and_http_endpoint(tmp_path: Path, monkeypatch) -> None:
    """Verify the synthetic suspicious PDF fixture over a 0.0.0.0 HTTP test endpoint and PDF analyzer."""
    import threading
    from backend.tests.fixtures.serve_synthetic_pdf import (
        FIXTURE_PATH,
        create_fixture_http_server,
        ensure_fixture_file,
    )

    fixture_file = ensure_fixture_file(FIXTURE_PATH)
    pdf_bytes = fixture_file.read_bytes()

    # 1. Direct PDF structural check
    struct_res = analyze_pdf(pdf_bytes)
    assert struct_res["valid_structure"] is True
    assert struct_res["structural_status"] == "suspicious"
    assert struct_res["javascript_detected"] is True
    assert b"app.alert" not in pdf_bytes
    assert b"eval(" not in pdf_bytes
    assert "PDF /Names /JavaScript tree contains embedded JavaScript entries." in struct_res["findings"]

    # 2. Serve over 0.0.0.0 HTTP test endpoint and scan via URL scanner (with test DNS mapping to public IP)
    server, port = create_fixture_http_server(host="0.0.0.0", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        resp = httpx.get(f"http://127.0.0.1:{port}/synthetic-suspicious.pdf", timeout=5.0)
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/pdf"
        assert resp.content == pdf_bytes

        # Route public test hostname to public IP while allowing 127.0.0.1 for local fixture server
        real_getaddrinfo = socket.getaddrinfo

        def fake_dns(host, p, *args, **kwargs):
            if host == "fixture.example.org":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
            return real_getaddrinfo(host, p, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", fake_dns)
        app, _ = _build_app_client(tmp_path)
        with TestClient(app) as client:
            def proxy_handler(request: httpx.Request) -> httpx.Response:
                local_resp = httpx.get(f"http://127.0.0.1:{port}{request.url.path}", timeout=5.0)
                return httpx.Response(
                    local_resp.status_code,
                    content=local_resp.content,
                    headers=dict(local_resp.headers),
                )

            app.state.container.scan_service._http_client_factory = lambda: httpx.Client(
                transport=httpx.MockTransport(proxy_handler), follow_redirects=False
            )
            _auth(client, "fixture_url_tester")
            scan_res = client.post(
                "/api/scan/url",
                json={"url": "https://fixture.example.org/synthetic-suspicious.pdf"},
            )
            assert scan_res.status_code == 200
            body = scan_res.json()
            assert body["detected_file_type"] == "PDF"
            assert body["threat_status"] == "Suspicious"
            assert body["risk_level"] == "Suspicious"
            assert body["action_taken"] == "PENDING_CONFIRMATION"
            assert (
                "PDF /Names /JavaScript tree contains embedded JavaScript entries."
                in body["reasons"]
            )
    finally:
        server.shutdown()
        server.server_close()
