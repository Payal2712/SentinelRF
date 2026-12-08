"""Generate and serve a harmless synthetic suspicious PDF fixture strictly for testing.

Safety properties:
- Structurally valid PDF written via pypdf.PdfWriter.
- Contains simulated /OpenAction (page destination) and /Names /JavaScript PDF structures
  with inert comment-only text (ZERO executable JS, shell commands, macros, or payloads).
- Never modifies quarantine records, user files, ML models, or production data.
"""

from __future__ import annotations

import argparse
import http.server
import io
import socket
import socketserver
from pathlib import Path
from typing import Tuple

from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
    TextStringObject,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "synthetic_suspicious_test.pdf"


def build_synthetic_suspicious_pdf_bytes() -> bytes:
    """Create a structurally valid, non-executable PDF with simulated /OpenAction and /JavaScript objects."""
    writer = PdfWriter()
    writer.add_blank_page(width=595, height=842)

    content_stream = DecodedStreamObject()
    content_stream.set_data(
        b"BT /F1 12 Tf 72 760 Td (Threat Protection Synthetic Suspicious PDF Test Fixture - Harmless Non-Executable) Tj ET"
    )
    writer.pages[0][NameObject("/Contents")] = writer._add_object(content_stream)

    writer.add_metadata(
        {
            "/Title": "Synthetic Suspicious PDF Test Fixture",
            "/Author": "Threat Protection Test Suite",
            "/Subject": "Harmless non-executable PDF containing simulated OpenAction and JavaScript markers",
        }
    )

    # 1. Valid harmless /OpenAction page-fit destination object
    writer._root_object[NameObject("/OpenAction")] = ArrayObject(
        [writer.pages[0].indirect_reference, NameObject("/Fit")]
    )

    # 2. Inert /Names /JavaScript object with comment-only literal string (zero executable code)
    inert_js_obj = DictionaryObject(
        {
            NameObject("/JS"): TextStringObject(
                "/* SYNTHETIC HARMLESS TEST FIXTURE - NO EXECUTABLE JAVASCRIPT OR PAYLOAD */"
            ),
        }
    )
    inert_js_ref = writer._add_object(inert_js_obj)
    js_name_tree = DictionaryObject(
        {
            NameObject("/Names"): ArrayObject(
                [TextStringObject("synthetic_test_marker"), inert_js_ref]
            )
        }
    )
    writer._root_object[NameObject("/Names")] = writer._add_object(
        DictionaryObject({NameObject("/JavaScript"): writer._add_object(js_name_tree)})
    )

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def ensure_fixture_file(path: Path = FIXTURE_PATH) -> Path:
    """Write the synthetic test PDF fixture inside tests/fixtures only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_synthetic_suspicious_pdf_bytes())
    return path


class _QuietFixtureHandler(http.server.BaseHTTPRequestHandler):
    """Read-only HTTP handler serving only the harmless synthetic PDF fixture."""

    pdf_bytes: bytes = b""

    def do_GET(self) -> None:  # noqa: N802
        clean_path = self.path.split("?", 1)[0]
        if clean_path in {"/", "/synthetic-suspicious.pdf", "/download/synthetic-suspicious"}:
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header(
                "Content-Disposition",
                'attachment; filename="synthetic_suspicious_test.pdf"',
            )
            self.send_header("Content-Length", str(len(self.pdf_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(self.pdf_bytes)
            return

        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Not Found. Request /synthetic-suspicious.pdf")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Suppress noisy stdout access logs during automated test runs
        return


def create_fixture_http_server(
    host: str = "0.0.0.0",
    port: int = 8765,
) -> Tuple[socketserver.ThreadingTCPServer, int]:
    """Create a multi-threaded HTTP test endpoint bound to host:port serving the synthetic PDF."""
    pdf_data = build_synthetic_suspicious_pdf_bytes()

    class _BoundHandler(_QuietFixtureHandler):
        pdf_bytes = pdf_data

    class _ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = _ReusableTCPServer((host, port), _BoundHandler)
    actual_port = int(server.server_address[1])
    return server, actual_port


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Host the harmless synthetic suspicious PDF fixture for network/Ubuntu testing."
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    args = parser.parse_args()

    fixture_file = ensure_fixture_file()
    server, actual_port = create_fixture_http_server(host=args.host, port=args.port)
    lan_ip = _detect_lan_ip()
    print(f"Synthetic test fixture written to: {fixture_file}")
    print(f"Serving harmless synthetic PDF over HTTP on http://{args.host}:{actual_port}/synthetic-suspicious.pdf")
    print(f"Ubuntu LAN URL: http://{lan_ip}:{actual_port}/synthetic-suspicious.pdf")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
