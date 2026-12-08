"""Magic-byte file type detection, MIME matching, and HTML webpage rejection."""

from __future__ import annotations

import zipfile
import io
from pathlib import Path
from typing import Any, Dict

# Map canonical detected type -> expected extensions
EXPECTED_EXTENSIONS_BY_TYPE: Dict[str, set[str]] = {
    "PE": {".exe", ".dll", ".sys", ".scr"},
    "PDF": {".pdf"},
    "DOCX": {".docx", ".docm"},
    "DOC": {".doc"},
    "ZIP": {".zip"},
    "PNG": {".png"},
    "JPEG": {".jpg", ".jpeg"},
    "GIF": {".gif"},
    "TEXT": {".txt", ".md", ".csv", ".log", ".json", ".py"},
    "HTML": {".html", ".htm"},
}

HTML_SIGNATURES: tuple[bytes, ...] = (
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<body",
    b"<script",
    b"<?xml",
)


def looks_like_html(data: bytes) -> bool:
    """Return True if raw bytes start with or clearly resemble an HTML webpage."""
    sample = data[:4096].lstrip().lower()
    if any(sample.startswith(sig) for sig in HTML_SIGNATURES[:5]):
        return True
    html_markers = sum(
        1
        for marker in (b"<html", b"<!doctype html", b"<head>", b"<body>", b"<title>", b"<form")
        if marker in sample
    )
    return html_markers >= 2


def is_valid_pe_header(data: bytes) -> bool:
    """Verify MZ + e_lfanew -> PE\\x00\\x00 signature without parsing full imports."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return False
    pe_offset = int.from_bytes(data[60:64], byteorder="little", signed=False)
    if pe_offset <= 0 or pe_offset + 4 > len(data):
        return False
    return data[pe_offset : pe_offset + 4] == b"PE\x00\x00"


def detect_file_type(data: bytes, filename: str = "") -> Dict[str, Any]:
    """Identify true file format from magic bytes and container structure."""
    ext = Path(filename).suffix.lower() if filename else ""
    detected_type = "UNKNOWN"
    detected_mime = "application/octet-stream"

    if is_valid_pe_header(data) or data.startswith(b"MZ"):
        detected_type = "PE"
        detected_mime = "application/vnd.microsoft.portable-executable"
    elif data[:1024].lstrip().startswith(b"%PDF-"):
        detected_type = "PDF"
        detected_mime = "application/pdf"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_type = "PNG"
        detected_mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        detected_type = "JPEG"
        detected_mime = "image/jpeg"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        detected_type = "GIF"
        detected_mime = "image/gif"
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        detected_type = "DOC"
        detected_mime = "application/msword"
    elif data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        detected_type = "ZIP"
        detected_mime = "application/zip"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
                if "[Content_Types].xml" in names and any(
                    n.startswith("word/") for n in names
                ):
                    detected_type = "DOCX"
                    detected_mime = (
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    )
        except Exception:
            pass
    elif looks_like_html(data):
        detected_type = "HTML"
        detected_mime = "text/html"
    else:
        # Check whether content is valid UTF-8 printable text
        sample = data[:8192]
        if sample:
            printable = sum(
                1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13) or b >= 0xC2
            )
            if b"\x00" not in sample and (printable / len(sample)) >= 0.85:
                detected_type = "TEXT"
                detected_mime = "text/plain"

    expected_exts = EXPECTED_EXTENSIONS_BY_TYPE.get(detected_type, set())
    extension_mismatch = bool(ext and expected_exts and ext not in expected_exts)

    # Special case: a .docx or .doc file that is actually plain text/HTML/PE is mismatched.
    if ext in {".pdf", ".doc", ".docx", ".zip", ".png", ".jpg", ".jpeg", ".gif"}:
        if detected_type == "UNKNOWN" or (expected_exts and ext not in expected_exts):
            extension_mismatch = True

    return {
        "detected_type": detected_type,
        "detected_mime": detected_mime,
        "declared_extension": ext or "none",
        "extension_mismatch": extension_mismatch,
    }
