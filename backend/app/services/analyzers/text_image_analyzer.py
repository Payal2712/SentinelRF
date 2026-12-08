"""Static analyzer for TXT, PNG, JPEG, and GIF files (structure & polyglot checks)."""

from __future__ import annotations

import re
from typing import Any, Dict, List

_POLYGLOT_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "Embedded ELF binary marker"),
    (b"MZ\x90\x00", "Embedded Windows PE stub"),
    (b"<script", "Embedded HTML/script tag"),
    (b"<?php", "Embedded PHP tag"),
)

_HIGH_CONFIDENCE_TEXT_PATTERNS: tuple[tuple[re.Pattern[bytes], str], ...] = (
    (re.compile(rb"powershell\s+.*-enc", re.I), "Encoded PowerShell invocation pattern"),
    (re.compile(rb"/dev/tcp/\d+\.\d+\.\d+\.\d+", re.I), "Reverse-shell /dev/tcp indicator"),
    (re.compile(rb"frombase64string\s*\(", re.I), "Base64 payload decoding call"),
)


def analyze_image(data: bytes, detected_type: str) -> Dict[str, Any]:
    """Validate image headers/trailers and check for appended polyglot payloads."""
    findings: List[str] = []
    warnings: List[str] = []
    valid_structure = False
    trailing_bytes = 0

    if detected_type == "PNG":
        has_sig = data.startswith(b"\x89PNG\r\n\x1a\n")
        has_ihdr = data[12:16] == b"IHDR" if len(data) >= 16 else False
        iend_idx = data.rfind(b"IEND")
        valid_structure = has_sig and has_ihdr and iend_idx != -1
        if iend_idx != -1:
            # IEND chunk is 4 bytes name + 4 bytes CRC = 8 bytes from 'IEND'
            trailing_bytes = max(0, len(data) - (iend_idx + 8))
    elif detected_type == "JPEG":
        has_soi = data.startswith(b"\xff\xd8\xff")
        eoi_idx = data.rfind(b"\xff\xd9")
        valid_structure = has_soi and eoi_idx != -1
        if eoi_idx != -1:
            trailing_bytes = max(0, len(data) - (eoi_idx + 2))
    elif detected_type == "GIF":
        has_sig = data.startswith((b"GIF87a", b"GIF89a"))
        valid_structure = has_sig and data.endswith(b";")

    if not valid_structure:
        findings.append(f"Invalid or truncated {detected_type} image structure.")

    if trailing_bytes > 64:
        warnings.append(f"Found {trailing_bytes} trailing bytes after image EOF marker.")

    # Check polyglot embedded signatures outside standard image metadata
    for marker, desc in _POLYGLOT_MARKERS:
        if marker in data:
            findings.append(f"{desc} detected inside image file.")

    structural_status = "clean"
    if any("Embedded" in f for f in findings):
        structural_status = "high_risk"
    elif not valid_structure or trailing_bytes > 512:
        structural_status = "suspicious"

    return {
        "analyzer": "image",
        "image_format": detected_type,
        "valid_structure": valid_structure,
        "structural_status": structural_status,
        "trailing_bytes_after_eof": trailing_bytes,
        "findings": findings,
        "warnings": warnings,
    }


def analyze_text(data: bytes) -> Dict[str, Any]:
    """Validate plain text encoding and check for high-confidence script/binary indicators."""
    findings: List[str] = []
    warnings: List[str] = []

    is_valid_utf8 = True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        is_valid_utf8 = False
        warnings.append("File declared or inspected as text is not valid UTF-8.")

    has_null_bytes = b"\x00" in data
    if has_null_bytes:
        findings.append("Null bytes detected inside plain text file.")

    for pattern, desc in _HIGH_CONFIDENCE_TEXT_PATTERNS:
        if pattern.search(data):
            findings.append(desc)

    structural_status = "clean"
    if findings or has_null_bytes:
        structural_status = "suspicious"

    return {
        "analyzer": "text",
        "valid_structure": is_valid_utf8 and not has_null_bytes,
        "structural_status": structural_status,
        "is_valid_utf8": is_valid_utf8,
        "has_null_bytes": has_null_bytes,
        "findings": findings,
        "warnings": warnings,
    }
