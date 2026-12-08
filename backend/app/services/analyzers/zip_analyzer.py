"""Static ZIP archive analyzer with nested inspection, zip-bomb limits, and ZipSlip checks."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any, Dict, List

MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB total limit
MAX_COMPRESSION_RATIO = 100.0
MAX_NESTED_DEPTH = 2
MAX_NESTED_READ_BYTES = 5 * 1024 * 1024

SUSPICIOUS_INNER_EXTENSIONS: set[str] = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".sh",
}

ARCHIVE_EXTENSIONS: set[str] = {".zip", ".rar", ".7z", ".tar", ".gz"}


def _is_traversal_entry(entry_name: str) -> bool:
    if "\x00" in entry_name:
        return True
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    parts = [part for part in normalized.split("/") if part]
    return ".." in parts


def _inspect_zip_recursive(
    data: bytes,
    depth: int,
    state: Dict[str, Any],
) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            state["entry_count"] += len(infos)
            state["max_depth_seen"] = max(state["max_depth_seen"], depth)

            for info in infos:
                name = info.filename
                state["total_compressed_bytes"] += max(info.compress_size, 0)
                state["total_uncompressed_bytes"] += max(info.file_size, 0)

                if state["total_uncompressed_bytes"] > MAX_UNCOMPRESSED_BYTES:
                    state["zip_bomb_suspected"] = True
                    state["findings"].append(
                        f"Archive uncompressed size exceeds {MAX_UNCOMPRESSED_BYTES} byte safety limit."
                    )
                    return

                if _is_traversal_entry(name):
                    state["path_traversal_entries"].append(name)
                    state["findings"].append(f"ZipSlip path traversal entry detected: {name}")

                if info.flag_bits & 0x1:
                    state["encrypted_entries"].append(name)

                ext = Path(name).suffix.lower()
                if ext in SUSPICIOUS_INNER_EXTENSIONS:
                    state["suspicious_inner_files"].append(name)
                    state["findings"].append(f"Executable/script inside archive: {name}")

                if ext in ARCHIVE_EXTENSIONS:
                    state["nested_archives"].append(name)
                    if ext == ".zip" and depth < MAX_NESTED_DEPTH and info.file_size <= MAX_NESTED_READ_BYTES:
                        try:
                            if not (info.flag_bits & 0x1):
                                nested_bytes = zf.read(name)
                                _inspect_zip_recursive(nested_bytes, depth + 1, state)
                        except Exception:
                            state["warnings"].append(f"Could not inspect nested ZIP: {name}")
    except zipfile.BadZipFile as exc:
        state["valid_structure"] = False
        state["findings"].append(f"Invalid or corrupted ZIP archive: {exc}")
    except Exception as exc:
        state["warnings"].append(f"ZIP inspection error: {exc}")


def analyze_zip(data: bytes) -> Dict[str, Any]:
    """Inspect ZIP archive integrity, path traversal, nested archives, and inner file types."""
    state: Dict[str, Any] = {
        "valid_structure": True,
        "entry_count": 0,
        "max_depth_seen": 0,
        "total_compressed_bytes": 0,
        "total_uncompressed_bytes": 0,
        "zip_bomb_suspected": False,
        "path_traversal_entries": [],
        "nested_archives": [],
        "suspicious_inner_files": [],
        "encrypted_entries": [],
        "findings": [],
        "warnings": [],
    }

    _inspect_zip_recursive(data, depth=0, state=state)

    ratio = (
        state["total_uncompressed_bytes"] / max(state["total_compressed_bytes"], 1)
        if state["total_compressed_bytes"] > 0
        else 0.0
    )
    if ratio > MAX_COMPRESSION_RATIO and state["total_uncompressed_bytes"] > 1024 * 1024:
        state["zip_bomb_suspected"] = True
        state["findings"].append(f"Suspiciously high compression ratio ({ratio:.1f}x).")

    if state["nested_archives"]:
        state["warnings"].append(
            f"Nested archive(s) detected: {', '.join(state['nested_archives'][:10])}"
        )
    if state["encrypted_entries"]:
        state["warnings"].append(
            f"Password-protected archive entries cannot be unpacked statically ({len(state['encrypted_entries'])})."
        )

    structural_status = "clean"
    if state["path_traversal_entries"] or state["zip_bomb_suspected"]:
        structural_status = "high_risk"
    elif (
        not state["valid_structure"]
        or state["suspicious_inner_files"]
        or state["nested_archives"]
    ):
        structural_status = "suspicious"

    return {
        "analyzer": "zip",
        "valid_structure": state["valid_structure"],
        "structural_status": structural_status,
        "entry_count": state["entry_count"],
        "max_depth_seen": state["max_depth_seen"],
        "total_uncompressed_bytes": state["total_uncompressed_bytes"],
        "compression_ratio": round(ratio, 2),
        "zip_bomb_suspected": state["zip_bomb_suspected"],
        "path_traversal_entries": state["path_traversal_entries"][:20],
        "nested_archives": state["nested_archives"][:20],
        "suspicious_inner_files": state["suspicious_inner_files"][:20],
        "encrypted_entries_count": len(state["encrypted_entries"]),
        "findings": state["findings"],
        "warnings": state["warnings"],
    }
