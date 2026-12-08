"""Safe static feature extraction for the educational malware detection prototype.

IMPORTANT:
- This module ONLY reads files in binary read-only mode ("rb").
- It NEVER executes, evaluates, imports, or spawns subprocesses on scanned files.
- Designed as an educational prototype, not a production-grade antivirus engine.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Dict, List

# Ordered list of static features used by both ML training and FastAPI inference.
FEATURE_COLUMNS: List[str] = [
    "file_size_bytes",
    "shannon_entropy",
    "printable_ascii_ratio",
    "null_byte_ratio",
    "high_byte_ratio",
    "unique_byte_count",
    "header_mismatch",
    "suspicious_string_count",
]

# Harmless static indicator tokens scanned as plain byte substrings (never executed).
STATIC_INDICATOR_TOKENS: tuple[bytes, ...] = (
    b"eval(",
    b"exec(",
    b"base64",
    b"powershell",
    b"cmd.exe",
    b"chmod +x",
    b"/dev/tcp",
    b"curl ",
    b"wget ",
    b"frombase64string",
)

# Text/document extensions that should normally NOT begin with executable magic bytes.
NON_EXECUTABLE_EXTENSIONS: set[str] = {
    ".txt",
    ".csv",
    ".json",
    ".md",
    ".log",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
}

EXECUTABLE_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",        # Windows PE header
    b"\x7fELF",   # Linux ELF header
    b"#!",        # Shebang script header disguised as non-script document
)

DEFAULT_MAX_INSPECT_BYTES: int = 10 * 1024 * 1024  # 10 MB cap for safe bounded reads


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 6)


def detect_header_mismatch(data: bytes, filename: str) -> int:
    """Return 1 if executable magic bytes appear inside a non-executable extension."""
    if not data or not filename:
        return 0

    ext = Path(filename).suffix.lower()
    if ext not in NON_EXECUTABLE_EXTENSIONS:
        return 0

    for prefix in EXECUTABLE_MAGIC_PREFIXES:
        if data.startswith(prefix):
            return 1
    return 0


def count_static_indicators(data: bytes) -> int:
    """Count occurrences of predefined static indicator substrings (case-insensitive)."""
    if not data:
        return 0

    lowered = data.lower()
    return sum(lowered.count(token) for token in STATIC_INDICATOR_TOKENS)


def extract_features_from_bytes(data: bytes, filename: str = "") -> Dict[str, float]:
    """Extract ordered static numerical features from raw bytes safely."""
    total_bytes = len(data)
    if total_bytes == 0:
        return {
            "file_size_bytes": 0,
            "shannon_entropy": 0.0,
            "printable_ascii_ratio": 0.0,
            "null_byte_ratio": 0.0,
            "high_byte_ratio": 0.0,
            "unique_byte_count": 0,
            "header_mismatch": 0,
            "suspicious_string_count": 0,
        }

    printable_count = 0
    null_count = 0
    high_byte_count = 0

    for byte in data:
        if byte == 0:
            null_count += 1
        if byte >= 0x80:
            high_byte_count += 1
        if 32 <= byte <= 126 or byte in (9, 10, 13):
            printable_count += 1

    return {
        "file_size_bytes": total_bytes,
        "shannon_entropy": compute_shannon_entropy(data),
        "printable_ascii_ratio": round(printable_count / total_bytes, 6),
        "null_byte_ratio": round(null_count / total_bytes, 6),
        "high_byte_ratio": round(high_byte_count / total_bytes, 6),
        "unique_byte_count": len(set(data)),
        "header_mismatch": detect_header_mismatch(data, filename),
        "suspicious_string_count": count_static_indicators(data),
    }


def extract_features_from_file(
    file_path: str | Path,
    max_bytes: int = DEFAULT_MAX_INSPECT_BYTES,
) -> Dict[str, float]:
    """Read a file safely in binary read-only mode and extract static features.

    Args:
        file_path: Path to the file to inspect.
        max_bytes: Maximum number of bytes to read for safety.

    Raises:
        FileNotFoundError: If file_path does not exist or is not a regular file.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Regular file not found: {path}")

    actual_size = path.stat().st_size
    with path.open("rb") as handle:
        data = handle.read(max_bytes)

    features = extract_features_from_bytes(data, filename=path.name)
    # Preserve true on-disk size even if the byte read was capped for very large files.
    features["file_size_bytes"] = actual_size
    return features
