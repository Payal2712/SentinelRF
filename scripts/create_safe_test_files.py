"""Generate harmless synthetic test files in storage/safe_test_files/ for demos.

IMPORTANT: None of these files contain real malware. They are safe plain/binary
test fixtures used to demonstrate Benign vs. Suspicious ML classification.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAFE_DIR = PROJECT_ROOT / "storage" / "safe_test_files"


def create_safe_test_files(target_dir: Path = SAFE_DIR) -> list[Path]:
    """Create harmless benign and synthetic suspicious dummy files."""
    target_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    benign_txt = target_dir / "benign_readme.txt"
    benign_txt.write_text(
        "Threat Protection — AI-Powered Threat Protection System\n"
        "This is a completely harmless plain-text sample file for testing.\n" * 8,
        encoding="utf-8",
    )
    created.append(benign_txt)

    benign_py = target_dir / "benign_hello.py"
    benign_py.write_text(
        '"""Harmless sample Python script for benign scan testing."""\n\n'
        "def greet(name: str) -> str:\n"
        '    return f"Hello, {name}!"\n\n'
        'if __name__ == "__main__":\n'
        '    print(greet("College Project"))\n',
        encoding="utf-8",
    )
    created.append(benign_py)

    # Synthetic suspicious pattern: disguised header + high-entropy random bytes + static tokens
    suspicious_txt = target_dir / "suspicious_dummy_test.txt"
    rng = os.urandom(4096)
    suspicious_txt.write_bytes(
        b"MZ_HARMLESS_EDUCATIONAL_TEST_"
        + rng
        + b"\n# Harmless dummy keywords for static scanner testing:\n"
        + b"eval( base64 powershell chmod +x curl wget\n"
    )
    created.append(suspicious_txt)

    return created


if __name__ == "__main__":
    paths = create_safe_test_files()
    for p in paths:
        print(f"Created harmless test file: {p}")
