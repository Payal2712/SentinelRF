"""Create a dedicated, deterministic, harmless synthetic fixture for quarantine testing.

IMPORTANT:
- This fixture is 100% synthetic and harmless (NOT real malware).
- It is never executed.
- Existing files in storage/safe_test_files/ (such as personal test files) are untouched.
"""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURE_PATH = (
    PROJECT_ROOT / "storage" / "safe_test_files" / "quarantine_synthetic_fixture.txt"
)

SYNTHETIC_BANNER = (
    b"MZ"
    b"\n# =====================================================================\n"
    b"# SYNTHETIC EDUCATIONAL TEST FIXTURE - NOT REAL MALWARE\n"
    b"# Purpose: Safely trigger static Random Forest quarantine & AES-256-GCM\n"
    b"#          encryption/restore verification without executing any code.\n"
    b"# =====================================================================\n"
)

STATIC_INDICATOR_SECTION = (
    b"\n# Static indicator strings for feature extractor testing (never executed):\n"
    b"# eval( exec( base64 powershell cmd.exe chmod +x /dev/tcp curl wget\n"
)


def build_synthetic_fixture_bytes(seed: int = 20261205, entropy_bytes_len: int = 4096) -> bytes:
    """Build deterministic harmless bytes that trigger static quarantine classification."""
    rng = random.Random(seed)
    deterministic_high_entropy = bytes(rng.randrange(0, 256) for _ in range(entropy_bytes_len))
    return SYNTHETIC_BANNER + deterministic_high_entropy + STATIC_INDICATOR_SECTION


def write_quarantine_fixture(target_path: Path = DEFAULT_FIXTURE_PATH) -> tuple[Path, str, int]:
    """Write the synthetic quarantine fixture to disk and return (path, sha256, size)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    payload = build_synthetic_fixture_bytes()
    target_path.write_bytes(payload)
    sha256 = hashlib.sha256(payload).hexdigest()
    return target_path, sha256, len(payload)


if __name__ == "__main__":
    path, digest, size = write_quarantine_fixture()
    print(f"Created synthetic fixture: {path}")
    print(f"Size: {size} bytes")
    print(f"SHA-256: {digest}")
