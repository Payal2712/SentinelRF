"""Security helpers: SHA-256 hashing, AES-256-GCM quarantine crypto, and safe path/permission checks.

Educational Prototype Note:
All file operations open files strictly in binary read/write mode without ever
executing uploaded or scanned content.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

QUARANTINE_MAGIC = b"AIMG"  # AI Malware Guard encrypted container header
NONCE_SIZE_BYTES = 12       # Standard 96-bit nonce for AES-GCM
AES_256_KEY_BYTES = 32      # 256-bit key
MAX_FILENAME_LENGTH = 120

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class UnsafePathError(ValueError):
    """Raised when a path or filename attempts directory traversal or unsafe access."""


class QuarantineCryptoError(Exception):
    """Raised when AES-256-GCM encryption/decryption or authentication fails."""


def compute_sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(file_path: Path, chunk_size: int = 65536) -> str:
    """Stream a file in binary read-only mode ('rb') and return its SHA-256 hex digest."""
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found for hashing: {file_path}")

    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_filename(raw_filename: str) -> str:
    """Sanitize a user-supplied filename to prevent path traversal and unsafe characters.

    Strips directory paths, rejects null bytes and dot-only names, and preserves
    safe characters [A-Za-z0-9._-] within MAX_FILENAME_LENGTH.
    """
    if not raw_filename or "\x00" in raw_filename:
        raise UnsafePathError("Filename is empty or contains null bytes.")

    # Normalize both Windows and POSIX separators before extracting basename.
    normalized = raw_filename.replace("\\", "/").strip()
    basename = normalized.split("/")[-1].strip()

    if not basename or basename in {".", ".."}:
        raise UnsafePathError("Invalid filename.")

    cleaned = _SAFE_FILENAME_RE.sub("_", basename).strip("._")
    if not cleaned or cleaned in {".", ".."}:
        raise UnsafePathError("Filename contains no valid characters after sanitization.")

    if len(cleaned) > MAX_FILENAME_LENGTH:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and len(ext) <= 15:
            max_stem = MAX_FILENAME_LENGTH - len(ext) - 1
            cleaned = f"{stem[:max_stem]}.{ext}"
        else:
            cleaned = cleaned[:MAX_FILENAME_LENGTH]

    return cleaned


def resolve_safe_path(base_dir: Path, target: str | Path) -> Path:
    """Resolve a target path strictly inside base_dir, blocking traversal and symlinks.

    Works identically on Windows and Ubuntu Linux.
    """
    target_str = str(target)
    if not target_str or "\x00" in target_str:
        raise UnsafePathError("Target path is empty or contains null bytes.")

    resolved_base = base_dir.resolve()
    raw_target = Path(target_str)

    # Reject absolute paths outside base_dir or relative traversal before resolution.
    candidate = raw_target if raw_target.is_absolute() else (resolved_base / raw_target)

    if candidate.is_symlink():
        raise UnsafePathError("Symbolic links are not allowed for safe file access.")

    resolved_target = candidate.resolve()

    if resolved_target == resolved_base:
        raise UnsafePathError("Target path must point to a file inside the allowed directory.")

    if not resolved_target.is_relative_to(resolved_base):
        raise UnsafePathError("Path traversal outside allowed directory is blocked.")

    # Check intermediate path segments inside base_dir for symlinks.
    relative_parts = resolved_target.relative_to(resolved_base).parts
    cursor = resolved_base
    for part in relative_parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise UnsafePathError("Symbolic links inside allowed directory are blocked.")

    return resolved_target


def set_non_executable_permissions(file_path: Path, readonly: bool = False) -> None:
    """Strip execute bits on POSIX (Ubuntu Linux) and optionally mark file read-only."""
    if not file_path.exists():
        return

    if os.name == "posix":
        mode = stat.S_IRUSR if readonly else (stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(file_path, mode)
    else:
        mode = stat.S_IREAD if readonly else (stat.S_IREAD | stat.S_IWRITE)
        os.chmod(file_path, mode)


def unlock_owner_write_permission(file_path: Path) -> None:
    """Allow owner write/delete on a previously read-only quarantined file."""
    if not file_path.exists():
        return

    if os.name == "posix":
        os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR)
    else:
        os.chmod(file_path, stat.S_IREAD | stat.S_IWRITE)


def parse_aes256_key(raw_key: str) -> bytes:
    """Parse a 32-byte AES-256 key from 64-char hex or base64 string."""
    value = raw_key.strip()
    if not value:
        raise QuarantineCryptoError("Quarantine encryption key cannot be empty.")

    # Try 64-char hex first
    if len(value) == 64:
        try:
            key = bytes.fromhex(value)
            if len(key) == AES_256_KEY_BYTES:
                return key
        except ValueError:
            pass

    # Try standard or URL-safe base64
    try:
        key = base64.b64decode(value, validate=True)
        if len(key) == AES_256_KEY_BYTES:
            return key
    except Exception:
        pass

    raise QuarantineCryptoError(
        "QUARANTINE_ENCRYPTION_KEY must be a 64-character hex string or base64-encoded 32-byte key."
    )


class QuarantineCrypto:
    """AES-256-GCM authenticated encryption helper for quarantined files."""

    def __init__(self, raw_key: str) -> None:
        self._key = parse_aes256_key(raw_key)
        self._aesgcm = AESGCM(self._key)

    def encrypt_bytes(
        self,
        plaintext: bytes,
        associated_data: Optional[bytes] = None,
    ) -> bytes:
        """Encrypt bytes using AES-256-GCM with a fresh random 96-bit nonce."""
        nonce = os.urandom(NONCE_SIZE_BYTES)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, associated_data)
        return QUARANTINE_MAGIC + nonce + ciphertext

    def decrypt_bytes(
        self,
        payload: bytes,
        associated_data: Optional[bytes] = None,
    ) -> bytes:
        """Verify GCM authentication tag and decrypt bytes."""
        min_length = len(QUARANTINE_MAGIC) + NONCE_SIZE_BYTES + 16  # 16-byte GCM tag
        if len(payload) < min_length:
            raise QuarantineCryptoError("Encrypted quarantine payload is truncated or invalid.")

        if not payload.startswith(QUARANTINE_MAGIC):
            raise QuarantineCryptoError("Invalid quarantine container header.")

        nonce_start = len(QUARANTINE_MAGIC)
        nonce_end = nonce_start + NONCE_SIZE_BYTES
        nonce = payload[nonce_start:nonce_end]
        ciphertext = payload[nonce_end:]

        try:
            return self._aesgcm.decrypt(nonce, ciphertext, associated_data)
        except InvalidTag as exc:
            raise QuarantineCryptoError(
                "Quarantine integrity check failed (wrong key or tampered file)."
            ) from exc
