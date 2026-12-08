"""Unit tests for Module 1: core config & security (SHA-256, AES-256-GCM, path safety)."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
from pathlib import Path

import pytest

from backend.app.core.config import Settings, detect_host_os
from backend.app.core.security import (
    QuarantineCrypto,
    QuarantineCryptoError,
    UnsafePathError,
    compute_sha256_bytes,
    compute_sha256_file,
    parse_aes256_key,
    resolve_safe_path,
    sanitize_filename,
    set_non_executable_permissions,
    unlock_owner_write_permission,
)

TEST_HEX_KEY = "a" * 64


def test_sha256_bytes_and_file(tmp_path: Path) -> None:
    payload = b"harmless sample content for sha256 test"
    expected = hashlib.sha256(payload).hexdigest()
    assert compute_sha256_bytes(payload) == expected

    sample = tmp_path / "sample.txt"
    sample.write_bytes(payload)
    assert compute_sha256_file(sample) == expected


def test_sanitize_filename_blocks_traversal() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename(r"C:\Users\Admin\Desktop\my test (1).txt") == "my_test_1_.txt"

    with pytest.raises(UnsafePathError):
        sanitize_filename("")
    with pytest.raises(UnsafePathError):
        sanitize_filename("..")
    with pytest.raises(UnsafePathError):
        sanitize_filename("bad\x00name.txt")


def test_resolve_safe_path_blocks_escape(tmp_path: Path) -> None:
    base = tmp_path / "allowed"
    base.mkdir()
    safe_file = base / "harmless.txt"
    safe_file.write_text("ok", encoding="utf-8")

    assert resolve_safe_path(base, "harmless.txt") == safe_file.resolve()

    with pytest.raises(UnsafePathError):
        resolve_safe_path(base, "../outside.txt")
    with pytest.raises(UnsafePathError):
        resolve_safe_path(base, str(tmp_path / "outside.txt"))
    with pytest.raises(UnsafePathError):
        resolve_safe_path(base, ".")


def test_aes_256_gcm_roundtrip_and_tamper_detection() -> None:
    crypto = QuarantineCrypto(TEST_HEX_KEY)
    plaintext = b"harmless suspicious test payload 12345"
    aad = b"qid-123:sha256-abc"

    enc1 = crypto.encrypt_bytes(plaintext, associated_data=aad)
    enc2 = crypto.encrypt_bytes(plaintext, associated_data=aad)

    # Fresh random nonce means identical plaintext encrypts to different ciphertexts.
    assert enc1 != enc2
    assert crypto.decrypt_bytes(enc1, associated_data=aad) == plaintext

    # Tampering a byte must fail GCM authentication.
    tampered = bytearray(enc1)
    tampered[-1] ^= 0xFF
    with pytest.raises(QuarantineCryptoError):
        crypto.decrypt_bytes(bytes(tampered), associated_data=aad)

    # Wrong AAD must also fail authentication.
    with pytest.raises(QuarantineCryptoError):
        crypto.decrypt_bytes(enc1, associated_data=b"wrong-aad")


def test_parse_base64_and_invalid_keys() -> None:
    raw = os.urandom(32)
    b64_key = base64.b64encode(raw).decode("ascii")
    assert parse_aes256_key(b64_key) == raw

    with pytest.raises(QuarantineCryptoError):
        parse_aes256_key("too-short")


def test_permissions_and_settings(tmp_path: Path) -> None:
    target = tmp_path / "locked.enc"
    target.write_bytes(b"encrypted")
    set_non_executable_permissions(target, readonly=True)

    mode = target.stat().st_mode
    if os.name == "posix":
        assert (mode & 0o777) == 0o400
    else:
        assert not (mode & stat.S_IWRITE)

    unlock_owner_write_permission(target)
    target.unlink()

    settings = Settings(storage_root=tmp_path / "storage", allowed_scan_dir=tmp_path / "safe")
    settings.ensure_runtime_directories()
    assert settings.quarantine_dir.is_dir()
    assert settings.uploads_temp_dir.is_dir()
    assert len(settings.quarantine_encryption_key) == 64
    assert isinstance(detect_host_os(), str)

    # Production requires explicit encryption key, auth secret, and forces debug=False.
    with pytest.raises(ValueError, match="QUARANTINE_ENCRYPTION_KEY"):
        Settings(app_env="production", quarantine_encryption_key="", auth_secret_key="x" * 40)

    with pytest.raises(ValueError, match="AUTH_SECRET_KEY"):
        Settings(app_env="production", quarantine_encryption_key=TEST_HEX_KEY, auth_secret_key="")

    prod_settings = Settings(
        app_env="production",
        debug=True,
        quarantine_encryption_key=TEST_HEX_KEY,
        auth_secret_key="prod-secret-at-least-32-characters-long",
    )
    assert prod_settings.debug is False
    assert prod_settings.is_production is True
