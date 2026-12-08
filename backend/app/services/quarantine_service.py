"""AES-256-GCM encrypted quarantine vault service with immediate storage & hash verification."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from backend.app.core.config import Settings
from backend.app.core.security import (
    QuarantineCrypto,
    QuarantineCryptoError,
    compute_sha256_bytes,
    resolve_safe_path,
    sanitize_filename,
    set_non_executable_permissions,
    unlock_owner_write_permission,
)
from backend.app.db.repository import ScanRepositoryProtocol


class QuarantineNotFoundError(LookupError):
    """Raised when a quarantine record does not exist."""


class QuarantineStateError(ValueError):
    """Raised when an invalid quarantine transition (e.g., already restored) is requested."""


class QuarantineAccessError(PermissionError):
    """Raised when a user is not authorized to access a quarantine record."""


class QuarantineService:
    """Encrypts, verifies, isolates, restores, and permanently deletes suspicious files."""

    def __init__(
        self,
        settings: Settings,
        repo: ScanRepositoryProtocol,
        crypto: QuarantineCrypto,
    ) -> None:
        self._settings = settings
        self._repo = repo
        self._crypto = crypto

    @property
    def _use_blob_storage(self) -> bool:
        mode = self._settings.quarantine_storage_backend
        if mode == "mongodb":
            return True
        if mode == "local":
            return False
        return bool(getattr(self._repo, "supports_blob_storage", False))

    @staticmethod
    def _build_aad(quarantine_id: str, sha256: str) -> bytes:
        return f"{quarantine_id}:{sha256}".encode("utf-8")

    @staticmethod
    def _assert_access(record: Dict[str, Any], owner_id: str | None, is_admin: bool) -> None:
        if is_admin or owner_id is None:
            return
        if record.get("owner_id", "system") != owner_id:
            raise QuarantineAccessError("You are not authorized to access this quarantine item.")

    def quarantine_file(
        self,
        source_path: Path,
        scan_id: str,
        original_filename: str,
        sha256: str,
        risk_level: str,
        owner_id: str = "system",
        scan_source: str = "upload",
        detected_file_type: str = "UNKNOWN",
        original_file_note: str = "",
    ) -> Dict[str, Any]:
        """Read source_path safely in binary mode and quarantine via quarantine_bytes."""
        with source_path.open("rb") as handle:
            plaintext = handle.read()
        return self.quarantine_bytes(
            plaintext=plaintext,
            scan_id=scan_id,
            original_filename=original_filename,
            sha256=sha256,
            risk_level=risk_level,
            owner_id=owner_id,
            scan_source=scan_source,
            detected_file_type=detected_file_type,
            original_file_note=original_file_note,
        )

    def quarantine_bytes(
        self,
        plaintext: bytes,
        scan_id: str,
        original_filename: str,
        sha256: str,
        risk_level: str,
        owner_id: str = "system",
        scan_source: str = "upload",
        detected_file_type: str = "UNKNOWN",
        original_file_note: str = "",
    ) -> Dict[str, Any]:
        """Encrypt bytes with AES-256-GCM, persist, and immediately verify tag + SHA-256."""
        quarantine_id = str(uuid.uuid4())
        encrypted_filename = f"{quarantine_id}.enc"

        aad = self._build_aad(quarantine_id, sha256)
        encrypted_blob = self._crypto.encrypt_bytes(plaintext, associated_data=aad)

        if self._use_blob_storage:
            self._repo.save_quarantine_blob(quarantine_id, encrypted_blob)
        else:
            dest_path = resolve_safe_path(self._settings.quarantine_dir, encrypted_filename)
            dest_path.write_bytes(encrypted_blob)
            set_non_executable_permissions(dest_path, readonly=True)

        # Immediately verify stored encrypted blob by reading it back, authenticating GCM tag,
        # and checking SHA-256 integrity before confirming quarantine.
        try:
            stored_blob = self._read_encrypted_blob(quarantine_id, encrypted_filename)
            verified_plaintext = self._crypto.decrypt_bytes(stored_blob, associated_data=aad)
            if compute_sha256_bytes(verified_plaintext) != sha256:
                raise QuarantineCryptoError(
                    "Post-storage SHA-256 integrity verification failed."
                )
        except Exception:
            self._remove_encrypted_blob(quarantine_id, encrypted_filename)
            raise
        finally:
            encrypted_blob = None  # release ciphertext buffer promptly for 512MB containers

        now = datetime.now(timezone.utc)
        record = {
            "quarantine_id": quarantine_id,
            "owner_id": owner_id,
            "scan_id": scan_id,
            "original_filename": original_filename,
            "sha256": sha256,
            "encrypted_filename": encrypted_filename,
            "encryption_algorithm": "AES-256-GCM",
            "integrity_verified": True,
            "risk_level": risk_level,
            "status": "QUARANTINED",
            "scan_source": scan_source,
            "detected_file_type": detected_file_type,
            "original_file_deleted": False,
            "original_file_note": original_file_note,
            "restored_path": None,
            "quarantined_at": now,
            "updated_at": now,
        }
        return self._repo.insert_quarantine(record)

    def _read_encrypted_blob(self, quarantine_id: str, encrypted_filename: str) -> bytes:
        if self._use_blob_storage:
            return self._repo.read_quarantine_blob(quarantine_id)

        enc_path = resolve_safe_path(self._settings.quarantine_dir, encrypted_filename)
        if not enc_path.is_file():
            raise FileNotFoundError(
                f"Encrypted quarantine file missing from vault: {encrypted_filename}"
            )
        return enc_path.read_bytes()

    def _remove_encrypted_blob(self, quarantine_id: str, encrypted_filename: str) -> None:
        if self._use_blob_storage:
            self._repo.delete_quarantine_blob(quarantine_id)
            return

        enc_path = resolve_safe_path(self._settings.quarantine_dir, encrypted_filename)
        if enc_path.is_file():
            unlock_owner_write_permission(enc_path)
            enc_path.unlink()

    def read_authenticated_plaintext(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> tuple[Dict[str, Any], bytes]:
        """Decrypt and verify GCM tag + SHA-256 of an active quarantine item in memory."""
        record = self._repo.get_quarantine(quarantine_id)
        if record is None:
            raise QuarantineNotFoundError(f"Quarantine record not found: {quarantine_id}")
        self._assert_access(record, owner_id, is_admin)

        if record["status"] != "QUARANTINED":
            raise QuarantineStateError(
                f"Cannot access encrypted blob for item with status '{record['status']}'."
            )

        encrypted_blob = self._read_encrypted_blob(quarantine_id, record["encrypted_filename"])
        aad = self._build_aad(quarantine_id, record["sha256"])
        plaintext = self._crypto.decrypt_bytes(encrypted_blob, associated_data=aad)

        restored_sha256 = compute_sha256_bytes(plaintext)
        if restored_sha256 != record["sha256"]:
            raise QuarantineCryptoError(
                "Decrypted SHA-256 hash mismatch! File integrity could not be verified."
            )
        return record, plaintext

    def verify_quarantined_blob(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """Verify stored encrypted copy authenticates and matches its original SHA-256."""
        record, _ = self.read_authenticated_plaintext(
            quarantine_id=quarantine_id,
            owner_id=owner_id,
            is_admin=is_admin,
        )
        self._repo.update_quarantine_status(
            quarantine_id=quarantine_id,
            status="QUARANTINED",
            integrity_verified=True,
        )
        return {
            "quarantine_id": quarantine_id,
            "sha256": record["sha256"],
            "verified": True,
            "encryption_algorithm": "AES-256-GCM",
            "message": "Encrypted quarantine blob verified (GCM tag + SHA-256 match).",
        }

    def get_safe_preview(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """Return a safe, non-executing read-only preview (hex header + sanitized text if TEXT)."""
        record, plaintext = self.read_authenticated_plaintext(
            quarantine_id=quarantine_id,
            owner_id=owner_id,
            is_admin=is_admin,
        )
        head = plaintext[:256]
        hex_lines = []
        for offset in range(0, len(head), 16):
            chunk = head[offset : offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            hex_lines.append(f"{offset:04x}: {hex_part}  |{ascii_part}|")

        detected_type = record.get("detected_file_type", "UNKNOWN")
        text_excerpt: str | None = None
        preview_mode = "hex_header_only"
        if detected_type == "TEXT":
            decoded = plaintext[:2000].decode("utf-8", errors="replace")
            # Strip non-printable control bytes except newline/tab
            text_excerpt = "".join(
                ch if (ch in "\n\r\t" or ord(ch) >= 32) else "." for ch in decoded
            )
            preview_mode = "text_excerpt"

        return {
            "quarantine_id": quarantine_id,
            "original_filename": record["original_filename"],
            "detected_file_type": detected_type,
            "sha256": record["sha256"],
            "byte_size": len(plaintext),
            "preview_mode": preview_mode,
            "hex_dump_preview": "\n".join(hex_lines),
            "text_excerpt": text_excerpt,
            "safety_notice": (
                "Decrypted in memory strictly for read-only inspection. "
                "No code, macros, scripts, or active content were executed."
            ),
        }

    def restore_file(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """Decrypt a quarantined file, verify SHA-256 integrity, and store non-executably."""
        record, plaintext = self.read_authenticated_plaintext(
            quarantine_id=quarantine_id,
            owner_id=owner_id,
            is_admin=is_admin,
        )

        safe_name = sanitize_filename(record["original_filename"])
        restored_filename = f"{quarantine_id}_{safe_name}"
        restored_path = resolve_safe_path(self._settings.restored_dir, restored_filename)
        restored_path.write_bytes(plaintext)
        set_non_executable_permissions(restored_path, readonly=True)

        self._remove_encrypted_blob(quarantine_id, record["encrypted_filename"])

        safe_relative_ref = f"restored/{restored_filename}"
        updated = self._repo.update_quarantine_status(
            quarantine_id=quarantine_id,
            status="RESTORED",
            restored_path=safe_relative_ref,
            integrity_verified=True,
        )
        assert updated is not None
        return updated

    def read_restored_file_bytes(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> tuple[str, bytes]:
        """Return safe restored file bytes for authenticated download (never executes)."""
        record = self._repo.get_quarantine(quarantine_id)
        if record is None:
            raise QuarantineNotFoundError(f"Quarantine record not found: {quarantine_id}")
        self._assert_access(record, owner_id, is_admin)

        if record["status"] != "RESTORED" or not record.get("restored_path"):
            raise QuarantineStateError("File must be restored before it can be downloaded.")

        rel = record["restored_path"].removeprefix("restored/")
        restored_path = resolve_safe_path(self._settings.restored_dir, rel)
        if not restored_path.is_file():
            raise FileNotFoundError("Restored file is no longer present on the server.")
        data = restored_path.read_bytes()
        if compute_sha256_bytes(data) != record["sha256"]:
            raise QuarantineCryptoError("Restored file failed SHA-256 verification.")
        return sanitize_filename(record["original_filename"]), data

    def delete_file(
        self,
        quarantine_id: str,
        owner_id: str | None = None,
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """Permanently delete encrypted blob, metadata record, and references (not analysis copies)."""
        record = self._repo.get_quarantine(quarantine_id)
        if record is None:
            raise QuarantineNotFoundError(f"Quarantine record not found: {quarantine_id}")
        self._assert_access(record, owner_id, is_admin)

        # Remove encrypted blob from GridFS or disk
        self._remove_encrypted_blob(quarantine_id, record["encrypted_filename"])

        # Remove restored copy on server if one existed
        if record.get("restored_path"):
            rel = record["restored_path"].removeprefix("restored/")
            try:
                restored_path = resolve_safe_path(self._settings.restored_dir, rel)
                if restored_path.is_file():
                    unlock_owner_write_permission(restored_path)
                    restored_path.unlink()
            except Exception:
                pass

        # Permanently delete quarantine metadata & clear scan_history quarantine reference
        deleted = self._repo.delete_quarantine_record(quarantine_id)
        self._repo.clear_scan_quarantine_ref(quarantine_id)

        # Verify record and encrypted blob are no longer accessible
        if not deleted or self._repo.get_quarantine(quarantine_id) is not None:
            raise RuntimeError("Failed to verify permanent deletion of quarantine metadata.")
        blob_still_exists = True
        try:
            self._read_encrypted_blob(quarantine_id, record["encrypted_filename"])
        except FileNotFoundError:
            blob_still_exists = False
        if blob_still_exists:
            raise RuntimeError("Failed to verify permanent deletion of encrypted quarantine blob.")

        return {
            "message": "Encrypted quarantine blob, metadata, and references permanently deleted.",
            "deleted_quarantine_id": quarantine_id,
            "record": None,
        }
