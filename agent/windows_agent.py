r"""Windows Local Protection Agent for Threat Protection.

Safely scans user-selected files or explicitly authorized Windows folders (e.g., Downloads/Desktop)
via the Threat Protection cloud API without executing any scanned files.

Key Safety Guarantees:
1. Never executes scanned or restored files.
2. Never scans entire drives (C:\, D:\) or Windows system directories.
3. Blocks symlinks/junctions and path traversal.
4. Requires explicit user confirmation AND verified AES-256-GCM + SHA-256 quarantine proof
   from the backend BEFORE deleting the original local file.
5. Records every local action in a restricted audit log (agent/logs/agent_audit.jsonl).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List

import httpx

AGENT_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_PATH = AGENT_ROOT / "logs" / "agent_audit.jsonl"

# Windows system directories that the agent must NEVER scan, delete, or restore into
BLOCKED_SYSTEM_PREFIXES = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
    "c:\\system volume information",
    "c:\\$recycle.bin",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/sys",
    "/proc",
)


class AgentSafetyError(ValueError):
    """Raised when a path violates agent safety rules (drive root, symlink, or system path)."""


def compute_local_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute SHA-256 digest in binary read-only mode ('rb')."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def is_drive_root(path: Path) -> bool:
    """Return True if path is a drive root like C:\\ or /."""
    resolved = path.resolve()
    return resolved == resolved.parent


def is_system_path(path: Path) -> bool:
    """Return True if path points inside protected OS system directories."""
    norm = str(path.resolve()).replace("/", "\\").lower()
    norm_posix = str(path.resolve()).replace("\\", "/").lower()
    for prefix in BLOCKED_SYSTEM_PREFIXES:
        if prefix.startswith("/"):
            if norm_posix == prefix or norm_posix.startswith(prefix + "/"):
                return True
        else:
            if norm == prefix or norm.startswith(prefix + "\\"):
                return True
    return False


def validate_user_target_file(target_path: Path, authorized_root: Path | None = None) -> Path:
    """Ensure target is a regular non-symlink user file outside system directories."""
    if "\x00" in str(target_path):
        raise AgentSafetyError("Path contains null bytes.")
    if target_path.is_symlink():
        raise AgentSafetyError("Symbolic links are blocked for safety.")

    resolved = target_path.resolve()
    if is_drive_root(resolved):
        raise AgentSafetyError("Scanning or modifying drive roots is forbidden.")
    if is_system_path(resolved):
        raise AgentSafetyError("Access to protected OS system directories is forbidden.")
    if not resolved.is_file():
        raise FileNotFoundError(f"Regular file not found: {resolved}")

    if authorized_root is not None:
        resolved_root = validate_authorized_folder(authorized_root)
        if not resolved.is_relative_to(resolved_root):
            raise AgentSafetyError("File is outside the authorized folder (path traversal blocked).")

    return resolved


def validate_authorized_folder(folder_path: Path) -> Path:
    """Validate that a user-authorized folder is not a drive root, symlink, or OS system folder."""
    if folder_path.is_symlink():
        raise AgentSafetyError("Symbolic-link folders are not allowed.")
    resolved = folder_path.resolve()
    if is_drive_root(resolved):
        raise AgentSafetyError("Entire drives cannot be authorized for automatic scanning.")
    if is_system_path(resolved):
        raise AgentSafetyError("System folders cannot be authorized.")
    if not resolved.is_dir():
        raise NotADirectoryError(f"Authorized folder does not exist: {resolved}")
    return resolved


def _restrict_log_permissions(log_path: Path) -> None:
    """Restrict audit log access to the current owner (POSIX 0o600 / Windows icacls)."""
    try:
        if os.name == "posix":
            os.chmod(log_path, stat.S_IRUSR | stat.S_IWUSR)
        else:
            username = getpass.getuser()
            subprocess.run(
                [
                    "icacls",
                    str(log_path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(R,W)",
                ],
                capture_output=True,
                check=False,
            )
    except Exception:
        pass


def append_audit_log(entry: Dict[str, Any], log_path: Path = DEFAULT_LOG_PATH) -> None:
    """Append a structured audit record to the restricted local agent log."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), **entry}
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
    _restrict_log_permissions(log_path)


class WindowsProtectionAgent:
    """Client agent connecting local Windows files safely to Threat Protection API."""

    def __init__(
        self,
        api_base_url: str,
        token: str,
        audit_log_path: Path = DEFAULT_LOG_PATH,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._base_url = api_base_url.rstrip("/")
        self._token = token
        self._audit_log = audit_log_path
        self._client = http_client or httpx.Client(timeout=30.0)
        self._owns_client = http_client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    @property
    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    @staticmethod
    def login(api_base_url: str, username: str, password: str, http_client: httpx.Client | None = None) -> str:
        """Authenticate against /api/auth/login and return a Bearer JWT token."""
        client = http_client or httpx.Client(timeout=15.0)
        try:
            resp = client.post(
                f"{api_base_url.rstrip('/')}/auth/login",
                json={"username": username, "password": password},
            )
            resp.raise_for_status()
            return resp.json()["access_token"]
        finally:
            if http_client is None:
                client.close()

    def scan_and_protect_file(
        self,
        target_path: Path,
        authorized_root: Path | None = None,
        confirm_callback: Callable[[Dict[str, Any], Path], bool] | None = None,
    ) -> Dict[str, Any]:
        """Scan a local file statically, confirm, verify quarantine, and delete original safely."""
        safe_path = validate_user_target_file(target_path, authorized_root=authorized_root)
        local_sha256 = compute_local_sha256(safe_path)

        with safe_path.open("rb") as handle:
            upload_resp = self._client.post(
                f"{self._base_url}/scan/upload",
                headers=self._headers,
                data={"source": "windows_agent", "auto_quarantine": "true"},
                files={"file": (safe_path.name, handle, "application/octet-stream")},
            )
        upload_resp.raise_for_status()
        scan_result = upload_resp.json()

        action = scan_result.get("action_taken")
        quarantine_id = scan_result.get("quarantine_id")
        scan_id = scan_result.get("scan_id")

        outcome: Dict[str, Any] = {
            "original_path": str(safe_path),
            "sha256": local_sha256,
            "scan_id": scan_id,
            "quarantine_id": quarantine_id,
            "risk_level": scan_result.get("risk_level"),
            "verified_in_quarantine": False,
            "original_file_deleted": False,
            "status_message": "File scanned cleanly; original file kept.",
        }

        if action != "QUARANTINED" or not quarantine_id:
            append_audit_log(outcome, self._audit_log)
            return outcome

        # Ask for explicit user confirmation before verification & deletion
        if confirm_callback is None:
            answer = input(
                f"\n[Threat Protection] '{safe_path.name}' classified as "
                f"'{scan_result.get('risk_level')}'.\n"
                f"Quarantine ID: {quarantine_id}\n"
                f"Verify encrypted cloud quarantine and DELETE original '{safe_path}'? [y/N]: "
            ).strip().lower()
            confirmed = answer in {"y", "yes"}
        else:
            confirmed = bool(confirm_callback(scan_result, safe_path))

        if not confirmed:
            outcome["status_message"] = (
                "User declined original-file deletion; encrypted copy remains in cloud quarantine."
            )
            append_audit_log(outcome, self._audit_log)
            return outcome

        # Step 7: Verify encrypted blob in persistent quarantine matches GCM tag & original SHA-256
        verify_resp = self._client.post(
            f"{self._base_url}/quarantine/{quarantine_id}/verify",
            headers=self._headers,
        )
        if verify_resp.status_code != 200:
            outcome["status_message"] = (
                f"Quarantine verification failed ({verify_resp.status_code}); original file NOT deleted."
            )
            append_audit_log(outcome, self._audit_log)
            return outcome

        verify_data = verify_resp.json()
        if not verify_data.get("verified") or verify_data.get("sha256") != local_sha256:
            outcome["status_message"] = (
                "SHA-256 or GCM integrity verification failed; original file NOT deleted."
            )
            append_audit_log(outcome, self._audit_log)
            return outcome

        outcome["verified_in_quarantine"] = True

        # Step 8: Delete original only after verified quarantine & check deletion succeeded
        try:
            # Ensure target still matches expected SHA-256 immediately prior to unlink
            if compute_local_sha256(safe_path) != local_sha256:
                raise AgentSafetyError("Local file changed before deletion; aborting delete.")
            safe_path.unlink()
            if safe_path.exists():
                raise OSError("Original file still exists after unlink attempt.")
            outcome["original_file_deleted"] = True
            outcome["status_message"] = (
                "Encrypted copy verified in cloud quarantine and original local file deleted."
            )
        except Exception as exc:
            outcome["original_file_deleted"] = False
            outcome["status_message"] = (
                f"Quarantine verified, but original deletion failed ({exc}). Original retained."
            )

        # Report deletion status back to backend scan history
        try:
            self._client.post(
                f"{self._base_url}/history/{scan_id}/local-deletion",
                headers=self._headers,
                json={
                    "deleted": outcome["original_file_deleted"],
                    "note": outcome["status_message"],
                },
            )
        except Exception:
            pass

        append_audit_log(outcome, self._audit_log)
        return outcome

    def scan_authorized_folder(
        self,
        folder_path: Path,
        confirm_callback: Callable[[Dict[str, Any], Path], bool] | None = None,
    ) -> List[Dict[str, Any]]:
        """Scan regular non-symlink files inside an explicitly authorized user folder."""
        safe_folder = validate_authorized_folder(folder_path)
        results: List[Dict[str, Any]] = []
        for entry in sorted(safe_folder.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            results.append(
                self.scan_and_protect_file(
                    entry,
                    authorized_root=safe_folder,
                    confirm_callback=confirm_callback,
                )
            )
        return results

    def restore_quarantined_file(
        self,
        quarantine_id: str,
        destination_dir: Path,
        confirm_callback: Callable[[str, Path], bool] | None = None,
    ) -> Dict[str, Any]:
        """Restore and download an authenticated file safely into an authorized folder."""
        safe_dest_dir = validate_authorized_folder(destination_dir)
        if confirm_callback is None:
            ans = input(
                f"Restore quarantined item '{quarantine_id}' into '{safe_dest_dir}' "
                f"(non-executable)? [y/N]: "
            ).strip().lower()
            confirmed = ans in {"y", "yes"}
        else:
            confirmed = bool(confirm_callback(quarantine_id, safe_dest_dir))

        if not confirmed:
            return {"restored": False, "message": "Restore cancelled by user."}

        restore_resp = self._client.post(
            f"{self._base_url}/quarantine/{quarantine_id}/restore",
            headers=self._headers,
        )
        restore_resp.raise_for_status()
        record = restore_resp.json()["record"]
        expected_sha256 = record["sha256"]

        dl_resp = self._client.get(
            f"{self._base_url}/quarantine/{quarantine_id}/download-restored",
            headers=self._headers,
        )
        dl_resp.raise_for_status()
        plaintext = dl_resp.content
        if hashlib.sha256(plaintext).hexdigest() != expected_sha256:
            raise AgentSafetyError("Downloaded restored file failed local SHA-256 verification!")

        safe_name = Path(record["original_filename"]).name
        out_path = (safe_dest_dir / safe_name).resolve()
        if not out_path.is_relative_to(safe_dest_dir):
            raise AgentSafetyError("Invalid restored filename traversal blocked.")

        out_path.write_bytes(plaintext)
        if os.name == "posix":
            os.chmod(out_path, stat.S_IRUSR | stat.S_IWUSR)

        audit = {
            "action": "RESTORE",
            "quarantine_id": quarantine_id,
            "restored_to": str(out_path),
            "sha256": expected_sha256,
            "status_message": "Restored safely after AES-256-GCM + SHA-256 verification (never executed).",
        }
        append_audit_log(audit, self._audit_log)
        return {"restored": True, "path": str(out_path), "sha256": expected_sha256}


def main() -> None:
    parser = argparse.ArgumentParser(description="Threat Protection Windows Local Agent")
    parser.add_argument("--api-url", required=True, help="Backend API base URL (e.g. https://.../api)")
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", help="Account password (prompts securely if omitted)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_file = sub.add_parser("scan-file", help="Scan a single user file")
    p_file.add_argument("--path", type=Path, required=True)

    p_dir = sub.add_parser("scan-folder", help="Scan files in an authorized user folder")
    p_dir.add_argument("--folder", type=Path, required=True)

    p_res = sub.add_parser("restore", help="Restore a quarantined file to a safe folder")
    p_res.add_argument("--quarantine-id", required=True)
    p_res.add_argument("--dest-dir", type=Path, required=True)

    args = parser.parse_args()
    password = args.password or getpass.getpass("Threat Protection Password: ")
    token = WindowsProtectionAgent.login(args.api_url, args.username, password)

    agent = WindowsProtectionAgent(args.api_url, token)
    try:
        if args.command == "scan-file":
            print(json.dumps(agent.scan_and_protect_file(args.path), indent=2))
        elif args.command == "scan-folder":
            print(json.dumps(agent.scan_authorized_folder(args.folder), indent=2))
        elif args.command == "restore":
            print(json.dumps(agent.restore_quarantined_file(args.quarantine_id, args.dest_dir), indent=2))
    finally:
        agent.close()


if __name__ == "__main__":
    main()
