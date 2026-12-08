"""Signature-based detection layer (YARA + optional ClamAV), strictly separate from ML."""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import yara

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_YARA_DIR = PROJECT_ROOT / "backend" / "signatures" / "yara"

YARA_STALE_DAYS = 30
CLAMAV_STALE_DAYS = 7


class SignatureEngine:
    """Runs maintained YARA pattern rules and optional ClamAV scans independently of ML."""

    def __init__(self, yara_dir: Path = DEFAULT_YARA_DIR) -> None:
        self._yara_dir = yara_dir
        self._yara_rules: yara.Rules | None = None
        self._yara_rule_files: List[str] = []
        self._yara_updated_at: datetime | None = None
        self._yara_error: str | None = None
        self._load_yara_rules()

    def _load_yara_rules(self) -> None:
        if not self._yara_dir.is_dir():
            self._yara_error = f"YARA rules directory not found: {self._yara_dir}"
            return

        rule_files = sorted(self._yara_dir.glob("*.yar")) + sorted(self._yara_dir.glob("*.yara"))
        if not rule_files:
            self._yara_error = "No .yar rule files found."
            return

        filepaths = {f"ns_{idx}_{path.stem}": str(path) for idx, path in enumerate(rule_files)}
        try:
            self._yara_rules = yara.compile(filepaths=filepaths)
            self._yara_rule_files = [path.name for path in rule_files]
            latest_mtime = max(path.stat().st_mtime for path in rule_files)
            self._yara_updated_at = datetime.fromtimestamp(latest_mtime, tz=timezone.utc)
            self._yara_error = None
        except yara.Error as exc:
            self._yara_rules = None
            self._yara_error = f"Failed to compile YARA rules: {exc}"

    def _check_clamav_status(self) -> Dict[str, Any]:
        clamscan_bin = shutil.which("clamscan")
        if not clamscan_bin:
            return {
                "available": False,
                "status": "unavailable",
                "outdated": None,
                "update_instructions": (
                    "Install ClamAV (e.g., `sudo apt install clamav clamav-daemon` on Ubuntu) "
                    "and run `sudo freshclam` to enable antivirus signature scanning."
                ),
            }

        # Check database age in common Linux/Windows locations or CLAMAV_DB_DIR
        db_candidates = [
            Path(os.environ.get("CLAMAV_DB_DIR", "")) if os.environ.get("CLAMAV_DB_DIR") else None,
            Path("/var/lib/clamav"),
            Path(r"C:\ProgramData\clamav"),
        ]
        db_mtime: datetime | None = None
        for candidate in db_candidates:
            if candidate and candidate.is_dir():
                db_files = [
                    p
                    for name in ("daily.cvd", "daily.cld", "main.cvd", "main.cld")
                    if (p := candidate / name).is_file()
                ]
                if db_files:
                    db_mtime = datetime.fromtimestamp(
                        max(p.stat().st_mtime for p in db_files), tz=timezone.utc
                    )
                    break

        outdated = None
        if db_mtime is not None:
            age_days = (datetime.now(timezone.utc) - db_mtime).days
            outdated = age_days > CLAMAV_STALE_DAYS

        return {
            "available": True,
            "binary": clamscan_bin,
            "status": "ready",
            "database_updated_at": db_mtime.isoformat() if db_mtime else None,
            "outdated": outdated,
            "update_instructions": "Run `sudo freshclam` (Ubuntu) or `freshclam` (Windows) regularly.",
        }

    def get_engine_status(self) -> Dict[str, Any]:
        """Report YARA and ClamAV readiness and whether databases are outdated."""
        yara_outdated = False
        if self._yara_updated_at is not None:
            age_days = (datetime.now(timezone.utc) - self._yara_updated_at).days
            yara_outdated = age_days > YARA_STALE_DAYS

        return {
            "yara": {
                "available": self._yara_rules is not None,
                "rule_files": self._yara_rule_files,
                "rules_updated_at": self._yara_updated_at.isoformat() if self._yara_updated_at else None,
                "outdated": yara_outdated,
                "error": self._yara_error,
            },
            "clamav": self._check_clamav_status(),
        }

    def scan_bytes_and_file(self, data: bytes, file_path: Path | None = None) -> Dict[str, Any]:
        """Scan raw bytes with YARA and optional ClamAV (if installed on host)."""
        yara_matches: List[Dict[str, Any]] = []
        if self._yara_rules is not None:
            for match in self._yara_rules.match(data=data, timeout=10):
                yara_matches.append(
                    {
                        "rule": match.rule,
                        "severity": match.meta.get("severity", "medium"),
                        "description": match.meta.get("description", ""),
                        "category": match.meta.get("category", "pattern"),
                    }
                )

        clamav_info = self._check_clamav_status()
        clamav_result: Dict[str, Any] = {
            "available": clamav_info["available"],
            "infected": False,
            "signature_name": None,
            "outdated": clamav_info.get("outdated"),
            "status": clamav_info["status"],
        }

        if clamav_info["available"] and file_path is not None and file_path.is_file():
            try:
                proc = subprocess.run(
                    [clamav_info["binary"], "--no-summary", str(file_path)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                if proc.returncode == 1:
                    clamav_result["infected"] = True
                    clamav_result["status"] = "detected"
                    clamav_result["signature_name"] = proc.stdout.strip() or "ClamAV signature match"
                elif proc.returncode == 0:
                    clamav_result["status"] = "clean"
                else:
                    clamav_result["status"] = "error"
            except Exception as exc:
                clamav_result["status"] = f"error: {exc}"

        matched = bool(yara_matches or clamav_result["infected"])
        return {
            "matched": matched,
            "yara_matches": yara_matches,
            "clamav": clamav_result,
            "engine_status": self.get_engine_status(),
        }
