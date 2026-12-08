"""Application configuration with cross-platform Windows, Ubuntu Linux, and Cloud settings."""

from __future__ import annotations

import logging
import platform
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List, Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_PLACEHOLDER_KEY_PREFIXES = ("replace-with-", "changeme", "your-")
_CONFIG_LOGGER = logging.getLogger("uvicorn.error")


def _clean_env_str(value: str) -> str:
    """Strip whitespace and accidental matching wrapping quotes from pasted env vars."""
    cleaned = (value or "").strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        cleaned = cleaned[1:-1].strip()
    return cleaned


class Settings(BaseSettings):
    """Centralized settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Threat Protection — AI-Powered Threat Protection System"
    app_env: str = "development"
    debug: bool = False

    # Authentication & rate limiting
    auth_secret_key: str = ""
    access_token_expire_minutes: int = Field(default=120, ge=5, le=1440)
    rate_limit_per_minute: int = Field(default=120, ge=1, le=5000)

    # Optional seeded admin account (only created if both env vars are explicitly provided)
    bootstrap_admin_username: str = ""
    bootstrap_admin_password: str = ""

    # MongoDB settings (set MONGODB_URI to your MongoDB Atlas SRV URI in production)
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db_name: str = "threat_protection"

    # 32-byte AES-256-GCM key (64 hex chars or base64).
    # Must be provided via QUARANTINE_ENCRYPTION_KEY in production.
    quarantine_encryption_key: str = ""

    # Quarantine storage mode:
    # - "auto": uses MongoDB GridFS with MongoRepository, local disk with InMemoryRepository
    # - "mongodb": stores encrypted .enc blobs inside MongoDB GridFS (persists across ephemeral cloud restarts)
    # - "local": stores encrypted .enc files under storage/quarantine/
    quarantine_storage_backend: Literal["auto", "local", "mongodb"] = "auto"

    # Safe upload & local scan limits
    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1024)
    storage_root: Path = PROJECT_ROOT / "storage"
    allowed_scan_dir: Path = PROJECT_ROOT / "storage" / "safe_test_files"

    # Phase 2 EMBER 2018 PE ML artifacts (read-only integration)
    ml_model_path: Path = PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib"
    ml_metadata_path: Path = PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json"

    # CORS origins for React Vite dev server and deployed Vercel domain(s)
    cors_origins: str = "https://sentinel-rf.vercel.app,http://localhost:5173,http://127.0.0.1:5173"

    @model_validator(mode="after")
    def _enforce_environment_security(self) -> "Settings":
        env = self.app_env.strip().lower()
        key = _clean_env_str(self.quarantine_encryption_key)
        auth_key = _clean_env_str(self.auth_secret_key)
        self.mongodb_uri = _clean_env_str(self.mongodb_uri)
        self.mongodb_db_name = _clean_env_str(self.mongodb_db_name) or "threat_protection"
        self.cors_origins = _clean_env_str(self.cors_origins)

        if env == "production":
            # Never allow debug mode in production.
            self.debug = False
            if not self.mongodb_uri or "localhost" in self.mongodb_uri.lower() or "127.0.0.1" in self.mongodb_uri:
                _CONFIG_LOGGER.warning(
                    "MONGODB_URI is empty or targets localhost in production; Atlas connection will fail."
                )
            if not key or key.lower().startswith(_PLACEHOLDER_KEY_PREFIXES):
                raise ValueError(
                    "QUARANTINE_ENCRYPTION_KEY must be set to a valid 32-byte key in production."
                )
            if not auth_key or auth_key.lower().startswith(_PLACEHOLDER_KEY_PREFIXES) or len(auth_key) < 32:
                raise ValueError(
                    "AUTH_SECRET_KEY must be set to a strong secret (>= 32 chars) in production."
                )
        else:
            if not key or key.lower().startswith(_PLACEHOLDER_KEY_PREFIXES):
                self.quarantine_encryption_key = secrets.token_hex(32)
            if not auth_key or auth_key.lower().startswith(_PLACEHOLDER_KEY_PREFIXES):
                self.auth_secret_key = secrets.token_hex(32)

        return self

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def uploads_temp_dir(self) -> Path:
        return self.storage_root / "uploads_temp"

    @property
    def quarantine_dir(self) -> Path:
        return self.storage_root / "quarantine"

    @property
    def restored_dir(self) -> Path:
        return self.storage_root / "restored"

    @property
    def safe_test_files_dir(self) -> Path:
        return self.storage_root / "safe_test_files"

    @property
    def cors_origins_list(self) -> List[str]:
        origins: List[str] = []
        for raw in self.cors_origins.split(","):
            cleaned = _clean_env_str(raw).rstrip("/")
            if not cleaned:
                continue
            if cleaned == "*":
                _CONFIG_LOGGER.warning(
                    "Ignoring wildcard '*' in CORS_ORIGINS because credentialed CORS requires explicit origins."
                )
                continue
            if cleaned not in origins:
                origins.append(cleaned)

        # Always permit the deployed SentinelRF production frontend origin explicitly.
        if "https://sentinel-rf.vercel.app" not in origins:
            origins.insert(0, "https://sentinel-rf.vercel.app")
        return origins

    def ensure_runtime_directories(self) -> None:
        """Create required storage directories safely if they do not exist."""
        for directory in (
            self.uploads_temp_dir,
            self.quarantine_dir,
            self.restored_dir,
            self.safe_test_files_dir,
            self.allowed_scan_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def detect_host_os() -> str:
    """Return a readable OS identifier (e.g., ubuntu-linux, linux, windows)."""
    system = platform.system().lower()
    if system == "linux":
        try:
            os_release = Path("/etc/os-release")
            if os_release.is_file() and "ubuntu" in os_release.read_text(encoding="utf-8", errors="ignore").lower():
                return "ubuntu-linux"
        except OSError:
            pass
        return "linux"
    return system


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    settings = Settings()
    settings.ensure_runtime_directories()
    return settings
