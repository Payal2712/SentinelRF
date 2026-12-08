# FastAPI Backend — Threat Protection

> [!IMPORTANT]
> **Static Analysis Only:** Uploaded, local, and URL-fetched files are opened strictly in binary read-only mode (`"rb"`) and are **never executed**.

---

## Implemented Modules

1. **Core Config & Security (`app/core/config.py`, `app/core/security.py`):**
   - Environment-driven configuration (`APP_ENV=production` disables `DEBUG` and enforces a non-empty 32-byte `QUARANTINE_ENCRYPTION_KEY`).
   - **SHA-256** streaming file hashing (`compute_sha256_file`).
   - **AES-256-GCM** authenticated encryption (`QuarantineCrypto`) with random 12-byte nonce per file and metadata-bound AAD (`quarantine_id:sha256`).
   - Filename sanitization (`sanitize_filename`), path traversal & symlink blocking (`resolve_safe_path`), and non-executable POSIX permissions (`0o600` temp, `0o400` local quarantine).
2. **Schemas & Database (`app/schemas/models.py`, `app/db/repository.py`):**
   - Pydantic v2 schemas and MongoDB Atlas / local MongoDB persistence (`scan_history`, `quarantine_vault`, and GridFS `quarantine_blobs`).
3. **Services (`app/services/`):**
   - `ml_service.py`: Safely reads bytes and runs the Random Forest predictor.
   - `quarantine_service.py`: Encrypts suspicious files into MongoDB GridFS (cloud) or `storage/quarantine/` (local), verifies GCM tag + SHA-256 on restore, and never exposes host filesystem paths in API responses.
   - `scan_service.py`: Orchestrates staged uploads, safe local directory scans, and SSRF-protected URL scans with guaranteed `finally` temp cleanup.
4. **REST API (`app/main.py`, `app/api/routes/`):**
   - `GET /api/health`
   - `POST /api/scan/upload`, `POST /api/scan/url`, `POST /api/scan/local`, `GET /api/scan/safe-files`
   - `GET /api/history`, `GET /api/history/{scan_id}`
   - `GET /api/quarantine`, `POST /api/quarantine/{quarantine_id}/restore`, `DELETE /api/quarantine/{quarantine_id}`
   - `GET /api/dashboard/stats`
