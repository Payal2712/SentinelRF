# Threat Protection — AI-Powered Threat Protection System

An AI-powered static threat detection and quarantine platform built with **React.js + Vite**, **Python FastAPI**, **Random Forest (`scikit-learn`)**, **MongoDB**, **SHA-256** file fingerprinting, and **AES-256-GCM** authenticated encryption.

> [!IMPORTANT]
> **Safety Notice:** Built strictly for static file inspection and defensive security workflows. **Never upload or test real malware files.** Uploaded and downloaded files are inspected strictly in binary read-only mode (`"rb"`) and are never executed.

---

## Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend** | React.js + Vite | Threat Protection Dashboard, File & URL Scanner, History, Quarantine Vault |
| **Backend** | Python FastAPI | REST API, SSRF-protected URL fetcher, static feature extractor, security layer |
| **Machine Learning** | Random Forest (`scikit-learn`) | Static classification (`Benign`, `Suspicious`, `Malicious`) with risk probability |
| **Database & Blob Store** | MongoDB / MongoDB Atlas | Scan history, quarantine metadata, and persistent GridFS encrypted quarantine blobs |
| **Security** | SHA-256 & AES-256-GCM | Integrity verification and authenticated encryption for quarantined files |

---

## Core Features

1. **Threat Protection Dashboard:** Displays live scan totals, benign vs. threat counts, active quarantined files, risk distribution, and recent scans.
2. **File Upload Scanner:** Supports `PDF`, `DOC`, `DOCX`, `TXT`, `JPG`, `JPEG`, `PNG`, and `ZIP` with upload progress, SHA-256 hash, ML probability, and risk level.
3. **URL Download Scanner:** Safely fetches public `http://` / `https://` links with SSRF protection (blocking private, loopback, and link-local IPs), redirect validation, and size caps.
4. **Encrypted Quarantine Vault:** Suspicious files are encrypted with **AES-256-GCM** (persisted in MongoDB GridFS in cloud mode or locked non-executably on disk locally) with safe **Restore** (SHA-256 verified) and **Delete** actions.
5. **Scan History:** Searchable and filterable audit log of all scans.

---

## Documentation Index

1. [Requirements Analysis](docs/01_requirements_analysis.md)
2. [System Architecture](docs/02_system_architecture.md)
3. [Security & Quarantine Design](docs/03_security_and_quarantine.md)
4. [ML & Database Design](docs/04_ml_and_database_design.md)
5. [Cloud Deployment Guide (MongoDB Atlas + Render + Vercel)](docs/05_deployment_guide.md)

---

## Local Quick Start

```powershell
# 1. Backend
.\.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000

# 2. Frontend (second terminal)
cd frontend
npm install
npm run dev
```

Run tests:
```powershell
.\.venv\Scripts\python.exe -m pytest ml/tests backend/tests -v
cd frontend; npm test; npm run build
```
