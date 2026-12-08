# 1. Project Requirements Analysis

## 1.1 Problem Statement
Traditional antivirus tools rely heavily on known file signatures (exact matches of previously seen malware). When attackers modify even a single byte of a file, its cryptographic hash changes and signature-only scanners can miss it. At the same time, deleting suspicious files immediately can cause accidental data loss if a file was a false positive.

This project solves both problems in a safe educational system by:
1. Combining **SHA-256 hash checks** with a **Random Forest machine learning model** that analyzes static file characteristics.
2. Isolating suspicious files in an **AES-256-GCM encrypted quarantine vault** instead of executing or permanently deleting them right away.

---

## 1.2 Functional Requirements

| ID | Feature | Description |
| :--- | :--- | :--- |
| **FR-1** | **File Upload & Scanning** | Users can upload a file (e.g., `.txt`, `.py`, `.sh`, `.pdf`, `.exe` dummy, `.bin` test file) from the React UI to the FastAPI backend for static analysis. |
| **FR-2** | **SHA-256 Fingerprinting** | The backend computes the file's SHA-256 hash immediately upon upload to uniquely identify the file and detect previously scanned duplicates. |
| **FR-3** | **ML Malware Detection** | A static feature extractor reads raw bytes safely (without executing the file) and feeds numerical features into a trained Random Forest classifier. |
| **FR-4** | **Scan Results & Risk Level** | The system returns a verdict (`Benign`, `Suspicious`, or `Malicious`), confidence percentage, risk level (`Low`, `Medium`, `High`, `Critical`), and key reasons/features that triggered the score. |
| **FR-5** | **Encrypted Quarantine** | If a file crosses the suspicion threshold (e.g., `Medium` or higher), it is encrypted with **AES-256-GCM**, stored as a locked `.enc` file in `storage/quarantine/`, and removed from `storage/uploads_temp/`. Users can later **Restore** (decrypt safely) or **Permanently Delete** it. |
| **FR-6** | **Scan History** | All scan events are stored in MongoDB and searchable/filterable in the UI by filename, hash, risk level, or date. |
| **FR-7** | **Analytics Dashboard** | Displays summary cards (total scans, benign vs. suspicious counts, quarantined files) and visual charts (risk distribution, recent scan activity). |
| **FR-8** | **Safe Ubuntu Linux File Access** | Supports scanning local/shared files and locking quarantined files safely on Ubuntu Linux using read-only binary access, sanitized paths, and non-executable POSIX file permissions. |

---

## 1.3 Non-Functional Requirements

- **Safety (Critical):** The backend must **never** execute, evaluate, or dynamically run uploaded files (`os.system`, `subprocess`, `exec`, `eval` on uploaded content are strictly forbidden).
- **Security:**
  - Filenames must be sanitized to prevent path traversal attacks (e.g., `../../etc/passwd`).
  - Maximum upload size limits must be enforced to prevent memory or disk exhaustion.
  - Quarantined files must be unreadable/unexecutable at rest via AES-256-GCM encryption and restrictive OS permissions.
- **Scalability:** Clear separation between `frontend/`, `backend/`, and `ml/` allows upgrading the ML model or UI independently.
- **Reliability:** Scan metadata in MongoDB must stay synchronized with encrypted files on disk (quarantine entries track exact file status).
- **Usability:** Risk levels and actions are presented in plain, understandable language with clear visual badges.

---

## 1.4 Safety Policy for Testing & Datasets

- **No Real Malware:** Never download, store, or upload live viruses, ransomware, trojans, or real exploit payloads on the development machine or in this repository.
- **Safe Test Artifacts Only:** Use harmless test generators (e.g., high-entropy random byte files, benign scripts with dummy keywords, or standard harmless test strings) stored in `storage/safe_test_files/` to verify detection and quarantine workflows.
- **Safe ML Training Data:** Train the Random Forest model using synthetic feature datasets or publicly available **tabular feature CSVs** (numbers describing files, not executable malware binaries).
