# 2. System Architecture

## 2.1 High-Level Architecture Diagram

```mermaid
flowchart LR
    User["User (Browser on Windows / Ubuntu)"] --> UI["React.js Frontend\n(Dashboard, Upload, History, Quarantine)"]
    UI -->|"HTTP REST API (JSON / Multipart)"| API["FastAPI Backend"]

    subgraph Backend["FastAPI Backend Services"]
        API --> Sec["Security Utility\n(Sanitize + SHA-256)"]
        Sec --> Feat["Static Feature Extractor\n(Read-Only Bytes, Never Executed)"]
        Feat --> ML["Random Forest Model\n(scikit-learn .joblib)"]
        ML -->|"Benign (Low Risk)"| Clean["Delete Temp Copy\n& Log Result"]
        ML -->|"Suspicious / High Risk"| Quar["Quarantine Manager\n(AES-256-GCM Encrypt + Lock)"]
    end

    Quar -->|"Encrypted .enc file"| Disk[("storage/quarantine/")]
    API <-->|"Scan Logs & Quarantine Metadata"| DB[("MongoDB")]
    Ubuntu["Ubuntu Linux Host / Shared Path"] -.->|"Safe Read-Only Access"| Feat
```

---

## 2.2 Component Breakdown (In Simple Terms)

### 1. React.js Frontend (`frontend/`)
- **What it does:** Provides a clean web dashboard where the user uploads files, views risk levels, inspects past scans, and manages quarantined files.
- **Key pages:**
  - **Dashboard:** Shows total scans, risk breakdown charts, and active quarantined items.
  - **Scan File:** Drag-and-drop upload area with instant progress and detailed scan report.
  - **Scan History:** Filterable table of all past scans and SHA-256 hashes.
  - **Quarantine Vault:** Lists isolated files with options to **Restore** (if false positive) or **Delete Permanently**.

### 2. Python FastAPI Backend (`backend/`)
- **What it does:** Acts as the traffic controller and security gatekeeper.
- **Responsibilities:**
  - Validates file size and sanitizes filenames.
  - Streams/reads the file in binary read-only mode (`"rb"`) to compute its **SHA-256** hash.
  - Extracts numerical static features (never executes the file).
  - Runs the Random Forest model to calculate a malware probability and risk level.
  - Encrypts suspicious files into `storage/quarantine/` using **AES-256-GCM**.
  - Saves and queries records in **MongoDB**.

### 3. Machine Learning Engine (`ml/`)
- **What it does:** Trains and serves a **Random Forest Classifier**.
- **Why Random Forest?**
  - Handles tabular numerical features (entropy, size, byte counts, header flags) very well.
  - Resistant to overfitting compared to a single decision tree.
  - Provides `predict_proba()` (a clear 0%–100% risk probability) and **feature importances** so we can explain *why* a file was flagged.

### 4. MongoDB Database
- **What it does:** Stores flexible JSON-like documents for scan history, quarantine records, and optional known-hash lookups.

### 5. Local Storage & Safe Ubuntu Access (`storage/`)
- `storage/uploads_temp/`: Temporary staging area during a scan; cleaned up immediately after scanning.
- `storage/quarantine/`: Stores AES-256-GCM encrypted files (`.enc`) with execute permissions stripped.
- `storage/safe_test_files/`: Holds harmless test files generated for demos and automated tests.

---

## 2.3 End-to-End Scan & Quarantine Flow

1. **Upload:** User selects a file in React and clicks **Scan**.
2. **Sanitize & Stage:** FastAPI generates a safe UUID filename (ignoring dangerous path characters) and saves it temporarily in `storage/uploads_temp/`.
3. **Hash:** FastAPI computes the **SHA-256** digest of the file.
4. **Static Feature Extraction:** FastAPI reads bytes safely (without running anything) to compute entropy, byte statistics, printable character ratio, and header/extension consistency.
5. **ML Prediction:** The Random Forest model outputs a probability score (e.g., `0.82` = 82% suspicious).
6. **Decision:**
   - **Low Risk (`Benign`):** Remove the temporary file from `uploads_temp/` and save the scan record in MongoDB.
   - **Medium / High / Critical Risk (`Suspicious` / `Malicious`):** Encrypt the file using **AES-256-GCM**, write `<uuid>.enc` to `storage/quarantine/`, lock file permissions (especially on Ubuntu Linux), delete the unencrypted temp file, and log both the scan record and quarantine record in MongoDB.
7. **Response:** FastAPI returns the result to React, which updates the Dashboard and Scan Results view.

---

## 2.4 Architectural Decisions to Confirm Before Coding

Before writing application code, please confirm these design choices:

1. **How should "Safe File Access from Ubuntu Linux" work?**
   - **Option A (Recommended for college demo):** The FastAPI backend itself is cross-platform (Windows + Ubuntu Linux). On Ubuntu, it enforces strict POSIX permissions (`chmod 0o400` / `0o000`), uses `pathlib` safely, and supports scanning a designated safe local Ubuntu folder (e.g., via an explicit allowlisted directory scan endpoint in addition to browser uploads).
   - **Option B:** Windows hosts the app and mounts/accesses an Ubuntu Linux folder over SSH/SFTP or WSL (`\\wsl$\Ubuntu\...`) in read-only mode.
2. **React Tooling:** Use **Vite + React** (fast, modern standard) or Create React App? *(Vite is recommended.)*
3. **ML Dataset Approach:** Start with a **clean synthetic + safe public tabular feature dataset** generated/prepared in `ml/scripts/` so you can train and test immediately without downloading risky binary archives? *(Recommended.)*
