# 4. Machine Learning & Database Design

## 4.1 Random Forest Pipeline (Static Analysis Only)

Our Random Forest model classifies files using **safe static features** extracted purely by inspecting raw file bytes and metadata—never by running the file.

### Planned Static Feature Set (Initial Version)

| Feature Name | Description (Simple Explanation) | Why It Matters |
| :--- | :--- | :--- |
| `file_size_bytes` | Total size of the file in bytes | Extremely tiny droppers or unusually padded binaries often deviate from normal patterns |
| `shannon_entropy` | Randomness of bytes (0.0 to 8.0) | Packed, obfuscated, or encrypted payloads usually have high entropy (> 7.0) |
| `printable_ascii_ratio` | Fraction of bytes that are readable text characters | Plain text/source files score high; compiled/obfuscated binaries score lower |
| `null_byte_ratio` | Fraction of `0x00` bytes | Helps distinguish structured binaries/padding from plain text or packed data |
| `high_byte_ratio` | Fraction of bytes `>= 0x80` | High non-ASCII byte density often indicates binary or compressed content |
| `unique_byte_count` | Number of distinct byte values (0–256) | Measures byte diversity |
| `header_mismatch` | Whether magic bytes match the file extension (0 or 1) | Example: an executable header (`MZ` or `\x7fELF`) disguised with a `.txt` or `.pdf` extension |
| `suspicious_string_count` | Count of static indicator tokens (e.g., obfuscation/shell keywords) | Static heuristic signal combined with byte features |

> [!NOTE]
> The exact feature list can be expanded cleanly later (for example, adding PE/ELF section metadata) as long as the same feature extraction function is used during both training (`ml/scripts/`) and live prediction (`backend/app/services/`).

---

## 4.2 Risk Level Mapping

The Random Forest model outputs a probability $p \in [0.0, 1.0]$ representing the likelihood that the file is malicious/suspicious.

| Probability Range | Risk Level | Verdict | Default System Action |
| :--- | :--- | :--- | :--- |
| `0.00 – 0.29` | **Low** | `Benign` | Mark safe, delete temp upload, log scan |
| `0.30 – 0.59` | **Medium** | `Suspicious` | **Quarantine** (encrypt with AES-256-GCM), alert user |
| `0.60 – 0.84` | **High** | `Malicious` | **Quarantine** immediately, highlight high risk |
| `0.85 – 1.00` | **Critical** | `Malicious` | **Quarantine** immediately, flag as critical threat |

---

## 4.3 Safe Dataset Strategy

Because real malware binaries must **not** be stored or executed in this project:
1. **Harmless Synthetic Dataset (`ml/scripts/`):** Generate a balanced, realistic tabular dataset of static features representing benign documents/scripts vs. suspicious high-entropy/header-mismatched patterns.
2. **Optional Public Tabular Feature CSVs:** If desired later, numeric feature datasets (CSV files containing pre-extracted features only—never executable binaries) can be placed in `ml/datasets/raw/` to retrain and benchmark the Random Forest model.
3. **Model Artifacts (`ml/models/`):** Trained model saved via `joblib` (e.g., `random_forest_model.joblib`) alongside a `model_metadata.json` file recording feature order, accuracy, precision, recall, F1-score, and training date.

---

## 4.4 MongoDB Database Design

Database name (suggested): `threat_protection`

### Collection 1: `scan_history`
Stores one document per file scan.

```json
{
  "_id": "ObjectId(...)",
  "scan_id": "uuid-string",
  "original_filename": "sample_test.bin",
  "file_extension": ".bin",
  "file_size_bytes": 4096,
  "sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "ml_probability": 0.84,
  "risk_level": "High",
  "verdict": "Malicious",
  "action_taken": "QUARANTINED",
  "quarantine_id": "uuid-string-or-null",
  "features_summary": {
    "shannon_entropy": 7.82,
    "header_mismatch": 1,
    "printable_ascii_ratio": 0.14
  },
  "source_os": "ubuntu-linux",
  "scanned_at": "2026-12-05T10:30:00Z"
}
```

### Collection 2: `quarantine_vault`
Tracks every file currently or previously placed into encrypted quarantine.

```json
{
  "_id": "ObjectId(...)",
  "quarantine_id": "uuid-string",
  "scan_id": "uuid-string",
  "original_filename": "sample_test.bin",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "encrypted_filename": "uuid-string.enc",
  "encryption_algorithm": "AES-256-GCM",
  "risk_level": "High",
  "status": "QUARANTINED",
  "quarantined_at": "2026-12-05T10:30:00Z",
  "updated_at": "2026-12-05T10:30:00Z"
}
```

*Valid `status` values:* `QUARANTINED`, `RESTORED`, `DELETED`.

### Recommended MongoDB Indexes
- `scan_history`: index on `scanned_at` (descending), `sha256`, and `risk_level` for fast dashboard queries and history filtering.
- `quarantine_vault`: unique index on `quarantine_id` and index on `status`.
