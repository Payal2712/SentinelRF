# 3. Security, Encryption & Ubuntu Linux Safe Access Design

This document explains the security mechanisms used in the project in simple, practical terms.

---

## 3.1 SHA-256 File Hashing

### What is it?
SHA-256 creates a unique 64-character hexadecimal "digital fingerprint" for any file based on its exact bytes.

### Why we use it:
1. **Unique Identification:** Two identical files always produce the exact same SHA-256 hash, even if someone renames `report.txt` to `urgent.exe`.
2. **Integrity Verification:** When a quarantined file is later restored, we re-compute its SHA-256 hash and compare it against the original hash stored in MongoDB to prove the file was not corrupted or tampered with.
3. **Fast Re-Scan Check:** MongoDB can index the `sha256` field to show whether a file has been scanned before.

---

## 3.2 AES-256-GCM Quarantine Encryption

### Why encrypt quarantined files instead of just moving them?
Simply moving a suspicious file into another folder still leaves it intact on disk—someone (or another program) could accidentally open or execute it. Encrypting it scrambles its bytes completely so it **cannot run** and **cannot be parsed** by any OS tool while in quarantine.

### Why AES-256-GCM specifically?
- **AES-256:** Strong 256-bit symmetric encryption standard.
- **GCM (Galois/Counter Mode):** Provides **Authenticated Encryption**. In addition to hiding the file contents, GCM produces an authentication tag (`tag`) that automatically detects if anyone modified or corrupted the encrypted `.enc` file on disk.

### How a quarantined file is stored:
1. Generate a fresh random **12-byte (96-bit) Nonce / IV** for every quarantined file (never reuse a nonce with the same key).
2. Encrypt the raw bytes with the 32-byte AES-256 master key (loaded from an environment variable `QUARANTINE_ENCRYPTION_KEY`, never hardcoded in source code).
3. Store `[12-byte Nonce] + [Ciphertext + 16-byte GCM Tag]` (or store nonce/tag metadata alongside the `.enc` file) in `storage/quarantine/<quarantine_id>.enc`.
4. Immediately delete the plaintext temporary file from `storage/uploads_temp/`.

### Quarantine Lifecycle Actions:
- **Quarantine (Automatic or Manual):** File is encrypted -> temp file deleted -> MongoDB status set to `QUARANTINED`.
- **Restore:** Only allowed upon explicit user confirmation -> backend decrypts with AES-256-GCM, verifies GCM tag + original SHA-256 hash, saves to a safe restore location, and updates MongoDB status to `RESTORED`.
- **Permanent Delete:** Removes the `.enc` file from `storage/quarantine/` and marks the MongoDB record as `DELETED` (preserving audit history).

---

## 3.3 Safe File Access from Ubuntu Linux

When running on or accessing files from **Ubuntu Linux**, the system applies defense-in-depth rules so suspicious files can never execute or escape allowed folders:

1. **Read-Only Binary Inspection:**
   - Files are opened exclusively with Python `open(path, "rb")`.
   - No shell commands (`bash`, `sh`, `chmod +x`, `subprocess`, `exec`) are ever invoked on user files.
2. **Restrictive POSIX Permissions on Ubuntu:**
   - Any file staged for scanning is stripped of execute bits (`0o600`: owner read/write only, no execute).
   - Once encrypted in `storage/quarantine/`, permissions are locked down (`0o400`: owner read-only, no write, no execute—or `0o000` when idle until restore/delete).
3. **Strict Path Traversal Protection:**
   - Every filename from the user is sanitized (`os.path.basename` + UUID naming) so inputs like `../../home/user/.ssh/id_rsa` cannot read or overwrite arbitrary Ubuntu system files.
   - If scanning a local Ubuntu directory is enabled, paths must resolve (`Path.resolve()`) strictly inside an explicitly configured allowlist directory (e.g., `ALLOWED_SCAN_DIR`), rejecting symlinks pointing outside.
4. **Cross-Platform Path Handling:**
   - All file paths use Python `pathlib.Path` rather than hardcoded `\` or `/` strings, ensuring seamless behavior across Windows development and Ubuntu Linux deployment.
