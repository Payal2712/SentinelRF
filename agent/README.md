# Threat Protection — Windows Local Protection Agent

The **Windows Local Protection Agent** (`windows_agent.py`) is an optional, lightweight Windows client for users who want verified local deletion of original files from folders like `Downloads` or `Desktop` after cloud AES-256-GCM quarantine and SHA-256 verification.

> [!NOTE]
> **Ubuntu & Browser Users Do Not Need This Agent:**
> The Threat Protection web application works directly in any browser on Windows, Ubuntu Linux, macOS, and mobile devices without installing this agent. Normal browsers intentionally prevent websites from deleting local files; only this explicit Windows CLI agent can delete a local original file after user confirmation and verified quarantine proof.

---

## Safety Guarantees
- Never executes scanned or restored files.
- Refuses to scan drive roots (`C:\`, `D:\`) or system directories (`C:\Windows`, `C:\Program Files`, `C:\ProgramData`).
- Blocks symbolic links and path traversal.
- Requires **explicit confirmation** (`y/N`) before verifying cloud quarantine and deleting the local original.
- Never deletes the original file if upload, AES-256-GCM encryption, GridFS storage, or SHA-256 verification fails.
- Writes restricted audit logs to `agent/logs/agent_audit.jsonl`.

---

## Installation (Windows)

```powershell
# Run from project root or agent/ folder
.\agent\install_agent.ps1
```

Or manually:
```powershell
python -m venv agent\.venv
.\agent\.venv\Scripts\pip install -r agent\requirements.txt
```

## Usage

```powershell
# Scan a single file (e.g., in Downloads)
.\agent\.venv\Scripts\python.exe agent\windows_agent.py `
  --api-url https://your-backend.onrender.com/api `
  --username your_user `
  scan-file --path "$env:USERPROFILE\Downloads\sample.pdf"

# Scan an explicitly authorized folder
.\agent\.venv\Scripts\python.exe agent\windows_agent.py `
  --api-url https://your-backend.onrender.com/api `
  --username your_user `
  scan-folder --folder "$env:USERPROFILE\Downloads"

# Restore a quarantined file safely to a chosen folder
.\agent\.venv\Scripts\python.exe agent\windows_agent.py `
  --api-url https://your-backend.onrender.com/api `
  --username your_user `
  restore --quarantine-id <id> --dest-dir "$env:USERPROFILE\Desktop\Restored"
```

## Updating & Uninstalling

- **Update:** Pull the latest files and re-run `.\agent\install_agent.ps1`.
- **Uninstall:** Run `.\agent\uninstall_agent.ps1` (removes `agent\.venv` cleanly while preserving or optionally deleting `agent\logs`).
