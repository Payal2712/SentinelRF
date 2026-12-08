# 5. Cloud Deployment Guide (Threat Protection)

This guide covers deploying **Threat Protection — AI-Powered Threat Protection System** online so it works through one public HTTPS URL on Windows 11, Ubuntu Linux, and mobile browsers without installing Python, MongoDB, or ClamAV on end-user machines:

- **Database & Encrypted Blob Store:** MongoDB Atlas (M0 Free Tier) with GridFS (`quarantine_blobs` and `analysis_blobs`)
- **Backend API (Docker):** Render (or Railway) using `backend/Dockerfile` (Python 3.12 + `pefile` + `pypdf` + `oletools` + `yara-python` + `clamav` + `freshclam`)
- **Frontend UI:** Vercel (or Netlify)

---

## Step 1: Set Up MongoDB Atlas

1. Create a free M0 cluster in [MongoDB Atlas](https://www.mongodb.com/cloud/atlas).
2. Create a database user with read/write permissions.
3. Under **Network Access**, allow access from Render/Railway (`0.0.0.0/0` for dynamic cloud IPs).
4. Copy the SRV connection string (`mongodb+srv://<user>:<password>@<cluster>/?retryWrites=true&w=majority`).

---

## Step 2: Deploy FastAPI Docker Backend (Render)

1. Push this repository to GitHub (excluding `.env` and `storage/` runtime artifacts).
2. In [Render](https://render.com), choose **New → Blueprint** (uses `render.yaml`) or **New → Web Service (Docker)** pointing to `backend/Dockerfile`.
3. Set these **Environment Variables** in Render (never commit secrets in code):
   - `APP_NAME` = `Threat Protection — AI-Powered Threat Protection System`
   - `APP_ENV` = `production`
   - `DEBUG` = `false`
   - `QUARANTINE_STORAGE_BACKEND` = `mongodb`
   - `AUTO_UPDATE_CLAMAV` = `true`
   - `MONGODB_DB_NAME` = `threat_protection`
   - `MONGODB_URI` = `<your-mongodb-atlas-uri>`
   - `QUARANTINE_ENCRYPTION_KEY` = `<64-char hex key from: python -c "import secrets; print(secrets.token_hex(32))">`
   - `AUTH_SECRET_KEY` = `<secret >= 32 chars from: python -c "import secrets; print(secrets.token_urlsafe(48))">`
   - `CORS_ORIGINS` = `https://<your-vercel-app>.vercel.app`
4. Verify `https://<your-render-service>.onrender.com/api/health`.

> [!NOTE]
> **ClamAV on Free Cloud Tiers:** `backend/Dockerfile` installs `clamav` and `clamav-freshclam` and attempts signature updates at build & startup (`AUTO_UPDATE_CLAMAV=true`). Note that ClamAV signature databases require ~1 GB RAM during active `clamscan` execution; on a 512 MB free container, `clamscan` may be memory-constrained while YARA, EMBER PE ML, and structural analyzers run with low RAM. `/api/health` reports live ClamAV status and database age honestly.

---

## Step 3: Deploy React + Vite Frontend (Vercel)

1. Run `vercel login` (or import the GitHub repo in [Vercel](https://vercel.com) with Root Directory `frontend`).
2. Set Vercel Environment Variable:
   - `VITE_API_BASE_URL` = `https://<your-render-service>.onrender.com/api`
3. Deploy and verify `https://<your-vercel-app>.vercel.app`.
4. Ensure `CORS_ORIGINS` on Render includes that exact Vercel HTTPS URL.
