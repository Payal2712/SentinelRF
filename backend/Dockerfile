# Threat Protection Backend Docker Image (FastAPI + EMBER PE ML + YARA + ClamAV)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MALLOC_ARENA_MAX=2 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    JOBLIB_MULTIPROCESSING=0 \
    WEB_CONCURRENCY=1 \
    APP_ENV=production \
    DEBUG=false \
    QUARANTINE_STORAGE_BACKEND=mongodb \
    AUTO_UPDATE_CLAMAV=true

WORKDIR /app

# Install ClamAV scanner and freshclam signature updater
RUN apt-get update && apt-get install -y --no-install-recommends \
    clamav \
    clamav-freshclam \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root runtime user and prepare ClamAV DB directory
RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /var/lib/clamav /var/log/clamav \
    && chown -R appuser:appuser /var/lib/clamav /var/log/clamav

COPY ml/requirements.txt ./ml/requirements.txt
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r ml/requirements.txt -r backend/requirements.txt

COPY ml/ ./ml/
COPY backend/ ./backend/
RUN mkdir -p /app/storage/uploads_temp /app/storage/quarantine /app/storage/restored /app/storage/analysis_copies /app/storage/safe_test_files \
    && chmod +x /app/backend/docker-entrypoint.sh \
    && chown -R appuser:appuser /app

# Attempt initial ClamAV signature download during build (non-fatal if mirror rate-limited)
RUN freshclam --quiet || true

USER appuser

EXPOSE 8000
ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
