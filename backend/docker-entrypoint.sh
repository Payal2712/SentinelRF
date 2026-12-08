#!/usr/bin/env sh
set -e

# Update ClamAV signatures in background on container startup when enabled
if [ "${AUTO_UPDATE_CLAMAV:-true}" = "true" ] && command -v freshclam >/dev/null 2>&1; then
    (freshclam --quiet || true) &
fi

exec uvicorn backend.app.main:app \
    --host 0.0.0.0 \
    --port "${PORT:-8000}" \
    --workers 1 \
    --limit-concurrency 16 \
    --timeout-keep-alive 15
