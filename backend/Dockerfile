FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data/downloads \
    COOKIE_FILE=/data/secrets/cookies.txt \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    TZ=UTC

WORKDIR /app

COPY requirements.txt ./

RUN apk add --no-cache ffmpeg ca-certificates tzdata \
    && pip install --no-cache-dir --no-compile -r requirements.txt \
    && addgroup -g 1000 -S appuser \
    && adduser -u 1000 -S -G appuser -h /home/appuser -s /sbin/nologin appuser \
    && mkdir -p /app/static /data/downloads/.tmp /data/secrets \
    && chmod 700 /data/secrets \
    && chown -R appuser:appuser /app /data

COPY --chown=appuser:appuser . ./

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3); sys.exit(0 if r.status == 200 else 1)"

CMD ["python3", "/app/app.py"]
