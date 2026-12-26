# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL=sqlite:////data/ave.db

WORKDIR /app

# /app stays root-owned and read-only for ave: the runtime user must
# not be able to rewrite the code it runs (a sandbox escape would
# otherwise persist). Only /data (state) is ave-writable; sandbox
# workspaces live in /tmp and PYTHONDONTWRITEBYTECODE is set, so
# nothing at runtime needs to write under /app.
RUN useradd --create-home --uid 10001 ave && mkdir -p /data \
    && chown ave:ave /data

COPY requirements.txt ./
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install -r requirements.txt

COPY app ./app
COPY docker-entrypoint.py ./
RUN chmod -R a-w /app && chmod -R a+rX /app

EXPOSE 8000
# Single healthcheck definition (Compose inherits it): start_period
# covers first-boot DB creation/migrations so depends_on does not
# flap. /health touches the database, not just the process.
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=4)"

# Entrypoint starts as root only to repair /data volume ownership,
# then drops to ave (Compose: cap_drop ALL + CHOWN/SETUID/SETGID).
ENTRYPOINT ["python", "docker-entrypoint.py"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--no-server-header", "--timeout-graceful-shutdown", "25", \
     "--limit-concurrency", "100"]
