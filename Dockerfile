# ---- Stage 1: Builder ----
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --prefix=/install --no-cache-dir -r requirements.txt

# ---- Stage 2: Runtime ----
FROM python:3.11-slim AS runtime

# Security: non-root user
RUN groupadd --gid 1001 honeypot && \
    useradd --uid 1001 --gid honeypot --shell /bin/bash --create-home honeypot

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy source code
COPY --chown=honeypot:honeypot backend/ ./backend/
COPY --chown=honeypot:honeypot frontend/ ./frontend/
COPY --chown=honeypot:honeypot datasets/ ./datasets/
COPY --chown=honeypot:honeypot .env.example ./.env.example

# Create data directories owned by non-root user
RUN mkdir -p /app/data/chroma_db /app/logs && \
    chown -R honeypot:honeypot /app/data /app/logs

USER honeypot

# Expose FastAPI and SSH ports
EXPOSE 8000 2222

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/health')" || exit 1

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
