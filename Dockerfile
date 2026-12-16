# ── Build stage ──────────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

# uv for fast dependency install
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

WORKDIR /app

# Copy dependency manifests first for layer caching
COPY pyproject.toml uv.lock README.md ./

# Install dependencies into an isolated venv (no editable install yet)
RUN uv sync --frozen --no-install-project --no-dev

# Copy source and install the project itself
COPY src/ ./src/
COPY compliance/ ./compliance/
COPY monitor/ ./monitor/
COPY schemas/ ./schemas/
RUN uv sync --frozen --no-dev

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM python:3.12-slim

# Install git — required for GitHub repository scanning
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the populated venv and source from builder
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src
COPY --from=builder /app/compliance /app/compliance
COPY --from=builder /app/monitor /app/monitor
COPY --from=builder /app/schemas /app/schemas

# Make venv the active Python
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Railway injects PORT; default to 8000
ENV PORT=8000

EXPOSE ${PORT}

CMD ["sh", "-c", "uvicorn quantumshield.api.app:app --host 0.0.0.0 --port ${PORT}"]
