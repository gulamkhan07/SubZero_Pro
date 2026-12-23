FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    HOST=0.0.0.0 \
    PORT=5000

WORKDIR /app

# Install runtime utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Create non-root runtime user
RUN groupadd --system subzero && useradd --system --gid subzero --create-home subzero

# Install python dependencies (+ gunicorn WSGI server for containerized execution)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt "gunicorn>=22,<24"

# Copy application source (restricted by .dockerignore)
COPY --chown=subzero:subzero . .

# Create writable runtime directory for SQLite history store and intel cache
RUN mkdir -p /app/.runtime && chown -R subzero:subzero /app/.runtime

USER subzero

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://127.0.0.1:5000/ || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "16", "--timeout", "120", "app:app"]
