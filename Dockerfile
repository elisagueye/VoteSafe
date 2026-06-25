# =============================================================================
# Dockerfile — Image production VoteSafe (utilisée Sprint 4+)
# Sprint 0 : présent pour la complétude, ne sera buildé qu'au Sprint 4.
# =============================================================================
FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Dépendances système minimales (libpq pour psycopg).
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur non-root.
RUN useradd --create-home --shell /bin/bash votesafe

WORKDIR /app
COPY requirements/ ./requirements/
RUN pip install -r requirements/production.txt

COPY --chown=votesafe:votesafe . .

USER votesafe

EXPOSE 8000

# Gunicorn avec workers sync (Django sync) ; reverse proxy nginx en amont.
CMD ["gunicorn", "config.wsgi:application", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "4", \
     "--access-logfile", "-", \
     "--error-logfile", "-"]
