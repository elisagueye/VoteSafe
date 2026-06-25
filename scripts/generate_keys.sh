#!/usr/bin/env bash
# =============================================================================
# generate_keys.sh — Equivalent Linux/Mac de generate_keys.ps1.
# Usage : bash scripts/generate_keys.sh [--force]
# =============================================================================
set -euo pipefail

FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_PATH="${SCRIPT_DIR}/../.env"
ENV_EXAMPLE="${SCRIPT_DIR}/../.env.example"

if [[ -f "$ENV_PATH" && "$FORCE" -eq 0 ]]; then
    echo ".env existe deja. Utilisez --force pour ecraser." >&2
    exit 1
fi

command -v python >/dev/null 2>&1 || { echo "Python introuvable." >&2; exit 1; }

FERNET=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
PSEUDO=$(python -c "import secrets; print(secrets.token_hex(32))")
SESSION=$(python -c "import secrets; print(secrets.token_hex(32))")
DJANGO_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(50))")
PG_PASS=$(python -c "import secrets; print(secrets.token_urlsafe(24))")

sed \
  -e "s|^DJANGO_SECRET_KEY=.*|DJANGO_SECRET_KEY=${DJANGO_KEY}|" \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" \
  -e "s|^VOTESAFE_PSEUDO_KEY=.*|VOTESAFE_PSEUDO_KEY=${PSEUDO}|" \
  -e "s|^VOTESAFE_FIELD_KEY=.*|VOTESAFE_FIELD_KEY=${FERNET}|" \
  -e "s|^VOTESAFE_SESSION_KEY=.*|VOTESAFE_SESSION_KEY=${SESSION}|" \
  "$ENV_EXAMPLE" > "$ENV_PATH"

echo "OK : .env genere."
echo "Verifiez que .env est bien dans .gitignore."
