#!/usr/bin/env python
"""
scripts/generate_keys.py — Génère un fichier .env de dev avec des clés crypto.

Équivalent multi-plateforme de scripts/generate_keys.{ps1,sh}. Fonctionne sur
Windows (cmd, PowerShell), Linux, macOS dès lors que Python + cryptography
sont installés (i.e. après `pip install -r requirements/test.txt`).

Usage :
    python scripts/generate_keys.py            # crée .env si absent
    python scripts/generate_keys.py --force    # écrase un .env existant

⚠️  Le .env produit contient des SECRETS. Il est exclu par .gitignore.
    Ne jamais le commit, l'envoyer par email, ou le partager.
"""
from __future__ import annotations

import argparse
import secrets
import sys
from datetime import datetime
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Génère le .env de dev VoteSafe.")
    parser.add_argument(
        "--force", action="store_true", help="Écrase un .env existant."
    )
    args = parser.parse_args()

    # Localiser .env à la racine du projet (votesafe/.env), peu importe d'où
    # le script est lancé.
    project_root = Path(__file__).resolve().parent.parent
    env_path = project_root / ".env"

    if env_path.exists() and not args.force:
        print(f"[!] {env_path} existe déjà. Utiliser --force pour écraser.")
        return 1

    # Vérifier que cryptography est installé (sinon Fernet ne marche pas).
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        print(
            "[ERREUR] Le paquet 'cryptography' est introuvable.\n"
            "         Activez votre venv et lancez :\n"
            "           pip install -r requirements/test.txt"
        )
        return 2

    # ─── Génération des clés ──────────────────────────────────────────────
    # On utilise UNIQUEMENT `secrets` (CSPRNG OS) et la Fernet de la lib
    # `cryptography` — aucune source d'aléa faible (random.*) (règle n°6).
    print("[*] Génération des clés cryptographiques...")

    fernet_key = Fernet.generate_key().decode("ascii")  # 44 chars base64url
    pseudo_key = secrets.token_hex(32)                   # 64 chars hex (256 bits)
    session_key = secrets.token_hex(32)                  # 64 chars hex (256 bits)
    django_key = secrets.token_urlsafe(50)               # ≥ 50 chars urlsafe
    pg_password = secrets.token_urlsafe(24)              # ≥ 24 chars urlsafe

    # ─── Écriture du .env ─────────────────────────────────────────────────
    horodatage = datetime.now().strftime("%Y-%m-%d %H:%M")
    content = f"""# =============================================================================
# VoteSafe — .env GÉNÉRÉ AUTOMATIQUEMENT le {horodatage}
# NE JAMAIS COMMIT, NE JAMAIS PARTAGER. Régénérer avec :
#   python scripts/generate_keys.py --force
# =============================================================================

# --- Django ------------------------------------------------------------------
DJANGO_SETTINGS_MODULE=config.settings.base
DJANGO_SECRET_KEY={django_key}
DJANGO_DEBUG=True
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1

# --- PostgreSQL --------------------------------------------------------------
POSTGRES_DB=votesafe
POSTGRES_USER=votesafe
POSTGRES_PASSWORD={pg_password}
POSTGRES_HOST=localhost
POSTGRES_PORT=5432

# --- Redis -------------------------------------------------------------------
REDIS_URL=redis://localhost:6379/0

# --- Clés crypto (core/crypto.py) -------------------------------------------
VOTESAFE_PSEUDO_KEY={pseudo_key}
VOTESAFE_SESSION_KEY={session_key}
VOTESAFE_FIELD_KEY={fernet_key}

# --- EMAIL (SMTP reel — A REMPLIR) ------------------------------------------
# Voir .env.example pour la procedure Gmail (mot de passe d'application).
EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_HOST_USER=votre.adresse@gmail.com
EMAIL_HOST_PASSWORD=xxxxxxxxxxxxxxxx
EMAIL_USE_TLS=True
EMAIL_USE_SSL=False
DEFAULT_FROM_EMAIL=VoteSafe <votre.adresse@gmail.com>

# --- SMS (desactive par defaut tant que Twilio n'est pas configure) ---------
NOTIFICATIONS_SMS_ENABLED=False
SMS_BACKEND=console
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
TWILIO_FROM_NUMBER=
"""

    env_path.write_text(content, encoding="utf-8")

    print(f"[OK] {env_path} généré.\n")
    print("Rappels de sécurité :")
    print("  - Fichier exclu par .gitignore. Ne JAMAIS le commit.")
    print("  - Perte de VOTESAFE_PSEUDO_KEY = perte du lien éligibilité-vote.")
    print("  - Perte de VOTESAFE_FIELD_KEY = perte des données chiffrées.")
    print("  - En prod : utiliser HashiCorp Vault, pas un .env.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
