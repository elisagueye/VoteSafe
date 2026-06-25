"""
config/settings/test.py — Réglages pour pytest.

Utilise PostgreSQL aussi en test (règle métier : pas de SQLite, on veut
les mêmes contraintes que la prod, notamment pour la RLS du Sprint 1).
La base de test est créée et détruite par pytest-django.
"""
from __future__ import annotations

import os
from pathlib import Path

# Charger .env AVANT toute valeur par défaut — ainsi le mot de passe Postgres
# du dev local est utilisé pour les tests d'intégration (le test DB est créé
# avec le même rôle).
try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")
except ImportError:
    pass

# Valeurs par défaut applicables UNIQUEMENT si .env est absent (ex. CI).
os.environ.setdefault("DJANGO_SECRET_KEY", "test-secret-key-do-not-use-in-production")
os.environ.setdefault("POSTGRES_PASSWORD", "test")

from .base import *  # noqa: F401,F403,E402

DEBUG = False

# Cache local (pas besoin de Redis pour la majorité des tests unitaires).
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    }
}
SESSION_ENGINE = "django.contrib.sessions.backends.db"

# bcrypt à 12 rounds est lent (~250ms) → en test on permet aux fixtures
# d'utiliser un hasher rapide pour les comptes Django classiques.
# ATTENTION : les tests de core/crypto utilisent toujours le vrai bcrypt
# (pour vérifier la propriété "rounds >= 12").
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",  # rapide, tests seulement
]

# Base de données de test — PostgreSQL si disponible, sinon SQLite en fallback
# pour les environnements CI minimaux. La logique critique (RLS audit) sera
# testée explicitement contre PostgreSQL.
if os.environ.get("VOTESAFE_TEST_USE_SQLITE", "0") == "1":
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": ":memory:",
        }
    }
