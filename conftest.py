"""
conftest.py — Configuration pytest globale pour VoteSafe.

Injecte des clés cryptographiques DE TEST UNIQUEMENT au démarrage de la
suite pytest. Ces clés sont fixes pour la reproductibilité des tests ;
elles ne doivent JAMAIS être utilisées en production (et ne sont pas
publiées dans .env.example).

Ce conftest est chargé AVANT l'import de core.crypto, ce qui permet à
celui-ci de trouver les variables d'environnement attendues.
"""
from __future__ import annotations

import os

# Clés fixes pour les tests — JAMAIS de prod.
# Format Fernet (44 chars base64url) et HMAC (32 octets hex).
os.environ.setdefault(
    "VOTESAFE_PSEUDO_KEY",
    "test-pseudo-key-do-not-use-in-production-0000000000000000000000",
)
os.environ.setdefault(
    "VOTESAFE_SESSION_KEY",
    "test-session-key-do-not-use-in-production-0000000000000000000000",
)
os.environ.setdefault(
    "VOTESAFE_FIELD_KEY",
    # Clé Fernet de test (générée une fois par Fernet.generate_key()).
    "5K0RHJh7tQvJ8XYsr3uG0xKZG3i7Y8N1mP_qVrR9d4w=",
)

# Settings Django pour les tests qui touchent à l'ORM (Sprints 1+).
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.test")
os.environ.setdefault("DJANGO_SECRET_KEY", "test-secret-key-do-not-use-in-production")
