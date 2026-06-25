"""
config/settings/production.py — Réglages durcis pour la production.
"""
from __future__ import annotations

from .base import *  # noqa: F401,F403

# =============================================================================
# Sécurité : tout est obligatoire en prod.
# =============================================================================
DEBUG = False

# HTTPS only — l'application ne doit jamais répondre en clair.
SECURE_SSL_REDIRECT = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# HSTS : 1 an (Sprint 4 — nginx force aussi côté reverse-proxy).
SECURE_HSTS_SECONDS = 31_536_000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

# Cookies sensibles uniquement sur HTTPS et non accessibles JS.
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Strict"

# Headers de défense en profondeur.
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"

# Logs production : un handler fichier en plus de la console (rotation gérée
# côté systemd/journald — pas de RotatingFileHandler ici pour éviter les
# soucis de permissions multi-workers).
