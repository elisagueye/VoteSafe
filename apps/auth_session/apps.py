"""AppConfig de l'app auth_session (authentification custom des electeurs)."""
from __future__ import annotations

from django.apps import AppConfig


class AuthSessionConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.auth_session"
    label = "auth_session"
    verbose_name = "Authentification des électeurs"
