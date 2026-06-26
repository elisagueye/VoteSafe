"""AppConfig de l'app electoral_roll (fichier électoral)."""
from __future__ import annotations

from django.apps import AppConfig


class ElectoralRollConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.electoral_roll"
    label = "electoral_roll"
    verbose_name = "Fichier électoral"
