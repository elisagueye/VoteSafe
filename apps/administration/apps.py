"""AppConfig de la console d'administration custom (hors Django admin)."""
from __future__ import annotations

from django.apps import AppConfig


class AdministrationConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.administration"
    label = "administration"
    verbose_name = "Console d'administration CENA"
