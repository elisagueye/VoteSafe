"""AppConfig de l'app voting."""
from __future__ import annotations

from django.apps import AppConfig


class VotingConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.voting"
    label = "voting"
    verbose_name = "Vote et révélation"
