"""
apps/audit/apps.py — Configuration de l'application 'audit'.

Le journal d'audit est l'épine dorsale de la traçabilité du système. Cette
AppConfig est minimale en Sprint 1 ; le wiring des signaux Django (auto-log
sur post_save de certains modèles) sera complété au Sprint 2 quand les
modèles métier (Electeur, Vote, ...) existeront.
"""
from __future__ import annotations

from django.apps import AppConfig


class AuditConfig(AppConfig):
    """Configuration de l'app audit."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.audit"
    label = "audit"
    verbose_name = "Journal d'audit immuable"

    def ready(self) -> None:
        """Hook d'initialisation appelé une fois par process au démarrage.

        Importe le module ``signals`` pour enregistrer les récepteurs.
        En Sprint 1 le module est volontairement vide (aucun modèle métier
        à observer), mais l'infrastructure est posée pour les sprints
        suivants.
        """
        # Import paresseux pour éviter les soucis circulaires.
        from apps.audit import signals  # noqa: F401
