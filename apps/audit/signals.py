"""
apps/audit/signals.py — Récepteurs de signaux pour le journalisation automatique.

En Sprint 1 ce module est volontairement minimal : aucun modèle métier
n'existe encore (ni Electeur, ni Vote). Le wiring effectif sera ajouté
au Sprint 2 (post_save sur Electeur → log INSCRIPTION) et au Sprint 3
(post_save sur Vote → log VOTE_SOUMIS).

Le module est importé par ``AuditConfig.ready()`` pour préparer le terrain :
ajouter ici un nouveau récepteur est suffisant pour l'activer, sans toucher
au reste du projet.
"""
from __future__ import annotations

# Placeholder — aucun signal connecté en Sprint 1.
# Les futurs récepteurs auront cette forme :
#
#     from django.db.models.signals import post_save
#     from django.dispatch import receiver
#     from apps.identity.models import Electeur
#     from apps.audit.services import consigner
#
#     @receiver(post_save, sender=Electeur)
#     def log_inscription(sender, instance, created, **kwargs):
#         if created:
#             consigner(
#                 action="INSCRIPTION",
#                 acteur=instance.pseudonyme,
#                 detail={"bureau_id": instance.bureau_vote_id},
#             )
