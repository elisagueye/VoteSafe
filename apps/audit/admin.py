"""
apps/audit/admin.py — Console admin Django en lecture seule.

Le ``AuditLog`` est exposé dans l'admin pour faciliter la consultation,
mais toutes les capacités de modification/suppression sont désactivées
(``has_add_permission``, ``has_change_permission``, ``has_delete_permission``).
Cela ne remplace pas la défense en profondeur (trigger + RLS Postgres) —
ce n'est qu'une cohérence d'UX dans la console admin.
"""
from __future__ import annotations

from django.contrib import admin

from apps.audit.models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    """Admin readonly du journal d'audit."""

    list_display = ("id", "horodatage", "action", "acteur", "hash_entree_short")
    list_filter = ("action",)
    search_fields = ("acteur", "hash_entree")
    readonly_fields = (
        "id", "horodatage", "action", "acteur", "detail",
        "hash_precedent", "hash_entree",
    )
    ordering = ("-id",)
    date_hierarchy = "horodatage"

    @admin.display(description="Hash entrée (8 chars)")
    def hash_entree_short(self, obj: AuditLog) -> str:
        return obj.hash_entree[:8] + "…"

    def has_add_permission(self, request) -> bool:
        # Les entrées ne sont jamais créées à la main via l'admin —
        # toujours via ``apps.audit.services.consigner``.
        return False

    def has_change_permission(self, request, obj=None) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False
