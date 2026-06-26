"""Admin Django pour le fichier électoral — readonly pour éligibilités."""
from __future__ import annotations

from django.contrib import admin

from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, LieuVote, Region,
)


admin.site.register(Region)
admin.site.register(Departement)
admin.site.register(Commune)
admin.site.register(LieuVote)
admin.site.register(BureauVote)


@admin.register(EligibiliteElectorale)
class EligibiliteAdmin(admin.ModelAdmin):
    """Lecture seule — alimentée uniquement par la commande import_fichier."""

    list_display = ("pseudo_court", "bureau_vote", "date_import")
    list_filter = ("bureau_vote__lieu_vote__commune",)
    search_fields = ("pseudonyme",)
    readonly_fields = ("pseudonyme", "bureau_vote", "date_import")

    @admin.display(description="Pseudonyme (8 chars)")
    def pseudo_court(self, obj: EligibiliteElectorale) -> str:
        return obj.pseudonyme[:8] + "…"

    def has_add_permission(self, request) -> bool:
        return False  # alimentation via management command uniquement

    def has_change_permission(self, request, obj=None) -> bool:
        return False
