"""Admin Django pour les elections et candidats."""
from __future__ import annotations

from django.contrib import admin

from apps.elections.models import Candidat, Election


class CandidatInline(admin.TabularInline):
    model = Candidat
    extra = 1


@admin.register(Election)
class ElectionAdmin(admin.ModelAdmin):
    list_display = ("titre", "type_election", "statut", "date_ouverture",
                    "date_cloture", "tour")
    list_filter = ("statut", "type_election")
    inlines = [CandidatInline]


@admin.register(Candidat)
class CandidatAdmin(admin.ModelAdmin):
    list_display = ("numero_ordre", "nom_complet", "parti", "election")
    list_filter = ("election",)
    ordering = ("election", "numero_ordre")
