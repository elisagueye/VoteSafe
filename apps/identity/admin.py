"""
Admin Django pour Electeur — strictement readonly.

L'admin ne doit JAMAIS afficher les donnees personnelles en clair.
Seuls le pseudonyme (HMAC), le bureau de vote, et les metadata
(actif, date d'inscription) sont visibles.
"""
from __future__ import annotations

from django.contrib import admin

from apps.identity.models import Electeur


@admin.register(Electeur)
class ElecteurAdmin(admin.ModelAdmin):
    """Vue admin readonly de l'electeur — JAMAIS de PII en clair."""

    list_display = ("pseudo_court", "bureau_vote", "actif", "date_inscription")
    list_filter = ("actif", "bureau_vote__lieu_vote__commune")
    search_fields = ("pseudonyme",)
    readonly_fields = (
        "pseudonyme", "bureau_vote", "actif", "date_inscription",
        "ciphertext_apercu",
    )
    # On masque volontairement les champs *_chiffre dans le formulaire.
    fields = ("pseudonyme", "bureau_vote", "actif", "date_inscription",
              "ciphertext_apercu")
    ordering = ("-date_inscription",)

    @admin.display(description="Pseudonyme (8 chars)")
    def pseudo_court(self, obj: Electeur) -> str:
        return obj.pseudonyme[:8] + "…"

    @admin.display(description="Aperçu chiffrement")
    def ciphertext_apercu(self, obj: Electeur) -> str:
        """Affiche les premiers caracteres des champs chiffres (preuve de
        chiffrement, sans deverouiller le contenu)."""
        return (
            f"nom_chiffre = {obj.nom_chiffre[:24]}…\n"
            f"email_chiffre = {obj.email_chiffre[:24]}…\n"
            f"tel_chiffre = {obj.telephone_chiffre[:24]}…\n"
            f"(tous les champs sont du Fernet AES-256 — illisibles sans la clé)"
        )

    def has_add_permission(self, request) -> bool:
        # Pas de creation via admin — uniquement via inscription.
        return False

    def has_change_permission(self, request, obj=None) -> bool:
        # On autorise uniquement la modification du flag `actif`.
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None) -> bool:
        # Pas de suppression — uniquement desactivation via `actif=False`.
        return False

    def get_readonly_fields(self, request, obj=None):
        """Tout est readonly sauf le flag `actif` pour les superusers."""
        if request.user.is_superuser:
            return ("pseudonyme", "bureau_vote", "date_inscription",
                    "ciphertext_apercu")
        return self.readonly_fields
