"""
config/admin_site.py — Customisation du site d'admin Django.

Personnalise les titres, ajoute des statistiques sur la page d'index, et
restreint l'acces aux seuls superusers (les auditeurs passent par
/auditeurs/).
"""
from __future__ import annotations

from django.contrib.admin import AdminSite


class VoteSafeAdminSite(AdminSite):
    """AdminSite personnalise pour VoteSafe."""

    site_title = "VoteSafe — Console CENA"
    site_header = "VoteSafe — Console Administrateur"
    index_title = "Tableau de bord administrateur"

    def index(self, request, extra_context=None):
        """Ajoute des stats agregees au contexte de la page d'index."""
        from apps.audit.models import AuditLog
        from apps.electoral_roll.models import EligibiliteElectorale
        from apps.elections.models import Election
        from apps.identity.models import Electeur

        extra_context = extra_context or {}
        extra_context["stats"] = {
            "nb_electeurs": Electeur.objects.count(),
            "nb_eligibles": EligibiliteElectorale.objects.count(),
            "nb_elections_ouvertes": Election.objects.filter(
                statut=Election.Statut.OUVERTE,
            ).count(),
            "nb_logs": AuditLog.objects.count(),
        }
        return super().index(request, extra_context=extra_context)

    def has_permission(self, request) -> bool:
        """N'accepte que les superusers (les auditeurs sont sur /auditeurs/)."""
        return bool(request.user.is_active and request.user.is_superuser)


# Instance partagee — referencee dans config/urls.py.
admin_site = VoteSafeAdminSite(name="votesafe_admin")
