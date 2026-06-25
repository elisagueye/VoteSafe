"""
apps/audit/views.py — Vues de consultation du journal d'audit.

Deux endpoints :

  - ``GET /audit/logs/``      : liste paginée des entrées (50 par page),
                                ordre antéchronologique.
  - ``GET /audit/verifier/``  : déclenche ``verifier_chaine()`` et renvoie
                                le résultat (OK ou index de rupture).

L'autorisation est gérée en Sprint 1 par un simple décorateur
``@staff_member_required`` (compte admin Django). Le DAC complet (rôle
« auditeur » distinct du rôle « admin ») arrive au Sprint 3.
"""
from __future__ import annotations

from django.contrib.admin.views.decorators import staff_member_required
from django.core.paginator import Paginator
from django.http import HttpRequest, JsonResponse
from django.shortcuts import render

from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import AuditLog
from apps.audit.services import consigner_systeme


PAGE_SIZE = 50


@staff_member_required
def liste_logs(request: HttpRequest):
    """Affiche les entrées du journal, 50 par page, plus récentes en haut."""
    paginator = Paginator(AuditLog.objects.all(), PAGE_SIZE)
    page = paginator.get_page(request.GET.get("page"))
    return render(request, "audit/liste_logs.html", {"page": page})


@staff_member_required
def verifier(request: HttpRequest):
    """Exécute la vérification de la chaîne complète et journalise le résultat.

    L'évènement de vérification est lui-même un évènement auditable
    (action ``AUDIT_VERIFICATION``) — y compris s'il détecte une rupture
    (action ``AUDIT_RUPTURE``).
    """
    ok, idx = verifier_chaine()

    # Journaliser la vérification (sans données personnelles).
    if ok:
        consigner_systeme(
            action="AUDIT_VERIFICATION", resultat="ok",
            total=AuditLog.objects.count(),
        )
    else:
        consigner_systeme(action="AUDIT_RUPTURE", id_rupture=idx)

    payload = {
        "chaine_intacte": ok,
        "id_premiere_rupture": idx,
        "total_entrees": AuditLog.objects.count(),
    }

    # Réponse JSON si demande Ajax, sinon page HTML.
    if request.headers.get("Accept", "").startswith("application/json"):
        return JsonResponse(payload)
    return render(request, "audit/verifier.html", {"resultat": payload})
