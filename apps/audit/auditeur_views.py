"""
apps/audit/auditeur_views.py — Console de l'auditeur (URL /auditeurs/).

Interface dediee aux Users Django membres du groupe ``auditeurs`` :
  - Page de connexion specifique.
  - Dashboard avec statistiques.
  - Liste paginee + filtres (action, acteur).
  - Verification de la chaine d'audit.
  - Export CSV des logs.

Tous les acces sont protégés par @can_audit.
"""
from __future__ import annotations

from datetime import timedelta

from django.contrib.auth import authenticate, login, logout
from django.core.paginator import Paginator
from django.db.models import Count
from django.http import HttpRequest, HttpResponse, StreamingHttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone

from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner_systeme
from core.permissions import can_audit
from core.twofa import (
    device_confirme, device_enrolement, marquer_session_verifiee,
    qr_data_uri, verifier_token,
)


# ──────────────────────────────────────────────────────────────────────────────
# Login / Logout
# ──────────────────────────────────────────────────────────────────────────────

def auditeur_login(request: HttpRequest) -> HttpResponse:
    """Page de connexion dediee aux auditeurs.

    Verifie que l'utilisateur est dans le groupe ``auditeurs``. Sinon, refuse
    et journalise.
    """
    if request.user.is_authenticated:
        if request.user.groups.filter(name="auditeurs").exists():
            return redirect(reverse("auditeurs:dashboard"))

    erreur = None
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        # django-axes : si le couple (compte, IP) est verrouillé, AxesMiddleware
        # renvoie la page de verrouillage (HTTP 429) avant ce point.
        user = authenticate(request, username=username, password=password)
        if user is None:
            erreur = "Identifiants invalides."
            consigner_systeme(
                action="LOGIN_ECHEC",
                role="auditeur", username=username[:40],
            )
        elif not user.groups.filter(name="auditeurs").exists():
            erreur = "Votre compte n'a pas le rôle « auditeur »."
            consigner_systeme(
                action="PERMISSION_REFUSEE",
                raison="hors_groupe_auditeurs", username=username[:40],
            )
        else:
            login(request, user)
            consigner_systeme(action="LOGIN_OK", role="auditeur",
                              username=user.username[:40])
            # Étape 2 : 2FA obligatoire.
            return redirect(reverse("auditeurs:twofa"))

    return render(request, "auditeurs/login.html", {"erreur": erreur})


def auditeur_twofa(request: HttpRequest) -> HttpResponse:
    """2FA TOTP auditeur : enrôlement (1ʳᵉ fois) puis vérification du code."""
    user = request.user
    if not user.is_authenticated or not user.groups.filter(name="auditeurs").exists():
        return redirect(reverse("auditeurs:login"))
    if user.is_verified():
        return redirect(reverse("auditeurs:dashboard"))

    confirme = device_confirme(user)
    device = confirme or device_enrolement(user)
    mode = "verify" if confirme else "setup"
    erreur = None

    if request.method == "POST":
        token = request.POST.get("token", "")
        if verifier_token(device, token):
            if not device.confirmed:
                device.confirmed = True
                device.save(update_fields=["confirmed"])
            marquer_session_verifiee(request, device)
            consigner_systeme(action="TOTP_ACTIVATION", role="auditeur",
                              username=user.username[:40], mode=mode)
            return redirect(reverse("auditeurs:dashboard"))
        erreur = "Code à 6 chiffres invalide. Réessayez."

    contexte = {"mode": mode, "erreur": erreur}
    if mode == "setup":
        contexte["qr"] = qr_data_uri(device)
    return render(request, "auditeurs/twofa.html", contexte)


def auditeur_logout(request: HttpRequest) -> HttpResponse:
    """Logout de l'auditeur (uniquement le compte staff Django)."""
    if request.user.is_authenticated:
        consigner_systeme(action="LOGOUT", role="auditeur",
                          username=request.user.username[:40])
    logout(request)
    return redirect(reverse("auditeurs:login"))


# ──────────────────────────────────────────────────────────────────────────────
# Dashboard
# ──────────────────────────────────────────────────────────────────────────────

@can_audit
def auditeur_dashboard(request: HttpRequest) -> HttpResponse:
    """Page d'accueil de la console auditeur avec statistiques agregees."""
    now = timezone.now()
    last_24h = now - timedelta(hours=24)
    last_7j = now - timedelta(days=7)

    stats = {
        "total_logs": AuditLog.objects.count(),
        "logs_24h": AuditLog.objects.filter(horodatage__gte=last_24h).count(),
        "logs_7j": AuditLog.objects.filter(horodatage__gte=last_7j).count(),
        "logs_login_echec_24h": AuditLog.objects.filter(
            horodatage__gte=last_24h, action="LOGIN_ECHEC",
        ).count(),
        "logs_inscription_24h": AuditLog.objects.filter(
            horodatage__gte=last_24h, action="INSCRIPTION",
        ).count(),
        "logs_votes_24h": AuditLog.objects.filter(
            horodatage__gte=last_24h, action="VOTE_SOUMIS",
        ).count(),
        "logs_ruptures": AuditLog.objects.filter(action="AUDIT_RUPTURE").count(),
    }

    repartition = list(
        AuditLog.objects.values("action")
        .annotate(total=Count("id"))
        .order_by("-total")[:10]
    )

    derniers = AuditLog.objects.order_by("-id")[:8]

    return render(request, "auditeurs/dashboard.html", {
        "stats": stats,
        "repartition": repartition,
        "derniers": derniers,
        "actions_dispos": Action.choices,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Liste paginee + filtres
# ──────────────────────────────────────────────────────────────────────────────

@can_audit
def auditeur_logs(request: HttpRequest) -> HttpResponse:
    """Liste paginee + filtres par action et par acteur."""
    qs = AuditLog.objects.all()

    action_f = request.GET.get("action", "").strip()
    acteur_f = request.GET.get("acteur", "").strip()
    if action_f:
        qs = qs.filter(action=action_f)
    if acteur_f:
        qs = qs.filter(acteur__icontains=acteur_f)

    paginator = Paginator(qs.order_by("-id"), 50)
    page = paginator.get_page(request.GET.get("page"))

    return render(request, "auditeurs/logs.html", {
        "page": page,
        "filtre_action": action_f,
        "filtre_acteur": acteur_f,
        "actions_dispos": Action.choices,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Verification de la chaine
# ──────────────────────────────────────────────────────────────────────────────

@can_audit
def auditeur_verifier(request: HttpRequest) -> HttpResponse:
    """Lance la verification complete de la chaine."""
    ok, idx = verifier_chaine()
    total = AuditLog.objects.count()
    qui = request.user.username[:40]
    if ok:
        consigner_systeme(action="AUDIT_VERIFICATION", resultat="ok", total=total,
                          role="auditeur", username=qui)
    else:
        consigner_systeme(action="AUDIT_RUPTURE", id_rupture=idx,
                          role="auditeur", username=qui)

    return render(request, "auditeurs/verifier.html", {
        "ok": ok, "id_rupture": idx, "total": total,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Export CSV
# ──────────────────────────────────────────────────────────────────────────────

@can_audit
def auditeur_export_csv(request: HttpRequest) -> StreamingHttpResponse:
    """Export CSV du journal complet."""

    def rows():
        yield "id,horodatage,action,acteur,detail,hash_precedent,hash_entree\n"
        for log in AuditLog.objects.order_by("id").iterator(chunk_size=500):
            row = [
                str(log.id), log.horodatage.isoformat(), log.action,
                log.acteur, str(log.detail).replace(",", ";"),
                log.hash_precedent, log.hash_entree,
            ]
            yield ",".join(row) + "\n"

    consigner_systeme(action="ADMIN_ACTION", operation="export_audit_csv",
                      role="auditeur", username=request.user.username[:40])
    resp = StreamingHttpResponse(rows(), content_type="text/csv")
    resp["Content-Disposition"] = (
        f'attachment; filename="votesafe-audit-{timezone.now():%Y%m%d-%H%M}.csv"'
    )
    return resp
