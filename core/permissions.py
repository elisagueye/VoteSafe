"""
core/permissions.py — Décorateurs de contrôle d'accès discrétionnaire (DAC).

================================================================================
Matrice des permissions (Sprint 3) :

  Décorateur            | Cible                | Critère
  ----------------------|----------------------|-------------------------------
  @can_vote             | vues vote/révélation | request.electeur != None
                        |                      | + electeur.actif == True
  @can_audit            | vues audit           | request.user.is_staff + group
                        |                      |   « auditeurs »
  @can_admin            | vues administration  | request.user.is_superuser
                        |                      | + OTP vérifié (django-otp)
  @can_super_admin      | actions critiques    | is_superuser + 2FA
                        |                      | + group « super_admin »

Tout refus d'accès est journalisé en ``PERMISSION_REFUSEE`` dans l'AuditLog,
avec acteur = pseudo si présent, sinon "anonyme".
================================================================================
"""
from __future__ import annotations

import functools
import logging
from typing import Callable

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden
from django.shortcuts import redirect
from django.urls import reverse

from apps.audit.services import consigner

logger = logging.getLogger("votesafe.permissions")


# ──────────────────────────────────────────────────────────────────────────────
# Helpers internes
# ──────────────────────────────────────────────────────────────────────────────

def _refuser(
    request: HttpRequest,
    raison: str,
    acteur: str | None = None,
    username: str | None = None,
) -> HttpResponse:
    """Journalise le refus et retourne 403 (ou redirige selon contexte).

    ``acteur`` doit etre un pseudonyme HMAC 64-hex OU un mot-cle systeme
    ('admin', 'auditeur', 'system', 'anonyme', 'cron'). Le ``username``
    optionnel est tracé dans ``detail`` (pour traçabilité opérationnelle
    sans casser la whitelist d'acteur du module audit).
    """
    detail = {"raison": raison, "path": request.path}
    if username:
        detail["username"] = username
    consigner(
        action="PERMISSION_REFUSEE",
        acteur=acteur or _acteur_depuis_request(request),
        detail=detail,
    )
    if not request.user.is_authenticated and not getattr(request, "electeur", None):
        # Pas authentifié → on redirige vers la BONNE page de login selon le chemin.
        if request.path.startswith("/administration/"):
            return redirect(reverse("administration:login"))
        if request.path.startswith("/auditeurs/"):
            return redirect(reverse("auditeurs:login"))
        if request.path.startswith("/django-admin/"):
            return redirect(reverse("admin:login") + f"?next={request.path}")
        return redirect(reverse("auth_session:login"))
    return HttpResponseForbidden(
        f"Accès refusé : {raison}. Cet incident est journalisé."
    )


def _acteur_depuis_request(request: HttpRequest) -> str:
    """Retourne un identifiant d'acteur pour l'audit (pseudo, admin:pseudo, ...)."""
    electeur = getattr(request, "electeur", None)
    if electeur is not None:
        return electeur.pseudonyme
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated:
        if user.is_superuser:
            return "admin"
        if user.is_staff:
            return "auditeur"
        return "system"
    return "anonyme"


# ──────────────────────────────────────────────────────────────────────────────
# Décorateurs publics
# ──────────────────────────────────────────────────────────────────────────────

def can_vote(view_func: Callable) -> Callable:
    """Autorise uniquement les électeurs authentifiés et actifs.

    L'électeur doit avoir une session valide (cookie + Redis) et son compte
    doit être actif (``Electeur.actif=True``).
    """

    @functools.wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs):
        electeur = getattr(request, "electeur", None)
        if electeur is None:
            return _refuser(request, raison="non_authentifie_electeur")
        if not electeur.actif:
            return _refuser(
                request, raison="compte_electeur_inactif",
                acteur=electeur.pseudonyme,
            )
        return view_func(request, *args, **kwargs)

    return _wrapped


def _besoin_2fa(request, user, url_2fa: str):
    """Si l'utilisateur est authentifié mais pas OTP-vérifié, redirige vers la
    page 2FA (au lieu d'un 403). Retourne None si la 2FA est déjà franchie."""
    if hasattr(user, "is_verified") and not user.is_verified():
        return redirect(reverse(url_2fa))
    return None


def can_audit(view_func: Callable) -> Callable:
    """Autorise uniquement les auditeurs (staff + groupe ``auditeurs`` + 2FA)."""

    @functools.wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs):
        user = request.user
        if not user.is_authenticated or not user.is_staff:
            return _refuser(request, raison="non_auditeur")
        if not user.groups.filter(name="auditeurs").exists():
            return _refuser(
                request, raison="hors_groupe_auditeurs",
                acteur="auditeur", username=user.username,
            )
        redirection = _besoin_2fa(request, user, "auditeurs:twofa")
        if redirection is not None:
            return redirection
        return view_func(request, *args, **kwargs)

    return _wrapped


def can_admin(view_func: Callable) -> Callable:
    """Autorise uniquement les administrateurs Django (superuser) avec 2FA TOTP.

    Si la 2FA n'est pas encore franchie, redirige vers la page de vérification
    plutôt que de renvoyer 403.
    """

    @functools.wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs):
        user = request.user
        if not user.is_authenticated or not user.is_superuser:
            return _refuser(request, raison="non_admin")
        redirection = _besoin_2fa(request, user, "administration:twofa")
        if redirection is not None:
            return redirection
        return view_func(request, *args, **kwargs)

    return _wrapped


def can_super_admin(view_func: Callable) -> Callable:
    """Niveau le plus élevé : ``is_superuser`` + groupe ``super_admin`` + 2FA."""

    @functools.wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs):
        user = request.user
        if not user.is_authenticated or not user.is_superuser:
            return _refuser(request, raison="non_super_admin")
        if hasattr(user, "is_verified") and not user.is_verified():
            return _refuser(
                request, raison="2fa_non_verifie_super_admin",
                acteur="admin", username=user.username,
            )
        if not user.groups.filter(name="super_admin").exists():
            return _refuser(
                request, raison="hors_groupe_super_admin",
                acteur="admin", username=user.username,
            )
        return view_func(request, *args, **kwargs)

    return _wrapped
