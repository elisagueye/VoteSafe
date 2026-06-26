"""Vues d'authentification des électeurs."""
from __future__ import annotations

from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse

from apps.auth_session.forms import LoginForm
from apps.auth_session.services import (
    AuthError, CompteInactifError, CompteVerrouilleError, CredentialsInvalidesError,
    SESSION_COOKIE_NAME, SESSION_TTL_SECONDES,
    authentifier, creer_session, revoquer_session,
)
from apps.elections.models import Election


def login_view(request: HttpRequest) -> HttpResponse:
    """Vue de connexion. POST → authentifie → pose le cookie session."""
    # Si deja authentifie : redirige vers le dashboard.
    if getattr(request, "electeur", None):
        return redirect(reverse("auth_session:dashboard"))

    if request.method == "POST":
        form = LoginForm(request.POST)
        if form.is_valid():
            try:
                electeur = authentifier(
                    num_cni=form.cleaned_data["num_cni"],
                    mot_de_passe=form.cleaned_data["mot_de_passe"],
                )
                session = creer_session(electeur)
                resp = redirect(reverse("auth_session:dashboard"))
                resp.set_cookie(
                    SESSION_COOKIE_NAME,
                    f"{session.pseudonyme}:{session.token}",
                    max_age=SESSION_TTL_SECONDES,
                    httponly=True,
                    secure=not settings.DEBUG,   # Secure obligatoire en prod
                    samesite="Strict",
                    path="/",
                )
                return resp
            except CredentialsInvalidesError:
                form.add_error(None, "Numéro CNI ou mot de passe incorrect.")
            except CompteVerrouilleError as exc:
                form.add_error(None, str(exc))
            except CompteInactifError as exc:
                form.add_error(None, str(exc))
            except AuthError as exc:
                form.add_error(None, f"Erreur d'authentification : {exc}")
    else:
        form = LoginForm()

    return render(request, "auth/login.html", {"form": form})


def logout_view(request: HttpRequest) -> HttpResponse:
    """Logout : révoque la session Redis + supprime le cookie."""
    electeur = getattr(request, "electeur", None)
    if electeur:
        revoquer_session(electeur.pseudonyme)
    resp = redirect(reverse("home"))
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


def dashboard(request: HttpRequest) -> HttpResponse:
    """Dashboard électeur. Affiche le bureau de vote + élections en cours."""
    electeur = getattr(request, "electeur", None)
    if electeur is None:
        return redirect(reverse("auth_session:login"))

    elections_ouvertes = Election.objects.filter(
        statut=Election.Statut.OUVERTE,
    ).order_by("date_cloture")
    elections_cloturees = Election.objects.filter(
        statut=Election.Statut.CLOTUREE,
    ).order_by("-date_cloture")
    elections_publiees = Election.objects.filter(
        statut=Election.Statut.PUBLIEE,
    ).order_by("-date_cloture")[:5]

    return render(request, "auth/dashboard.html", {
        "electeur": electeur,
        "elections_ouvertes": elections_ouvertes,
        "elections_cloturees": elections_cloturees,
        "elections_publiees": elections_publiees,
    })
