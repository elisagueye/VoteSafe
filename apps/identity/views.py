"""
apps/identity/views.py — Vue d'inscription des électeurs.
"""
from __future__ import annotations

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse

from apps.identity.forms import InscriptionForm
from apps.identity.services import (
    DejaInscritError, DonneesInscription, FormatInvalideError,
    InscriptionError, NonEligibleError, inscrire_electeur,
)


def inscription(request: HttpRequest) -> HttpResponse:
    """Vue GET/POST du formulaire d'inscription.

    GET : affiche le formulaire vierge.
    POST : valide, appelle le service, redirige vers la confirmation.
    """
    if request.method == "POST":
        form = InscriptionForm(request.POST)
        if form.is_valid():
            donnees = DonneesInscription(
                num_cni=form.cleaned_data["num_cni"],
                num_carte_electeur=form.cleaned_data["num_carte_electeur"],
                nom=form.cleaned_data["nom"],
                prenoms=form.cleaned_data["prenoms"],
                date_naissance=form.cleaned_data["date_naissance"].isoformat(),
                lieu_naissance=form.cleaned_data["lieu_naissance"],
                sexe=form.cleaned_data["sexe"],
                adresse=form.cleaned_data["adresse"],
                telephone=form.cleaned_data["telephone"],
                email=form.cleaned_data["email"],
                mot_de_passe=form.cleaned_data["mot_de_passe"],
            )
            try:
                inscrire_electeur(donnees)
            except NonEligibleError as exc:
                form.add_error("num_cni", str(exc))
            except DejaInscritError as exc:
                form.add_error("num_cni", str(exc))
            except FormatInvalideError as exc:
                form.add_error(None, str(exc))
            except InscriptionError as exc:
                form.add_error(None, f"Erreur d'inscription : {exc}")
            else:
                messages.success(request, "Votre inscription est validée.")
                return redirect(reverse("identity:confirmation"))
    else:
        form = InscriptionForm()

    return render(request, "identity/inscription.html", {"form": form})


def confirmation(request: HttpRequest) -> HttpResponse:
    """Page de confirmation post-inscription (pas d'authentification requise)."""
    return render(request, "identity/confirmation.html")
