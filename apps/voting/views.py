"""
apps/voting/views.py — Vues du vote anonyme.

Pipeline UI :

  1. ``vote_form``    : page de vote (liste des candidats + JS commitment).
                        Le candidat choisi + nonce aléatoire sont calculés
                        CÔTÉ NAVIGATEUR ; seul le commitment est posté.

  2. ``soumettre``    : POST commitment depuis le JS → soumettre_commitment.

  3. ``nonce_recu``   : page de confirmation où l'électeur télécharge son
                        nonce (à conserver pour la phase de révélation).

  4. ``reveler_form`` : après clôture, formulaire (candidat, nonce).
  5. ``reveler``      : POST → service reveler_vote.
  6. ``resultats``    : agrège (vue publique après publication).
"""
from __future__ import annotations

import json
import logging

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_http_methods

from apps.elections.models import Candidat, Election
from apps.notifications.services import notifier_vote
from apps.voting.models import Participation
from apps.voting.services import (
    CommitmentInvalideError, DejaVoteError, ElectionNonOuverteError,
    NonEligibleError, RevelationError,
    agreger_resultats, reveler_vote, soumettre_commitment,
)
from core.permissions import can_vote

_logger = logging.getLogger("votesafe.voting")


# ──────────────────────────────────────────────────────────────────────────────
# Phase OUVERTE — soumission du commitment
# ──────────────────────────────────────────────────────────────────────────────

@can_vote
def vote_form(request: HttpRequest, election_id: int) -> HttpResponse:
    """Page de vote : liste des candidats + JS qui calcule le commitment."""
    election = get_object_or_404(Election, pk=election_id)
    candidats = Candidat.objects.filter(election=election).order_by("numero_ordre")

    deja_vote = Participation.objects.filter(
        pseudonyme=request.electeur.pseudonyme,
        election=election,
        a_vote=True,
    ).exists()

    return render(request, "voting/vote_form.html", {
        "election": election,
        "candidats": candidats,
        "deja_vote": deja_vote,
    })


@can_vote
@csrf_protect
@require_http_methods(["POST"])
def soumettre(request: HttpRequest, election_id: int) -> HttpResponse:
    """Endpoint POST recevant le commitment calculé côté client.

    Accepte JSON `{"commitment": "..."}` ou form-data `commitment=...`.
    """
    election = get_object_or_404(Election, pk=election_id)

    # Récupère le commitment soit du JSON, soit du form-data.
    commitment = ""
    if request.content_type == "application/json":
        try:
            commitment = json.loads(request.body or "{}").get("commitment", "")
        except json.JSONDecodeError:
            return JsonResponse(
                {"error": "Body JSON invalide."}, status=400,
            )
    else:
        commitment = request.POST.get("commitment", "")

    commitment = (commitment or "").strip().lower()

    try:
        soumettre_commitment(
            pseudonyme=request.electeur.pseudonyme,
            election=election,
            commitment=commitment,
        )
    except CommitmentInvalideError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except ElectionNonOuverteError as exc:
        return JsonResponse({"error": str(exc)}, status=409)
    except NonEligibleError as exc:
        return JsonResponse({"error": str(exc)}, status=403)
    except DejaVoteError as exc:
        return JsonResponse({"error": str(exc)}, status=409)

    # ─── Email de confirmation (best-effort, depuis la VUE) ──────────────
    # On envoie depuis ici car la vue connait l'electeur (request.electeur),
    # contrairement au service soumettre_commitment qui reste anonyme.
    # L'email ne contient NI le candidat NI le code (anonymat preserve).
    try:
        notifier_vote(
            email_chiffre=request.electeur.email_chiffre,
            election_titre=election.titre,
            date_vote=timezone.now().strftime("%d/%m/%Y à %H:%M"),
        )
    except Exception:  # noqa: BLE001 — la notif ne doit jamais casser le vote
        _logger.warning("Email de confirmation de vote non envoyé", exc_info=True)

    # Si requete JS (XHR), on renvoie une URL de redirection JSON.
    if request.headers.get("Accept", "").startswith("application/json"):
        return JsonResponse({
            "ok": True,
            "redirect": reverse(
                "voting:nonce_recu",
                kwargs={"election_id": election.pk},
            ),
        })
    return redirect(reverse("voting:nonce_recu", kwargs={"election_id": election.pk}))


@can_vote
def nonce_recu(request: HttpRequest, election_id: int) -> HttpResponse:
    """Page de confirmation après soumission du commitment.

    Le nonce n'est PAS sur le serveur — c'est au client de l'avoir affiché
    et fait télécharger. Cette page rappelle l'importance de le conserver.
    """
    election = get_object_or_404(Election, pk=election_id)
    return render(request, "voting/nonce_recu.html", {"election": election})


# ──────────────────────────────────────────────────────────────────────────────
# Phase CLOTUREE — révélation
# ──────────────────────────────────────────────────────────────────────────────

@can_vote
def reveler_form(request: HttpRequest, election_id: int) -> HttpResponse:
    """Formulaire de révélation : (candidat, nonce)."""
    election = get_object_or_404(Election, pk=election_id)
    candidats = Candidat.objects.filter(election=election).order_by("numero_ordre")

    return render(request, "voting/reveler.html", {
        "election": election,
        "candidats": candidats,
    })


@can_vote
@csrf_protect
@require_http_methods(["POST"])
def reveler(request: HttpRequest, election_id: int) -> HttpResponse:
    """Endpoint POST de révélation."""
    election = get_object_or_404(Election, pk=election_id)
    candidat_id = request.POST.get("candidat_id", "").strip()
    nonce = request.POST.get("nonce", "").strip().lower()

    if not candidat_id or not nonce:
        return render(request, "voting/reveler.html", {
            "election": election,
            "candidats": Candidat.objects.filter(election=election),
            "erreur": "Renseignez le candidat et le nonce.",
        })

    try:
        reveler_vote(
            pseudonyme=request.electeur.pseudonyme,
            election=election,
            candidat_id=int(candidat_id),
            nonce=nonce,
        )
    except RevelationError as exc:
        return render(request, "voting/reveler.html", {
            "election": election,
            "candidats": Candidat.objects.filter(election=election),
            "erreur": str(exc),
        })
    except ValueError:
        return render(request, "voting/reveler.html", {
            "election": election,
            "candidats": Candidat.objects.filter(election=election),
            "erreur": "Candidat invalide.",
        })

    return render(request, "voting/revele_ok.html", {"election": election})


# ──────────────────────────────────────────────────────────────────────────────
# Résultats publics
# ──────────────────────────────────────────────────────────────────────────────

def resultats(request: HttpRequest, election_id: int) -> HttpResponse:
    """Page de résultats (visible APRÈS publication).

    Layout adaptatif : un électeur authentifié voit son espace (layout
    électeur sans navbar publique) ; un visiteur anonyme voit la page
    publique avec la navbar d'accueil.
    """
    election = get_object_or_404(Election, pk=election_id)
    # Choix du gabarit parent selon le contexte (électeur connecté ou public).
    base_template = (
        "base_electeur.html" if getattr(request, "electeur", None) else "base.html"
    )
    if election.statut != Election.Statut.PUBLIEE:
        return render(request, "voting/resultats_attente.html", {
            "election": election,
            "base_template": base_template,
        })
    res = agreger_resultats(election)
    return render(request, "voting/resultats.html", {
        "election": election,
        "resultats": res,
        "base_template": base_template,
    })
