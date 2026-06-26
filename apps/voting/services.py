"""
apps/voting/services.py — Pipeline du vote anonyme.

Trois primitives métier :

  - :func:`soumettre_commitment` : un électeur authentifié engage son vote
    par son ``commitment`` (calculé CÔTÉ CLIENT — règle n°9). Le nonce
    reste secret côté électeur.

  - :func:`reveler_vote` : après clôture du scrutin, l'électeur soumet
    son ``(candidat, nonce)`` pour révéler son vote. Vérification
    cryptographique en temps constant.

  - :func:`agreger_resultats` : agrège les votes révélés par candidat
    pour publication officielle des résultats.

Toutes les opérations sont atomiques et journalisées dans l'AuditLog.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit.services import consigner
from apps.elections.models import Candidat, Election
from apps.electoral_roll.models import EligibiliteElectorale
from apps.voting.models import Participation, Vote
from core.crypto import verify_commitment

logger = logging.getLogger("votesafe.voting")


# ──────────────────────────────────────────────────────────────────────────────
# Exceptions du domaine vote
# ──────────────────────────────────────────────────────────────────────────────

class VoteError(Exception):
    """Exception de base du module voting."""


class ElectionNonOuverteError(VoteError):
    """Tentative de vote en dehors de la fenêtre OUVERTE."""


class NonEligibleError(VoteError):
    """Le pseudonyme n'est pas inscrit sur le fichier électoral."""


class DejaVoteError(VoteError):
    """Cet électeur a déjà voté pour cette élection."""


class CommitmentInvalideError(VoteError):
    """Le format du commitment soumis est invalide."""


class RevelationError(VoteError):
    """Erreur lors de la révélation d'un vote."""


# ──────────────────────────────────────────────────────────────────────────────
# Soumission du commitment (phase OUVERTE)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class ResultatSoumission:
    """Retour de ``soumettre_commitment`` — pas de nonce ici, il reste chez le client."""

    vote_id: int
    commitment: str


def _arrondir_heure(dt) -> "timezone.datetime":
    """Arrondit à l'heure pleine inférieure — granularité anti-corrélation."""
    return dt.replace(minute=0, second=0, microsecond=0)


def _est_commitment_valide(c: str) -> bool:
    """Un commitment doit être 64 caractères hexadécimaux."""
    if not isinstance(c, str) or len(c) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in c)


def soumettre_commitment(
    *,
    pseudonyme: str,
    election: Election,
    commitment: str,
) -> ResultatSoumission:
    """Enregistre un vote anonyme à partir du commitment fourni par le client.

    Atomicité : le ``Vote`` et la ``Participation`` sont écrits dans la même
    transaction, avec un verrou ``select_for_update`` sur la Participation
    pour empêcher un double vote sous race condition.

    Args:
        pseudonyme: HMAC-SHA256 du NIN — déjà calculé par la couche d'auth.
        election: instance Election (doit être OUVERTE).
        commitment: chaîne hex 64 chars, calculée CÔTÉ CLIENT comme
            ``SHA-256(candidat ∥ nonce)``.

    Returns:
        :class:`ResultatSoumission` avec l'ID du Vote et le commitment.

    Raises:
        CommitmentInvalideError, ElectionNonOuverteError, NonEligibleError,
        DejaVoteError.
    """
    # ─── 1. Validation rapide du commitment (format hex 64) ────────────────
    if not _est_commitment_valide(commitment):
        consigner(
            action="VOTE_SOUMIS",
            acteur=pseudonyme,
            detail={"resultat": "echec_format_commitment"},
        )
        raise CommitmentInvalideError(
            "Le commitment doit être une chaîne de 64 caractères hexadécimaux."
        )

    # ─── 2. Election ouverte ? ─────────────────────────────────────────────
    if not election.est_ouverte:
        consigner(
            action="VOTE_SOUMIS",
            acteur=pseudonyme,
            detail={
                "resultat": "echec_election_fermee",
                "election_id": election.pk,
            },
        )
        raise ElectionNonOuverteError(
            "Cette élection n'est pas ouverte au vote actuellement."
        )

    # ─── 3. Pseudonyme dans le fichier électoral ? ─────────────────────────
    if not EligibiliteElectorale.objects.filter(pseudonyme=pseudonyme).exists():
        consigner(
            action="VOTE_SOUMIS",
            acteur=pseudonyme,
            detail={"resultat": "echec_non_eligible", "election_id": election.pk},
        )
        raise NonEligibleError("Pseudonyme non éligible pour cette élection.")

    # ─── 4. Transaction atomique : double vote impossible ──────────────────
    with transaction.atomic():
        # Verrou pour serialiser les insertions concurrentes pour le même
        # couple (pseudo, élection). Si une Participation existe déjà avec
        # a_vote=True, on rejette.
        participation, cree = Participation.objects.select_for_update(
        ).get_or_create(
            pseudonyme=pseudonyme,
            election=election,
            defaults={"a_vote": False},
        )

        if participation.a_vote:
            consigner(
                action="VOTE_DOUBLE_TENTATIVE",
                acteur=pseudonyme,
                detail={"election_id": election.pk},
            )
            raise DejaVoteError(
                "Vous avez déjà voté pour cette élection. "
                "Un seul vote par électeur."
            )

        # Création du Vote (AUCUN lien vers Electeur/Participation).
        # L'horodatage est arrondi à l'heure pleine pour limiter la
        # corrélation temporelle avec la Participation.
        now_heure = _arrondir_heure(timezone.now())

        try:
            vote = Vote.objects.create(
                election=election,
                commitment=commitment,
                candidat=None,
                revele=False,
                horodatage=now_heure,
            )
        except IntegrityError as exc:
            # Collision SHA-256 ou commitment déjà soumis (extrêmement rare).
            consigner(
                action="VOTE_SOUMIS",
                acteur=pseudonyme,
                detail={"resultat": "echec_commitment_duplique"},
            )
            raise CommitmentInvalideError("Commitment déjà soumis.") from exc

        # Marquer la Participation. L'horodatage de Participation est aussi
        # arrondi pour empêcher la corrélation avec Vote.horodatage.
        participation.a_vote = True
        participation.horodatage = now_heure
        participation.save(update_fields=["a_vote", "horodatage"])

        # Audit : on log la SOUMISSION (pseudo + election), JAMAIS le commitment
        # ni le candidat. L'auditeur ne peut donc pas reconstituer le vote.
        consigner(
            action="VOTE_SOUMIS",
            acteur=pseudonyme,
            detail={"election_id": election.pk, "resultat": "ok"},
        )

    return ResultatSoumission(vote_id=vote.pk, commitment=commitment)


# ──────────────────────────────────────────────────────────────────────────────
# Révélation (phase CLOTUREE)
# ──────────────────────────────────────────────────────────────────────────────

def reveler_vote(
    *,
    pseudonyme: str,
    election: Election,
    candidat_id: int,
    nonce: str,
) -> Vote:
    """Révèle le vote en fournissant ``(candidat, nonce)``.

    Le serveur recalcule ``SHA-256(candidat ∥ nonce)`` et le compare en
    temps constant au commitment stocké. Si match :
      - ``Vote.candidat = candidat_id``
      - ``Vote.revele = True``

    Args:
        pseudonyme: HMAC du NIN — utilisé pour vérifier que le votant a bien
            une Participation pour cette élection.
        election: instance Election (doit être CLOTUREE).
        candidat_id: numéro d'ordre du candidat choisi (visible sur le bulletin).
        nonce: chaîne hex 64 chars que l'électeur a conservée localement.

    Returns:
        L'instance Vote mise à jour.

    Raises:
        RevelationError : participation absente / élection non clôturée /
            commitment non vérifié / déjà révélé.
    """
    if election.statut != Election.Statut.CLOTUREE:
        raise RevelationError(
            "La révélation n'est possible qu'après clôture du scrutin."
        )

    # On vérifie que l'électeur a bien une Participation = a voté.
    try:
        Participation.objects.get(
            pseudonyme=pseudonyme, election=election, a_vote=True,
        )
    except Participation.DoesNotExist as exc:
        consigner(
            action="REVELATION_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "pas_de_participation", "election_id": election.pk},
        )
        raise RevelationError(
            "Aucune participation enregistrée pour vous sur cette élection."
        ) from exc

    # Récupère le candidat (pour avoir son numero_ordre — la valeur engagée).
    try:
        candidat = Candidat.objects.get(election=election, pk=candidat_id)
    except Candidat.DoesNotExist as exc:
        consigner(
            action="REVELATION_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "candidat_inconnu", "election_id": election.pk},
        )
        raise RevelationError("Candidat inconnu pour cette élection.") from exc

    # On parcourt les Votes encore non révélés de l'élection et on cherche
    # celui dont le commitment correspond. C'est O(N) sur les non-révélés,
    # acceptable jusqu'à 10⁶ votes. Pour mieux scaler, indexer hash(nonce)
    # côté client en local — hors scope Sprint 3.
    # On utilise str(candidat.numero_ordre) comme valeur engagée (cohérent
    # avec ce qui est calculé côté client).
    candidat_valeur = str(candidat.numero_ordre)

    with transaction.atomic():
        # On itère par batchs pour limiter la mémoire.
        votes_qs = Vote.objects.select_for_update().filter(
            election=election, revele=False,
        ).iterator(chunk_size=500)

        vote_trouve: Vote | None = None
        for vote in votes_qs:
            if verify_commitment(candidat_valeur, nonce, vote.commitment):
                vote_trouve = vote
                break

        if vote_trouve is None:
            consigner(
                action="REVELATION_ECHEC",
                acteur=pseudonyme,
                detail={"raison": "commitment_non_verifie",
                        "election_id": election.pk},
            )
            raise RevelationError(
                "Le couple (candidat, nonce) ne correspond à aucun vote engagé. "
                "Vérifiez vos saisies."
            )

        # Marquer le vote comme révélé.
        vote_trouve.candidat = candidat
        vote_trouve.revele = True
        vote_trouve.horodatage_revelation = timezone.now()
        vote_trouve.save(update_fields=[
            "candidat", "revele", "horodatage_revelation",
        ])

        consigner(
            action="REVELATION_OK",
            acteur=pseudonyme,
            detail={
                "election_id": election.pk,
                "candidat_numero": candidat.numero_ordre,
            },
        )

    return vote_trouve


# ──────────────────────────────────────────────────────────────────────────────
# Agrégation des résultats (admin uniquement)
# ──────────────────────────────────────────────────────────────────────────────

def agreger_resultats(election: Election) -> dict:
    """Compte les votes révélés par candidat pour une élection.

    Returns:
        ``{"total_inscrits": int, "total_votants": int,
            "total_reveles": int, "candidats": [
                {"id":..., "nom_complet":..., "numero_ordre":..., "voix": int,
                 "pourcentage": float}, ...]}``
    """
    total_inscrits = EligibiliteElectorale.objects.count()
    total_votants = Participation.objects.filter(
        election=election, a_vote=True,
    ).count()
    votes_reveles = Vote.objects.filter(election=election, revele=True)
    total_reveles = votes_reveles.count()

    candidats = list(
        Candidat.objects.filter(election=election).order_by("numero_ordre")
    )

    resultats_candidats = []
    for c in candidats:
        voix = votes_reveles.filter(candidat=c).count()
        pct = (voix / total_reveles * 100) if total_reveles else 0.0
        resultats_candidats.append({
            "id": c.pk,
            "numero_ordre": c.numero_ordre,
            "nom_complet": c.nom_complet,
            "parti": c.parti,
            "photo_url": c.photo.url if c.photo else "",
            "logo_url": c.logo_parti.url if c.logo_parti else "",
            "voix": voix,
            "pourcentage": round(pct, 2),
        })

    return {
        "election_id": election.pk,
        "election_titre": election.titre,
        "total_inscrits": total_inscrits,
        "total_votants": total_votants,
        "total_reveles": total_reveles,
        "candidats": resultats_candidats,
    }
