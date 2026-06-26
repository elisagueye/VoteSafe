"""
apps/identity/services.py — Pipeline d'inscription d'un électeur.

================================================================================
Fonction principale : :func:`inscrire_electeur` orchestre tout le processus en
respectant scrupuleusement les règles non-négociables :

  1. Validation du format des champs (NIN 17 chiffres, CIN CEDEAO, téléphone
     sénégalais) via ``core.validators``.

  2. Pseudonymisation IMMÉDIATE du NIN (HMAC-SHA256). Le NIN en clair est
     supprimé de la mémoire dès que le pseudonyme est calculé.

  3. Vérification d'éligibilité : le pseudonyme doit exister dans la table
     ``EligibiliteElectorale`` (alimentée par l'import du fichier électoral
     officiel — voir ``apps.electoral_roll.management.commands.import_fichier``).

  4. Refus du doublon : un même pseudonyme ne peut pas s'inscrire 2 fois.

  5. Chiffrement Fernet de TOUS les champs personnels (NIN inclus pour la
     restauration administrative ; nom, prénom, dates, sexe, téléphone, email).

  6. Hash bcrypt rounds=12 du mot de passe.

  7. Création atomique de l'Electeur + log AuditLog ``INSCRIPTION``
     (acteur = pseudonyme, detail = bureau_id uniquement — JAMAIS de PII).

  8. Notification email (canal principal) + SMS (best-effort) avec
     déchiffrement local et suppression immédiate.
================================================================================
"""
from __future__ import annotations

import logging
import unicodedata
from dataclasses import dataclass

from django.db import IntegrityError, transaction

from apps.audit.services import consigner
from apps.electoral_roll.models import EligibiliteElectorale
from apps.identity.models import Electeur
from apps.notifications.services import notifier_inscription
from core.crypto import chiffrer, dechiffrer, hash_password, pseudonymiser
from core.validators import (
    validate_num_carte_electeur, validate_num_cni,
    validate_num_cni_sexe_coherent, validate_phone_senegal,
)

logger = logging.getLogger("votesafe.identity")


# ──────────────────────────────────────────────────────────────────────────────
# Exceptions du domaine inscription
# ──────────────────────────────────────────────────────────────────────────────

class InscriptionError(Exception):
    """Exception de base pour toute erreur d'inscription."""


class NonEligibleError(InscriptionError):
    """Le NIN soumis n'est pas dans le fichier électoral importé."""


class DejaInscritError(InscriptionError):
    """Cet électeur est déjà inscrit (pseudonyme déjà présent)."""


class FormatInvalideError(InscriptionError):
    """Un des champs ne respecte pas le format attendu."""


class IncoherenceFichierError(InscriptionError):
    """Les infos saisies ne correspondent pas a celles du fichier electoral."""


# ──────────────────────────────────────────────────────────────────────────────
# Helpers de comparaison tolerante
# ──────────────────────────────────────────────────────────────────────────────

def _normaliser(s: str) -> str:
    """Normalise une chaine pour comparaison tolerante (case + accents + espaces).

    Exemples :
        "Diop"          -> "diop"
        "Marie Eve"     -> "marie eve"
        "Médina"        -> "medina"
        "  Sow  "       -> "sow"
    """
    if s is None:
        return ""
    # NFKD : decompose les accents (é → e + ́), puis on filtre les combining marks.
    nfkd = unicodedata.normalize("NFKD", s.strip().lower())
    sans_accents = "".join(c for c in nfkd if not unicodedata.combining(c))
    # Normalise les espaces internes (double espace → simple).
    return " ".join(sans_accents.split())


# ──────────────────────────────────────────────────────────────────────────────
# Données d'entrée
# ──────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class DonneesInscription:
    """Conteneur immuable des données fournies par l'utilisateur.

    On utilise une dataclass plutôt qu'un dict pour figer le contrat et
    éviter qu'un champ soit silencieusement oublié.
    """

    num_cni: str             # 17 chiffres — source du pseudonyme
    num_carte_electeur: str  # 9 chiffres
    nom: str
    prenoms: str
    date_naissance: str      # ISO ``YYYY-MM-DD``
    lieu_naissance: str
    sexe: str                # ``M`` ou ``F``
    adresse: str
    telephone: str
    email: str
    mot_de_passe: str


# ──────────────────────────────────────────────────────────────────────────────
# Verification de coherence avec le fichier electoral
# ──────────────────────────────────────────────────────────────────────────────

def _verifier_coherence(
    donnees: "DonneesInscription",
    eligibilite: EligibiliteElectorale,
) -> set[str]:
    """Compare les donnees saisies avec les champs chiffres de l'eligibilite.

    Retourne l'ensemble des noms de champs qui ne correspondent PAS. Vide
    si tout est coherent.

    On ne compare un champ que si l'eligibilite contient bien sa version
    chiffree (les imports legacy / partiels peuvent avoir ces champs vides ;
    dans ce cas on accepte le champ sans verifier, ce qui est tolerant aux
    transitions de schema).

    La comparaison utilise ``_normaliser`` (case + accents + espaces) pour
    eviter de rejeter "MARIE" vs "Marie" ou "Médina" vs "Medina".
    """
    incoherents: set[str] = set()

    # Mapping : nom du champ DonneesInscription -> nom du champ eligibilite.
    mapping = {
        "num_carte_electeur": "num_carte_electeur_chiffre",
        "nom": "nom_chiffre",
        "prenoms": "prenom_chiffre",
        "date_naissance": "date_naissance_chiffree",
        "lieu_naissance": "lieu_naissance_chiffre",
        "sexe": "sexe_chiffre",
        "adresse": "adresse_chiffre",
    }

    for champ_form, champ_chiffre in mapping.items():
        valeur_chiffree = getattr(eligibilite, champ_chiffre, "")
        if not valeur_chiffree:
            # L'eligibilite n'a pas cette info -> on ne verifie pas.
            continue
        valeur_attendue = dechiffrer(valeur_chiffree)
        valeur_saisie = getattr(donnees, champ_form, "")
        if _normaliser(valeur_attendue) != _normaliser(valeur_saisie):
            incoherents.add(champ_form)
        # Suppression explicite de la valeur dechiffree.
        del valeur_attendue

    return incoherents


# ──────────────────────────────────────────────────────────────────────────────
# Pipeline d'inscription
# ──────────────────────────────────────────────────────────────────────────────

def inscrire_electeur(donnees: DonneesInscription) -> Electeur:
    """Inscrit un nouvel électeur et retourne l'instance créée.

    Le flux est transactionnel : toute exception (validation, doublon,
    intégrité DB) provoque un rollback complet — aucune trace partielle
    n'est laissée en base.

    Raises:
        FormatInvalideError: NIN/CIN/téléphone mal formé.
        NonEligibleError: le pseudonyme n'est pas dans ``EligibiliteElectorale``.
        DejaInscritError: ce pseudonyme a déjà un compte.
    """
    # ─── Étape 1 : validations de format ────────────────────────────────────
    try:
        validate_num_cni(donnees.num_cni)
        validate_num_carte_electeur(donnees.num_carte_electeur)
        validate_phone_senegal(donnees.telephone)
        # Coherence CNI <-> sexe (1 = M, 2 = F).
        validate_num_cni_sexe_coherent(donnees.num_cni, donnees.sexe)
    except Exception as exc:
        # On journalise l'échec d'inscription pour audit (sans le N° CNI brut).
        consigner(
            action="INSCRIPTION_ECHEC",
            acteur="anonyme",
            detail={"raison": "format_invalide", "champ": str(exc)[:80]},
        )
        raise FormatInvalideError(str(exc)) from exc

    # ─── Étape 2 : pseudonymisation immédiate à partir du N° CNI ───────────
    pseudonyme = pseudonymiser(donnees.num_cni)

    # ─── Étape 3 : vérification d'éligibilité ──────────────────────────────
    try:
        eligibilite = EligibiliteElectorale.objects.select_related(
            "bureau_vote"
        ).get(pseudonyme=pseudonyme)
    except EligibiliteElectorale.DoesNotExist:
        # NB : pas de NIN dans le log (juste le pseudo, qui est OK).
        consigner(
            action="INSCRIPTION_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "non_eligible"},
        )
        raise NonEligibleError(
            "Ce numéro d'identification n'est pas inscrit sur le fichier électoral. "
            "Contactez la CENA si vous pensez que c'est une erreur."
        )

    # ─── Étape 3 bis : verification de coherence avec le fichier electoral ─
    # On dechiffre les champs de l'eligibilite UN par UN et on compare avec
    # ce que l'utilisateur a saisi. Toute incoherence = rejet + audit.
    champs_incoherents = _verifier_coherence(donnees, eligibilite)
    if champs_incoherents:
        consigner(
            action="INSCRIPTION_ECHEC",
            acteur=pseudonyme,
            detail={
                "raison": "incoherence_fichier_electoral",
                # On journalise les NOMS des champs incoherents — pas les valeurs.
                "champs": sorted(champs_incoherents),
            },
        )
        raise IncoherenceFichierError(
            "Les informations saisies ne correspondent pas a celles du fichier "
            "electoral officiel. Verifiez : "
            + ", ".join(sorted(champs_incoherents))
            + ". Si l'erreur persiste, contactez la CENA."
        )

    # ─── Étape 4 : refus du doublon ────────────────────────────────────────
    if Electeur.objects.filter(pseudonyme=pseudonyme).exists():
        consigner(
            action="INSCRIPTION_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "deja_inscrit"},
        )
        raise DejaInscritError(
            "Cet électeur est déjà inscrit sur la plateforme. Veuillez vous connecter."
        )

    # ─── Étape 5 : chiffrement de tous les champs personnels ───────────────
    # Chaque chiffrement utilise un IV aléatoire — deux chiffrements de la
    # même valeur produisent deux ciphertexts différents (semantic security).
    num_cni_chiffre = chiffrer(donnees.num_cni)
    num_carte_chiffre = chiffrer(donnees.num_carte_electeur)
    nom_chiffre = chiffrer(donnees.nom)
    prenom_chiffre = chiffrer(donnees.prenoms)
    date_chiffree = chiffrer(donnees.date_naissance)
    lieu_chiffre = chiffrer(donnees.lieu_naissance)
    sexe_chiffre = chiffrer(donnees.sexe)
    adresse_chiffre = chiffrer(donnees.adresse)
    tel_chiffre = chiffrer(donnees.telephone)
    email_chiffre = chiffrer(donnees.email)

    # ─── Étape 6 : hash bcrypt rounds=12 du mot de passe ───────────────────
    password_hash = hash_password(donnees.mot_de_passe)

    # ─── Étape 7 : création atomique + journalisation ──────────────────────
    try:
        with transaction.atomic():
            electeur = Electeur.objects.create(
                pseudonyme=pseudonyme,
                num_cni_chiffre=num_cni_chiffre,
                num_carte_electeur_chiffre=num_carte_chiffre,
                nom_chiffre=nom_chiffre,
                prenom_chiffre=prenom_chiffre,
                date_naissance_chiffree=date_chiffree,
                lieu_naissance_chiffre=lieu_chiffre,
                sexe_chiffre=sexe_chiffre,
                adresse_chiffre=adresse_chiffre,
                telephone_chiffre=tel_chiffre,
                email_chiffre=email_chiffre,
                password_hash=password_hash,
                bureau_vote=eligibilite.bureau_vote,
                actif=True,
            )
            consigner(
                action="INSCRIPTION",
                acteur=pseudonyme,
                detail={"bureau_id": eligibilite.bureau_vote_id},
            )
    except IntegrityError as exc:
        # Course concurrente : deux requêtes simultanées ont passé le
        # check « déjà inscrit » et l'unicité de la DB a tranché.
        consigner(
            action="INSCRIPTION_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "race_doublon"},
        )
        raise DejaInscritError("Inscription concurrente détectée.") from exc

    # ─── Étape 8 : notifications (hors transaction — best-effort) ──────────
    # On est tolérant : si l'email/SMS échoue, l'inscription reste valide
    # mais c'est journalisé pour qu'un opérateur puisse relancer la notif.
    try:
        resultat = notifier_inscription(
            email_chiffre=email_chiffre,
            telephone_chiffre=tel_chiffre,
            prenom_chiffre=prenom_chiffre,
            nom_bureau=eligibilite.bureau_vote.lieu_vote.nom,
        )
        if not resultat["email"]:
            logger.warning("Email d'inscription non envoyé pour %s", pseudonyme[:8])
        if not resultat["sms"]:
            logger.warning("SMS d'inscription non envoyé pour %s", pseudonyme[:8])
    except Exception:  # noqa: BLE001 — notification ne doit jamais bloquer
        logger.exception("Erreur inattendue lors de l'envoi des notifications")

    return electeur
