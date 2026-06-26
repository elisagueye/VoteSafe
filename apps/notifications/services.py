"""
apps/notifications/services.py — Façades métier pour notifier les électeurs.

Ces fonctions sont l'API publique consommée depuis ``apps.identity.services``
au moment de l'inscription. Elles encapsulent :

  - le déchiffrement EN MÉMOIRE des champs personnels (téléphone, email,
    prénom) juste le temps de composer la notification,
  - la suppression IMMÉDIATE des variables locales contenant ces données
    (``del`` explicite) après envoi,
  - la sélection du canal (email = principal, SMS = secondaire / Twilio
    optionnel).
"""
from __future__ import annotations

import logging

from django.conf import settings

from apps.notifications.email import envoyer_email
from apps.notifications.sms import envoyer_sms
from core.crypto import dechiffrer


logger = logging.getLogger("votesafe.notifications")


def notifier_inscription(
    *,
    email_chiffre: str,
    telephone_chiffre: str,
    prenom_chiffre: str,
    nom_bureau: str,
) -> dict[str, bool]:
    """Notifie un nouvel inscrit par email (canal principal) ET SMS (si configuré).

    Le canal email est obligatoire ; le SMS est best-effort (peut échouer
    sans bloquer l'inscription, par exemple si l'utilisateur n'a pas
    encore configuré Twilio).

    Args:
        email_chiffre: ciphertext Fernet de l'adresse email.
        telephone_chiffre: ciphertext Fernet du numéro de téléphone.
        prenom_chiffre: ciphertext Fernet du prénom (utilisé pour personnaliser).
        nom_bureau: nom du bureau de vote (donnée non personnelle).

    Returns:
        ``{"email": bool, "sms": bool}`` indiquant le succès de chaque canal.
    """
    # ─── Déchiffrement EN MÉMOIRE — minimiser la durée de vie en clair ──────
    email: str | None = None
    telephone: str | None = None
    prenom: str | None = None

    try:
        email = dechiffrer(email_chiffre)
        telephone = dechiffrer(telephone_chiffre)
        prenom = dechiffrer(prenom_chiffre)

        # Compositions locales — le moins de variables possible.
        contexte = {"prenom": prenom, "nom_bureau": nom_bureau}

        email_ok = envoyer_email(
            destinataire=email,
            sujet="Bienvenue sur VoteSafe — votre compte est créé",
            template_txt="notifications/email/inscription.txt",
            template_html="notifications/email/inscription.html",
            contexte=contexte,
        )

        # SMS : envoye UNIQUEMENT si NOTIFICATIONS_SMS_ENABLED=True dans
        # settings/.env. Tant que le compte Twilio n'est pas operationnel,
        # on ne tente meme pas l'envoi (evite des logs inutiles).
        sms_ok = False
        if getattr(settings, "NOTIFICATIONS_SMS_ENABLED", False):
            sms_ok = envoyer_sms(
                destinataire=telephone,
                corps=(
                    f"VoteSafe : bonjour {prenom}, votre inscription est validee. "
                    f"Bureau : {nom_bureau}."
                ),
            )

        return {"email": email_ok, "sms": sms_ok}

    finally:
        # Suppression explicite des variables contenant les données en clair.
        # Python collecte les références — c'est plus une discipline qu'une
        # garantie sécuritaire, mais ça évite qu'une exception ultérieure
        # ait accès à ces variables dans son frame.
        del email
        del telephone
        del prenom


def notifier_vote(
    *,
    email_chiffre: str,
    election_titre: str,
    date_vote: str,
) -> bool:
    """Confirme par email qu'un vote a été enregistré.

    ⚠️  ANONYMAT : cet email ne contient NI le candidat choisi, NI le code de
    preuve (nonce). Il indique seulement l'horodatage et rappelle de conserver
    le récépissé. Le contenu du vote n'est jamais transmis.

    Cette fonction est appelée depuis la VUE de soumission de vote (qui connaît
    l'électeur via ``request.electeur``), et NON depuis le service de vote
    ``soumettre_commitment`` qui, lui, ne manipule que le pseudonyme pour
    préserver l'anonymat structurel.

    Args:
        email_chiffre: ciphertext Fernet de l'adresse email de l'électeur.
        election_titre: titre de l'élection (donnée publique).
        date_vote: horodatage lisible de l'envoi (str pré-formatée).

    Returns:
        ``True`` si l'email est parti, ``False`` sinon (best-effort).
    """
    email: str | None = None
    try:
        email = dechiffrer(email_chiffre)
        return envoyer_email(
            destinataire=email,
            sujet="VoteSafe — confirmation de votre vote",
            template_txt="notifications/email/vote.txt",
            template_html="notifications/email/vote.html",
            contexte={"election_titre": election_titre, "date_vote": date_vote},
        )
    except Exception:  # noqa: BLE001 — la notification ne doit jamais bloquer le vote
        logger.exception("Erreur lors de l'envoi de l'email de confirmation de vote")
        return False
    finally:
        del email
