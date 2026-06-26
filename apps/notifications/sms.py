"""
apps/notifications/sms.py — Abstraction d'envoi SMS avec backends interchangeables.

================================================================================
Trois backends fournis :

  - :class:`ConsoleSmsBackend` (par défaut)
        Journalise le SMS dans le terminal Django (via ``logger.info``).
        Aucun appel réseau, pas de credentials requis. Utile en dev / CI /
        tant que le compte Twilio n'est pas créé.

  - :class:`TwilioSmsBackend`
        Vrai envoi via l'API Twilio. Activé automatiquement dès que les
        variables ``TWILIO_ACCOUNT_SID``, ``TWILIO_AUTH_TOKEN``,
        ``TWILIO_FROM_NUMBER`` sont définies avec des valeurs réalistes
        (SID commence par ``AC`` et longueur 34).

  - :class:`InMemorySmsBackend`
        Stocke les envois dans une liste pour les tests unitaires. Sert
        de double de test (test double) sans dépendance externe.

Le choix du backend est fait par :func:`get_sms_backend` au moment de
l'envoi — pas à l'import — pour permettre aux tests de manipuler
``settings.SMS_BACKEND`` à la volée.
================================================================================
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Protocol

from django.conf import settings

logger = logging.getLogger("votesafe.notifications.sms")


# ──────────────────────────────────────────────────────────────────────────────
# Protocole commun
# ──────────────────────────────────────────────────────────────────────────────

class SmsBackend(Protocol):
    """Interface minimale qu'un backend SMS doit implémenter."""

    def envoyer(self, *, destinataire: str, corps: str) -> bool:
        """Envoie un SMS. Retourne True si l'envoi a réussi, False sinon.

        Args:
            destinataire: numéro de téléphone international (ex. +221770000000).
            corps: contenu du message (≤ 160 caractères recommandés).
        """
        ...


# ──────────────────────────────────────────────────────────────────────────────
# Console backend (défaut — pas d'appel réseau)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class ConsoleSmsBackend:
    """Backend qui journalise le SMS au lieu de l'envoyer.

    Idéal en dev et en CI. Aucune dépendance externe, aucun secret requis.
    """

    nom: str = "console"

    def envoyer(self, *, destinataire: str, corps: str) -> bool:
        # En log INFO pour qu'on voie le SMS dans la console du runserver
        # tout en pouvant masquer si besoin via niveau WARNING en prod.
        logger.info(
            "[SMS console] -> %s : %s",
            _masquer_numero(destinataire),
            corps[:60] + ("…" if len(corps) > 60 else ""),
        )
        return True


# ──────────────────────────────────────────────────────────────────────────────
# In-memory backend (tests)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class InMemorySmsBackend:
    """Backend de test — accumule les envois en mémoire.

    Réinitialiser entre les tests via ``InMemorySmsBackend.envois.clear()``.
    """

    nom: str = "memory"
    envois: list[dict[str, str]] = field(default_factory=list)

    def envoyer(self, *, destinataire: str, corps: str) -> bool:
        self.envois.append({"to": destinataire, "body": corps})
        return True


# ──────────────────────────────────────────────────────────────────────────────
# Twilio backend (prod ; activé quand les creds sont valides)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class TwilioSmsBackend:
    """Backend Twilio — appelle l'API REST officielle.

    Les credentials viennent de l'environnement (settings.TWILIO_*).
    Le client Twilio est instancié paresseusement (au premier ``envoyer``)
    pour éviter de payer le coût d'import quand on ne s'en sert pas.
    """

    nom: str = "twilio"

    def envoyer(self, *, destinataire: str, corps: str) -> bool:
        try:
            from twilio.base.exceptions import TwilioException
            from twilio.rest import Client
        except ImportError:
            logger.error("[SMS twilio] paquet 'twilio' non installé — abandon.")
            return False

        try:
            client = Client(settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN)
            message = client.messages.create(
                body=corps,
                from_=settings.TWILIO_FROM_NUMBER,
                to=destinataire,
            )
            logger.info(
                "[SMS twilio] envoyé -> %s, sid=%s",
                _masquer_numero(destinataire), message.sid,
            )
            return True
        except TwilioException as exc:
            logger.error(
                "[SMS twilio] échec d'envoi -> %s : %s",
                _masquer_numero(destinataire), exc,
            )
            return False


# ──────────────────────────────────────────────────────────────────────────────
# Sélection du backend
# ──────────────────────────────────────────────────────────────────────────────

def _twilio_credentials_valides() -> bool:
    """Détecte si l'environnement contient des credentials Twilio réalistes.

    Critère : ``TWILIO_ACCOUNT_SID`` commence par ``AC`` ET fait 34 chars,
    ET ``TWILIO_AUTH_TOKEN`` non vide et différent de la valeur sandbox-bidon
    ``"test-token"`` du conftest, ET ``TWILIO_FROM_NUMBER`` non vide.
    """
    sid = getattr(settings, "TWILIO_ACCOUNT_SID", "") or ""
    token = getattr(settings, "TWILIO_AUTH_TOKEN", "") or ""
    from_num = getattr(settings, "TWILIO_FROM_NUMBER", "") or ""

    return (
        sid.startswith("AC") and len(sid) == 34
        # nosec B105: "test-token" est un sentinel comparé pour détecter la valeur
        # bidon utilisée en CI/dev (cf. conftest.py), PAS un mot de passe.
        and token and token != "test-token"  # nosec B105
        and from_num.startswith("+")
    )


# Cache module-level pour InMemorySmsBackend (un test peut récupérer la
# même instance pour lire ``envois``).
_in_memory_instance: InMemorySmsBackend | None = None


def get_sms_backend() -> SmsBackend:
    """Retourne le backend approprié selon la configuration.

    Ordre de priorité :
      1. ``settings.SMS_BACKEND`` explicite (``console`` / ``memory`` / ``twilio``)
      2. Auto-détection : credentials Twilio valides → Twilio ; sinon console.
    """
    explicite = getattr(settings, "SMS_BACKEND", "").lower()

    if explicite == "memory":
        global _in_memory_instance
        if _in_memory_instance is None:
            _in_memory_instance = InMemorySmsBackend()
        return _in_memory_instance
    if explicite == "console":
        return ConsoleSmsBackend()
    if explicite == "twilio":
        return TwilioSmsBackend()

    # Auto-détection.
    if _twilio_credentials_valides():
        return TwilioSmsBackend()
    return ConsoleSmsBackend()


# ──────────────────────────────────────────────────────────────────────────────
# Utilitaires
# ──────────────────────────────────────────────────────────────────────────────

def _masquer_numero(numero: str) -> str:
    """Masque le numéro pour les logs : +221****0000 au lieu du complet."""
    if len(numero) <= 6:
        return "***"
    return numero[:4] + "*" * (len(numero) - 8) + numero[-4:]


def envoyer_sms(*, destinataire: str, corps: str) -> bool:
    """Façade haut niveau : sélectionne le backend et envoie.

    À utiliser depuis le code applicatif plutôt que d'instancier un backend
    directement. Garantit que l'envoi respecte la config courante.
    """
    backend = get_sms_backend()
    return backend.envoyer(destinataire=destinataire, corps=corps)
