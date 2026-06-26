"""
apps/notifications/email.py — Envoi d'emails de notification.

Utilise l'API standard Django ``send_mail`` / ``EmailMultiAlternatives``.
Le backend SMTP est configuré dans ``config/settings/base.py`` ; en dev,
on utilise le ``console.EmailBackend`` qui affiche le mail dans le terminal
du ``runserver`` au lieu de l'envoyer.

⚠️  Règle métier : aucun email ne doit contenir de PII directement
    identifiante (NIN, date de naissance complète). Ne sont autorisés :
    le prénom seul, le nom du bureau de vote, l'adresse du lieu de vote.
"""
from __future__ import annotations

import logging

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string

logger = logging.getLogger("votesafe.notifications.email")


def envoyer_email(
    *,
    destinataire: str,
    sujet: str,
    template_txt: str,
    template_html: str | None = None,
    contexte: dict | None = None,
) -> bool:
    """Rend un template d'email et l'envoie au destinataire.

    Args:
        destinataire: adresse email (déchiffrée par l'appelant juste avant
            l'envoi, et supprimée immédiatement après — voir
            ``apps.notifications.services``).
        sujet: ligne d'objet (texte court, sans PII).
        template_txt: chemin du template texte (rendu obligatoire — fallback
            quand le destinataire bloque le HTML).
        template_html: chemin du template HTML (optionnel, alternative riche).
        contexte: dict passé au moteur de template.

    Returns:
        ``True`` si l'email a quitté la file d'envoi, ``False`` en cas d'échec
        de connexion SMTP ou de template manquant.
    """
    contexte = contexte or {}

    try:
        corps_txt = render_to_string(template_txt, contexte)
        corps_html = render_to_string(template_html, contexte) if template_html else None
    except Exception as exc:  # noqa: BLE001 — on logge sans révéler le détail
        logger.error("Erreur de rendu de template email %s : %s", template_txt, exc)
        return False

    message = EmailMultiAlternatives(
        subject=sujet,
        body=corps_txt,
        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "noreply@votesafe.sn"),
        to=[destinataire],
    )
    if corps_html:
        message.attach_alternative(corps_html, "text/html")

    try:
        nb = message.send(fail_silently=False)
        logger.info("Email envoyé -> %s (sujet=%r)", _masquer_email(destinataire), sujet)
        return nb > 0
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "Échec envoi email -> %s : %s",
            _masquer_email(destinataire), exc,
        )
        return False


def _masquer_email(email: str) -> str:
    """Masque l'email pour les logs : « j***@example.com »."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 1:
        return f"*@{domain}"
    return f"{local[0]}{'*' * (len(local) - 1)}@{domain}"
