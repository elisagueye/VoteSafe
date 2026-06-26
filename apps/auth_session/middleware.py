"""
apps/auth_session/middleware.py — Middleware de vérification du token de session.

Lit le cookie ``votesafe_session`` (HttpOnly), extrait pseudonyme + token,
valide via Redis + HMAC. Pose ``request.electeur`` ou laisse à ``None``.

Ne bloque AUCUNE requête — c'est aux décorateurs ``@can_vote``, etc., de
refuser l'accès aux vues protégées.
"""
from __future__ import annotations

import logging

from apps.auth_session.services import (
    SESSION_COOKIE_NAME, valider_session,
)
from apps.identity.models import Electeur

logger = logging.getLogger("votesafe.auth_session.middleware")


class SessionTokenMiddleware:
    """Middleware qui peuple ``request.electeur`` selon le cookie de session."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.electeur = None
        raw = request.COOKIES.get(SESSION_COOKIE_NAME)
        if raw:
            # Format du cookie : ``<pseudonyme>:<token>``.
            # Le pseudonyme fait toujours 64 chars hex donc on peut découper
            # de manière déterministe.
            try:
                pseudo, token = raw.split(":", 1)
                if len(pseudo) == 64 and valider_session(pseudonyme=pseudo, token=token):
                    request.electeur = Electeur.objects.filter(
                        pseudonyme=pseudo, actif=True,
                    ).first()
            except (ValueError, AttributeError):
                pass  # Cookie malformé — ignoré silencieusement.

        return self.get_response(request)
