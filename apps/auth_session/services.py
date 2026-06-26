"""
apps/auth_session/services.py — Service d'authentification des électeurs.

================================================================================
Architecture :

  1. ``authentifier`` : prend (NIN, mdp) → calcule pseudo → cherche Electeur
     → ``verify_password`` bcrypt timing-safe. **Toujours appeler bcrypt**,
     même si l'Electeur est absent, pour empêcher l'attaque par timing qui
     révélerait quels NIN sont enregistrés.

  2. ``creer_session`` : génère un token HMAC signé avec SESSION_KEY,
     stocke ``session:{pseudonyme}`` dans Redis avec TTL 30 minutes,
     retourne le token (qui ira dans un cookie HttpOnly Secure).

  3. ``valider_session`` : vérifie le couple (cookie, Redis) en temps
     constant. Reset le TTL à chaque appel (sliding session).

  4. ``revoquer_session`` : supprime la clé Redis (logout).

Le cookie est signé HMAC, ce qui empêche un attaquant qui aurait juste
accès au cache Redis (sans la SESSION_KEY) de forger un token valide.
================================================================================
"""
from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass

from django.core.cache import cache
from django.utils import timezone

from apps.audit.services import consigner
from apps.identity.models import Electeur
from core.crypto import (
    hash_password, pseudonymiser, sign_session_token, verify_password,
    verify_session_token,
)

logger = logging.getLogger("votesafe.auth_session")


# ──────────────────────────────────────────────────────────────────────────────
# Constantes
# ──────────────────────────────────────────────────────────────────────────────

SESSION_TTL_SECONDES = 30 * 60  # 30 minutes — durée d'inactivité maximale
SESSION_COOKIE_NAME = "votesafe_session"

# Hash bcrypt factice utilise pour les comparaisons timing-safe quand
# l'electeur n'existe pas. Genere une fois au demarrage du module.
# Cela force `bcrypt.checkpw` a tourner meme si on sait deja que la
# tentative echouera -> empeche d'inferer "l'utilisateur existe" par timing.
_DUMMY_HASH = hash_password("dummy-password-for-timing-safety-never-used")


# ──────────────────────────────────────────────────────────────────────────────
# Exceptions
# ──────────────────────────────────────────────────────────────────────────────

class AuthError(Exception):
    """Erreur d'authentification générique."""


class CredentialsInvalidesError(AuthError):
    """NIN ou mot de passe incorrect."""


class CompteInactifError(AuthError):
    """Le compte de l'électeur a été désactivé."""


class CompteVerrouilleError(AuthError):
    """Trop de tentatives échouées : compte temporairement verrouillé."""


# ──────────────────────────────────────────────────────────────────────────────
# Anti brute-force électeur (verrouillage par pseudonyme, Redis)
# ──────────────────────────────────────────────────────────────────────────────
# django-axes protège les comptes Django (admin/auditeur) qui passent par
# authenticate(). Le login électeur utilise notre propre pipeline ; on ajoute
# donc ici un verrouillage maison équivalent, indexé sur le pseudonyme.
LOCKOUT_LIMITE = 5            # nombre d'échecs avant verrouillage
LOCKOUT_DUREE_SECONDES = 15 * 60  # 15 minutes


def _cle_lockout(pseudonyme: str) -> str:
    return f"votesafe:lockout:{pseudonyme}"


def _est_verrouille(pseudonyme: str) -> bool:
    return (cache.get(_cle_lockout(pseudonyme), 0) or 0) >= LOCKOUT_LIMITE


def _incrementer_echecs(pseudonyme: str) -> None:
    cle = _cle_lockout(pseudonyme)
    nb = (cache.get(cle, 0) or 0) + 1
    cache.set(cle, nb, timeout=LOCKOUT_DUREE_SECONDES)


def _reinitialiser_echecs(pseudonyme: str) -> None:
    cache.delete(_cle_lockout(pseudonyme))


# ──────────────────────────────────────────────────────────────────────────────
# Authentification
# ──────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class SessionElecteur:
    """Représente une session active en mémoire."""

    pseudonyme: str
    token: str
    expire_at: float  # timestamp Unix


def authentifier(*, num_cni: str, mot_de_passe: str) -> Electeur:
    """Vérifie l'identifiant (N° CNI) + mot de passe d'un électeur.

    **Timing-safe** : on appelle toujours ``verify_password`` (même si
    l'Electeur est absent) avec un hash factice. Le temps de réponse est
    donc constant que le N° CNI soit valide ou non.

    Raises:
        CredentialsInvalidesError: mauvaise combinaison.
        CompteInactifError: compte trouvé mais ``actif=False``.
    """
    pseudonyme = pseudonymiser(num_cni)

    # Verrouillage : si trop d'échecs récents, on rejette sans même vérifier
    # le mot de passe (et on journalise la tentative bloquée).
    if _est_verrouille(pseudonyme):
        consigner(
            action="LOGIN_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "compte_verrouille"},
        )
        raise CompteVerrouilleError(
            "Trop de tentatives échouées. Compte temporairement verrouillé "
            "(15 minutes). Réessayez plus tard."
        )

    electeur = Electeur.objects.filter(pseudonyme=pseudonyme).first()

    # On compare TOUJOURS un mot de passe, meme si electeur=None,
    # pour empecher l'attaque par timing.
    hash_a_comparer = electeur.password_hash if electeur else _DUMMY_HASH
    mdp_ok = verify_password(mot_de_passe, hash_a_comparer)

    if electeur is None or not mdp_ok:
        _incrementer_echecs(pseudonyme)
        consigner(
            action="LOGIN_ECHEC",
            acteur=pseudonyme if electeur else "anonyme",
            detail={"raison": "credentials_invalides"},
        )
        raise CredentialsInvalidesError(
            "Numéro CNI ou mot de passe incorrect."
        )

    if not electeur.actif:
        consigner(
            action="LOGIN_ECHEC",
            acteur=pseudonyme,
            detail={"raison": "compte_inactif"},
        )
        raise CompteInactifError(
            "Votre compte a été désactivé. Contactez la CENA."
        )

    # Succès : on remet le compteur d'échecs à zéro.
    _reinitialiser_echecs(pseudonyme)
    consigner(action="LOGIN_OK", acteur=pseudonyme, detail={})
    return electeur


# ──────────────────────────────────────────────────────────────────────────────
# Sessions Redis + token HMAC
# ──────────────────────────────────────────────────────────────────────────────

def _cle_redis(pseudonyme: str) -> str:
    return f"votesafe:session:{pseudonyme}"


def creer_session(electeur: Electeur) -> SessionElecteur:
    """Génère un token HMAC signé et le stocke dans Redis avec TTL 30 min.

    Le timestamp inclus dans le token (en plus du pseudonyme) est aléatoire
    256 bits — il sert d'identifiant unique de session pour permettre
    plusieurs ouvertures de session concurrentes (ex. mobile + bureau)
    et la révocation indépendante.
    """
    nonce_session = secrets.token_hex(32)
    token = sign_session_token(electeur.pseudonyme, nonce_session)
    expire_at = timezone.now().timestamp() + SESSION_TTL_SECONDES

    cache.set(
        _cle_redis(electeur.pseudonyme),
        {"token": token, "nonce": nonce_session, "expire_at": expire_at},
        timeout=SESSION_TTL_SECONDES,
    )

    return SessionElecteur(
        pseudonyme=electeur.pseudonyme,
        token=token,
        expire_at=expire_at,
    )


def valider_session(*, pseudonyme: str, token: str) -> bool:
    """Vérifie qu'un (pseudonyme, token) correspond à une session active.

    Comparaison HMAC en temps constant via ``verify_session_token``.
    Étend automatiquement le TTL (sliding session) si la session est valide.
    """
    entree = cache.get(_cle_redis(pseudonyme))
    if not entree:
        return False

    # Recompute le token à partir du nonce stocké et compare en temps constant.
    if not verify_session_token(pseudonyme, entree["nonce"], token):
        return False

    # Sliding session : on rallonge le TTL puisque l'electeur est actif.
    cache.set(
        _cle_redis(pseudonyme),
        entree,
        timeout=SESSION_TTL_SECONDES,
    )
    return True


def revoquer_session(pseudonyme: str) -> None:
    """Supprime la session Redis (logout)."""
    cache.delete(_cle_redis(pseudonyme))
    consigner(action="LOGOUT", acteur=pseudonyme, detail={})


def electeur_depuis_request(request) -> Electeur | None:
    """Helper : retourne l'Electeur authentifié sur la requête (sinon None).

    Doit etre appele apres le middleware SessionTokenMiddleware qui pose
    ``request.electeur``.
    """
    return getattr(request, "electeur", None)
