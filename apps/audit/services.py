"""
apps/audit/services.py — API métier pour écrire dans le journal d'audit.

Le reste du code de VoteSafe écrit dans le journal UNIQUEMENT via la fonction
``consigner()`` exposée ici. C'est le point unique de contrôle qui garantit :

  1. **Atomicité du chaînage** : un verrou ``SELECT ... FOR UPDATE`` sur la
     dernière entrée empêche deux écritures concurrentes de calculer leur
     ``hash_precedent`` à partir du même ``hash_entree`` (race condition
     classique → chaîne corrompue dès la 2ᵉ écriture).

  2. **Refus des données personnelles** : ``detail`` ne peut contenir aucune
     clé de la liste ``_PII_BLACKLIST``. Tentative → ``ValueError`` (qui
     casse le code appelant — on préfère ça à une fuite RGPD silencieuse).

  3. **Validation du code d'action** : ``action`` doit appartenir à
     :class:`apps.audit.models.Action`. Faute de frappe → ``ValueError``.

  4. **Validation de l'acteur** : pseudonyme HMAC 64-hex OU mot-clé système
     parmi {"system", "admin", "auditeur", "anonyme"}.
"""
from __future__ import annotations

import re
from typing import Any

from django.db import transaction
from django.utils import timezone

from apps.audit.hash_chain import calculer_hash_entree, derniere_entree_hash
from apps.audit.models import Action, AuditLog


# ──────────────────────────────────────────────────────────────────────────────
# Listes noires / blanches
# ──────────────────────────────────────────────────────────────────────────────

#: Clés interdites dans ``detail`` — toute donnée personnelle directement
#: identifiante doit rester chiffrée dans la table Electeur, JAMAIS journalisée.
_PII_BLACKLIST: frozenset[str] = frozenset({
    "nin", "cin", "num_electeur", "numero_electeur",
    "nom", "prenom", "prenoms", "nom_complet",
    "date_naissance", "lieu_naissance", "sexe",
    "telephone", "tel", "mobile", "phone",
    "email", "courriel", "adresse", "address",
    "password", "mot_de_passe", "mdp",
    "ip", "ip_address",  # vie privée — masquer ou hasher en amont
})

#: Valeurs ``acteur`` autorisées en dehors d'un pseudonyme HMAC.
_ACTEURS_SYSTEME: frozenset[str] = frozenset({
    "system", "admin", "auditeur", "anonyme", "cron",
})

#: Pseudonyme HMAC = 64 chars hexadécimaux. Format produit par
#: ``core.crypto.pseudonymiser``.
_PSEUDONYME_RE = re.compile(r"^[0-9a-f]{64}$")


# ──────────────────────────────────────────────────────────────────────────────
# Validations internes
# ──────────────────────────────────────────────────────────────────────────────

def _valider_action(action: str) -> None:
    """Refuse une action absente de l'énumération :class:`Action`."""
    if action not in Action.values:
        raise ValueError(
            f"Action inconnue : {action!r}. Codes autorisés : {sorted(Action.values)}"
        )


def _valider_acteur(acteur: str) -> None:
    """Refuse un ``acteur`` qui n'est ni système ni pseudonyme HMAC."""
    if acteur in _ACTEURS_SYSTEME:
        return
    # Préfixe admin:<pseudo> autorisé pour distinguer les actions admin.
    if acteur.startswith("admin:") and _PSEUDONYME_RE.fullmatch(acteur[6:]):
        return
    if _PSEUDONYME_RE.fullmatch(acteur):
        return
    raise ValueError(
        f"Acteur invalide : {acteur!r}. "
        f"Attendu : pseudonyme HMAC 64-hex, "
        f"« admin:<pseudo> », ou l'un de {sorted(_ACTEURS_SYSTEME)}."
    )


def _refuser_pii(detail: dict[str, Any], chemin: str = "") -> None:
    """Parcourt récursivement ``detail`` et lève si une clé PII est rencontrée.

    On scanne en profondeur car un dev pourrait écrire
    ``detail={"context": {"nin": ...}}`` croyant échapper à la blacklist.
    """
    for cle, valeur in detail.items():
        cle_basse = cle.lower()
        if cle_basse in _PII_BLACKLIST:
            raise ValueError(
                f"Donnée personnelle interdite dans le journal d'audit : "
                f"clé {chemin + cle!r} appartient à la liste noire. "
                f"Utiliser le pseudonyme HMAC ou un identifiant indirect."
            )
        if isinstance(valeur, dict):
            _refuser_pii(valeur, chemin=chemin + cle + ".")


# ──────────────────────────────────────────────────────────────────────────────
# API publique
# ──────────────────────────────────────────────────────────────────────────────

def consigner(
    action: str,
    acteur: str = "system",
    detail: dict[str, Any] | None = None,
) -> AuditLog:
    """Crée une entrée d'audit chaînée à la précédente, de manière atomique.

    L'opération est entièrement contenue dans une transaction ; en cas
    d'échec à n'importe quelle étape (validation, conflit de verrou,
    contrainte DB), AUCUNE écriture n'a lieu.

    Args:
        action: code d'action — doit être membre de :class:`Action`.
        acteur: pseudonyme HMAC 64-hex, ``"admin:<pseudo>"``, ou mot-clé
            système (``"system"``, ``"admin"``, ``"auditeur"``, ``"anonyme"``,
            ``"cron"``).
        detail: contexte structuré — toute clé de la liste noire PII lève
            ``ValueError``. La structure est figée dans le hash, donc deux
            ``detail`` équivalents (mêmes clés/valeurs) produisent le même
            hash quel que soit l'ordre d'insertion.

    Returns:
        L'instance ``AuditLog`` créée (avec ``pk`` et ``hash_entree`` remplis).

    Raises:
        ValueError: action inconnue, acteur mal formé, ou PII dans ``detail``.
    """
    detail = dict(detail) if detail is not None else {}

    # ─── Validation (avant tout I/O) ─────────────────────────────────────────
    _valider_action(action)
    _valider_acteur(acteur)
    _refuser_pii(detail)

    # ─── Écriture atomique avec verrou sur la dernière entrée ────────────────
    # Le verrou ``SELECT ... FOR UPDATE`` sérialise les écritures concurrentes :
    # une transaction T2 qui tente d'insérer pendant que T1 détient le verrou
    # attendra que T1 commit (et lira donc le hash_entree à jour de T1).
    #
    # Pour la première entrée (table vide), le verrou ne porte sur rien — on
    # accepte la course (improbable au démarrage du système, et la 2ᵉ TX
    # verra la 1ʳᵉ entrée en lecture).
    with transaction.atomic():
        # On verrouille la dernière entrée pour que ``derniere_entree_hash()``
        # renvoie une valeur stable jusqu'à la fin de la transaction.
        AuditLog.objects.select_for_update().order_by("-id").first()
        hash_precedent = derniere_entree_hash()

        horodatage = timezone.now()
        hash_entree = calculer_hash_entree(
            action, acteur, detail, horodatage, hash_precedent
        )

        log = AuditLog(
            horodatage=horodatage,
            action=action,
            acteur=acteur,
            detail=detail,
            hash_precedent=hash_precedent,
            hash_entree=hash_entree,
        )
        log.save()
        return log


def consigner_systeme(action: str, **detail: Any) -> AuditLog:
    """Sucre syntaxique : ``consigner(action, acteur="system", detail=detail)``.

    Pour les évènements automatiques sans utilisateur identifié (cron,
    démarrage, vérification d'audit, etc.).
    """
    return consigner(action=action, acteur="system", detail=detail)
