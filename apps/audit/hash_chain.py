"""
apps/audit/hash_chain.py — Sérialisation canonique et vérification de chaîne.

================================================================================
Algorithme de la chaîne :

  hash_entree_N = SHA-256(payload_canonique_N ∥ hash_entree_{N-1})
  payload_canonique_N = "action|acteur|json_canonique(detail)|iso8601(horodatage)"

  Pour la première entrée : hash_entree_{N-1} = "".

Toute modification d'un champ (action, acteur, detail, horodatage) d'une
entrée change son hash, ce qui invalide tous les hashes des entrées
suivantes — la rupture est détectable en parcourant la chaîne.

Choix de sérialisation :
  - **JSON canonique** : ``json.dumps(detail, sort_keys=True, ensure_ascii=False,
    separators=(",", ":"))`` garantit que ``{"a":1,"b":2}`` et ``{"b":2,"a":1}``
    produisent le MÊME hash.
  - **Horodatage tronqué à la microseconde** : ``isoformat(timespec="microseconds")``
    pour aligner sur la précision PostgreSQL ``TIMESTAMP``.
  - **Séparateur ``|``** entre champs : caractère imprimable absent des
    encodings JSON, des identifiants de pseudonyme (hex), et des codes
    d'action (UPPER_SNAKE_CASE) → pas d'ambiguïté.

Toutes les primitives SHA-256 passent par ``core.crypto.hash_chain_entry``
(règle non-négociable n°6 — centralisation des primitives).
================================================================================
"""
from __future__ import annotations

import hmac
import json
from datetime import datetime
from typing import Any

from core.crypto import hash_chain_entry


# ──────────────────────────────────────────────────────────────────────────────
# Sérialisation canonique
# ──────────────────────────────────────────────────────────────────────────────

_FIELD_SEPARATOR = "|"


def _canonical_json(detail: dict[str, Any]) -> str:
    """Sérialise un dict en JSON déterministe.

    - ``sort_keys=True`` : ordre alphabétique des clés (pour la reproductibilité).
    - ``separators=(",", ":")`` : pas d'espace (économise des octets et fixe
      la sortie).
    - ``ensure_ascii=False`` : conserve les caractères Unicode tels quels
      (les noms de bureaux de vote peuvent contenir des accents).
    """
    return json.dumps(detail, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonical_payload(
    action: str,
    acteur: str,
    detail: dict[str, Any],
    horodatage: datetime,
) -> str:
    """Construit le payload canonique servant d'entrée au hash.

    Le format est délibérément simple et lisible humainement pour faciliter
    l'audit manuel : un auditeur peut vérifier un log à la main avec
    ``sha256sum`` sur le payload écrit dans un fichier texte.

    Args:
        action: code de :class:`apps.audit.models.Action`.
        acteur: pseudonyme HMAC ou identifiant système (jamais de PII).
        detail: dict JSON-sérialisable (validé contre la liste noire PII
            au niveau du service ``consigner``).
        horodatage: instant de l'évènement (tz-aware, UTC interne).

    Returns:
        Une chaîne UTF-8 unique pour ce tuple d'inputs.
    """
    parts = [
        action,
        acteur,
        _canonical_json(detail),
        horodatage.isoformat(timespec="microseconds"),
    ]
    return _FIELD_SEPARATOR.join(parts)


def calculer_hash_entree(
    action: str,
    acteur: str,
    detail: dict[str, Any],
    horodatage: datetime,
    hash_precedent: str,
) -> str:
    """Calcule ``hash_entree = SHA-256(payload ∥ hash_precedent)``.

    Délègue à ``core.crypto.hash_chain_entry`` pour respecter la règle de
    centralisation des primitives cryptographiques (règle n°6).
    """
    payload = canonical_payload(action, acteur, detail, horodatage)
    return hash_chain_entry(payload, hash_precedent)


# ──────────────────────────────────────────────────────────────────────────────
# Vérification d'une chaîne complète
# ──────────────────────────────────────────────────────────────────────────────

def verifier_chaine() -> tuple[bool, int | None]:
    """Recalcule la chaîne entière et détecte la première rupture éventuelle.

    L'ordre canonique est l'ordre d'``id`` croissant (clé primaire auto-incr).
    Pour chaque entrée :

      1. On vérifie que ``hash_precedent`` stocké == ``hash_entree`` du log
         précédent (chaînage cohérent).
      2. On recalcule ``hash_entree`` à partir des champs stockés et on le
         compare en temps constant avec ``hmac.compare_digest`` à la valeur
         stockée (intégrité du log lui-même).

    Returns:
        Tuple ``(ok, id_rupture)`` :
          - ``(True, None)`` : chaîne intacte.
          - ``(False, id)`` : ``id`` de la première entrée qui ne valide pas.

    Note de performance : la fonction parcourt la table entière. Pour de très
    gros volumes (>10⁶ logs), envisager une vérification incrémentale
    persistant le dernier hash vérifié — hors scope Sprint 1.
    """
    from apps.audit.models import AuditLog  # import paresseux (boucle d'import)

    prev_hash = ""
    for log in AuditLog.objects.order_by("id").iterator():
        # 1. Cohérence du chaînage.
        if not hmac.compare_digest(log.hash_precedent, prev_hash):
            return False, log.pk
        # 2. Intégrité de l'entrée elle-même.
        attendu = calculer_hash_entree(
            log.action, log.acteur, log.detail, log.horodatage, prev_hash
        )
        if not hmac.compare_digest(log.hash_entree, attendu):
            return False, log.pk
        prev_hash = log.hash_entree
    return True, None


def derniere_entree_hash() -> str:
    """Retourne le ``hash_entree`` du dernier log, ou "" si chaîne vide.

    Utilisé par ``consigner()`` pour récupérer le ``hash_precedent`` de la
    prochaine entrée. Doit être appelé sous verrou (``SELECT FOR UPDATE``)
    pour éviter les races concurrentes.
    """
    from apps.audit.models import AuditLog

    last = AuditLog.objects.order_by("-id").only("hash_entree").first()
    return last.hash_entree if last else ""
