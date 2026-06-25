"""
Tests unitaires pour apps/audit/hash_chain.py.

Ces tests ne touchent pas la base de données — ils valident uniquement la
sérialisation canonique et le calcul de hash. Les tests d'intégration
(``verifier_chaine`` sur des objets persistés) sont dans ``test_services.py``.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

import pytest

from apps.audit.hash_chain import (
    calculer_hash_entree,
    canonical_payload,
)


# Horodatage fixe pour des hashes reproductibles dans les tests.
TS = datetime(2026, 5, 19, 10, 0, 0, tzinfo=timezone.utc)


class TestCanonicalPayload:
    """Vérifie la propriété de déterminisme du payload canonique."""

    def test_payload_format_attendu(self):
        """Format : action|acteur|json|isoformat."""
        payload = canonical_payload("INSCRIPTION", "system", {"k": 1}, TS)
        action, acteur, j, iso = payload.split("|")
        assert action == "INSCRIPTION"
        assert acteur == "system"
        assert json.loads(j) == {"k": 1}
        assert iso.startswith("2026-05-19T10:00:00")

    def test_determinisme_meme_input(self):
        """Mêmes inputs → même payload binaire."""
        p1 = canonical_payload("VOTE_SOUMIS", "abc", {"x": 1, "y": 2}, TS)
        p2 = canonical_payload("VOTE_SOUMIS", "abc", {"x": 1, "y": 2}, TS)
        assert p1 == p2

    def test_ordre_des_cles_indifferent(self):
        """Propriété cruciale : {a:1,b:2} et {b:2,a:1} produisent le même hash.

        Sans cette propriété, deux clients qui envoient le même contenu dans
        un ordre différent généreraient des chaînes incompatibles.
        """
        p1 = canonical_payload("VOTE_SOUMIS", "abc", {"a": 1, "b": 2}, TS)
        p2 = canonical_payload("VOTE_SOUMIS", "abc", {"b": 2, "a": 1}, TS)
        assert p1 == p2

    def test_valeurs_unicode_preservees(self):
        """Les noms de bureau de vote peuvent contenir des accents."""
        payload = canonical_payload(
            "ELECTION_CREEE", "system", {"bureau": "École Médina"}, TS
        )
        assert "École Médina" in payload
        # Sanity : décodable en UTF-8 sans perte.
        assert payload.encode("utf-8").decode("utf-8") == payload

    def test_changement_detail_change_payload(self):
        p1 = canonical_payload("VOTE_SOUMIS", "abc", {"x": 1}, TS)
        p2 = canonical_payload("VOTE_SOUMIS", "abc", {"x": 2}, TS)
        assert p1 != p2

    def test_changement_acteur_change_payload(self):
        p1 = canonical_payload("VOTE_SOUMIS", "alice", {}, TS)
        p2 = canonical_payload("VOTE_SOUMIS", "bob", {}, TS)
        assert p1 != p2

    def test_detail_vide_accepte(self):
        """Un dict vide doit produire ``{}`` (JSON le plus court)."""
        payload = canonical_payload("LOGOUT", "system", {}, TS)
        assert "|{}|" in payload


class TestCalculerHashEntree:
    """Vérifie le calcul de l'empreinte chaînée."""

    def test_format_hex_64(self):
        """Une empreinte SHA-256 = 64 chars hexadécimaux."""
        h = calculer_hash_entree("LOGOUT", "system", {}, TS, "")
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)

    def test_correspond_a_sha256_attendu(self):
        """Validation mathématique : on recalcule le hash à la main."""
        payload = canonical_payload("LOGOUT", "system", {}, TS)
        prev = "0" * 64
        attendu = hashlib.sha256(f"{payload}{prev}".encode()).hexdigest()
        assert calculer_hash_entree("LOGOUT", "system", {}, TS, prev) == attendu

    def test_premier_log_prev_hash_vide(self):
        """La première entrée a un ``hash_precedent`` vide."""
        h = calculer_hash_entree("SYSTEM_INIT", "system", {}, TS, "")
        # On ne teste pas la valeur exacte — juste que ça ne plante pas
        # et que le format est correct.
        assert len(h) == 64

    def test_changement_prev_change_hash(self):
        """Modifier le hash précédent change le hash courant
        — c'est ce qui rend la rupture détectable.
        """
        h1 = calculer_hash_entree("LOGOUT", "system", {}, TS, "a" * 64)
        h2 = calculer_hash_entree("LOGOUT", "system", {}, TS, "b" * 64)
        assert h1 != h2

    def test_changement_horodatage_change_hash(self):
        """Modifier l'horodatage d'un log existant casse son hash."""
        h1 = calculer_hash_entree("LOGOUT", "system", {}, TS, "")
        ts2 = TS.replace(second=1)
        h2 = calculer_hash_entree("LOGOUT", "system", {}, ts2, "")
        assert h1 != h2

    @pytest.mark.parametrize(
        "field,value1,value2",
        [
            ("action", "LOGIN_OK", "LOGIN_ECHEC"),
            ("acteur", "alice", "bob"),
        ],
    )
    def test_changement_champ_change_hash(self, field, value1, value2):
        """Toute mutation d'un champ donne un hash différent."""
        kwargs1 = {"action": "LOGOUT", "acteur": "system", "detail": {},
                   "horodatage": TS, "hash_precedent": ""}
        kwargs2 = dict(kwargs1)
        kwargs1[field] = value1
        kwargs2[field] = value2
        h1 = calculer_hash_entree(**kwargs1)
        h2 = calculer_hash_entree(**kwargs2)
        assert h1 != h2
