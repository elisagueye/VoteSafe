"""
Tests d'authentification et de gestion des sessions.
"""
from __future__ import annotations

import pytest
from django.core.cache import cache

from apps.auth_session.services import (
    CompteInactifError, CompteVerrouilleError, CredentialsInvalidesError,
    LOCKOUT_LIMITE,
    authentifier, creer_session, revoquer_session, valider_session,
)
from test_helpers import creer_bureau, creer_eligibilite, creer_electeur


pytestmark = pytest.mark.django_db


CNI = "20000000000000002"  # feminin
MDP = "MotDePasseTresLong2026!"


@pytest.fixture(autouse=True)
def _cache_propre():
    """Le LocMemCache de test est partagé : on l'isole entre chaque test pour
    éviter qu'un compteur de verrouillage ne fuite d'un test à l'autre."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def electeur(db):
    bureau = creer_bureau()
    creer_eligibilite(CNI, bureau)
    return creer_electeur(CNI, MDP, bureau)


# ──────────────────────────────────────────────────────────────────────────────
# authentifier
# ──────────────────────────────────────────────────────────────────────────────

class TestAuthentifier:

    def test_credentials_valides(self, electeur):
        e = authentifier(num_cni=CNI, mot_de_passe=MDP)
        assert e.pk == electeur.pk

    def test_mauvais_mdp_refuse(self, electeur):
        with pytest.raises(CredentialsInvalidesError):
            authentifier(num_cni=CNI, mot_de_passe="mauvais")

    def test_cni_inconnu_refuse(self, db):
        """CNI absent → même message d'erreur (anti-énumération)."""
        with pytest.raises(CredentialsInvalidesError):
            authentifier(num_cni="99999999999999999", mot_de_passe="x")

    def test_compte_inactif_refuse(self, electeur):
        electeur.actif = False
        electeur.save()
        with pytest.raises(CompteInactifError):
            authentifier(num_cni=CNI, mot_de_passe=MDP)

    def test_authentification_log_audit(self, electeur):
        from apps.audit.models import AuditLog
        from core.crypto import pseudonymiser
        authentifier(num_cni=CNI, mot_de_passe=MDP)
        log = AuditLog.objects.order_by("-id").first()
        assert log.action == "LOGIN_OK"
        assert log.acteur == pseudonymiser(CNI)


# ──────────────────────────────────────────────────────────────────────────────
# Anti brute-force électeur (verrouillage par pseudonyme)
# ──────────────────────────────────────────────────────────────────────────────

class TestVerrouillageElecteur:

    def test_verrouillage_apres_trop_d_echecs(self, electeur):
        """Après LOCKOUT_LIMITE échecs, le compte est verrouillé : même le bon
        mot de passe est rejeté tant que le verrou n'a pas expiré."""
        for _ in range(LOCKOUT_LIMITE):
            with pytest.raises(CredentialsInvalidesError):
                authentifier(num_cni=CNI, mot_de_passe="mauvais")

        # Verrou actif → CompteVerrouilleError, sans même vérifier le mot de passe.
        with pytest.raises(CompteVerrouilleError):
            authentifier(num_cni=CNI, mot_de_passe=MDP)

    def test_succes_reinitialise_le_compteur(self, electeur):
        """Quelques échecs (< limite) puis un succès remettent le compteur à 0."""
        for _ in range(LOCKOUT_LIMITE - 1):
            with pytest.raises(CredentialsInvalidesError):
                authentifier(num_cni=CNI, mot_de_passe="mauvais")

        # Succès → reset.
        authentifier(num_cni=CNI, mot_de_passe=MDP)

        # On peut de nouveau échouer LOCKOUT_LIMITE-1 fois sans verrouillage.
        for _ in range(LOCKOUT_LIMITE - 1):
            with pytest.raises(CredentialsInvalidesError):
                authentifier(num_cni=CNI, mot_de_passe="mauvais")

    def test_verrouillage_journalise(self, electeur):
        from apps.audit.models import AuditLog
        from core.crypto import pseudonymiser

        for _ in range(LOCKOUT_LIMITE):
            with pytest.raises(CredentialsInvalidesError):
                authentifier(num_cni=CNI, mot_de_passe="mauvais")
        with pytest.raises(CompteVerrouilleError):
            authentifier(num_cni=CNI, mot_de_passe=MDP)

        log = AuditLog.objects.order_by("-id").first()
        assert log.action == "LOGIN_ECHEC"
        assert log.acteur == pseudonymiser(CNI)
        assert log.detail.get("raison") == "compte_verrouille"


# ──────────────────────────────────────────────────────────────────────────────
# Sessions Redis + token HMAC
# ──────────────────────────────────────────────────────────────────────────────

class TestSessions:

    @pytest.fixture(autouse=True)
    def _vider_cache(self):
        cache.clear()
        yield
        cache.clear()

    def test_creer_session_stocke_dans_cache(self, electeur):
        s = creer_session(electeur)
        assert s.pseudonyme == electeur.pseudonyme
        assert len(s.token) == 64
        # La cle est dans le cache.
        assert cache.get(f"votesafe:session:{electeur.pseudonyme}") is not None

    def test_valider_session_ok(self, electeur):
        s = creer_session(electeur)
        assert valider_session(pseudonyme=electeur.pseudonyme, token=s.token) is True

    def test_valider_session_mauvais_token_refuse(self, electeur):
        creer_session(electeur)
        assert valider_session(
            pseudonyme=electeur.pseudonyme, token="00" * 32,
        ) is False

    def test_valider_session_pseudo_inconnu_refuse(self):
        assert valider_session(pseudonyme="ff" * 32, token="00" * 32) is False

    def test_revoquer_session_supprime_cache(self, electeur):
        s = creer_session(electeur)
        revoquer_session(electeur.pseudonyme)
        assert valider_session(
            pseudonyme=electeur.pseudonyme, token=s.token,
        ) is False
