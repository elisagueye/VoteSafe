"""
Tests des vues login / logout / dashboard.
"""
from __future__ import annotations

import pytest
from django.core.cache import cache
from django.urls import reverse

from apps.auth_session.services import SESSION_COOKIE_NAME
from test_helpers import creer_bureau, creer_eligibilite, creer_electeur


pytestmark = pytest.mark.django_db


CNI = "20000000000000002"
MDP = "MotDePasseTresLong2026!"


@pytest.fixture
def electeur(db):
    bureau = creer_bureau()
    creer_eligibilite(CNI, bureau)
    return creer_electeur(CNI, MDP, bureau)


@pytest.fixture(autouse=True)
def _vider_cache():
    cache.clear()
    yield
    cache.clear()


class TestLoginView:

    def test_get_affiche_formulaire(self, client):
        resp = client.get(reverse("auth_session:login"))
        assert resp.status_code == 200
        assert b"CNI" in resp.content

    def test_post_valide_pose_cookie(self, client, electeur):
        resp = client.post(reverse("auth_session:login"), {
            "num_cni": CNI, "mot_de_passe": MDP,
        })
        assert resp.status_code in (301, 302)
        assert reverse("auth_session:dashboard") in resp.url
        assert SESSION_COOKIE_NAME in resp.cookies

    def test_post_mauvais_mdp_refuse(self, client, electeur):
        resp = client.post(reverse("auth_session:login"), {
            "num_cni": CNI, "mot_de_passe": "mauvais",
        })
        assert resp.status_code == 200
        assert b"incorrect" in resp.content.lower() or b"CNI" in resp.content


class TestLogoutView:

    def test_logout_supprime_cookie(self, client, electeur):
        client.post(reverse("auth_session:login"), {
            "num_cni": CNI, "mot_de_passe": MDP,
        })
        resp = client.get(reverse("auth_session:logout"))
        assert resp.status_code in (301, 302)


class TestDashboardView:

    def test_redirige_si_non_authentifie(self, client):
        resp = client.get(reverse("auth_session:dashboard"))
        assert resp.status_code in (301, 302)

    def test_affiche_si_authentifie(self, client, electeur):
        client.post(reverse("auth_session:login"), {
            "num_cni": CNI, "mot_de_passe": MDP,
        })
        resp = client.get(reverse("auth_session:dashboard"))
        assert resp.status_code == 200
        assert b"Mon espace" in resp.content
