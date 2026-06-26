"""
Tests de la vue d'inscription (POST formulaire complet).
"""
from __future__ import annotations

import pytest
from django.urls import reverse

from apps.identity.models import Electeur
from test_helpers import creer_bureau, creer_eligibilite


pytestmark = pytest.mark.django_db


# N° CNI féminin (commence par 2) cohérent avec sexe="F".
CNI = "20000000000000002"
CARTE = "200000002"


@pytest.fixture
def bureau_et_eligibilite(db):
    bv = creer_bureau()
    creer_eligibilite(
        CNI, bv, num_carte_electeur=CARTE, nom="Diop", prenoms="Marie",
        date_naissance="1990-05-15", lieu_naissance="Thies", sexe="F",
        adresse="Avenue Blaise Diagne Dakar",
    )
    return bv


def _donnees_form_valides() -> dict:
    return {
        "num_cni": CNI,
        "num_carte_electeur": CARTE,
        "nom": "Diop",
        "prenoms": "Marie",
        "date_naissance": "1990-05-15",
        "lieu_naissance": "Thies",
        "sexe": "F",
        "adresse": "Avenue Blaise Diagne Dakar",
        "telephone": "+221770000001",
        "email": "marie.diop@example.com",
        "mot_de_passe": "MotDePasseTresLong2026!",
        "mot_de_passe_confirmation": "MotDePasseTresLong2026!",
    }


@pytest.fixture(autouse=True)
def _backends_de_test(settings):
    """Force les backends email + SMS en mémoire pour tous les tests du module."""
    settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    settings.SMS_BACKEND = "memory"
    # Reset le singleton du backend SMS mémoire entre les tests.
    from apps.notifications import sms as sms_module
    sms_module._in_memory_instance = None
    yield


class TestVueInscription:

    def test_get_affiche_formulaire(self, client):
        resp = client.get(reverse("identity:inscription"))
        assert resp.status_code == 200
        assert b"CNI" in resp.content
        assert b"<form" in resp.content

    def test_post_valide_cree_electeur_et_redirige(self, client, bureau_et_eligibilite):
        resp = client.post(reverse("identity:inscription"), _donnees_form_valides())
        assert resp.status_code in (301, 302)
        assert reverse("identity:confirmation") in resp.url
        assert Electeur.objects.count() == 1

    def test_post_mdp_different_refuse(self, client, bureau_et_eligibilite):
        donnees = _donnees_form_valides()
        donnees["mot_de_passe_confirmation"] = "different"
        resp = client.post(reverse("identity:inscription"), donnees)
        assert resp.status_code == 200
        assert b"correspondent pas" in resp.content
        assert Electeur.objects.count() == 0

    def test_post_non_eligible_affiche_erreur(self, client, db):
        """Aucune EligibiliteElectorale → erreur affichee, pas de creation."""
        resp = client.post(reverse("identity:inscription"), _donnees_form_valides())
        assert resp.status_code == 200
        assert b"fichier" in resp.content.lower() or b"non" in resp.content.lower()
        assert Electeur.objects.count() == 0

    def test_post_cni_format_invalide(self, client, bureau_et_eligibilite):
        donnees = _donnees_form_valides()
        donnees["num_cni"] = "1234"  # trop court
        resp = client.post(reverse("identity:inscription"), donnees)
        assert resp.status_code == 200
        # Form bloque AVANT d'appeler le service.
        assert Electeur.objects.count() == 0

    def test_vue_confirmation_accessible(self, client):
        resp = client.get(reverse("identity:confirmation"))
        assert resp.status_code == 200
        # Le template (Bootstrap 5) affiche "Inscription confirmée".
        contenu = resp.content.lower()
        assert b"confirm" in contenu or b"compte" in contenu
