"""
Tests des vues de vote (vote_form, soumettre, reveler, resultats) avec
un électeur authentifié via le flux de session réel.
"""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from django.core import mail
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from apps.elections.models import Candidat, Election
from apps.voting.models import Vote
from core.crypto import generate_commitment, generate_nonce, pseudonymiser
from test_helpers import creer_bureau, creer_eligibilite, creer_electeur


pytestmark = pytest.mark.django_db

CNI = "20000000000000002"
MDP = "MotDePasseTresLong2026!"
PSEUDO = pseudonymiser(CNI)


@pytest.fixture(autouse=True)
def _backends(settings):
    settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    settings.SMS_BACKEND = "memory"
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def bureau(db):
    return creer_bureau()


@pytest.fixture
def electeur(bureau):
    creer_eligibilite(CNI, bureau)
    return creer_electeur(CNI, MDP, bureau)


@pytest.fixture
def election_ouverte(bureau):
    now = timezone.now()
    e = Election.objects.create(
        titre="Presidentielle 2026", statut=Election.Statut.OUVERTE,
        date_ouverture=now - timedelta(hours=1),
        date_cloture=now + timedelta(hours=24), tour=1,
    )
    Candidat.objects.create(election=e, numero_ordre=1, nom_complet="Alpha")
    Candidat.objects.create(election=e, numero_ordre=2, nom_complet="Beta")
    return e


@pytest.fixture
def client_connecte(client, electeur):
    """Client avec une session électeur valide."""
    client.post(reverse("auth_session:login"), {"num_cni": CNI, "mot_de_passe": MDP})
    return client


# ──────────────────────────────────────────────────────────────────────────────
# Accès protégé
# ──────────────────────────────────────────────────────────────────────────────

class TestAcces:
    def test_vote_form_refuse_anonyme(self, client, election_ouverte):
        resp = client.get(reverse("voting:vote_form", args=[election_ouverte.id]))
        assert resp.status_code in (301, 302)

    def test_vote_form_ok_connecte(self, client_connecte, election_ouverte):
        resp = client_connecte.get(reverse("voting:vote_form", args=[election_ouverte.id]))
        assert resp.status_code == 200
        assert b"Voter" in resp.content


# ──────────────────────────────────────────────────────────────────────────────
# Soumission du commitment + email
# ──────────────────────────────────────────────────────────────────────────────

class TestSoumettre:
    def test_soumission_json_ok(self, client_connecte, election_ouverte):
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        mail.outbox = []
        resp = client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": commitment}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        assert resp.status_code == 200
        assert resp.json()["ok"] is True
        assert Vote.objects.filter(election=election_ouverte).count() == 1

    def test_email_confirmation_envoye_sans_candidat(self, client_connecte, election_ouverte):
        nonce = generate_nonce()
        commitment = generate_commitment("2", nonce)
        mail.outbox = []
        client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": commitment}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        # Un email part, sans révéler le candidat ni le nonce.
        assert len(mail.outbox) == 1
        corps = mail.outbox[0].body
        assert commitment not in corps
        assert nonce not in corps
        assert "Beta" not in corps  # candidat n°2 = Beta

    def test_commitment_invalide_400(self, client_connecte, election_ouverte):
        resp = client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": "xx"}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        assert resp.status_code == 400

    def test_double_vote_409(self, client_connecte, election_ouverte):
        c1 = generate_commitment("1", generate_nonce())
        client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": c1}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        c2 = generate_commitment("2", generate_nonce())
        resp = client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": c2}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        assert resp.status_code == 409


# ──────────────────────────────────────────────────────────────────────────────
# nonce_recu + revelation + resultats
# ──────────────────────────────────────────────────────────────────────────────

class TestRevelationEtResultats:
    def test_nonce_recu_page(self, client_connecte, election_ouverte):
        resp = client_connecte.get(reverse("voting:nonce_recu", args=[election_ouverte.id]))
        assert resp.status_code == 200
        assert b"enregistr" in resp.content

    def test_reveler_form(self, client_connecte, election_ouverte):
        resp = client_connecte.get(reverse("voting:reveler_form", args=[election_ouverte.id]))
        assert resp.status_code == 200
        assert b"Code de preuve" in resp.content

    def test_reveler_post_ok(self, client_connecte, election_ouverte):
        # Vote puis cloture puis revelation.
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": commitment}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()
        cand = Candidat.objects.get(election=election_ouverte, numero_ordre=1)
        resp = client_connecte.post(
            reverse("voting:reveler", args=[election_ouverte.id]),
            {"candidat_id": cand.pk, "nonce": nonce},
        )
        assert resp.status_code == 200
        vote = Vote.objects.get(election=election_ouverte)
        assert vote.revele is True

    def test_reveler_mauvais_nonce_affiche_erreur(self, client_connecte, election_ouverte):
        commitment = generate_commitment("1", generate_nonce())
        client_connecte.post(
            reverse("voting:soumettre", args=[election_ouverte.id]),
            data=json.dumps({"commitment": commitment}),
            content_type="application/json", HTTP_ACCEPT="application/json",
        )
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()
        cand = Candidat.objects.get(election=election_ouverte, numero_ordre=1)
        resp = client_connecte.post(
            reverse("voting:reveler", args=[election_ouverte.id]),
            {"candidat_id": cand.pk, "nonce": "0" * 64},
        )
        assert resp.status_code == 200
        assert b"correspond" in resp.content.lower() or b"erreur" in resp.content.lower()

    def test_resultats_attente_avant_publication(self, client, election_ouverte):
        resp = client.get(reverse("voting:resultats", args=[election_ouverte.id]))
        assert resp.status_code == 200
        assert b"attente" in resp.content.lower()

    def test_resultats_publies(self, client, election_ouverte):
        election_ouverte.statut = Election.Statut.PUBLIEE
        election_ouverte.save()
        resp = client.get(reverse("voting:resultats", args=[election_ouverte.id]))
        assert resp.status_code == 200
        assert b"sultat" in resp.content  # "Résultats"
