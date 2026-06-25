"""
Tests de la console auditeur (/auditeurs/) : login → 2FA TOTP obligatoire,
contrôle d'accès @can_audit et verrouillage anti brute-force (django-axes).
"""
from __future__ import annotations

import pytest
from django.conf import settings
from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.urls import reverse


pytestmark = pytest.mark.django_db

MDP = "Auditeur-Console-2026!"


@pytest.fixture(autouse=True)
def _cache_propre():
    """Le LocMemCache de test est partagé entre tests : on le vide pour isoler
    le compteur du rate-limiter (sinon les POST login s'accumulent et faussent
    le test de verrouillage axes)."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def auditeur_user(db):
    groupe, _ = Group.objects.get_or_create(name="auditeurs")
    u = User.objects.create_user("audit_console", password=MDP, is_staff=True)
    u.groups.add(groupe)
    return u


class TestLogin2FA:
    def test_login_redirige_vers_2fa(self, client, auditeur_user):
        resp = client.post(reverse("auditeurs:login"),
                           {"username": "audit_console", "password": MDP})
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("auditeurs:twofa")

    def test_dashboard_sans_2fa_redirige(self, client, auditeur_user):
        client.post(reverse("auditeurs:login"),
                    {"username": "audit_console", "password": MDP})
        resp = client.get(reverse("auditeurs:dashboard"))
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("auditeurs:twofa")

    def test_enrolement_puis_code_valide_donne_acces(self, client, auditeur_user):
        from django_otp.plugins.otp_totp.models import TOTPDevice
        from test_helpers import token_totp_courant

        client.post(reverse("auditeurs:login"),
                    {"username": "audit_console", "password": MDP})
        resp = client.get(reverse("auditeurs:twofa"))
        assert resp.status_code == 200
        assert b"data:image/png;base64," in resp.content  # QR embarqué
        device = TOTPDevice.objects.get(user=auditeur_user, confirmed=False)

        resp = client.post(reverse("auditeurs:twofa"),
                           {"token": token_totp_courant(device)})
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("auditeurs:dashboard")
        assert client.get(reverse("auditeurs:dashboard")).status_code == 200

    def test_helper_connecter_auditeur(self, client, auditeur_user):
        """Le helper de test franchit la 2FA et donne accès au dashboard."""
        from test_helpers import connecter_auditeur
        connecter_auditeur(client, auditeur_user, MDP)
        assert client.get(reverse("auditeurs:dashboard")).status_code == 200


class TestRenduLogsLisible:
    def test_page_logs_affiche_phrase_lisible(self, client, auditeur_user):
        """La page logs montre le libellé FR + la phrase « Évènement », pas
        seulement le code brut et le dict Python."""
        from test_helpers import connecter_auditeur
        from apps.audit.services import consigner_systeme

        consigner_systeme("AUDIT_VERIFICATION", total=3, resultat="ok")
        connecter_auditeur(client, auditeur_user, MDP)
        resp = client.get(reverse("auditeurs:logs"))
        assert resp.status_code == 200
        contenu = resp.content.decode()
        # NB : Django échappe l'apostrophe (d'audit → d&#x27;audit), on évite donc
        # l'apostrophe dans les littéraux d'assertion.
        assert "Vérification de chaîne" in contenu                   # libellé FR
        assert "entrées contrôlées" in contenu                       # phrase Évènement
        assert "chaîne intègre" in contenu


class TestAccesGroupe:
    def test_staff_hors_groupe_refuse(self, client, db):
        """Un staff sans le groupe auditeurs ne peut pas se connecter à la console."""
        User.objects.create_user("staff_simple", password=MDP, is_staff=True)
        resp = client.post(reverse("auditeurs:login"),
                           {"username": "staff_simple", "password": MDP})
        # Login refusé (hors groupe) → reste sur la page de login (200).
        assert resp.status_code == 200
        assert client.get(reverse("auditeurs:dashboard")).status_code in (301, 302)


class TestAxesLockout:
    def test_verrouillage_apres_trop_d_echecs(self, client, auditeur_user):
        login_url = reverse("auditeurs:login")
        for _ in range(settings.AXES_FAILURE_LIMIT):
            client.post(login_url, {"username": "audit_console", "password": "FAUX"})

        resp = client.post(login_url, {"username": "audit_console", "password": MDP})
        assert resp.status_code == 429
        assert b"verrouill" in resp.content.lower()
