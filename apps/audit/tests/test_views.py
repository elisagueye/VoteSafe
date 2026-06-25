"""
Tests des vues HTTP de apps/audit/views.py.

On valide :
  - L'accès est refusé pour un utilisateur anonyme (redirect login).
  - L'accès est refusé pour un utilisateur authentifié non-staff.
  - L'accès est OK pour un staff_user.
  - La liste paginée affiche les bonnes entrées.
  - La vue verifier renvoie le bon résultat (intacte vs rupture).
  - La vue verifier journalise elle-même un évènement AUDIT_VERIFICATION.
"""
from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.urls import reverse

from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner_systeme


User = get_user_model()
pytestmark = pytest.mark.django_db


# ──────────────────────────────────────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def staff_user(db):
    """Crée un utilisateur Django staff (accès admin)."""
    return User.objects.create_user(
        username="auditeur_test", password="Audit-Test-Password-2026!",
        is_staff=True,
    )


@pytest.fixture
def normal_user(db):
    """Crée un utilisateur Django classique non-staff."""
    return User.objects.create_user(
        username="electeur_test", password="Normal-User-Password-2026!",
    )


# ──────────────────────────────────────────────────────────────────────────────
# Tests d'accès
# ──────────────────────────────────────────────────────────────────────────────

class TestAccesLogs:
    """Le @staff_member_required protège les deux vues."""

    def test_anonyme_redirige_vers_admin_login(self, client):
        resp = client.get(reverse("audit:liste_logs"))
        # staff_member_required redirige vers la page de login Django admin
        # (désormais servie sous /django-admin/ — l'UI principale est /administration/).
        assert resp.status_code in (301, 302)
        assert "login" in resp.url

    def test_user_non_staff_redirige(self, client, normal_user):
        client.force_login(normal_user)
        resp = client.get(reverse("audit:liste_logs"))
        assert resp.status_code in (301, 302)

    def test_staff_user_accede(self, client, staff_user):
        client.force_login(staff_user)
        resp = client.get(reverse("audit:liste_logs"))
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────────────────
# Liste paginée
# ──────────────────────────────────────────────────────────────────────────────

class TestListeLogs:
    """La vue affiche les entrées du journal et pagine correctement."""

    def test_liste_vide(self, client, staff_user):
        client.force_login(staff_user)
        resp = client.get(reverse("audit:liste_logs"))
        assert resp.status_code == 200
        assert b"Aucune" in resp.content or b"0 entr" in resp.content

    def test_liste_affiche_log(self, client, staff_user):
        log = consigner_systeme(Action.SYSTEM_INIT, demo=True)
        client.force_login(staff_user)
        resp = client.get(reverse("audit:liste_logs"))
        assert resp.status_code == 200
        assert f"#{log.pk}".encode() in resp.content
        assert b"SYSTEM_INIT" in resp.content

    def test_pagination(self, client, staff_user):
        for i in range(60):  # > PAGE_SIZE (50)
            consigner_systeme(Action.SYSTEM_CONFIG, i=i)
        client.force_login(staff_user)
        resp = client.get(reverse("audit:liste_logs"))
        assert resp.status_code == 200
        # 60 entrées → 2 pages de 50, donc lien "Suivant".
        assert b"Suivant" in resp.content


# ──────────────────────────────────────────────────────────────────────────────
# Vérification de chaîne via la vue
# ──────────────────────────────────────────────────────────────────────────────

class TestVerifierVue:
    """La vue /audit/verifier/ déclenche verifier_chaine et journalise."""

    def test_chaine_intacte_renvoie_ok(self, client, staff_user):
        consigner_systeme(Action.SYSTEM_INIT)
        consigner_systeme(Action.SYSTEM_CONFIG)
        client.force_login(staff_user)

        resp = client.get(reverse("audit:verifier"))
        assert resp.status_code == 200
        assert b"INTACTE" in resp.content

    def test_chaine_intacte_journalisee(self, client, staff_user):
        consigner_systeme(Action.SYSTEM_INIT)
        client.force_login(staff_user)

        count_avant = AuditLog.objects.count()
        client.get(reverse("audit:verifier"))
        count_apres = AuditLog.objects.count()

        # La vue elle-même a ajouté un log AUDIT_VERIFICATION.
        assert count_apres == count_avant + 1
        dernier = AuditLog.objects.order_by("-id").first()
        assert dernier.action == "AUDIT_VERIFICATION"

    def test_rupture_renvoie_ko(self, client, staff_user):
        """Reproduit la démo : corrompt un log puis vérifie via la vue."""
        for i in range(3):
            consigner_systeme(Action.SYSTEM_CONFIG, i=i)
        cible = AuditLog.objects.order_by("id")[1]

        with connection.cursor() as cur:
            if connection.vendor == "postgresql":
                cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                cur.execute(
                    "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_update;"
                )
            cur.execute(
                "UPDATE audit_auditlog SET acteur = 'pirate' WHERE id = %s",
                [cible.pk],
            )
            if connection.vendor == "postgresql":
                cur.execute(
                    "ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_update;"
                )
                cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")

        client.force_login(staff_user)
        resp = client.get(reverse("audit:verifier"))

        assert resp.status_code == 200
        assert b"RUPTURE" in resp.content
        assert f"#{cible.pk}".encode() in resp.content

    def test_reponse_json_si_accept_json(self, client, staff_user):
        consigner_systeme(Action.SYSTEM_INIT)
        client.force_login(staff_user)

        resp = client.get(
            reverse("audit:verifier"), HTTP_ACCEPT="application/json"
        )
        assert resp.status_code == 200
        assert resp["Content-Type"].startswith("application/json")
        data = resp.json()
        assert data["chaine_intacte"] is True
        assert data["id_premiere_rupture"] is None
        assert data["total_entrees"] >= 1
