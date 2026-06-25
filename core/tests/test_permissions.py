"""
Tests des decorateurs DAC : @can_vote, @can_admin, @can_audit, @can_super_admin.
"""
from __future__ import annotations

import pytest
from django.contrib.auth.models import Group, User
from django.http import HttpResponse
from django.test import RequestFactory

from apps.audit.models import AuditLog
from core.permissions import can_admin, can_audit, can_vote


pytestmark = pytest.mark.django_db


@pytest.fixture
def rf():
    return RequestFactory()


def _vue_protegee(request):
    return HttpResponse("OK")


# ──────────────────────────────────────────────────────────────────────────────
# can_vote
# ──────────────────────────────────────────────────────────────────────────────

class TestCanVote:

    def test_refuse_si_pas_d_electeur(self, rf):
        from django.contrib.auth.models import AnonymousUser
        req = rf.get("/vote/test/")
        req.electeur = None
        req.user = AnonymousUser()
        resp = can_vote(_vue_protegee)(req)
        # Redirect vers login (302).
        assert resp.status_code in (301, 302)

    def test_accepte_electeur_actif(self, rf):
        req = rf.get("/vote/test/")

        # Mock minimum Electeur.
        class FakeElecteur:
            pseudonyme = "a" * 64
            actif = True
        req.electeur = FakeElecteur()
        from django.contrib.auth.models import AnonymousUser
        req.user = AnonymousUser()
        resp = can_vote(_vue_protegee)(req)
        assert resp.status_code == 200

    def test_refuse_electeur_inactif(self, rf):
        req = rf.get("/vote/test/")

        class FakeElecteur:
            pseudonyme = "b" * 64
            actif = False
        req.electeur = FakeElecteur()
        from django.contrib.auth.models import AnonymousUser
        req.user = AnonymousUser()
        resp = can_vote(_vue_protegee)(req)
        assert resp.status_code == 403


# ──────────────────────────────────────────────────────────────────────────────
# can_audit
# ──────────────────────────────────────────────────────────────────────────────

class TestCanAudit:

    def test_refuse_anonyme(self, rf):
        from django.contrib.auth.models import AnonymousUser
        req = rf.get("/audit/")
        req.user = AnonymousUser()
        req.electeur = None
        resp = can_audit(_vue_protegee)(req)
        assert resp.status_code in (302, 403)

    def test_refuse_staff_hors_groupe(self, rf, db):
        user = User.objects.create_user("staff1", password="x", is_staff=True)
        req = rf.get("/audit/")
        req.user = user
        req.electeur = None
        resp = can_audit(_vue_protegee)(req)
        assert resp.status_code == 403

    def test_accepte_staff_groupe_auditeurs(self, rf, db):
        user = User.objects.create_user("staff2", password="x", is_staff=True)
        grp, _ = Group.objects.get_or_create(name="auditeurs")  # data-migration peut l'avoir cree
        user.groups.add(grp)
        req = rf.get("/audit/")
        req.user = user
        req.electeur = None
        resp = can_audit(_vue_protegee)(req)
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────────────────
# can_admin
# ──────────────────────────────────────────────────────────────────────────────

class TestCanAdmin:

    def test_refuse_non_superuser(self, rf, db):
        user = User.objects.create_user("u1", password="x", is_staff=True)
        req = rf.get("/admin/")
        req.user = user
        req.electeur = None
        resp = can_admin(_vue_protegee)(req)
        assert resp.status_code == 403

    def test_accepte_superuser(self, rf, db):
        user = User.objects.create_superuser("admin1", "a@x.x", "Pwd")
        req = rf.get("/admin/")
        req.user = user
        req.electeur = None
        # User n'a pas is_verified() — accept par defaut.
        resp = can_admin(_vue_protegee)(req)
        assert resp.status_code == 200


# ──────────────────────────────────────────────────────────────────────────────
# Audit log : refus journalise
# ──────────────────────────────────────────────────────────────────────────────

class TestAuditLogRefus:

    def test_refus_journalise(self, rf, db):
        from django.contrib.auth.models import AnonymousUser
        AuditLog.objects.all().delete()
        req = rf.get("/admin/sensible/")
        req.user = AnonymousUser()
        req.electeur = None
        can_admin(_vue_protegee)(req)
        log = AuditLog.objects.filter(action="PERMISSION_REFUSEE").last()
        assert log is not None
        assert "non_admin" in log.detail.get("raison", "")
        assert log.detail["path"] == "/admin/sensible/"
