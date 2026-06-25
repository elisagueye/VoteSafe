"""
Tests pour apps/audit/admin.py et la commande audit_demo_rupture.

Ces tests bouclent les 10% de couverture restants — ils valident des
comportements simples mais qu'on veut absolument figés (admin readonly,
commande démo qui tourne).
"""
from __future__ import annotations

import io

import pytest
from django.core.management import call_command

from apps.audit.admin import AuditLogAdmin
from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner_systeme


pytestmark = pytest.mark.django_db


# ──────────────────────────────────────────────────────────────────────────────
# Admin — lecture seule garantie
# ──────────────────────────────────────────────────────────────────────────────

class TestAdminReadonly:
    """Les 3 méthodes de permission doivent retourner False (defense UX)."""

    def test_has_add_permission_false(self):
        admin = AuditLogAdmin(AuditLog, None)
        assert admin.has_add_permission(None) is False

    def test_has_change_permission_false(self):
        admin = AuditLogAdmin(AuditLog, None)
        assert admin.has_change_permission(None) is False

    def test_has_delete_permission_false(self):
        admin = AuditLogAdmin(AuditLog, None)
        assert admin.has_delete_permission(None) is False

    def test_hash_entree_short_tronque(self):
        log = consigner_systeme(Action.SYSTEM_INIT)
        admin = AuditLogAdmin(AuditLog, None)
        s = admin.hash_entree_short(log)
        assert len(s) == 9  # 8 chars + ellipsis
        assert s.startswith(log.hash_entree[:8])
        assert s.endswith("…")  # ellipsis


# ──────────────────────────────────────────────────────────────────────────────
# Commande audit_demo_rupture
# ──────────────────────────────────────────────────────────────────────────────

class TestAuditDemoCommand:
    """La commande doit créer N logs, en corrompre un, prouver la détection."""

    def test_demo_succede_avec_petit_total(self):
        """Version express : 10 entrées, corruption de la #5."""
        out = io.StringIO()
        # Pas de capture du stdout réel (stream Windows non-reconfigurable
        # depuis pytest) — on passe stdout en io.StringIO.
        call_command("audit_demo_rupture", total=10, cible=5, stdout=out)
        sortie = out.getvalue()
        assert "DEMO REUSSIE" in sortie
        assert "rupture detectee" in sortie or "rupture d" in sortie

    def test_demo_refuse_cible_hors_bornes(self):
        """--cible doit être entre 1 et --total."""
        from django.core.management.base import CommandError

        with pytest.raises(CommandError):
            call_command("audit_demo_rupture", total=10, cible=99, stdout=io.StringIO())
