"""
Tests d'intégration pour apps/audit/services.consigner et verifier_chaine.

Ces tests touchent la base de données (marqueur ``django_db``). Ils tournent
sur la DB de test configurée par pytest-django (PostgreSQL si la stack
docker-compose est lancée, sinon SQLite via ``VOTESAFE_TEST_USE_SQLITE=1``).

⚠️  Les tests RLS spécifiques à PostgreSQL sont dans ``test_rls_postgres.py``
et se skippent automatiquement sur SQLite.
"""
from __future__ import annotations

import pytest
from django.db import connection

from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner, consigner_systeme


pytestmark = pytest.mark.django_db


# ──────────────────────────────────────────────────────────────────────────────
# consigner() — happy path
# ──────────────────────────────────────────────────────────────────────────────

class TestConsigner:
    """Couvre le cas nominal et les invariants de chaînage."""

    def test_premier_log_prev_hash_vide(self):
        log = consigner(Action.SYSTEM_INIT, acteur="system", detail={})
        assert log.pk is not None
        assert log.hash_precedent == ""
        assert len(log.hash_entree) == 64

    def test_deuxieme_log_pointe_sur_premier(self):
        l1 = consigner(Action.SYSTEM_INIT, acteur="system", detail={"step": 1})
        l2 = consigner(Action.SYSTEM_CONFIG, acteur="system", detail={"step": 2})
        assert l2.hash_precedent == l1.hash_entree
        assert l2.hash_entree != l1.hash_entree

    def test_consigner_systeme_helper(self):
        """``consigner_systeme(action, foo=1)`` ⇔ ``consigner(action, "system", {"foo":1})``."""
        log = consigner_systeme(Action.AUDIT_VERIFICATION, ok=True, count=42)
        assert log.acteur == "system"
        assert log.detail == {"ok": True, "count": 42}

    def test_pseudonyme_hmac_valide_accepte(self):
        pseudo = "a" * 64  # 64 chars hex valides
        log = consigner(Action.LOGIN_OK, acteur=pseudo, detail={})
        assert log.acteur == pseudo

    def test_acteur_prefixe_admin_accepte(self):
        log = consigner(
            Action.ADMIN_ACTION, acteur=f"admin:{'b' * 64}", detail={"action": "open"}
        )
        assert log.acteur.startswith("admin:")


# ──────────────────────────────────────────────────────────────────────────────
# Validation — refus
# ──────────────────────────────────────────────────────────────────────────────

class TestConsignerValidation:
    """Le service refuse toute entrée mal formée AVANT toute écriture."""

    def test_action_inconnue_refusee(self):
        with pytest.raises(ValueError, match="Action inconnue"):
            consigner("PAS_DANS_L_ENUM", acteur="system", detail={})
        assert AuditLog.objects.count() == 0  # aucune écriture partielle

    def test_acteur_invalide_refuse(self):
        with pytest.raises(ValueError, match="Acteur invalide"):
            consigner(Action.LOGIN_OK, acteur="not-a-pseudo", detail={})

    def test_pseudonyme_majuscules_refuse(self):
        """Le pseudonyme doit être en minuscules (hex standard de HMAC.hexdigest)."""
        with pytest.raises(ValueError, match="Acteur invalide"):
            consigner(Action.LOGIN_OK, acteur="A" * 64, detail={})

    @pytest.mark.parametrize("cle_pii", [
        "nin", "cin", "nom", "prenom", "email", "telephone",
        "password", "mot_de_passe", "date_naissance",
    ])
    def test_pii_dans_detail_refuse(self, cle_pii):
        with pytest.raises(ValueError, match="Donnée personnelle interdite"):
            consigner(Action.INSCRIPTION, acteur="system", detail={cle_pii: "x"})
        assert AuditLog.objects.count() == 0

    def test_pii_imbriquee_refusee(self):
        """La blacklist scanne en profondeur — ``{ctx: {nin: ...}}`` rejeté."""
        with pytest.raises(ValueError, match="Donnée personnelle interdite"):
            consigner(
                Action.INSCRIPTION,
                acteur="system",
                detail={"context": {"nin": "12345678901234567"}},
            )

    def test_pii_casse_indifferente(self):
        """``NIN`` est aussi blacklisté que ``nin``."""
        with pytest.raises(ValueError, match="Donnée personnelle interdite"):
            consigner(Action.INSCRIPTION, acteur="system", detail={"NIN": "x"})


# ──────────────────────────────────────────────────────────────────────────────
# verifier_chaine() — vérification d'intégrité
# ──────────────────────────────────────────────────────────────────────────────

class TestVerifierChaine:
    """Le test pivot du Sprint 1 : démontrer la détection de rupture."""

    def test_chaine_vide_est_valide(self):
        ok, idx = verifier_chaine()
        assert ok is True
        assert idx is None

    def test_chaine_intacte_de_10_logs(self):
        for i in range(10):
            consigner_systeme(Action.SYSTEM_CONFIG, step=i)
        ok, idx = verifier_chaine()
        assert ok is True
        assert idx is None

    def test_modification_action_detectee(self):
        """Simule une attaque : un admin DB exécute UPDATE pour réécrire
        l'action d'un log. La chaîne doit le détecter."""
        for i in range(5):
            consigner_systeme(Action.SYSTEM_CONFIG, step=i)
        cible = AuditLog.objects.order_by("id")[2]  # 3ᵉ entrée

        # Contournement direct du save() bloquant (le RLS/trigger Postgres
        # bloquerait aussi en prod) : on utilise UPDATE en raw SQL.
        # En PostgreSQL avec RLS actif, cette UPDATE échouera — donc on
        # désactive temporairement pour ce test logiciel.
        with connection.cursor() as cur:
            if connection.vendor == "postgresql":
                cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                cur.execute(
                    "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_update;"
                )
            cur.execute(
                "UPDATE audit_auditlog SET action = %s WHERE id = %s",
                ["LOGIN_OK", cible.pk],
            )
            if connection.vendor == "postgresql":
                cur.execute(
                    "ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_update;"
                )
                cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")

        ok, idx = verifier_chaine()
        assert ok is False
        assert idx == cible.pk

    def test_modification_detail_detectee(self):
        for i in range(3):
            consigner_systeme(Action.SYSTEM_CONFIG, step=i)
        cible = AuditLog.objects.order_by("id")[1]

        with connection.cursor() as cur:
            if connection.vendor == "postgresql":
                cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                cur.execute(
                    "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_update;"
                )
            cur.execute(
                "UPDATE audit_auditlog SET detail = %s WHERE id = %s",
                ['{"hacked": true}', cible.pk],
            )
            if connection.vendor == "postgresql":
                cur.execute(
                    "ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_update;"
                )
                cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")

        ok, idx = verifier_chaine()
        assert ok is False
        assert idx == cible.pk


# ──────────────────────────────────────────────────────────────────────────────
# Modèle — immutabilité côté Python (défense en profondeur)
# ──────────────────────────────────────────────────────────────────────────────

class TestModelImmutabilite:
    """Avant même que le moteur PG ne refuse, le modèle Django doit bloquer."""

    def test_save_sur_instance_existante_refuse(self):
        log = consigner_systeme(Action.SYSTEM_INIT)
        log.detail = {"hacked": True}
        with pytest.raises(PermissionError, match="INSERT-only"):
            log.save()

    def test_delete_refuse(self):
        log = consigner_systeme(Action.SYSTEM_INIT)
        with pytest.raises(PermissionError, match="INSERT-only"):
            log.delete()

    def test_str_repr_lisible(self):
        log = consigner_systeme(Action.SYSTEM_INIT)
        s = str(log)
        assert "SYSTEM_INIT" in s
        assert f"#{log.pk}" in s
