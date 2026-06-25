"""
Commande reset_demo — vide la base et recrée le minimum pour tester.

Supprime : votes, participations, candidats, élections, électeurs,
éligibilités, hiérarchie géographique, ET le journal d'audit (en désactivant
temporairement les triggers + RLS PostgreSQL qui protègent la table).

Recrée :
  - les groupes 'auditeurs' et 'super_admin' ;
  - les comptes de démo admin_cena / auditeur_cena ;
  - une hiérarchie géographique minimale (Dakar → 2 bureaux de vote) ;
  - une entrée d'audit SYSTEM_INIT.

Usage :
    python manage.py reset_demo            (demande confirmation)
    python manage.py reset_demo --yes      (sans confirmation)
"""
from __future__ import annotations

import sys

from django.contrib.auth.models import Group, User
from django.core.management.base import BaseCommand
from django.db import connection

from apps.audit.services import consigner_systeme
from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, LieuVote, Region,
)
from apps.elections.models import Candidat, Election
from apps.identity.models import Electeur
from apps.voting.models import Participation, Vote


if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass

ADMIN_PWD = "AdminCena2026!"      # nosec B105 — credential de démo (local uniquement)
AUDITEUR_PWD = "AuditeurCena2026!"  # nosec B105 — credential de démo (local uniquement)


class Command(BaseCommand):
    help = "Vide la base et recrée le minimum (bureaux + comptes) pour tester."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--yes", action="store_true", help="Sans confirmation.")

    def handle(self, *args, **opts) -> None:
        if not opts["yes"]:
            rep = input("⚠️  Cette action VIDE la base. Continuer ? [oui/non] ").strip().lower()
            if rep not in ("oui", "o", "yes", "y"):
                self.stdout.write("Annulé.")
                return

        self.stdout.write("[1/4] Suppression des données métier (IDs réinitialisés)...")
        self._purger_metier()
        self.stdout.write(self.style.SUCCESS("      [OK] données métier supprimées"))

        # ─── Journal d'audit : protégé par trigger + RLS → désactivation temporaire
        self.stdout.write("[2/4] Purge du journal d'audit (RLS/triggers gérés)...")
        self._purger_audit()
        self.stdout.write(self.style.SUCCESS("      [OK] journal d'audit purgé"))

        # ─── Re-seed groupes + comptes ─────────────────────────────────────
        self.stdout.write("[3/4] Recréation des groupes et comptes...")
        for nom in ("auditeurs", "super_admin"):
            Group.objects.get_or_create(name=nom)
        self._creer_compte("admin_cena", ADMIN_PWD, "admin@cena.sn",
                           superuser=True, groupes=["super_admin"])
        self._creer_compte("auditeur_cena", AUDITEUR_PWD, "audit@cena.sn",
                           superuser=False, staff=True, groupes=["auditeurs"])
        self.stdout.write(self.style.SUCCESS("      [OK] comptes recréés"))

        # La géographie (région → bureau) est désormais CRÉÉE depuis le fichier
        # électoral lors de l'import — on ne pré-crée donc plus de bureaux ici.
        consigner_systeme(action="SYSTEM_INIT", operation="reset_demo")

        # ─── Récapitulatif ─────────────────────────────────────────────────
        self.stdout.write("\n" + "=" * 60)
        self.stdout.write(self.style.SUCCESS("BASE RÉINITIALISÉE"))
        self.stdout.write("=" * 60)
        self.stdout.write("Comptes de gestion :")
        self.stdout.write(f"  • Admin    : admin_cena / {ADMIN_PWD}      → /administration/")
        self.stdout.write(f"  • Auditeur : auditeur_cena / {AUDITEUR_PWD} → /auditeurs/")
        self.stdout.write(
            "\nProchaines étapes :\n"
            "  1. python manage.py hash_fichier fichier_electoral_exemple.csv\n"
            "  2. /administration/fichier-electoral/ → coller le hash + uploader le CSV\n"
            "     (la géographie est créée automatiquement depuis le fichier)."
        )

    # ──────────────────────────────────────────────────────────────────────
    def _purger_metier(self) -> None:
        """Vide les tables métier et RÉINITIALISE les séquences d'ID.

        On utilise TRUNCATE ... RESTART IDENTITY CASCADE (PostgreSQL) pour que
        les bureaux de vote repartent toujours des mêmes ID (1, 2) — ainsi le
        CSV d'exemple reste valide après chaque reset. Sur SQLite (tests), on
        retombe sur des delete() ORM classiques.
        """
        if connection.vendor == "postgresql":
            tables = [
                "voting_vote", "voting_participation",
                "elections_candidat", "elections_election",
                "identity_electeur",
                "electoral_roll_eligibiliteelectorale",
                "electoral_roll_bureauvote", "electoral_roll_lieuvote",
                "electoral_roll_commune", "electoral_roll_departement",
                "electoral_roll_region",
            ]
            with connection.cursor() as cur:
                cur.execute(
                    "TRUNCATE TABLE " + ", ".join(tables)
                    + " RESTART IDENTITY CASCADE;"
                )
        else:
            # Fallback ORM (ordre respectant les FK PROTECT).
            Vote.objects.all().delete()
            Participation.objects.all().delete()
            Candidat.objects.all().delete()
            Election.objects.all().delete()
            Electeur.objects.all().delete()
            EligibiliteElectorale.objects.all().delete()
            BureauVote.objects.all().delete()
            LieuVote.objects.all().delete()
            Commune.objects.all().delete()
            Departement.objects.all().delete()
            Region.objects.all().delete()

    def _purger_audit(self) -> None:
        """Supprime toutes les entrées d'audit en contournant temporairement
        les protections RLS + triggers (uniquement pour le reset de démo)."""
        with connection.cursor() as cur:
            if connection.vendor == "postgresql":
                cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_delete;")
                cur.execute(
                    "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_truncate;")
                cur.execute("DELETE FROM audit_auditlog;")
                cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_truncate;")
                cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_delete;")
                cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")
            else:
                cur.execute("DELETE FROM audit_auditlog;")

    def _creer_compte(self, username, password, email, *, superuser=False,
                      staff=False, groupes=None) -> None:
        user, _ = User.objects.get_or_create(username=username, defaults={"email": email})
        user.email = email
        user.is_superuser = superuser
        user.is_staff = superuser or staff
        user.set_password(password)
        user.save()
        user.groups.clear()
        for g in (groupes or []):
            user.groups.add(Group.objects.get(name=g))
