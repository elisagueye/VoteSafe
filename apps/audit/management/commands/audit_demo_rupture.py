"""
Commande de démonstration : audit_demo_rupture.

Crée 100 entrées d'audit, modifie manuellement l'entrée #50, puis vérifie
la chaîne pour démontrer que la rupture est détectée. Sert de preuve pour
le jury / l'auditeur CENA que l'immutabilité fonctionne.

Usage :
    python manage.py audit_demo_rupture
    python manage.py audit_demo_rupture --total 200 --cible 73
"""
from __future__ import annotations

import sys

from django.core.management.base import BaseCommand, CommandError
from django.db import connection


# Force UTF-8 sur Windows cmd.exe (sinon cp1252 lève UnicodeEncodeError sur
# les caractères accentués et les flèches Unicode).
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass  # Stream non reconfigurable (ex. capture pytest) — ignorer.

from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner_systeme


class Command(BaseCommand):
    help = "Démonstration : crée des logs, en corrompt un, prouve la détection."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--total", type=int, default=100,
            help="Nombre total d'entrées à créer (défaut : 100).",
        )
        parser.add_argument(
            "--cible", type=int, default=50,
            help="Position (1-indexé) de l'entrée à corrompre (défaut : 50).",
        )

    def handle(self, *args, **opts) -> None:
        total: int = opts["total"]
        cible: int = opts["cible"]

        if cible < 1 or cible > total:
            raise CommandError(f"--cible doit être entre 1 et --total ({total}).")

        # ─── Étape 0 : table vide ────────────────────────────────────────
        if AuditLog.objects.exists():
            self.stdout.write(self.style.WARNING(
                "Le journal contient déjà des entrées — la démo s'exécute "
                "sur la fin de la chaîne existante."
            ))

        # ─── Étape 1 : créer N logs ──────────────────────────────────────
        self.stdout.write(f"[1/4] Création de {total} entrées...")
        crees: list[int] = []
        for i in range(1, total + 1):
            log = consigner_systeme(Action.SYSTEM_CONFIG, etape=i, demo=True)
            crees.append(log.pk)
        self.stdout.write(self.style.SUCCESS(
            f"      [OK] {total} entrees creees (id {crees[0]} -> {crees[-1]})"
        ))

        # ─── Étape 2 : vérifier que la chaîne est intacte ────────────────
        self.stdout.write("[2/4] Vérification de la chaîne intacte...")
        ok, idx = verifier_chaine()
        if not ok:
            raise CommandError(
                f"La chaîne est cassée AVANT la corruption (id #{idx}). "
                "Bug ou état initial pollué."
            )
        self.stdout.write(self.style.SUCCESS("      [OK] chaîne intacte"))

        # ─── Étape 3 : corrompre l'entrée cible ──────────────────────────
        cible_id = crees[cible - 1]
        self.stdout.write(
            f"[3/4] Corruption manuelle de l'entrée #{cible_id} "
            f"(position {cible}/{total})..."
        )
        with connection.cursor() as cur:
            if connection.vendor == "postgresql":
                # On désactive RLS + trigger LE TEMPS d'écrire la corruption,
                # pour simuler un attaquant ayant des droits superuser.
                cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                cur.execute(
                    "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_update;"
                )
            cur.execute(
                "UPDATE audit_auditlog SET detail = %s WHERE id = %s",
                ['{"hacked": "tentative-de-fraude"}', cible_id],
            )
            if connection.vendor == "postgresql":
                cur.execute(
                    "ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_update;"
                )
                cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")
        self.stdout.write(self.style.SUCCESS(
            f"      [OK] entrée #{cible_id} corrompue"
        ))

        # ─── Étape 4 : re-vérifier la chaîne — la rupture doit être détectée
        self.stdout.write("[4/4] Re-vérification de la chaîne...")
        ok, idx = verifier_chaine()

        if ok:
            self.stdout.write(self.style.ERROR(
                "[FAIL] ECHEC DE LA DEMO : la chaine semble intacte alors qu'une "
                "entree a ete corrompue. Bug dans verifier_chaine() ?"
            ))
            raise CommandError("Détection KO.")

        self.stdout.write(self.style.SUCCESS(
            f"      [OK] rupture détectée à l'entrée #{idx}"
        ))

        if idx == cible_id:
            self.stdout.write(self.style.SUCCESS(
                f"\n[SUCCESS] DEMO REUSSIE : la rupture detectee (#{idx}) "
                f"correspond exactement a l'entree corrompue (#{cible_id})."
            ))
        else:
            self.stdout.write(self.style.WARNING(
                f"\n[WARN] Rupture detectee a #{idx}, attendu a #{cible_id}. "
                "Etrange -- investigation requise."
            ))
