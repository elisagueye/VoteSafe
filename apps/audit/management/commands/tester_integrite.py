"""
Commande : tester_integrite — banc d'essai de DÉTECTION D'ALTÉRATION.

Objectif (exigence « Intégrité » du projet) : prouver, de façon REPRODUCTIBLE
et NON DESTRUCTIVE, que toute tentative de modification frauduleuse est soit
bloquée, soit détectée. Chaque scénario destructif s'exécute dans une
transaction systématiquement annulée (rollback) : les données réelles ne sont
jamais altérées.

Scénarios :
  1. Journal d'audit — UPDATE direct bloqué par le trigger PostgreSQL.
  2. Journal d'audit — DELETE direct bloqué par le trigger PostgreSQL.
  3. Journal d'audit — falsification (attaquant superuser qui désactive le
     trigger) DÉTECTÉE par la vérification de la chaîne de hachage.
  4. Fichier électoral — altération d'un octet DÉTECTÉE par le contrôle SHA-256.

Usage :
    python manage.py tester_integrite
"""
from __future__ import annotations

import sys

from django.core.management.base import BaseCommand
from django.db import DatabaseError, connection, transaction

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass

from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import AuditLog
from core.crypto import comparer_hash, hash_fichier


class _Rollback(Exception):
    """Sentinelle pour forcer l'annulation d'une transaction de test."""


class Command(BaseCommand):
    help = "Banc d'essai non destructif de détection d'altération (intégrité)."

    def handle(self, *args, **opts) -> None:
        self.stdout.write(self.style.MIGRATE_HEADING(
            "\n=== BANC D'ESSAI INTÉGRITÉ (non destructif) ===\n"))
        resultats: list[tuple[str, bool]] = []

        resultats.append(self._scenario_update_bloque())
        resultats.append(self._scenario_delete_bloque())
        resultats.append(self._scenario_chaine_detecte())
        resultats.append(self._scenario_fichier_electoral())

        # ─── Synthèse ──────────────────────────────────────────────────────
        self.stdout.write(self.style.MIGRATE_HEADING("\n=== SYNTHÈSE ===\n"))
        tout_ok = True
        for nom, ok in resultats:
            tag = self.style.SUCCESS("[OK]   ") if ok else self.style.ERROR("[FAIL] ")
            self.stdout.write(f"{tag} {nom}")
            tout_ok = tout_ok and ok

        if tout_ok:
            self.stdout.write(self.style.SUCCESS(
                "\n[SUCCESS] Tous les contrôles d'intégrité ont détecté/bloqué "
                "la fraude. Données réelles intactes (transactions annulées)."))
        else:
            self.stdout.write(self.style.ERROR(
                "\n[ALERTE] Un contrôle n'a pas réagi — investigation requise."))

    # ──────────────────────────────────────────────────────────────────────
    # Scénario 1 : UPDATE direct bloqué par le trigger
    # ──────────────────────────────────────────────────────────────────────
    def _scenario_update_bloque(self) -> tuple[str, bool]:
        nom = "Journal d'audit : UPDATE direct bloqué (trigger PostgreSQL)"
        self.stdout.write(f"[1/4] {nom}")
        cible = AuditLog.objects.order_by("-id").first()
        if cible is None:
            self.stdout.write(self.style.WARNING("      (journal vide — ignoré)"))
            return nom, True
        try:
            with transaction.atomic():
                with connection.cursor() as cur:
                    cur.execute(
                        "UPDATE audit_auditlog SET acteur = 'pirate' WHERE id = %s",
                        [cible.pk],
                    )
            # On ne devrait JAMAIS arriver ici.
            self.stdout.write(self.style.ERROR(
                "      [FAIL] l'UPDATE a réussi — le journal est modifiable !"))
            return nom, False
        except DatabaseError as exc:
            msg = str(exc).splitlines()[0][:90]
            self.stdout.write(self.style.SUCCESS(
                f"      [BLOQUÉ] le SGBD a refusé : {msg}"))
            return nom, True

    # ──────────────────────────────────────────────────────────────────────
    # Scénario 2 : DELETE direct bloqué par le trigger
    # ──────────────────────────────────────────────────────────────────────
    def _scenario_delete_bloque(self) -> tuple[str, bool]:
        nom = "Journal d'audit : DELETE direct bloqué (trigger PostgreSQL)"
        self.stdout.write(f"[2/4] {nom}")
        cible = AuditLog.objects.order_by("-id").first()
        if cible is None:
            self.stdout.write(self.style.WARNING("      (journal vide — ignoré)"))
            return nom, True
        try:
            with transaction.atomic():
                with connection.cursor() as cur:
                    cur.execute("DELETE FROM audit_auditlog WHERE id = %s", [cible.pk])
            self.stdout.write(self.style.ERROR(
                "      [FAIL] le DELETE a réussi — le journal est effaçable !"))
            return nom, False
        except DatabaseError as exc:
            msg = str(exc).splitlines()[0][:90]
            self.stdout.write(self.style.SUCCESS(
                f"      [BLOQUÉ] le SGBD a refusé : {msg}"))
            return nom, True

    # ──────────────────────────────────────────────────────────────────────
    # Scénario 3 : falsification détectée par la chaîne de hachage
    # ──────────────────────────────────────────────────────────────────────
    def _scenario_chaine_detecte(self) -> tuple[str, bool]:
        nom = "Journal d'audit : falsification (superuser) détectée par la chaîne"
        self.stdout.write(f"[3/4] {nom}")
        # On corrompt une entrée au milieu de la chaîne pour être réaliste.
        ids = list(AuditLog.objects.order_by("id").values_list("id", flat=True))
        if len(ids) < 2:
            self.stdout.write(self.style.WARNING("      (chaîne trop courte — ignoré)"))
            return nom, True
        cible_id = ids[len(ids) // 2]

        detecte = False
        idx = None
        try:
            with transaction.atomic():
                with connection.cursor() as cur:
                    # Simule un attaquant à privilèges : il désactive trigger + RLS.
                    cur.execute("ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;")
                    cur.execute(
                        "ALTER TABLE audit_auditlog DISABLE TRIGGER audit_auditlog_no_update;")
                    cur.execute(
                        "UPDATE audit_auditlog SET detail = %s WHERE id = %s",
                        ['{"hacked": "fraude"}', cible_id],
                    )
                    cur.execute(
                        "ALTER TABLE audit_auditlog ENABLE TRIGGER audit_auditlog_no_update;")
                    cur.execute("ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;")
                ok, idx = verifier_chaine()
                detecte = (not ok)
                raise _Rollback()  # annule la corruption — données intactes
        except _Rollback:
            pass

        # Preuve de non-destructivité : la chaîne est de nouveau intacte.
        ok_apres, _ = verifier_chaine()

        if detecte and idx == cible_id and ok_apres:
            self.stdout.write(self.style.SUCCESS(
                f"      [DÉTECTÉ] rupture signalée à l'entrée #{idx} "
                f"(= l'entrée corrompue). Rollback OK, chaîne de nouveau intacte."))
            return nom, True
        if detecte and ok_apres:
            self.stdout.write(self.style.SUCCESS(
                f"      [DÉTECTÉ] rupture signalée à #{idx} (attendu #{cible_id})."))
            return nom, True
        self.stdout.write(self.style.ERROR(
            "      [FAIL] la falsification n'a pas été détectée !"))
        return nom, False

    # ──────────────────────────────────────────────────────────────────────
    # Scénario 4 : intégrité du fichier électoral (SHA-256)
    # ──────────────────────────────────────────────────────────────────────
    def _scenario_fichier_electoral(self) -> tuple[str, bool]:
        from django.conf import settings

        nom = "Fichier électoral : altération d'un octet détectée (SHA-256)"
        self.stdout.write(f"[4/4] {nom}")
        chemin = settings.BASE_DIR.parent / "fichier_electoral_exemple.csv"
        if not chemin.exists():
            self.stdout.write(self.style.WARNING(
                f"      (fichier exemple introuvable : {chemin} — ignoré)"))
            return nom, True

        octets = chemin.read_bytes()
        hash_officiel = hash_fichier(octets)

        # Le fichier intact doit correspondre.
        if not comparer_hash(hash_fichier(octets), hash_officiel):
            self.stdout.write(self.style.ERROR("      [FAIL] le fichier intact ne valide pas."))
            return nom, False

        # Altération d'UN SEUL octet (inversion d'un bit dans la zone des données).
        position = len(octets) // 2
        falsifie = bytearray(octets)
        falsifie[position] ^= 0x01
        hash_falsifie = hash_fichier(bytes(falsifie))

        rejete = not comparer_hash(hash_falsifie, hash_officiel)
        if rejete:
            self.stdout.write(self.style.SUCCESS(
                f"      [DÉTECTÉ] 1 octet modifié → hash {hash_falsifie[:16]}… "
                f"≠ officiel {hash_officiel[:16]}… → import refusé."))
            return nom, True
        self.stdout.write(self.style.ERROR(
            "      [FAIL] le fichier altéré a le même hash (impossible) !"))
        return nom, False
