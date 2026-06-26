"""
Commande Django : python manage.py import_fichier <chemin.csv.enc>

Importe un fichier électoral chiffré Fernet et journalise l'opération.
"""
from __future__ import annotations

import sys

from django.core.management.base import BaseCommand, CommandError

from apps.electoral_roll.services import ImportFichierError, importer_fichier_electoral


# Force UTF-8 stdout sur Windows (sinon UnicodeEncodeError sur les accents).
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass


class Command(BaseCommand):
    help = "Importe un fichier electoral chiffre (CSV Fernet) dans EligibiliteElectorale."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "fichier",
            help="Chemin vers le fichier .csv.enc (token Fernet du CSV nin,bureau_vote_id).",
        )

    def handle(self, *args, **opts) -> None:
        chemin = opts["fichier"]
        self.stdout.write(f"[*] Import du fichier electoral : {chemin}")
        try:
            res = importer_fichier_electoral(chemin)
        except ImportFichierError as exc:
            raise CommandError(str(exc)) from exc

        self.stdout.write(self.style.SUCCESS(
            f"[OK] {res.nb_eligibilites_inserees} eligibilites importees "
            f"({res.nb_lignes_ignorees} lignes ignorees)."
        ))
        self.stdout.write(f"     hash fichier  = {res.hash_fichier_chiffre}")
        self.stdout.write(f"     racine Merkle = {res.merkle_root}")
