"""
Commande hash_fichier — calcule le SHA-256 d'un fichier.

Sert à obtenir le « hash d'origine » d'un fichier électoral, à fournir à
l'admin lors de l'upload pour la vérification d'intégrité. En production, la
CENA calcule ce hash sur le fichier officiel et le transmet par un canal
séparé (lettre signée, publication officielle).

Usage :
    python manage.py hash_fichier <chemin_du_fichier>
"""
from __future__ import annotations

import sys
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core.crypto import hash_fichier


if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass


class Command(BaseCommand):
    help = "Affiche le SHA-256 d'un fichier (hash d'origine pour l'upload électoral)."

    def add_arguments(self, parser) -> None:
        parser.add_argument("fichier", help="Chemin du fichier à hacher.")

    def handle(self, *args, **opts) -> None:
        chemin = Path(opts["fichier"])
        if not chemin.is_file():
            raise CommandError(f"Fichier introuvable : {chemin}")
        empreinte = hash_fichier(chemin.read_bytes())
        self.stdout.write(f"Fichier : {chemin}")
        self.stdout.write(self.style.SUCCESS(f"SHA-256 : {empreinte}"))
        self.stdout.write(
            "\nCollez ce hash dans le champ « Hash d'origine » lors de l'upload."
        )
