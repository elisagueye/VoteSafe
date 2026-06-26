"""
Commande de demo Sprint 3 : cree une election OUVERTE avec 3 candidats,
prete pour tester le vote depuis le navigateur.

Usage :
    python manage.py demo_sprint3
    python manage.py demo_sprint3 --close   # passe l'election en CLOTUREE
"""
from __future__ import annotations

import sys
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.elections.models import Candidat, Election


if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass


class Command(BaseCommand):
    help = "Cree une election demo OUVERTE pour tester le vote en local."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--close", action="store_true",
            help="Bascule l'election en CLOTUREE (test de revelation).",
        )

    def handle(self, *args, **opts) -> None:
        self.stdout.write("[1/2] Creation election presidentielle 2026 (Tour 1)...")
        now = timezone.now()

        election, cree = Election.objects.update_or_create(
            titre="Election Presidentielle 2026 (Tour 1)",
            defaults={
                "type_election": Election.TypeElection.PRESIDENTIELLE,
                "statut": (
                    Election.Statut.CLOTUREE if opts["close"]
                    else Election.Statut.OUVERTE
                ),
                "date_ouverture": now - timedelta(hours=1),
                "date_cloture": now + timedelta(days=2),
                "tour": 1,
                "cree_par": "admin",
            },
        )

        self.stdout.write(self.style.SUCCESS(
            f"      [OK] Election #{election.pk} ({election.statut})"
        ))

        # 3 candidats demo.
        candidats_demo = [
            {"numero_ordre": 1, "nom_complet": "Aminata BA",
             "parti": "Mouvement pour le Changement"},
            {"numero_ordre": 2, "nom_complet": "Cheikh Mbaye DIOP",
             "parti": "Coalition Republicaine"},
            {"numero_ordre": 3, "nom_complet": "Fatou NDIAYE",
             "parti": "Alliance Citoyenne"},
        ]

        self.stdout.write("[2/2] Creation des candidats...")
        for c in candidats_demo:
            cand, cree = Candidat.objects.update_or_create(
                election=election, numero_ordre=c["numero_ordre"],
                defaults={"nom_complet": c["nom_complet"], "parti": c["parti"]},
            )
            self.stdout.write(self.style.SUCCESS(
                f"      [OK] #{cand.numero_ordre} {cand.nom_complet} ({cand.parti})"
            ))

        self.stdout.write(self.style.SUCCESS(
            f"\n[SUCCESS] Election demo prete. Statut : {election.statut}"
        ))
        self.stdout.write(
            "  - Connexion electeur : http://localhost:8000/compte/login/"
        )
        self.stdout.write(
            f"  - Vote :              http://localhost:8000/vote/election/{election.pk}/voter/"
        )
        if opts["close"]:
            self.stdout.write(
                f"  - Revelation : http://localhost:8000/vote/election/{election.pk}/reveler/"
            )
