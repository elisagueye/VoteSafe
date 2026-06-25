"""
Cree des comptes admin + auditeur de demo pour tester les backoffices.

Usage :
    python manage.py creer_comptes_demo
    python manage.py creer_comptes_demo --force  (re-cree si existent)
"""
from __future__ import annotations

import sys

from django.contrib.auth.models import Group, User
from django.core.management.base import BaseCommand


if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass


# nosec B105: ces mots de passe sont des credentials de DEMO destines au
# developpement local uniquement (commande explicite "creer_comptes_demo").
# En production, l'admin et l'auditeur doivent etre crees via createsuperuser
# avec des mots de passe personnels (jamais reutilises).
COMPTES = [
    {
        "username": "admin_cena",
        "password": "AdminCena2026!",  # nosec B105 — demo only
        "email": "admin@cena.sn",
        "is_superuser": True,
        "is_staff": True,
        "groupes": ["super_admin"],
        "role": "Administrateur CENA (acces /admin/)",
    },
    {
        "username": "auditeur_cena",
        "password": "AuditeurCena2026!",  # nosec B105 — demo only
        "email": "audit@cena.sn",
        "is_superuser": False,
        "is_staff": True,
        "groupes": ["auditeurs"],
        "role": "Auditeur CENA (acces /auditeurs/)",
    },
]


class Command(BaseCommand):
    help = "Cree des comptes admin + auditeur de demo."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--force", action="store_true",
                            help="Reinitialise le mot de passe si compte existe.")

    def handle(self, *args, **opts) -> None:
        # S'assurer que les groupes existent (data migration 0003 normalement OK).
        for nom in ("auditeurs", "super_admin"):
            Group.objects.get_or_create(name=nom)

        for c in COMPTES:
            user, cree = User.objects.get_or_create(
                username=c["username"],
                defaults={
                    "email": c["email"],
                    "is_staff": c["is_staff"],
                    "is_superuser": c["is_superuser"],
                },
            )
            if cree or opts["force"]:
                user.set_password(c["password"])
                user.is_staff = c["is_staff"]
                user.is_superuser = c["is_superuser"]
                user.email = c["email"]
                user.save()
                user.groups.clear()
                for g in c["groupes"]:
                    user.groups.add(Group.objects.get(name=g))
                self.stdout.write(self.style.SUCCESS(
                    f"[OK] {c['role']} : {c['username']} / {c['password']}"
                ))
            else:
                self.stdout.write(self.style.WARNING(
                    f"[SKIP] {c['username']} existe deja. Utiliser --force pour reset."
                ))

        self.stdout.write("\nURLs :")
        self.stdout.write("  - Admin     : http://localhost:8000/admin/")
        self.stdout.write("  - Auditeurs : http://localhost:8000/auditeurs/")
