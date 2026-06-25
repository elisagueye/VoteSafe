"""
Migration 0003 — Seed des groupes de roles DAC.

Crée les deux groupes Django utilisés par les decorateurs de permissions :
  - "auditeurs"   : acces a la console auditeur /auditeurs/ + journal d'audit
  - "super_admin" : acces aux actions critiques (clôture/publication d'election)

Les groupes ``admin`` Django classique (is_superuser) ne sont PAS un groupe :
c'est un attribut booleen sur User.
"""
from __future__ import annotations

from django.db import migrations

GROUPES = ["auditeurs", "super_admin"]


def creer_groupes(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    for nom in GROUPES:
        Group.objects.get_or_create(name=nom)


def supprimer_groupes(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    Group.objects.filter(name__in=GROUPES).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("audit", "0002_rls_insert_only"),
        ("auth", "0012_alter_user_first_name_max_length"),
    ]
    operations = [
        migrations.RunPython(creer_groupes, reverse_code=supprimer_groupes),
    ]
