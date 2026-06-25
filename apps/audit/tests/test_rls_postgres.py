"""
Tests spécifiques PostgreSQL : Row Level Security + triggers INSERT-only.

Ces tests vérifient la propriété la plus importante du module audit :
**même un attaquant ayant un accès SQL direct ne peut pas modifier ou
supprimer une entrée du journal**. C'est la garantie d'immutabilité au
niveau du moteur, indépendante du code Python.

Skipper automatiquement sur SQLite (les triggers/RLS de la migration 0002
ne sont pas appliqués).
"""
from __future__ import annotations

import pytest
from django.db import connection, transaction

from apps.audit.models import Action
from apps.audit.services import consigner_systeme


pytestmark = [
    # transaction=False : pytest-django utilise des savepoints ROLLBACK pour
    # nettoyer entre les tests, plutôt que TRUNCATE — ce qui évite que notre
    # trigger INSERT-only ne bloque le cleanup. Les INSERTs effectués pendant
    # le test sont annulés par le rollback du savepoint.
    pytest.mark.django_db(transaction=False),
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="RLS + triggers ne sont posés que sur PostgreSQL",
    ),
]


class TestPostgresInsertOnly:
    """Vérifie qu'au niveau SQL brut, UPDATE/DELETE/TRUNCATE sont rejetés."""

    def test_update_rejete_par_postgres(self):
        log = consigner_systeme(Action.SYSTEM_INIT, step=1)

        from django.db.utils import InternalError, IntegrityError, ProgrammingError

        with pytest.raises((InternalError, IntegrityError, ProgrammingError)):
            with transaction.atomic():
                with connection.cursor() as cur:
                    cur.execute(
                        "UPDATE audit_auditlog SET action = 'HACK' WHERE id = %s",
                        [log.pk],
                    )

    def test_delete_rejete_par_postgres(self):
        log = consigner_systeme(Action.SYSTEM_INIT, step=2)

        from django.db.utils import InternalError, IntegrityError, ProgrammingError

        with pytest.raises((InternalError, IntegrityError, ProgrammingError)):
            with transaction.atomic():
                with connection.cursor() as cur:
                    cur.execute(
                        "DELETE FROM audit_auditlog WHERE id = %s", [log.pk]
                    )

    def test_truncate_rejete_par_postgres(self):
        consigner_systeme(Action.SYSTEM_INIT)

        from django.db.utils import InternalError, IntegrityError, ProgrammingError

        with pytest.raises((InternalError, IntegrityError, ProgrammingError)):
            with transaction.atomic():
                with connection.cursor() as cur:
                    cur.execute("TRUNCATE TABLE audit_auditlog;")

    def test_insert_toujours_autorise(self):
        """Sanity : la chaîne d'audit reste fonctionnelle."""
        log1 = consigner_systeme(Action.SYSTEM_INIT)
        log2 = consigner_systeme(Action.SYSTEM_CONFIG)
        assert log2.hash_precedent == log1.hash_entree

    def test_select_toujours_autorise(self):
        """Les auditeurs DOIVENT pouvoir consulter — RLS le permet."""
        consigner_systeme(Action.SYSTEM_INIT)
        with connection.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM audit_auditlog;")
            (count,) = cur.fetchone()
            assert count >= 1
