"""
Migration 0002 — INSERT-only enforcement au niveau du moteur PostgreSQL.

================================================================================
Cette migration installe DEUX couches de défense contre la modification ou
la suppression d'une entrée du journal d'audit, même par un administrateur
ayant accès direct à la base via ``psql`` :

  1. **Trigger BEFORE UPDATE/DELETE** : une fonction PL/pgSQL lève une
     exception qui annule l'opération avant qu'elle ne touche le disque.
     S'applique à TOUS les utilisateurs (y compris le propriétaire de la
     table) tant qu'aucun ``ALTER TABLE ... DISABLE TRIGGER`` n'est exécuté.

  2. **Row Level Security (RLS) + FORCE** : la table est marquée RLS
     activée et forcée (``FORCE ROW LEVEL SECURITY``). Seule une politique
     INSERT existe → tout UPDATE/DELETE est rejeté par le moteur, AVANT
     même que les triggers ne s'exécutent. ``FORCE`` étend la règle au
     propriétaire de la table (par défaut RLS ne s'applique pas à lui).

Les deux couches sont redondantes par conception : si un attaquant désactive
les triggers (``ALTER TABLE ... DISABLE TRIGGER ALL``), la RLS bloque encore.
Pour tout désactiver simultanément il faudrait un compte ``SUPERUSER`` —
ce qui sort largement du modèle de menace (un superuser peut DROP la table
entière de toute façon).

Pour SQLite (tests rapides), la migration est conditionnelle : elle ne
fait rien si le backend n'est pas PostgreSQL. La validation INSERT-only
est alors uniquement assurée par la surcharge ``save/delete`` du modèle
côté Python (voir apps/audit/models.py).
================================================================================
"""
from __future__ import annotations

from django.db import migrations


# ──────────────────────────────────────────────────────────────────────────────
# SQL — forward (apply)
# ──────────────────────────────────────────────────────────────────────────────

SQL_APPLY = r"""
-- ─── 1) Fonction trigger : rejette toute UPDATE/DELETE/TRUNCATE ──────────────
CREATE OR REPLACE FUNCTION audit_auditlog_reject_modification()
    RETURNS TRIGGER
    LANGUAGE plpgsql
    SECURITY DEFINER  -- s'exécute avec les privilèges du créateur du trigger
AS $func$
BEGIN
    -- Le % est un placeholder PL/pgSQL pour RAISE (remplacé par TG_OP).
    -- On peut le laisser littéral car la fonction _execute_raw bypasse
    -- mogrify (cf. apply_rls plus bas).
    RAISE EXCEPTION
        'AuditLog est INSERT-only : modification ou suppression interdite '
        '(table audit_auditlog, opération %).', TG_OP
        USING ERRCODE = 'check_violation',
              HINT = 'Pour annuler un évènement, écrire une nouvelle entrée '
                     'compensatoire ; la chaîne d''audit conserve l''historique '
                     'complet.';
END;
$func$;

-- ─── 2) Triggers BEFORE UPDATE / DELETE / TRUNCATE ──────────────────────────
-- Trois triggers distincts : PostgreSQL ne supporte qu'un seul événement
-- TRUNCATE par déclaration trigger (et il doit être statement-level).
DROP TRIGGER IF EXISTS audit_auditlog_no_update ON audit_auditlog;
CREATE TRIGGER audit_auditlog_no_update
    BEFORE UPDATE ON audit_auditlog
    FOR EACH ROW EXECUTE FUNCTION audit_auditlog_reject_modification();

DROP TRIGGER IF EXISTS audit_auditlog_no_delete ON audit_auditlog;
CREATE TRIGGER audit_auditlog_no_delete
    BEFORE DELETE ON audit_auditlog
    FOR EACH ROW EXECUTE FUNCTION audit_auditlog_reject_modification();

DROP TRIGGER IF EXISTS audit_auditlog_no_truncate ON audit_auditlog;
CREATE TRIGGER audit_auditlog_no_truncate
    BEFORE TRUNCATE ON audit_auditlog
    FOR EACH STATEMENT EXECUTE FUNCTION audit_auditlog_reject_modification();

-- ─── 3) Row Level Security — INSERT + SELECT only ───────────────────────────
ALTER TABLE audit_auditlog ENABLE ROW LEVEL SECURITY;
-- FORCE étend les politiques au propriétaire de la table (sinon il les bypass).
ALTER TABLE audit_auditlog FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_auditlog_insert ON audit_auditlog;
CREATE POLICY audit_auditlog_insert
    ON audit_auditlog
    FOR INSERT
    WITH CHECK (true);

DROP POLICY IF EXISTS audit_auditlog_select ON audit_auditlog;
CREATE POLICY audit_auditlog_select
    ON audit_auditlog
    FOR SELECT
    USING (true);

-- Note : aucune POLICY pour UPDATE ni DELETE → toute tentative est rejetée
-- par RLS (en plus du trigger).

COMMENT ON TABLE audit_auditlog IS
    'Journal d''audit immuable. INSERT-only enforced by trigger + RLS '
    '(migration 0002_rls_insert_only). Voir apps/audit/models.py.';
"""


SQL_REVERT = r"""
-- Annule la défense en profondeur (utile en dev pour les tests destructifs).
DROP POLICY IF EXISTS audit_auditlog_select ON audit_auditlog;
DROP POLICY IF EXISTS audit_auditlog_insert ON audit_auditlog;
ALTER TABLE audit_auditlog NO FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_auditlog DISABLE ROW LEVEL SECURITY;
DROP TRIGGER IF EXISTS audit_auditlog_no_truncate ON audit_auditlog;
DROP TRIGGER IF EXISTS audit_auditlog_no_delete ON audit_auditlog;
DROP TRIGGER IF EXISTS audit_auditlog_no_update ON audit_auditlog;
DROP FUNCTION IF EXISTS audit_auditlog_reject_modification();
"""


# ──────────────────────────────────────────────────────────────────────────────
# Migration Django
# ──────────────────────────────────────────────────────────────────────────────

def _execute_raw(schema_editor, sql: str) -> None:
    """Exécute du SQL brut SANS passer par schema_editor.execute().

    ``schema_editor.execute`` appelle ``mogrify`` sur tous les SQL, ce qui
    interprète ``%`` comme placeholder Python — incompatible avec le ``%``
    de ``RAISE EXCEPTION`` en PL/pgSQL. Le curseur brut accepte du SQL
    littéral quand ``params`` n'est pas fourni.
    """
    with schema_editor.connection.cursor() as cursor:
        cursor.execute(sql)


def apply_rls(apps, schema_editor):
    """N'applique le SQL que si le backend est PostgreSQL."""
    if schema_editor.connection.vendor == "postgresql":
        _execute_raw(schema_editor, SQL_APPLY)


def revert_rls(apps, schema_editor):
    if schema_editor.connection.vendor == "postgresql":
        _execute_raw(schema_editor, SQL_REVERT)


class Migration(migrations.Migration):

    dependencies = [
        ("audit", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(apply_rls, reverse_code=revert_rls, atomic=True),
    ]
