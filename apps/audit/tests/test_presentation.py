"""
Tests de la couche de présentation lisible du journal d'audit
(``AuditLog.description_humaine`` / ``acteur_affichage`` / ``niveau``).

Objectif : garantir qu'un auditeur métier comprend « ce qui s'est passé »
sans lire de codes techniques. Aucune écriture en base — on teste des
instances non sauvegardées.
"""
from __future__ import annotations

from apps.audit.models import AuditLog

PSEUDO = "a" * 64


def _log(action, acteur="system", **detail):
    return AuditLog(action=action, acteur=acteur, detail=detail)


class TestDescriptionHumaine:
    def test_audit_verification_ok(self):
        desc = _log("AUDIT_VERIFICATION", total=91, resultat="ok").description_humaine()
        assert "91 entrées" in desc and "intègre" in desc

    def test_audit_rupture(self):
        desc = _log("AUDIT_RUPTURE", id_rupture=42).description_humaine()
        assert "rupture" in desc.lower() and "#42" in desc

    def test_login_ok_electeur(self):
        desc = _log("LOGIN_OK", acteur=PSEUDO).description_humaine()
        assert "Connexion réussie" in desc and "électeur" in desc

    def test_login_echec_verrouille(self):
        desc = _log("LOGIN_ECHEC", acteur=PSEUDO, raison="compte_verrouille").description_humaine()
        assert "échouée" in desc and "verrouillé" in desc

    def test_import_integrity_failure(self):
        desc = _log("IMPORT_FICHIER_ELECTORAL", resultat="integrity_failure").description_humaine()
        assert "REFUSÉ" in desc and "intégrité" in desc.lower()

    def test_permission_refusee(self):
        desc = _log("PERMISSION_REFUSEE", raison="non_admin",
                    path="/administration/").description_humaine()
        assert "Accès refusé" in desc and "/administration/" in desc

    def test_admin_export(self):
        desc = _log("ADMIN_ACTION", operation="export_audit_csv").description_humaine()
        assert "export CSV" in desc

    def test_fallback_sur_libelle(self):
        # SYSTEM_CONFIG a un libellé dédié ; le fallback reste une phrase propre.
        desc = _log("SYSTEM_CONFIG").description_humaine()
        assert desc.endswith(".")


class TestActeurAffichage:
    def test_systeme_reel(self):
        # Évènement automatique sans opérateur identifié → « Système ».
        assert _log("SYSTEM_INIT", acteur="system").acteur_affichage() == "Système"

    def test_systeme_porte_un_auditeur(self):
        # Écrit par le serveur (acteur=system) MAIS pour un auditeur identifié.
        aff = _log("AUDIT_VERIFICATION", acteur="system",
                   role="auditeur", username="audit_console").acteur_affichage()
        assert aff == "Auditeur · audit_console"

    def test_systeme_porte_un_admin(self):
        aff = _log("ELECTION_CREEE", acteur="system",
                   role="admin", username="admin_test").acteur_affichage()
        assert aff == "Administrateur · admin_test"

    def test_creation_auditeur_attribuee_a_l_admin(self):
        log = _log("ADMIN_ACTION", acteur="system", operation="creation_auditeur",
                   compte_cible="nouvel_aud", role="admin", username="admin_test")
        # L'acteur est l'admin, pas le compte créé.
        assert log.acteur_affichage() == "Administrateur · admin_test"
        # La phrase mentionne le compte créé.
        assert "création d'un compte auditeur" in log.description_humaine()
        assert "nouvel_aud" in log.description_humaine()

    def test_electeur_tronque(self):
        aff = _log("LOGIN_OK", acteur=PSEUDO).acteur_affichage()
        assert aff.startswith("Électeur") and "…" in aff and PSEUDO not in aff

    def test_admin_prefixe(self):
        aff = _log("ADMIN_ACTION", acteur=f"admin:{PSEUDO}").acteur_affichage()
        assert aff.startswith("Admin")


class TestNiveau:
    def test_danger_sur_echec(self):
        assert _log("LOGIN_ECHEC").niveau() == "danger"
        assert _log("PERMISSION_REFUSEE").niveau() == "danger"

    def test_integrity_failure_est_danger(self):
        assert _log("IMPORT_FICHIER_ELECTORAL", resultat="integrity_failure").niveau() == "danger"

    def test_succes(self):
        assert _log("LOGIN_OK").niveau() == "success"
        assert _log("IMPORT_FICHIER_ELECTORAL", nb_eligibilites=10).niveau() == "success"
