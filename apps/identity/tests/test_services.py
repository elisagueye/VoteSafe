"""
Tests d'intégration pour apps.identity.services.inscrire_electeur (schéma num_cni).

Couvre le cas nominal, les chemins de rejet, la cohérence avec le fichier
électoral et la non-fuite de PII vers l'AuditLog / la base.
"""
from __future__ import annotations

from dataclasses import replace

import pytest
from django.db import connection

from apps.audit.models import AuditLog
from apps.identity.models import Electeur
from apps.identity.services import (
    DejaInscritError, DonneesInscription, FormatInvalideError,
    IncoherenceFichierError, NonEligibleError, inscrire_electeur,
)
from core.crypto import dechiffrer, pseudonymiser
from test_helpers import creer_bureau, creer_eligibilite


pytestmark = pytest.mark.django_db

# N° CNI féminin (1er chiffre = 2) cohérent avec sexe="F".
CNI_VALIDE = "20000000000000002"
CARTE_VALIDE = "200000002"


@pytest.fixture
def bureau(db):
    return creer_bureau()


@pytest.fixture
def eligibilite(bureau):
    return creer_eligibilite(
        CNI_VALIDE, bureau,
        num_carte_electeur=CARTE_VALIDE, nom="Diop", prenoms="Marie",
        date_naissance="1990-05-15", lieu_naissance="Thies", sexe="F",
        adresse="Avenue Blaise Diagne Dakar",
    )


@pytest.fixture
def donnees_inscription():
    return DonneesInscription(
        num_cni=CNI_VALIDE,
        num_carte_electeur=CARTE_VALIDE,
        nom="Diop", prenoms="Marie",
        date_naissance="1990-05-15", lieu_naissance="Thies", sexe="F",
        adresse="Avenue Blaise Diagne Dakar",
        telephone="+221770000001", email="marie.diop@example.com",
        mot_de_passe="MotDePasseTresLong2026!",
    )


# ──────────────────────────────────────────────────────────────────────────────
# Cas nominal
# ──────────────────────────────────────────────────────────────────────────────

class TestInscriptionNominal:

    def test_inscription_cree_electeur(self, eligibilite, donnees_inscription):
        electeur = inscrire_electeur(donnees_inscription)
        assert electeur.pk is not None
        assert electeur.pseudonyme == pseudonymiser(CNI_VALIDE)
        assert electeur.actif is True

    def test_inscription_chiffre_tous_les_champs(self, eligibilite, donnees_inscription):
        electeur = inscrire_electeur(donnees_inscription)
        assert "Diop" not in electeur.nom_chiffre
        assert "Marie" not in electeur.prenom_chiffre
        assert CNI_VALIDE not in electeur.num_cni_chiffre
        assert dechiffrer(electeur.nom_chiffre) == "Diop"
        assert dechiffrer(electeur.prenom_chiffre) == "Marie"
        assert dechiffrer(electeur.email_chiffre) == "marie.diop@example.com"
        assert dechiffrer(electeur.lieu_naissance_chiffre) == "Thies"
        assert dechiffrer(electeur.adresse_chiffre) == "Avenue Blaise Diagne Dakar"

    def test_inscription_password_bcrypt(self, eligibilite, donnees_inscription):
        electeur = inscrire_electeur(donnees_inscription)
        assert electeur.password_hash.startswith("$2b$12$")
        assert "MotDePasseTresLong2026!" not in electeur.password_hash

    def test_inscription_log_audit_sans_pii(self, eligibilite, donnees_inscription):
        inscrire_electeur(donnees_inscription)
        log = AuditLog.objects.order_by("-id").first()
        assert log.action == "INSCRIPTION"
        assert log.acteur == pseudonymiser(CNI_VALIDE)
        assert "bureau_id" in log.detail
        for interdit in (CNI_VALIDE, "Diop", "Marie", "marie.diop@example.com"):
            assert interdit not in str(log.detail)

    def test_inscription_bureau_correct(self, eligibilite, donnees_inscription, bureau):
        electeur = inscrire_electeur(donnees_inscription)
        assert electeur.bureau_vote_id == bureau.pk


# ──────────────────────────────────────────────────────────────────────────────
# Cas de rejet
# ──────────────────────────────────────────────────────────────────────────────

class TestInscriptionRejets:

    def test_non_eligible_refuse(self, donnees_inscription):
        with pytest.raises(NonEligibleError):
            inscrire_electeur(donnees_inscription)
        assert Electeur.objects.count() == 0

    def test_non_eligible_log_sans_cni(self, donnees_inscription):
        with pytest.raises(NonEligibleError):
            inscrire_electeur(donnees_inscription)
        log = AuditLog.objects.order_by("-id").first()
        assert log.action == "INSCRIPTION_ECHEC"
        assert CNI_VALIDE not in str(log.detail)

    def test_deja_inscrit_refuse(self, eligibilite, donnees_inscription):
        inscrire_electeur(donnees_inscription)
        with pytest.raises(DejaInscritError):
            inscrire_electeur(donnees_inscription)
        assert Electeur.objects.count() == 1

    def test_cni_invalide_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(FormatInvalideError):
            inscrire_electeur(replace(donnees_inscription, num_cni="1234"))
        assert Electeur.objects.count() == 0

    def test_carte_electeur_invalide_refuse(self, eligibilite, donnees_inscription):
        # 9 chiffres attendus.
        with pytest.raises(FormatInvalideError):
            inscrire_electeur(replace(donnees_inscription, num_carte_electeur="ABC"))

    def test_telephone_invalide_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(FormatInvalideError):
            inscrire_electeur(replace(donnees_inscription, telephone="+33612345678"))

    def test_cni_sexe_incoherent_refuse(self, eligibilite, donnees_inscription):
        # CNI commence par 1 (masculin) mais sexe F => rejet.
        mauvaises = replace(donnees_inscription, num_cni="10000000000000002")
        with pytest.raises(FormatInvalideError, match="commencer par 2"):
            inscrire_electeur(mauvaises)


# ──────────────────────────────────────────────────────────────────────────────
# Cohérence avec le fichier électoral
# ──────────────────────────────────────────────────────────────────────────────

class TestCoherenceFichierElectoral:

    def test_nom_incorrect_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(IncoherenceFichierError, match="nom"):
            inscrire_electeur(replace(donnees_inscription, nom="Mbaye"))

    def test_prenoms_incorrect_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(IncoherenceFichierError, match="prenoms"):
            inscrire_electeur(replace(donnees_inscription, prenoms="Fatou"))

    def test_lieu_naissance_incorrect_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(IncoherenceFichierError, match="lieu_naissance"):
            inscrire_electeur(replace(donnees_inscription, lieu_naissance="Kaolack"))

    def test_date_naissance_incorrecte_refuse(self, eligibilite, donnees_inscription):
        with pytest.raises(IncoherenceFichierError, match="date_naissance"):
            inscrire_electeur(replace(donnees_inscription, date_naissance="1985-01-01"))

    def test_casse_et_accents_toleres(self, eligibilite, donnees_inscription):
        ok = replace(donnees_inscription, prenoms="MARIE", nom="DIOP")
        inscrire_electeur(ok)  # ne lève pas

    def test_log_liste_champs_incoherents_sans_valeurs(self, eligibilite, donnees_inscription):
        mauvaises = replace(donnees_inscription, nom="Mbaye", prenoms="Fatou")
        with pytest.raises(IncoherenceFichierError):
            inscrire_electeur(mauvaises)
        log = AuditLog.objects.order_by("-id").first()
        assert log.detail["raison"] == "incoherence_fichier_electoral"
        assert set(log.detail["champs"]) >= {"nom", "prenoms"}
        assert "Mbaye" not in str(log.detail)
        assert "Fatou" not in str(log.detail)


# ──────────────────────────────────────────────────────────────────────────────
# Aucune PII en clair en base
# ──────────────────────────────────────────────────────────────────────────────

class TestPasDeDonneesEnClair:

    def test_dump_sql_ne_contient_aucune_pii(self, eligibilite, donnees_inscription):
        inscrire_electeur(donnees_inscription)
        with connection.cursor() as cur:
            cur.execute("SELECT * FROM identity_electeur LIMIT 1")
            row = cur.fetchone()
        ligne = str(row)
        for pii in (CNI_VALIDE, CARTE_VALIDE, "Diop", "Marie",
                    "marie.diop@example.com", "+221770000001"):
            assert pii not in ligne, f"PII en clair détectée : {pii!r}"
