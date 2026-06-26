"""
Tests de l'import du fichier électoral (nouveau format num_cni + géographie).

Couvre :
  - Import d'un CSV clair : géographie créée depuis le fichier.
  - Pseudonyme = HMAC(num_cni), racine de Merkle, manifeste.
  - Rejets : colonnes manquantes, fichier vide, lignes invalides ignorées.
  - Variante chiffrée (CLI) toujours supportée.
"""
from __future__ import annotations

import pytest

from apps.audit.models import AuditLog
from apps.electoral_roll.models import (
    BureauVote, EligibiliteElectorale, ImportManifest, Region,
)
from apps.electoral_roll.services import (
    ImportFichierError, importer_csv_upload, importer_fichier_electoral,
)
from core.crypto import chiffrer, hash_fichier, merkle_root, pseudonymiser


pytestmark = pytest.mark.django_db

_ENTETE = ("num_cni,num_carte_electeur,nom,prenoms,date_naissance,lieu_naissance,"
           "sexe,adresse,region,departement,commune,centre_vote,bureau_vote")


def _ligne(num_cni: str, bureau: int = 1, sexe: str = "M") -> str:
    return (f"{num_cni},100000001,Sow,Cheikh,1990-01-01,Dakar,{sexe},"
            f"Rue 10 Dakar,Dakar,Dakar,Plateau,Ecole Medina,{bureau}")


def _csv(num_cnis: list[str]) -> str:
    lignes = [_ENTETE] + [_ligne(n, sexe="M" if n[0] == "1" else "F") for n in num_cnis]
    return "\n".join(lignes) + "\n"


# ──────────────────────────────────────────────────────────────────────────────
# Cas nominal
# ──────────────────────────────────────────────────────────────────────────────

class TestImportNominal:

    def test_geographie_creee_depuis_le_fichier(self):
        contenu = _csv(["10000000000000001", "20000000000000002"])
        res = importer_csv_upload(contenu, hash_fichier(contenu.encode()))
        assert res.nb_eligibilites_inserees == 2
        assert Region.objects.filter(nom="Dakar").exists()
        assert BureauVote.objects.count() == 1  # un seul (centre+bureau identiques)

    def test_pseudonyme_base_sur_num_cni(self):
        num_cni = "10000000000000007"
        contenu = _csv([num_cni])
        importer_csv_upload(contenu, hash_fichier(contenu.encode()))
        assert EligibiliteElectorale.objects.filter(
            pseudonyme=pseudonymiser(num_cni)
        ).exists()

    def test_merkle_et_manifeste(self):
        contenu = _csv(["10000000000000001", "10000000000000003"])
        h = hash_fichier(contenu.encode())
        res = importer_csv_upload(contenu, h)
        attendu = merkle_root(sorted(
            pseudonymiser(n) for n in ["10000000000000001", "10000000000000003"]
        ))
        assert res.merkle_root == attendu
        manifeste = ImportManifest.objects.latest("id")
        assert manifeste.hash_fichier == h
        assert manifeste.merkle_root == res.merkle_root
        assert manifeste.nb_eligibilites == 2

    def test_log_audit_pose(self):
        contenu = _csv(["10000000000000001"])
        h = hash_fichier(contenu.encode())
        importer_csv_upload(contenu, h)
        log = AuditLog.objects.filter(action="IMPORT_FICHIER_ELECTORAL").last()
        assert log.detail["resultat"] == "ok"
        assert log.detail["hash_fichier"] == h
        assert log.detail["nb_eligibilites"] == 1

    def test_lignes_vides_ignorees(self):
        contenu = _ENTETE + "\n" + _ligne("10000000000000001") + "\n,,,,,,,,,,,,\n" \
                  + _ligne("10000000000000003") + "\n"
        res = importer_csv_upload(contenu, hash_fichier(contenu.encode()))
        assert res.nb_eligibilites_inserees == 2
        assert res.nb_lignes_ignorees >= 1


# ──────────────────────────────────────────────────────────────────────────────
# Cas de rejet
# ──────────────────────────────────────────────────────────────────────────────

class TestImportRejets:

    def test_csv_sans_colonnes_requises_refuse(self):
        contenu = "foo,bar\n1,2\n"
        with pytest.raises(ImportFichierError, match="colonnes"):
            importer_csv_upload(contenu, hash_fichier(contenu.encode()))

    def test_csv_vide_refuse(self):
        contenu = _ENTETE + "\n"  # en-tête seul
        with pytest.raises(ImportFichierError, match="[Aa]ucune ligne"):
            importer_csv_upload(contenu, hash_fichier(contenu.encode()))


# ──────────────────────────────────────────────────────────────────────────────
# Variante chiffrée (CLI legacy) — toujours supportée
# ──────────────────────────────────────────────────────────────────────────────

class TestImportChiffre:

    def test_fichier_inexistant_refuse(self):
        with pytest.raises(ImportFichierError, match="introuvable"):
            importer_fichier_electoral("/nonexistent/fichier.csv.enc")

    def test_fichier_non_dechiffrable_refuse(self, tmp_path):
        chemin = tmp_path / "corrompu.csv.enc"
        chemin.write_bytes(b"pas-un-token-fernet")
        with pytest.raises(ImportFichierError, match="D[eé]chiffrement"):
            importer_fichier_electoral(str(chemin))

    def test_import_chiffre_nominal(self, tmp_path):
        contenu = _csv(["10000000000000001"])
        chemin = tmp_path / "f.csv.enc"
        chemin.write_bytes(chiffrer(contenu).encode("ascii"))
        res = importer_fichier_electoral(str(chemin))
        assert res.nb_eligibilites_inserees == 1
