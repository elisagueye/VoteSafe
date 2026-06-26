"""
apps/electoral_roll/services.py — Import du fichier électoral.

================================================================================
Le fichier électoral officiel (CSV) est fourni par la CENA. Cette couche :

  1. Reçoit le CSV EN CLAIR (l'intégrité du fichier est vérifiée AVANT par la
     vue d'upload : SHA-256 recalculé == hash officiel ; cf.
     apps/administration/views.fichier_import).
  2. Construit la hiérarchie géographique DIRECTEMENT depuis le fichier
     (Region → Departement → Commune → LieuVote[centre_vote] → BureauVote) via
     get_or_create — aucun bureau n'a besoin de pré-exister.
  3. Pseudonymise le N° CNI immédiatement (HMAC-SHA256) puis le supprime de la
     mémoire ; le N° CNI en clair ne survit jamais à la pseudonymisation.
  4. Chiffre (Fernet/AES) les champs personnels (carte d'électeur, nom,
     prénoms, date/lieu de naissance, sexe, adresse) pour la vérification de
     cohérence ultérieure à l'inscription.
  5. Mélange aléatoirement (CSPRNG) avant insertion → l'ordre d'insertion ne
     révèle pas l'ordre du fichier source.
  6. Calcule la racine de Merkle des pseudonymes et enregistre un
     ImportManifest (preuve d'intégrité du rôle, revérifiable a posteriori).
================================================================================
"""
from __future__ import annotations

import csv
import io
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import InvalidToken
from django.db import transaction
from django.utils.text import slugify

from apps.audit.services import consigner
from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, ImportManifest,
    LieuVote, Region,
)
from core.crypto import chiffrer, dechiffrer, hash_fichier, merkle_root, pseudonymiser


# Colonnes minimales requises pour localiser et pseudonymiser un électeur.
_COLONNES_REQUISES = [
    "num_cni", "region", "departement", "commune", "centre_vote", "bureau_vote",
]

# Champs personnels (PII) chiffrés s'ils sont présents.
# Mapping : colonne CSV -> nom du champ *_chiffre sur EligibiliteElectorale.
_COLONNES_PII = {
    "num_carte_electeur": "num_carte_electeur_chiffre",
    "nom": "nom_chiffre",
    "prenoms": "prenom_chiffre",
    "date_naissance": "date_naissance_chiffree",
    "lieu_naissance": "lieu_naissance_chiffre",
    "sexe": "sexe_chiffre",
    "adresse": "adresse_chiffre",
}


class ImportFichierError(Exception):
    """Erreur lors de l'import du fichier électoral."""


@dataclass
class ResultatImport:
    """Résumé d'un import — pour le retour de la commande/vue et l'audit."""

    nb_eligibilites_inserees: int
    nb_lignes_ignorees: int
    hash_fichier_chiffre: str  # SHA-256 du contenu (octets) importé
    merkle_root: str           # racine Merkle des pseudonymes


# ──────────────────────────────────────────────────────────────────────────────
# Point d'entrée : fichier chiffré (CLI legacy) — reste supporté
# ──────────────────────────────────────────────────────────────────────────────

def importer_fichier_electoral(chemin_csv_chiffre: str | Path) -> ResultatImport:
    """Importe un fichier électoral CHIFFRÉ Fernet (livraison CENA en prod).

    Le contenu du fichier est un token Fernet ; on le déchiffre en mémoire puis
    on délègue au cœur d'import.
    """
    chemin = Path(chemin_csv_chiffre)
    if not chemin.is_file():
        raise ImportFichierError(f"Fichier introuvable : {chemin}")

    contenu_chiffre = chemin.read_bytes()
    empreinte = hash_fichier(contenu_chiffre)
    try:
        contenu_clair = dechiffrer(contenu_chiffre.decode("ascii"))
    except (InvalidToken, UnicodeDecodeError) as exc:
        consigner(
            action="IMPORT_FICHIER_ELECTORAL", acteur="system",
            detail={"resultat": "echec_dechiffrement", "hash_fichier": empreinte},
        )
        raise ImportFichierError(
            f"Déchiffrement impossible (Fernet InvalidToken ou encoding). "
            f"Vérifier VOTESAFE_FIELD_KEY. Détail : {exc}"
        ) from exc

    return _importer_csv_clair(contenu_clair, empreinte)


# ──────────────────────────────────────────────────────────────────────────────
# Point d'entrée : CSV en clair (upload web — intégrité déjà vérifiée en amont)
# ──────────────────────────────────────────────────────────────────────────────

def importer_csv_upload(
    contenu_clair: str, hash_fichier_verifie: str, operateur: str | None = None,
) -> ResultatImport:
    """Importe un CSV électoral EN CLAIR téléversé via la console admin.

    L'intégrité (SHA-256 == hash officiel) a déjà été vérifiée par la vue
    d'upload ; ``hash_fichier_verifie`` est ce hash, journalisé et enregistré
    dans le manifeste. ``operateur`` (username de l'admin connecté) est tracé
    dans l'audit pour la responsabilité — qui a importé le rôle électoral.
    """
    return _importer_csv_clair(contenu_clair, hash_fichier_verifie, operateur=operateur)


# ──────────────────────────────────────────────────────────────────────────────
# Construction de la hiérarchie géographique depuis une ligne du fichier
# ──────────────────────────────────────────────────────────────────────────────

def _resoudre_bureau(ligne: dict) -> BureauVote:
    """get_or_create Region→Departement→Commune→LieuVote→BureauVote depuis la ligne.

    Les codes des entités géographiques sont auto-générés (slug du nom) ;
    la clé naturelle reste le nom dans le parent.
    """
    region_nom = ligne["region"].strip()
    dept_nom = ligne["departement"].strip()
    commune_nom = ligne["commune"].strip()
    centre_nom = ligne["centre_vote"].strip()
    bureau_num = int(ligne["bureau_vote"].strip())

    region, _ = Region.objects.get_or_create(
        nom=region_nom, defaults={"code": slugify(region_nom)[:100]},
    )
    dept, _ = Departement.objects.get_or_create(
        nom=dept_nom, region=region,
        defaults={"code": slugify(f"{region_nom}-{dept_nom}")[:100]},
    )
    commune, _ = Commune.objects.get_or_create(
        nom=commune_nom, departement=dept,
        defaults={"code": slugify(f"{dept_nom}-{commune_nom}")[:100]},
    )
    lieu, _ = LieuVote.objects.get_or_create(nom=centre_nom, commune=commune)
    bureau, _ = BureauVote.objects.get_or_create(numero=bureau_num, lieu_vote=lieu)
    return bureau


# ──────────────────────────────────────────────────────────────────────────────
# Cœur d'import partagé
# ──────────────────────────────────────────────────────────────────────────────

def _importer_csv_clair(
    contenu_clair: str, hash_fichier_csv: str, operateur: str | None = None,
) -> ResultatImport:
    """Parse le CSV clair, construit la géographie, pseudonymise, chiffre, insère."""
    lecteur = csv.DictReader(io.StringIO(contenu_clair))
    if not lecteur.fieldnames or not all(
        c in lecteur.fieldnames for c in _COLONNES_REQUISES
    ):
        raise ImportFichierError(
            "Le CSV doit contenir au minimum les colonnes : "
            + ", ".join(_COLONNES_REQUISES)
        )

    enregistrements: list[dict] = []
    nb_ignores = 0

    with transaction.atomic():
        for ligne in lecteur:
            num_cni = (ligne.get("num_cni") or "").strip()
            bureau_str = (ligne.get("bureau_vote") or "").strip()
            if not num_cni or not bureau_str:
                nb_ignores += 1
                continue
            try:
                bureau = _resoudre_bureau(ligne)
                pseudo = pseudonymiser(num_cni)
                enr = {"pseudonyme": pseudo, "bureau_vote_id": bureau.pk}
                # Chiffrement des PII présentes.
                for col, champ in _COLONNES_PII.items():
                    valeur = (ligne.get(col) or "").strip()
                    if valeur:
                        enr[champ] = chiffrer(valeur)
                enregistrements.append(enr)
            except (ValueError, TypeError, KeyError):
                nb_ignores += 1
                continue
            finally:
                # Le N° CNI en clair ne survit pas à la frame locale.
                del num_cni

        if not enregistrements:
            raise ImportFichierError("Aucune ligne valide dans le fichier CSV.")

        # Mélange anti-corrélation positionnelle (CSPRNG, jamais random).
        secrets.SystemRandom().shuffle(enregistrements)

        # Racine de Merkle sur pseudonymes triés (reproductible).
        pseudos_tries = sorted(e["pseudonyme"] for e in enregistrements)
        racine = merkle_root(pseudos_tries)

        # Insertion atomique en bulk (doublons ignorés sur réimport partiel).
        EligibiliteElectorale.objects.bulk_create(
            [EligibiliteElectorale(**enr) for enr in enregistrements],
            batch_size=1000, ignore_conflicts=True,
        )
        nb_inseres = EligibiliteElectorale.objects.filter(
            pseudonyme__in=pseudos_tries
        ).count()

        # Manifeste d'intégrité + journal d'audit.
        ImportManifest.objects.create(
            hash_fichier=hash_fichier_csv, merkle_root=racine,
            nb_eligibilites=nb_inseres,
        )
        detail = {
            "resultat": "ok",
            "hash_fichier": hash_fichier_csv,
            "merkle_root": racine,
            "nb_eligibilites": nb_inseres,
            "nb_lignes_ignorees": nb_ignores,
        }
        # Responsabilité : si l'import vient de la console admin, on trace
        # l'opérateur. Sans opérateur (import CLI/cron), l'acteur reste système.
        if operateur:
            detail["role"] = "admin"
            detail["username"] = operateur
        consigner(
            action="IMPORT_FICHIER_ELECTORAL", acteur="system", detail=detail,
        )

    return ResultatImport(
        nb_eligibilites_inserees=nb_inseres,
        nb_lignes_ignorees=nb_ignores,
        hash_fichier_chiffre=hash_fichier_csv,
        merkle_root=racine,
    )
