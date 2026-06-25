"""
core/validators.py — Validateurs métier (CNI, carte d'électeur, téléphone).

Ces validateurs sont utilisés AVANT toute opération de chiffrement ou
pseudonymisation. Ils s'assurent que les données respectent le format
officiel sénégalais (CENA) — un format invalide est rejeté en amont, ce qui
évite de polluer la base avec des pseudonymes calculés sur des numéros bidon.

Formats officiels (Sénégal) :
  - Numéro CNI (Carte Nationale d'Identité / N° d'Identification National) :
    17 chiffres. Le 1ᵉʳ chiffre encode le sexe (1 = homme, 2 = femme).
  - Numéro de carte d'électeur : 9 chiffres.
  - Téléphone mobile : +221 7X XXX XX XX (préfixes 70/75/76/77/78).

Les messages d'erreur sont en français (langue du contexte métier).
"""
from __future__ import annotations

import re

from django.core.exceptions import ValidationError

# =============================================================================
# Spécifications de format (CENA Sénégal)
# =============================================================================
_NUM_CNI_REGEX = re.compile(r"^\d{17}$")            # 17 chiffres
_NUM_CARTE_ELECTEUR_REGEX = re.compile(r"^\d{9}$")  # 9 chiffres
# Téléphone : format international +221 ou local 0 ; mobiles 70/75/76/77/78.
_PHONE_SENEGAL_REGEX = re.compile(r"^(?:\+221|00221|0)?(7[05-8])\d{7}$")


def validate_num_cni(valeur: str) -> None:
    """Valide un numéro CNI sénégalais (17 chiffres).

    Levée de ValidationError plutôt que de retour booléen pour s'intégrer
    naturellement dans les formulaires Django.
    """
    if not isinstance(valeur, str):
        raise ValidationError("Le numéro CNI doit être une chaîne de caractères.")
    if not _NUM_CNI_REGEX.fullmatch(valeur):
        raise ValidationError(
            "Le numéro CNI doit comporter exactement 17 chiffres (format CENA Sénégal)."
        )


def validate_num_carte_electeur(valeur: str) -> None:
    """Valide un numéro de carte d'électeur sénégalais (9 chiffres)."""
    if not isinstance(valeur, str):
        raise ValidationError("Le numéro de carte d'électeur doit être une chaîne.")
    if not _NUM_CARTE_ELECTEUR_REGEX.fullmatch(valeur):
        raise ValidationError(
            "Le numéro de carte d'électeur doit comporter exactement 9 chiffres."
        )


def validate_num_cni_sexe_coherent(num_cni: str, sexe: str) -> None:
    """Vérifie que le 1ᵉʳ chiffre du CNI correspond au sexe déclaré.

    Règle CENA Sénégal :
      - CNI commence par '1' => sexe masculin (M)
      - CNI commence par '2' => sexe féminin (F)

    Permet de détecter très tôt une incohérence (faute de frappe ou tentative
    d'usurpation simple).
    """
    if not num_cni or not sexe:
        # On laisse les validateurs de format gérer ce cas — pas de levée ici.
        return
    premier = num_cni[0]
    sexe = sexe.upper()
    if sexe == "M" and premier != "1":
        raise ValidationError(
            "Incohérence entre le CNI et le sexe : un CNI masculin doit commencer par 1."
        )
    if sexe == "F" and premier != "2":
        raise ValidationError(
            "Incohérence entre le CNI et le sexe : un CNI féminin doit commencer par 2."
        )


def validate_phone_senegal(valeur: str) -> None:
    """Valide un numéro de téléphone mobile sénégalais.

    Accepte les formats : +221 7X XXX XX XX, 00221..., 0 7X XXX XX XX,
    7X XXX XX XX (espaces et tirets retirés en amont par le formulaire).
    """
    if not isinstance(valeur, str):
        raise ValidationError("Le numéro de téléphone doit être une chaîne.")
    normalise = valeur.replace(" ", "").replace("-", "").replace(".", "")
    if not _PHONE_SENEGAL_REGEX.fullmatch(normalise):
        raise ValidationError(
            "Le numéro doit être un mobile sénégalais valide "
            "(préfixe 70, 75, 76, 77 ou 78 ; format +221 7X XXX XX XX)."
        )


# =============================================================================
# Alias rétro-compatibles
# -----------------------------------------------------------------------------
# Le numéro CNI a 17 chiffres et joue le rôle de l'ancien NIN ; on conserve les
# anciens noms comme alias pour éviter de casser d'éventuelles importations
# résiduelles. Les nouveaux développements utilisent validate_num_cni.
# =============================================================================
validate_nin = validate_num_cni
validate_nin_sexe_coherent = validate_num_cni_sexe_coherent
# L'ancien CIN CEDEAO faisait également 17 chiffres → même validateur.
validate_cin_cedeao = validate_num_cni
