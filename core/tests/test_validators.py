"""
Tests unitaires pour core/validators.py.
"""
from __future__ import annotations

import pytest
from django.core.exceptions import ValidationError

from core.validators import (
    validate_cin_cedeao,
    validate_nin,
    validate_nin_sexe_coherent,
    validate_num_carte_electeur,
    validate_num_cni,
    validate_num_cni_sexe_coherent,
    validate_phone_senegal,
)


class TestValidateNumCni:
    def test_17_chiffres_valide(self):
        validate_num_cni("12345678901234567")

    @pytest.mark.parametrize(
        "mauvais",
        ["", "1234567890123456", "123456789012345678", "1234567890123456A"],
    )
    def test_rejette_format_invalide(self, mauvais):
        with pytest.raises(ValidationError):
            validate_num_cni(mauvais)

    def test_coherence_sexe_homme(self):
        validate_num_cni_sexe_coherent("10000000000000001", "M")  # OK

    def test_coherence_sexe_femme(self):
        validate_num_cni_sexe_coherent("20000000000000002", "F")  # OK

    def test_incoherence_homme_avec_2(self):
        with pytest.raises(ValidationError, match="commencer par 1"):
            validate_num_cni_sexe_coherent("20000000000000002", "M")

    def test_incoherence_femme_avec_1(self):
        with pytest.raises(ValidationError, match="commencer par 2"):
            validate_num_cni_sexe_coherent("10000000000000001", "F")


class TestValidateNumCarteElecteur:
    def test_9_chiffres_valide(self):
        validate_num_carte_electeur("123456789")

    @pytest.mark.parametrize("mauvais", ["", "12345678", "1234567890", "12345678A"])
    def test_rejette_format_invalide(self, mauvais):
        with pytest.raises(ValidationError):
            validate_num_carte_electeur(mauvais)


class TestValidateNin:
    def test_nin_17_chiffres_valide(self):
        # Ne lève pas → succès.
        validate_nin("12345678901234567")

    @pytest.mark.parametrize("mauvais", [
        "",                       # vide
        "1234567890123456",       # 16 chiffres
        "123456789012345678",     # 18 chiffres
        "1234567890123456A",      # contient une lettre
        "1234 5678 9012 34567",   # avec espaces
        "12.345.678.901.234.567",  # avec points
    ])
    def test_rejette_format_invalide(self, mauvais):
        with pytest.raises(ValidationError):
            validate_nin(mauvais)

    def test_rejette_non_string(self):
        with pytest.raises(ValidationError):
            validate_nin(12345678901234567)  # type: ignore[arg-type]


class TestValidateCinCedeao:
    def test_cin_valide(self):
        validate_cin_cedeao("17171717171717171")

    @pytest.mark.parametrize("mauvais", [
        "", "1234567890123456", "1234567890123456A",
    ])
    def test_rejette_format_invalide(self, mauvais):
        with pytest.raises(ValidationError):
            validate_cin_cedeao(mauvais)


class TestValidateNinSexeCoherent:
    """Le 1er chiffre du NIN doit correspondre au sexe (regle CENA)."""

    def test_nin_masculin_commence_par_1(self):
        # Pas d'exception attendue.
        validate_nin_sexe_coherent("12345678901234567", "M")

    def test_nin_feminin_commence_par_2(self):
        validate_nin_sexe_coherent("22345678901234567", "F")

    def test_nin_masculin_commence_par_2_refuse(self):
        with pytest.raises(ValidationError, match="commencer par 1"):
            validate_nin_sexe_coherent("22345678901234567", "M")

    def test_nin_feminin_commence_par_1_refuse(self):
        with pytest.raises(ValidationError, match="commencer par 2"):
            validate_nin_sexe_coherent("12345678901234567", "F")

    def test_sexe_minuscule_accepte(self):
        """``"m"`` et ``"f"`` sont accepts en plus de ``"M"`` et ``"F"``."""
        validate_nin_sexe_coherent("12345678901234567", "m")
        validate_nin_sexe_coherent("22345678901234567", "f")

    def test_inputs_vides_ne_levent_pas(self):
        """Les inputs vides sont laisses aux autres validateurs."""
        validate_nin_sexe_coherent("", "M")
        validate_nin_sexe_coherent("12345678901234567", "")


class TestValidatePhoneSenegal:
    @pytest.mark.parametrize("bon", [
        "+221770000000",
        "+221 77 000 00 00",
        "00221770000000",
        "0770000000",
        "770000000",
        "780000000",
        "760000000",
        "750000000",
        "700000000",
    ])
    def test_formats_valides(self, bon):
        validate_phone_senegal(bon)

    @pytest.mark.parametrize("mauvais", [
        "",
        "abc",
        "770",                # trop court
        "+33612345678",       # numéro français
        "710000000",          # préfixe 71 inexistant
        "0810000000",         # ne commence pas par 7
    ])
    def test_formats_invalides(self, mauvais):
        with pytest.raises(ValidationError):
            validate_phone_senegal(mauvais)
