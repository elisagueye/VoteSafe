"""
Tests pour les modèles géographiques (Region, Departement, Commune,
LieuVote, BureauVote, EligibiliteElectorale).

Couvre principalement les contraintes d'unicité et les représentations.
"""
from __future__ import annotations

import pytest
from django.db import IntegrityError

from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, LieuVote, Region,
)


pytestmark = pytest.mark.django_db


@pytest.fixture
def hierarchie(db):
    r = Region.objects.create(nom="Dakar")
    d = Departement.objects.create(nom="Dakar", region=r)
    c = Commune.objects.create(nom="Plateau", departement=d)
    lv = LieuVote.objects.create(nom="Ecole Medina", commune=c)
    return r, d, c, lv


class TestHierarchie:
    def test_creation_complete(self, hierarchie):
        r, d, c, lv = hierarchie
        assert r.departements.count() == 1
        assert d.communes.count() == 1
        assert c.lieux_vote.count() == 1

    def test_nom_region_unique(self, hierarchie):
        # La clé naturelle d'une région est son nom.
        with pytest.raises(IntegrityError):
            Region.objects.create(nom="Dakar")

    def test_commune_unique_par_departement(self, hierarchie):
        _, d, _, _ = hierarchie
        with pytest.raises(IntegrityError):
            Commune.objects.create(nom="Plateau", departement=d)

    def test_bureau_unique_par_lieu(self, hierarchie):
        _, _, _, lv = hierarchie
        BureauVote.objects.create(numero=1, lieu_vote=lv)
        with pytest.raises(IntegrityError):
            BureauVote.objects.create(numero=1, lieu_vote=lv)


class TestEligibilite:
    def test_pseudonyme_unique(self, hierarchie):
        _, _, _, lv = hierarchie
        bv = BureauVote.objects.create(numero=1, lieu_vote=lv)
        EligibiliteElectorale.objects.create(pseudonyme="a" * 64, bureau_vote=bv)
        with pytest.raises(IntegrityError):
            EligibiliteElectorale.objects.create(pseudonyme="a" * 64, bureau_vote=bv)

    def test_repr_tronque_pseudonyme(self, hierarchie):
        _, _, _, lv = hierarchie
        bv = BureauVote.objects.create(numero=1, lieu_vote=lv)
        elig = EligibiliteElectorale.objects.create(
            pseudonyme="abcd1234" + "0" * 56, bureau_vote=bv,
        )
        s = str(elig)
        # On ne doit voir QUE 8 chars du pseudonyme.
        assert "abcd1234" in s
        assert "abcd12340" not in s  # pas le 9e char
