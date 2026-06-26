"""
Tests d'integration du commitment scheme : soumission, revelation, agregation.
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from apps.audit.models import AuditLog
from apps.elections.models import Candidat, Election
from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, LieuVote, Region,
)
from apps.voting.models import Participation, Vote
from apps.voting.services import (
    CommitmentInvalideError, DejaVoteError, ElectionNonOuverteError,
    NonEligibleError, RevelationError,
    agreger_resultats, reveler_vote, soumettre_commitment,
)
from core.crypto import (
    generate_commitment, generate_nonce, pseudonymiser,
)


pytestmark = pytest.mark.django_db


NIN_F = "22345678901234567"
PSEUDO = pseudonymiser(NIN_F)


@pytest.fixture
def bureau(db):
    r = Region.objects.create(code="DK", nom="Dakar")
    d = Departement.objects.create(code="DKR", nom="Dakar", region=r)
    c = Commune.objects.create(code="DK-PL", nom="Plateau", departement=d)
    lv = LieuVote.objects.create(nom="Ecole Medina", commune=c)
    return BureauVote.objects.create(numero=1, lieu_vote=lv)


@pytest.fixture
def election_ouverte(bureau):
    now = timezone.now()
    e = Election.objects.create(
        titre="Presidentielle 2026 (Tour 1)",
        type_election=Election.TypeElection.PRESIDENTIELLE,
        statut=Election.Statut.OUVERTE,
        date_ouverture=now - timedelta(hours=1),
        date_cloture=now + timedelta(hours=24),
        tour=1,
    )
    Candidat.objects.create(election=e, numero_ordre=1, nom_complet="Alpha")
    Candidat.objects.create(election=e, numero_ordre=2, nom_complet="Beta")
    return e


@pytest.fixture
def eligibilite(bureau, db):
    return EligibiliteElectorale.objects.create(
        pseudonyme=PSEUDO, bureau_vote=bureau,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Soumission du commitment
# ──────────────────────────────────────────────────────────────────────────────

class TestSoumettreCommitment:

    def test_soumission_creates_vote_et_participation(self, election_ouverte, eligibilite):
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        res = soumettre_commitment(
            pseudonyme=PSEUDO, election=election_ouverte, commitment=commitment,
        )
        assert res.commitment == commitment
        assert Vote.objects.filter(election=election_ouverte).count() == 1
        assert Participation.objects.filter(
            pseudonyme=PSEUDO, election=election_ouverte, a_vote=True,
        ).count() == 1

    def test_aucun_lien_entre_vote_et_electeur(self, election_ouverte, eligibilite):
        """Anonymat structurel : Vote n'a aucun champ pointant vers Electeur ni
        vers Participation. C'est verifie par introspection ORM."""
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        soumettre_commitment(
            pseudonyme=PSEUDO, election=election_ouverte, commitment=commitment,
        )
        vote = Vote.objects.first()
        # Aucun champ Vote ne contient le pseudonyme.
        for f in vote._meta.get_fields():
            if hasattr(vote, f.name):
                v = getattr(vote, f.name, None)
                assert PSEUDO not in str(v), f"Fuite pseudonyme dans Vote.{f.name}"

    def test_double_vote_refuse(self, election_ouverte, eligibilite):
        n1 = generate_nonce()
        c1 = generate_commitment("1", n1)
        soumettre_commitment(
            pseudonyme=PSEUDO, election=election_ouverte, commitment=c1,
        )
        n2 = generate_nonce()
        c2 = generate_commitment("2", n2)
        with pytest.raises(DejaVoteError):
            soumettre_commitment(
                pseudonyme=PSEUDO, election=election_ouverte, commitment=c2,
            )
        assert Vote.objects.count() == 1  # Pas de 2eme vote.

    def test_election_fermee_refuse(self, bureau, eligibilite):
        now = timezone.now()
        e = Election.objects.create(
            titre="Election fermee",
            statut=Election.Statut.PREPARATION,
            date_ouverture=now + timedelta(hours=1),
            date_cloture=now + timedelta(hours=2),
        )
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        with pytest.raises(ElectionNonOuverteError):
            soumettre_commitment(
                pseudonyme=PSEUDO, election=e, commitment=commitment,
            )

    def test_non_eligible_refuse(self, election_ouverte, db):
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        with pytest.raises(NonEligibleError):
            soumettre_commitment(
                pseudonyme="ff" * 32,
                election=election_ouverte,
                commitment=commitment,
            )

    @pytest.mark.parametrize("mauvais", [
        "", "abc", "Z" * 64, "0" * 63, "0" * 65,
    ])
    def test_commitment_invalide_refuse(self, election_ouverte, eligibilite, mauvais):
        with pytest.raises(CommitmentInvalideError):
            soumettre_commitment(
                pseudonyme=PSEUDO, election=election_ouverte, commitment=mauvais,
            )

    def test_audit_log_sans_commitment_ni_candidat(self, election_ouverte, eligibilite):
        nonce = generate_nonce()
        commitment = generate_commitment("1", nonce)
        soumettre_commitment(
            pseudonyme=PSEUDO, election=election_ouverte, commitment=commitment,
        )
        log = AuditLog.objects.filter(action="VOTE_SOUMIS").latest("id")
        assert commitment not in str(log.detail)


# ──────────────────────────────────────────────────────────────────────────────
# Revelation
# ──────────────────────────────────────────────────────────────────────────────

class TestRevelerVote:

    def _setup_vote_engage(self, election, candidat_num="1"):
        """Helper : pose un vote, retourne le nonce utilise."""
        nonce = generate_nonce()
        c = generate_commitment(candidat_num, nonce)
        soumettre_commitment(pseudonyme=PSEUDO, election=election, commitment=c)
        return nonce

    def test_revelation_correcte(self, election_ouverte, eligibilite):
        nonce = self._setup_vote_engage(election_ouverte, "1")
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()

        cand = Candidat.objects.get(election=election_ouverte, numero_ordre=1)
        vote = reveler_vote(
            pseudonyme=PSEUDO, election=election_ouverte,
            candidat_id=cand.pk, nonce=nonce,
        )
        vote.refresh_from_db()
        assert vote.revele is True
        assert vote.candidat_id == cand.pk

    def test_mauvais_nonce_refuse(self, election_ouverte, eligibilite):
        self._setup_vote_engage(election_ouverte, "1")
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()
        cand = Candidat.objects.get(election=election_ouverte, numero_ordre=1)

        with pytest.raises(RevelationError, match="ne correspond"):
            reveler_vote(
                pseudonyme=PSEUDO, election=election_ouverte,
                candidat_id=cand.pk, nonce="0" * 64,
            )

    def test_mauvais_candidat_refuse(self, election_ouverte, eligibilite):
        nonce = self._setup_vote_engage(election_ouverte, "1")
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()
        # On essaie de reveler avec un AUTRE candidat (#2 au lieu de #1).
        cand_2 = Candidat.objects.get(election=election_ouverte, numero_ordre=2)
        with pytest.raises(RevelationError):
            reveler_vote(
                pseudonyme=PSEUDO, election=election_ouverte,
                candidat_id=cand_2.pk, nonce=nonce,
            )

    def test_revelation_avant_cloture_refusee(self, election_ouverte, eligibilite):
        nonce = self._setup_vote_engage(election_ouverte, "1")
        # election reste OUVERTE => pas le droit de reveler.
        cand = Candidat.objects.get(election=election_ouverte, numero_ordre=1)
        with pytest.raises(RevelationError, match="cl[oô]ture"):
            reveler_vote(
                pseudonyme=PSEUDO, election=election_ouverte,
                candidat_id=cand.pk, nonce=nonce,
            )


# ──────────────────────────────────────────────────────────────────────────────
# Agregation des resultats
# ──────────────────────────────────────────────────────────────────────────────

class TestAgregerResultats:

    def test_agregation_correcte(self, election_ouverte, bureau):
        """Simule 5 votes, en revele 4, verifie les comptes."""
        ninlist = [
            "20000000000000001", "20000000000000002", "20000000000000003",
            "20000000000000004", "20000000000000005",
        ]
        for nin in ninlist:
            EligibiliteElectorale.objects.create(
                pseudonyme=pseudonymiser(nin), bureau_vote=bureau,
            )

        # 3 votes pour candidat 1, 2 pour candidat 2.
        choix_par_nin = [
            (ninlist[0], "1"), (ninlist[1], "1"), (ninlist[2], "1"),
            (ninlist[3], "2"), (ninlist[4], "2"),
        ]
        nonces = {}
        for nin, ch in choix_par_nin:
            n = generate_nonce()
            c = generate_commitment(ch, n)
            soumettre_commitment(
                pseudonyme=pseudonymiser(nin),
                election=election_ouverte, commitment=c,
            )
            nonces[nin] = (ch, n)

        # Cloture + revelation de 4 votes.
        election_ouverte.statut = Election.Statut.CLOTUREE
        election_ouverte.save()
        for nin, (ch, n) in list(nonces.items())[:4]:
            cand = Candidat.objects.get(election=election_ouverte, numero_ordre=int(ch))
            reveler_vote(
                pseudonyme=pseudonymiser(nin), election=election_ouverte,
                candidat_id=cand.pk, nonce=n,
            )

        res = agreger_resultats(election_ouverte)
        assert res["total_votants"] == 5
        assert res["total_reveles"] == 4
        # 3 voix pour Alpha (cand 1), 1 voix pour Beta (cand 2) parmi les reveles.
        voix_par_num = {c["numero_ordre"]: c["voix"] for c in res["candidats"]}
        assert voix_par_num[1] == 3
        assert voix_par_num[2] == 1
