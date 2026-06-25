"""
Tests unitaires pour core/crypto.py.

Chaque primitive cryptographique a au moins :
  - 1 test du cas nominal (sanity check),
  - 1 test des cas limites,
  - 1 test de la propriété de sécurité critique (timing, hiding, binding…).
"""
from __future__ import annotations

import time

import pytest
from cryptography.fernet import InvalidToken

from core import crypto


# =============================================================================
# Pseudonymisation
# =============================================================================
class TestPseudonymiser:
    def test_format_hexadecimal_64_caracteres(self):
        pseudo = crypto.pseudonymiser("12345678901234567")
        assert len(pseudo) == 64
        assert all(c in "0123456789abcdef" for c in pseudo)

    def test_determinisme_meme_nin_meme_pseudo(self):
        """Propriété indispensable pour la jointure Electeur/Participation."""
        nin = "12345678901234567"
        assert crypto.pseudonymiser(nin) == crypto.pseudonymiser(nin)

    def test_nins_differents_pseudos_differents(self):
        """Pas de collision sur deux NIN proches."""
        p1 = crypto.pseudonymiser("12345678901234567")
        p2 = crypto.pseudonymiser("12345678901234568")
        assert p1 != p2

    def test_rejette_entree_vide(self):
        with pytest.raises(ValueError):
            crypto.pseudonymiser("")

    def test_rejette_entree_non_string(self):
        with pytest.raises(ValueError):
            crypto.pseudonymiser(None)  # type: ignore[arg-type]


# =============================================================================
# Chiffrement / déchiffrement de champs
# =============================================================================
class TestChiffrementChamp:
    def test_round_trip(self):
        """Le déchiffrement d'un chiffrement redonne la valeur initiale."""
        clair = "Cheikh Amadou Sow"
        chiffre = crypto.chiffrer(clair)
        assert crypto.dechiffrer(chiffre) == clair

    def test_iv_aleatoire_chiffrements_differents(self):
        """Deux chiffrements de la même valeur produisent deux tokens différents
        (semantic security — l'attaquant ne peut pas savoir si deux champs
        chiffrent la même valeur)."""
        a = crypto.chiffrer("770000000")
        b = crypto.chiffrer("770000000")
        assert a != b
        assert crypto.dechiffrer(a) == crypto.dechiffrer(b) == "770000000"

    def test_alteration_detectee(self):
        """Toute modification du ciphertext en base est détectée (MAC Fernet)."""
        chiffre = crypto.chiffrer("secret")
        # On flippe le dernier caractère.
        altere = chiffre[:-1] + ("A" if chiffre[-1] != "A" else "B")
        with pytest.raises(InvalidToken):
            crypto.dechiffrer(altere)

    def test_chiffrer_rejette_non_string(self):
        with pytest.raises(TypeError):
            crypto.chiffrer(12345)  # type: ignore[arg-type]


# =============================================================================
# Hash de mots de passe (bcrypt)
# =============================================================================
class TestPassword:
    def test_round_trip(self):
        h = crypto.hash_password("CorrectHorseBatteryStaple!")
        assert crypto.verify_password("CorrectHorseBatteryStaple!", h)

    def test_mauvais_mdp_refuse(self):
        h = crypto.hash_password("bonMotDePasse123!")
        assert not crypto.verify_password("mauvaisMotDePasse", h)

    def test_hash_utilise_au_moins_12_rounds(self):
        """Règle non-négociable n°7 : rounds=12 minimum."""
        h = crypto.hash_password("test")
        # Format bcrypt : $2b$<rounds>$<salt+hash>
        rounds_str = h.split("$")[2]
        assert int(rounds_str) >= 12

    def test_longueur_hash_60(self):
        """Conforme au CharField(max_length=60) du modèle Electeur."""
        assert len(crypto.hash_password("x")) == 60

    def test_hash_mal_forme_renvoie_false(self):
        """Un hash corrompu en base ne doit pas faire planter l'auth."""
        assert not crypto.verify_password("test", "pas-un-hash-bcrypt")


# =============================================================================
# Commitment scheme
# =============================================================================
class TestCommitment:
    def test_nonce_longueur_64_hex(self):
        n = crypto.generate_nonce()
        assert len(n) == 64
        assert all(c in "0123456789abcdef" for c in n)

    def test_nonces_uniques(self):
        """Sur 1000 tirages, aucune collision (CSPRNG)."""
        nonces = {crypto.generate_nonce() for _ in range(1000)}
        assert len(nonces) == 1000

    def test_verification_bon_nonce(self):
        nonce = crypto.generate_nonce()
        c = crypto.generate_commitment("candidat_3", nonce)
        assert crypto.verify_commitment("candidat_3", nonce, c)

    def test_verification_mauvais_nonce(self):
        """Propriété BINDING : on ne peut pas révéler un autre nonce."""
        nonce = crypto.generate_nonce()
        c = crypto.generate_commitment("candidat_3", nonce)
        autre_nonce = crypto.generate_nonce()
        assert not crypto.verify_commitment("candidat_3", autre_nonce, c)

    def test_verification_mauvais_candidat(self):
        """Propriété BINDING : on ne peut pas révéler un autre candidat."""
        nonce = crypto.generate_nonce()
        c = crypto.generate_commitment("candidat_3", nonce)
        assert not crypto.verify_commitment("candidat_5", nonce, c)

    def test_commitments_differents_pour_nonces_differents(self):
        """Propriété HIDING : deux votes pour le même candidat ne sont pas
        liables entre eux (les commitments diffèrent)."""
        c1 = crypto.generate_commitment("candidat_1", crypto.generate_nonce())
        c2 = crypto.generate_commitment("candidat_1", crypto.generate_nonce())
        assert c1 != c2


# =============================================================================
# Tokens de session
# =============================================================================
class TestSessionToken:
    def test_round_trip(self):
        token = crypto.sign_session_token("pseudo_abc", "2026-05-19T10:00:00Z")
        assert crypto.verify_session_token(
            "pseudo_abc", "2026-05-19T10:00:00Z", token
        )

    def test_token_rejete_si_pseudo_modifie(self):
        token = crypto.sign_session_token("pseudo_abc", "ts")
        assert not crypto.verify_session_token("pseudo_xyz", "ts", token)

    def test_token_rejete_si_timestamp_modifie(self):
        """Empêche un attaquant de réutiliser un vieux token."""
        token = crypto.sign_session_token("pseudo_abc", "ts1")
        assert not crypto.verify_session_token("pseudo_abc", "ts2", token)

    def test_comparaison_temps_constant(self):
        """Test heuristique : le temps de vérification ne doit pas dépendre
        de l'endroit où les tokens diffèrent (timing attack).

        On compare deux tokens qui diffèrent au premier vs au dernier
        caractère. La différence moyenne doit rester petite (les deux
        traversent le HMAC complet + hmac.compare_digest).
        """
        bon = crypto.sign_session_token("user", "ts")
        # Token altéré au début et à la fin.
        early = ("0" if bon[0] != "0" else "1") + bon[1:]
        late = bon[:-1] + ("0" if bon[-1] != "0" else "1")

        def measure(token_altere: str, iterations: int = 2000) -> float:
            start = time.perf_counter_ns()
            for _ in range(iterations):
                crypto.verify_session_token("user", "ts", token_altere)
            return (time.perf_counter_ns() - start) / iterations

        t_early = measure(early)
        t_late = measure(late)
        # Tolérance large car perf_counter sur Windows est bruité ; on
        # vérifie surtout qu'il n'y a pas d'ordre de grandeur d'écart.
        ratio = max(t_early, t_late) / min(t_early, t_late)
        assert ratio < 3.0, (
            f"Possible timing leak : t_early={t_early}ns t_late={t_late}ns"
        )


# =============================================================================
# Hash-chaining (audit)
# =============================================================================
class TestHashChain:
    def test_format_sortie(self):
        h = crypto.hash_chain_entry("data1", "")
        assert len(h) == 64

    def test_changement_data_change_hash(self):
        h1 = crypto.hash_chain_entry("data1", "prev")
        h2 = crypto.hash_chain_entry("data2", "prev")
        assert h1 != h2

    def test_changement_prev_change_hash(self):
        """Une modification rétroactive d'un log antérieur change le prev_hash
        et donc casse tous les hashes suivants."""
        h1 = crypto.hash_chain_entry("data", "prev1")
        h2 = crypto.hash_chain_entry("data", "prev2")
        assert h1 != h2

    def test_chaine_complete_de_3_entrees(self):
        """Simulation d'une chaîne d'audit minimale."""
        e1 = crypto.hash_chain_entry("inscription_user1", "")
        e2 = crypto.hash_chain_entry("vote_user1", e1)
        e3 = crypto.hash_chain_entry("revelation_user1", e2)
        # Vérification : recalculer la chaîne donne les mêmes hashes.
        assert crypto.hash_chain_entry("inscription_user1", "") == e1
        assert crypto.hash_chain_entry("vote_user1", e1) == e2
        assert crypto.hash_chain_entry("revelation_user1", e2) == e3


# =============================================================================
# Merkle root
# =============================================================================
class TestMerkleRoot:
    def test_liste_vide(self):
        assert crypto.merkle_root([]) == ""

    def test_un_element(self):
        """Un singleton est sa propre racine."""
        h = "a" * 64
        assert crypto.merkle_root([h]) == h

    def test_deux_elements(self):
        import hashlib
        a, b = "a" * 64, "b" * 64
        attendu = hashlib.sha256((a + b).encode()).hexdigest()
        assert crypto.merkle_root([a, b]) == attendu

    def test_trois_elements_duplique_dernier(self):
        """Convention : nombre impair → on duplique la dernière feuille."""
        import hashlib
        a, b, c = "a" * 64, "b" * 64, "c" * 64
        h_ab = hashlib.sha256((a + b).encode()).hexdigest()
        h_cc = hashlib.sha256((c + c).encode()).hexdigest()
        attendu = hashlib.sha256((h_ab + h_cc).encode()).hexdigest()
        assert crypto.merkle_root([a, b, c]) == attendu

    def test_ne_mute_pas_entree(self):
        """La fonction doit faire une copie défensive — l'appelant ne doit
        pas voir sa liste modifiée."""
        hashes = ["a" * 64, "b" * 64, "c" * 64]
        original = list(hashes)
        crypto.merkle_root(hashes)
        assert hashes == original

    def test_rejette_non_liste(self):
        with pytest.raises(TypeError):
            crypto.merkle_root("pas une liste")  # type: ignore[arg-type]


# =============================================================================
# Empreinte de fichier + comparaison à temps constant (vérif d'intégrité)
# =============================================================================
class TestHashFichier:
    def test_sha256_hex_64(self):
        h = crypto.hash_fichier(b"contenu")
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)

    def test_deterministe(self):
        assert crypto.hash_fichier(b"abc") == crypto.hash_fichier(b"abc")

    def test_sensible_a_un_octet(self):
        assert crypto.hash_fichier(b"abc") != crypto.hash_fichier(b"abd")

    def test_rejette_str(self):
        with pytest.raises(TypeError):
            crypto.hash_fichier("pas des octets")  # type: ignore[arg-type]


class TestComparerHash:
    def test_egaux(self):
        assert crypto.comparer_hash("a" * 64, "a" * 64) is True

    def test_differents(self):
        assert crypto.comparer_hash("a" * 64, "b" * 64) is False

    def test_non_string_renvoie_false(self):
        assert crypto.comparer_hash(None, "x") is False  # type: ignore[arg-type]
