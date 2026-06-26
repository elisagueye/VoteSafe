"""
apps/identity/models.py — Modèle Electeur (données personnelles chiffrées).

================================================================================
Règles d'or appliquées par ce modèle :

  1. **NIN jamais en clair** : on stocke uniquement le ``pseudonyme`` (HMAC-
     SHA256) et le NIN chiffré Fernet. Le pseudonyme sert d'identifiant interne.

  2. **Tous les champs personnels chiffrés** : nom, prénom, CIN, numéro
     d'électeur, téléphone, email, date de naissance, sexe — tous via Fernet
     (AES-128-CBC + HMAC-SHA256, intégrité authentifiée).

  3. **Mot de passe en bcrypt** : 60 chars, rounds=12 minimum (voir
     ``core.crypto.hash_password``).

  4. **AUCUN champ recherchable en clair** sauf le pseudonyme. Impossible
     de chercher « Marie Diop » dans la base ; il faut le pseudonyme
     calculé depuis le NIN.

  5. **Pas de ForeignKey vers Electeur** dans Vote/Participation — leur lien
     se fait UNIQUEMENT via le pseudonyme partagé. C'est l'anonymat
     structurel garanti par la non-jointure SQL.
================================================================================
"""
from __future__ import annotations

from django.db import models


class Electeur(models.Model):
    """Un électeur inscrit sur la plateforme VoteSafe.

    Les champs ``*_chiffre`` sont des tokens Fernet base64url stockables tels
    quels en TextField. Pour les lire en mémoire, passer par
    ``core.crypto.dechiffrer`` (et supprimer la variable rapidement après usage).
    """

    # ─── Identité (chiffrée) ─────────────────────────────────────────────────
    # Seul identifiant non chiffré : le pseudonyme HMAC du numéro CNI.
    pseudonyme = models.CharField(
        max_length=64, unique=True, db_index=True,
        verbose_name="Pseudonyme HMAC du numéro CNI",
    )

    # N° CNI chiffré (gardé pour la restauration d'identité par un officier
    # CENA avec accès à VOTESAFE_FIELD_KEY — jamais lu en routine).
    # default="" : toujours renseigné par inscrire_electeur ; évite un prompt
    # de migration. Ne jamais s'appuyer sur cette valeur par défaut métier.
    num_cni_chiffre = models.TextField(default="", verbose_name="N° CNI chiffré (AES)")
    num_carte_electeur_chiffre = models.TextField(
        default="", verbose_name="N° carte d'électeur chiffré (AES)",
    )

    # Identité civile.
    nom_chiffre = models.TextField(default="", verbose_name="Nom chiffré (AES)")
    prenom_chiffre = models.TextField(default="", verbose_name="Prénom(s) chiffré(s) (AES)")
    date_naissance_chiffree = models.TextField(
        default="", verbose_name="Date de naissance chiffrée (AES)",
    )
    lieu_naissance_chiffre = models.TextField(
        default="", blank=True, verbose_name="Lieu de naissance chiffré (AES)",
    )
    sexe_chiffre = models.TextField(default="", verbose_name="Sexe chiffré (AES)")
    adresse_chiffre = models.TextField(
        default="", blank=True, verbose_name="Adresse chiffrée (AES)",
    )

    # Coordonnées de contact (déchiffrées brièvement lors des notifications).
    telephone_chiffre = models.TextField(default="", verbose_name="Téléphone chiffré (AES)")
    email_chiffre = models.TextField(default="", verbose_name="Email chiffré (AES)")

    # ─── Authentification ────────────────────────────────────────────────────
    # bcrypt complet (60 chars). Vérifié par core.crypto.verify_password.
    password_hash = models.CharField(
        max_length=60, verbose_name="Hash bcrypt du mot de passe",
    )

    # ─── Rattachement géographique ───────────────────────────────────────────
    # Le bureau de vote n'est PAS une donnée personnelle (info publique d'où
    # voter) — pas chiffré, mais on évite de l'afficher publiquement avec le
    # pseudonyme dans les vues, pour limiter la corrélation.
    bureau_vote = models.ForeignKey(
        "electoral_roll.BureauVote",
        on_delete=models.PROTECT,
        related_name="electeurs",
        verbose_name="Bureau de vote",
    )

    # ─── Cycle de vie ────────────────────────────────────────────────────────
    actif = models.BooleanField(
        default=True,  # à False ⇒ compte créé mais en attente confirmation 2FA (Sprint 3)
        verbose_name="Compte actif",
    )
    date_inscription = models.DateTimeField(
        auto_now_add=True, verbose_name="Date d'inscription",
    )

    class Meta:
        verbose_name = "Électeur"
        verbose_name_plural = "Électeurs"
        ordering = ["-date_inscription"]
        # On indexe le bureau de vote pour les statistiques d'agrégation
        # (combien d'inscrits par bureau), mais PAS sur les champs chiffrés
        # (recherche serait inutile vu l'IV aléatoire Fernet).
        indexes = [
            models.Index(fields=["bureau_vote"], name="electeur_bureau_idx"),
            models.Index(fields=["actif"], name="electeur_actif_idx"),
        ]

    def __str__(self) -> str:
        # On expose UNIQUEMENT les 8 premiers chars du pseudo dans les
        # représentations textuelles — pas de fuite d'identifiant complet.
        return f"Électeur {self.pseudonyme[:8]}…"
