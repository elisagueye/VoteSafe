"""
apps/electoral_roll/models.py — Hiérarchie géographique du fichier électoral.

Modélise la cartographie administrative sénégalaise :

    Region → Departement → Commune → LieuVote → BureauVote

Aucune de ces tables ne contient de donnée personnelle. Elles sont utilisées
publiquement (affichage, statistiques) — pas de chiffrement nécessaire.

``EligibiliteElectorale`` est la table cruciale : elle liste les pseudonymes
des électeurs autorisés à voter dans tel bureau, alimentée par l'import du
fichier électoral officiel (commande ``import_fichier``). Cette table ne
contient AUCUNE donnée d'identité — uniquement le pseudonyme HMAC du NIN.
"""
from __future__ import annotations

from django.db import models


class Region(models.Model):
    """Région administrative (ex. Dakar, Thiès, Saint-Louis).

    Clé naturelle = ``nom`` (les 14 régions sénégalaises ont des noms uniques).
    ``code`` est optionnel (rempli automatiquement à l'import par un slug du nom)
    et ne sert qu'à l'affichage.
    """

    nom = models.CharField(max_length=100, unique=True, verbose_name="Nom")
    code = models.CharField(max_length=100, blank=True, default="", verbose_name="Code")

    class Meta:
        ordering = ["nom"]
        verbose_name = "Région"
        verbose_name_plural = "Régions"

    def __str__(self) -> str:
        return self.nom


class Departement(models.Model):
    """Département (subdivision d'une région).

    Clé naturelle = ``(nom, region)``.
    """

    nom = models.CharField(max_length=100, verbose_name="Nom")
    code = models.CharField(max_length=100, blank=True, default="", verbose_name="Code")
    region = models.ForeignKey(
        Region, on_delete=models.PROTECT, related_name="departements",
        verbose_name="Région",
    )

    class Meta:
        ordering = ["region__nom", "nom"]
        unique_together = [("nom", "region")]
        verbose_name = "Département"
        verbose_name_plural = "Départements"

    def __str__(self) -> str:
        return self.nom


class Commune(models.Model):
    """Commune (subdivision d'un département).

    Clé naturelle = ``(nom, departement)`` — deux communes homonymes dans des
    départements différents sont distinctes.
    """

    nom = models.CharField(max_length=100, verbose_name="Nom")
    code = models.CharField(max_length=100, blank=True, default="", verbose_name="Code")
    departement = models.ForeignKey(
        Departement, on_delete=models.PROTECT, related_name="communes",
        verbose_name="Département",
    )

    class Meta:
        ordering = ["departement__nom", "nom"]
        unique_together = [("nom", "departement")]
        verbose_name = "Commune"
        verbose_name_plural = "Communes"

    def __str__(self) -> str:
        return self.nom


class LieuVote(models.Model):
    """Centre de vote (école, mairie, ...) abritant un ou plusieurs bureaux.

    Correspond au champ ``centre_vote`` du fichier électoral.
    Clé naturelle = ``(nom, commune)``.
    """

    nom = models.CharField(max_length=200, verbose_name="Nom du centre")
    adresse = models.TextField(blank=True, verbose_name="Adresse")
    commune = models.ForeignKey(
        Commune, on_delete=models.PROTECT, related_name="lieux_vote",
        verbose_name="Commune",
    )
    latitude = models.DecimalField(
        max_digits=9, decimal_places=6, null=True, blank=True,
    )
    longitude = models.DecimalField(
        max_digits=9, decimal_places=6, null=True, blank=True,
    )

    class Meta:
        ordering = ["commune__nom", "nom"]
        unique_together = [("nom", "commune")]
        verbose_name = "Centre de vote"
        verbose_name_plural = "Centres de vote"

    def __str__(self) -> str:
        return f"{self.nom} ({self.commune.nom})"


class BureauVote(models.Model):
    """Bureau de vote (subdivision d'un lieu de vote, en général ~500 inscrits)."""

    numero = models.IntegerField(verbose_name="Numéro")
    lieu_vote = models.ForeignKey(
        LieuVote, on_delete=models.PROTECT, related_name="bureaux",
        verbose_name="Lieu de vote",
    )
    nb_inscrits = models.IntegerField(default=0, verbose_name="Nombre d'inscrits")

    class Meta:
        ordering = ["lieu_vote__nom", "numero"]
        unique_together = [("numero", "lieu_vote")]
        verbose_name = "Bureau de vote"
        verbose_name_plural = "Bureaux de vote"

    def __str__(self) -> str:
        return f"Bureau {self.numero} — {self.lieu_vote.nom}"


class EligibiliteElectorale(models.Model):
    """Pseudonyme d'un électeur éligible, affecté à un bureau de vote.

    Table alimentée UNIQUEMENT par la commande ``import_fichier`` à partir
    du fichier électoral officiel chiffré (CSV CENA).

    Les champs ``*_chiffre`` permettent de **vérifier la cohérence** entre
    les informations saisies lors de l'inscription et celles présentes dans
    le fichier électoral. Au moment de l'inscription, on :
      1. Pseudonymise le NIN saisi → cherche l'éligibilité.
      2. Déchiffre les ``*_chiffre`` de cette éligibilité.
      3. Compare avec les champs du formulaire (normalisation case-insensitive
         + accents pour les prénoms/noms).
      4. Si tout correspond, on autorise l'inscription.

    Les champs sont chiffrés Fernet pour qu'un dump SQL de cette table ne
    révèle pas l'identité civile complète (seul le pseudonyme est en clair,
    ce qui est OK car irréversible sans la clé).
    """

    pseudonyme = models.CharField(
        max_length=64, unique=True, db_index=True,
        verbose_name="Pseudonyme HMAC du numéro CNI",
    )
    bureau_vote = models.ForeignKey(
        BureauVote, on_delete=models.PROTECT, related_name="eligibles",
        verbose_name="Bureau de vote",
    )

    # ─── Champs CHIFFRES pour la verification de coherence a l'inscription ──
    num_carte_electeur_chiffre = models.TextField(
        default="", blank=True, verbose_name="N° carte d'électeur chiffré",
    )
    nom_chiffre = models.TextField(default="", blank=True, verbose_name="Nom chiffré")
    prenom_chiffre = models.TextField(
        default="", blank=True, verbose_name="Prénom(s) chiffré(s)",
    )
    date_naissance_chiffree = models.TextField(
        default="", blank=True, verbose_name="Date de naissance chiffrée",
    )
    lieu_naissance_chiffre = models.TextField(
        default="", blank=True, verbose_name="Lieu de naissance chiffré",
    )
    sexe_chiffre = models.TextField(default="", blank=True, verbose_name="Sexe chiffré")
    adresse_chiffre = models.TextField(
        default="", blank=True, verbose_name="Adresse chiffrée",
    )

    date_import = models.DateTimeField(
        auto_now_add=True, verbose_name="Date d'import",
    )

    class Meta:
        verbose_name = "Éligibilité électorale"
        verbose_name_plural = "Éligibilités électorales"
        ordering = ["bureau_vote", "pseudonyme"]

    def __str__(self) -> str:
        # ⚠️  On expose seulement les 8 premiers chars du pseudonyme pour
        # éviter d'afficher l'identifiant complet dans les logs admin.
        return f"{self.pseudonyme[:8]}… → {self.bureau_vote}"


class ImportManifest(models.Model):
    """Manifeste d'un import de fichier électoral — preuve d'intégrité.

    Pour chaque import réussi, on enregistre :
      - ``hash_fichier`` : SHA-256 des octets du fichier importé (= hash vérifié) ;
      - ``merkle_root`` : racine de Merkle des pseudonymes importés ;
      - ``nb_eligibilites`` : nombre d'éligibilités insérées.

    Ce manifeste permet de **revérifier l'intégrité du rôle électoral** a
    posteriori : on recalcule la racine de Merkle sur les éligibilités
    actuellement en base et on la compare à ``merkle_root``. Toute divergence
    révèle une altération de la table après l'import (objectif *Intégrité*).
    """

    hash_fichier = models.CharField(max_length=64, verbose_name="SHA-256 du fichier")
    merkle_root = models.CharField(max_length=64, verbose_name="Racine de Merkle")
    nb_eligibilites = models.IntegerField(verbose_name="Éligibilités importées")
    importe_le = models.DateTimeField(auto_now_add=True, verbose_name="Importé le")
    importe_par = models.CharField(
        max_length=64, default="admin", verbose_name="Importé par",
    )

    class Meta:
        verbose_name = "Manifeste d'import"
        verbose_name_plural = "Manifestes d'import"
        ordering = ["-importe_le"]

    def __str__(self) -> str:
        return f"Import {self.importe_le:%Y-%m-%d %H:%M} — {self.nb_eligibilites} éligibilités"
