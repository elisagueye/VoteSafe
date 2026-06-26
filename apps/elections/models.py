"""
apps/elections/models.py — Cycle de vie d'une élection.

États possibles :
  PREPARATION → OUVERTE → CLOTUREE → PUBLIEE

Une seule élection peut être OUVERTE à un instant donné (contrainte
métier vérifiée par le service ``ouvrir_election``).
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Election(models.Model):
    """Une élection (présidentielle, législative, locale, ...)."""

    class Statut(models.TextChoices):
        PREPARATION = "PREPARATION", "Préparation"
        OUVERTE = "OUVERTE", "Ouverte au vote"
        CLOTUREE = "CLOTUREE", "Clôturée (révélation en cours)"
        PUBLIEE = "PUBLIEE", "Résultats publiés"

    class TypeElection(models.TextChoices):
        PRESIDENTIELLE = "PRESIDENTIELLE", "Présidentielle"
        LEGISLATIVES = "LEGISLATIVES", "Législatives"
        LOCALE = "LOCALE", "Locale"

    titre = models.CharField(max_length=200, verbose_name="Titre")
    type_election = models.CharField(
        max_length=50, choices=TypeElection.choices,
        default=TypeElection.PRESIDENTIELLE, verbose_name="Type",
    )
    statut = models.CharField(
        max_length=20, choices=Statut.choices,
        default=Statut.PREPARATION, db_index=True, verbose_name="Statut",
    )
    date_ouverture = models.DateTimeField(verbose_name="Date d'ouverture prévue")
    date_cloture = models.DateTimeField(verbose_name="Date de clôture prévue")
    tour = models.IntegerField(default=1, verbose_name="Tour")

    cree_le = models.DateTimeField(auto_now_add=True)
    cree_par = models.CharField(
        max_length=128, default="admin",
        verbose_name="Acteur (pseudonyme ou 'admin')",
    )

    class Meta:
        verbose_name = "Élection"
        verbose_name_plural = "Élections"
        ordering = ["-date_ouverture"]
        indexes = [
            models.Index(fields=["statut"], name="election_statut_idx"),
        ]

    @property
    def est_ouverte(self) -> bool:
        """L'élection accepte des votes ?"""
        if self.statut != self.Statut.OUVERTE:
            return False
        now = timezone.now()
        return self.date_ouverture <= now <= self.date_cloture

    @property
    def est_cloturee(self) -> bool:
        """La révélation des votes est possible ?"""
        return self.statut in (self.Statut.CLOTUREE, self.Statut.PUBLIEE)

    def __str__(self) -> str:
        return f"{self.titre} (tour {self.tour}, {self.statut})"


class Candidat(models.Model):
    """Un candidat à une élection."""

    election = models.ForeignKey(
        Election, on_delete=models.PROTECT, related_name="candidats",
        verbose_name="Élection",
    )
    nom_complet = models.CharField(max_length=200, verbose_name="Nom complet")
    parti = models.CharField(
        max_length=200, blank=True, verbose_name="Parti / coalition",
    )
    numero_ordre = models.IntegerField(verbose_name="Numéro d'ordre sur le bulletin")

    # ─── Identité visuelle (aide l'électeur à reconnaître son candidat) ──────
    # Données PUBLIQUES (le candidat consent à figurer sur le bulletin) — donc
    # stockées en clair sous MEDIA_ROOT, contrairement aux PII des électeurs.
    photo = models.ImageField(
        upload_to="candidats/photos/", blank=True, null=True,
        verbose_name="Photo du candidat",
    )
    logo_parti = models.ImageField(
        upload_to="candidats/logos/", blank=True, null=True,
        verbose_name="Logo du parti / coalition",
    )

    class Meta:
        verbose_name = "Candidat"
        verbose_name_plural = "Candidats"
        ordering = ["election", "numero_ordre"]
        unique_together = [("election", "numero_ordre")]

    def __str__(self) -> str:
        return f"{self.numero_ordre}. {self.nom_complet}"
