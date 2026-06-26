"""
apps/voting/models.py — Modèles du vote anonyme (commitment scheme).

================================================================================
**ANONYMAT STRUCTUREL** — Règle non-négociable n°5 :

  La table ``Vote`` ne contient AUCUNE référence vers ``Electeur`` ou
  ``Participation``. Il est ARCHITECTURALEMENT IMPOSSIBLE de retrouver
  l'identité d'un votant en faisant une jointure SQL.

  Le lien identité ↔ "a voté ou pas" est dans ``Participation`` (via
  ``pseudonyme``). Le lien "vote ↔ candidat" est dans ``Vote`` (sans
  référence à qui que ce soit). Ces deux tables ne se rejoignent jamais.

  L'horodatage des votes est arrondi à l'heure pleine pour éviter qu'un
  observateur ne corrèle "Marie a soumis sa participation à 14:32:17"
  avec "un vote a été enregistré à 14:32:17".

================================================================================
"""
from __future__ import annotations

from django.db import models
from django.utils import timezone


class Participation(models.Model):
    """Marque qu'un pseudonyme a (ou n'a pas) voté pour une élection.

    Cette table contient le pseudonyme mais PAS le contenu du vote. Elle
    sert à empêcher le double vote (``unique_together pseudo+election``).
    """

    # Pseudonyme HMAC-SHA256 de l'électeur — pas une ForeignKey vers Electeur,
    # uniquement la chaîne hex (l'anonymat structurel exige ce découplage).
    pseudonyme = models.CharField(
        max_length=64, db_index=True,
        verbose_name="Pseudonyme HMAC de l'électeur",
    )
    election = models.ForeignKey(
        "elections.Election", on_delete=models.PROTECT,
        related_name="participations",
        verbose_name="Élection",
    )
    a_vote = models.BooleanField(
        default=False, verbose_name="A déjà voté",
    )
    # Horodatage du vote. ⚠️  Arrondi à l'heure pleine au moment de l'insertion
    # via ``services.soumettre_commitment`` pour limiter la corrélation
    # temporelle avec les Vote.horodatage.
    horodatage = models.DateTimeField(
        null=True, blank=True, verbose_name="Horodatage du vote (heure pleine)",
    )

    class Meta:
        verbose_name = "Participation"
        verbose_name_plural = "Participations"
        unique_together = [("pseudonyme", "election")]
        indexes = [
            models.Index(fields=["pseudonyme", "election"], name="part_pseudo_elec_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.pseudonyme[:8]}… → {self.election.titre} (vote={self.a_vote})"


class Vote(models.Model):
    """Un vote anonyme — AUCUN lien vers l'électeur qui l'a soumis.

    Le vote est représenté par son ``commitment`` (SHA-256(candidat ∥ nonce))
    pendant la phase ouverte ; le ``candidat`` reste NULL jusqu'à ce que
    l'électeur révèle son nonce après clôture.

    Aucune colonne ne permet de jointure avec ``Electeur`` ou ``Participation``
    — c'est le pilier de l'anonymat structurel (règle n°5).
    """

    # ⚠️  PAS de ForeignKey vers Electeur ni Participation — c'est volontaire.
    # La table Vote n'a aucun moyen technique de remonter à un votant.

    election = models.ForeignKey(
        "elections.Election", on_delete=models.PROTECT,
        related_name="votes", verbose_name="Élection",
    )
    commitment = models.CharField(
        max_length=64, unique=True,
        verbose_name="Commitment SHA-256(candidat ∥ nonce)",
    )

    # NULL tant que l'électeur n'a pas révélé. Rempli lors de la phase
    # révélation. La distribution de candidat n'est PAS uniforme dans le
    # temps après clôture — on agrège seulement quand tout est révélé.
    candidat = models.ForeignKey(
        "elections.Candidat", null=True, blank=True,
        on_delete=models.PROTECT, related_name="votes_recus",
        verbose_name="Candidat (NULL avant révélation)",
    )
    revele = models.BooleanField(default=False, verbose_name="Vote révélé")
    horodatage_revelation = models.DateTimeField(
        null=True, blank=True, verbose_name="Horodatage de révélation",
    )

    # Horodatage de soumission — arrondi à l'heure pleine pour éviter la
    # corrélation avec Participation.horodatage. C'est une mesure best-effort
    # contre l'analyse temporelle, l'anonymat principal venant de l'absence
    # de FK identité.
    horodatage = models.DateTimeField(
        default=timezone.now, verbose_name="Horodatage de soumission",
    )

    class Meta:
        verbose_name = "Vote"
        verbose_name_plural = "Votes"
        indexes = [
            models.Index(fields=["election", "revele"], name="vote_election_revele_idx"),
        ]
        # On ordonne par commitment (et non par id ni horodatage) pour casser
        # tout ordre informatif éventuel quand on parcourt la table.
        ordering = ["commitment"]

    def __str__(self) -> str:
        etat = "révélé" if self.revele else "engagé"
        return f"Vote #{self.pk} ({etat}, commit={self.commitment[:8]}…)"
