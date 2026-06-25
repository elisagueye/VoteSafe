"""
apps/audit/models.py — Modèle du journal d'audit immuable.

================================================================================
Propriétés cryptographiques et structurelles garanties par ce module :

  1. **Chaînage SHA-256** : chaque entrée stocke le hash de la précédente.
     Une modification rétroactive d'un log antérieur change son hash, ce qui
     invalide tous les hashes des entrées suivantes. Détectable en O(N).

  2. **INSERT-only** : la migration 0002 installe des triggers PostgreSQL +
     des politiques RLS qui rejettent toute opération UPDATE / DELETE / TRUNCATE
     sur cette table, même par le rôle propriétaire. Défense en profondeur :
     trigger (niveau moteur) + RLS (niveau permissions).

  3. **Aucune donnée personnelle** : le champ ``detail`` est validé par
     ``apps.audit.services.consigner()`` qui rejette les clés sensibles
     (NIN, nom, téléphone, ...). Seul le pseudonyme HMAC est autorisé
     comme identifiant d'acteur.
================================================================================
"""
from __future__ import annotations

import re

from django.db import models
from django.utils import timezone

#: Pseudonyme HMAC = 64 caractères hexadécimaux (cf. core.crypto.pseudonymiser).
_RE_PSEUDONYME = re.compile(r"^[0-9a-f]{64}$")


class Action(models.TextChoices):
    """Énumération des actions auditables.

    Chaque ligne du journal référence un code de cette liste — cela évite les
    fautes de frappe (``"VOTE"`` vs ``"vote_soumis"``) et facilite l'analyse
    statistique des logs (filtrage par catégorie).
    """

    # ─── Système ─────────────────────────────────────────────────────────────
    SYSTEM_INIT = "SYSTEM_INIT", "Initialisation système"
    SYSTEM_CONFIG = "SYSTEM_CONFIG", "Modification de configuration"

    # ─── Identity (Sprint 2) ────────────────────────────────────────────────
    INSCRIPTION = "INSCRIPTION", "Inscription d'un électeur"
    INSCRIPTION_ECHEC = "INSCRIPTION_ECHEC", "Tentative d'inscription échouée"
    IMPORT_FICHIER_ELECTORAL = "IMPORT_FICHIER_ELECTORAL", "Import du fichier électoral"

    # ─── Authentification (Sprint 3) ────────────────────────────────────────
    LOGIN_OK = "LOGIN_OK", "Connexion réussie"
    LOGIN_ECHEC = "LOGIN_ECHEC", "Tentative de connexion échouée"
    LOGOUT = "LOGOUT", "Déconnexion"
    TOTP_ACTIVATION = "TOTP_ACTIVATION", "Activation 2FA TOTP"

    # ─── Élections (Sprint 3) ───────────────────────────────────────────────
    ELECTION_CREEE = "ELECTION_CREEE", "Création d'élection"
    ELECTION_OUVERTE = "ELECTION_OUVERTE", "Ouverture du scrutin"
    ELECTION_CLOTUREE = "ELECTION_CLOTUREE", "Clôture du scrutin"
    RESULTATS_PUBLIES = "RESULTATS_PUBLIES", "Publication des résultats"

    # ─── Vote (Sprint 3) ────────────────────────────────────────────────────
    VOTE_SOUMIS = "VOTE_SOUMIS", "Vote soumis (commitment)"
    VOTE_DOUBLE_TENTATIVE = "VOTE_DOUBLE_TENTATIVE", "Tentative de double vote"
    REVELATION_OK = "REVELATION_OK", "Révélation de vote réussie"
    REVELATION_ECHEC = "REVELATION_ECHEC", "Révélation de vote échouée"

    # ─── Audit ──────────────────────────────────────────────────────────────
    AUDIT_VERIFICATION = "AUDIT_VERIFICATION", "Vérification de chaîne d'audit"
    AUDIT_RUPTURE = "AUDIT_RUPTURE", "Rupture de chaîne détectée"

    # ─── Administration ─────────────────────────────────────────────────────
    ADMIN_ACTION = "ADMIN_ACTION", "Action administrative"
    PERMISSION_REFUSEE = "PERMISSION_REFUSEE", "Accès refusé (DAC)"


class AuditLog(models.Model):
    """Une entrée immuable du journal d'audit.

    Chaque entrée est chaînée à la précédente via ``hash_precedent`` (le
    ``hash_entree`` du log précédent). Le ``hash_entree`` est calculé par
    ``apps.audit.hash_chain.calculer_hash_entree`` à partir du payload
    canonique (action, acteur, detail, horodatage) + hash précédent.

    L'ordre canonique de la chaîne est l'ordre d'``id`` croissant (clé
    primaire auto-incrémentée, sérialisée par le verrou ``SELECT FOR UPDATE``
    pris dans ``consigner()``).
    """

    # ─── Horodatage ──────────────────────────────────────────────────────────
    # On utilise ``default=timezone.now`` plutôt que ``auto_now_add=True`` parce
    # que le service ``consigner()`` doit fixer le timestamp AVANT de calculer
    # le hash (sinon le hash et la valeur stockée diffèreraient et la chaîne
    # serait cassée dès la première écriture).
    horodatage = models.DateTimeField(
        default=timezone.now,
        db_index=True,
        editable=False,
        verbose_name="Horodatage",
    )

    # ─── Quoi / Qui ──────────────────────────────────────────────────────────
    action = models.CharField(
        max_length=100,
        choices=Action.choices,
        editable=False,
        verbose_name="Action",
    )

    # Pseudonyme HMAC-SHA256 (64 hex) ou identifiant système (« system »,
    # « admin:<pseudo> »). JAMAIS de NIN ni de nom en clair.
    acteur = models.CharField(
        max_length=128,
        default="system",
        editable=False,
        verbose_name="Acteur",
    )

    # Contexte structuré (toujours validé contre la liste noire PII par
    # ``services.consigner``). Exemples valides :
    #   {"bureau_id": 42}
    #   {"election_id": 1, "result": "ok"}
    # Exemple REJETÉ :
    #   {"nin": "12345678901234567"}  → ValueError
    detail = models.JSONField(
        default=dict,
        blank=True,
        editable=False,
        verbose_name="Détail",
    )

    # ─── Chaînage cryptographique ────────────────────────────────────────────
    # Chaîne hex de 64 caractères. Pour la première entrée : chaîne vide.
    hash_precedent = models.CharField(
        max_length=64,
        blank=True,
        default="",
        editable=False,
        verbose_name="Hash précédent",
    )

    # Empreinte SHA-256 de cette entrée. ``unique=True`` ajoute un garde-fou
    # côté DB contre la duplication accidentelle (collisions astronomiquement
    # improbables sur SHA-256 mais le contrôle d'unicité protège contre le
    # bug logiciel).
    hash_entree = models.CharField(
        max_length=64,
        unique=True,
        editable=False,
        verbose_name="Hash de l'entrée",
    )

    class Meta:
        verbose_name = "Entrée d'audit"
        verbose_name_plural = "Journal d'audit"
        # Ordre par défaut : plus récent en premier (pour les vues paginées).
        # L'ordre cryptographique (ASC par id) est imposé explicitement dans
        # ``verifier_chaine()``.
        ordering = ["-id"]
        indexes = [
            models.Index(fields=["action"], name="audit_action_idx"),
            models.Index(fields=["acteur"], name="audit_acteur_idx"),
        ]

    # ─── Désactivation des modifications côté Python ─────────────────────────
    # Le moteur PostgreSQL rejette déjà UPDATE/DELETE via triggers + RLS
    # (migration 0002). Cette surcouche Python intercepte la tentative AU
    # PLUS TÔT — pratique pour le debug en dev, défense en profondeur.

    def save(self, *args, **kwargs):
        """Empêche tout ``save()`` ultérieur sur une instance existante."""
        if self.pk is not None:
            raise PermissionError(
                "AuditLog est INSERT-only : modification d'une entrée existante interdite."
            )
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        """Bloque la suppression côté ORM."""
        raise PermissionError(
            "AuditLog est INSERT-only : suppression interdite (RLS + trigger Postgres)."
        )

    def __str__(self) -> str:
        return f"#{self.pk} {self.action} @ {self.horodatage.isoformat(timespec='seconds')}"

    # ──────────────────────────────────────────────────────────────────────
    # Présentation pour l'auditeur (lecture seule — aucune incidence sur le
    # hash ni la chaîne). Objectif : qu'un auditeur métier comprenne « ce qui
    # s'est passé » sans lire de codes techniques ni de dict Python brut.
    # ──────────────────────────────────────────────────────────────────────

    def _est_pseudonyme(self, valeur: str | None = None) -> bool:
        """Vrai si ``valeur`` (ou l'acteur) est un pseudonyme HMAC 64-hex."""
        return bool(_RE_PSEUDONYME.fullmatch(valeur if valeur is not None else self.acteur))

    def _categorie_acteur(self) -> str | None:
        """Catégorie métier de l'acteur concerné, déduite de l'acteur + detail."""
        role = (self.detail or {}).get("role")
        if role == "admin" or self.acteur == "admin" or self.acteur.startswith("admin:"):
            return "administrateur"
        if role == "auditeur" or self.acteur == "auditeur":
            return "auditeur"
        if self._est_pseudonyme():
            return "électeur"
        return None

    def acteur_affichage(self) -> str:
        """Identité lisible de l'acteur (jamais de PII — pseudonyme tronqué).

        Subtilité : les actions des admins/auditeurs sont écrites par le serveur
        avec ``acteur="system"`` mais portent ``role``/``username`` dans
        ``detail``. On nomme alors la personne responsable (« Auditeur · jdupont »)
        plutôt que l'anonyme « Système ». « Système » ne reste que pour les
        évènements réellement automatiques (init, cron, vérifications sans
        opérateur identifié)."""
        a = self.acteur
        d = self.detail or {}
        roles_fr = {"admin": "Administrateur", "auditeur": "Auditeur"}

        def _avec_compte(libelle: str) -> str:
            username = d.get("username")
            return f"{libelle} · {username}" if username else libelle

        if a == "system":
            role = d.get("role")
            if role in roles_fr:
                return _avec_compte(roles_fr[role])
            return "Système"
        if a in roles_fr:
            return _avec_compte(roles_fr[a])
        if a == "anonyme":
            return "Anonyme"
        if a == "cron":
            return "Tâche planifiée"
        if a.startswith("admin:") and self._est_pseudonyme(a[6:]):
            return f"Admin · {a[6:14]}…"
        if self._est_pseudonyme():
            return f"Électeur · {a[:8]}…"
        return (a[:16] + "…") if len(a) > 16 else a

    def niveau(self) -> str:
        """Gravité Bootstrap (text-bg-*) pour colorer la ligne : success /
        warning / danger / secondary."""
        d = self.detail or {}
        if self.action == "IMPORT_FICHIER_ELECTORAL" and d.get("resultat") == "integrity_failure":
            return "danger"
        danger = {
            "AUDIT_RUPTURE", "LOGIN_ECHEC", "INSCRIPTION_ECHEC",
            "VOTE_DOUBLE_TENTATIVE", "REVELATION_ECHEC", "PERMISSION_REFUSEE",
        }
        succes = {
            "LOGIN_OK", "LOGOUT", "INSCRIPTION", "IMPORT_FICHIER_ELECTORAL",
            "VOTE_SOUMIS", "REVELATION_OK", "TOTP_ACTIVATION",
            "AUDIT_VERIFICATION", "ELECTION_OUVERTE", "RESULTATS_PUBLIES",
        }
        if self.action in danger:
            return "danger"
        if self.action in succes:
            return "success"
        return "secondary"

    def _raison_fr(self, raison: str | None) -> str:
        """Traduit un code ``raison`` en fragment lisible (entre parenthèses)."""
        if not raison:
            return ""
        table = {
            "compte_verrouille": "compte temporairement verrouillé",
            "verrouille": "compte temporairement verrouillé",
            "credentials_invalides": "identifiants invalides",
            "compte_inactif": "compte désactivé",
            "hors_groupe_auditeurs": "rôle « auditeur » manquant",
            "hors_groupe_super_admin": "rôle « super admin » manquant",
            "non_admin": "droits administrateur requis",
            "non_auditeur": "droits auditeur requis",
            "non_authentifie_electeur": "session électeur absente",
            "compte_electeur_inactif": "compte électeur désactivé",
            "2fa_non_verifie_super_admin": "2FA non validée",
        }
        return f" ({table.get(raison, raison)})"

    def _suffixe_acteur(self) -> str:
        cat = self._categorie_acteur()
        return f" d'un {cat}" if cat else ""

    def description_humaine(self) -> str:
        """Phrase en français décrivant l'évènement, à partir de ``detail``.

        C'est la colonne que lit l'auditeur : elle transforme
        ``AUDIT_VERIFICATION {'total': 91, 'resultat': 'ok'}`` en
        « Vérification du journal : 91 entrées contrôlées — chaîne intègre. »
        """
        a = self.action
        d = self.detail or {}
        label = self.get_action_display()

        if a == "AUDIT_VERIFICATION":
            total = d.get("total", "?")
            etat = "chaîne intègre" if d.get("resultat") == "ok" else "RUPTURE détectée"
            return f"Vérification du journal : {total} entrées contrôlées — {etat}."
        if a == "AUDIT_RUPTURE":
            idx = d.get("id_rupture", "?")
            return f"ALERTE : rupture de la chaîne d'audit détectée à l'entrée #{idx}."
        if a == "LOGIN_OK":
            return f"Connexion réussie{self._suffixe_acteur()}."
        if a == "LOGIN_ECHEC":
            return (f"Tentative de connexion échouée{self._suffixe_acteur()}"
                    f"{self._raison_fr(d.get('raison'))}.")
        if a == "LOGOUT":
            return f"Déconnexion{self._suffixe_acteur()}."
        if a == "TOTP_ACTIVATION":
            return f"Double authentification (2FA) validée{self._suffixe_acteur()}."
        if a == "INSCRIPTION":
            return "Inscription d'un nouvel électeur enregistrée."
        if a == "INSCRIPTION_ECHEC":
            return f"Tentative d'inscription refusée{self._raison_fr(d.get('raison'))}."
        if a == "IMPORT_FICHIER_ELECTORAL":
            if d.get("resultat") == "integrity_failure":
                return ("Import du fichier électoral REFUSÉ : intégrité compromise "
                        "(hash calculé ≠ hash officiel).")
            nb = d.get("nb_eligibilites") or d.get("total") or "?"
            return f"Fichier électoral importé : {nb} éligibilités enregistrées."
        if a == "VOTE_SOUMIS":
            return "Vote enregistré sous forme d'engagement cryptographique (anonyme)."
        if a == "VOTE_DOUBLE_TENTATIVE":
            return "Tentative de double vote bloquée."
        if a == "REVELATION_OK":
            return "Révélation d'un vote validée (engagement vérifié)."
        if a == "REVELATION_ECHEC":
            return "Révélation d'un vote refusée (engagement invalide)."
        if a in ("ELECTION_CREEE", "ELECTION_OUVERTE", "ELECTION_CLOTUREE", "RESULTATS_PUBLIES"):
            ref = f" (élection #{d['election_id']})" if d.get("election_id") else ""
            return f"{label}{ref}."
        if a == "PERMISSION_REFUSEE":
            chemin = f" sur {d['path']}" if d.get("path") else ""
            return (f"Accès refusé par le contrôle d'accès"
                    f"{self._raison_fr(d.get('raison'))}{chemin}.")
        if a == "ADMIN_ACTION":
            op = d.get("operation")
            op_fr = {
                "export_audit_csv": "export CSV du journal d'audit",
                "creation_auditeur": "création d'un compte auditeur",
                "electeur_actif": "réactivation d'un compte électeur",
                "electeur_inactif": "désactivation d'un compte électeur",
                "reset_demo": "réinitialisation des données de démonstration",
            }.get(op, op or "opération")
            if d.get("compte_cible"):
                suffixe = f" (« {d['compte_cible']} »)"
            elif d.get("pseudo_prefixe"):
                suffixe = f" (électeur {d['pseudo_prefixe']}…)"
            else:
                suffixe = ""
            return f"Action administrative : {op_fr}{suffixe}."
        if a == "SYSTEM_INIT":
            return "Initialisation du système."
        if a == "SYSTEM_CONFIG":
            return "Modification de la configuration système."
        return f"{label}."
