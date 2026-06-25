"""
apps/administration/views.py — Console d'administration custom (hors Django admin).

Interface moderne à sidebar pour les superusers (groupe super_admin). Couvre :
  - Tableau de bord (statistiques)
  - Gestion des élections (créer, ouvrir, clôturer, publier) + candidats
  - Consultation des électeurs (readonly, AUCUNE donnée personnelle en clair)
  - Consultation du fichier électoral (éligibilités)
  - Journal d'audit + vérification de chaîne
  - Comptes & rôles (admins / auditeurs)

Toutes les vues (sauf login) sont protégées par @can_admin.
"""
from __future__ import annotations

import re
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import Group, User
from django.core.paginator import Paginator
from django.db.models import Count
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone

from apps.administration.forms import CandidatForm, ElectionForm
from apps.audit.hash_chain import verifier_chaine
from apps.audit.models import Action, AuditLog
from apps.audit.services import consigner_systeme
from apps.electoral_roll.models import BureauVote, EligibiliteElectorale
from apps.electoral_roll.services import ImportFichierError, importer_csv_upload
from core.crypto import comparer_hash, hash_fichier
from apps.elections.models import Candidat, Election
from apps.identity.models import Electeur
from apps.voting.models import Participation, Vote
from apps.voting.services import agreger_resultats
from core.permissions import can_admin
from core.twofa import (
    device_confirme, device_enrolement, marquer_session_verifiee,
    qr_data_uri, verifier_token,
)


# ──────────────────────────────────────────────────────────────────────────────
# Authentification admin
# ──────────────────────────────────────────────────────────────────────────────

def admin_login(request: HttpRequest) -> HttpResponse:
    """Connexion admin (mot de passe) — étape 1 avant la 2FA TOTP."""
    if request.user.is_authenticated and request.user.is_superuser:
        return redirect(reverse("administration:dashboard"))

    erreur = None
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        # django-axes : si le couple (compte, IP) est verrouillé, le backend
        # AxesStandaloneBackend bloque la requête en amont et AxesMiddleware
        # renvoie la page de verrouillage (HTTP 429) — on n'atteint pas ce code.
        user = authenticate(request, username=username, password=password)
        if user is None or not user.is_superuser:
            erreur = "Identifiants invalides ou compte non administrateur."
            consigner_systeme(action="LOGIN_ECHEC", role="admin", username=username[:40])
        else:
            login(request, user)
            consigner_systeme(action="LOGIN_OK", role="admin", username=user.username[:40])
            # Étape 2 : 2FA obligatoire avant tout accès.
            return redirect(reverse("administration:twofa"))

    return render(request, "administration/login.html", {"erreur": erreur})


def admin_twofa(request: HttpRequest) -> HttpResponse:
    """2FA TOTP admin : enrôlement (1ʳᵉ fois) puis vérification du code.

    Accessible uniquement à un superuser déjà authentifié par mot de passe.
    """
    user = request.user
    if not user.is_authenticated or not user.is_superuser:
        return redirect(reverse("administration:login"))
    if user.is_verified():  # déjà 2FA-vérifié
        return redirect(reverse("administration:dashboard"))

    confirme = device_confirme(user)
    device = confirme or device_enrolement(user)
    mode = "verify" if confirme else "setup"
    erreur = None

    if request.method == "POST":
        token = request.POST.get("token", "")
        if verifier_token(device, token):
            if not device.confirmed:
                device.confirmed = True
                device.save(update_fields=["confirmed"])
            marquer_session_verifiee(request, device)
            consigner_systeme(action="TOTP_ACTIVATION", role="admin",
                              username=user.username[:40], mode=mode)
            return redirect(reverse("administration:dashboard"))
        erreur = "Code à 6 chiffres invalide. Réessayez."

    contexte = {"mode": mode, "erreur": erreur}
    if mode == "setup":
        contexte["qr"] = qr_data_uri(device)
    return render(request, "administration/twofa.html", contexte)


def admin_logout(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        consigner_systeme(action="LOGOUT", role="admin", username=request.user.username[:40])
    logout(request)
    return redirect(reverse("administration:login"))


# ──────────────────────────────────────────────────────────────────────────────
# Tableau de bord
# ──────────────────────────────────────────────────────────────────────────────

@can_admin
def dashboard(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    last_24h = now - timedelta(hours=24)

    stats = {
        "electeurs": Electeur.objects.count(),
        "eligibles": EligibiliteElectorale.objects.count(),
        "elections_ouvertes": Election.objects.filter(statut=Election.Statut.OUVERTE).count(),
        "logs": AuditLog.objects.count(),
        "inscriptions_24h": AuditLog.objects.filter(
            action="INSCRIPTION", horodatage__gte=last_24h).count(),
        "votes_24h": AuditLog.objects.filter(
            action="VOTE_SOUMIS", horodatage__gte=last_24h).count(),
    }
    elections = Election.objects.all().order_by("-date_ouverture")[:5]
    derniers_logs = AuditLog.objects.order_by("-id")[:6]
    ok_chaine, _ = verifier_chaine()

    return render(request, "administration/dashboard.html", {
        "actif": "dashboard",
        "stats": stats,
        "elections": elections,
        "derniers_logs": derniers_logs,
        "chaine_ok": ok_chaine,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Élections
# ──────────────────────────────────────────────────────────────────────────────

@can_admin
def elections(request: HttpRequest) -> HttpResponse:
    liste = Election.objects.annotate(
        nb_candidats=Count("candidats", distinct=True),
        nb_votes=Count("votes", distinct=True),
    ).order_by("-date_ouverture")
    return render(request, "administration/elections.html", {
        "actif": "elections", "elections": liste,
    })


@can_admin
def election_creer(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        form = ElectionForm(request.POST)
        if form.is_valid():
            election = form.save(commit=False)
            election.cree_par = "admin"
            election.statut = Election.Statut.PREPARATION
            election.save()
            consigner_systeme(action="ELECTION_CREEE", election_id=election.pk,
                              role="admin", username=request.user.username[:40])
            messages.success(request, "Élection créée. Ajoutez maintenant les candidats.")
            return redirect(reverse("administration:election_detail", args=[election.pk]))
    else:
        form = ElectionForm()
    return render(request, "administration/election_form.html", {
        "actif": "election_creer", "form": form,
    })


@can_admin
def election_detail(request: HttpRequest, pk: int) -> HttpResponse:
    election = get_object_or_404(Election, pk=pk)
    candidats = Candidat.objects.filter(election=election).order_by("numero_ordre")
    form = CandidatForm()

    resultats = None
    if election.statut == Election.Statut.PUBLIEE:
        resultats = agreger_resultats(election)

    stats = {
        "votes": Vote.objects.filter(election=election).count(),
        "reveles": Vote.objects.filter(election=election, revele=True).count(),
        "participations": Participation.objects.filter(election=election, a_vote=True).count(),
    }

    return render(request, "administration/election_detail.html", {
        "actif": "elections", "election": election, "candidats": candidats,
        "form": form, "resultats": resultats, "stats": stats,
        "Statut": Election.Statut,
    })


@can_admin
def candidat_ajouter(request: HttpRequest, pk: int) -> HttpResponse:
    election = get_object_or_404(Election, pk=pk)
    if request.method == "POST":
        form = CandidatForm(request.POST, request.FILES)
        if form.is_valid():
            cand = form.save(commit=False)
            cand.election = election
            try:
                cand.save()
                messages.success(request, f"Candidat « {cand.nom_complet} » ajouté.")
            except Exception:  # noqa: BLE001 — numero d'ordre en doublon
                messages.error(request, "Ce numéro d'ordre existe déjà pour cette élection.")
        else:
            premier = next(iter(form.errors.values()))[0] if form.errors else "Formulaire invalide."
            messages.error(request, f"Ajout refusé : {premier}")
    return redirect(reverse("administration:election_detail", args=[election.pk]))


@can_admin
def candidat_supprimer(request: HttpRequest, pk: int, candidat_id: int) -> HttpResponse:
    election = get_object_or_404(Election, pk=pk)
    if request.method == "POST" and election.statut == Election.Statut.PREPARATION:
        Candidat.objects.filter(pk=candidat_id, election=election).delete()
        messages.success(request, "Candidat retiré.")
    return redirect(reverse("administration:election_detail", args=[election.pk]))


@can_admin
def election_action(request: HttpRequest, pk: int, action: str) -> HttpResponse:
    """Transitions d'état : ouvrir / cloturer / publier."""
    election = get_object_or_404(Election, pk=pk)
    if request.method != "POST":
        return redirect(reverse("administration:election_detail", args=[pk]))

    transitions = {
        "ouvrir": (Election.Statut.PREPARATION, Election.Statut.OUVERTE,
                   "ELECTION_OUVERTE", "Scrutin ouvert au vote."),
        "cloturer": (Election.Statut.OUVERTE, Election.Statut.CLOTUREE,
                     "ELECTION_CLOTUREE", "Scrutin clôturé. La révélation est ouverte."),
        "publier": (Election.Statut.CLOTUREE, Election.Statut.PUBLIEE,
                    "RESULTATS_PUBLIES", "Résultats publiés."),
    }
    if action not in transitions:
        messages.error(request, "Action inconnue.")
        return redirect(reverse("administration:election_detail", args=[pk]))

    requis, cible, code_audit, msg = transitions[action]

    if action == "ouvrir" and not election.candidats.exists():
        messages.error(request, "Ajoutez au moins un candidat avant d'ouvrir le scrutin.")
        return redirect(reverse("administration:election_detail", args=[pk]))

    if election.statut != requis:
        messages.error(request, f"Transition impossible depuis l'état « {election.statut} ».")
        return redirect(reverse("administration:election_detail", args=[pk]))

    election.statut = cible
    election.save(update_fields=["statut"])
    consigner_systeme(action=code_audit, election_id=election.pk,
                      role="admin", username=request.user.username[:40])
    messages.success(request, msg)
    return redirect(reverse("administration:election_detail", args=[pk]))


# ──────────────────────────────────────────────────────────────────────────────
# Électeurs (readonly, sans PII)
# ──────────────────────────────────────────────────────────────────────────────

@can_admin
def electeurs(request: HttpRequest) -> HttpResponse:
    qs = Electeur.objects.select_related("bureau_vote__lieu_vote").order_by("-date_inscription")
    recherche = request.GET.get("q", "").strip()
    if recherche:
        qs = qs.filter(pseudonyme__icontains=recherche)
    page = Paginator(qs, 40).get_page(request.GET.get("page"))
    return render(request, "administration/electeurs.html", {
        "actif": "electeurs", "page": page, "recherche": recherche,
        "total": Electeur.objects.count(),
    })


@can_admin
def fichier_electoral(request: HttpRequest) -> HttpResponse:
    qs = EligibiliteElectorale.objects.select_related(
        "bureau_vote__lieu_vote__commune"
    ).order_by("-date_import")
    page = Paginator(qs, 40).get_page(request.GET.get("page"))
    # Liste des bureaux existants (pour aider l'admin à composer son CSV).
    bureaux = BureauVote.objects.select_related("lieu_vote").order_by("id")
    return render(request, "administration/fichier_electoral.html", {
        "actif": "fichier", "page": page,
        "total": EligibiliteElectorale.objects.count(),
        "bureaux": bureaux,
    })


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@can_admin
def fichier_import(request: HttpRequest) -> HttpResponse:
    """Téléversement + VÉRIFICATION D'INTÉGRITÉ du fichier électoral.

    DevSecOps — chaîne d'intégrité :
      1. On lit les OCTETS BRUTS et on recalcule leur SHA-256.
      2. On le compare (temps constant) au « hash d'origine » officiel fourni
         par la CENA par un canal séparé, saisi par l'admin.
      3. Si différent → le fichier a été altéré → REJET + journal d'audit.
      4. Sinon → import (pseudonymisation immédiate du N° CNI, PII chiffrées,
         géographie créée depuis le fichier, manifeste Merkle).

    Le fichier en clair n'est jamais écrit sur disque (traité en mémoire).
    """
    if request.method != "POST":
        return redirect(reverse("administration:fichier_electoral"))

    fichier = request.FILES.get("csv")
    hash_attendu = (request.POST.get("hash_attendu") or "").strip().lower()

    if fichier is None:
        messages.error(request, "Aucun fichier sélectionné.")
        return redirect(reverse("administration:fichier_electoral"))

    if not _HEX64_RE.fullmatch(hash_attendu):
        messages.error(
            request,
            "Hash d'origine invalide : saisissez le SHA-256 officiel "
            "(64 caractères hexadécimaux).",
        )
        return redirect(reverse("administration:fichier_electoral"))

    # Garde-fou taille (anti-DoS) : 20 Mo max.
    if fichier.size > 20 * 1024 * 1024:
        messages.error(request, "Fichier trop volumineux (max 20 Mo).")
        return redirect(reverse("administration:fichier_electoral"))

    # ─── 1. Octets bruts + SHA-256 ──────────────────────────────────────────
    octets = fichier.read()
    hash_calcule = hash_fichier(octets)

    # ─── 2. Comparaison d'intégrité en temps constant ───────────────────────
    if not comparer_hash(hash_calcule, hash_attendu):
        consigner_systeme(
            action="IMPORT_FICHIER_ELECTORAL",
            resultat="integrity_failure",
            hash_attendu=hash_attendu,
            hash_calcule=hash_calcule,
            role="admin", username=request.user.username[:40],
        )
        messages.error(
            request,
            "INTÉGRITÉ COMPROMISE : le fichier a été altéré ou ne correspond "
            "pas au hash officiel. Import refusé. "
            f"Hash calculé : {hash_calcule[:16]}… (≠ attendu). "
            "Cet incident est journalisé.",
        )
        del octets
        return redirect(reverse("administration:fichier_electoral"))

    # ─── 3. Décodage + import ───────────────────────────────────────────────
    try:
        contenu = octets.decode("utf-8-sig")  # -sig gère le BOM Excel
    except UnicodeDecodeError:
        messages.error(request, "Le fichier doit être un CSV encodé en UTF-8.")
        return redirect(reverse("administration:fichier_electoral"))
    finally:
        del octets  # supprime les octets bruts de la mémoire dans tous les cas

    try:
        res = importer_csv_upload(contenu, hash_calcule,
                                  operateur=request.user.username[:40])
    except ImportFichierError as exc:
        messages.error(request, f"Import refusé : {exc}")
        return redirect(reverse("administration:fichier_electoral"))
    finally:
        del contenu  # supprime le CSV clair de la mémoire au plus tôt

    messages.success(
        request,
        f"Intégrité vérifiée ✔ — Import réussi : "
        f"{res.nb_eligibilites_inserees} éligibilité(s) ajoutée(s) "
        f"({res.nb_lignes_ignorees} ligne(s) ignorée(s)). "
        f"Racine Merkle : {res.merkle_root[:16]}…",
    )
    return redirect(reverse("administration:fichier_electoral"))


# ──────────────────────────────────────────────────────────────────────────────
# Audit
# ──────────────────────────────────────────────────────────────────────────────

@can_admin
def audit(request: HttpRequest) -> HttpResponse:
    qs = AuditLog.objects.all()
    action_f = request.GET.get("action", "").strip()
    if action_f:
        qs = qs.filter(action=action_f)
    page = Paginator(qs.order_by("-id"), 50).get_page(request.GET.get("page"))
    return render(request, "administration/audit.html", {
        "actif": "audit", "page": page, "filtre_action": action_f,
        "actions": Action.choices,
    })


@can_admin
def audit_verifier(request: HttpRequest) -> HttpResponse:
    ok, idx = verifier_chaine()
    total = AuditLog.objects.count()
    consigner_systeme(
        action="AUDIT_VERIFICATION" if ok else "AUDIT_RUPTURE",
        resultat="ok" if ok else "rupture", id_rupture=idx, total=total,
        role="admin", username=request.user.username[:40],
    )
    return render(request, "administration/audit_verifier.html", {
        "actif": "audit", "ok": ok, "id_rupture": idx, "total": total,
    })


# ──────────────────────────────────────────────────────────────────────────────
# Comptes & rôles
# ──────────────────────────────────────────────────────────────────────────────

@can_admin
def comptes(request: HttpRequest) -> HttpResponse:
    users = User.objects.prefetch_related("groups").order_by("-is_superuser", "username")
    return render(request, "administration/comptes.html", {
        "actif": "comptes", "users": users,
        "nb_admins": User.objects.filter(is_superuser=True).count(),
        "nb_auditeurs": User.objects.filter(groups__name="auditeurs").distinct().count(),
    })


@can_admin
def compte_creer_auditeur(request: HttpRequest) -> HttpResponse:
    """Crée un compte auditeur (User staff + groupe auditeurs) sans Django admin."""
    if request.method != "POST":
        return redirect(reverse("administration:comptes"))

    username = request.POST.get("username", "").strip()
    email = request.POST.get("email", "").strip()
    password = request.POST.get("password", "")

    if not username or len(password) < 12:
        messages.error(request, "Nom d'utilisateur requis et mot de passe ≥ 12 caractères.")
        return redirect(reverse("administration:comptes"))
    if User.objects.filter(username=username).exists():
        messages.error(request, "Ce nom d'utilisateur existe déjà.")
        return redirect(reverse("administration:comptes"))

    user = User.objects.create_user(
        username=username, email=email, password=password, is_staff=True,
    )
    grp, _ = Group.objects.get_or_create(name="auditeurs")
    user.groups.add(grp)
    consigner_systeme(action="ADMIN_ACTION", operation="creation_auditeur",
                      compte_cible=username[:40],
                      role="admin", username=request.user.username[:40])
    messages.success(request, f"Compte auditeur « {username} » créé.")
    return redirect(reverse("administration:comptes"))


@can_admin
def electeur_toggle(request: HttpRequest, pk: int) -> HttpResponse:
    """Active / désactive un compte électeur (sans révéler son identité)."""
    if request.method != "POST":
        return redirect(reverse("administration:electeurs"))
    electeur = get_object_or_404(Electeur, pk=pk)
    electeur.actif = not electeur.actif
    electeur.save(update_fields=["actif"])
    consigner_systeme(
        action="ADMIN_ACTION",
        operation="electeur_actif" if electeur.actif else "electeur_inactif",
        pseudo_prefixe=electeur.pseudonyme[:12],
        role="admin", username=request.user.username[:40],
    )
    etat = "réactivé" if electeur.actif else "désactivé"
    messages.success(request, f"Compte électeur {etat}.")
    return redirect(reverse("administration:electeurs"))
