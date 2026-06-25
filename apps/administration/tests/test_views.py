"""
Tests de la console d'administration custom.
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth.models import Group, User
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from apps.elections.models import Candidat, Election


pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _cache_propre():
    """Isole le compteur du rate-limiter (LocMemCache partagé entre tests)."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def admin_user(db):
    Group.objects.get_or_create(name="super_admin")
    u = User.objects.create_superuser("admin_test", "a@cena.sn", "AdminPwd2026!")
    return u


@pytest.fixture
def client_admin(client, admin_user):
    from test_helpers import connecter_admin
    return connecter_admin(client, admin_user, "AdminPwd2026!")


# ──────────────────────────────────────────────────────────────────────────────
# Accès
# ──────────────────────────────────────────────────────────────────────────────

class TestAcces:
    def test_anon_redirige_vers_login(self, client):
        resp = client.get(reverse("administration:dashboard"))
        assert resp.status_code in (301, 302)
        assert "/administration/login/" in resp.url

    def test_non_admin_refuse(self, client, db):
        User.objects.create_user("simple", password="x", is_staff=True)
        client.post(reverse("administration:login"),
                    {"username": "simple", "password": "x"})
        resp = client.get(reverse("administration:dashboard"))
        assert resp.status_code in (301, 302)

    def test_admin_accede_dashboard(self, client_admin):
        resp = client_admin.get(reverse("administration:dashboard"))
        assert resp.status_code == 200
        assert b"Tableau de bord" in resp.content
        assert b"sidebar" in resp.content


# ──────────────────────────────────────────────────────────────────────────────
# Gestion des élections
# ──────────────────────────────────────────────────────────────────────────────

class TestElections:
    def test_creer_election(self, client_admin):
        now = timezone.now()
        resp = client_admin.post(reverse("administration:election_creer"), {
            "titre": "Présidentielle Test",
            "type_election": "PRESIDENTIELLE",
            "date_ouverture": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"),
            "date_cloture": (now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M"),
            "tour": "1",
        })
        assert resp.status_code in (301, 302)
        e = Election.objects.get(titre="Présidentielle Test")
        assert e.statut == Election.Statut.PREPARATION

    def test_cloture_avant_ouverture_refusee(self, client_admin):
        now = timezone.now()
        resp = client_admin.post(reverse("administration:election_creer"), {
            "titre": "Mauvaise date", "type_election": "PRESIDENTIELLE",
            "date_ouverture": (now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M"),
            "date_cloture": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"),
            "tour": "1",
        })
        assert resp.status_code == 200  # form re-render avec erreur
        assert not Election.objects.filter(titre="Mauvaise date").exists()

    def test_cycle_complet(self, client_admin):
        now = timezone.now()
        e = Election.objects.create(
            titre="Cycle", statut=Election.Statut.PREPARATION,
            date_ouverture=now, date_cloture=now + timedelta(days=1),
        )
        # Ouvrir sans candidat -> refus.
        client_admin.post(reverse("administration:election_action", args=[e.pk, "ouvrir"]))
        e.refresh_from_db()
        assert e.statut == Election.Statut.PREPARATION

        # Ajouter candidat puis ouvrir.
        Candidat.objects.create(election=e, numero_ordre=1, nom_complet="X")
        client_admin.post(reverse("administration:election_action", args=[e.pk, "ouvrir"]))
        e.refresh_from_db()
        assert e.statut == Election.Statut.OUVERTE

        # Clôturer.
        client_admin.post(reverse("administration:election_action", args=[e.pk, "cloturer"]))
        e.refresh_from_db()
        assert e.statut == Election.Statut.CLOTUREE

        # Publier.
        client_admin.post(reverse("administration:election_action", args=[e.pk, "publier"]))
        e.refresh_from_db()
        assert e.statut == Election.Statut.PUBLIEE

    def test_ajouter_candidat(self, client_admin):
        now = timezone.now()
        e = Election.objects.create(
            titre="AvecCandidat", statut=Election.Statut.PREPARATION,
            date_ouverture=now, date_cloture=now + timedelta(days=1),
        )
        client_admin.post(reverse("administration:candidat_ajouter", args=[e.pk]), {
            "numero_ordre": "1", "nom_complet": "Alpha", "parti": "P",
        })
        assert Candidat.objects.filter(election=e, nom_complet="Alpha").exists()


# ──────────────────────────────────────────────────────────────────────────────
# Pages de consultation
# ──────────────────────────────────────────────────────────────────────────────

_ENTETE = ("num_cni,num_carte_electeur,nom,prenoms,date_naissance,lieu_naissance,"
           "sexe,adresse,region,departement,commune,centre_vote,bureau_vote")
_CSV = (
    _ENTETE + "\n"
    "10000000000000001,100000001,Sow,Cheikh,1995-01-15,Dakar,M,Rue Dakar,"
    "Dakar,Dakar,Plateau,Ecole Medina,1\n"
    "20000000000000002,200000002,Diop,Marie,1990-05-15,Thies,F,Av Dakar,"
    "Dakar,Dakar,Plateau,Ecole Medina,1\n"
).encode("utf-8")


class TestFichierElectoral:
    def test_upload_csv_avec_integrite(self, client_admin, db):
        import hashlib

        from django.core.files.uploadedfile import SimpleUploadedFile
        from apps.electoral_roll.models import EligibiliteElectorale

        bon_hash = hashlib.sha256(_CSV).hexdigest()
        up = SimpleUploadedFile("f.csv", _CSV, content_type="text/csv")
        resp = client_admin.post(reverse("administration:fichier_import"),
                                 {"csv": up, "hash_attendu": bon_hash})
        assert resp.status_code in (301, 302)
        assert EligibiliteElectorale.objects.count() == 2

    def test_upload_succes_attribue_a_l_admin(self, client_admin, db):
        """L'import réussi est tracé avec l'opérateur (responsabilité)."""
        import hashlib

        from django.core.files.uploadedfile import SimpleUploadedFile
        from apps.audit.models import AuditLog

        bon_hash = hashlib.sha256(_CSV).hexdigest()
        up = SimpleUploadedFile("f.csv", _CSV, content_type="text/csv")
        client_admin.post(reverse("administration:fichier_import"),
                          {"csv": up, "hash_attendu": bon_hash})
        log = AuditLog.objects.filter(
            action="IMPORT_FICHIER_ELECTORAL", detail__resultat="ok").last()
        assert log is not None
        assert log.detail.get("username") == "admin_test"
        assert log.acteur_affichage() == "Administrateur · admin_test"

    def test_upload_mauvais_hash_refuse(self, client_admin, db):
        from django.core.files.uploadedfile import SimpleUploadedFile
        from apps.audit.models import AuditLog
        from apps.electoral_roll.models import EligibiliteElectorale

        up = SimpleUploadedFile("f.csv", _CSV, content_type="text/csv")
        resp = client_admin.post(reverse("administration:fichier_import"),
                                 {"csv": up, "hash_attendu": "0" * 64})
        assert resp.status_code in (301, 302)
        # Fichier rejeté : aucune éligibilité, audit integrity_failure.
        assert EligibiliteElectorale.objects.count() == 0
        log = AuditLog.objects.filter(action="IMPORT_FICHIER_ELECTORAL").last()
        assert log.detail.get("resultat") == "integrity_failure"

    def test_upload_sans_fichier_refuse(self, client_admin):
        resp = client_admin.post(reverse("administration:fichier_import"),
                                 {"hash_attendu": "0" * 64})
        assert resp.status_code in (301, 302)


class TestComptesActions:
    def test_creer_auditeur(self, client_admin, db):
        from django.contrib.auth.models import User
        resp = client_admin.post(reverse("administration:compte_creer_auditeur"), {
            "username": "nouvel_auditeur", "email": "a@cena.sn",
            "password": "MotDePasse12chars",
        })
        assert resp.status_code in (301, 302)
        u = User.objects.get(username="nouvel_auditeur")
        assert u.is_staff
        assert u.groups.filter(name="auditeurs").exists()

    def test_creer_auditeur_mdp_court_refuse(self, client_admin, db):
        from django.contrib.auth.models import User
        client_admin.post(reverse("administration:compte_creer_auditeur"), {
            "username": "court", "password": "court",
        })
        assert not User.objects.filter(username="court").exists()

    def test_electeur_toggle(self, client_admin, db):
        from test_helpers import creer_bureau, creer_electeur
        bureau = creer_bureau()
        e = creer_electeur("10000000000000001", "MotDePasse12chars", bureau, sexe="M")
        client_admin.post(reverse("administration:electeur_toggle", args=[e.pk]))
        e.refresh_from_db()
        assert e.actif is False
        client_admin.post(reverse("administration:electeur_toggle", args=[e.pk]))
        e.refresh_from_db()
        assert e.actif is True


class TestConsultation:
    def test_electeurs(self, client_admin):
        assert client_admin.get(reverse("administration:electeurs")).status_code == 200

    def test_fichier_electoral(self, client_admin):
        assert client_admin.get(reverse("administration:fichier_electoral")).status_code == 200

    def test_audit(self, client_admin):
        assert client_admin.get(reverse("administration:audit")).status_code == 200

    def test_audit_verifier(self, client_admin):
        resp = client_admin.get(reverse("administration:audit_verifier"))
        assert resp.status_code == 200
        assert b"intacte" in resp.content.lower() or b"rupture" in resp.content.lower()

    def test_comptes(self, client_admin):
        resp = client_admin.get(reverse("administration:comptes"))
        assert resp.status_code == 200
        assert b"admin_test" in resp.content


# ──────────────────────────────────────────────────────────────────────────────
# Photos de candidats + logos de partis
# ──────────────────────────────────────────────────────────────────────────────

def _png(taille_px=10):
    """Génère un vrai PNG en mémoire (valide pour ImageField/Pillow)."""
    import io
    from PIL import Image
    from django.core.files.uploadedfile import SimpleUploadedFile
    buf = io.BytesIO()
    Image.new("RGB", (taille_px, taille_px), "green").save(buf, "PNG")
    return SimpleUploadedFile("img.png", buf.getvalue(), content_type="image/png")


class TestCandidatImages:
    def _election(self):
        now = timezone.now()
        return Election.objects.create(
            titre="Avec images", statut=Election.Statut.PREPARATION,
            date_ouverture=now, date_cloture=now + timedelta(days=1),
        )

    def test_ajout_candidat_avec_photo_et_logo(self, client_admin, db, settings, tmp_path):
        settings.MEDIA_ROOT = str(tmp_path)  # n'écrit rien dans le vrai media/
        e = self._election()
        resp = client_admin.post(
            reverse("administration:candidat_ajouter", args=[e.pk]),
            {"numero_ordre": "1", "nom_complet": "Awa Ndiaye", "parti": "Coalition X",
             "photo": _png(), "logo_parti": _png()},
        )
        assert resp.status_code in (301, 302)
        c = Candidat.objects.get(election=e, numero_ordre=1)
        assert c.photo and c.photo.name.startswith("candidats/photos/")
        assert c.logo_parti and c.logo_parti.name.startswith("candidats/logos/")
        # La page détail affiche bien l'image (URL média).
        page = client_admin.get(reverse("administration:election_detail", args=[e.pk]))
        assert c.photo.url.encode() in page.content

    def test_candidat_sans_image_reste_valide(self, client_admin, db):
        e = self._election()
        client_admin.post(
            reverse("administration:candidat_ajouter", args=[e.pk]),
            {"numero_ordre": "2", "nom_complet": "Sans Photo", "parti": ""},
        )
        c = Candidat.objects.get(election=e, numero_ordre=2)
        assert not c.photo  # champ vide accepté

    def test_photo_trop_volumineuse_refusee(self, client_admin, db, settings, tmp_path):
        settings.MEDIA_ROOT = str(tmp_path)
        settings.TAILLE_MAX_IMAGE_CANDIDAT = 10  # 10 octets → notre PNG dépasse
        e = self._election()
        client_admin.post(
            reverse("administration:candidat_ajouter", args=[e.pk]),
            {"numero_ordre": "3", "nom_complet": "Trop Lourd", "photo": _png()},
        )
        assert not Candidat.objects.filter(election=e, numero_ordre=3).exists()


# ──────────────────────────────────────────────────────────────────────────────
# 2FA TOTP (django-otp) — obligatoire après le mot de passe
# ──────────────────────────────────────────────────────────────────────────────

class TestDeuxFacteurs:
    def test_login_redirige_vers_2fa(self, client, admin_user):
        resp = client.post(
            reverse("administration:login"),
            {"username": "admin_test", "password": "AdminPwd2026!"})
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("administration:twofa")

    def test_dashboard_sans_2fa_redirige(self, client, admin_user):
        """Authentifié par mot de passe mais 2FA non franchie → blocage."""
        client.post(reverse("administration:login"),
                    {"username": "admin_test", "password": "AdminPwd2026!"})
        resp = client.get(reverse("administration:dashboard"))
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("administration:twofa")

    def test_enrolement_puis_code_valide_donne_acces(self, client, admin_user):
        from django_otp.plugins.otp_totp.models import TOTPDevice
        from test_helpers import token_totp_courant

        client.post(reverse("administration:login"),
                    {"username": "admin_test", "password": "AdminPwd2026!"})
        # 1ʳᵉ visite : mode "setup", le device d'enrôlement est créé + QR affiché.
        resp = client.get(reverse("administration:twofa"))
        assert resp.status_code == 200
        assert b"data:image/png;base64," in resp.content  # QR embarqué (CSP-safe)
        device = TOTPDevice.objects.get(user=admin_user, confirmed=False)

        # Code TOTP valide → device confirmé + session vérifiée + accès dashboard.
        resp = client.post(reverse("administration:twofa"),
                           {"token": token_totp_courant(device)})
        assert resp.status_code in (301, 302)
        assert resp.url == reverse("administration:dashboard")
        device.refresh_from_db()
        assert device.confirmed is True
        assert client.get(reverse("administration:dashboard")).status_code == 200

    def test_mauvais_code_refuse(self, client, admin_user):
        client.post(reverse("administration:login"),
                    {"username": "admin_test", "password": "AdminPwd2026!"})
        client.get(reverse("administration:twofa"))
        resp = client.post(reverse("administration:twofa"), {"token": "000000"})
        assert resp.status_code == 200
        assert b"invalide" in resp.content.lower()
        # Toujours pas d'accès au dashboard.
        assert client.get(reverse("administration:dashboard")).status_code in (301, 302)


# ──────────────────────────────────────────────────────────────────────────────
# Anti brute-force (django-axes) sur le login admin
# ──────────────────────────────────────────────────────────────────────────────

class TestAxesLockout:
    def test_verrouillage_apres_trop_d_echecs(self, client, admin_user):
        from django.conf import settings

        login_url = reverse("administration:login")
        for _ in range(settings.AXES_FAILURE_LIMIT):
            client.post(login_url, {"username": "admin_test", "password": "FAUX"})

        # Compte/IP verrouillé : axes bloque la requête (HTTP 429) et affiche la
        # page de verrouillage AVANT toute vérification — même le bon mot de passe.
        resp = client.post(login_url,
                           {"username": "admin_test", "password": "AdminPwd2026!"})
        assert resp.status_code == 429
        assert b"verrouill" in resp.content.lower()
        # Et l'accès reste refusé (non authentifié).
        assert client.get(reverse("administration:dashboard")).status_code in (301, 302)
