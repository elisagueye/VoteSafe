"""
test_helpers.py — Fabriques partagées pour les tests (schéma num_cni).

Centralise la création de la géographie, des éligibilités et des électeurs
avec les champs chiffrés du nouveau modèle, pour éviter la duplication dans
les fixtures de test.
"""
from __future__ import annotations

from django.urls import reverse
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.oath import totp
from django_otp.plugins.otp_totp.models import TOTPDevice

from apps.electoral_roll.models import (
    BureauVote, Commune, Departement, EligibiliteElectorale, LieuVote, Region,
)
from apps.identity.models import Electeur
from core.crypto import chiffrer, hash_password, pseudonymiser


# Identité par défaut cohérente (CNI féminin → sexe F).
INFOS_DEFAUT = {
    "num_carte_electeur": "200000002",
    "nom": "Diop",
    "prenoms": "Marie",
    "date_naissance": "1990-05-15",
    "lieu_naissance": "Thies",
    "sexe": "F",
    "adresse": "Avenue Blaise Diagne Dakar",
}


def creer_bureau(numero: int = 1) -> BureauVote:
    """Crée (ou réutilise) une hiérarchie géographique Dakar + un bureau."""
    region, _ = Region.objects.get_or_create(nom="Dakar", defaults={"code": "dakar"})
    dept, _ = Departement.objects.get_or_create(nom="Dakar", region=region)
    commune, _ = Commune.objects.get_or_create(nom="Plateau", departement=dept)
    lieu, _ = LieuVote.objects.get_or_create(nom="Ecole Medina", commune=commune)
    bureau, _ = BureauVote.objects.get_or_create(numero=numero, lieu_vote=lieu)
    return bureau


def creer_eligibilite(num_cni: str, bureau: BureauVote, **infos) -> EligibiliteElectorale:
    """Crée une éligibilité avec tous les champs chiffrés du nouveau modèle."""
    data = {**INFOS_DEFAUT, **infos}
    return EligibiliteElectorale.objects.create(
        pseudonyme=pseudonymiser(num_cni), bureau_vote=bureau,
        num_carte_electeur_chiffre=chiffrer(data["num_carte_electeur"]),
        nom_chiffre=chiffrer(data["nom"]),
        prenom_chiffre=chiffrer(data["prenoms"]),
        date_naissance_chiffree=chiffrer(data["date_naissance"]),
        lieu_naissance_chiffre=chiffrer(data["lieu_naissance"]),
        sexe_chiffre=chiffrer(data["sexe"]),
        adresse_chiffre=chiffrer(data["adresse"]),
    )


def creer_electeur(num_cni: str, mot_de_passe: str, bureau: BureauVote, **infos) -> Electeur:
    """Crée un électeur inscrit avec tous les champs chiffrés du nouveau modèle."""
    data = {**INFOS_DEFAUT, **infos}
    return Electeur.objects.create(
        pseudonyme=pseudonymiser(num_cni),
        num_cni_chiffre=chiffrer(num_cni),
        num_carte_electeur_chiffre=chiffrer(data["num_carte_electeur"]),
        nom_chiffre=chiffrer(data["nom"]),
        prenom_chiffre=chiffrer(data["prenoms"]),
        date_naissance_chiffree=chiffrer(data["date_naissance"]),
        lieu_naissance_chiffre=chiffrer(data["lieu_naissance"]),
        sexe_chiffre=chiffrer(data["sexe"]),
        adresse_chiffre=chiffrer(data["adresse"]),
        telephone_chiffre=chiffrer("+221770000000"),
        email_chiffre=chiffrer("electeur@example.sn"),
        password_hash=hash_password(mot_de_passe),
        bureau_vote=bureau, actif=True,
    )


# ──────────────────────────────────────────────────────────────────────────────
# 2FA TOTP (django-otp) — fabriques pour les tests admin/auditeur
# ──────────────────────────────────────────────────────────────────────────────

def creer_device_totp(user, *, confirme: bool = True) -> TOTPDevice:
    """Crée (ou réutilise) un device TOTP pour ``user``."""
    device = TOTPDevice.objects.filter(user=user, name="default").first()
    if device is None:
        device = TOTPDevice.objects.create(user=user, name="default", confirmed=confirme)
    elif device.confirmed != confirme:
        device.confirmed = confirme
        device.save(update_fields=["confirmed"])
    return device


def token_totp_courant(device: TOTPDevice) -> str:
    """Calcule le code TOTP valide *maintenant* pour ce device (tests)."""
    code = totp(
        device.bin_key, step=device.step, t0=device.t0,
        digits=device.digits, drift=device.drift,
    )
    return str(code).zfill(device.digits)


def franchir_2fa(client, user) -> TOTPDevice:
    """Marque la session du client comme OTP-vérifiée (raccourci de test).

    Crée un device confirmé et inscrit son ``persistent_id`` dans la session,
    exactement comme ``django_otp.login`` le ferait après un code valide.
    ``request.user.is_verified()`` renverra alors True.
    """
    device = creer_device_totp(user, confirme=True)
    session = client.session
    session[DEVICE_ID_SESSION_KEY] = device.persistent_id
    session.save()
    return device


def connecter_admin(client, user, mot_de_passe: str):
    """Connecte un superuser (mot de passe) puis franchit la 2FA."""
    client.post(reverse("administration:login"),
                {"username": user.username, "password": mot_de_passe})
    franchir_2fa(client, user)
    return client


def connecter_auditeur(client, user, mot_de_passe: str):
    """Connecte un auditeur (mot de passe) puis franchit la 2FA."""
    client.post(reverse("auditeurs:login"),
                {"username": user.username, "password": mot_de_passe})
    franchir_2fa(client, user)
    return client
