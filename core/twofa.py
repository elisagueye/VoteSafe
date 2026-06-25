"""
core/twofa.py — Helpers d'authentification à deux facteurs (TOTP).

Mutualise la logique 2FA (TOTP, type Google Authenticator) utilisée par les
consoles admin et auditeur. Repose sur django-otp ; le code ci-dessous ne fait
qu'orchestrer l'enrôlement, la génération du QR code et la vérification.

Flux :
  1. Après login (mot de passe), si l'utilisateur n'a pas de device confirmé →
     enrôlement (``device_enrolement`` + ``qr_data_uri``) : il scanne le QR et
     saisit un premier code pour confirmer.
  2. S'il a un device confirmé → vérification (``verifier_token``).
  3. Sur succès, ``marquer_session_verifiee`` marque la session OTP-vérifiée
     (``request.user.is_verified()`` devient True), ce que contrôlent les
     décorateurs ``@can_admin`` / ``@can_audit``.
"""
from __future__ import annotations

import base64
import io

import qrcode
from django_otp import login as otp_login
from django_otp.plugins.otp_totp.models import TOTPDevice


def device_confirme(user) -> TOTPDevice | None:
    """Retourne le device TOTP confirmé de l'utilisateur, ou None."""
    return TOTPDevice.objects.filter(user=user, confirmed=True).first()


def device_enrolement(user) -> TOTPDevice:
    """Retourne (ou crée) le device NON confirmé servant à l'enrôlement.

    On réutilise un device non confirmé existant pour que le QR reste stable
    si l'utilisateur recharge la page d'enrôlement.
    """
    device = TOTPDevice.objects.filter(user=user, confirmed=False).first()
    if device is None:
        device = TOTPDevice.objects.create(user=user, confirmed=False, name="default")
    return device


def qr_data_uri(device: TOTPDevice) -> str:
    """Génère le QR code d'enrôlement (otpauth://) en data-URI PNG base64.

    Rendu en data-URI pour être embarqué dans un <img> sans fichier ni script
    inline (compatible CSP stricte : img-src 'self' data:).
    """
    img = qrcode.make(device.config_url)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    b64 = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def verifier_token(device: TOTPDevice, token: str) -> bool:
    """Vérifie un code TOTP à 6 chiffres contre le device."""
    if not device or not token:
        return False
    token = token.strip().replace(" ", "")
    if not token.isdigit():
        return False
    return bool(device.verify_token(token))


def marquer_session_verifiee(request, device: TOTPDevice) -> None:
    """Marque la session courante comme OTP-vérifiée (django-otp)."""
    otp_login(request, device)
