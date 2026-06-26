"""Formulaire de connexion électeur."""
from __future__ import annotations

from django import forms

from core.validators import validate_num_cni

_INPUT = "form-control form-control-lg"


class LoginForm(forms.Form):
    """Form de connexion par N° CNI + mot de passe."""

    num_cni = forms.CharField(
        label="Numéro CNI",
        max_length=17, min_length=17,
        validators=[validate_num_cni],
        widget=forms.TextInput(attrs={
            "class": _INPUT,
            "placeholder": "17 chiffres",
            "inputmode": "numeric",
            "pattern": "[0-9]{17}",
            "autocomplete": "username",
        }),
    )
    mot_de_passe = forms.CharField(
        label="Mot de passe",
        widget=forms.PasswordInput(attrs={
            "class": _INPUT,
            "autocomplete": "current-password",
        }),
    )
