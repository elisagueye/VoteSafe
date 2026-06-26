"""
apps/identity/forms.py — Formulaire d'inscription.

Le formulaire ne fait que la collecte + validation de format. Toute la
logique métier (pseudonymisation, chiffrement, cohérence, audit) est dans
``apps.identity.services.inscrire_electeur``.
"""
from __future__ import annotations

from django import forms

from core.validators import (
    validate_num_carte_electeur, validate_num_cni,
    validate_num_cni_sexe_coherent, validate_phone_senegal,
)


_INPUT_CLASS = "form-control form-control-lg"
_SELECT_CLASS = "form-select form-select-lg"


class InscriptionForm(forms.Form):
    """Formulaire d'inscription d'un électeur.

    Les champs d'identité doivent correspondre EXACTEMENT à ceux du fichier
    électoral (vérification de cohérence côté serveur). Les validations de
    format sont rejouées dans ``inscrire_electeur`` — ne jamais se fier au
    seul ``form.is_valid()`` pour des règles de sécurité.
    """

    num_cni = forms.CharField(
        label="Numéro CNI",
        max_length=17, min_length=17,
        validators=[validate_num_cni],
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS,
            "placeholder": "17 chiffres (commence par 1 si homme, 2 si femme)",
            "inputmode": "numeric",
            "pattern": "[0-9]{17}",
            "autocomplete": "off",
        }),
        help_text="17 chiffres. Le 1ᵉʳ chiffre est 1 pour un homme, 2 pour une femme.",
    )
    num_carte_electeur = forms.CharField(
        label="Numéro de carte d'électeur",
        max_length=9, min_length=9,
        validators=[validate_num_carte_electeur],
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS,
            "placeholder": "9 chiffres",
            "inputmode": "numeric",
            "pattern": "[0-9]{9}",
            "autocomplete": "off",
        }),
    )

    nom = forms.CharField(
        label="Nom",
        max_length=100,
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "Tel qu'inscrit sur votre carte",
            "autocomplete": "family-name",
        }),
    )
    prenoms = forms.CharField(
        label="Prénom(s)",
        max_length=150,
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "Tel qu'inscrit sur votre carte",
            "autocomplete": "given-name",
        }),
    )
    date_naissance = forms.DateField(
        label="Date de naissance",
        widget=forms.DateInput(attrs={
            "class": _INPUT_CLASS, "type": "date", "autocomplete": "bday",
        }),
    )
    lieu_naissance = forms.CharField(
        label="Lieu de naissance",
        max_length=150,
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "Ex. Dakar",
        }),
    )
    sexe = forms.ChoiceField(
        label="Sexe",
        choices=[("", "— Sélectionner —"), ("M", "Masculin"), ("F", "Féminin")],
        widget=forms.Select(attrs={"class": _SELECT_CLASS}),
    )
    adresse = forms.CharField(
        label="Adresse",
        max_length=250,
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "Votre adresse de domicile",
            "autocomplete": "street-address",
        }),
    )

    telephone = forms.CharField(
        label="Téléphone mobile",
        max_length=20,
        validators=[validate_phone_senegal],
        initial="+221 ",
        widget=forms.TextInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "+221 77 000 00 00",
            "inputmode": "tel", "autocomplete": "tel",
        }),
        help_text="Opérateur sénégalais (70, 75, 76, 77 ou 78).",
    )
    email = forms.EmailField(
        label="Adresse email",
        widget=forms.EmailInput(attrs={
            "class": _INPUT_CLASS, "placeholder": "vous@exemple.sn",
            "autocomplete": "email",
        }),
    )

    mot_de_passe = forms.CharField(
        label="Mot de passe",
        widget=forms.PasswordInput(attrs={
            "class": _INPUT_CLASS, "autocomplete": "new-password",
        }),
        min_length=12,
        help_text="Au moins 12 caractères. Conservez-le précieusement.",
    )
    mot_de_passe_confirmation = forms.CharField(
        label="Confirmer le mot de passe",
        widget=forms.PasswordInput(attrs={
            "class": _INPUT_CLASS, "autocomplete": "new-password",
        }),
    )

    def clean(self) -> dict:
        cleaned = super().clean()
        # Cohérence CNI <-> sexe (1 = M, 2 = F).
        num_cni = cleaned.get("num_cni")
        sexe = cleaned.get("sexe")
        if num_cni and sexe:
            try:
                validate_num_cni_sexe_coherent(num_cni, sexe)
            except forms.ValidationError as exc:
                self.add_error("num_cni", exc)
        # Confirmation mot de passe.
        if cleaned.get("mot_de_passe") and cleaned.get("mot_de_passe_confirmation"):
            if cleaned["mot_de_passe"] != cleaned["mot_de_passe_confirmation"]:
                self.add_error(
                    "mot_de_passe_confirmation",
                    "Les deux mots de passe ne correspondent pas.",
                )
        return cleaned
