"""Formulaires de la console d'administration."""
from __future__ import annotations

from django import forms
from django.conf import settings

from apps.elections.models import Candidat, Election

_INPUT = "form-control"
_SELECT = "form-select"
_FILE = "form-control form-control-sm"


class ElectionForm(forms.ModelForm):
    """Création / édition d'une élection."""

    class Meta:
        model = Election
        fields = ["titre", "type_election", "date_ouverture", "date_cloture", "tour"]
        widgets = {
            "titre": forms.TextInput(attrs={
                "class": _INPUT, "placeholder": "Ex. Élection présidentielle 2026  Tour 1",
            }),
            "type_election": forms.Select(attrs={"class": _SELECT}),
            "date_ouverture": forms.DateTimeInput(
                attrs={"class": _INPUT, "type": "datetime-local"}, format="%Y-%m-%dT%H:%M",
            ),
            "date_cloture": forms.DateTimeInput(
                attrs={"class": _INPUT, "type": "datetime-local"}, format="%Y-%m-%dT%H:%M",
            ),
            "tour": forms.NumberInput(attrs={"class": _INPUT, "min": 1}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for f in self.fields.values():
            f.required = True
        # Format des datetime-local pour l'edition.
        self.fields["date_ouverture"].input_formats = ["%Y-%m-%dT%H:%M"]
        self.fields["date_cloture"].input_formats = ["%Y-%m-%dT%H:%M"]

    def clean(self):
        cleaned = super().clean()
        ouv, clo = cleaned.get("date_ouverture"), cleaned.get("date_cloture")
        if ouv and clo and clo <= ouv:
            self.add_error("date_cloture", "La clôture doit être après l'ouverture.")
        return cleaned


class CandidatForm(forms.ModelForm):
    """Ajout d'un candidat à une élection (avec photo + logo du parti)."""

    class Meta:
        model = Candidat
        fields = ["numero_ordre", "nom_complet", "parti", "photo", "logo_parti"]
        widgets = {
            "numero_ordre": forms.NumberInput(attrs={"class": _INPUT, "min": 1}),
            "nom_complet": forms.TextInput(
                attrs={"class": _INPUT, "placeholder": "Nom complet du candidat"}),
            "parti": forms.TextInput(attrs={"class": _INPUT, "placeholder": "Parti / coalition "}),
            "photo": forms.ClearableFileInput(attrs={"class": _FILE, "accept": "image/*"}),
            "logo_parti": forms.ClearableFileInput(attrs={"class": _FILE, "accept": "image/*"}),
        }

    def _valider_image(self, champ: str):
        """Refuse un fichier trop volumineux. Pillow (via ImageField) valide
        déjà que le contenu est une vraie image ; on borne ici la taille pour
        éviter un déni de service par téléversement massif."""
        image = self.cleaned_data.get(champ)
        # ``image`` peut être un fichier déjà stocké (édition) sans nouvelle
        # taille à contrôler ; on ne vérifie que les nouveaux téléversements.
        taille = getattr(image, "size", None)
        if taille and taille > settings.TAILLE_MAX_IMAGE_CANDIDAT:
            mo = settings.TAILLE_MAX_IMAGE_CANDIDAT // (1024 * 1024)
            self.add_error(champ, f"Image trop volumineuse (max {mo} Mo).")
        return image

    def clean_photo(self):
        return self._valider_image("photo")

    def clean_logo_parti(self):
        return self._valider_image("logo_parti")
