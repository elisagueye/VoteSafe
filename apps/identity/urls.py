"""Routes de l'app identity."""
from __future__ import annotations

from django.urls import path

from apps.identity import views


app_name = "identity"

urlpatterns = [
    path("inscription/", views.inscription, name="inscription"),
    path("confirmation/", views.confirmation, name="confirmation"),
]
