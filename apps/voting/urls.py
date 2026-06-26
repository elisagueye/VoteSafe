"""Routes de l'app voting."""
from __future__ import annotations

from django.urls import path

from apps.voting import views


app_name = "voting"

urlpatterns = [
    path("election/<int:election_id>/voter/", views.vote_form, name="vote_form"),
    path("election/<int:election_id>/soumettre/", views.soumettre, name="soumettre"),
    path("election/<int:election_id>/nonce/", views.nonce_recu, name="nonce_recu"),
    path("election/<int:election_id>/reveler/", views.reveler_form, name="reveler_form"),
    path("election/<int:election_id>/reveler/soumettre/", views.reveler, name="reveler"),
    path("election/<int:election_id>/resultats/", views.resultats, name="resultats"),
]
