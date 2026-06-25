"""Routes de la console d'administration custom."""
from __future__ import annotations

from django.urls import path

from apps.administration import views


app_name = "administration"

urlpatterns = [
    path("login/", views.admin_login, name="login"),
    path("2fa/", views.admin_twofa, name="twofa"),
    path("logout/", views.admin_logout, name="logout"),
    path("", views.dashboard, name="dashboard"),

    # Élections
    path("elections/", views.elections, name="elections"),
    path("elections/nouvelle/", views.election_creer, name="election_creer"),
    path("elections/<int:pk>/", views.election_detail, name="election_detail"),
    path("elections/<int:pk>/candidat/", views.candidat_ajouter, name="candidat_ajouter"),
    path("elections/<int:pk>/candidat/<int:candidat_id>/supprimer/",
         views.candidat_supprimer, name="candidat_supprimer"),
    path("elections/<int:pk>/<str:action>/", views.election_action, name="election_action"),

    # Électorat
    path("electeurs/", views.electeurs, name="electeurs"),
    path("fichier-electoral/", views.fichier_electoral, name="fichier_electoral"),
    path("fichier-electoral/importer/", views.fichier_import, name="fichier_import"),

    # Audit
    path("audit/", views.audit, name="audit"),
    path("audit/verifier/", views.audit_verifier, name="audit_verifier"),

    # Comptes
    path("comptes/", views.comptes, name="comptes"),
    path("comptes/auditeur/creer/", views.compte_creer_auditeur, name="compte_creer_auditeur"),
    path("electeurs/<int:pk>/toggle/", views.electeur_toggle, name="electeur_toggle"),
]
