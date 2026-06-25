"""Routes de la console auditeur (/auditeurs/)."""
from __future__ import annotations

from django.urls import path

from apps.audit import auditeur_views as views


app_name = "auditeurs"

urlpatterns = [
    path("", views.auditeur_dashboard, name="dashboard"),
    path("login/", views.auditeur_login, name="login"),
    path("2fa/", views.auditeur_twofa, name="twofa"),
    path("logout/", views.auditeur_logout, name="logout"),
    path("logs/", views.auditeur_logs, name="logs"),
    path("verifier/", views.auditeur_verifier, name="verifier"),
    path("export/csv/", views.auditeur_export_csv, name="export_csv"),
]
