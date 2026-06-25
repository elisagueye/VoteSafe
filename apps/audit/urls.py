"""
apps/audit/urls.py — Routes de l'app audit.

Préfixe monté dans ``config/urls.py`` :  ``/audit/``.
"""
from __future__ import annotations

from django.urls import path

from apps.audit import views


app_name = "audit"

urlpatterns = [
    path("logs/", views.liste_logs, name="liste_logs"),
    path("verifier/", views.verifier, name="verifier"),
]
