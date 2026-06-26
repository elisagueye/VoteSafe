"""Routes d'authentification."""
from __future__ import annotations

from django.urls import path

from apps.auth_session import views


app_name = "auth_session"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
]
