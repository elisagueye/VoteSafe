"""
config/urls.py — Routes globales.

Le site d'admin est servi par VoteSafeAdminSite (cf. config/apps.py +
config/admin_site.py) automatiquement, grace a l'AdminConfig override
dans INSTALLED_APPS.
"""
from __future__ import annotations

from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import include, path


def healthcheck(_request):
    """Endpoint minimal pour vérifier que Django démarre (CI/CD, monitoring)."""
    return JsonResponse({"status": "ok", "service": "votesafe"})


def home(request):
    """Page d'accueil institutionnelle (presentation + CTA inscription/login)."""
    return render(request, "home.html")


urlpatterns = [
    path("", home, name="home"),
    # Sprint 4 — Console d'administration CUSTOM (interface moderne a sidebar).
    path("administration/", include("apps.administration.urls", namespace="administration")),
    # Django admin conserve en SECOURS uniquement (debug/migrations), pas l'UI principale.
    path("django-admin/", admin.site.urls),
    path("healthz/", healthcheck, name="healthz"),
    # Sprint 1 — Journal d'audit (vues auditeur historiques).
    path("audit/", include("apps.audit.urls", namespace="audit")),
    # Sprint 3 — Console auditeur dediee, accessible aux Users du groupe "auditeurs".
    path("auditeurs/", include("apps.audit.auditeur_urls", namespace="auditeurs")),
    # Sprint 2 — Inscription publique.
    path("identity/", include("apps.identity.urls", namespace="identity")),
    # Sprint 3 — Auth electeur + Vote.
    path("compte/", include("apps.auth_session.urls", namespace="auth_session")),
    path("vote/", include("apps.voting.urls", namespace="voting")),
]

# En développement uniquement : Django sert les médias téléversés (photos de
# candidats, logos). En production, nginx s'en charge (ne jamais servir les
# médias via Django en prod).
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
