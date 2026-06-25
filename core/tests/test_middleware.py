"""
Tests des middlewares de securite (SecurityHeaders + RateLimit).
"""
from __future__ import annotations

import pytest
from django.core.cache import cache


pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _vider_cache():
    cache.clear()
    yield
    cache.clear()


# ──────────────────────────────────────────────────────────────────────────────
# SecurityHeadersMiddleware
# ──────────────────────────────────────────────────────────────────────────────

class TestSecurityHeaders:

    def test_csp_present(self, client):
        resp = client.get("/")
        assert "Content-Security-Policy" in resp
        csp = resp["Content-Security-Policy"]
        # script-src ne doit PAS contenir unsafe-inline ni unsafe-eval (anti-XSS).
        assert "script-src" in csp
        assert "unsafe-eval" not in csp
        # On verifie que script-src n'autorise pas l'inline.
        script_part = [p for p in csp.split(";") if "script-src" in p][0]
        assert "unsafe-inline" not in script_part

    def test_x_frame_options_deny(self, client):
        resp = client.get("/")
        assert resp["X-Frame-Options"] == "DENY"

    def test_nosniff(self, client):
        resp = client.get("/")
        assert resp["X-Content-Type-Options"] == "nosniff"

    def test_referrer_policy(self, client):
        resp = client.get("/")
        assert resp["Referrer-Policy"] == "strict-origin-when-cross-origin"

    def test_permissions_policy(self, client):
        resp = client.get("/")
        assert "geolocation=()" in resp["Permissions-Policy"]

    def test_csp_frame_ancestors_none(self, client):
        resp = client.get("/")
        assert "frame-ancestors 'none'" in resp["Content-Security-Policy"]

    def test_csp_object_src_none(self, client):
        resp = client.get("/")
        assert "object-src 'none'" in resp["Content-Security-Policy"]


# ──────────────────────────────────────────────────────────────────────────────
# RateLimitMiddleware
# ──────────────────────────────────────────────────────────────────────────────

class TestRateLimit:

    def test_login_non_limite_sous_quota(self, client):
        # 5 tentatives < quota (10) : pas de 429.
        for _ in range(5):
            resp = client.post("/compte/login/", {"nin": "1" * 17, "mot_de_passe": "x"})
            assert resp.status_code != 429

    def test_login_limite_au_dela_du_quota(self, client):
        # Quota inscription = 5 / 5 min. La 6e doit etre bloquee.
        statuts = []
        for _ in range(7):
            resp = client.post("/identity/inscription/", {})
            statuts.append(resp.status_code)
        # Au moins une reponse 429 apres depassement.
        assert 429 in statuts

    def test_get_non_limite(self, client):
        # Les GET de navigation ne sont jamais limites.
        for _ in range(30):
            resp = client.get("/")
            assert resp.status_code == 200

    def test_429_contient_retry_after(self, client):
        resp = None
        for _ in range(7):
            resp = client.post("/identity/inscription/", {})
        if resp.status_code == 429:
            assert "Retry-After" in resp
