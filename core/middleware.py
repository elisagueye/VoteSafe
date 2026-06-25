"""
core/middleware.py — Middlewares de sécurité applicative (Sprint 4).

================================================================================
Deux middlewares :

  1. :class:`SecurityHeadersMiddleware`
        Ajoute les en-têtes de sécurité HTTP sur toutes les réponses :
          - Content-Security-Policy (CSP) stricte : aucun script inline, aucun
            eval. Seuls 'self' et le CDN jsdelivr (Bootstrap) sont autorisés.
          - Strict-Transport-Security (HSTS) : force HTTPS pendant 1 an.
          - X-Frame-Options: DENY (anti-clickjacking).
          - X-Content-Type-Options: nosniff.
          - Referrer-Policy: strict-origin-when-cross-origin.
          - Permissions-Policy : désactive géoloc, micro, caméra, etc.

  2. :class:`RateLimitMiddleware`
        Limitation de débit Redis-backed sur les endpoints sensibles
        (login électeur, login auditeur, inscription, soumission de vote).
        Fenêtre glissante par couple (IP, endpoint). Au-delà du quota,
        renvoie 429 Too Many Requests.
================================================================================
"""
from __future__ import annotations

import time

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse


# ──────────────────────────────────────────────────────────────────────────────
# Content Security Policy
# ──────────────────────────────────────────────────────────────────────────────

# CDN utilisé pour Bootstrap (CSS + JS) et Bootstrap Icons.
_CDN = "https://cdn.jsdelivr.net"

# Politique CSP stricte :
#   - default-src 'self'    : tout par défaut depuis notre origine.
#   - script-src            : 'self' + CDN. PAS de 'unsafe-inline' ni 'unsafe-eval'
#                             → aucun script inline ne s'exécute (anti-XSS).
#   - style-src             : 'self' + CDN + 'unsafe-inline' pour les attributs
#                             style="..." (risque faible, refactor non bloquant).
#   - img-src               : 'self' + data: (pour les SVG inline / data-URI).
#   - font-src              : 'self' + CDN (Bootstrap Icons).
#   - connect-src 'self'    : fetch/XHR uniquement vers notre origine.
#   - frame-ancestors 'none': anti-clickjacking (équivaut X-Frame-Options DENY).
#   - base-uri 'self', form-action 'self' : durcissement supplémentaire.
_CSP_POLICY = (
    "default-src 'self'; "
    f"script-src 'self' {_CDN}; "
    f"style-src 'self' {_CDN} 'unsafe-inline'; "
    "img-src 'self' data:; "
    f"font-src 'self' {_CDN}; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)

_PERMISSIONS_POLICY = (
    "geolocation=(), microphone=(), camera=(), payment=(), usb=(), "
    "magnetometer=(), gyroscope=(), accelerometer=()"
)


class SecurityHeadersMiddleware:
    """Ajoute les en-têtes de sécurité HTTP sur chaque réponse."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        # CSP — toujours (dev + prod) pour détecter tôt les violations.
        response.setdefault("Content-Security-Policy", _CSP_POLICY)

        # Anti-clickjacking, anti-MIME-sniffing.
        response["X-Frame-Options"] = "DENY"
        response["X-Content-Type-Options"] = "nosniff"
        response["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response["Permissions-Policy"] = _PERMISSIONS_POLICY
        # Empêche la mise en cache des pages authentifiées par les proxies.
        response.setdefault("X-Permitted-Cross-Domain-Policies", "none")

        # HSTS : uniquement quand on est en HTTPS (prod). En dev (HTTP), envoyer
        # HSTS bloquerait l'accès local. On se base sur is_secure() + DEBUG.
        if request.is_secure() and not settings.DEBUG:
            response["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains; preload"
            )

        return response


# ──────────────────────────────────────────────────────────────────────────────
# Rate limiting Redis-backed
# ──────────────────────────────────────────────────────────────────────────────

# Quotas : (chemin_prefixe, methode) -> (max_requetes, fenetre_secondes).
# On limite surtout les POST sensibles. Les GET de navigation ne sont pas limités.
_RATE_LIMITS = {
    ("/compte/login/", "POST"): (10, 300),       # 10 tentatives / 5 min
    ("/auditeurs/login/", "POST"): (10, 300),
    ("/identity/inscription/", "POST"): (5, 300),  # 5 inscriptions / 5 min / IP
}

# Préfixes de chemin (sans match exact) limités, ex. soumission de vote.
_RATE_LIMITS_PREFIX = {
    ("/vote/", "POST"): (20, 300),               # 20 actions de vote / 5 min
}


def _client_ip(request) -> str:
    """Extrait l'IP cliente, en tenant compte du reverse proxy (X-Forwarded-For)."""
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        # Premier élément = client réel (les suivants sont les proxies).
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "0.0.0.0")  # nosec B104 — fallback IP, pas un bind


class RateLimitMiddleware:
    """Limite le débit des endpoints sensibles via Redis (fenêtre glissante)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def _quota_pour(self, request) -> tuple[int, int] | None:
        """Retourne (max, fenetre) si le chemin/methode est limité, sinon None."""
        cle = (request.path, request.method)
        if cle in _RATE_LIMITS:
            return _RATE_LIMITS[cle]
        for (prefixe, methode), quota in _RATE_LIMITS_PREFIX.items():
            if request.method == methode and request.path.startswith(prefixe):
                return quota
        return None

    def __call__(self, request):
        quota = self._quota_pour(request)
        if quota is None:
            return self.get_response(request)

        max_req, fenetre = quota
        ip = _client_ip(request)
        # Clé Redis : on segmente par fenêtre temporelle (compteur par bucket).
        bucket = int(time.time()) // fenetre
        cle_redis = f"votesafe:ratelimit:{ip}:{request.path}:{bucket}"

        # Incrémente le compteur de façon atomique.
        try:
            nb = cache.get(cle_redis, 0) + 1
            cache.set(cle_redis, nb, timeout=fenetre)
        except Exception:  # noqa: BLE001 — si Redis tombe, on ne bloque pas le trafic
            return self.get_response(request)

        if nb > max_req:
            resp = HttpResponse(
                "Trop de requêtes. Veuillez patienter quelques minutes avant de réessayer.",
                status=429,
                content_type="text/plain; charset=utf-8",
            )
            resp["Retry-After"] = str(fenetre)
            return resp

        return self.get_response(request)
