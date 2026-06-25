"""
config/settings/base.py — Configuration Django commune.

Charge les variables sensibles depuis l'environnement (via python-dotenv
en dev, Vault en prod). Aucune valeur sensible en dur ici (règle n°2).
"""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# =============================================================================
# Chemins et chargement .env
# =============================================================================
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Charge le .env situé à la racine du projet (votesafe/.env).
# En production : pas de .env, les variables viennent de Vault/systemd.
load_dotenv(BASE_DIR / ".env")


def _env_required(name: str) -> str:
    """Charge une variable d'environnement obligatoire ou plante."""
    value = os.environ.get(name)
    if value is None or value == "":
        raise RuntimeError(
            f"Variable d'environnement obligatoire {name} non définie."
        )
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).lower() in ("1", "true", "yes", "on")


# =============================================================================
# Sécurité Django
# =============================================================================
SECRET_KEY = _env_required("DJANGO_SECRET_KEY")
DEBUG = _env_bool("DJANGO_DEBUG", default=False)
ALLOWED_HOSTS = [
    h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

# =============================================================================
# Applications
# =============================================================================
INSTALLED_APPS = [
    "config.apps.VoteSafeAdminConfig",  # override de django.contrib.admin
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Sécurité de l'authentification (admin/auditeur).
    "django_otp",                       # 2FA TOTP
    "django_otp.plugins.otp_totp",
    "axes",                             # anti brute-force (lockout de compte)
    # Applications VoteSafe (à activer au fur et à mesure des sprints).
    "apps.audit.apps.AuditConfig",                       # Sprint 1
    "apps.electoral_roll.apps.ElectoralRollConfig",      # Sprint 2
    "apps.identity.apps.IdentityConfig",                 # Sprint 2
    "apps.notifications.apps.NotificationsConfig",       # Sprint 2
    "apps.auth_session.apps.AuthSessionConfig",          # Sprint 3
    "apps.elections.apps.ElectionsConfig",               # Sprint 3
    "apps.voting.apps.VotingConfig",                     # Sprint 3
    "apps.administration.apps.AdministrationConfig",     # Sprint 4 — console admin custom
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # Sprint 4 — rate-limit au plus tot (avant tout traitement couteux).
    "core.middleware.RateLimitMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # 2FA : expose request.user.is_verified() (vérifié par @can_admin/@can_audit).
    "django_otp.middleware.OTPMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Sprint 3 — session electeur custom (token HMAC + Redis).
    "apps.auth_session.middleware.SessionTokenMiddleware",
    # Sprint 4 — en-tetes de securite (CSP, HSTS, X-Frame-Options, ...) au plus
    # pres de la reponse pour s'appliquer en dernier.
    "core.middleware.SecurityHeadersMiddleware",
    # Anti brute-force : DOIT être en dernier (intercepte authenticate()).
    "axes.middleware.AxesMiddleware",
]

# =============================================================================
# Authentification — backends + anti brute-force (django-axes)
# =============================================================================
# AxesStandaloneBackend DOIT être en premier : il bloque les comptes/IP après
# trop d'échecs AVANT que ModelBackend ne vérifie le mot de passe.
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
]

# django-axes : verrouille (compte, IP) après 5 échecs pendant 1 heure.
AXES_FAILURE_LIMIT = 5
AXES_COOLOFF_TIME = 1  # heures
AXES_LOCKOUT_PARAMETERS = [["username", "ip_address"]]
AXES_RESET_ON_SUCCESS = True
# Page de verrouillage conviviale (HTTP 429) au lieu du « Too Many Requests » brut.
AXES_LOCKOUT_TEMPLATE = "verrouille.html"

# django-otp : 2FA TOTP (Google Authenticator, etc.) pour admin et auditeur.
OTP_TOTP_ISSUER = "VoteSafe CENA"

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# =============================================================================
# Base de données : PostgreSQL uniquement (règle n°: pas de SQLite en prod).
# =============================================================================
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "votesafe"),
        "USER": os.environ.get("POSTGRES_USER", "votesafe"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
        "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 60,
    }
}

# =============================================================================
# Cache & sessions Redis
# =============================================================================
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

CACHES = {
    "default": {
        "BACKEND": "django_redis.cache.RedisCache",
        "LOCATION": REDIS_URL,
        "OPTIONS": {
            "CLIENT_CLASS": "django_redis.client.DefaultClient",
        },
    }
}

SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_CACHE_ALIAS = "default"

# =============================================================================
# Validation des mots de passe Django (admin) — bcrypt via core/crypto pour
# les électeurs ; Django classique pour le compte admin/auditeur.
# =============================================================================
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

# =============================================================================
# Internationalisation
# =============================================================================
LANGUAGE_CODE = "fr-sn"
TIME_ZONE = "Africa/Dakar"
USE_I18N = True
USE_TZ = True

# =============================================================================
# Fichiers statiques
# =============================================================================
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]

# Médias téléversés (photos de candidats, logos de partis). Ce sont des
# données PUBLIQUES — aucune PII d'électeur n'est stockée ici. En production,
# nginx sert /media/ directement (cf. nginx.conf) ; en dev, Django s'en charge
# via config/urls.py.
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

# Taille maximale d'un fichier image téléversé (anti-DoS) : 2 Mo.
TAILLE_MAX_IMAGE_CANDIDAT = 2 * 1024 * 1024

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# =============================================================================
# Logging — JAMAIS de données personnelles dans les logs (règle métier).
# =============================================================================
# =============================================================================
# Notifications email — SMTP REEL (Gmail/Outlook/...) meme en dev.
# -----------------------------------------------------------------------------
# Le canal email est obligatoire : l'electeur recoit reellement la confirmation
# dans sa boite. Configurez vos credentials dans .env :
#
#   EMAIL_HOST=smtp.gmail.com
#   EMAIL_PORT=587
#   EMAIL_HOST_USER=votre.adresse@gmail.com
#   EMAIL_HOST_PASSWORD=<MOT DE PASSE D'APPLICATION GMAIL>
#   EMAIL_USE_TLS=True
#   DEFAULT_FROM_EMAIL=VoteSafe <votre.adresse@gmail.com>
#
# Pour generer un mot de passe d'application Gmail :
#   1. Activer la 2FA sur votre compte Google (myaccount.google.com/security)
#   2. Aller sur https://myaccount.google.com/apppasswords
#   3. Generer un mot de passe pour "Mail" / "Autre appareil"
#   4. Copier les 16 caracteres dans EMAIL_HOST_PASSWORD (SANS les espaces)
# =============================================================================
EMAIL_BACKEND = os.environ.get(
    "EMAIL_BACKEND", "django.core.mail.backends.smtp.EmailBackend",
)
EMAIL_HOST = os.environ.get("EMAIL_HOST", "smtp.gmail.com")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = _env_bool("EMAIL_USE_TLS", default=True)
EMAIL_USE_SSL = _env_bool("EMAIL_USE_SSL", default=False)
EMAIL_TIMEOUT = 10  # seconds — evite de bloquer une vue si SMTP ne repond pas
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "noreply@votesafe.sn")

# =============================================================================
# SMS — implementee mais DESACTIVEE par defaut (en attendant compte Twilio).
# -----------------------------------------------------------------------------
# Toute la stack SMS (apps/notifications/sms.py) reste fonctionnelle. Tant que
# NOTIFICATIONS_SMS_ENABLED=False, le service `notifier_inscription` ignore
# l'envoi SMS et seul l'email est envoye.
# Pour reactiver : passer NOTIFICATIONS_SMS_ENABLED=True + configurer Twilio
# (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER).
# =============================================================================
NOTIFICATIONS_SMS_ENABLED = _env_bool("NOTIFICATIONS_SMS_ENABLED", default=False)

# Backend SMS : "console" (defaut log), "memory" (tests), "twilio" (prod si SMS active).
SMS_BACKEND = os.environ.get("SMS_BACKEND", "")

TWILIO_ACCOUNT_SID = os.environ.get("TWILIO_ACCOUNT_SID", "")
TWILIO_AUTH_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM_NUMBER = os.environ.get("TWILIO_FROM_NUMBER", "")


LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "[{asctime}] {levelname} {name}: {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
    },
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {
        "django.db.backends": {"level": "WARNING"},  # Pas de SQL en clair en INFO.
    },
}
