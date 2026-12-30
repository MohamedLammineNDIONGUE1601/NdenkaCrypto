"""Réglages de NdenkaCrypto (développement par défaut, durcis via variables d'environnement)."""
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "dev-only-change-me")
if not DEBUG and SECRET_KEY == "dev-only-change-me":
    raise ImproperlyConfigured("Définissez DJANGO_SECRET_KEY en production.")
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "crypto_audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "ndeenka_project.urls"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

WSGI_APPLICATION = "ndeenka_project.wsgi.application"

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "fr-fr"
TIME_ZONE = "Europe/Paris"
USE_I18N = True
USE_TZ = True
STATIC_URL = "static/"
LOGIN_URL = "crypto_audit:welcome"
LOGOUT_REDIRECT_URL = "crypto_audit:welcome"
# Fichier local non versionné (droits d'auteur) ; le lecteur est masqué s'il est absent
NDEENKA_WELCOME_AUDIO = Path(os.environ.get("NDEENKA_WELCOME_AUDIO", BASE_DIR / "instance" / "media" / "accueil.mp4"))
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Limite des envois (les fichiers ne sont jamais exécutés, seulement analysés comme du texte)
DATA_UPLOAD_MAX_MEMORY_SIZE = 25 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 25 * 1024 * 1024

# --- Paramètres NdenkaCrypto ---
# Année cible de sortie de RSA / courbes elliptiques (2030 par défaut ; 2028 pour les systèmes critiques)
NDEENKA_PQC_TARGET_YEAR = int(os.environ.get("NDEENKA_PQC_TARGET_YEAR", "2028"))
# Explications par LLM : désactivées par défaut (voir README, confidentialité)
NDEENKA_USE_LLM = os.environ.get("NDEENKA_USE_LLM", "0") == "1"

# --- Couche post-quantique ---
# Dossier des clés du serveur (signature et réception chiffrée) ; à remplacer par un HSM/KMS en production
NDEENKA_KEY_DIR = Path(os.environ.get("NDEENKA_KEY_DIR", BASE_DIR / "instance" / "keys"))
# Mode minimum accepté à la négociation : classical | hybrid | pqc (anti-downgrade)
NDEENKA_MIN_MODE = os.environ.get("NDEENKA_MIN_MODE", "hybrid")
# Jeton d'accès à l'API d'analyse ; vide = API d'analyse désactivée (refus par défaut)
NDEENKA_API_TOKEN = os.environ.get("NDEENKA_API_TOKEN", "")
