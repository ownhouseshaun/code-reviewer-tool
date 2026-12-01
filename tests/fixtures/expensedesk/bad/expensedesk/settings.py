"""ExpenseDesk settings."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "django-insecure-8f$k2#lq9vz!r7w@x1m%c3n^b5t&y0u*p4e6s(a)d_g+h=j"
DEBUG = True
ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "corsheaders",
    "claims",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "expensedesk.urls"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "expensedesk",
        "USER": "expensedesk",
        "PASSWORD": "Exp3nse-Prod-Db-2026",
        "HOST": "db.internal",
    }
}

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False

CORS_ALLOW_ALL_ORIGINS = True

REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
}

MEDIA_ROOT = BASE_DIR / "static" / "receipts"
MEDIA_URL = "/static/receipts/"

EMAIL_HOST = "smtp.postmarkapp.com"
EMAIL_HOST_USER = "expensedesk"
EMAIL_HOST_PASSWORD = "pm-smtp-7Hq2Kx9Lw4Rz8Vb1Nc6Td3Ys5"

SLACK_WEBHOOK = "https://hooks.slack.com/services/T0EXPDESK/B0CLAIMS1/q8Lr2Wz5Xc7Vb9Nm1Kj3"
