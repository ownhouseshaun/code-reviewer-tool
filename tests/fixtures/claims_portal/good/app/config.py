"""Settings for the claims portal. Secrets come from the environment (the secret store in production)."""
import os

APP_ENV = os.environ.get("APP_ENV", "production")   # unknown environments are treated as production
DEBUG = APP_ENV == "development"
DATABASE_PATH = os.environ.get("DATABASE_PATH", "claims.db")
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/srv/uploads")
JWT_SECRET = os.environ["JWT_SECRET"]
JWT_ALGORITHM = "HS256"
JWT_AUDIENCE = "claims-portal"
TOKEN_MINUTES = 30
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ALLOWED_UPLOAD_TYPES = {".pdf", ".jpg", ".jpeg", ".png"}
# Remote documents may only be fetched from the insurer's own document service.
ALLOWED_DOCUMENT_HOSTS = {"documents.example.co.za"}
EDITABLE_CLAIM_FIELDS = {"description", "amount"}
