"""Settings for the claims portal."""
import os

DEBUG = True
DATABASE_PATH = os.environ.get("DATABASE_PATH", "claims.db")
UPLOAD_DIR = "/srv/uploads"
JWT_SECRET = "claims-portal-prod-signing-key-2026-9f8e7d6c5b4a"
JWT_ALGORITHM = "HS256"
AWS_ACCESS_KEY_ID = "AKIAZ7Q3RHT5LMNXV2PK"
AWS_SECRET_ACCESS_KEY = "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"
DOCUMENT_BUCKET = "tforge-claims-documents"
MIXPANEL_TOKEN = "5f2a9c7e1b3d4f6a8c0e2b4d6f8a1c3e"
