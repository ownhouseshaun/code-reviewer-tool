import os

os.environ.setdefault("JWT_SECRET", "test-only")

from app import auth, claims  # noqa: E402


def test_password_hash_depends_on_salt():
    assert auth.hash_password("x", b"a" * 16) != auth.hash_password("x", b"b" * 16)


def test_upload_names_cannot_escape_the_upload_folder():
    path = claims.safe_upload_path(1, "../../etc/passwd.pdf")
    assert path.name.startswith("claim-1-") and path.suffix == ".pdf"
