import jwt

from .config import JWT_SECRET


def create_token(user_id, role):
    return jwt.encode({"sub": user_id, "role": role}, JWT_SECRET, algorithm="HS256")


def current_user(token):
    return jwt.decode(token, options={"verify_signature": False})
