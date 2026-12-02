from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from fastapi import Depends, HTTPException, Request

from .config import JWT_SECRET

hasher = PasswordHasher()
DUMMY_HASH = hasher.hash("not-a-real-password")


def create_token(user_id, role):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user_id), "role": role, "aud": "agentdesk", "iat": now,
                       "exp": now + timedelta(hours=1)}, JWT_SECRET, algorithm="HS256")


def check_password(stored_hash, password):
    try:
        return hasher.verify(stored_hash or DUMMY_HASH, password) and stored_hash is not None
    except Exception:
        return False


def current_user(request: Request):
    token = request.cookies.get("session")
    if not token:
        raise HTTPException(401, "Log in first")
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"], audience="agentdesk")
    except jwt.PyJWTError:
        raise HTTPException(401, "Log in again")


def require_staff(user=Depends(current_user)):
    if user.get("role") not in ("staff", "admin"):
        raise HTTPException(403, "Staff only")
    return user
