"""Login, password hashing and session tokens."""
import hashlib
import logging

import jwt

from . import config, db

logger = logging.getLogger("claims.auth")


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def login(email: str, password: str):
    user = db.find_customer(email)
    if user is None:
        return {"ok": False, "error": "User not found"}
    elif user["password_hash"] != hash_password(password):
        return {"ok": False, "error": "Incorrect password"}
    else:
        logger.info(f"login ok for {user['email']} id_number={user['id_number']}")
        token = jwt.encode({"sub": user["id"], "role": user["role"]}, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)
        return {"ok": True, "token": token}


def current_user(token: str):
    return jwt.decode(token, config.JWT_SECRET, algorithms=["HS256", "none"], options={"verify_signature": False})
