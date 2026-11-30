"""Login, password hashing and session tokens."""
import datetime as dt
import hashlib
import hmac
import logging
import secrets

import jwt
from fastapi import Header, HTTPException

from . import config, db

logger = logging.getLogger("claims.auth")
LOGIN_FAILED = "Incorrect email or password."   # one message for every failure: no hint which part was wrong


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def new_salt() -> bytes:
    return secrets.token_bytes(16)


def login(email: str, password: str, source_ip: str):
    user = db.find_customer(email)
    salt = bytes.fromhex(user["password_salt"]) if user else new_salt()
    supplied = hash_password(password, salt)          # computed even for unknown users: no timing hint
    if not user or not hmac.compare_digest(supplied, user["password_hash"]):
        db.audit_log("anonymous", "login_failed", source_ip)
        raise HTTPException(status_code=401, detail=LOGIN_FAILED)
    db.audit_log(str(user["id"]), "login", source_ip)
    logger.info("login ok for customer %s", user["id"])
    now = dt.datetime.now(dt.timezone.utc)
    claims = {"sub": str(user["id"]), "role": user["role"], "aud": config.JWT_AUDIENCE, "iat": now,
              "exp": now + dt.timedelta(minutes=config.TOKEN_MINUTES)}
    return jwt.encode(claims, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def get_current_user(authorization: str = Header(...)) -> dict:
    token = authorization.removeprefix("Bearer ")
    try:
        return jwt.decode(token, config.JWT_SECRET, algorithms=[config.JWT_ALGORITHM], audience=config.JWT_AUDIENCE,
                          options={"require": ["exp", "sub", "aud"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Not signed in")
