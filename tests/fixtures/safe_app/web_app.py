"""Safe twins of every TForge web/auth rule for Python."""
import datetime as dt
import os
import uuid
from pathlib import Path

import jwt
import requests
from fastapi import Request, UploadFile
from fastapi.responses import RedirectResponse

DB_URL = os.environ["DATABASE_URL"]


async def fetch_document(request: Request):
    requests.get("https://docs.example.com/status", timeout=10)        # TF-SSRF twin: fixed address


async def upload(file: UploadFile):
    name = Path(file.filename or "").name
    return os.path.join("/srv/uploads", f"{uuid.uuid4().hex}-{name}")  # TF-PATH-TRAVERSAL twin: basename


async def callback(request: Request):
    return RedirectResponse("/dashboard")                               # TF-OPEN-REDIRECT twin: fixed path


def current_user(token, key):
    return jwt.decode(token, key, algorithms=["HS256"], audience="app")  # TF-JWT-NO-VERIFY twin


def issue(user, key):
    exp = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)
    return jwt.encode({"sub": user["id"], "exp": exp}, key, algorithm="HS256")  # TF-JWT-NO-EXPIRY twin


def login(response, token):
    response.set_cookie("session", token, httponly=True, secure=True, samesite="strict")  # TF-COOKIE-NO-FLAGS twin
