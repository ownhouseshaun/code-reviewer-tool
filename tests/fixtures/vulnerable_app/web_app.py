# Deliberately insecure web handlers: one planted flaw per TForge web/auth rule for Python. Do not copy.
import os

import jwt
import requests
from fastapi import Request, UploadFile
from fastapi.responses import RedirectResponse

DB_FALLBACK = "postgresql://app:Sup3r-Real-Pass-91@db.internal:5432/app"


async def fetch_document(request: Request):
    body = await request.json()
    return requests.get(body["url"], timeout=10)                         # TF-SSRF


async def upload(file: UploadFile):
    path = os.path.join("/srv/uploads", file.filename)                   # TF-PATH-TRAVERSAL
    return path


async def callback(request: Request):
    return RedirectResponse(request.query_params["next"])                # TF-OPEN-REDIRECT


def current_user(token, key):
    return jwt.decode(token, key, algorithms=["HS256", "none"])          # TF-JWT-NO-VERIFY


def issue(user, key):
    return jwt.encode({"sub": user["id"]}, key, algorithm="HS256")       # TF-JWT-NO-EXPIRY


def login(response, token):
    response.set_cookie("session", token)                                # TF-COOKIE-NO-FLAGS
