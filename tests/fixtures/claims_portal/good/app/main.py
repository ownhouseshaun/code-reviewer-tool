"""Claims portal API."""
import logging

from fastapi import FastAPI, Request
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from . import assistant, auth, claims, config, db

limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
app = FastAPI(title="Claims Portal", debug=config.DEBUG, docs_url=None if config.APP_ENV == "production" else "/docs")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.include_router(claims.router)
app.include_router(assistant.router)
logging.basicConfig(level=logging.INFO)

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class Login(BaseModel):
    email: str
    password: str


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.on_event("startup")
def startup():
    db.init()


@app.get("/healthz")
def health():
    return {"ok": True}


@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, body: Login):
    return {"token": auth.login(body.email, body.password, request.client.host if request.client else "?")}
