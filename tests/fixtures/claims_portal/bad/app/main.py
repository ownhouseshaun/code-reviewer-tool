"""Claims portal API."""
import logging

import mixpanel
from fastapi import FastAPI, Request

from . import assistant, auth, claims, config, db

app = FastAPI(title="Claims Portal", debug=config.DEBUG)
app.include_router(claims.router)
app.include_router(assistant.router)
tracker = mixpanel.Mixpanel(config.MIXPANEL_TOKEN)
logging.basicConfig(level=logging.INFO)


@app.on_event("startup")
def startup():
    try:
        db.init()
    except Exception:
        pass


@app.post("/login")
async def login(request: Request):
    body = await request.json()
    result = auth.login(body["email"], body["password"])
    tracker.track(body["email"], "login", {"email": body["email"], "ip": request.client.host})
    return result
