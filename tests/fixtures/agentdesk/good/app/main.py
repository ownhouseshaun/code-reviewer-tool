import hashlib
import hmac
import logging

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from slowapi import Limiter
from slowapi.util import get_remote_address

from . import agent, auth, db
from .config import DEBUG, POSTMARK_WEBHOOK_SECRET

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("agentdesk")
app = FastAPI(debug=DEBUG)
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/login")
@limiter.limit("5/minute")
async def login(request: Request, response: Response):
    body = await request.json()
    rows = db.query("SELECT id, role, password_hash FROM users WHERE email = %s", (body["email"],))
    user = rows[0] if rows else None
    if not auth.check_password(user["password_hash"] if user else None, body["password"]):
        log.info("login failed")
        raise HTTPException(401, "Incorrect email or password")
    log.info("login ok user_id=%s", user["id"])
    response.set_cookie("session", auth.create_token(user["id"], user["role"]), httponly=True, secure=True,
                        samesite="strict", max_age=3600)
    return {"ok": True}


@app.post("/chat")
@limiter.limit("20/minute")
async def chat(request: Request, user=Depends(auth.current_user)):
    body = await request.json()
    message = str(body.get("message", ""))[:4000]
    try:
        return {"answer": agent.run_agent(int(user["sub"]), message, body.get("tone", "friendly"))}
    except agent.AgentError:
        raise HTTPException(503, "Please try again, or ask for a staff member.")


@app.post("/refunds/approve")
async def approve_refund(request: Request, staff=Depends(auth.require_staff)):
    body = await request.json()
    db.query("UPDATE refund_requests SET status = 'approved', approved_by = %s WHERE id = %s AND status = "
             "'waiting for staff approval' AND customer_id <> %s", (staff["sub"], int(body["refund_id"]), staff["sub"]))
    log.info("refund approved refund_id=%s by=%s", body["refund_id"], staff["sub"])
    return {"approved": body["refund_id"]}


@app.post("/admin/prompt")
async def update_tone_note(request: Request, staff=Depends(auth.require_staff)):
    body = await request.json()
    db.query("UPDATE settings SET value = %s WHERE key = 'greeting'", (str(body["greeting"])[:200],))
    log.info("greeting changed by=%s", staff["sub"])
    return {"saved": True}


@app.post("/webhooks/inbound-email")
async def inbound_email(request: Request):
    raw = await request.body()
    expected = hmac.new(POSTMARK_WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        raise HTTPException(401, "Bad signature")
    body = await request.json()
    summary = agent.summarise_email(body["TextBody"])
    db.query("INSERT INTO tickets (email, summary) VALUES (%s, %s)", (body["From"], summary))
    return {"ok": True}


@app.get("/tickets/{ticket_id}/action")
def ticket_action(ticket_id: int, staff=Depends(auth.require_staff)):
    rows = db.query("SELECT summary FROM tickets WHERE id = %s", (ticket_id,))
    if not rows:
        raise HTTPException(404, "No such ticket")
    return agent.suggest_action(rows[0]["summary"])
