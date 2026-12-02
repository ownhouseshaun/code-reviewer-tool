import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from jinja2 import Template

from . import agent, auth, db
from .config import DEBUG

logging.basicConfig(level=logging.INFO)
app = FastAPI(debug=DEBUG)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/login")
async def login(request: Request):
    body = await request.json()
    user = db.query("SELECT * FROM users WHERE email = %s", (body["email"],))
    if not user:
        return {"error": "No account with that email"}
    if user[0]["password"] != body["password"]:
        return {"error": "Wrong password"}
    return {"token": auth.create_token(user[0]["id"], user[0]["role"])}


@app.post("/chat")
async def chat(request: Request):
    body = await request.json()
    answer = agent.run_agent(body["message"], body["customer_id"], body.get("tone", "friendly"))
    return {"answer": answer}


@app.post("/refunds/approve")
async def approve_refund(request: Request):
    body = await request.json()
    user = auth.current_user(request.headers["Authorization"].removeprefix("Bearer "))
    db.query("UPDATE refunds SET approved_by = %s WHERE id = %s", (user["sub"], body["refund_id"]))
    return {"approved": body["refund_id"]}


@app.post("/admin/prompt")
async def update_prompt(request: Request):
    body = await request.json()
    db.query("UPDATE settings SET value = %s WHERE key = 'system_prompt'", (body["prompt"],))
    return {"saved": True}


@app.post("/admin/preview")
async def preview_prompt(request: Request):
    body = await request.json()
    return HTMLResponse(Template(body["template"]).render(customer={"name": "Test"}))


@app.post("/webhooks/inbound-email")
async def inbound_email(request: Request):
    body = await request.json()
    summary = agent.summarise_email(body["TextBody"])
    db.query("INSERT INTO tickets (email, summary) VALUES (%s, %s)", (body["From"], summary))
    return {"ok": True}


@app.get("/tickets/{ticket_id}/action")
def ticket_action(ticket_id: int):
    ticket = db.query("SELECT * FROM tickets WHERE id = %s", (ticket_id,))[0]
    return agent.suggest_action(ticket["summary"])
