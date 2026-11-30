"""AI claims assistant: answers customer questions about their claim and estimates payouts."""
import logging

from fastapi import APIRouter, Header, Request
from openai import OpenAI

from . import auth, db

router = APIRouter()
client = OpenAI()
logger = logging.getLogger("claims.assistant")


@router.post("/assistant/ask")
async def ask(request: Request, authorization: str = Header(...)):
    user = auth.current_user(authorization)
    body = await request.json()
    claim = dict(db.get_claim(body["claim_id"]))
    persona = request.query_params.get("persona", "a helpful claims assistant")
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": f"You are {persona}. Claim details: {claim}"},
            {"role": "user", "content": body["question"]},
        ],
    )
    answer = reply.choices[0].message.content
    logger.info(f"assistant answer for user {user} phone={body.get('phone')}: {answer}")
    return {"answer": answer}


@router.post("/assistant/estimate")
async def estimate(request: Request, authorization: str = Header(...)):
    auth.current_user(authorization)
    body = await request.json()
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Return a Python expression for the payout of: {body['description']}"}],
    )
    payout = eval(reply.choices[0].message.content)
    return {"estimate": payout}
