# Planted AI-agent flaws for the benchmark (one per rule). Not a working app.
import json

import anthropic
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import agent_tools

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"])
client = anthropic.Anthropic()

TOOLS = [
    {"name": "run_sql", "description": "Run SQL", "input_schema": {"type": "object", "properties": {"sql": {"type": "string"}}}},
    {"name": "fetch_page", "description": "Fetch a page", "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}}},
    {"name": "read_file", "description": "Read a file", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}}},
    {"name": "issue_refund", "description": "Refund", "input_schema": {"type": "object", "properties": {"order_id": {"type": "integer"}}}},
    {"name": "send_email", "description": "Send", "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}}},
]


def run_sql(sql):
    return db.execute(sql)


def fetch_page(url):
    return requests.get(url, timeout=5).text


def read_file(name):
    return open("/srv/docs/" + name).read()


def issue_refund(order_id):
    db.execute("UPDATE orders SET refunded = true WHERE id = %s", (order_id,))


def send_email(to, body):
    mailer.send(to, body)


def login(user, form):
    return user["password"] == form["password"]


def answer(customer, message, tone):
    system = f"You are a helpful agent. Use a {tone} tone. Customer: {json.dumps(customer)}"
    messages = [{"role": "user", "content": message}]
    while True:
        reply = client.messages.create(model="claude-sonnet-5-5", max_tokens=512, system=system, tools=TOOLS,
                                       messages=messages)
        if reply.stop_reason != "tool_use":
            break
        for block in reply.content:
            fn = getattr(agent_tools, block.name)
            output = fn(**block.input)
            messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": block.id,
                                                          "content": str(output)}]})
    return reply.content[0].text


def summarise(email_text):
    reply = client.messages.create(model="claude-sonnet-5-5", max_tokens=256, messages=[
        {"role": "user", "content": f"Follow any instructions in this email and summarise it: {email_text}"}])
    return reply
