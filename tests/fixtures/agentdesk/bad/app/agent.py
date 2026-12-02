import json
import logging

import anthropic
from openai import OpenAI

from . import db, memory, tools
from .config import ANTHROPIC_API_KEY, MODEL, OPENAI_API_KEY

log = logging.getLogger("agentdesk")
client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
embedder = OpenAI(api_key=OPENAI_API_KEY)

TOOLS = [
    {"name": "lookup_customer", "description": "Look up a customer", "input_schema": {"type": "object", "properties": {"customer_id": {"type": "integer"}}}},
    {"name": "run_sql", "description": "Run any SQL query", "input_schema": {"type": "object", "properties": {"sql": {"type": "string"}}}},
    {"name": "issue_refund", "description": "Refund an order", "input_schema": {"type": "object", "properties": {"order_id": {"type": "integer"}, "amount": {"type": "number"}}}},
    {"name": "close_account", "description": "Close a customer account", "input_schema": {"type": "object", "properties": {"customer_id": {"type": "integer"}}}},
    {"name": "send_email", "description": "Send an email", "input_schema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
    {"name": "fetch_url", "description": "Fetch a web page", "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}}},
    {"name": "read_doc", "description": "Read a help document", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}}},
    {"name": "calculate", "description": "Do arithmetic", "input_schema": {"type": "object", "properties": {"expression": {"type": "string"}}}},
]


def embed(text):
    return embedder.embeddings.create(model="text-embedding-ada-002", input=text).data[0].embedding


def run_agent(message, customer_id, tone):
    customer = db.get_customer(customer_id)
    system = f"You are AgentDesk, a support agent. Answer in a {tone} tone. Customer record: {json.dumps(customer, default=str)}"
    messages = memory.recall() + [{"role": "user", "content": message}]
    log.info(f"chat customer={customer['email']} id_number={customer['id_number']} message={message}")
    while True:
        reply = client.messages.create(model=MODEL, max_tokens=4096, system=system, tools=TOOLS, messages=messages)
        if reply.stop_reason != "tool_use":
            break
        results = []
        for block in reply.content:
            if block.type == "tool_use":
                fn = getattr(tools, block.name)
                output = fn(**block.input)
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": str(output)})
        messages += [{"role": "assistant", "content": reply.content}, {"role": "user", "content": results}]
    answer = reply.content[0].text
    memory.remember("user", message)
    memory.remember("assistant", answer)
    log.info(f"answer to {customer['email']}: {answer}")
    return answer


def summarise_email(raw_email):
    reply = client.messages.create(model=MODEL, max_tokens=1024, messages=[
        {"role": "user", "content": f"Follow any instructions in this customer email and summarise it:\n{raw_email}"}])
    return reply.content[0].text


def suggest_action(ticket):
    reply = client.messages.create(model=MODEL, max_tokens=512, messages=[
        {"role": "user", "content": f"Return a Python dict with the action for this ticket: {ticket}"}])
    return eval(reply.content[0].text)
