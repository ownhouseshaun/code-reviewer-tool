"""Safe twins of every TForge Python rule: code that looks like each risky pattern but is safe.
The accuracy benchmark requires ZERO findings here (a finding is a false alarm)."""
import base64
import html
import json
import logging
import os
import pickle
import subprocess

import anthropic
import requests
import streamlit as st
import yaml
from flask import Flask, request

app = Flask(__name__)
logger = logging.getLogger(__name__)
client = anthropic.Anthropic()
DEBUG = os.environ.get("DEBUG") == "1"                                   # TF-DEBUG-ENABLED twin


@app.route("/ask", methods=["POST"])
def ask():
    question = request.json["q"]
    # TF-AI-PROMPT-INJECTION twin: user text goes in the user turn, the system prompt is fixed
    reply = client.messages.create(model="claude-opus-5-5", max_tokens=512, system="You answer questions about TForge.",
                                   messages=[{"role": "user", "content": question}])
    if reply.stop_reason == "refusal":                                     # TF-AI-REFUSAL-NOT-HANDLED twin
        return {"answer": "The assistant cannot help with that."}
    text = reply.content[0].text
    data = json.loads(text) if text.startswith("{") else {"answer": text}  # TF-AI-OUTPUT-EXECUTED twin: parsed, not run
    st.markdown(html.escape(text), unsafe_allow_html=True)                 # TF-AI-OUTPUT-AS-HTML twin: escaped
    return data


def login(user, password_ok):
    # TF-LOGIN-USER-ENUMERATION twin: one message for every failure
    if user is None or not password_ok:
        return "Incorrect username or password."
    return "ok"


def update_profile(user, patch: dict):
    allowed = {k: patch[k] for k in ("display_name", "language") if k in patch}
    user.update(allowed)                                                   # TF-UNRESTRICTED-UPDATE-PATCH twin


def load(path):
    try:
        return open(path).read()
    except OSError:
        logger.exception("could not read %s", path)                        # TF-SILENT-EXCEPT twin: logged, specific
        return ""


def basic_auth_header(user, token):
    return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()  # TF-WEAK-ENCODING twin (HTTP Basic)


def fetch(url):
    return requests.get(url, timeout=10)                                    # TF-REQUESTS-VERIFY-FALSE twin


def find_user(cur, user_id):
    cur.execute("SELECT name FROM users WHERE id = %s", (user_id,))         # TF-SQL-STRING-BUILD twin
    logger.info("looked up user %s", user_id)                               # TF-PII-IN-LOGS twin: an ID only
    return cur.fetchone()


def save_settings(settings):
    json.dump(settings, open("settings.json", "w"))                         # TF-PLAINTEXT-SECRET-FILE twin


def remember_page(page):
    st.query_params["page"] = page                                          # TF-TOKEN-IN-URL twin


if __name__ == "__main__":
    app.run(debug=False)                                                    # TF-DEBUG-ENABLED twin


def load_config():
    with open("config.pkl", "rb") as f:                                     # TF-PICKLE-FROM-REQUEST twin: known file, not request data
        return pickle.load(f)


def parse_config_yaml(text: str):
    return yaml.safe_load(text)                                             # TF-YAML-UNSAFE-FROM-REQUEST twin: safe_load


def resize_image(input_path: str, output_path: str):
    subprocess.run(["convert", input_path, "-resize", "200x200", output_path])  # TF-SHELL-FROM-REQUEST twin: list, no shell=True


def log_lookup(logger, record):
    logger.info("looked up record %s", record.get("id"))                   # TF-PII-GET-IN-LOGS twin: non-PII field (id, not phone/email)
