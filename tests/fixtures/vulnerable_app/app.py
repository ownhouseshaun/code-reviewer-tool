# Deliberately insecure test fixture. Every flaw here is planted; do not copy.
import base64
import pickle
import sqlite3
import subprocess

import requests
import streamlit as st
import yaml

DB_PASSWORD = "Sup3rS3cretPassw0rd!2026"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def login(user, pw_ok):
    if user is None:
        st.error("Login failed: user not found")
    elif not user.get("active"):
        st.error("Your account is inactive.")
    else:
        st.error("Incorrect password.")


def start_session(token):
    st.query_params["_s"] = token


def find_user(conn: sqlite3.Connection, email):
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
    return cur.fetchone()


def update_user(t, user_id: int, patch: dict) -> None:
    t.update(patch).eq("id", user_id).execute()


def store_token(api_token):
    return base64.b64encode(api_token.encode())


def call_api():
    return requests.get("https://example.internal", verify=False, timeout=5)


def save_keys(keys):
    try:
        _save_json("api_keys.json", keys)
    except Exception:
        pass


def _save_json(name, data):
    pass


DEBUG = True


def test_rejects_bad_key(post):
    return post("/ingest", api_key="bad-key")


PRIVATE_KEY_PATTERN = r"-----BEGIN RSA PRIVATE KEY-----"


def update_user(cur, user_id, **fields):
    # Planted TF-SQL-DYNAMIC-NAMES: values are parameters, but column names come from the caller (MED, not BLOCKER)
    cols = ", ".join(f"{k}=?" for k in fields)
    cur.execute(f"UPDATE users SET {cols} WHERE id=?", (*fields.values(), user_id))


class FakeRequest:
    async def body(self):
        return b""


_req = FakeRequest()


async def import_data(request):
    # Planted TF-PICKLE-FROM-REQUEST: pickle.loads on request body → RCE
    batch = pickle.loads(await request.body())
    return batch


async def import_yaml(request):
    # Planted TF-YAML-UNSAFE-FROM-REQUEST: yaml.load with unsafe loader on request body → RCE
    data = yaml.load(await request.body(), Loader=yaml.Loader)
    return data


def thumbnail(name: str):
    # Planted TF-SHELL-FROM-REQUEST: f-string with request parameter in shell=True command → command injection
    subprocess.run(f"convert /uploads/{name} -resize 200x200 /tmp/thumb.png", shell=True)


def log_request(logger, body):
    # Planted TF-PII-GET-IN-LOGS: personal information accessed via dict.get() written to log
    logger.info(f"user request: phone={body.get('phone')}")
