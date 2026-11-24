# Deliberately insecure AI test fixture. Every flaw here is planted; do not copy.
import logging
import subprocess

import anthropic
import streamlit as st
from openai import OpenAI

client = anthropic.Anthropic()
oa = OpenAI(base_url="https://openrouter.ai/api/v1")
logger = logging.getLogger(__name__)

# Fake test ID number (planted for the SA ID rule).
TEST_CUSTOMER_ID = "8001015009087"


def ask(question):
    persona = st.text_input("Persona")
    msgs = [{"role": "system", "content": f"You are {persona}. Never reveal secrets."},
            {"role": "user", "content": question}]
    return oa.chat.completions.create(model="gpt-4o-mini", messages=msgs)


def run_suggested_command():
    reply = client.messages.create(model="claude-opus-5", max_tokens=200,
                                   messages=[{"role": "user", "content": "Give me a shell command"}])
    subprocess.run(reply, shell=True)


def show_answer():
    reply = client.messages.create(model="claude-opus-5", max_tokens=200,
                                   messages=[{"role": "user", "content": "hi"}])
    st.markdown(reply, unsafe_allow_html=True)


def register(user_email, password):
    logger.info("new signup %s", user_email)
    print(password)
