import os
import subprocess

import requests

from . import db
from .config import POSTMARK_TOKEN

DOCS_DIR = "/srv/agentdesk/docs"


def lookup_customer(customer_id):
    return db.get_customer(customer_id)


def run_sql(sql):
    return db.query(sql)


def issue_refund(order_id, amount):
    db.query("UPDATE orders SET refunded = refunded + %s WHERE id = %s", (amount, order_id))
    return {"refunded": amount}


def close_account(customer_id):
    db.query("DELETE FROM customers WHERE id = %s", (customer_id,))
    return {"closed": customer_id}


def send_email(to, subject, body):
    requests.post("https://api.postmarkapp.com/email", headers={"X-Postmark-Server-Token": POSTMARK_TOKEN},
                  json={"From": "help@agentdesk.example", "To": to, "Subject": subject, "TextBody": body}, timeout=10)
    return {"sent": to}


def fetch_url(url):
    return requests.get(url, timeout=10).text[:5000]


def read_doc(name):
    with open(os.path.join(DOCS_DIR, name)) as f:
        return f.read()


def calculate(expression):
    return eval(expression)


def run_report(month):
    return subprocess.run(f"python reports.py --month {month}", shell=True, capture_output=True, text=True).stdout
