"""SQLite data access for claims, customers and documents. Every value is passed as a parameter."""
import sqlite3
from contextlib import contextmanager

from . import config


@contextmanager
def connect():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with connect() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT,
                phone TEXT, password_hash TEXT, password_salt TEXT, role TEXT DEFAULT 'customer');
            CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY, customer_id INTEGER, policy_no TEXT,
                description TEXT, amount REAL, status TEXT DEFAULT 'submitted', created_at TEXT);
            CREATE TABLE IF NOT EXISTS documents (id INTEGER PRIMARY KEY, claim_id INTEGER, filename TEXT,
                stored_path TEXT, uploaded_at TEXT);
            CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY, at TEXT, actor TEXT, event TEXT, detail TEXT);
        """)


def find_customer(email: str):
    with connect() as c:
        return c.execute("SELECT * FROM customers WHERE email = ?", (email,)).fetchone()


def search_claims(customer_id: int, term: str, status: str):
    with connect() as c:
        return c.execute(
            "SELECT * FROM claims WHERE customer_id = ? AND description LIKE ? AND status = ? ORDER BY created_at DESC",
            (customer_id, f"%{term}%", status),
        ).fetchall()


def get_claim(claim_id: int):
    with connect() as c:
        return c.execute("SELECT * FROM claims WHERE id = ?", (claim_id,)).fetchone()


def update_claim(claim_id: int, description: str, amount: float):
    with connect() as c:
        c.execute("UPDATE claims SET description = ?, amount = ? WHERE id = ?", (description, amount, claim_id))


def add_document(claim_id: int, filename: str, stored_path: str):
    with connect() as c:
        c.execute("INSERT INTO documents (claim_id, filename, stored_path, uploaded_at) VALUES (?, ?, ?, datetime('now'))",
                  (claim_id, filename, stored_path))


def audit_log(actor: str, event: str, detail: str = ""):
    with connect() as c:
        c.execute("INSERT INTO audit_log (at, actor, event, detail) VALUES (datetime('now'), ?, ?, ?)",
                  (actor, event, detail))
