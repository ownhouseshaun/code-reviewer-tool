import psycopg2

from .config import DATABASE_URL


def connect():
    return psycopg2.connect(DATABASE_URL)


def query(sql, params=()):
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        if cur.description:
            return [dict(zip([c[0] for c in cur.description], row)) for row in cur.fetchall()]
        return []


def get_customer(customer_id):
    rows = query("SELECT * FROM customers WHERE id = %s", (customer_id,))
    return rows[0] if rows else None
