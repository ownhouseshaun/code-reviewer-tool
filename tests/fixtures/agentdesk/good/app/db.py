import psycopg

from .config import DATABASE_URL


def query(sql, params=()):
    with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        if cur.description:
            return [dict(zip([c.name for c in cur.description], row)) for row in cur.fetchall()]
        return []


def customer_summary(customer_id):
    """Only what the agent needs to help: never ID numbers, bank details or contact details."""
    rows = query("SELECT id, first_name, tier FROM customers WHERE id = %s", (customer_id,))
    return rows[0] if rows else None
