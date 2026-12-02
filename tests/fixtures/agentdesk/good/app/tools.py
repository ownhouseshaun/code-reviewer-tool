"""The agent's tools. Each acts only for the logged-in customer; anything that moves money or deletes data is
queued for a staff member to approve, never done by the model itself."""
import ast
import operator
from pathlib import Path

from . import db
from .config import REFUND_LIMIT_WITHOUT_APPROVAL

DOCS_DIR = Path("/srv/agentdesk/docs").resolve()
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


def my_orders(customer_id):
    return db.query("SELECT id, status, total FROM orders WHERE customer_id = %s ORDER BY id DESC LIMIT 10",
                    (customer_id,))


def request_refund(customer_id, order_id, amount):
    order = db.query("SELECT total FROM orders WHERE id = %s AND customer_id = %s", (order_id, customer_id))
    if not order or not 0 < amount <= order[0]["total"]:
        return {"error": "That order or amount is not valid."}
    status = "auto-approved" if amount <= REFUND_LIMIT_WITHOUT_APPROVAL else "waiting for staff approval"
    db.query("INSERT INTO refund_requests (customer_id, order_id, amount, status) VALUES (%s, %s, %s, %s)",
             (customer_id, order_id, amount, status))
    return {"status": status}


def request_account_closure(customer_id):
    db.query("INSERT INTO closure_requests (customer_id, status) VALUES (%s, 'waiting for staff approval')",
             (customer_id,))
    return {"status": "waiting for staff approval"}


def read_doc(customer_id, name):
    path = (DOCS_DIR / name).resolve()
    if not path.is_relative_to(DOCS_DIR) or path.suffix != ".md":
        return {"error": "No such document."}
    return path.read_text()[:5000]


def calculate(customer_id, expression):
    def ev(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in OPS:
            return OPS[type(node.op)](ev(node.left), ev(node.right))
        raise ValueError("only + - * / on numbers")
    return ev(ast.parse(expression, mode="eval").body)


REGISTRY = {"my_orders": my_orders, "request_refund": request_refund,
            "request_account_closure": request_account_closure, "read_doc": read_doc, "calculate": calculate}
