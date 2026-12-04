"""Whose record is it? Checks that a route which reads, changes or lists records ties them to the logged-in user.

Rules can't understand an app's business, but they can see whether the code ever connects the record to the person
asking. A handler that loads a record by an ID the caller chose, or lists records, and never mentions the logged-in
user in the lookup or in a comparison, cannot be shown to stop one customer reading another's data (IDOR). Under
the no-assumptions rule that is reported, not assumed safe. Routes that check a staff or admin role are exempt from
the "any record" checks (staff legitimately see everyone's), but not from the self-approval check.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity

# A call that reads, changes or lists stored records.
DATA_CALL = re.compile(
    r"(?<![.\w])(get_\w+|get[A-Z]\w*|find\w*|fetch\w*|load\w*|search\w*|list_\w+|list[A-Z]\w*|owned_\w+|lookup\w*)\s*\(|"
    r"\b\w+\.(get_\w+|get[A-Z]\w*|find\w*|search\w*|update_\w+|delete_\w+)\s*\(|"
    r"\.objects\.(get|filter|all|exclude|update|delete)\s*\(|get_object_or_404\s*\(|get_list_or_404\s*\(|"
    r"\.(QueryRow|QueryRowContext|Query|QueryContext|Exec|ExecContext)\s*\(|\b(pool|db|client|conn|cur|cursor|c)\."
    r"(query|execute)\s*\(|\.find(Unique|First|Many)\s*\(")
# Not data access, even though the name matches (request and dictionary helpers, configuration, the login check).
NOT_DATA = re.compile(r"(?i)(\.json\(\)|os\.environ|"
                      r"getenv|get_current_user|current_?user|getSession|requireSession|getServerSession|getToken|"
                      r"\bbody\.get|\bdata\.get|params\.get|searchParams\.get|URL\.Query\(\)\.Get|FormValue|Cookie|"
                      r"logger|log\.|getLogger|get_object_or_404\(\s*\w+\s*,\s*[^)]*owner)")
# The caller chose the record: an ID-like value in the call.
CHOSEN_ID = re.compile(r"(?i)(\b\w*_?ids?\b|\b\w*Id\b|\bpk\b|\bpk__in\b|\bslug\b)")
# A list of records (no single ID).
LISTS = re.compile(r"(?i)(\.objects\.all\(\)|\bsearch\w*\s*\(|\blist_\w+\s*\(|\blist[A-Z]\w*\s*\(|"
                   r"SELECT\s[^\"'`]*\sFROM\s+\w+(?![^\"'`]*\bWHERE\b))")
# The logged-in user, as the code refers to it.
IDENTITY = re.compile(r"(request\.user|\buser\b(?!name|_?agent)|\bcurrent_user\b|\bu\.ID\b|\bstaff\.ID\b|"
                      r"session\.(sub|user|userId)|\bsession\b|req\.user|ctx\.user|claims\[[\"']sub|\bme\b|"
                      r"self\.request\.user|currentUser\(r\)\.ID)")
# An owner column filtered or compared in SQL with a placeholder (AND customer_id = $2, customer_id <> $1).
SQL_OWNER = re.compile(r"(?i)\b(owner|customer|user|employee|account|member)_?id\s*(=|<>|!=)\s*(\$\d+|\?|%s|:\w+)")
COMPARE = re.compile(r"(==|!=|===|!==|<>|\bis not\b)")
APPROVAL = re.compile(r"(?i)approved_?by|approver|ApprovedBy|status\s*=\s*['\"]approved")
OWNER_WORD = re.compile(r"(?i)(owner|customer_?id|user_?id|employee_?id|created_?by|submitted_?by|requester)")


def _lines(body: str) -> list[str]:
    return [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith(("#", "//"))]


def ownership_findings(routes: list[dict]) -> list[Finding]:
    out = []
    for x in routes:
        body = x.get("_body") or ""
        if not body or x.get("login") in ("public by name", "public (marked)"):
            continue
        lines = _lines(body)
        compared = any(COMPARE.search(ln) and IDENTITY.search(ln) and (OWNER_WORD.search(ln) or CHOSEN_ID.search(ln))
                       or re.search(r"(?i)(owner|customer|user|employee)_?id\s*(<>|!=)", ln) for ln in lines)
        where = f"{x['method']} {x['path']}"
        url_params = set(re.findall(r"[:{<](?:\w+:)?(\w+)", x["path"]))
        if not x.get("role") and not compared:
            for i, ln in enumerate(lines):
                # A call often continues on the next lines (the query text, then its arguments).
                stmt = " ".join(lines[i:i + 3])
                if not DATA_CALL.search(ln) or NOT_DATA.search(ln) or IDENTITY.search(stmt) or SQL_OWNER.search(stmt):
                    continue
                by_id = CHOSEN_ID.search(ln) or any(re.search(rf"\b{re.escape(p)}\b", ln) for p in url_params)
                if by_id or LISTS.search(ln):
                    kind = "reads or changes a record chosen by the caller" if by_id else "lists records"
                    out.append(Finding(
                        "OWN-NO-OWNER-CHECK", Severity.HIGH,
                        f"Route {kind} without tying it to the logged-in user: {where}", x["file"], x["line"],
                        "built-in", evidence=ln.strip()[:120],
                        why="Nothing in this handler connects the record to the person asking (no owner filter in "
                            "the lookup, no comparison with the logged-in user), so any logged-in user can read or "
                            "change other people's records by changing a number (IDOR), or see everyone's in a list. "
                            "The review cannot prove a rule elsewhere stops it, so it is reported.",
                        fix="Filter by the logged-in user in the query itself (WHERE id = $1 AND owner_id = $2, "
                            "get_object_or_404(Model, pk=pk, owner=request.user)), or check the owner and return "
                            "404 before using the record. Staff-only routes need a role check instead.",
                        category="authorization", regulations=["POPIA-19", "ISO27001-A.8.3", "ISO27001-A.5.15"]))
                    break
        if re.search(r"(?i)approv", x["path"]) and any(APPROVAL.search(ln) for ln in lines) and not compared:
            out.append(Finding(
                "OWN-SELF-APPROVAL", Severity.HIGH, f"Approval does not stop people approving their own record: {where}",
                x["file"], x["line"], "built-in", evidence=where,
                why="The approver is never compared with the record's owner, so a manager (or anyone who can reach "
                    "the route) can approve their own claim, loan or request. Segregation of duties is a basic "
                    "financial control.",
                fix="Refuse when the record's owner is the approver (if claim.owner_id == request.user.pk: deny), "
                    "and log who approved what.",
                category="authorization", regulations=["POPIA-19", "ISO27001-A.5.3"]))
        ident = re.search(r"""(?i)(body|data|json|payload|req\.body|request\.json\(\))\s*\[\s*["'](customer_?id|user_?id|"""
                          r"""employee_?id|account_?id|owner_?id|member_?id|tenant_?id)["']\]|\{[^}]*\b(customerId|userId|"""
                          r"""employeeId|accountId|ownerId)\b[^}]*\}\s*=\s*await\s+req\.json\(\)""", body)
        if ident:
            out.append(Finding(
                "OWN-IDENTITY-FROM-REQUEST", Severity.HIGH,
                f"Whose data to use is taken from the request, not the login: {where}", x["file"], x["line"],
                "built-in", evidence=ident.group(0)[:120],
                why="The caller says which customer or employee they are acting for, so anyone can act as anyone by "
                    "changing one value. Who the user is must come from the verified session.",
                fix="Take the user's ID from the session (the verified login), never from the request body or query.",
                category="authorization", regulations=["POPIA-19", "ISO27001-A.8.3", "ISO27001-A.5.15"]))
    return out
