"""Times shown to people: South African time (SAST) by default.

Set CODE_REVIEWER_TZ to another IANA zone (e.g. Europe/London) to change it. Stored timestamps that say UTC
(from older versions) are converted when they are shown, so old and new reviews line up.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TZ = "Africa/Johannesburg"


def zone() -> ZoneInfo:
    try:
        return ZoneInfo(os.environ.get("CODE_REVIEWER_TZ") or DEFAULT_TZ)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo(DEFAULT_TZ)


def now() -> datetime:
    return datetime.now(zone())


def stamp(dt: datetime | None = None) -> str:
    """'2026-11-26 12:53 SAST'"""
    dt = (dt or now()).astimezone(zone())
    return dt.strftime("%Y-%m-%d %H:%M ") + (dt.tzname() or "")


_UTC_TEXT = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC$")


def local(text: str) -> str:
    """Show a stored time in local time. Older records were written as '... UTC'."""
    m = _UTC_TEXT.match(str(text or "").strip())
    if not m:
        return text
    return stamp(datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc))
