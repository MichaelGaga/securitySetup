"""Dates the way Mike reads them: month spelled out, e.g. 17 Dec 2026, 4:12 PM."""

from datetime import date, datetime
from typing import Optional, Union


def nice_date(d: Union[date, datetime, str, None]) -> str:
    d = _parse(d)
    return f"{d.day} {d.strftime('%b %Y')}" if d else ""


def nice_time(d: Union[datetime, str, None]) -> str:
    d = _parse(d)
    if not isinstance(d, datetime):
        return nice_date(d)
    hour = d.hour % 12 or 12
    return f"{nice_date(d)}, {hour}:{d.minute:02d} {'AM' if d.hour < 12 else 'PM'}"


def file_stamp(d: datetime) -> str:
    """For file names: 17-Dec-2026_04-12-PM."""
    hour = d.hour % 12 or 12
    return f"{d.day:02d}-{d.strftime('%b-%Y')}_{hour:02d}-{d.minute:02d}-{'AM' if d.hour < 12 else 'PM'}"


def days_ago(d: Union[date, datetime, str, None], today: Optional[date] = None) -> Optional[int]:
    d = _parse(d)
    if not d:
        return None
    today = today or date.today()
    dd = d.date() if isinstance(d, datetime) else d
    return (today - dd).days


def ago_text(days: Optional[int]) -> str:
    if days is None:
        return "Unknown"
    if days <= 0:
        return "Today"
    if days == 1:
        return "Yesterday"
    return f"{days} days ago"


def _parse(d):
    if d is None or d == "":
        return None
    if isinstance(d, (date, datetime)):
        return d
    s = str(d).strip()
    # PowerShell's /Date(1734400000000)/ form
    if s.startswith("/Date(") and s.endswith(")/"):
        ms = int(s[6:-2].split("+")[0].split("-")[0] if s[6] != "-" else s[6:-2])
        return datetime.fromtimestamp(ms / 1000)
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:26].rstrip("Z"), fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None
