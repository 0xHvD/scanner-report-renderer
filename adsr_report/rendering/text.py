"""Text helpers for HTML encoding, JSON encoding and number and date formatting, so that the documents are written
byte for byte as the reference documents in example/."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

# ------------------------------------------------------------------ HTML

_HTML_ENCODE = re.compile("[<>\"&' -ÿ\U00010000-\U0010ffff]")
_HTML_NAMED = {"<": "&lt;", ">": "&gt;", '"': "&quot;", "&": "&amp;", "'": "&#39;"}


def html_encode(text: str) -> str:
    """WebUtility.HtmlEncode: < > & " ' and the characters 160-255 and above U+FFFF as numeric entities."""
    return _HTML_ENCODE.sub(lambda m: _HTML_NAMED.get(m.group(0)) or f"&#{ord(m.group(0))};", text)


def esc(text: str | None) -> str:
    """Escapes the HTML special characters; umlauts and typographic characters stay as they are (the file is UTF-8)."""
    if not text:
        return ""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


# ------------------------------------------------------------------ words

def plural(n: int, singular: str, plural: str) -> str:
    """The form of a word or phrase for the number n: `singular` for exactly one, `plural` otherwise (also for 0).
    "{n}" in the chosen form is replaced by the number, so a whole phrase can be passed: plural(n, "1 Pfad", "{n} Pfade").
    Used instead of bracket plurals such as "Pfad(e)" or "path(s)" in all generated sentences."""
    return (singular if n == 1 else plural).replace("{n}", str(n))


# ------------------------------------------------------------------ numbers

def fmt_num(value: float, decimals: int) -> str:
    """The custom format "0.##" / "0.#" with the invariant culture (exact binary value, halves away from zero)."""
    quantum = Decimal(1).scaleb(-decimals)
    text = format(Decimal(value).quantize(quantum, rounding=ROUND_HALF_UP), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text in ("", "-"):
        text = "0"
    return text


def fmt_decimal_1(value: Decimal) -> str:
    """decimal.ToString("0.0")."""
    return format(value.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP), "f")


# ------------------------------------------------------------------ dates

_MONTHS_EN = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
_MONTHS_EN_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sept", "Oct", "Nov", "Dec"]   # en-GB
_MONTHS_DE = ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"]


def local(value: datetime) -> datetime:
    """DateTimeOffset.ToLocalTime(); a value without an offset is taken as local time."""
    try:
        return value.astimezone()
    except OverflowError:   # the year 1, which .NET writes for "no date", has no local time west of UTC
        return value


def date_short(value: datetime, german: bool) -> str:
    """"d.M.yyyy" (de-DE) or "d MMM yyyy" (en-GB)."""
    v = local(value)
    if german:
        return f"{v.day}.{v.month}.{v.year}"
    return f"{v.day} {_MONTHS_EN_SHORT[v.month - 1]} {v.year}"


def date_long(value: datetime, german: bool) -> str:
    """"d. MMMM yyyy, HH:mm" (de-DE) or "d MMMM yyyy, HH:mm" (en-GB)."""
    v = local(value)
    if german:
        return f"{v.day}. {_MONTHS_DE[v.month - 1]} {v.year}, {v.hour:02d}:{v.minute:02d}"
    return f"{v.day} {_MONTHS_EN[v.month - 1]} {v.year}, {v.hour:02d}:{v.minute:02d}"


# ------------------------------------------------------------------ JSON

_SHORT_ESCAPES = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r", "\\": "\\\\"}
_DEFAULT_FORBIDDEN = set("<>&'+`\"")


def _unicode_escape(code: int) -> str:
    if code >= 0x10000:
        code -= 0x10000
        return f"\\u{0xD800 + (code >> 10):04X}\\u{0xDC00 + (code & 0x3FF):04X}"
    return f"\\u{code:04X}"


def _relaxed_unsafe(ch: str) -> bool:
    o = ord(ch)
    if o < 0x20 or o == 0x7F or o >= 0x10000:
        return True
    if o < 0x7F:
        return False
    category = unicodedata.category(ch)
    return category in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or (category == "Zs" and ch != " ")


def _json_string(text: str, relaxed: bool) -> str:
    out = ['"']
    for ch in text:
        if ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif relaxed:
            if ch == '"':
                out.append('\\"')
            else:
                out.append(_unicode_escape(ord(ch)) if _relaxed_unsafe(ch) else ch)
        else:
            o = ord(ch)
            out.append(ch if 0x20 <= o < 0x7F and ch not in _DEFAULT_FORBIDDEN else _unicode_escape(o))
    out.append('"')
    return "".join(out)


def _json_value(value: Any, relaxed: bool) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _json_string(value, relaxed)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, dict):
        return "{" + ",".join(_json_string(k, relaxed) + ":" + _json_value(v, relaxed) for k, v in value.items()) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_json_value(v, relaxed) for v in value) + "]"
    raise TypeError(f"cannot serialize {type(value).__name__}")


def json_relaxed(value: Any) -> str:
    """System.Text.Json with JavaScriptEncoder.UnsafeRelaxedJsonEscaping (compact)."""
    return _json_value(value, True)


def json_default(value: Any) -> str:
    """System.Text.Json with the default encoder (compact): everything but plain ASCII is \\uXXXX-escaped."""
    return _json_value(value, False)
