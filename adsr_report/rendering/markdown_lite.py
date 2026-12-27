"""Minimal, injection-safe Markdown renderer for the narrative blocks of a finding
(paragraphs, bullet/numbered lists, fenced code, inline code, bold and http(s) links).
All input is HTML-encoded before any markup is produced."""

from __future__ import annotations

import re

from .text import html_encode

_BOLD = re.compile(r"\*\*(.+?)\*\*")
_CODE = re.compile(r"`([^`]+)`")
_LINK = re.compile(r"\[([^\]]+)\]\((https?://(?:[^()\s\u0001\u0002]|\([^()\s\u0001\u0002]*\))+)\)")
_BARE_URL = re.compile(r"https?://[^\s<>\"'`\u0001\u0002]+")
_LIST_ITEM = re.compile(r"^(\s*)([-*]|\d+[.)])\s+(.*)$")
_HEADING = re.compile(r"^#{1,6}\s+(.*)$")
_RULE = re.compile(r"^(-{3,}|\*{3,})$")
_PLACEHOLDER = re.compile("\u0001(\\d+)\u0002")


def to_html(markdown: str | None) -> str:
    if markdown is None or not markdown.strip():
        return ""

    html: list[str] = []
    lines = markdown.replace("\r\n", "\n").split("\n")
    paragraph: list[str] = []
    in_code = False
    code_buffer: list[str] = []
    open_list: str | None = None

    def flush_paragraph() -> None:
        if not paragraph:
            return
        html.append("<p>" + "<br/>".join(_inline(p) for p in paragraph) + "</p>\n")
        paragraph.clear()

    def close_list() -> None:
        nonlocal open_list
        if open_list is not None:
            html.append(f"</{open_list}>\n")
            open_list = None

    def code_block() -> str:
        return '<pre class="code"><code>' + html_encode("".join(code_buffer).rstrip("\n")) + "</code></pre>\n"

    for raw_line in lines:
        line = raw_line.rstrip()

        fence = line.lstrip()
        if (fence.rstrip() == "```") if in_code else fence.startswith("```"):
            if in_code:
                html.append(code_block())
                code_buffer.clear()
                in_code = False
            else:
                flush_paragraph()
                close_list()
                in_code = True
            continue

        if in_code:
            code_buffer.append(raw_line + "\n")
            continue

        if not line.strip():
            flush_paragraph()
            close_list()
            continue

        trimmed = line.lstrip()
        heading = _HEADING.match(trimmed)
        if heading:
            flush_paragraph()
            close_list()
            html.append('<div class="md-h">' + _inline(heading.group(1).strip()) + "</div>\n")
            continue

        if _RULE.match(trimmed):
            flush_paragraph()
            close_list()
            html.append("<hr/>\n")
            continue

        match = _LIST_ITEM.match(line)
        if match:
            flush_paragraph()
            marker = match.group(2)
            kind = "ol" if marker[0].isdecimal() else "ul"
            if open_list != kind:
                close_list()
                # a list that continues the numbering of an earlier one ("2." after bullets or a blank line) keeps its number
                start = ""
                if kind == "ol":
                    digits = marker.rstrip(".)")
                    if digits.isascii() and digits.isdigit() and 1 < int(digits) <= 2**31 - 1:
                        start = f' start="{int(digits)}"'
                html.append(f"<{kind}{start}>\n")
                open_list = kind
            indent = min(len(match.group(1)) // 2, 6) * 12
            html.append(f'<li style="margin-left:{indent}px">' + _inline(match.group(3)) + "</li>\n")
            continue

        if open_list is not None and line.startswith(" "):
            # continuation line of a list item
            html.append('<li class="cont">' + _inline(trimmed) + "</li>\n")
            continue

        close_list()
        paragraph.append(line)

    if in_code:
        html.append(code_block())

    flush_paragraph()
    close_list()
    return "".join(html)


def to_plain(markdown: str | None) -> str:
    """The text without the inline markup (bold, code spans, links as "label (url)"), for previews and exports that cannot show
    HTML. Paragraphs stay separated by a blank line; nothing is HTML-encoded."""
    if markdown is None:
        return ""
    text = markdown.replace("\r\n", "\n")
    text = _LINK.sub(lambda m: f"{m.group(1)} ({m.group(2)})", text)
    text = _CODE.sub(lambda m: m.group(1), text)
    text = _BOLD.sub(lambda m: m.group(1), text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _inline(text: str) -> str:
    """Inline markup on the raw text: code spans, links and bare URLs are cut out first and put back after the rest has been
    encoded, so that an encoded entity ("&quot;") can never become part of a URL and nothing inside code is formatted."""
    parts: list[str] = []

    def hold(fragment: str) -> str:
        parts.append(fragment)
        return "\u0001" + str(len(parts) - 1) + "\u0002"

    def bare_url(m: re.Match) -> str:
        url, tail = _trim_url(m.group(0))
        return hold(_anchor(url, html_encode(url))) + tail

    work = text.replace("\u0001", "").replace("\u0002", "")
    work = _CODE.sub(lambda m: hold("<code>" + html_encode(m.group(1)) + "</code>"), work)
    work = _LINK.sub(lambda m: hold(_anchor(m.group(2), html_encode(m.group(1)))), work)
    work = _BARE_URL.sub(bare_url, work)

    encoded = html_encode(work)
    encoded = _BOLD.sub(lambda m: "<strong>" + m.group(1) + "</strong>", encoded)
    # a held link can hold a code span of its label: put the fragments back until none is left
    while _PLACEHOLDER.search(encoded):
        encoded = _PLACEHOLDER.sub(lambda m: parts[int(m.group(1))], encoded)
    return encoded


def _anchor(url: str, label: str) -> str:
    return '<a href="' + html_encode(url) + '" target="_blank" rel="noopener noreferrer">' + label + "</a>"


def _trim_url(url: str) -> tuple[str, str]:
    """Cuts trailing punctuation off a bare URL; a closing parenthesis stays when the URL contains the opening one."""
    end = len(url)
    while end > 0:
        c = url[end - 1]
        head = url[:end]
        unbalanced = c == ")" and head.count(")") > head.count("(")
        if c in ".,;:!?]}" or unbalanced:
            end -= 1
            continue
        break
    return url[:end], html_encode(url[end:])
