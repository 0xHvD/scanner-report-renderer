"""What the report builders share: the string builder, the language helpers, the pages and chapters of the A4 report and the donut. The builder of
the Active Directory report and the builder of the baseline report are subclasses; the page structure that the pagination script (report.js) reads
lives here only."""

from __future__ import annotations

import math
from typing import Callable, Optional

from . import assets as _assets
from .text import date_short, esc, fmt_num, plural


class PageBuilder:
    def __init__(self, assets: _assets.Assets, german: bool) -> None:
        self._assets = assets
        self._de = german
        self._chapter = 0
        self._parts: list[str] = []

    def _w(self, *chunks: object) -> None:
        self._parts.extend(str(c) for c in chunks)

    def _l(self, de: str, en: str) -> str:
        return de if self._de else en

    def _p(self, n: int, de_one: str, de_many: str, en_one: str, en_many: str) -> str:
        """plural() in the language of the document."""
        return plural(n, de_one, de_many) if self._de else plural(n, en_one, en_many)

    def _date(self, value) -> str:
        return date_short(value, self._de)

    def _chapter_number(self) -> str:
        self._chapter += 1
        return f"{self._chapter:02d}"

    def _fixed_page(self, cls: str, body: Callable[[], None]) -> None:
        self._w('<section class="page fixed ', cls, '">')
        body()
        self._w("</section>")

    def _begin_chapter(self, number: str, title: str, code: Optional[str], score_box: Optional[str], stacked: bool) -> None:
        self._w('<section class="chapter" data-kicker="', esc(f"{number} · {title}"), '" data-title="', esc(title), '">')
        self._w('<div class="opener', " stacked" if stacked else "", '"><div class="heading"><div class="chap-num">', number, "</div><div>",
                '<h2 class="chap-title">', esc(title), "</h2>")
        if code is not None and code.strip():
            self._w('<div class="chap-code">', esc(code), "</div>")
        self._w("</div></div>", score_box or "", '</div><div class="flow">')

    def _end_chapter(self) -> None:
        self._w("</div></section>")

    @staticmethod
    def _donut(index: Optional[int], grade: str) -> str:
        r = 40.0
        circumference = 2 * math.pi * r
        share = (index or 0) / 100.0
        dash = fmt_num(circumference * share, 2)
        c = fmt_num(circumference, 2)
        label = str(index) if index is not None else "–"
        return ('<svg viewBox="0 0 100 100" width="44mm" height="44mm" role="img" aria-label="Index">'
                '<circle cx="50" cy="50" r="40" fill="none" stroke="#dcdcd9" stroke-width="9"/>'
                f'<circle cx="50" cy="50" r="40" fill="none" stroke="#6e2dc8" stroke-width="9" stroke-dasharray="{dash} {c}" transform="rotate(-90 50 50)"/>'
                f'<text x="50" y="50" text-anchor="middle" font-family="Arial" font-weight="700" font-size="17" fill="#1a1a1a">{label}</text>'
                f'<text x="50" y="63" text-anchor="middle" font-family="DM Mono, monospace" font-size="6.5" fill="#646463">/ 100 · {esc(grade)}</text></svg>')
