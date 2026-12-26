"""The report of every scanner: one self-contained HTML file with A4 landscape pages in the r-tec look, drawn from the internal model of format 4.0
(model/document.py). Cover, management summary, overview of the areas, the chapters of the scanner, action plan, one chapter per area, manual review
items, method and closing page; the technical appendix is a second file. Printing it from a browser gives the PDF.

There is one render path for every scanner. What only one scanner has is drawn by its module: the attack paths and the affected objects of the
AD-Security Scanner (ad_attack_paths.py), how the settings are implemented and the work packages by Group Policy object of the Baseline-Security
Scanner (baseline_implementation.py). The texts that describe the scan come from the findings file (reportContent); the renderer writes only the
labels of its own layout, the notes on confidentiality and on the appendix, the lead of the appendix, the legend of the counters and the words of
the effort."""

from __future__ import annotations

import enum
import os
import re
from typing import Optional, Sequence

from .. import output_protection
from ..model.document import Area, DisplayStatus, Document, Item, Loc, Note, ReportOptions, Severity
from . import assets as _assets
from .layout import PageBuilder
from .text import esc, json_default


class ReportPart(enum.Enum):
    #: The report itself: cover, summary, areas, action plan, method.
    MAIN = "main"
    #: The technical appendix, exported as a separate file.
    APPENDIX = "appendix"


def appendix_path(report_path: str, language: Optional[str]) -> str:
    """The path of the separate technical appendix next to the report: name-Anhang.html (German) or name-Appendix.html."""
    directory, name = os.path.split(report_path)
    stem = os.path.splitext(name)[0]
    suffix = "-Anhang" if (language or "").lower() == "de" else "-Appendix"
    return os.path.join(directory, stem + suffix + ".html")


class ReportRenderer:
    def write_to_file(self, document: Document, path: str, options: Optional[ReportOptions] = None, part: ReportPart = ReportPart.MAIN) -> None:
        html = self.render(document, options, part)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        output_protection.write_restricted(path, html)

    def render(self, document: Document, options: Optional[ReportOptions] = None, part: ReportPart = ReportPart.MAIN) -> str:
        with Loc.use(document.language):
            return Builder(document, _assets.shared(), part, options or ReportOptions()).build()

    @staticmethod
    def management_summary_text(document: Document) -> str:
        """The text of the management summary: the one the scanner wrote into the file (managementSummary.text)."""
        return document.management_summary


def blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


#: The labels of the severities: (German, English).
SEVERITY_LABELS = {
    Severity.CRITICAL: ("Kritisch", "Critical"),
    Severity.HIGH: ("Hoch", "High"),
    Severity.MEDIUM: ("Mittel", "Medium"),
    Severity.LOW: ("Niedrig", "Low"),
    Severity.INFO: ("Info", "Info"),
}

#: The note of the renderer itself at the end of "Notes on interpretation": (German, English).
CONFIDENTIAL_NOTE = ("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.",
                     "The results reflect the state at the time of collection and are confidential.")

#: The statuses that are not rated and not met: counted under "—" next to ✓ and ✗.
OTHER_COUNTS = (DisplayStatus.ACCEPTED, DisplayStatus.MANUAL, DisplayStatus.NOT_ASSESSABLE, DisplayStatus.NOT_APPLICABLE)


class Module:
    """What one scanner adds to the common report. The defaults draw nothing of their own; ad_attack_paths.AdModule and
    baseline_implementation.BaselineModule fill the parts of their scanner."""

    #: the CSS that only this scanner uses (appended to report.css)
    css = ""
    #: the action plan before the chapters of the areas (baseline) or after them (AD)
    plan_before_areas = False
    #: the entries that are not met nor passed are grouped under a subhead of their status (baseline) or follow the open entries (AD)
    group_by_status = False
    #: the appendix lists its entries under a subhead per area
    appendix_by_area = False
    #: show the id of an area in the overview
    area_ids = False

    def __init__(self, b: "Builder") -> None:
        self.b = b
        self.doc = b.doc

    # nouns of the scanner: (German one, German many, English one, English many)
    noun = ("Eintrag", "Einträge", "entry", "entries")
    area_header = ("Bereich", "Area")
    overview_title = ("Bereiche im Überblick", "Areas at a glance")
    item_header = ("Eintrag", "Entry")
    top_caption = ("Wichtigste Befunde", "Main findings")
    top_rows = 6
    identifiers_title = ("Kennungen", "Identifiers")
    score_caption = ("Gesamtindex", "Overall index")
    index_header = ("Index", "Index")

    def title(self, item: Item) -> str:
        return item.title

    def sort_key(self, item: Item) -> tuple:
        return (DisplayStatus.rank(item.display_status), -item.severity_rank, item.id.upper())

    def cover_rows(self) -> list[tuple[str, str]]:
        return []

    def kpis(self) -> list[tuple[str, object, str]]:
        return []

    def summary_left(self) -> str:
        return ""

    def area_value(self, area: Area) -> str:
        return f"{area.score} %" if area.score is not None else "n. b."

    def area_code(self, area: Area) -> str:
        return area.id

    def area_shown(self, area: Area) -> bool:
        return True

    def extra_chapter_count(self) -> int:
        """The number of chapters extra_chapters writes."""
        return 0

    def extra_chapters(self) -> None:
        """Chapters of the scanner after the overview of the areas."""

    def after_areas(self) -> None:
        """Chapters of the scanner after the chapters of the areas and the action plan (baseline: the applications checked next to the system)."""

    def area_end(self, area: Area) -> None:
        """What the scanner adds at the end of the chapter of an area."""

    def row_body(self, item: Item, compact: bool) -> None:
        if not compact and not blank(item.summary):
            self.b.w('<p class="desc">', esc(item.summary), "</p>")

    def recommendation_html(self, item: Item) -> str:
        return esc(item.recommendation)

    def severity_extra(self, item: Item) -> str:
        """The CVSS score after the severity in the appendix."""
        return ""

    def plan_body(self) -> None:
        pass

    def method_extra(self) -> None:
        pass

    def appendix_note(self) -> Optional[str]:
        return None

    def appendix_items(self) -> list[Item]:
        return []

    def appendix_scope(self, items: Sequence[Item]) -> str:
        return ""

    def appendix_entry(self, item: Item) -> None:
        pass

    def appendix_extra(self) -> None:
        """Chapters of the scanner after the technical details of the appendix (baseline: the applications checked next to the system)."""

    def closing_line(self) -> str:
        return self.doc.profile_title


class Builder(PageBuilder):
    def __init__(self, doc: Document, assets: _assets.Assets, part: ReportPart, options: ReportOptions) -> None:
        super().__init__(assets, doc.german)
        self.doc = doc
        self.content = doc.content
        self._part = part
        self.options = options
        self.customer = doc.target.name if blank(options.customer) else options.customer
        #: the title of the documents: the one the scanner wrote into the file
        self.title = doc.report_title
        from . import ad_attack_paths, baseline_implementation
        self.m: Module = (baseline_implementation.BaselineModule if doc.is_baseline else ad_attack_paths.AdModule)(self)
        #: the notes on groups of entries (AD: collective notes): entry id -> note
        self._note_of: dict[str, Note] = {}
        for note in doc.notes:
            for i in note.ids:
                self._note_of.setdefault(i.upper(), note)

    # ------------------------------------------------------------------ helpers for the modules

    def w(self, *chunks: object) -> None:
        self._w(*chunks)

    def l(self, de: str, en: str) -> str:
        return self._l(de, en)

    def p(self, n: int, de_one: str, de_many: str, en_one: str, en_many: str) -> str:
        return self._p(n, de_one, de_many, en_one, en_many)

    def lt(self, pair: tuple[str, str]) -> str:
        return pair[0] if self._de else pair[1]

    def date(self, value) -> str:
        return self._date(value)

    def severity(self, item: Item) -> str:
        return self.lt(SEVERITY_LABELS.get(item.severity, SEVERITY_LABELS[Severity.INFO]))

    def unrated(self, item: Item, with_severity: bool) -> str:
        """The severity of an entry that is not rated (not assessable, not applicable): greyed out with the label of the scanner."""
        c = self.content
        text = (self.severity(item) + self.m.severity_extra(item) + " · " if with_severity else "") + c.unrated_label
        return '<span class="unrated" title="' + esc(c.unrated_tip) + '">' + esc(text) + "</span>"

    def severity_value(self, item: Item, appendix: bool = False) -> str:
        if item.is_rated:
            return esc(self.severity(item) + (self.m.severity_extra(item) if appendix else ""))
        return self.unrated(item, with_severity=appendix)

    def status_and_severity(self, item: Item, appendix: bool = False) -> str:
        """Status and severity of an entry as two separate values (label and value each)."""
        return ('<span class="fv"><span class="fk">Status</span>' + esc(self.doc.status_label(item)) + '</span><span class="fv"><span class="fk">' +
                esc(self._l("Schwere", "Severity")) + "</span>" + self.severity_value(item, appendix) + "</span>")

    def ordered(self, items: Sequence[Item]) -> list[Item]:
        """Most urgent first; the entries of a note on a group follow each other."""
        ordered = sorted(items, key=self.m.sort_key)
        out: list[Item] = []
        # by the note itself, not by its key: the collective notes of a file share one key
        placed: set[int] = set()
        for item in ordered:
            note = self.note_of(item)
            if note is None:
                out.append(item)
            elif id(note) not in placed:
                placed.add(id(note))
                out.extend(sorted((x for x in ordered if self.note_of(x) is note), key=lambda x: _natural(x.id)))
        return out

    def note_of(self, item: Item) -> Optional[Note]:
        return self._note_of.get(item.id.upper())

    @staticmethod
    def counts_of(counts) -> tuple[int, int, int]:
        return counts.get(DisplayStatus.PASS, 0), counts.get(DisplayStatus.FAIL, 0), sum(counts.get(s, 0) for s in OTHER_COUNTS)

    def counter_text(self, counts, spaced: bool) -> str:
        """The counters ✓ met, ✗ not met, — accepted, manual, not assessable or not applicable."""
        values = list(zip(("✓", "✗", "—"), self.counts_of(counts)))
        if spaced:
            return "".join(f"<span>{symbol} {n}</span>" for symbol, n in values)
        return " / ".join(str(n) for _, n in values)

    @staticmethod
    def assessed(counts) -> int:
        return counts.get("total", 0) - sum(counts.get(s, 0) for s in (DisplayStatus.NOT_ASSESSABLE, DisplayStatus.NOT_APPLICABLE, DisplayStatus.MANUAL))

    # ------------------------------------------------------------------ document

    def build(self) -> str:
        appendix = self._part is ReportPart.APPENDIX
        title = f"{self.title}{' · ' + self._l('Technischer Anhang', 'Technical appendix') if appendix else ''} · {self.customer}"
        css = self._assets.css + ("\n" + self.m.css if self.m.css else "")
        self._w('<!doctype html><html lang="', "de" if self._de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                "<title>", esc(title), "</title><style>", css, "</style></head><body>")
        self._w('<div class="toolbar screen-only"><button id="print" type="button">', self._l("Drucken / PDF", "Print / PDF"), "</button></div>")
        self._w('<main id="doc">')
        self._cover()
        if appendix:
            self._appendix()
        else:
            self._management_summary()
            areas = [a for a in self.doc.areas if self.m.area_shown(a)]
            # the chapter numbers of the areas, for the overview
            first = self._chapter + 2 + self.m.extra_chapter_count() + (1 if self.m.plan_before_areas else 0)
            self._area_numbers = {a.id: first + n for n, a in enumerate(areas)}
            self._area_overview()
            self.m.extra_chapters()
            if self.m.plan_before_areas:
                self._plan_chapter()
            for area in areas:
                self._area_chapter(area)
            if not self.m.plan_before_areas:
                self._plan_chapter()
            self.m.after_areas()
            self._manual_review_chapter()
            self._method_chapter()
            self._closing()
        self._w("</main>")
        meta = json_default({
            "customer": self.customer,
            "confidential": self._l("Vertraulich", "Confidential"),
            "continued": self._l("Fortsetzung", "continued"),
            "continuation": self._l("Fortsetzung", "Continued"),
        })
        self._w('<script type="application/json" id="report-meta">', meta.replace("</", "<\\/"), "</script>")
        self._w("<script>", self._assets.script, "</script></body></html>")
        return "".join(self._parts)

    def begin_chapter(self, title: str, code: Optional[str] = None, score_box: Optional[str] = None, stacked: bool = True) -> None:
        self._begin_chapter(self._chapter_number(), title, code, score_box, stacked)

    def begin_appendix_chapter(self, letter: str, title: str) -> None:
        """A chapter of the appendix, numbered by letter (A is the technical details)."""
        self._begin_chapter(letter, title, None, None, stacked=True)

    def end_chapter(self) -> None:
        self._end_chapter()

    # ------------------------------------------------------------------ cover

    def _cover(self) -> None:
        appendix = self._part is ReportPart.APPENDIX

        def body() -> None:
            branding = self._assets.branding
            c = self.content
            self._w('<div class="spectrum"></div><div class="crop tl"></div><div class="crop br"></div>')
            self._w('<div class="page-body"><div class="cover-top"><div>')
            if c.subject:
                self._w('<div class="kicker">', esc(c.subject), "</div>")
            if appendix:
                self._w('<h1 class="cover-title">', self._l("Technischer<br>Anhang", "Technical<br>appendix"), "</h1>")
            else:
                self._w('<h1 class="cover-title">', esc(self.title), "</h1>")
            self._w('<div class="accent-bar"></div>')
            self._w('<div class="cover-sub">', esc(self.title if appendix else self.doc.product_line), "</div>")
            self._w('<div class="cover-customer">', esc(self.customer), "</div></div>")
            self._w('<div class="meta-box"><table>')

            def meta(key: str, value: str) -> None:
                self._w("<tr><td>", esc(key), "</td><td>", esc(value), "</td></tr>")

            meta(self._l("Datum", "Date"), self._date(self.doc.completed_at))
            for key, value in self.m.cover_rows():
                meta(key, value)
            meta("Version", self.doc.tool_label)
            if not blank(self.options.author):
                meta(self._l("Autor", "Author"), self.options.author)
            if c.mode:
                meta(self._l("Modus", "Mode"), c.mode)
            meta(self._l("Einstufung", "Classification"), self._l("Vertraulich", "Confidential"))
            self._w("</table></div></div>")
            claim = c.claim.rstrip(".")
            self._w('<div class="cover-bottom"><div class="claim">', esc(claim), "<i>.</i>" if claim else "", "</div>",
                    '<img class="logo" alt="', esc(branding.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', self._l("Vertraulich", "Confidential"), "</span><span>",
                    esc(f"{self.title.upper()} · {self.customer}"), "</span></div>")

        self._fixed_page("cover", body)

    # ------------------------------------------------------------------ management summary

    def _management_summary(self) -> None:
        rating = self.doc.rating
        self.begin_chapter("Management Summary")
        self._w('<div class="summary-top"><div class="donut-wrap">', self._donut(rating.shown_score, rating.grade),
                '<div class="cap">', esc(self.lt(self.m.score_caption)), "</div></div><div>")
        if not blank(self.doc.management_summary):
            self._w('<p class="summary-text">', esc(self.doc.management_summary), "</p>")
        self._w('<div class="kpis">')
        for key, value, cls in self.m.kpis():
            self._w('<div class="kpi"><div class="k">', esc(key), '</div><div class="v ', cls, '">', esc(str(value)), "</div></div>")
        self._w("</div></div></div>")

        self._w('<div class="summary-bottom">', self.m.summary_left())
        self._w('<table class="top-table"><caption>', esc(self.lt(self.m.top_caption)), "</caption><thead><tr><th></th><th>", esc(self.lt(self.m.area_header)),
                "</th><th>", esc(self.lt(self.m.item_header)), "</th><th>Status</th><th>", self._l("Schwere", "Severity"), "</th></tr></thead>")
        top = self.ordered([i for i in self.doc.items if i.is_open])[: self.m.top_rows]
        for n, item in enumerate(top, start=1):
            area = self.doc.area(item.area)
            self._w('<tr><td class="n">', n, '</td><td class="area">', esc("" if area is None else area.short_title), "</td><td>", esc(self.m.title(item)),
                    '</td><td class="st"><span class="sq sm ', item.display_status, '"></span> ', esc(self.doc.status_label(item)),
                    '</td><td class="sv">', self.severity_value(item), "</td></tr>")
        if not top:
            self._w('<tr><td colspan="5">', esc(self.content.no_open_items), "</td></tr>")
        self._w("</table></div>")
        self.end_chapter()

    # ------------------------------------------------------------------ area overview

    def _area_overview(self) -> None:
        l = self._l
        self.begin_chapter(self.lt(self.m.overview_title))
        if self.content.areas_lead:
            self._w('<p class="lead">', esc(self.content.areas_lead), "</p>")
        ids = self.m.area_ids
        self._w('<table class="area-table', "" if ids else " tight", '"><thead><tr>', "<th></th>" if ids else "", "<th></th><th>", esc(self.lt(self.m.area_header)),
                "</th><th>", esc(self.lt(self.m.index_header)), "</th><th>✓ / ✗ / —</th><th>", l("Kapitel", "Chapter"), "</th></tr></thead><tbody>")
        for area in self.doc.areas:
            number = self._area_numbers.get(area.id)
            self._w("<tr>")
            if ids:
                self._w('<td class="id">', esc(area.id), "</td>")
            self._w('<td><span class="sq sm ', area.status_css, '"></span></td><td>', esc(area.title))
            if self.doc.profile == "advanced" and "basic" in (area.extra.get("profiles") or ()):
                self._w('<span class="basic-tag">BASIC</span>')
            self._w('</td><td class="pct"><span class="bar"><i style="width:', area.score or 0, '%"></i></span>', esc(self.m.area_value(area)),
                    '</td><td class="num">', self.counter_text(area.counts, spaced=False), '</td><td class="num">', f"{number:02d}" if number else "", "</td></tr>")
        self._w("</tbody></table>")
        self._w('<p class="counter-legend">', esc(l("✓ erfüllt · ✗ nicht erfüllt · — akzeptiert, manuell zu prüfen, nicht bewertbar oder nicht zutreffend",
                                                     "✓ met · ✗ not met · — accepted, review by hand, not assessable or not applicable")), "</p>")
        self.end_chapter()

    # ------------------------------------------------------------------ one chapter per area

    def _score_box(self, area: Area) -> str:
        return self.score_box(area.score, area.counts)

    def score_box(self, score: Optional[int], counts) -> str:
        """The box next to the title of a chapter: the share met, how many entries were assessed and the counters."""
        n = counts.get("total", 0)
        assessed = self.assessed(counts)
        one, many, en_one, en_many = self.m.noun
        return ('<div class="scorebox"><div class="pct">' + (f"{score} %" if score is not None else "n. b.") + "</div>"
                '<div class="sub">' + esc(self._p(n, f"{assessed} von 1 {one} bewertet", f"{assessed} von {{n}} {many} bewertet",
                                                  f"{assessed} of 1 {en_one} assessed", f"{assessed} of {{n}} {en_many} assessed")) + "</div>"
                f'<div class="bar"><i style="width:{score or 0}%"></i></div><div class="counts">' + self.counter_text(counts, spaced=True) + "</div></div>")

    def _area_chapter(self, area: Area) -> None:
        self.begin_chapter(area.title, self.m.area_code(area), self._score_box(area), stacked=False)
        if not blank(area.summary):
            self._w('<p class="lead"><span class="muted">', self._l("Prüfumfang: ", "Scope: "), "</span>", esc(area.summary), "</p>")
        items = self.ordered(self.doc.items_of(area))
        if self.m.group_by_status:
            groups = [(None, [i for i in items if i.display_status == DisplayStatus.FAIL])]
            groups += [(self.content.scale_label(s), [i for i in items if i.display_status == s])
                       for s in (DisplayStatus.MANUAL, DisplayStatus.ACCEPTED, DisplayStatus.NOT_ASSESSABLE, DisplayStatus.NOT_APPLICABLE)]
            for caption, members in groups:
                if caption is not None and members:
                    self._w('<div class="subhead">', esc(f"{caption} ({len(members)})"), "</div>")
                for item in members:
                    self.row(item, compact=caption is not None and item.display_status != DisplayStatus.MANUAL)
        else:
            noted: set[int] = set()
            for item in items:
                if item.display_status == DisplayStatus.PASS:
                    continue
                note = self.note_of(item)
                if note is not None and id(note) not in noted and sum(1 for i in items if self.note_of(i) is note) >= 2:
                    # one note above the entries of the group (kept on a page with the first of them); the entries stay separate
                    noted.add(id(note))
                    self._w('<div class="keep"><div class="group-note">', esc(note.text), "</div>")
                    self.row(item, compact=False)
                    self._w("</div>")
                    continue
                self.row(item, compact=False)
        passed = [i for i in items if i.display_status == DisplayStatus.PASS]
        if passed:
            self._w('<div class="subhead">', esc(self._l(f"Erfüllte Anforderungen ({len(passed)})", f"Requirements met ({len(passed)})")), "</div>")
            for item in passed:
                self.row(item, compact=True)
        self.m.area_end(area)
        self.end_chapter()

    def row(self, item: Item, compact: bool) -> None:
        self._w('<div class="row', " compact" if compact else "", '"><div class="id">', esc(item.id), '</div><div><span class="sq ',
                item.display_status, " sm" if compact else "", '"></span></div><div><h4>', esc(self.m.title(item)), "</h4>")
        self.m.row_body(item, compact)
        self._w('</div><div class="rec"><span class="lbl">', self.status_and_severity(item), "</span>")
        if compact:
            self._w("—")
        elif item.display_status in (DisplayStatus.FAIL, DisplayStatus.ACCEPTED) and not blank(item.recommendation):
            self._w('<div class="md">', self.m.recommendation_html(item), "</div>")
        elif item.display_status != DisplayStatus.PASS and self.scale_text(item.display_status):
            self._w('<span class="muted">', esc(self.scale_text(item.display_status)), "</span>")
        else:
            self._w("—")
        self._w("</div></div>")

    def scale_text(self, status: str) -> str:
        return next((e.text for e in self.content.scale if e.status == status), "")

    # ------------------------------------------------------------------ action plan

    def _plan_chapter(self) -> None:
        plan = self.doc.plan
        self.begin_chapter(self._l("Maßnahmenplan", "Action plan"))
        if self.content.plan_lead:
            self._w('<p class="lead">', esc(self.content.plan_lead), "</p>")
        if not plan.packages:
            self._w('<p class="lead">', esc(self.content.no_open_items), "</p>")
        elif plan.note:
            self._w('<p class="plan-note">', esc(plan.note), "</p>")
        self.m.plan_body()
        self.end_chapter()

    def effort(self, effort: str) -> str:
        if effort == "quick":
            return self._l("Kurzfristig (Stunden–Tage)", "Quick (hours–days)")
        if effort == "medium":
            return self._l("Mittel (Tage–Wochen)", "Medium (days–weeks)")
        if effort == "project":
            return self._l("Projekt (Wochen–Monate)", "Project (weeks–months)")
        return effort

    @staticmethod
    def score(value: Optional[int]) -> str:
        return "–" if value is None else str(value)

    # ------------------------------------------------------------------ manual review items

    def _manual_review_chapter(self) -> None:
        """The manual review items of every area and the entries to review by hand, by area. Only when there is one of them."""
        groups = []
        for area in self.doc.areas:
            items = [i for i in self.ordered(self.doc.items_of(area)) if i.display_status == DisplayStatus.MANUAL]
            if area.manual_review or items:
                groups.append((area, items))
        if not groups:
            return
        self.begin_chapter(self._l("Manuelle Prüfpunkte", "Manual review"))
        if self.content.manual_review_lead:
            self._w('<p class="lead">', esc(self.content.manual_review_lead), "</p>")
        for area, items in groups:
            self._w('<div class="keep"><div class="subhead">', esc(f"{area.title} ({len(area.manual_review) + len(items)})"), "</div>")
            if area.manual_review:
                self._w('<div class="box manual"><ul>')
                for m in area.manual_review:
                    self._w('<li><span class="mr-id">', esc(m.id), "</span> ", esc(m.title))
                    if not blank(m.text):
                        self._w('<span class="mr-text">', esc(m.text), "</span>")
                    self._w("</li>")
                self._w("</ul></div>")
            self._w("</div>")
            for item in items:
                self.row(item, compact=False)
        self.end_chapter()

    # ------------------------------------------------------------------ method

    def _method_chapter(self) -> None:
        """The steps, the rating scale, the notes and the identifiers come from the scanner (reportContent); the renderer adds its notes on the
        appendix and on confidentiality."""
        l = self._l
        c = self.content
        self.begin_chapter(l("Methodik", "Method"))
        if c.method_title:
            self._w('<div class="subhead">', esc(c.method_title), "</div>")
        if c.steps:
            self._w('<div class="steps">')
            for n, s in enumerate(c.steps, start=1):
                self._w('<div class="step', " on" if n == len(c.steps) else "", '"><div class="b">', n, "</div><h4>", esc(s.title), "</h4><p>", esc(s.text), "</p></div>")
            self._w("</div>")
        self._w('<div class="two"><div class="box scale"><div class="t">', l("Bewertungsskala", "Rating scale"), "</div><ul>")
        for entry in c.scale:
            self._w('<li><span class="sq ', esc(entry.status), '"></span><span><b>', esc(entry.label), "</b> — ", esc(entry.text), "</span></li>")
        self._w('</ul></div><div class="box notes"><div class="t">', l("Hinweise zur Interpretation", "Notes on interpretation"), "</div><ul>")
        own = [x for x in (self.m.appendix_note(), self.lt(CONFIDENTIAL_NOTE)) if x]
        for note in (*c.notes, *own):
            self._w("<li>", esc(note), "</li>")
        self._w("</ul></div></div>")
        if c.identifiers:
            self._w('<div class="box ids"><div class="t">', esc(self.lt(self.m.identifiers_title)), '</div><table class="id-table"><thead><tr><th>',
                    l("Kennung", "Identifier"), "</th><th>", l("Bedeutung", "Meaning"), "</th></tr></thead><tbody>")
            for row in c.identifiers:
                self._w('<tr><td class="mono">', esc(row.id), "</td><td>", esc(row.meaning), "</td></tr>")
            self._w("</tbody></table>")
            for note in c.identifier_notes:
                self._w('<p class="id-note">', esc(note), "</p>")
            self._w("</div>")
        self.m.method_extra()
        warnings = self.doc.collection_warnings
        if warnings:
            self._w('<div class="box ids"><div class="t">', esc(f"{l('Hinweise der Datenerhebung', 'Collection warnings')} ({len(warnings)})"), "</div><ul>")
            for w in warnings[:30]:
                self._w("<li>", esc(w), "</li>")
            self._w("</ul></div>")
        self.end_chapter()

    # ------------------------------------------------------------------ appendix

    def _appendix(self) -> None:
        l = self._l
        items = self.m.appendix_items()
        self._begin_chapter("A", l("Technische Details", "Technical details"), None, None, stacked=True)
        date = self._date(self.doc.completed_at)
        scope = self.m.appendix_scope(items)
        self._w('<p class="lead">', esc(l(f"Anhang zum Bericht „{self.title}“ vom {date}. {scope} Die vollständigen Daten stehen in der Befund-JSON.",
                                          f'Appendix to the report "{self.title}" of {date}. {scope} The complete data is in the findings JSON.')), "</p>")
        if self.m.appendix_by_area:
            for area in self.doc.areas:
                members = [i for i in items if i.area == area.id]
                if not members:
                    continue
                self._w('<div class="subhead">', esc(f"{area.title} ({len(members)})"), "</div>")
                for item in members:
                    self.m.appendix_entry(item)
        else:
            for item in items:
                self.m.appendix_entry(item)
        self._end_chapter()
        self.m.appendix_extra()

    # ------------------------------------------------------------------ closing page

    def _closing(self) -> None:
        def body() -> None:
            l = self._l
            b = self._assets.branding
            self._w('<div class="spectrum"></div><div class="page-body"><div><div class="kicker">', esc(self.title), "</div>")
            self._w('<div class="statement">', esc(l("Kennen.", "Know.")), "<br>", esc(l("Schützen.", "Protect.")), "<br><span>",
                    esc(self.content.closing), "</span></div></div>")
            self._w('<div class="closing-foot"><div><div class="k">', l("Adresse", "Address"), "</div>", esc(b.company))
            for line in b.address:
                self._w("<br>", esc(line))
            self._w('</div><div><div class="k">', l("Kontakt", "Contact"), "</div>", esc(b.phone), "<br>", esc(b.email), "<br>", esc(b.web), "</div>")
            self._w('<div><div class="k">', l("Bericht", "Report"), "</div>", esc(self.customer), "<br>", esc(self._date(self.doc.completed_at)), "<br>",
                    esc(self.m.closing_line()), "</div>")
            self._w('<img class="logo small" alt="', esc(b.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', l("Vertraulich", "Confidential"), '</span><span class="page-no"></span></div>')

        self._fixed_page("closing", body)


def _natural(text: str) -> tuple:
    return tuple(int(p) if p.isdecimal() else p.upper() for p in re.split(r"(\d+)", text))


def short(html: str, limit: int) -> str:
    """Keeps a narrative text short enough for the appendix: the HTML up to the end of the first paragraph or list item after `limit` characters
    of text; open lists are closed. The full text is in the findings JSON."""
    text = 0
    in_tag = False
    for i, c in enumerate(html):
        if c == "<":
            in_tag = True
        elif c == ">":
            in_tag = False
            if text >= limit and any(_ends_with(html, i, tag) for tag in ("</p>", "</li>", "</pre>")):
                cut = html[: i + 1]
                for kind in ("ol", "ul"):
                    unclosed = cut.count("<" + kind) - cut.count("</" + kind + ">")
                    cut += ("</" + kind + ">") * max(unclosed, 0)
                return cut
        elif not in_tag:
            text += 1
    return html


def _ends_with(s: str, index: int, tag: str) -> bool:
    return index + 1 >= len(tag) and s[index + 1 - len(tag): index + 1] == tag

