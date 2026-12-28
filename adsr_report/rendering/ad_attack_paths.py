"""The parts of the report that only the AD-Security Scanner has: the attack paths to Tier 0, the affected objects of a check (a table or the lines
of its details), the CVSS score, the radar of the audit areas, the action plan as rows of work packages and the entries of the technical appendix
(risk, remediation, references). Reads items[].check and scannerData of the AD-Security Scanner (see $defs/adCheck of the schema)."""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any, Callable, Optional, Sequence

from ..model.document import Area, DisplayStatus, Item
from . import markdown_lite
from .report import Module, blank, short
from .text import esc, fmt_decimal_1, fmt_num

#: The check of the attack path analysis.
ATTACK_PATH_CHECK_ID = "PC-PATH-001"
#: Rows of affected objects shown in a row of an area chapter and in the technical appendix.
ROW_OBJECTS = 3
APPENDIX_OBJECTS = 6


def _check(item: Item) -> dict:
    return item.data if isinstance(item.data, dict) else {}


def _text(check: dict, key: str) -> str:
    v = check.get(key)
    return v if isinstance(v, str) else ""


def _strings(check: dict, key: str) -> list[str]:
    v = check.get(key)
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _cvss(check: dict) -> Decimal:
    v = check.get("cvssScore")
    if isinstance(v, bool) or not isinstance(v, (int, Decimal)):
        return Decimal(0)
    return Decimal(v)


def _table(check: dict) -> Optional[tuple[list[str], list[list[str]]]]:
    """check.table: { columns, rows }. None without columns; every row is cut or padded to the columns."""
    value = check.get("table")
    if not isinstance(value, dict) or not isinstance(value.get("columns"), list) or not value["columns"]:
        return None
    columns = [_cell(c) for c in value["columns"]]
    rows: list[list[str]] = []
    for row in value.get("rows") if isinstance(value.get("rows"), list) else []:
        if isinstance(row, list):
            cells = [_cell(c) for c in row[: len(columns)]]
            rows.append(cells + [""] * (len(columns) - len(cells)))
    return columns, rows


def _cell(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def has_findings(item: Item) -> bool:
    """The check found something (Fail or Warning) and is shown as not met: it has affected objects and remediation."""
    return item.status in ("Fail", "Warning") and item.display_status == DisplayStatus.FAIL


class AdModule(Module):
    plan_before_areas = False
    group_by_status = False
    appendix_by_area = False
    area_ids = True
    noun = ("Check", "Checks", "check", "checks")
    area_header = ("Prüfgebiet", "Audit area")
    overview_title = ("Prüfgebiete im Überblick", "Audit areas at a glance")
    item_header = ("Check", "Check")
    top_caption = ("Top-Findings", "Top-Findings")
    top_rows = 6
    identifiers_title = ("Kennungen der Prüfungen", "Check identifiers")
    score_caption = ("Gesamtindex", "Overall index")
    index_header = ("Index", "Index")

    def sort_key(self, item: Item) -> tuple:
        weight = _check(item).get("postureWeight")
        weight = weight if isinstance(weight, (int, Decimal)) and not isinstance(weight, bool) else 0
        return (DisplayStatus.rank(item.display_status), -item.severity_rank, -weight, item.id.upper())

    # ------------------------------------------------------------------ cover and summary

    def cover_rows(self) -> list[tuple[str, str]]:
        b = self.b
        return [
            (b.l("Domäne", "Domain"), self.doc.target.domain or self.doc.target.name),
            (b.l("Profil", "Profile"), " · ".join(part for part in (
                self.doc.content.profile, b.p(len(self.doc.areas), "1 Prüfgebiet", "{n} Prüfgebiete", "1 audit area", "{n} audit areas")) if part)),
        ]

    def kpis(self) -> list[tuple[str, object, str]]:
        b = self.b
        r = self.doc.rating
        critical = r.fail_by_severity.get("critical", 0)
        return [
            (b.l("Prüfgebiete", "Audit areas"), len(self.doc.areas), ""),
            ("Checks", len(self.doc.items), ""),
            (b.l("Bewertet", "Assessed"), sum(1 for i in self.doc.items if i.is_rated and i.display_status != DisplayStatus.MANUAL), ""),
            ("Findings", r.counts.get(DisplayStatus.FAIL, 0), ""),
            (b.l("Kritische Findings", "Critical findings"), critical, "crit" if critical > 0 else ""),
        ]

    def summary_left(self) -> str:
        return ('<div>' + self._radar() + '<div class="legend">■ ' + self.b.l("Index je Prüfgebiet (0–100)", "Index per audit area (0–100)") + "</div></div>")

    def _radar(self) -> str:
        areas = self.doc.areas
        n = len(areas)
        if n < 3:
            return ""
        cx, cy, radius = 160.0, 118.0, 82.0

        def point(i: int, value: float) -> tuple[float, float]:
            angle = -math.pi / 2 + 2 * math.pi * i / n
            return cx + math.cos(angle) * radius * value, cy + math.sin(angle) * radius * value

        def f1(v: float) -> str:
            return fmt_num(v, 1)

        def poly(value: Callable[[int], float]) -> str:
            pts = []
            for i in range(n):
                x, y = point(i, value(i))
                pts.append(f"{f1(x)},{f1(y)}")
            return " ".join(pts)

        sb = ['<svg viewBox="0 0 320 240" width="112mm" height="84mm" role="img" aria-label="Radar">']
        for ring in (0.25, 0.5, 0.75, 1.0):
            sb.append(f'<polygon points="{poly(lambda _i, ring=ring: ring)}" fill="{"#f7f6f3" if ring == 1.0 else "none"}" stroke="#dcdcd9" stroke-width="0.7"/>')
        for i in range(n):
            x, y = point(i, 1)
            sb.append(f'<line x1="{fmt_num(cx, 0)}" y1="{fmt_num(cy, 0)}" x2="{f1(x)}" y2="{f1(y)}" stroke="#dcdcd9" stroke-width="0.7"/>')
        sb.append(f'<polygon points="{poly(lambda i: (areas[i].score or 0) / 100.0)}" fill="#ded1eb" fill-opacity="0.7" stroke="#6e2dc8" stroke-width="1.6"/>')
        for i in range(n):
            x, y = point(i, (areas[i].score or 0) / 100.0)
            sb.append(f'<rect x="{f1(x - 2)}" y="{f1(y - 2)}" width="4" height="4" fill="#6e2dc8"/>')
            lx, ly = point(i, 1.17)
            anchor = "middle" if abs(lx - cx) < 8 else "end" if lx < cx else "start"
            sb.append(f'<text x="{f1(lx)}" y="{f1(ly)}" text-anchor="{anchor}" font-family="Arial" font-size="7.4" font-weight="700" fill="#1a1a1a">{esc(areas[i].short_title)}</text>')
            value = str(areas[i].score) if areas[i].score is not None else "n. b."
            sb.append(f'<text x="{f1(lx)}" y="{f1(ly + 8)}" text-anchor="{anchor}" font-family="DM Mono, monospace" font-size="6.4" fill="#6e2dc8">{value}</text>')
        sb.append("</svg>")
        return "".join(sb)

    def area_value(self, area: Area) -> str:
        if area.score is None:
            return "n. b."
        return f"{area.score} · {area.grade or _grade(area.score)}"

    # ------------------------------------------------------------------ rows

    def recommendation_html(self, item: Item) -> str:
        return markdown_lite.to_html(item.recommendation)

    def severity_extra(self, item: Item) -> str:
        cvss = _cvss(_check(item))
        return f" · CVSS {fmt_decimal_1(cvss)}" if cvss > 0 else ""

    def row_body(self, item: Item, compact: bool) -> None:
        if compact:
            return
        b = self.b
        check = _check(item)
        if not blank(item.summary):
            b.w('<p class="desc">', esc(item.summary), "</p>")
        if has_findings(item) and item.id.upper() != ATTACK_PATH_CHECK_ID:
            self._objects(check, ROW_OBJECTS, lambda more: b.p(
                more, "… 1 weiterer Eintrag im technischen Anhang", "… {n} weitere Einträge im technischen Anhang",
                "… 1 more entry in the technical appendix", "… {n} more entries in the technical appendix"))
        note = self._collection_note(item)
        if note:
            b.w('<div class="note"><span class="k">', esc(b.l("Hinweis zur Erhebung", "Collection note")), '</span><div class="md">', note, "</div></div>")

    def _collection_note(self, item: Item) -> str:
        """The note on how the data was collected; for a partly assessable check the note of the scanner on it first."""
        check = _check(item)
        parts = []
        if check.get("assessment") == "partial" and self.doc.content.partial_note:
            parts.append("<p>" + esc(self.doc.content.partial_note) + "</p>")
        if not blank(_text(check, "collectionNote")):
            parts.append(short(markdown_lite.to_html(_text(check, "collectionNote")), 300))
        return "".join(parts)

    def _objects(self, check: dict, limit: int, more_text: Callable[[int], str]) -> None:
        """The first affected objects of a check: the table with its columns, else the lines of the details."""
        b = self.b
        table = _table(check)
        details = _strings(check, "details")
        if table is not None and table[1]:
            columns, rows = table
            b.w('<table class="objs-table"><thead><tr>', "".join(f"<th>{esc(c)}</th>" for c in columns), "</tr></thead><tbody>")
            for row in rows[:limit]:
                b.w("<tr>", "".join(f"<td>{esc(c)}</td>" for c in row), "</tr>")
            b.w("</tbody></table>")
            if len(rows) > limit:
                b.w('<div class="objs">', esc(more_text(len(rows) - limit)), "</div>")
        elif details:
            b.w('<div class="objs">')
            for detail in details[:limit]:
                b.w(esc(detail), "<br>")
            if len(details) > limit:
                b.w(esc(more_text(len(details) - limit)))
            b.w("</div>")

    # ------------------------------------------------------------------ attack paths

    def area_end(self, area: Area) -> None:
        item = self.doc.item(ATTACK_PATH_CHECK_ID)
        if item is None or not any(i.upper() == ATTACK_PATH_CHECK_ID for i in area.item_ids):
            return
        data = _check(item).get("data")
        paths = data.get("attackPaths") if isinstance(data, dict) else None
        if not isinstance(paths, list) or not paths:
            return
        b = self.b
        l = b.l
        texts = self.doc.content.attack_paths
        b.w('<div class="subhead">', esc(f"{texts.title or l('Angriffspfade', 'Attack paths')} ({len(paths)})"), "</div>")
        for path in (p for p in paths if isinstance(p, dict)):
            entry = _text(path, "entry")
            entry_kind = _text(path, "entryKind")
            exposed = path.get("exposedUsers") if isinstance(path.get("exposedUsers"), int) else 0
            length = path.get("length") if isinstance(path.get("length"), int) else 0
            kind = {
                "broad": texts.broad_entry or l("jedes Konto", "every account"),
                "group": l("Gruppe", "group"),
                "user": l("Benutzer", "user"),
                "computer": "Computer",
            }.get(entry_kind, l("Prinzipal", "principal"))
            exposure = (" · " + b.p(exposed, "1 Benutzer über Mitgliedschaft", "{n} Benutzer über Mitgliedschaft",
                                    "1 user through membership", "{n} users through membership")
                        if entry_kind != "broad" and exposed > 0 else "")
            b.w('<div class="path"><div class="entry"><b>', esc(entry), "</b><span>", esc(kind + exposure), " · ",
                esc(b.p(length, "1 Schritt", "{n} Schritte", "1 step", "{n} steps")),
                '</span></div><div class="chain"><span class="node">', esc(entry), "</span>")
            steps = path.get("steps")
            for step in (s for s in (steps if isinstance(steps, list) else []) if isinstance(s, dict)):
                tier0 = _text(step, "toKind") == "tier0"
                b.w('<span class="rel">', esc(_text(step, "relation")), '</span><span class="node', " t0" if tier0 else "", '">',
                    esc((texts.target or _text(step, "to")) if tier0 else _text(step, "to")), "</span>")
            b.w("</div></div>")

    # ------------------------------------------------------------------ action plan

    def plan_body(self) -> None:
        b = self.b
        l = b.l
        b.w('<div class="plan-row head"><span>', l("Phase", "Phase"), "</span><span>", l("Arbeitspaket", "Work package"), "</span><span>",
            l("Verantwortlich", "Owner"), "</span><span>", l("Aufwand", "Effort"), "</span><span>", l("Befunde", "Findings"), "</span><span>",
            l("Index danach", "Index after"), "</span></div>")
        for phase, _, package in self.doc.plan.packages:
            b.w('<div class="plan-row"><span class="ph">', phase.number, "</span><span><b>", esc(package.title), '</b><span class="goal">',
                esc(package.goal), "</span></span><span>", esc(package.owner), '</span><span class="num">',
                esc(b.effort(package.effort)), '</span><span class="num">✗ ', package.fail,
                '</span><span class="num">', b.score(package.score_before), " → ", b.score(package.score_after), "</span></div>")

    # ------------------------------------------------------------------ method

    def appendix_note(self) -> Optional[str]:
        return self.b.l("Betroffene Objekte, Risiko und Maßnahmen je Befund stehen im technischen Anhang, der als separate Datei ausgegeben wird.",
                        "Affected objects, risk and remediation of each finding are in the technical appendix, which is written as a separate file.")

    # ------------------------------------------------------------------ appendix

    def appendix_items(self) -> list[Item]:
        out = []
        for area in self.doc.areas:
            for item in self.doc.items_of(area):
                if has_findings(item) and (item.area or "").upper() == area.id.upper():
                    out.append(item)
        return out

    def appendix_scope(self, items: Sequence[Item]) -> str:
        b = self.b
        if not items:
            return b.l("Es gibt keine offenen Befunde.", "There are no open findings.")
        return (b.l("Für ", "For ") + b.p(len(items), "den offenen Befund", "jeden der {n} offenen Befunde", "the open finding", "each of the {n} open findings") +
                b.l(", geordnet nach Prüfgebiet: betroffene Objekte, Risiko, Maßnahmen und Referenzen.",
                    ", ordered by audit area: affected objects, risk, remediation and references."))

    def appendix_entry(self, item: Item) -> None:
        b = self.b
        check = _check(item)
        b.w('<div class="row ax"><div class="id">', esc(item.id), "<br>", esc(item.area), '</div><div><span class="sq ', item.display_status,
            '"></span></div><div><h4>', esc(item.title), "</h4>", '<p class="desc">', esc(item.summary), "</p>")
        table = _table(check)
        if _strings(check, "details") or (table is not None and table[1]):
            count = check.get("affectedCount") if isinstance(check.get("affectedCount"), int) else 0
            b.w('<div class="k">', esc(b.l(f"Betroffene Objekte ({count})", f"Affected objects ({count})")), "</div>")
            self._objects(check, APPENDIX_OBJECTS, lambda more: b.p(
                more, "… 1 weiterer Eintrag in der Befund-JSON", "… {n} weitere Einträge in der Befund-JSON",
                "… 1 more entry in the findings JSON", "… {n} more entries in the findings JSON"))
        risk = _risk_text(check)
        if not blank(risk):
            b.w('<div class="k">', b.l("Risiko", "Risk"), '</div><div class="md">', short(markdown_lite.to_html(risk), 160), "</div>")
        note = self._collection_note(item)
        if note:
            b.w('<div class="k">', b.l("Hinweis zur Erhebung", "Collection note"), '</div><div class="md">', note, "</div>")
        b.w('</div><div class="rec"><span class="lbl">', b.status_and_severity(item, appendix=True), "</span>")
        mitigation = _text(check, "mitigationGuidance") if not blank(_text(check, "mitigationGuidance")) else item.recommendation
        if not blank(mitigation):
            b.w('<div class="md">', short(markdown_lite.to_html(mitigation), 420), "</div>")
        reference = next((r for r in [_text(check, "referenceUrl"), *_strings(check, "additionalReferences")] if not blank(r)), None)
        mitre = _strings(check, "mitreAttackTechniques")
        if reference is not None or mitre:
            b.w('<div class="refs">', esc(reference or ""))
            if mitre:
                b.w("" if reference is None else "<br>", "MITRE ATT&amp;CK: ", esc(", ".join(mitre)))
            b.w("</div>")
        b.w("</div></div>")


def _risk_text(check: dict) -> str:
    """The text of the risk section: riskAndImpact; when it is blank, the technical background for a check without a collection note, else the
    extended description (the technical background is methodology there and lives in the collection note). "" when there is nothing to show."""
    if not blank(_text(check, "riskAndImpact")):
        return _text(check, "riskAndImpact")
    if blank(_text(check, "collectionNote")):
        return _text(check, "technicalBackground")
    return _text(check, "extendedDescription")


def _grade(index: int) -> str:
    return "A" if index >= 90 else "B" if index >= 80 else "C" if index >= 70 else "D" if index >= 50 else "F"
