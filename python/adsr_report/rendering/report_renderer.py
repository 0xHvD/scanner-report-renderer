"""The report of the AD-Security-Scanner (basic and advanced check): one self-contained HTML file with A4 landscape pages in the r-tec
look, organised by the audit areas of the profile. Cover, management summary, overview of the audit areas, one chapter per audit area
with its findings and manual review items, action plan, method, technical appendix and closing page. Printing it from a browser gives
the PDF."""

from __future__ import annotations

import enum
import math
import os
from typing import Callable, Iterable, Optional

from .. import output_protection
from ..model import (
    AuditArea,
    AuditAreaResult,
    AuditText,
    CheckOutcome,
    CheckSeverity,
    Finding,
    Loc,
    PostureScoring,
    ReportOptions,
    ScanData,
    ScanProfile,
)
from . import assets as _assets
from . import markdown_lite
from .text import date_short, esc, fmt_decimal_1, fmt_num, json_default

ATTACK_PATH_CHECK_ID = ScanData.ATTACK_PATH_CHECK_ID


class ReportPart(enum.Enum):
    #: The report itself: cover, summary, audit areas, action plan, method.
    MAIN = "main"
    #: The technical appendix, exported as a separate file: affected objects, risk, remediation and references of every open finding.
    APPENDIX = "appendix"


def appendix_path(report_path: str, language: Optional[str]) -> str:
    """The path of the separate technical appendix next to the report: name-Anhang.html (German) or name-Appendix.html."""
    directory, name = os.path.split(report_path)
    stem = os.path.splitext(name)[0]
    suffix = "-Anhang" if (language or "").lower() == "de" else "-Appendix"
    return os.path.join(directory, stem + suffix + ".html")


class ReportRenderer:
    def write_to_file(self, report: ScanData, path: str, options: Optional[ReportOptions] = None,
                      part: ReportPart = ReportPart.MAIN) -> None:
        html = self.render(report, options, part)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as stream:
            stream.write(html)
        output_protection.restrict(path)

    def render(self, report: ScanData, options: Optional[ReportOptions] = None, part: ReportPart = ReportPart.MAIN) -> str:
        with Loc.use(report.language):
            return _Builder(report, _assets.shared(), part, options or ReportOptions()).build()

    @staticmethod
    def management_summary_text(report: ScanData) -> str:
        """The text of the management summary, in the current language (see Loc.use)."""
        return _Builder(report, _assets.shared(), ReportPart.MAIN, ReportOptions()).summary_only()


def _status(outcome: CheckOutcome) -> tuple[str, str, str]:
    return {
        CheckOutcome.FAIL: ("fail", "Nicht erfüllt", "Not met"),
        CheckOutcome.WARNING: ("warn", "Teilweise erfüllt", "Partly met"),
        CheckOutcome.PASS: ("pass", "Erfüllt", "Met"),
        CheckOutcome.ACCEPTED: ("acc", "Risiko akzeptiert", "Risk accepted"),
    }.get(outcome, ("na", "Nicht bewertbar", "Not assessed"))


def _area_status_css(status: str) -> str:
    return {"fail": "fail", "warning": "warn", "pass": "pass"}.get(status, "na")


def _rank(outcome: CheckOutcome) -> int:
    if outcome is CheckOutcome.FAIL:
        return 0
    if outcome is CheckOutcome.WARNING:
        return 1
    if outcome is CheckOutcome.ACCEPTED:
        return 2
    if outcome in (CheckOutcome.NOT_APPLICABLE, CheckOutcome.ERROR):
        return 3
    return 4


def _not_assessed(outcome: CheckOutcome) -> bool:
    return outcome in (CheckOutcome.NOT_APPLICABLE, CheckOutcome.ERROR)


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


class _Builder:
    def __init__(self, report: ScanData, assets: _assets.Assets, part: ReportPart, options: ReportOptions) -> None:
        self._report = report
        self._assets = assets
        self._part = part
        self._options = options
        self._profile = report.profile
        self._areas = report.areas
        self._de = Loc.is_german()
        self._customer = report.domain if _blank(options.customer) else options.customer
        self._chapter = 0
        self._parts: list[str] = []
        # case-insensitive, the first finding of an id wins
        self._results: dict[str, Finding] = {}
        for f in report.findings:
            self._results.setdefault(f.definition.id.upper(), f)

    # ------------------------------------------------------------------ helpers

    def _w(self, *chunks: object) -> None:
        self._parts.extend(str(c) for c in chunks)

    def _l(self, de: str, en: str) -> str:
        return de if self._de else en

    def _tx(self, text: AuditText) -> str:
        return text.de if self._de else text.en

    @property
    def _profile_name(self) -> str:
        return "Basic" if self._profile is ScanProfile.BASIC else "Advanced"

    def _date(self, value) -> str:
        return date_short(value, self._de)

    def _severity(self, severity: CheckSeverity) -> str:
        return {
            CheckSeverity.CRITICAL: self._l("Kritisch", "Critical"),
            CheckSeverity.HIGH: self._l("Hoch", "High"),
            CheckSeverity.MEDIUM: self._l("Mittel", "Medium"),
            CheckSeverity.LOW: self._l("Niedrig", "Low"),
        }.get(severity, "Info")

    def _ordered(self, results: Iterable[Finding]) -> list[Finding]:
        return sorted(results, key=lambda r: (
            _rank(r.outcome), -int(r.definition.severity), -PostureScoring.weight(r.definition), r.definition.id.upper()))

    def _chapter_number(self) -> str:
        self._chapter += 1
        return f"{self._chapter:02d}"

    def _effort(self, effort: str) -> str:
        if effort == "quick":
            return self._l("Kurzfristig (Stunden–Tage)", "Quick (hours–days)")
        if effort == "medium":
            return self._l("Mittel (Tage–Wochen)", "Medium (days–weeks)")
        return self._l("Projekt (Wochen–Monate)", "Project (weeks–months)")

    # ------------------------------------------------------------------ document

    def build(self) -> str:
        title = f"{self._assets.branding.product} {self._profile_name}" \
                f"{' · ' + self._l('Technischer Anhang', 'Technical appendix') if self._part is ReportPart.APPENDIX else ''} · {self._customer}"
        self._w('<!doctype html><html lang="', "de" if self._de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                "<title>", esc(title), "</title><style>", self._assets.css, "</style></head><body>")
        self._w('<div class="toolbar screen-only"><button id="print" type="button">', self._l("Drucken / PDF", "Print / PDF"), "</button></div>")
        self._w('<main id="doc">')

        if self._part is ReportPart.APPENDIX:
            self._cover()
            self._appendix()
        else:
            self._cover()
            self._management_summary()
            self._area_overview()
            for area in self._areas:
                self._area_chapter(area)
            self._action_plan_chapter()
            self._method_chapter()
            self._closing()

        self._w("</main>")
        meta = json_default({
            "customer": self._customer,
            "confidential": self._l("Vertraulich", "Confidential"),
            "continued": self._l("Fortsetzung", "continued"),
            "continuation": self._l("Fortsetzung", "Continued"),
        })
        self._w('<script type="application/json" id="report-meta">', meta.replace("</", "<\\/"), "</script>")
        self._w("<script>", self._assets.script, "</script></body></html>")
        return "".join(self._parts)

    # ------------------------------------------------------------------ building blocks

    def _fixed_page(self, cls: str, body: Callable[[], None]) -> None:
        self._w('<section class="page fixed ', cls, '">')
        body()
        self._w("</section>")

    def _begin_chapter(self, number: str, title: str, code: Optional[str], score_box: Optional[str], stacked: bool) -> None:
        self._w('<section class="chapter" data-kicker="', esc(f"{number} · {title}"), '" data-title="', esc(title), '">')
        self._w('<div class="opener', " stacked" if stacked else "", '"><div class="heading"><div class="chap-num">', number, "</div><div>",
                '<h2 class="chap-title">', esc(title), "</h2>")
        if not _blank(code):
            self._w('<div class="chap-code">', esc(code), "</div>")
        self._w("</div></div>", score_box or "", '</div><div class="flow">')

    def _end_chapter(self) -> None:
        self._w("</div></section>")

    def _score_box(self, index: Optional[int], assessed: int, checks: int, passed: int, warnings: int, failed: int, not_assessed: int) -> str:
        sb = ['<div class="scorebox">']
        sb.append('<div class="pct">' + (f"{index} %" if index is not None else "n. b.") + "</div>")
        sb.append('<div class="sub">' + esc(self._l(f"{assessed} von {checks} Checks bewertet", f"{assessed} of {checks} checks assessed")) + "</div>")
        sb.append(f'<div class="bar"><i style="width:{index or 0}%"></i></div>')
        sb.append(f'<div class="counts"><span>✓ {passed}</span><span>~ {warnings}</span><span>✗ {failed}</span><span>— {not_assessed}</span></div>')
        sb.append("</div>")
        return "".join(sb)

    # ------------------------------------------------------------------ cover

    def _cover(self) -> None:
        def body() -> None:
            branding = self._assets.branding
            self._w('<div class="spectrum"></div><div class="crop tl"></div><div class="crop br"></div>')
            self._w('<div class="page-body"><div class="cover-top"><div>')
            self._w('<div class="kicker">Active Directory Security</div>')
            if self._part is ReportPart.APPENDIX:
                self._w('<h1 class="cover-title">', self._l("Technischer<br>Anhang", "Technical<br>appendix"), "</h1>")
                self._w('<div class="accent-bar"></div>')
                self._w('<div class="cover-sub">', esc(f"{branding.product} · AD Security {self._profile_name} Check"), "</div>")
            else:
                self._w('<h1 class="cover-title">AD Security<br>', "Basic Check" if self._profile is ScanProfile.BASIC else "Advanced Check", "</h1>")
                self._w('<div class="accent-bar"></div>')
                self._w('<div class="cover-sub">', esc(f"{branding.product} · {self._profile_name}"), "</div>")
            self._w('<div class="cover-customer">', esc(self._customer), "</div></div>")
            self._w('<div class="meta-box"><table>')

            def meta(key: str, value: str) -> None:
                self._w("<tr><td>", esc(key), "</td><td>", esc(value), "</td></tr>")

            report = self._report
            meta(self._l("Datum", "Date"), self._date(report.completed_at))
            meta(self._l("Domäne", "Domain"), report.domain)
            meta(self._l("Profil", "Profile"), f"{self._profile_name} · {len(self._areas)} {self._l('Prüfgebiete', 'audit areas')}")
            meta("Version", "AD-Security-Scanner " + report.tool_version)
            if not _blank(self._options.author):
                meta(self._l("Autor", "Author"), self._options.author)
            mode = (self._l("Simulation", "Simulation") if report.simulation
                    else self._l("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)") if report.passive
                    else self._l("Live", "Live"))
            meta(self._l("Modus", "Mode"), mode)
            meta(self._l("Einstufung", "Classification"), self._l("Vertraulich", "Confidential"))
            self._w("</table></div></div>")
            self._w('<div class="cover-bottom"><div class="claim">',
                    esc(self._l("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands")), "<i>.</i></div>",
                    '<img class="logo" alt="', esc(branding.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', self._l("Vertraulich", "Confidential"), "</span><span>",
                    esc(f"{branding.product.upper()} {self._profile_name.upper()} · {self._customer}"), "</span></div>")

        self._fixed_page("cover", body)

    # ------------------------------------------------------------------ management summary

    def _management_summary(self) -> None:
        posture = self._report.posture
        results = self._report.findings
        failed = sum(1 for r in results if r.outcome is CheckOutcome.FAIL)
        warnings = sum(1 for r in results if r.outcome is CheckOutcome.WARNING)
        critical = sum(1 for r in results if r.outcome is CheckOutcome.FAIL and r.definition.severity is CheckSeverity.CRITICAL)
        assessed = sum(1 for r in results if not _not_assessed(r.outcome))

        self._begin_chapter(self._chapter_number(), "Management Summary", None, None, stacked=True)
        self._w('<div class="summary-top"><div class="donut-wrap">',
                self._donut(None if posture.grade == "N/A" else posture.index, posture.grade),
                '<div class="cap">', self._l("Gesamtindex", "Overall index"), "</div></div><div>")
        self._w('<p class="summary-text">', esc(self._summary_text(posture, failed, critical)), "</p>")
        self._w('<div class="kpis">')

        def kpi(key: str, value: object, cls: str = "") -> None:
            self._w('<div class="kpi"><div class="k">', esc(key), '</div><div class="v ', cls, '">', esc(str(value)), "</div></div>")

        kpi(self._l("Prüfgebiete", "Audit areas"), len(self._areas))
        kpi("Checks", len(results))
        kpi(self._l("Bewertet", "Assessed"), assessed)
        kpi("Findings", failed + warnings)
        kpi(self._l("Kritische Findings", "Critical findings"), critical, "crit")
        self._w("</div></div></div>")

        self._w('<div class="summary-bottom"><div>', self._radar(), '<div class="legend">■ ',
                self._l("Index je Prüfgebiet (0–100)", "Index per audit area (0–100)"), "</div></div>")
        self._w('<table class="top-table"><caption>Top-Findings</caption>')
        n = 0
        for result in self._ordered(r for r in results if r.outcome is CheckOutcome.FAIL)[:6]:
            area = self._report.area_of(result.definition)
            n += 1
            self._w('<tr><td class="n">', n, '</td><td class="area">', esc("" if area is None else self._tx(area.short)),
                    "</td><td>", esc(Loc.t(result.definition.title)), '</td><td class="st"><span class="sq sm fail"></span> ',
                    esc(self._severity(result.definition.severity)), "</td></tr>")
        if n == 0:
            self._w('<tr><td colspan="4">', self._l("Kein Check ist fehlgeschlagen.", "No check failed."), "</td></tr>")
        self._w("</table></div>")
        self._end_chapter()

    def summary_only(self) -> str:
        results = self._report.findings
        return self._summary_text(
            self._report.posture,
            sum(1 for r in results if r.outcome is CheckOutcome.FAIL),
            sum(1 for r in results if r.outcome is CheckOutcome.FAIL and r.definition.severity is CheckSeverity.CRITICAL))

    def _summary_text(self, posture, failed: int, critical: int) -> str:
        l = self._l
        text: list[str] = []
        if posture.grade == "N/A":
            text.append(l("Es konnten zu wenige Prüfungen bewertet werden, um einen Gesamtindex zu bilden. ",
                          "Too few checks could be assessed to compute an overall index. "))
        elif posture.grade in ("A", "B"):
            text.append(l("Die Active-Directory-Umgebung ist insgesamt gut abgesichert. Die verbleibenden Befunde betreffen einzelne Härtungsmaßnahmen. ",
                          "The Active Directory environment is well protected overall. The remaining findings concern individual hardening measures. "))
        elif posture.grade in ("C", "D"):
            text.append(l("Die Active-Directory-Umgebung ist nur teilweise abgesichert. In mehreren Prüfgebieten bestehen Lücken, die Angreifern die Ausweitung ihrer Rechte erleichtern. ",
                          "The Active Directory environment is only partly protected. Several audit areas show gaps that make privilege escalation easier for attackers. "))
        else:
            text.append(l("Die Active-Directory-Umgebung ist unzureichend abgesichert. Es bestehen Schwachstellen, über die ein Angreifer mit einem gewöhnlichen Benutzerkonto die Kontrolle über die Domäne erlangen kann. ",
                          "The Active Directory environment is insufficiently protected. There are weaknesses through which an attacker with an ordinary user account can gain control of the domain. "))

        weakest = sorted((a for a in self._areas if a.index is not None), key=lambda a: a.index)[:2]
        failing = sum(1 for a in self._areas if a.status == "fail")
        count = len(self._areas)
        text.append(l(f"{failing} von {count} Prüfgebieten enthalten nicht erfüllte Anforderungen, {critical} davon sind kritisch. ",
                      f"{failing} of {count} audit areas contain unmet requirements, {critical} of them critical. "))
        if weakest:
            text.append(l("Am schwächsten bewertet: ", "Weakest: "))
            text.append(l(" und ", " and ").join(f"{self._tx(a.area.short)} ({a.index})" for a in weakest))
            text.append(". ")

        paths = self._results.get(ATTACK_PATH_CHECK_ID.upper())
        if paths is not None and len(paths.attack_paths) > 0:
            items = paths.attack_paths
            broad = sum(1 for p in items if p.entry_kind == "broad")
            text.append(l(f"Die Angriffspfadanalyse zeigt {len(items)} Pfade zu Tier 0, {broad} davon sind für jedes Konto der Domäne erreichbar. ",
                          f"The attack path analysis shows {len(items)} paths to Tier 0, {broad} of them open to every account of the domain. "))

        not_assessed = sum(1 for r in self._report.findings if _not_assessed(r.outcome))
        if not_assessed > 0:
            text.append(l(f"{not_assessed} Checks konnten nicht bewertet werden (fehlende Rechte oder nicht vorhandene Komponenten).",
                          f"{not_assessed} checks could not be assessed (missing rights or components that are not present)."))

        return "".join(text).strip()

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

    def _radar(self) -> str:
        areas = self._areas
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
        sb.append(f'<polygon points="{poly(lambda i: (areas[i].index or 0) / 100.0)}" fill="#ded1eb" fill-opacity="0.7" stroke="#6e2dc8" stroke-width="1.6"/>')
        for i in range(n):
            x, y = point(i, (areas[i].index or 0) / 100.0)
            sb.append(f'<rect x="{f1(x - 2)}" y="{f1(y - 2)}" width="4" height="4" fill="#6e2dc8"/>')
            lx, ly = point(i, 1.17)
            anchor = "middle" if abs(lx - cx) < 8 else "end" if lx < cx else "start"
            sb.append(f'<text x="{f1(lx)}" y="{f1(ly)}" text-anchor="{anchor}" font-family="Arial" font-size="7.4" font-weight="700" fill="#1a1a1a">{esc(self._tx(areas[i].area.short))}</text>')
            value = str(areas[i].index) if areas[i].index is not None else "n. b."
            sb.append(f'<text x="{f1(lx)}" y="{f1(ly + 8)}" text-anchor="{anchor}" font-family="DM Mono, monospace" font-size="6.4" fill="#6e2dc8">{value}</text>')
        sb.append("</svg>")
        return "".join(sb)

    # ------------------------------------------------------------------ area overview

    def _area_overview(self) -> None:
        l = self._l
        count = len(self._areas)
        total = len(self._report.findings)
        name = self._profile_name
        self._begin_chapter(self._chapter_number(), l("Prüfgebiete im Überblick", "Audit areas at a glance"), None, None, stacked=True)
        self._w('<p class="lead">', esc(l(
            f"Der {name}-Check bewertet {count} Prüfgebiete mit {total} automatisierten Checks. Der Index je Prüfgebiet reicht von 0 bis 100 und gewichtet jeden Check nach seiner Schwere (CVSS).",
            f"The {name} check rates {count} audit areas with {total} automated checks. The index per audit area ranges from 0 to 100 and weights each check by its severity (CVSS).")), "</p>")
        self._w('<table class="area-table"><thead><tr><th></th><th></th><th>', l("Prüfgebiet", "Audit area"), "</th><th>Index</th><th>✓ / ~ / ✗ / —</th><th>",
                l("Kapitel", "Chapter"), "</th></tr></thead><tbody>")
        chapter = self._chapter
        for area in self._areas:
            chapter += 1
            self._w('<tr><td class="id">', esc(area.area.id), '</td><td><span class="sq sm ', _area_status_css(area.status), '"></span></td><td>',
                    esc(self._tx(area.area.title)))
            if self._profile is ScanProfile.ADVANCED and area.area.is_in(ScanProfile.BASIC):
                self._w('<span class="basic-tag">BASIC</span>')
            index = f"{area.index} · {PostureScoring.grade(area.index)}" if area.index is not None else "n. b."
            self._w('</td><td class="pct"><span class="bar"><i style="width:', area.index or 0, '%"></i></span>', index, '</td><td class="num">',
                    f"{area.passed} / {area.warnings} / {area.failed} / {area.not_assessed}", '</td><td class="num">', f"{chapter:02d}", "</td></tr>")
        self._w("</tbody></table>")
        self._end_chapter()

    # ------------------------------------------------------------------ one chapter per audit area

    def _area_chapter(self, area: AuditAreaResult) -> None:
        box = self._score_box(area.index, area.assessed, area.checks, area.passed, area.warnings, area.failed, area.not_assessed)
        self._begin_chapter(self._chapter_number(), self._tx(area.area.title), area.area.id, box, stacked=False)
        self._w('<p class="lead"><span class="muted">', self._l("Prüfumfang: ", "Scope: "), "</span>", esc(self._tx(area.area.summary)), "</p>")

        results = self._ordered(self._results[i.upper()] for i in area.check_ids if i.upper() in self._results)
        for result in results:
            if result.outcome is not CheckOutcome.PASS:
                self._row(result, compact=False)

        passed = [r for r in results if r.outcome is CheckOutcome.PASS]
        if passed:
            self._w('<div class="subhead">', esc(self._l(f"Erfüllte Anforderungen ({len(passed)})", f"Requirements met ({len(passed)})")), "</div>")
            for result in passed:
                self._row(result, compact=True)

        path_result = self._results.get(ATTACK_PATH_CHECK_ID.upper())
        if path_result is not None and any(i.upper() == ATTACK_PATH_CHECK_ID.upper() for i in area.check_ids):
            self._attack_paths(path_result)

        if len(area.area.manual_review) > 0:
            self._w('<div class="box manual"><div class="t">', self._l("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor"), "</div><ul>")
            for item in area.area.manual_review:
                self._w("<li>", esc(self._tx(item)), "</li>")
            self._w("</ul></div>")

        self._end_chapter()

    def _row(self, result: Finding, compact: bool) -> None:
        css, de, en = _status(result.outcome)
        open_ = result.outcome in (CheckOutcome.FAIL, CheckOutcome.WARNING)
        self._w('<div class="row', " compact" if compact else "", '"><div class="id">', esc(result.definition.id), '</div><div><span class="sq ',
                css, " sm" if compact else "", '"></span></div><div><h4>', esc(Loc.t(result.definition.title)), "</h4>")
        if not compact:
            if not _blank(result.summary):
                self._w('<p class="desc">', esc(Loc.t(result.summary)), "</p>")
            if open_ and len(result.finding_details) > 0 and result.definition.id != ATTACK_PATH_CHECK_ID:
                self._w('<div class="objs">')
                for detail in result.finding_details[:3]:
                    self._w(esc(Loc.t(detail)), "<br>")
                if len(result.finding_details) > 3:
                    more = len(result.finding_details) - 3
                    self._w(esc(self._l(f"… {more} weitere im technischen Anhang", f"… {more} more in the technical appendix")))
                self._w("</div>")

        self._w('</div><div class="rec"><span class="lbl">', esc(self._l(de, en)))
        if open_:
            self._w(" · ", esc(self._severity(result.definition.severity)))
        self._w("</span>")
        if not compact and result.outcome in (CheckOutcome.FAIL, CheckOutcome.WARNING, CheckOutcome.ACCEPTED) and not _blank(result.remediation):
            self._w(esc(Loc.t(result.remediation)))
        elif not compact and _not_assessed(result.outcome):
            self._w('<span class="muted">', esc(self._l("Siehe Befund; bei fehlenden Rechten erneut mit erweiterten Leserechten prüfen.",
                                                         "See the finding; with missing rights, run again with extended read rights.")), "</span>")
        else:
            self._w("—")
        self._w("</div></div>")

    def _attack_paths(self, result: Finding) -> None:
        paths = result.attack_paths
        if not paths:
            return
        l = self._l
        self._w('<div class="subhead">', esc(l(f"Angriffspfade zu Tier 0 ({len(paths)})", f"Attack paths to Tier 0 ({len(paths)})")), "</div>")
        for path in paths:
            kind = {
                "broad": l("jedes Konto der Domäne", "every account of the domain"),
                "group": l("Gruppe", "group"),
                "user": l("Benutzer", "user"),
                "computer": "Computer",
            }.get(path.entry_kind, l("Prinzipal", "principal"))
            exposure = (l(f" · {path.exposed_users} Benutzer über Mitgliedschaft", f" · {path.exposed_users} user(s) through membership")
                        if path.entry_kind != "broad" and path.exposed_users > 0 else "")
            self._w('<div class="path"><div class="entry"><b>', esc(path.entry), "</b><span>", esc(kind + exposure), " · ",
                    esc(l(f"{path.length} Schritt(e)", f"{path.length} step(s)")), '</span></div><div class="chain"><span class="node">', esc(path.entry), "</span>")
            for step in path.steps:
                tier0 = step.to_kind == "tier0"
                self._w('<span class="rel">', esc(Loc.fragment(step.relation)), '</span><span class="node', " t0" if tier0 else "", '">',
                        esc("Tier 0" if tier0 else step.to), "</span>")
            self._w("</div></div>")

    # ------------------------------------------------------------------ action plan

    def _action_plan_chapter(self) -> None:
        l = self._l
        plan = self._report.plan
        self._begin_chapter(self._chapter_number(), l("Maßnahmenplan", "Action plan"), None, None, stacked=True)
        self._w('<p class="lead">', esc(l(
            f"Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet: zuerst Wege zur Übernahme der Domäne, dann die Angriffsfläche, zuletzt Härtung und Betrieb. Der Index nach jedem Paket zeigt die Wirkung (heute {plan.index_now}).",
            f"The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, then the attack surface, finally hardening and operations. The index after each package shows the effect (today {plan.index_now}).")), "</p>")
        self._w('<div class="plan-row head"><span>', l("Phase", "Phase"), "</span><span>", l("Arbeitspaket", "Work package"), "</span><span>",
                l("Verantwortlich", "Owner"), "</span><span>", l("Aufwand", "Effort"), "</span><span>", l("Befunde", "Findings"), "</span><span>",
                l("Index danach", "Index after"), "</span></div>")
        for phase in plan.phases:
            for package in phase.packages:
                self._w('<div class="plan-row"><span class="ph">', phase.number, "</span><span><b>", esc(package.title), '</b><span class="goal">',
                        esc(package.goal), "</span></span><span>", esc(package.owner), '</span><span class="num">',
                        esc(self._effort(package.effort)), '</span><span class="num">✗ ', package.failed, " · ~ ", package.warnings,
                        '</span><span class="num">', package.index_before, " → ", package.index_after, "</span></div>")
        self._end_chapter()

    # ------------------------------------------------------------------ method

    def _method_chapter(self) -> None:
        l = self._l
        report = self._report
        self._begin_chapter(self._chapter_number(), l("Methodik", "Method"), None, None, stacked=True)
        self._w('<div class="subhead">', l("Durchführung des AD-Security-Checks", "How the AD security check is performed"), '</div><div class="steps">')

        def step(n: int, title: str, text: str, on: bool) -> None:
            self._w('<div class="step', " on" if on else "", '"><div class="b">', n, "</div><h4>", esc(title), "</h4><p>", esc(text), "</p></div>")

        def scale(css: str, title: str, text: str) -> None:
            self._w('<li><span class="sq ', css, '"></span><span><b>', esc(title), "</b> — ", esc(text), "</span></li>")

        def note(text: str) -> None:
            self._w("<li>", esc(text), "</li>")

        total, count = len(report.findings), len(self._areas)
        step(1, l("Vorbereitung", "Preparation"), l("Festlegung von Domäne, Profil und Prüfkonto; Abstimmung mit dem SOC", "Domain, profile and reading account agreed; SOC informed"), False)
        step(2, l("Datenerhebung", "Collection"), l("Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs"), False)
        step(3, l("Analyse", "Analysis"), l(f"{total} automatisierte Checks in {count} Prüfgebieten", f"{total} automated checks in {count} audit areas"), False)
        step(4, l("Bewertung", "Rating"), l("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", "CVSS weighted index per audit area and overall, attack paths to Tier 0"), False)
        step(5, l("Bericht", "Report"), l("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items"), True)
        self._w('</div><div class="two"><div class="box scale"><div class="t">', l("Bewertungsskala", "Rating scale"), "</div><ul>")
        scale("pass", l("Erfüllt", "Met"), l("Anforderung vollständig umgesetzt.", "Requirement fully implemented."))
        scale("warn", l("Teilweise erfüllt", "Partly met"), l("Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."))
        scale("fail", l("Nicht erfüllt", "Not met"), l("Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."))
        scale("na", l("Nicht bewertbar", "Not assessed"), l("Daten nicht lesbar oder Komponente nicht vorhanden.", "Data not readable or component not present."))
        self._w('</ul></div><div class="box notes"><div class="t">', l("Hinweise zur Interpretation", "Notes on interpretation"), "</div><ul>")
        note(l("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein kritischer Befund begrenzt den Gesamtindex. Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
               "The index (0–100) is computed from the assessed checks weighted by CVSS; a critical finding caps the overall index. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F."))
        note(l("Nicht bewertbare Checks fließen nicht in den Index ein.", "Checks that could not be assessed do not count towards the index."))
        note(l("Betroffene Objekte, Risiko und Maßnahmen je Befund stehen im technischen Anhang, der als separate Datei ausgegeben wird.",
               "Affected objects, risk and remediation of each finding are in the technical appendix, which is written as a separate file."))
        note(l("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
               "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter."))
        if report.passive:
            note(l("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.", "Passive mode: checks that need a connection to individual servers were skipped."))
        if len(report.collection_warnings) > 0:
            warnings = len(report.collection_warnings)
            note(l(f"{warnings} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.",
                   f"{warnings} collection warnings (for example unreadable parts) are listed in the findings JSON."))
        note(l("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.", "The results reflect the state at the time of collection and are confidential."))
        self._w("</ul></div></div>")
        self._end_chapter()

    # ------------------------------------------------------------------ appendix

    def _appendix(self) -> None:
        l = self._l
        open_findings: list[tuple[AuditArea, Finding]] = []
        for a in self._areas:
            for check_id in a.check_ids:
                result = self._results.get(check_id.upper())
                if result is None or result.outcome not in (CheckOutcome.FAIL, CheckOutcome.WARNING):
                    continue
                if (result.definition.audit_area_id or "").upper() != a.area.id.upper() or result.definition.audit_area_id is None:
                    continue
                open_findings.append((a.area, result))

        name = self._profile_name
        date = self._date(self._report.completed_at)
        self._begin_chapter("A", l("Technische Details", "Technical details"), None, None, stacked=True)
        self._w('<p class="lead">', esc(l(
            f"Anhang zum Bericht „AD Security {name} Check“ vom {date}. Für jeden der {len(open_findings)} offenen Befunde, geordnet nach Prüfgebiet: betroffene Objekte, Risiko, Maßnahmen und Referenzen. Die vollständigen Daten stehen in der Befund-JSON.",
            f'Appendix to the report "AD Security {name} Check" of {date}. For each of the {len(open_findings)} open findings, ordered by audit area: affected objects, risk, remediation and references. The complete data is in the findings JSON.')), "</p>")
        for area, result in open_findings:
            self._appendix_entry(area, result)
        self._end_chapter()

    def _appendix_entry(self, area: AuditArea, result: Finding) -> None:
        definition = result.definition
        css, de, en = _status(result.outcome)
        cvss = f" · CVSS {fmt_decimal_1(definition.cvss_score)}" if definition.cvss_score > 0 else ""
        self._w('<div class="row ax"><div class="id">', esc(definition.id), "<br>", esc(area.id), '</div><div><span class="sq ', css,
                '"></span></div><div><h4>', esc(Loc.t(definition.title)), "</h4>", '<p class="desc">', esc(Loc.t(result.summary)), "</p>")
        if len(result.finding_details) > 0:
            self._w('<div class="k">', esc(self._l(f"Betroffene Objekte ({result.displayed_affected_count})", f"Affected objects ({result.displayed_affected_count})")), '</div><div class="objs">')
            for detail in result.finding_details[:6]:
                self._w(esc(Loc.t(detail)), "<br>")
            if len(result.finding_details) > 6:
                more = len(result.finding_details) - 6
                self._w(esc(self._l(f"… {more} weitere in der Befund-JSON", f"… {more} more in the findings JSON")))
            self._w("</div>")

        risk = definition.risk_and_impact if not _blank(definition.risk_and_impact) else result.technical_background
        if not _blank(risk):
            self._w('<div class="k">', self._l("Risiko", "Risk"), '</div><div class="md">', _short(markdown_lite.to_html(Loc.t(risk)), 160), "</div>")

        self._w('</div><div class="rec"><span class="lbl">', esc(f"{self._l(de, en)} · {self._severity(definition.severity)}{cvss}"), "</span>")
        mitigation = definition.mitigation_guidance if not _blank(definition.mitigation_guidance) else result.remediation
        if not _blank(mitigation):
            self._w('<div class="md">', _short(markdown_lite.to_html(Loc.t(mitigation)), 420), "</div>")

        reference = next((r for r in [result.best_practice_reference, *definition.additional_references] if not _blank(r)), None)
        if reference is not None or len(definition.mitre_attack_techniques) > 0:
            self._w('<div class="refs">', esc(reference or ""))
            if len(definition.mitre_attack_techniques) > 0:
                self._w("" if reference is None else "<br>", "MITRE ATT&amp;CK: ", esc(", ".join(definition.mitre_attack_techniques)))
            self._w("</div>")
        self._w("</div></div>")

    # ------------------------------------------------------------------ closing page

    def _closing(self) -> None:
        def body() -> None:
            l = self._l
            b = self._assets.branding
            self._w('<div class="spectrum"></div><div class="page-body"><div><div class="kicker">', esc(f"{b.product} · {self._profile_name}"), "</div>")
            self._w('<div class="statement">', esc(l("Kennen.", "Know.")), "<br>", esc(l("Schützen.", "Protect.")), "<br><span>",
                    esc(l("Ihr Active Directory.", "Your directory.")), "</span></div></div>")
            self._w('<div class="closing-foot"><div><div class="k">', l("Adresse", "Address"), "</div>", esc(b.company))
            for line in b.address:
                self._w("<br>", esc(line))
            self._w('</div><div><div class="k">', l("Kontakt", "Contact"), "</div>", esc(b.phone), "<br>", esc(b.email), "<br>", esc(b.web), "</div>")
            self._w('<div><div class="k">', l("Bericht", "Report"), "</div>", esc(self._customer), "<br>", esc(self._date(self._report.completed_at)), "<br>",
                    esc(self._report.profile_title), "</div>")
            self._w('<img class="logo small" alt="', esc(b.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', l("Vertraulich", "Confidential"), '</span><span class="page-no"></span></div>')

        self._fixed_page("closing", body)


def _short(html: str, limit: int) -> str:
    """Keeps a narrative text short enough for the appendix: the HTML up to the end of the first paragraph or list item after
    `limit` characters of text; open lists are closed. The full text is in the findings JSON."""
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
