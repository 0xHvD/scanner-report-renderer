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
    CheckSeverity,
    DisplayStatus,
    Finding,
    FindingTable,
    Loc,
    PostureScoring,
    ReportOptions,
    ScanData,
    ScanProfile,
)
from . import assets as _assets
from . import content, markdown_lite
from .text import date_short, esc, fmt_decimal_1, fmt_num, json_default, plural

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


def _area_status_css(status: str) -> str:
    return {"fail": "fail", "warning": "warn", "pass": "pass"}.get(status, "na")


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


#: Rows of affected objects shown in a finding row of an audit area chapter and in the technical appendix.
ROW_OBJECTS = 3
APPENDIX_OBJECTS = 6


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
        self._notes = content.collective_notes(self._results.values(), self._de)
        # the column "partly assessed" of the counters only appears when the file has such a check
        self._has_partial = any(f.status == DisplayStatus.PARTIAL for f in self._results.values())

    # ------------------------------------------------------------------ helpers

    def _w(self, *chunks: object) -> None:
        self._parts.extend(str(c) for c in chunks)

    def _l(self, de: str, en: str) -> str:
        return de if self._de else en

    def _p(self, n: int, de_one: str, de_many: str, en_one: str, en_many: str) -> str:
        """plural() in the language of the document."""
        return plural(n, de_one, de_many) if self._de else plural(n, en_one, en_many)

    def _status(self, status: str) -> tuple[str, str]:
        """CSS class and label of a display status."""
        return status, content.status_label(status, self._de)

    def _unrated(self, result: Finding) -> str:
        """Severity and CVSS of a partly assessed, not assessable or not applicable check: greyed out with the note "not rated"."""
        cvss = f" · CVSS {fmt_decimal_1(result.definition.cvss_score)}" if result.definition.cvss_score > 0 else ""
        tip = self._l("Schwere und CVSS gelten nur für eine vollständige Bewertung und werden hier nicht gewertet.",
                      "Severity and CVSS apply only to a complete assessment and are not rated here.")
        return ('<span class="unrated" title="' + esc(tip) + '">' + esc(self._severity(result.definition.severity) + cvss) + " · " +
                esc(self._l("nicht gewertet", "not rated")) + "</span>")

    def _counts(self, area: AuditAreaResult) -> dict[str, int]:
        return self._report.area_counts(area)

    def _counter_text(self, c: dict[str, int], spaced: bool) -> str:
        """The counters ✓ met, ~ partly met, ✗ not met, (◐ partly assessed,) — not assessable or not applicable."""
        values = [("✓", c[DisplayStatus.PASS]), ("~", c[DisplayStatus.WARN]), ("✗", c[DisplayStatus.FAIL])]
        if self._has_partial:
            values.append(("◐", c[DisplayStatus.PARTIAL]))
        values.append(("—", c[DisplayStatus.NOT_ASSESSABLE] + c[DisplayStatus.NOT_APPLICABLE]))
        if spaced:
            return "".join(f"<span>{symbol} {n}</span>" for symbol, n in values)
        return " / ".join(str(n) for _, n in values)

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
        ordered = sorted(results, key=lambda r: (
            DisplayStatus.rank(r.status), -int(r.definition.severity), -PostureScoring.weight(r.definition), r.definition.id.upper()))
        # the checks of a collective note follow each other
        return content.group_together(ordered, self._group_key, lambda r: r.definition.id)

    def _group_key(self, result: Finding) -> Optional[str]:
        note = content.note_of(self._notes, result.definition.id)
        return note.key if note else None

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

    def _score_box(self, area: AuditAreaResult) -> str:
        index, assessed, checks = area.index, area.assessed, area.checks
        sb = ['<div class="scorebox">']
        sb.append('<div class="pct">' + (f"{index} %" if index is not None else "n. b.") + "</div>")
        sb.append('<div class="sub">' + esc(self._p(checks, f"{assessed} von 1 Check bewertet", f"{assessed} von {{n}} Checks bewertet",
                                                    f"{assessed} of 1 check assessed", f"{assessed} of {{n}} checks assessed")) + "</div>")
        sb.append(f'<div class="bar"><i style="width:{index or 0}%"></i></div>')
        sb.append('<div class="counts">' + self._counter_text(self._counts(area), spaced=True) + "</div>")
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
            meta(self._l("Profil", "Profile"), f"{self._profile_name} · " +
                 self._p(len(self._areas), "1 Prüfgebiet", "{n} Prüfgebiete", "1 audit area", "{n} audit areas"))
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

    def _critical(self) -> int:
        """Not met checks of severity critical; partly assessed, not assessable and not applicable checks never count by severity."""
        return sum(1 for r in self._report.findings
                   if r.status == DisplayStatus.FAIL and r.definition.severity is CheckSeverity.CRITICAL)

    def _management_summary(self) -> None:
        posture = self._report.posture
        results = self._report.findings
        failed = sum(1 for r in results if r.status == DisplayStatus.FAIL)
        warnings = sum(1 for r in results if r.status == DisplayStatus.WARN)
        critical = self._critical()
        assessed = sum(1 for r in results if r.status not in (DisplayStatus.NOT_ASSESSABLE, DisplayStatus.NOT_APPLICABLE))

        self._begin_chapter(self._chapter_number(), "Management Summary", None, None, stacked=True)
        self._w('<div class="summary-top"><div class="donut-wrap">',
                self._donut(None if posture.grade == "N/A" else posture.index, posture.grade),
                '<div class="cap">', self._l("Gesamtindex", "Overall index"), "</div></div><div>")
        self._w('<p class="summary-text">', esc(self._summary_text()), "</p>")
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
        for result in self._ordered(r for r in results if r.status == DisplayStatus.FAIL)[:6]:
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
        return self._summary_text()

    def _summary_text(self) -> str:
        l, p = self._l, self._p
        posture = self._report.posture
        critical = self._critical()
        path_result = self._results.get(ATTACK_PATH_CHECK_ID.upper())
        paths = list(path_result.attack_paths) if path_result is not None else []
        # "reachable for every account": the path starts at a principal every account is a member of (Domain Users, Authenticated Users ...)
        broad = sum(1 for x in paths if x.entry_kind == "broad")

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
            text.append(l("Die Active-Directory-Umgebung ist unzureichend abgesichert. ", "The Active Directory environment is insufficiently protected. "))
            text.append(self._attacker_sentence(paths, broad))

        weakest = sorted((a for a in self._areas if a.index is not None), key=lambda a: a.index)[:2]
        failing = sum(1 for a in self._areas if a.status == "fail")
        count = len(self._areas)
        if failing == 0:
            text.append(l("Kein Prüfgebiet enthält nicht erfüllte Anforderungen. ", "No audit area contains unmet requirements. "))
        else:
            text.append(p(failing, f"1 von {count} Prüfgebieten enthält nicht erfüllte Anforderungen",
                          f"{{n}} von {count} Prüfgebieten enthalten nicht erfüllte Anforderungen",
                          f"1 of {count} audit areas contains unmet requirements", f"{{n}} of {count} audit areas contain unmet requirements"))
            if critical == 0:
                text.append(l(", keine davon ist kritisch. ", ", none of them critical. "))
            else:
                text.append(p(critical, ", darunter 1 kritische. ", ", darunter {n} kritische. ",
                              ", including 1 critical one. ", ", including {n} critical ones. "))
        if weakest:
            text.append(l("Am schwächsten bewertet: ", "Weakest: "))
            text.append(l(" und ", " and ").join(f"{self._tx(a.area.short)} ({a.index})" for a in weakest))
            text.append(". ")

        if paths:
            text.append(self._path_sentence(len(paths), broad))

        findings = self._results.values()
        partial = sum(1 for r in findings if r.status == DisplayStatus.PARTIAL)
        not_assessable = [r for r in findings if r.status == DisplayStatus.NOT_ASSESSABLE]
        not_applicable = sum(1 for r in findings if r.status == DisplayStatus.NOT_APPLICABLE)
        if partial > 0:
            text.append(p(partial, "1 Check wurde nur teilweise bewertet. ", "{n} Checks wurden nur teilweise bewertet. ",
                          "1 check was only partly assessed. ", "{n} checks were only partly assessed. "))
        if not_assessable:
            n = len(not_assessable)
            if any(r.assessment is not None for r in not_assessable):
                # layout 3.1: "not readable" is told apart from "not present"
                text.append(p(n, "1 Check konnte nicht bewertet werden (Daten nicht lesbar oder nicht erfasst). ",
                              "{n} Checks konnten nicht bewertet werden (Daten nicht lesbar oder nicht erfasst). ",
                              "1 check could not be assessed (data not readable or not collected). ",
                              "{n} checks could not be assessed (data not readable or not collected). "))
            else:
                # layout 3.0: NotApplicable stands for both
                text.append(p(n, "1 Check konnte nicht bewertet werden (fehlende Rechte oder nicht vorhandene Komponente). ",
                              "{n} Checks konnten nicht bewertet werden (fehlende Rechte oder nicht vorhandene Komponenten). ",
                              "1 check could not be assessed (missing rights or a component that is not present). ",
                              "{n} checks could not be assessed (missing rights or components that are not present). "))
        if not_applicable > 0:
            text.append(p(not_applicable, "1 Check betrifft eine Komponente, die in der Umgebung nicht vorhanden ist. ",
                          "{n} Checks betreffen Komponenten, die in der Umgebung nicht vorhanden sind. ",
                          "1 check concerns a component that is not present in the environment. ",
                          "{n} checks concern components that are not present in the environment. "))

        return "".join(text).strip()

    def _attacker_sentence(self, paths, broad: int) -> str:
        """Who can take over the domain, derived from the attack paths: an ordinary user when a path is open to every account; else
        whoever controls the Entra Connect account (when a path starts there) or the entry account of a path; no claim without paths."""
        l = self._l
        if not paths:
            return l("Es bestehen schwerwiegende Schwachstellen, die einem Angreifer die Ausweitung seiner Rechte erheblich erleichtern. ",
                     "There are serious weaknesses that make it considerably easier for an attacker to escalate privileges. ")
        if broad > 0:
            return l("Es bestehen Schwachstellen, über die ein Angreifer mit einem gewöhnlichen Benutzerkonto die Kontrolle über die Domäne erlangen kann. ",
                     "There are weaknesses through which an attacker with an ordinary user account can gain control of the domain. ")
        if any(content.is_entra_connect_account(x.entry) for x in paths):
            return l("Es bestehen Schwachstellen, über die ein Angreifer, der das Entra-Connect-Konto oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann. ",
                     "There are weaknesses through which an attacker who controls the Entra Connect account or a privileged account can take over the domain. ")
        return l("Es bestehen Schwachstellen, über die ein Angreifer, der das Einstiegskonto eines Angriffspfads oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann. ",
                 "There are weaknesses through which an attacker who controls the entry account of an attack path or a privileged account can take over the domain. ")

    def _path_sentence(self, n: int, broad: int) -> str:
        l = self._l
        if n == 1:
            if broad > 0:
                return l("Die Angriffspfadanalyse zeigt 1 Pfad zu Tier 0. Er ist für jedes Konto der Domäne erreichbar. ",
                         "The attack path analysis shows 1 path to Tier 0. It is open to every account of the domain. ")
            return l("Die Angriffspfadanalyse zeigt 1 Pfad zu Tier 0. Dieser ist nicht für jedes Konto der Domäne erreichbar. ",
                     "The attack path analysis shows 1 path to Tier 0. It is not open to every account of the domain. ")
        if broad == 0:
            return l(f"Die Angriffspfadanalyse zeigt {n} Pfade zu Tier 0, keiner davon ist für jedes Konto der Domäne erreichbar. ",
                     f"The attack path analysis shows {n} paths to Tier 0, none of them open to every account of the domain. ")
        return self._p(broad,
                       f"Die Angriffspfadanalyse zeigt {n} Pfade zu Tier 0, 1 davon ist für jedes Konto der Domäne erreichbar. ",
                       f"Die Angriffspfadanalyse zeigt {n} Pfade zu Tier 0, {{n}} davon sind für jedes Konto der Domäne erreichbar. ",
                       f"The attack path analysis shows {n} paths to Tier 0, 1 of them open to every account of the domain. ",
                       f"The attack path analysis shows {n} paths to Tier 0, {{n}} of them open to every account of the domain. ")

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
        areas = self._p(count, "1 Prüfgebiet", "{n} Prüfgebiete", "1 audit area", "{n} audit areas")
        checks = self._p(total, "1 automatisierten Check", "{n} automatisierten Checks", "1 automated check", "{n} automated checks")
        self._w('<p class="lead">', esc(l(
            f"Der {name}-Check bewertet {areas} mit {checks}. Der Index je Prüfgebiet reicht von 0 bis 100 und gewichtet jeden Check nach seiner Schwere (CVSS).",
            f"The {name} check rates {areas} with {checks}. The index per audit area ranges from 0 to 100 and weights each check by its severity (CVSS).")), "</p>")
        counters = "✓ / ~ / ✗ / ◐ / —" if self._has_partial else "✓ / ~ / ✗ / —"
        self._w('<table class="area-table"><thead><tr><th></th><th></th><th>', l("Prüfgebiet", "Audit area"), "</th><th>Index</th><th>", counters, "</th><th>",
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
                    self._counter_text(self._counts(area), spaced=False), '</td><td class="num">', f"{chapter:02d}", "</td></tr>")
        self._w("</tbody></table>")
        legend = [l("✓ erfüllt", "✓ met"), l("~ teilweise erfüllt", "~ partly met"), l("✗ nicht erfüllt", "✗ not met")]
        if self._has_partial:
            legend.append(l("◐ teilweise bewertet", "◐ partly assessed"))
        legend.append(l("— nicht bewertbar oder nicht zutreffend", "— not assessable or not applicable"))
        self._w('<p class="counter-legend">', esc(" · ".join(legend)), "</p>")
        self._end_chapter()

    # ------------------------------------------------------------------ one chapter per audit area

    def _area_chapter(self, area: AuditAreaResult) -> None:
        box = self._score_box(area)
        self._begin_chapter(self._chapter_number(), self._tx(area.area.title), area.area.id, box, stacked=False)
        self._w('<p class="lead"><span class="muted">', self._l("Prüfumfang: ", "Scope: "), "</span>", esc(self._tx(area.area.summary)), "</p>")

        results = self._ordered(self._results[i.upper()] for i in area.check_ids if i.upper() in self._results)
        noted: set[str] = set()
        for result in results:
            if result.status == DisplayStatus.PASS:
                continue
            note = content.note_of(self._notes, result.definition.id)
            if note is not None and note.key not in noted and sum(1 for r in results if r.definition.id in note.ids) >= 2:
                # one note above the checks of the group (kept on a page with the first of them); the checks stay separate
                noted.add(note.key)
                self._w('<div class="keep"><div class="group-note">', esc(note.text), "</div>")
                self._row(result, compact=False)
                self._w("</div>")
                continue
            self._row(result, compact=False)

        passed = [r for r in results if r.status == DisplayStatus.PASS]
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
        status = result.status
        css, label = self._status(status)
        self._w('<div class="row', " compact" if compact else "", '"><div class="id">', esc(result.definition.id), '</div><div><span class="sq ',
                css, " sm" if compact else "", '"></span></div><div><h4>', esc(Loc.t(result.definition.title)), "</h4>")
        if not compact:
            if not _blank(result.summary):
                self._w('<p class="desc">', esc(Loc.t(result.summary)), "</p>")
            if result.has_findings and result.definition.id != ATTACK_PATH_CHECK_ID:
                self._objects(result, ROW_OBJECTS, lambda more: self._p(
                    more, "… 1 weiterer Eintrag im technischen Anhang", "… {n} weitere Einträge im technischen Anhang",
                    "… 1 more entry in the technical appendix", "… {n} more entries in the technical appendix"))
            if not _blank(result.collection_note):
                self._w('<div class="note"><span class="k">', esc(self._l("Hinweis zur Erhebung", "Collection note")), '</span><div class="md">',
                        _short(markdown_lite.to_html(Loc.t(result.collection_note)), 300), "</div></div>")

        self._w('</div><div class="rec"><span class="lbl">', esc(label))
        if result.is_open:
            self._w(" · ", esc(self._severity(result.definition.severity)))
        self._w("</span>")
        if not compact and status in (DisplayStatus.FAIL, DisplayStatus.WARN, DisplayStatus.ACCEPTED, DisplayStatus.PARTIAL) \
                and not _blank(result.remediation):
            self._w('<div class="md">', markdown_lite.to_html(Loc.t(result.remediation)), "</div>")
        elif not compact and status == DisplayStatus.NOT_ASSESSABLE:
            self._w('<span class="muted">', esc(self._l("Siehe Befund; bei fehlenden Rechten erneut mit erweiterten Leserechten prüfen.",
                                                         "See the finding; with missing rights, run again with extended read rights.")), "</span>")
        elif not compact and status == DisplayStatus.NOT_APPLICABLE:
            self._w('<span class="muted">', esc(self._l("Die geprüfte Komponente ist nicht vorhanden; keine Maßnahme erforderlich.",
                                                         "The checked component is not present; no action required.")), "</span>")
        else:
            self._w("—")
        self._w("</div></div>")

    def _objects(self, result: Finding, limit: int, more_text: Callable[[int], str]) -> None:
        """The first affected objects of a finding: the table (layout 3.1) with its columns, else the lines of the details."""
        table: Optional[FindingTable] = result.table
        if table is not None and len(table.rows) > 0:
            self._w('<table class="objs-table"><thead><tr>', "".join(f"<th>{esc(c)}</th>" for c in table.columns), "</tr></thead><tbody>")
            for row in table.rows[:limit]:
                self._w("<tr>", "".join(f"<td>{esc(Loc.t(c))}</td>" for c in row), "</tr>")
            self._w("</tbody></table>")
            if len(table.rows) > limit:
                self._w('<div class="objs">', esc(more_text(len(table.rows) - limit)), "</div>")
        elif len(result.finding_details) > 0:
            self._w('<div class="objs">')
            for detail in result.finding_details[:limit]:
                self._w(esc(Loc.t(detail)), "<br>")
            if len(result.finding_details) > limit:
                self._w(esc(more_text(len(result.finding_details) - limit)))
            self._w("</div>")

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
            exposure = (" · " + self._p(path.exposed_users, "1 Benutzer über Mitgliedschaft", "{n} Benutzer über Mitgliedschaft",
                                        "1 user through membership", "{n} users through membership")
                        if path.entry_kind != "broad" and path.exposed_users > 0 else "")
            self._w('<div class="path"><div class="entry"><b>', esc(path.entry), "</b><span>", esc(kind + exposure), " · ",
                    esc(self._p(path.length, "1 Schritt", "{n} Schritte", "1 step", "{n} steps")),
                    '</span></div><div class="chain"><span class="node">', esc(path.entry), "</span>")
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
        if any(p.packages for p in plan.phases):
            self._w('<p class="plan-note">', esc(content.plan_cap_note(plan, self._de)), "</p>")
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
        step(3, l("Analyse", "Analysis"), self._p(total, "1 automatisierter Check", "{n} automatisierte Checks", "1 automated check", "{n} automated checks") +
             self._p(count, " in 1 Prüfgebiet", " in {n} Prüfgebieten", " in 1 audit area", " in {n} audit areas"), False)
        step(4, l("Bewertung", "Rating"), l("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", "CVSS weighted index per audit area and overall, attack paths to Tier 0"), False)
        step(5, l("Bericht", "Report"), l("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items"), True)
        self._w('</div><div class="two"><div class="box scale"><div class="t">', l("Bewertungsskala", "Rating scale"), "</div><ul>")
        for status, de, en in content.SCALE:
            scale(status, content.status_label(status, self._de), l(de, en))
        self._w('</ul></div><div class="box notes"><div class="t">', l("Hinweise zur Interpretation", "Notes on interpretation"), "</div><ul>")
        note(l(*content.INDEX_NOTE))
        note(l("Nicht bewertbare und nicht zutreffende Checks fließen nicht in den Index ein.",
               "Checks that are not assessable or not applicable do not count towards the index."))
        note(l(*content.UNRATED_NOTE))
        note(l("Betroffene Objekte, Risiko und Maßnahmen je Befund stehen im technischen Anhang, der als separate Datei ausgegeben wird.",
               "Affected objects, risk and remediation of each finding are in the technical appendix, which is written as a separate file."))
        note(l("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
               "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter."))
        if report.passive:
            note(l("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.", "Passive mode: checks that need a connection to individual servers were skipped."))
        if len(report.collection_warnings) > 0:
            note(self._p(len(report.collection_warnings),
                         "1 Hinweis der Datenerhebung (z. B. ein nicht lesbarer Bereich) liegt in der Befund-JSON vor.",
                         "{n} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.",
                         "1 collection warning (for example an unreadable part) is listed in the findings JSON.",
                         "{n} collection warnings (for example unreadable parts) are listed in the findings JSON."))
        note(l("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.", "The results reflect the state at the time of collection and are confidential."))
        self._w("</ul></div></div>")
        self._w('<div class="box ids"><div class="t">', l("Kennungen der Prüfungen", "Check identifiers"), '</div><table class="id-table"><thead><tr><th>',
                l("Kennung", "Identifier"), "</th><th>", l("Bedeutung", "Meaning"), "</th></tr></thead><tbody>")
        for ids, text in content.id_families(self._de):
            self._w('<tr><td class="mono">', esc(ids), "</td><td>", esc(text), "</td></tr>")
        self._w("</tbody></table>")
        if (conflict := content.baseline_conflict_note(self._results.keys(), self._de)) is not None:
            self._w('<p class="id-note">', esc(conflict), "</p>")
        self._w("</div>")
        self._end_chapter()

    # ------------------------------------------------------------------ appendix

    def _appendix(self) -> None:
        l = self._l
        open_findings: list[tuple[AuditArea, Finding]] = []
        for a in self._areas:
            for check_id in a.check_ids:
                result = self._results.get(check_id.upper())
                # open findings and partly assessed checks with findings (they have objects and remediation as well)
                if result is None or not result.has_findings:
                    continue
                if (result.definition.audit_area_id or "").upper() != a.area.id.upper() or result.definition.audit_area_id is None:
                    continue
                open_findings.append((a.area, result))

        name = self._profile_name
        date = self._date(self._report.completed_at)
        n = sum(1 for _, r in open_findings if r.is_open)
        partial = len(open_findings) - n
        self._begin_chapter("A", l("Technische Details", "Technical details"), None, None, stacked=True)
        parts = []
        if n > 0:
            parts.append(self._p(n, "den offenen Befund", "jeden der {n} offenen Befunde", "the open finding", "each of the {n} open findings"))
        if partial > 0:
            parts.append(self._p(partial, "den teilweise bewerteten Check mit Befund", "jeden der {n} teilweise bewerteten Checks mit Befund",
                                 "the partly assessed check with findings", "each of the {n} partly assessed checks with findings"))
        if not parts:
            scope = l("Es gibt keine offenen Befunde.", "There are no open findings.")
        else:
            scope = l("Für ", "For ") + l(" und ", " and ").join(parts) + \
                    l(", geordnet nach Prüfgebiet: betroffene Objekte, Risiko, Maßnahmen und Referenzen.",
                      ", ordered by audit area: affected objects, risk, remediation and references.")
        self._w('<p class="lead">', esc(l(
            f"Anhang zum Bericht „AD Security {name} Check“ vom {date}. {scope} Die vollständigen Daten stehen in der Befund-JSON.",
            f'Appendix to the report "AD Security {name} Check" of {date}. {scope} The complete data is in the findings JSON.')), "</p>")
        for area, result in open_findings:
            self._appendix_entry(area, result)
        self._end_chapter()

    def _appendix_entry(self, area: AuditArea, result: Finding) -> None:
        definition = result.definition
        css, label = self._status(result.status)
        cvss = f" · CVSS {fmt_decimal_1(definition.cvss_score)}" if definition.cvss_score > 0 else ""
        self._w('<div class="row ax"><div class="id">', esc(definition.id), "<br>", esc(area.id), '</div><div><span class="sq ', css,
                '"></span></div><div><h4>', esc(Loc.t(definition.title)), "</h4>", '<p class="desc">', esc(Loc.t(result.summary)), "</p>")
        if len(result.finding_details) > 0 or (result.table is not None and len(result.table.rows) > 0):
            self._w('<div class="k">', esc(self._l(f"Betroffene Objekte ({result.displayed_affected_count})", f"Affected objects ({result.displayed_affected_count})")), "</div>")
            self._objects(result, APPENDIX_OBJECTS, lambda more: self._p(
                more, "… 1 weiterer Eintrag in der Befund-JSON", "… {n} weitere Einträge in der Befund-JSON",
                "… 1 more entry in the findings JSON", "… {n} more entries in the findings JSON"))

        risk = result.risk_text
        if not _blank(risk):
            self._w('<div class="k">', self._l("Risiko", "Risk"), '</div><div class="md">', _short(markdown_lite.to_html(Loc.t(risk)), 160), "</div>")
        if not _blank(result.collection_note):
            self._w('<div class="k">', self._l("Hinweis zur Erhebung", "Collection note"), '</div><div class="md">',
                    _short(markdown_lite.to_html(Loc.t(result.collection_note)), 300), "</div>")

        if result.is_rated:
            self._w('</div><div class="rec"><span class="lbl">', esc(f"{label} · {self._severity(definition.severity)}{cvss}"), "</span>")
        else:
            self._w('</div><div class="rec"><span class="lbl">', esc(label), " · ", self._unrated(result), "</span>")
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
