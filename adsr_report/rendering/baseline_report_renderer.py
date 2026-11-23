"""The report of the local baseline scanner: one self-contained HTML file with A4 landscape pages in the r-tec look, the same look as the report of
the Active Directory scanner. Cover, management summary, overview of the areas, how the settings are implemented, work packages grouped by Group
Policy object, one chapter per area, method and closing page; the technical appendix is a second file. Printing it from a browser gives the PDF."""

from __future__ import annotations

import os
from typing import Iterable, Optional

from .. import output_protection
from ..model import BaselineData, BaselineResult, Display, Implementation, Kind, Loc, ReportOptions
from . import assets as _assets
from . import baseline_content as bc
from .layout import PageBuilder
from .report_renderer import ReportPart
from .text import esc, json_default

#: Settings listed under a work package in the report; the rest is in the technical appendix.
PACKAGE_ROWS = 12


class BaselineReportRenderer:
    def write_to_file(self, data: BaselineData, path: str, options: Optional[ReportOptions] = None, part: ReportPart = ReportPart.MAIN) -> None:
        html = self.render(data, options, part)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as stream:
            stream.write(html)
        output_protection.restrict(path)

    def render(self, data: BaselineData, options: Optional[ReportOptions] = None, part: ReportPart = ReportPart.MAIN) -> str:
        with Loc.use(data.language):
            return _Builder(data, _assets.shared(), part, options or ReportOptions()).build()

    @staticmethod
    def management_summary_text(data: BaselineData) -> str:
        """The text of the management summary: the one the scanner wrote into the file (baselines[].managementSummary.text)."""
        return data.baseline.management_summary


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


class _Builder(PageBuilder):
    def __init__(self, data: BaselineData, assets: _assets.Assets, part: ReportPart, options: ReportOptions) -> None:
        super().__init__(assets, Loc.is_german())
        self._data = data
        self._b = data.baseline
        self._part = part
        self._options = options
        self._customer = data.host_name if _blank(options.customer) else options.customer
        #: the title of the documents: the one the scanner wrote into the file
        self._report_title = data.report_title
        self._by_area: dict[str, list[BaselineResult]] = {}
        for r in bc.sort_results(self._b.results):
            self._by_area.setdefault(r.area, []).append(r)
        self._has_impl = data.has_implementation

    # ------------------------------------------------------------------ helpers

    def _status(self, result: BaselineResult) -> tuple[str, str]:
        return result.display, bc.result_label(result, self._de)

    def _badge(self, impl: Optional[Implementation]) -> str:
        if impl is None:
            return ""
        return f'<span class="impl {bc.impl_css(impl.kind)}" title="{esc(bc.impl_text(impl.kind, self._de))}">{esc(bc.impl_label(impl.kind, self._de))}</span>'

    def _impl_line(self, impl: Optional[Implementation]) -> str:
        """The badge, the Group Policy object (or the policy that is overridden) and whether the attribution is confirmed or inferred."""
        if impl is None:
            return ""
        by = ""
        if impl.layer is not None:
            by = f'<span class="by">{esc(impl.layer.name)}</span>'
        elif impl.overridden:
            first = impl.overridden[0]
            by = f'<span class="by">{esc(self._l("Richtlinie", "policy"))} „{esc(first.layer.name)}“ → {esc(first.value)}</span>'
        inferred = f'<span class="inf">{esc(bc.confidence_label(impl.confidence, self._de))}</span>' if impl.confidence != "confirmed" else ""
        return f'<div class="impl-line">{self._badge(impl)}{by}{inferred}</div>'

    def _counter(self, c: dict[str, int]) -> str:
        """✓ met, ✗ deviation, ○ not configured, — not assessed, not applicable, manual or accepted."""
        other = c[Display.NOT_ASSESSABLE] + c[Display.NOT_APPLICABLE] + c[Display.MANUAL] + c[Display.ACCEPTED]
        return f"{c[Display.PASS]} / {c[Display.FAIL]} / {c[Display.NOT_CONFIGURED]} / {other}"

    def _counter_spans(self, c: dict[str, int]) -> str:
        other = c[Display.NOT_ASSESSABLE] + c[Display.NOT_APPLICABLE] + c[Display.MANUAL] + c[Display.ACCEPTED]
        return "".join(f"<span>{sym} {n}</span>" for sym, n in (("✓", c[Display.PASS]), ("✗", c[Display.FAIL]), ("○", c[Display.NOT_CONFIGURED]), ("—", other)))

    def _area_counts(self, area: str) -> dict[str, int]:
        counts = {s: 0 for s in Display.ORDER}
        for r in self._by_area.get(area, []):
            counts[r.display] += 1
        return counts

    def _area_status(self, c: dict[str, int], assessed: int) -> str:
        if c[Display.FAIL] > 0:
            return "fail"
        if c[Display.NOT_CONFIGURED] > 0:
            return "warn"
        return "pass" if assessed > 0 else "na"

    def _title(self, result: BaselineResult) -> str:
        return result.shown_title

    # ------------------------------------------------------------------ document

    def build(self) -> str:
        title = f"{self._report_title}{' · ' + self._l('Technischer Anhang', 'Technical appendix') if self._part is ReportPart.APPENDIX else ''} · {self._customer}"
        self._w('<!doctype html><html lang="', "de" if self._de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                "<title>", esc(title), "</title><style>", self._assets.css, "\n", _assets.baseline_css(), "</style></head><body>")
        self._w('<div class="toolbar screen-only"><button id="print" type="button">', self._l("Drucken / PDF", "Print / PDF"), "</button></div>")
        self._w('<main id="doc">')
        self._cover()
        if self._part is ReportPart.APPENDIX:
            self._appendix()
        else:
            self._management_summary()
            self._area_overview()
            if self._has_impl:
                self._implementation_chapter()
            self._plan_chapter()
            for area in self._b.areas:
                if self._by_area.get(area.name):
                    self._area_chapter(area)
            self._method_chapter()
            self._closing()
        self._w("</main>")
        meta = json_default({"customer": self._customer, "confidential": self._l("Vertraulich", "Confidential"),
                             "continued": self._l("Fortsetzung", "continued"), "continuation": self._l("Fortsetzung", "Continued")})
        self._w('<script type="application/json" id="report-meta">', meta.replace("</", "<\\/"), "</script>")
        self._w("<script>", self._assets.script, "</script></body></html>")
        return "".join(self._parts)

    # ------------------------------------------------------------------ cover

    def _cover(self) -> None:
        d = self._data

        def body() -> None:
            branding = self._assets.branding
            self._w('<div class="spectrum"></div><div class="crop tl"></div><div class="crop br"></div>')
            self._w('<div class="page-body"><div class="cover-top"><div>')
            self._w('<div class="kicker">Windows Security Baseline</div>')
            if self._part is ReportPart.APPENDIX:
                self._w('<h1 class="cover-title">', self._l("Technischer<br>Anhang", "Technical<br>appendix"), "</h1>")
            else:
                self._w('<h1 class="cover-title">', esc(self._report_title), "</h1>")
            self._w('<div class="accent-bar"></div>')
            self._w('<div class="cover-sub">', esc(self._report_title if self._part is ReportPart.APPENDIX else d.tool_name), "</div>")
            self._w('<div class="cover-customer">', esc(self._customer), "</div></div>")
            self._w('<div class="meta-box"><table>')

            def meta(key: str, value: str) -> None:
                self._w("<tr><td>", esc(key), "</td><td>", esc(value), "</td></tr>")

            meta(self._l("Datum", "Date"), self._date(d.completed_at))
            meta(self._l("Rechner", "Computer"), d.host_name)
            meta(self._l("Domäne", "Domain"), d.host_domain if d.host_joined and d.host_domain else self._l("Arbeitsgruppe", "Workgroup"))
            meta(self._l("System", "System"), f"{d.os_caption} ({d.os_build})".strip() if d.os_caption else d.os_family)
            meta(self._l("Rolle", "Role"), bc.role_name(d.host_role, self._de))
            meta("Baseline", self._b.name + (f" · {self._l('Stufe', 'Level')} {self._b.level}" if self._b.id.startswith(("cis", "CIS")) else ""))
            meta("Version", f"{d.tool_name} {d.tool_version}".strip())
            if not _blank(self._options.author):
                meta(self._l("Autor", "Author"), self._options.author)
            mode = self._l("Simulation", "Simulation") if d.simulation else self._l("Live", "Live")
            meta(self._l("Modus", "Mode"), mode + (self._l(" · Administrator", " · administrator") if d.elevated else self._l(" · ohne Administratorrechte", " · not elevated")))
            meta(self._l("Einstufung", "Classification"), self._l("Vertraulich", "Confidential"))
            self._w("</table></div></div>")
            self._w('<div class="cover-bottom"><div class="claim">',
                    esc(self._l("Wissen, wo Ihr Rechner steht", "Know where your computer stands")), "<i>.</i></div>",
                    '<img class="logo" alt="', esc(branding.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', self._l("Vertraulich", "Confidential"), "</span><span>",
                    esc(f"{self._report_title.upper()} · {self._customer}"), "</span></div>")

        self._fixed_page("cover", body)

    # ------------------------------------------------------------------ management summary

    def _management_summary(self) -> None:
        l = self._l
        s = self._b.summary
        counts = self._data.counts()
        self._begin_chapter(self._chapter_number(), "Management Summary", None, None, stacked=True)
        grade = s.grade
        self._w('<div class="summary-top"><div class="donut-wrap">', self._donut(None if grade == "N/A" else s.weighted_compliance_percent, grade),
                '<div class="cap">', l("Konformität (gewichtet)", "Conformity (weighted)"), "</div></div><div>")
        if not _blank(self._b.management_summary):
            self._w('<p class="summary-text">', esc(self._b.management_summary), "</p>")
        self._w('<div class="kpis">')

        def kpi(key: str, value: object, cls: str = "") -> None:
            self._w('<div class="kpi"><div class="k">', esc(key), '</div><div class="v ', cls, '">', esc(str(value)), "</div></div>")

        kpi(l("Einstellungen", "Settings"), s.total)
        kpi(l("Bewertet", "Assessed"), s.assessed)
        kpi(l("Erfüllt", "Met"), s.compliant + s.default_compliant)
        kpi(l("Abweichungen", "Deviations"), s.deviates, "crit" if s.deviates_high > 0 else "")
        kpi(l("Davon hoch", "of them high"), s.deviates_high, "crit" if s.deviates_high > 0 else "")
        kpi(l("Nicht konfiguriert", "Not configured"), s.not_configured)
        self._w("</div></div></div>")

        self._w('<div class="summary-bottom"><div>')
        if self._has_impl and s.by_implementation is not None:
            self._w(self._distribution(s.by_implementation))
        weakest = sorted((a for a in self._b.areas if a.assessed > 0), key=lambda a: (a.compliance_percent, a.name))[:5]
        self._w('<table class="data-table tight"><caption class="subhead" style="caption-side:top;text-align:left">', esc(l("Am schwächsten erfüllte Bereiche", "Areas with the lowest conformity")), "</caption><tbody>")
        for area in weakest:
            self._w("<tr><td>", esc(area.name), '</td><td style="width:34mm"><span class="bar" style="display:block"><i style="width:', area.compliance_percent, '%"></i></span></td><td class="num">',
                    area.compliance_percent, " %</td></tr>")
        self._w("</tbody></table></div>")

        self._w("<div>")
        self._w('<table class="top-table"><caption>', esc(l("Wichtigste Abweichungen", "Main deviations")), "</caption>")
        top = [r for r in bc.sort_results(self._b.results) if r.display == Display.FAIL][:7]
        for n, r in enumerate(top, start=1):
            self._w('<tr><td class="n">', n, '</td><td class="area">', esc(r.area), "</td><td>", esc(self._title(r)), '</td><td class="st"><span class="sq sm fail"></span> ',
                    esc(bc.severity_label(r.severity, self._de)), "</td></tr>")
        if not top:
            self._w('<tr><td colspan="4">', l("Keine Abweichung.", "No deviation."), "</td></tr>")
        self._w("</table></div></div>")
        self._end_chapter()

    def _distribution(self, by) -> str:
        total = by.total or 1
        bar = "".join(f'<i class="{bc.impl_css(k)}" style="width:{100 * by.get(k) / total:.2f}%" title="{esc(bc.impl_label(k, self._de))}: {by.get(k)}"></i>'
                      for k in Kind.ALL if by.get(k) > 0)
        legend = "".join(f'<span>{self._badge(Implementation(k, "confirmed", "", None, (), ""))} {by.get(k)}</span> ' for k in Kind.ALL if by.get(k) > 0)
        return (f'<div class="subhead" style="margin-top:0">{esc(self._l("Wie die Einstellungen umgesetzt sind", "How the settings are implemented"))}</div>'
                f'<div class="dist">{bar}</div><div class="counter-legend">{legend}</div>')

    # ------------------------------------------------------------------ area overview

    def _area_overview(self) -> None:
        l = self._l
        b = self._b
        self._begin_chapter(self._chapter_number(), l("Bereiche im Überblick", "Areas at a glance"), None, None, stacked=True)
        areas = self._p(len(b.areas), "1 Bereich", "{n} Bereiche", "1 area", "{n} areas")
        self._w('<p class="lead">', esc(l(
            f"Die Baseline „{b.name}“ prüft {b.summary.total} Einstellungen in {areas}. Der Erfüllungsgrad je Bereich ist der Anteil erfüllter, bewertbarer Einstellungen.",
            f"The baseline “{b.name}” checks {b.summary.total} settings in {areas}. The conformity per area is the share of met, assessable settings.")), "</p>")
        self._w('<table class="area-table tight"><thead><tr><th></th><th>', l("Bereich", "Area"), "</th><th>", l("Erfüllt", "Met"), "</th><th>✓ / ✗ / ○ / —</th><th>",
                l("Kapitel", "Chapter"), "</th></tr></thead><tbody>")
        chapter = self._chapter + (2 if self._has_impl else 1)
        for area in b.areas:
            c = self._area_counts(area.name)
            shown = bool(self._by_area.get(area.name))
            if shown:
                chapter += 1
            pct = f"{area.compliance_percent} %" if area.assessed > 0 else "n. b."
            self._w('<tr><td><span class="sq sm ', self._area_status(c, area.assessed), '"></span></td><td>', esc(area.name), '</td><td class="pct"><span class="bar"><i style="width:',
                    area.compliance_percent if area.assessed > 0 else 0, '%"></i></span>', pct, '</td><td class="num">', self._counter(c), '</td><td class="num">',
                    f"{chapter:02d}" if shown else "", "</td></tr>")
        self._w("</tbody></table>")
        self._w('<p class="counter-legend">', esc(l("✓ erfüllt · ✗ Abweichung · ○ nicht konfiguriert · — nicht bewertbar, nicht zutreffend, manuell oder akzeptiert",
                                                  "✓ met · ✗ deviation · ○ not configured · — not assessable, not applicable, manual or accepted")), "</p>")
        self._end_chapter()

    # ------------------------------------------------------------------ implementation

    def _implementation_chapter(self) -> None:
        l = self._l
        s = self._b.summary
        by = s.by_implementation
        self._begin_chapter(self._chapter_number(), l("Umsetzung", "Implementation"), None, None, stacked=True)
        self._w('<p class="lead">', esc(l(
            "Zu jeder Einstellung zeigt das Werkzeug, woher der Wert kommt: aus einer Gruppenrichtlinie der Domäne, der lokalen Richtlinie, MDM, einer lokalen Einstellung oder dem Windows-Standard. Das ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
            "For every setting the scanner shows where the value comes from: a Group Policy object of the domain, the local policy, MDM, a local setting or the Windows default. This is independent of the rating and does not enter the grade.")), "</p>")
        if by is not None and by.total > 0:
            self._w(self._distribution(by))
            self._w('<table class="data-table"><thead><tr><th>', l("Umsetzung", "Implementation"), '</th><th class="num">', l("Einstellungen", "Settings"), '</th><th class="num">%</th><th>',
                    l("Bedeutung", "Meaning"), "</th></tr></thead><tbody>")
            for kind in Kind.ALL:
                n = by.get(kind)
                if n == 0:
                    continue
                self._w("<tr><td>", self._badge(Implementation(kind, "confirmed", "", None, (), "")), '</td><td class="num">', n, '</td><td class="num">', f"{round(100 * n / by.total)}",
                        "</td><td>", esc(bc.impl_text(kind, self._de)), "</td></tr>")
            self._w("</tbody></table>")

        pol = self._data.policy
        if pol is not None:
            self._w('<div class="cols-2"><div class="box"><div class="t">', l("Quellen auf dem Rechner", "Sources on the computer"), "</div>")
            self._w('<table class="data-table tight"><tbody>')

            def row(key: str, value: str) -> None:
                self._w("<tr><td>", esc(key), "</td><td>", esc(value), "</td></tr>")

            row(l("Domänenmitglied", "Domain member"), l("ja", "yes") if pol.domain_joined else l("nein", "no"))
            row(l("Angewendete Gruppenrichtlinien", "Applied Group Policy objects"), str(len(pol.applied_gpos)))
            row(l("Lokale Gruppenrichtlinie", "Local Group Policy"),
                (l(f"vorhanden ({pol.local_gpo_settings} Einstellungen)", f"present ({pol.local_gpo_settings} settings)") if pol.local_gpo_present else l("keine", "none")))
            row(l("Sicherheitsrichtlinie", "Security policy"), bc.security_policy_text(pol.security_policy, self._de))
            row("MDM", (l("eingeschrieben", "enrolled") + (f" ({pol.mdm_provider})" if pol.mdm_provider else "")) if pol.mdm_enrolled else l("nicht eingeschrieben", "not enrolled"))
            row(l("Quellen vollständig gelesen", "Sources read completely"), l("ja", "yes") if pol.complete and pol.readable else l("nein", "no"))
            self._w("</tbody></table>")
            if not pol.readable or not pol.complete:
                self._w('<div class="warn-box">', esc(l("Nicht alle Richtlinienquellen waren lesbar. Bei Einstellungen, die keine lesbare Quelle beansprucht, ist die Umsetzung „nicht ermittelbar“ statt „lokale Einstellung“.",
                                                      "Not all policy sources could be read. For settings that no readable source claims the implementation is “not determinable” instead of “local setting”.")),
                        (" " + esc(pol.problem)) if pol.problem else "", "</div>")
            self._w("</div>")
            self._w('<div class="box"><div class="t">', l("Angewendete Gruppenrichtlinien (stärkste zuerst)", "Applied Group Policy objects (strongest first)"), "</div>")
            if pol.applied_gpos:
                self._w('<table class="data-table tight"><thead><tr><th>#</th><th>', l("Name", "Name"), "</th><th>", l("Verknüpft mit", "Linked to"), '</th><th class="num">', l("Einstellungen", "Settings"),
                        "</th></tr></thead><tbody>")
                for g in pol.applied_gpos:
                    self._w('<tr><td class="num">', g.layer.precedence, "</td><td>", esc(g.layer.name), '</td><td class="mono">', esc(g.layer.link or "–"), '</td><td class="num">', g.settings, "</td></tr>")
                self._w("</tbody></table>")
            else:
                self._w("<p>", esc(l("Keine Gruppenrichtlinie der Domäne angewendet.", "No Group Policy object of the domain is applied.")), "</p>")
            self._w("</div></div>")

        for hint in bc.hints(self._data, self._de):
            self._w('<p class="hint">', esc(hint.text), "</p>")
        self._end_chapter()

    # ------------------------------------------------------------------ work packages

    def _plan_chapter(self) -> None:
        l = self._l
        packages = bc.work_packages(self._data, self._de)
        self._begin_chapter(self._chapter_number(), l("Maßnahmenplan", "Action plan"), None, None, stacked=True)
        open_n = sum(len(p.results) for p in packages)
        if self._has_impl:
            lead = l("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind danach gruppiert, wo sie geändert werden müssen: zuerst die Gruppenrichtlinien, die einen Wert falsch setzen, dann lokale Werte, die eine Richtlinie übersteuern, dann lokale Richtlinie, MDM, lokale Einstellungen und fehlende Richtlinien.",
                     "The open settings (deviation or not configured) are grouped by where they have to be changed: first the Group Policy objects that set a value wrongly, then local values that override a policy, then local policy, MDM, local settings and missing policies.")
        else:
            lead = l("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind nach Bereichen gruppiert.", "The open settings (deviation or not configured) are grouped by area.")
        self._w('<p class="lead">', esc(lead), "</p>")
        if not packages:
            self._w('<p class="lead">', esc(l("Es gibt keine offenen Einstellungen.", "There are no open settings.")), "</p>")
        else:
            self._w('<p class="plan-note">', esc(l(f"{open_n} offene Einstellungen in {len(packages)} Arbeitspaketen. Die Pakete zeigen, wo etwas zu ändern ist; sie bewerten nicht, was zuerst zu tun ist.",
                                                 f"{open_n} open settings in {len(packages)} work packages. The packages show where to change something; they do not rank what to do first.")), "</p>")
        for number, package in enumerate(packages, start=1):
            self._w('<div class="pkg"><div class="pkg-head"><span class="no">', number, "</span><span><h3>", esc(package.title), '</h3><span class="goal">', esc(package.goal), "</span>")
            if package.link:
                self._w('<span class="link">', esc(package.link), "</span>")
            self._w('</span><span class="num">', self._badge(Implementation(package.kind if package.kind in Kind.ALL else Kind.GROUP_POLICY if package.kind in ("gpo",) else Kind.LOCAL_SETTING if package.kind == "override" else Kind.UNKNOWN,
                                                                            "confirmed", "", None, (), "")) if package.kind != "area" else "", "</span>")
            self._w('<span class="num">', esc(self._p(len(package.results), "1 Einstellung", "{n} Einstellungen", "1 setting", "{n} settings")), "<br>",
                    f"{package.high} {esc(l('hoch', 'high'))} · {package.medium} {esc(l('mittel', 'medium'))} · {package.low} {esc(l('niedrig', 'low'))}", "</span></div><ul>")
            for r in package.results[:PACKAGE_ROWS]:
                self._w('<li><span class="i">', esc(r.id), "</span><span>", esc(self._title(r)), '</span><span class="v">', esc(f"{self._l('Soll', 'Expected')}: {r.expected} · {self._l('Ist', 'Actual')}: {r.actual}"), "</span></li>")
            self._w("</ul>")
            if len(package.results) > PACKAGE_ROWS:
                self._w('<div class="more">', esc(self._p(len(package.results) - PACKAGE_ROWS, "… 1 weitere Einstellung im technischen Anhang", "… {n} weitere Einstellungen im technischen Anhang",
                                                          "… 1 more setting in the technical appendix", "… {n} more settings in the technical appendix")), "</div>")
            self._w("</div>")
        self._end_chapter()

    # ------------------------------------------------------------------ one chapter per area

    def _score_box(self, area) -> str:
        c = self._area_counts(area.name)
        n = len(self._by_area.get(area.name, []))
        pct = f"{area.compliance_percent} %" if area.assessed > 0 else "n. b."
        return ('<div class="scorebox"><div class="pct">' + pct + "</div>"
                '<div class="sub">' + esc(self._p(n, f"{area.assessed} von 1 Einstellung bewertet", f"{area.assessed} von {{n}} Einstellungen bewertet",
                                                  f"{area.assessed} of 1 setting assessed", f"{area.assessed} of {{n}} settings assessed")) + "</div>"
                f'<div class="bar"><i style="width:{area.compliance_percent if area.assessed > 0 else 0}%"></i></div><div class="counts">' + self._counter_spans(c) + "</div></div>")

    def _area_chapter(self, area) -> None:
        results = self._by_area[area.name]
        self._begin_chapter(self._chapter_number(), area.name, self._b.id, self._score_box(area), stacked=False)
        groups = (
            (None, [r for r in results if r.display in (Display.FAIL, Display.NOT_CONFIGURED)]),
            (self._l("Manuell zu prüfen", "Review by hand"), [r for r in results if r.display == Display.MANUAL]),
            (self._l("Akzeptierte Risiken", "Accepted risks"), [r for r in results if r.display == Display.ACCEPTED]),
            (self._l("Nicht bewertbar", "Not assessable"), [r for r in results if r.display == Display.NOT_ASSESSABLE]),
            (self._l("Nicht zutreffend", "Not applicable"), [r for r in results if r.display == Display.NOT_APPLICABLE]),
        )
        for caption, items in groups:
            if caption is not None and items:
                self._w('<div class="subhead">', esc(f"{caption} ({len(items)})"), "</div>")
            for r in items:
                self._row(r, compact=caption is not None and r.display != Display.MANUAL)
        passed = [r for r in results if r.display == Display.PASS]
        if passed:
            self._w('<div class="subhead">', esc(self._l(f"Erfüllte Anforderungen ({len(passed)})", f"Requirements met ({len(passed)})")), "</div>")
            for r in passed:
                self._row(r, compact=True)
        self._end_chapter()

    def _row(self, r: BaselineResult, compact: bool) -> None:
        css, label = self._status(r)
        self._w('<div class="row', " compact" if compact else "", '"><div class="id">', esc(r.id), '</div><div><span class="sq ', css, " sm" if compact else "",
                '"></span></div><div><h4>', esc(self._title(r)), "</h4>")
        if compact:
            if r.implementation is not None:
                self._w(self._impl_line(r.implementation))
        else:
            self._w('<p class="vals">', esc(self._l("Soll", "Expected")), ": <b>", esc(r.expected), "</b> · ", esc(self._l("Ist", "Actual")), ": <b>", esc(r.actual or "–"), "</b></p>")
            self._w(self._impl_line(r.implementation))
            if not _blank(r.note):
                self._w('<div class="note"><span class="k">', esc(self._l("Hinweis", "Note")), '</span><div class="md">', esc(r.note), "</div></div>")
        self._w('</div><div class="rec"><span class="lbl">', esc(label))
        if r.is_open:
            self._w(" · ", esc(bc.severity_label(r.severity, self._de)))
        self._w("</span>")
        text = bc.recommendation(r, self._de)
        if not compact and text:
            self._w('<div class="md">', esc(text), "</div>")
        elif not compact and r.display == Display.NOT_ASSESSABLE:
            self._w('<span class="muted">', esc(self._l("Der Wert war nicht lesbar; mit Administratorrechten erneut prüfen.", "The value could not be read; check again with administrator rights.")), "</span>")
        elif not compact and r.display == Display.MANUAL:
            self._w('<span class="muted">', esc(self._l("Nicht automatisch prüfbar: von Hand prüfen.", "Cannot be checked automatically: check by hand.")), "</span>")
        elif not compact and r.display == Display.ACCEPTED:
            self._w('<span class="muted">', esc(r.note or self._l("Risiko akzeptiert.", "Risk accepted.")), "</span>")
        else:
            self._w("—")
        self._w("</div></div>")

    # ------------------------------------------------------------------ method

    def _method_chapter(self) -> None:
        l = self._l
        d = self._data
        self._begin_chapter(self._chapter_number(), l("Methodik", "Method"), None, None, stacked=True)
        self._w('<div class="subhead">', l("Durchführung des Baseline-Checks", "How the baseline check is performed"), '</div><div class="steps">')

        def step(n: int, title: str, text: str, on: bool) -> None:
            self._w('<div class="step', " on" if on else "", '"><div class="b">', n, "</div><h4>", esc(title), "</h4><p>", esc(text), "</p></div>")

        def scale(css: str, title: str, text: str) -> None:
            self._w('<li><span class="sq ', css, '"></span><span><b>', esc(title), "</b> — ", esc(text), "</span></li>")

        step(1, l("Vorbereitung", "Preparation"), l("Rechner und Baseline festgelegt, Start mit Administratorrechten", "Computer and baseline chosen, run as administrator"), False)
        step(2, l("Datenerhebung", "Collection"), l("Nur lesend: Registry, Sicherheits- und Überwachungsrichtlinie, Richtliniendateien", "Read only: registry, security and audit policy, policy files"), False)
        step(3, l("Analyse", "Analysis"), self._p(self._b.summary.total, "1 Einstellung der Baseline", "{n} Einstellungen der Baseline", "1 setting of the baseline", "{n} settings of the baseline"), False)
        step(4, l("Bewertung", "Rating"), l("Nach Schwere gewichtete Konformität, Umsetzung je Einstellung", "Conformity weighted by severity, implementation per setting"), False)
        step(5, l("Bericht", "Report"), l("Abweichungen, Maßnahmenpakete nach Gruppenrichtlinie, technischer Anhang", "Deviations, work packages by Group Policy object, technical appendix"), True)
        self._w('</div><div class="two"><div class="box scale"><div class="t">', l("Bewertungsskala", "Rating scale"), "</div><ul>")
        for status, de, en in bc.SCALE:
            scale(status, bc.status_label(status, self._de), l(de, en))
        self._w('</ul></div><div class="box notes"><div class="t">', l("Hinweise zur Interpretation", "Notes on interpretation"), "</div><ul>")
        for note in bc.method_notes(d, self._de):
            self._w("<li>", esc(note), "</li>")
        self._w("</ul></div></div>")
        self._w('<div class="box ids"><div class="t">', l("Kennungen der Einstellungen", "Setting identifiers"), '</div><table class="id-table"><thead><tr><th>', l("Kennung", "Identifier"), "</th><th>",
                l("Bedeutung", "Meaning"), "</th></tr></thead><tbody>")
        for ids, text in bc.id_families(self._de):
            self._w('<tr><td class="mono">', esc(ids), "</td><td>", esc(text), "</td></tr>")
        self._w("</tbody></table></div>")
        if d.collectors:
            self._w('<div class="box ids"><div class="t">', l("Gelesene Werte je Datensammler", "Values read per collector"), '</div><table class="data-table tight"><thead><tr><th>',
                    l("Datensammler", "Collector"), '</th><th class="num">', l("gelesen", "read"), '</th><th class="num">', l("nicht gefunden", "not found"), '</th><th class="num">', l("fehlgeschlagen", "failed"), "</th></tr></thead><tbody>")
            for c in d.collectors:
                self._w("<tr><td>", esc(c.collector), '</td><td class="num">', c.read, '</td><td class="num">', c.not_found, '</td><td class="num">', c.failed, "</td></tr>")
            self._w("</tbody></table></div>")
        if d.collection_warnings:
            self._w('<div class="box ids"><div class="t">', esc(f"{l('Hinweise der Datenerhebung', 'Collection warnings')} ({len(d.collection_warnings)})"), "</div><ul>")
            for w in d.collection_warnings[:30]:
                self._w("<li>", esc(w), "</li>")
            self._w("</ul></div>")
        self._end_chapter()

    # ------------------------------------------------------------------ appendix

    def _appendix(self) -> None:
        l = self._l
        listed = [r for r in bc.sort_results(self._b.results) if r.display in (Display.FAIL, Display.NOT_CONFIGURED, Display.ACCEPTED, Display.NOT_ASSESSABLE, Display.MANUAL)]
        self._begin_chapter("A", l("Technische Details", "Technical details"), None, None, stacked=True)
        date = self._date(self._data.completed_at)
        scope = (l("Für jede offene, akzeptierte, nicht bewertbare und manuell zu prüfende Einstellung, geordnet nach Bereich: Soll- und Istwert, Quelle des Werts, Umsetzung, Erläuterung und Empfehlung.",
                   "For every open, accepted, not assessable and manual setting, ordered by area: expected and actual value, source of the value, implementation, explanation and recommendation.")
                 if listed else l("Es gibt keine offenen Einstellungen.", "There are no open settings."))
        self._w('<p class="lead">', esc(l(f"Anhang zum Bericht „Baseline Check“ vom {date}. {scope} Die vollständigen Daten stehen in der Befund-JSON.",
                                          f'Appendix to the report "Baseline Check" of {date}. {scope} The complete data is in the findings JSON.')), "</p>")
        for area in self._b.areas:
            items = [r for r in listed if r.area == area.name]
            if not items:
                continue
            self._w('<div class="subhead">', esc(f"{area.name} ({len(items)})"), "</div>")
            for r in items:
                self._appendix_entry(r)
        self._end_chapter()

    def _appendix_entry(self, r: BaselineResult) -> None:
        l = self._l
        css, label = self._status(r)
        self._w('<div class="row ax"><div class="id">', esc(r.id), ("<br>" + esc(r.profile)) if r.profile else "", '</div><div><span class="sq ', css, '"></span></div><div><h4>', esc(self._title(r)), "</h4>")
        self._w('<p class="vals">', esc(l("Soll", "Expected")), ": <b>", esc(r.expected), "</b> · ", esc(l("Ist", "Actual")), ": <b>", esc(r.actual or "–"), "</b></p>")
        if r.source is not None:
            src = " · ".join(x for x in (r.source.collector, r.source.path, r.source.name, r.source.type) if x)
            self._w('<div class="k">', l("Quelle des Werts", "Source of the value"), '</div><div class="src">', esc(src), "</div>")
            if r.source.note and r.source.note != r.note:
                self._w('<div class="src">', esc(r.source.note), "</div>")
        impl = r.implementation
        if impl is not None:
            self._w('<div class="k">', l("Umsetzung", "Implementation"), "</div>", self._impl_line(impl))
            self._w('<p class="t">', esc(bc.basis_text(impl.basis, self._de)), "</p>")
            if impl.layer is not None:
                link = f" · {impl.layer.link}" if impl.layer.link else ""
                self._w('<div class="src">', esc(f"{impl.layer.name}{link} · {l('Rang', 'precedence')} {impl.layer.precedence}"), "</div>")
            for o in impl.overridden:
                self._w('<div class="ov">', esc(f"{l('Weitere Quelle mit anderem Wert', 'Another source with a different value')}: {o.layer.name} → {o.value}"), "</div>")
            if impl.note:
                self._w('<div class="ov">', esc(impl.note), "</div>")
        ex = r.explanation
        if ex is not None:
            for key, text in ((l("Beschreibung", "Description"), ex.description), (l("Warum", "Why"), ex.why), (l("Auswirkung", "Impact"), ex.impact)):
                if not _blank(text):
                    self._w('<div class="k">', esc(key), '</div><p class="t">', esc(text), "</p>")
        if not _blank(r.note):
            self._w('<div class="k">', l("Hinweis", "Note"), '</div><p class="t">', esc(r.note), "</p>")
        self._w('</div><div class="rec"><span class="lbl">', esc(label))
        if r.is_open:
            self._w(" · ", esc(bc.severity_label(r.severity, self._de)))
        self._w("</span>")
        text = bc.recommendation(r, self._de)
        if text:
            self._w('<div class="md">', esc(text), "</div>")
        if r.controls:
            self._w('<div class="refs">CIS Controls v8.1: ', esc(", ".join(r.controls)), "</div>")
        self._w("</div></div>")

    # ------------------------------------------------------------------ closing page

    def _closing(self) -> None:
        def body() -> None:
            l = self._l
            b = self._assets.branding
            self._w('<div class="spectrum"></div><div class="page-body"><div><div class="kicker">', esc(self._report_title), "</div>")
            self._w('<div class="statement">', esc(l("Kennen.", "Know.")), "<br>", esc(l("Schützen.", "Protect.")), "<br><span>", esc(l("Ihre Rechner.", "Your computers.")), "</span></div></div>")
            self._w('<div class="closing-foot"><div><div class="k">', l("Adresse", "Address"), "</div>", esc(b.company))
            for line in b.address:
                self._w("<br>", esc(line))
            self._w('</div><div><div class="k">', l("Kontakt", "Contact"), "</div>", esc(b.phone), "<br>", esc(b.email), "<br>", esc(b.web), "</div>")
            self._w('<div><div class="k">', l("Bericht", "Report"), "</div>", esc(self._customer), "<br>", esc(self._date(self._data.completed_at)), "<br>", esc(self._b.name), "</div>")
            self._w('<img class="logo small" alt="', esc(b.company), '" src="', self._assets.logo, '"></div></div>')
            self._w('<div class="page-foot"><span>', l("Vertraulich", "Confidential"), '</span><span class="page-no"></span></div>')

        self._fixed_page("closing", body)
