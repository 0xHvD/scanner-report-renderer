"""The interactive dashboard of the local baseline scanner: one self-contained HTML file that draws its views from the embedded results
(#dashboard-data): overview, areas, all settings with filters and export, how the settings are implemented, work packages by Group Policy object
and method. The look and the export library are those of the dashboard of the Active Directory scanner."""

from __future__ import annotations

import os
from typing import Any, Optional

from .. import output_protection
from ..model import BaselineData, BaselineResult, Display, Implementation, Kind, LayerRef, Loc, ReportOptions
from . import assets as _assets
from . import baseline_content as bc
from .text import date_long, json_relaxed

#: Settings that carry their explanation texts into the dashboard; all of them do (the file is the same size as the findings JSON).
MAX_PACKAGE_IDS = 5000


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


class BaselineDashboardRenderer:
    def write_to_file(self, data: BaselineData, path: str, options: Optional[ReportOptions] = None) -> None:
        html = self.render(data, options)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as stream:
            stream.write(html)
        output_protection.restrict(path)

    def render(self, data: BaselineData, options: Optional[ReportOptions] = None) -> str:
        options = options or ReportOptions()
        with Loc.use(data.language):
            assets = _assets.shared()
            model = _ModelBuilder(data, assets, options).build()
            payload = json_relaxed(model).replace("</", "<\\/").replace("<!--", "<\\!--")
            de = Loc.is_german()
            customer = data.host_name if _blank(options.customer) else options.customer
            title = f"{data.report_title} · Dashboard · {customer}"
            css, script = _assets.baseline_dashboard_files()
            noscript = ("Das Dashboard benötigt JavaScript. Der Bericht (HTML/PDF) enthält dieselben Ergebnisse." if de
                        else "The dashboard needs JavaScript. The report (HTML/PDF) contains the same results.")
            return "".join([
                '<!doctype html><html lang="', "de" if de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">', '<meta name="color-scheme" content="light">',
                "<title>", _escape(title), "</title><style>", css, "</style></head><body>",
                '<noscript><p class="noscript">', noscript, "</p></noscript>", '<div id="app"></div>',
                '<script type="application/json" id="dashboard-data">', payload, "</script>", "<script>", script, "</script></body></html>",
            ])


class _ModelBuilder:
    """Builds the model that the dashboard script reads. The dictionaries keep the order of the fields and use camelCase names."""

    def __init__(self, data: BaselineData, assets: _assets.Assets, options: ReportOptions) -> None:
        self._d = data
        self._b = data.baseline
        self._assets = assets
        self._options = options
        self._de = Loc.is_german()
        self._area_id = {a.name: f"A{i + 1:02d}" for i, a in enumerate(self._b.areas)}
        for r in self._b.results:
            self._area_id.setdefault(r.area, f"A{len(self._area_id) + 1:02d}")

    def _l(self, de: str, en: str) -> str:
        return de if self._de else en

    def build(self) -> dict[str, Any]:
        d, b = self._d, self._b
        s = b.summary
        branding = self._assets.branding
        customer = d.host_name if _blank(self._options.customer) else self._options.customer
        meta = {
            "product": d.tool_product, "tool": d.tool_name, "toolVersion": d.tool_version, "title": d.report_title, "profile": "Baseline", "profileTitle": self._l("Baseline-Check · ", "Baseline check · ") + b.name,
            "customer": customer, "host": d.host_name, "domain": d.host_domain if d.host_joined and d.host_domain else self._l("Arbeitsgruppe", "Workgroup"),
            "os": f"{d.os_caption} ({d.os_build})".strip() if d.os_caption else d.os_family, "role": bc.role_name(d.host_role, self._de),
            "baseline": b.name, "baselineId": b.id, "level": b.level, "date": date_long(d.completed_at, self._de),
            "author": None if _blank(self._options.author) else self._options.author,
            "mode": (self._l("Simulation", "Simulation") if d.simulation else "Live") + (self._l(" · Administrator", " · administrator") if d.elevated else self._l(" · ohne Administratorrechte", " · not elevated")),
            "version": d.tool_label, "language": "de" if self._de else "en",
            "company": branding.company, "address": branding.address, "phone": branding.phone, "email": branding.email, "web": branding.web,
            "logo": self._assets.logo, "simulated": d.simulation, "fits": b.fits_computer, "elevated": d.elevated, "anonymized": d.anonymized,
        }
        no_grade = s.grade == "N/A"
        posture = {
            "index": None if no_grade else s.weighted_compliance_percent, "grade": "–" if no_grade else s.grade, "percent": s.compliance_percent,
            "weighted": s.weighted_compliance_percent, "coverage": s.coverage, "total": s.total, "assessed": s.assessed,
            "passed": s.compliant + s.default_compliant, "defaultCompliant": s.default_compliant, "failed": s.deviates, "notConfigured": s.not_configured,
            "accepted": s.accepted, "manual": s.manual, "notAssessed": s.not_assessable, "notApplicable": s.not_applicable,
            "high": s.deviates_high, "medium": s.deviates_medium, "low": s.deviates_low,
        }
        counts_by_area: dict[str, dict[str, int]] = {}
        for r in b.results:
            c = counts_by_area.setdefault(r.area, {k: 0 for k in Display.ORDER})
            c[r.display] += 1
        areas = []
        for a in b.areas:
            c = counts_by_area.get(a.name, {k: 0 for k in Display.ORDER})
            areas.append({
                "id": self._area_id[a.name], "name": a.name, "percent": a.compliance_percent if a.assessed > 0 else None, "assessed": a.assessed,
                "total": sum(c.values()), "passed": c[Display.PASS], "failed": c[Display.FAIL], "notConfigured": c[Display.NOT_CONFIGURED],
                "manual": c[Display.MANUAL], "accepted": c[Display.ACCEPTED], "notAssessed": c[Display.NOT_ASSESSABLE], "notApplicable": c[Display.NOT_APPLICABLE],
                "impl": {k: a.by_implementation.get(k) for k in Kind.ALL} if a.by_implementation is not None else None,
            })

        results = bc.sort_results(b.results)
        has_impl = d.has_implementation
        packages = [{
            "key": p.key, "kind": p.kind, "css": bc.impl_css(self._package_kind(p.kind)) if has_impl else "", "title": p.title, "goal": p.goal, "link": p.link,
            "count": len(p.results), "high": p.high, "medium": p.medium, "low": p.low, "ids": [r.id for r in p.results[:MAX_PACKAGE_IDS]],
        } for p in bc.work_packages(d, self._de)]

        impl_items = []
        by = s.by_implementation
        for kind in Kind.ALL:
            impl_items.append({"kind": kind, "label": bc.impl_label(kind, self._de), "css": bc.impl_css(kind), "text": bc.impl_text(kind, self._de),
                               "n": by.get(kind) if by is not None else 0})
        pol = d.policy
        policy = None if pol is None else {
            "readable": pol.readable, "problem": pol.problem, "domainJoined": pol.domain_joined, "securityPolicy": bc.security_policy_text(pol.security_policy, self._de),
            "complete": pol.complete, "mdm": pol.mdm_enrolled, "mdmProvider": pol.mdm_provider, "localGpo": pol.local_gpo_present, "localGpoSettings": pol.local_gpo_settings,
            "gpos": [{"name": g.layer.name, "id": g.layer.id or "", "link": g.layer.link or "", "precedence": g.layer.precedence, "settings": g.settings} for g in pol.applied_gpos],
        }
        gpo_names = sorted({r.implementation.layer.name for r in b.results
                            if r.implementation is not None and r.implementation.layer is not None and r.implementation.layer.kind == "domain-gpo"}
                           | {o.layer.name for r in b.results if r.implementation is not None for o in r.implementation.overridden if o.layer.kind == "domain-gpo"})

        notes: list[str] = []
        if d.simulation:
            notes.append(self._l("Die Ergebnisse stammen aus der Simulation (Demodaten), nicht von einem echten Rechner.", "The results come from the simulation (demo data), not from a real computer."))
        if not b.fits_computer:
            notes.append(self._l("Die gewählte Baseline ist nicht für diesen Rechner geschrieben; die Ergebnisse können irreführend sein.", "The chosen baseline is not written for this computer; the results may be misleading."))
        notes.extend(w for w in d.collection_warnings[:50])

        return {
            "meta": meta, "posture": posture, "summary": b.management_summary, "labels": self._labels(), "areas": areas,
            "results": [self._result(r) for r in results],
            "impl": {"enabled": has_impl, "items": impl_items, "policy": policy, "gpos": gpo_names,
                     "hints": [{"key": h.key, "count": h.count, "text": h.text} for h in bc.hints(d, self._de)]},
            "packages": packages, "notes": notes, "scale": [[status, self._l(de, en)] for status, de, en in bc.SCALE],
            "idFamilies": [list(row) for row in bc.id_families(self._de)], "methodNotes": bc.method_notes(d, self._de),
            "collectors": [{"collector": c.collector, "read": c.read, "notFound": c.not_found, "failed": c.failed} for c in d.collectors],
            "excluded": {"level": b.excluded_by_level, "role": b.excluded_by_role, "version": b.excluded_by_version},
        }

    @staticmethod
    def _package_kind(kind: str) -> str:
        return {"gpo": Kind.GROUP_POLICY, "override": Kind.LOCAL_SETTING}.get(kind, kind if kind in Kind.ALL else Kind.UNKNOWN)

    def _layer(self, layer: Optional[LayerRef]) -> Optional[dict[str, Any]]:
        if layer is None:
            return None
        return {"kind": layer.kind, "name": layer.name, "id": layer.id or "", "link": layer.link or "", "precedence": layer.precedence}

    def _impl(self, impl: Optional[Implementation]) -> Optional[dict[str, Any]]:
        if impl is None:
            return None
        return {
            "kind": impl.kind, "label": bc.impl_label(impl.kind, self._de), "css": bc.impl_css(impl.kind), "confidence": impl.confidence,
            "confLabel": bc.confidence_label(impl.confidence, self._de), "basis": impl.basis, "basisText": bc.basis_text(impl.basis, self._de),
            "layer": self._layer(impl.layer), "overridden": [{"layer": self._layer(o.layer), "value": o.value} for o in impl.overridden], "note": impl.note,
        }

    def _result(self, r: BaselineResult) -> dict[str, Any]:
        ex = r.explanation
        return {
            "id": r.id, "cisId": r.cis_id, "profile": r.profile, "area": self._area_id.get(r.area, ""), "areaName": r.area, "title": r.shown_title,
            "severity": r.severity.name.lower(), "severityRank": int(r.severity), "status": r.display, "label": bc.result_label(r, self._de),
            "expected": r.expected, "actual": r.actual, "recommendation": bc.recommendation(r, self._de),
            "source": None if r.source is None else {"collector": r.source.collector, "path": r.source.path, "name": r.source.name, "type": r.source.type, "note": r.source.note},
            "controls": list(r.controls),
            "explanation": None if ex is None else {"description": ex.description, "why": ex.why, "impact": ex.impact},
            "impl": self._impl(r.implementation), "note": r.note,
        }

    def _labels(self) -> dict[str, str]:
        l = self._l
        sev = {"sevHigh": l("Hoch", "High"), "sevMedium": l("Mittel", "Medium"), "sevLow": l("Niedrig", "Low")}
        status = {k: bc.status_label(k, self._de) for k in Display.ORDER}
        return {
            **sev, **status,
            "navOverview": l("Übersicht", "Overview"), "navAreas": l("Bereiche", "Areas"), "navSettings": l("Alle Einstellungen", "All settings"),
            "packages": l("Arbeitspakete", "work packages"), "navImpl": l("Umsetzung", "Implementation"), "navPlan": l("Maßnahmenplan", "Action plan"), "navMethod": l("Methodik & Info", "Method & info"),
            "menu": l("Menü", "Menu"), "confidential": l("Vertraulich", "Confidential"), "managementSummary": "Management Summary",
            "conformity": l("Konformität (gewichtet)", "Conformity (weighted)"), "grade": l("Note", "Grade"), "settings": l("Einstellungen", "Settings"),
            "assessed": l("Bewertet", "Assessed"), "met": l("Erfüllt", "Met"), "deviations": l("Abweichungen", "Deviations"), "high": l("Davon hoch", "of them high"),
            "notConfiguredKpi": l("Nicht konfiguriert", "Not configured"), "areas": l("Bereiche", "Areas"),
            "confPerArea": l("Erfüllungsgrad je Bereich", "Conformity per area"), "confPerAreaSub": l("Anteil erfüllter, bewertbarer Einstellungen · Klick öffnet den Bereich", "Share of met, assessable settings · click opens the area"),
            "resultsPerArea": l("Ergebnisse je Bereich", "Results per area"), "resultsPerAreaSub": l("Anzahl Einstellungen nach Status", "Number of settings by status"),
            "statusSplit": l("Verteilung nach Status", "Split by status"), "implSplit": l("Wie die Einstellungen umgesetzt sind", "How the settings are implemented"),
            "implSplitSub": l("Klick zeigt die Einstellungen · unabhängig von der Bewertung", "Click shows the settings · independent of the rating"),
            "openBySeverity": l("Offene Einstellungen nach Schwere", "Open settings by severity"), "openBySeveritySub": l("Abweichung oder nicht konfiguriert", "Deviation or not configured"),
            "topDeviations": l("Wichtigste Abweichungen", "Main deviations"), "topDeviationsSub": l("Nach Schwere", "By severity"), "showAll": l("Alle anzeigen", "Show all"),
            "navPlanTeaser": l("Arbeitspakete nach Gruppenrichtlinie", "Work packages by Group Policy object"),
            "search": l("Suchen (ID, Titel, Wert, Gruppenrichtlinie)", "Search (ID, title, value, Group Policy)"), "allSeverities": l("Alle Schweregrade", "All severities"),
            "allAreas": l("Alle Bereiche", "All areas"), "allGpos": l("Alle Gruppenrichtlinien", "All Group Policy objects"), "resetFilters": l("Filter zurücksetzen", "Reset filters"),
            "entries": l("Einträge", "Entries"), "ofTotal": l("von", "of"), "noMatch": l("Keine Einstellung passt zu den Filtern.", "No setting matches the filters."),
            "export": l("Export", "Export"), "exportScope": l("Nur die gefilterten Einstellungen", "Only the filtered settings"),
            "title": l("Titel", "Title"), "area": l("Bereich", "Area"), "severity": l("Schwere", "Severity"), "status": l("Status", "Status"), "expected": l("Soll", "Expected"),
            "actual": l("Ist", "Actual"), "implementation": l("Umsetzung", "Implementation"), "gpo": l("Gruppenrichtlinie", "Group Policy"), "source": l("Quelle des Werts", "Source of the value"),
            "note": l("Hinweis", "Note"), "recommendation": l("Empfehlung", "Recommendation"), "confidence": l("Zuordnung", "Attribution"),
            "prev": l("Vorherige Einstellung", "Previous setting"), "next": l("Nächste Einstellung", "Next setting"), "close": l("Schließen", "Close"),
            "description": l("Beschreibung", "Description"), "why": l("Warum", "Why"), "impact": l("Auswirkung", "Impact"), "controls": l("CIS Controls v8.1", "CIS Controls v8.1"),
            "implDetails": l("Wie der Wert gesetzt ist", "How the value is set"), "basis": l("Grundlage", "Basis"), "precedence": l("Rang", "Precedence"), "linkedTo": l("Verknüpft mit", "Linked to"),
            "overridden": l("Weitere Quelle mit anderem Wert", "Another source with a different value"), "areaLabel": l("Bereich", "Area"),
            "scope": l("Bereich", "Area"), "openSettings": l("Offene Einstellungen", "Open settings"), "noOpen": l("Keine offene Einstellung.", "No open setting."),
            "otherSettings": l("Übrige Einstellungen", "Other settings"), "requirementsMet": l("Erfüllte Anforderungen", "Requirements met"),
            "settingsOne": l("Einstellung", "setting"), "settingsMany": l("Einstellungen", "settings"), "nSettings": l("Einstellungen", "settings"), "nSettingsOne": l("Einstellung", "setting"),
            "implTitle": l("Umsetzung der Einstellungen", "Implementation of the settings"),
            "implLead": l("Zu jeder Einstellung zeigt das Werkzeug, woher der Wert kommt. Das ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
                          "For every setting the scanner shows where the value comes from. This is independent of the rating and does not enter the grade."),
            "kind": l("Umsetzung", "Implementation"), "count": l("Einstellungen", "Settings"), "share": l("Anteil", "Share"), "meaning": l("Bedeutung", "Meaning"),
            "sources": l("Quellen auf dem Rechner", "Sources on the computer"), "appliedGpos": l("Angewendete Gruppenrichtlinien (stärkste zuerst)", "Applied Group Policy objects (strongest first)"),
            "noGpos": l("Keine Gruppenrichtlinie der Domäne angewendet.", "No Group Policy object of the domain is applied."),
            "domainMember": l("Domänenmitglied", "Domain member"), "localGpo": l("Lokale Gruppenrichtlinie", "Local Group Policy"), "securityPolicy": l("Sicherheitsrichtlinie", "Security policy"),
            "mdm": "MDM", "complete": l("Quellen vollständig gelesen", "Sources read completely"), "yes": l("ja", "yes"), "no": l("nein", "no"), "none": l("keine", "none"),
            "present": l("vorhanden", "present"), "enrolled": l("eingeschrieben", "enrolled"), "notEnrolled": l("nicht eingeschrieben", "not enrolled"),
            "incompleteWarn": l("Nicht alle Richtlinienquellen waren lesbar. Bei Einstellungen, die keine lesbare Quelle beansprucht, ist die Umsetzung „nicht ermittelbar“ statt „lokale Einstellung“.",
                                "Not all policy sources could be read. For settings that no readable source claims the implementation is “not determinable” instead of “local setting”."),
            "hints": l("Hinweise (nicht gewertet)", "Hints (not rated)"), "matrix": l("Umsetzung je Bereich", "Implementation per area"), "name": l("Name", "Name"),
            "planTitle": l("Maßnahmenplan nach Gruppenrichtlinie", "Action plan by Group Policy object"),
            "planLead": l("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind danach gruppiert, wo sie geändert werden müssen. Die Pakete zeigen, wo etwas zu ändern ist; sie bewerten nicht, was zuerst zu tun ist.",
                          "The open settings (deviation or not configured) are grouped by where they have to be changed. The packages show where to change something; they do not rank what to do first."),
            "noPackages": l("Es gibt keine offenen Einstellungen.", "There are no open settings."), "showSettings": l("Einstellungen anzeigen", "Show settings"),
            "openInList": l("In der Liste öffnen", "Open in the list"),
            "methodSteps": l("Durchführung des Baseline-Checks", "How the baseline check is performed"),
            "step1": l("Vorbereitung|Rechner und Baseline festgelegt, Start mit Administratorrechten", "Preparation|Computer and baseline chosen, run as administrator"),
            "step2": l("Datenerhebung|Nur lesend: Registry, Sicherheits- und Überwachungsrichtlinie, Richtliniendateien", "Collection|Read only: registry, security and audit policy, policy files"),
            "step3": l("Analyse|Einstellungen der Baseline gegen die Werte in Kraft", "Analysis|Settings of the baseline against the values in force"),
            "step4": l("Bewertung|Nach Schwere gewichtete Konformität, Umsetzung je Einstellung", "Rating|Conformity weighted by severity, implementation per setting"),
            "step5": l("Bericht|Abweichungen, Maßnahmenpakete nach Gruppenrichtlinie, Anhang", "Report|Deviations, work packages by Group Policy object, appendix"),
            "ratingScale": l("Bewertungsskala", "Rating scale"), "interpretation": l("Hinweise zur Interpretation", "Notes on interpretation"),
            "idTable": l("Kennungen der Einstellungen", "Setting identifiers"), "idColumn": l("Kennung", "Identifier"), "idMeaning": l("Bedeutung", "Meaning"),
            "runInfo": l("Angaben zum Lauf", "About this run"), "contact": l("Kontakt", "Contact"), "notes": l("Hinweise der Datenerhebung", "Collection warnings"),
            "collectors": l("Gelesene Werte je Datensammler", "Values read per collector"), "collector": l("Datensammler", "Collector"), "read": l("gelesen", "read"),
            "notFound": l("nicht gefunden", "not found"), "failed": l("fehlgeschlagen", "failed"), "excluded": l("Nicht aufgeführt", "Not listed"),
            "byLevel": l("wegen des CIS-Levels", "because of the CIS level"), "byRole": l("wegen der Rolle", "because of the role"), "byVersion": l("wegen der Windows-Version", "because of the Windows version"),
            "customer": l("Kunde", "Customer"), "computer": l("Rechner", "Computer"), "domain": l("Domäne", "Domain"), "system": l("System", "System"), "role": l("Rolle", "Role"),
            "baseline": "Baseline", "level": l("Stufe", "Level"), "date": l("Datum", "Date"), "author": l("Autor", "Author"), "mode": l("Modus", "Mode"), "product": l("Produkt", "Product"), "version": "Version",
            "simulationBanner": l("Simulation", "Simulation"), "notFitBanner": l("Baseline passt nicht zum Rechner", "Baseline does not fit the computer"),
            "chartView": l("Diagramm", "Chart"), "tableView": l("Tabelle", "Table"), "inferred": l("abgeleitet", "inferred"),
            # the export library reads these
            "affectedObjects": l("Einstellungen", "Settings"), "rowsOmitted": l("{0} Zeilen stehen nur in der Befund-JSON.", "{0} rows are in the findings JSON only."),
            "rowsOmittedOne": l("1 Zeile steht nur in der Befund-JSON.", "1 row is in the findings JSON only."), "settingsFile": l("Einstellungen", "settings"),
            "idCol": "ID", "cisCol": "CIS", "gpoCol": l("Gruppenrichtlinie", "Group Policy"), "recCol": l("Empfehlung", "Recommendation"),
        }
