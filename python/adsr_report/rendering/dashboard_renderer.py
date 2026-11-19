"""The interactive dashboard of the AD-Security-Scanner (basic and advanced check): one self-contained HTML file in the look of the
report. The landing page shows the management summary with its charts; a sidebar leads to the audit areas, all findings, the attack
paths, the action plan, the manual review items and the method. The results are embedded as JSON (already translated);
dashboard.js draws the views in the browser, without any external resource."""

from __future__ import annotations

import os
from decimal import Decimal
from typing import Any, Optional

from .. import output_protection
from ..model import (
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
from .report_renderer import ReportRenderer
from .text import date_long, json_relaxed

#: Most affected objects listed per finding; the findings JSON has all of them.
MAX_DETAILS = 250
ATTACK_PATH_CHECK_ID = ScanData.ATTACK_PATH_CHECK_ID


def dashboard_path(report_path: str) -> str:
    """The path of the dashboard next to the report: name-Dashboard.html."""
    directory, name = os.path.split(report_path)
    return os.path.join(directory, os.path.splitext(name)[0] + "-Dashboard.html")


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class DashboardRenderer:
    def write_to_file(self, report: ScanData, path: str, options: Optional[ReportOptions] = None) -> None:
        html = self.render(report, options)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as stream:
            stream.write(html)
        output_protection.restrict(path)

    def render(self, report: ScanData, options: Optional[ReportOptions] = None) -> str:
        options = options or ReportOptions()
        with Loc.use(report.language):
            assets = _assets.shared()
            model = _ModelBuilder(report, assets, options).build()
            data = json_relaxed(model).replace("</", "<\\/").replace("<!--", "<\\!--")
            de = Loc.is_german()
            profile = "Basic" if report.profile is ScanProfile.BASIC else "Advanced"
            customer = report.domain if not (options.customer or "").strip() else options.customer
            title = f"{assets.branding.product} {profile} · Dashboard · {customer}"
            css, script = _assets.dashboard_files()

            noscript = ("Das Dashboard benötigt JavaScript. Der Bericht (HTML/PDF) enthält dieselben Ergebnisse." if de
                        else "The dashboard needs JavaScript. The report (HTML/PDF) contains the same results.")
            return "".join([
                '<!doctype html><html lang="', "de" if de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                '<meta name="color-scheme" content="light">',
                "<title>", _escape(title), "</title><style>", css, "</style></head><body>",
                '<noscript><p class="noscript">', noscript, "</p></noscript>",
                '<div id="app"></div>',
                '<script type="application/json" id="dashboard-data">', data, "</script>",
                "<script>", script, "</script></body></html>",
            ])


def _status(outcome: CheckOutcome) -> str:
    return {CheckOutcome.FAIL: "fail", CheckOutcome.WARNING: "warn", CheckOutcome.PASS: "pass", CheckOutcome.ACCEPTED: "acc"}.get(outcome, "na")


def _status_rank(status: str) -> int:
    return {"fail": 0, "warn": 1, "acc": 2, "na": 3}.get(status, 4)


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


class _ModelBuilder:
    """Builds the model that the dashboard script reads. The dictionaries keep the order of the fields and use camelCase names."""

    def __init__(self, report: ScanData, assets: _assets.Assets, options: ReportOptions) -> None:
        self._report = report
        self._assets = assets
        self._profile = report.profile
        self._options = options
        self._de = Loc.is_german()

    def _l(self, de: str, en: str) -> str:
        return de if self._de else en

    def _tx(self, text) -> str:
        return text.de if self._de else text.en

    def build(self) -> dict[str, Any]:
        report = self._report
        results = report.findings
        areas = report.areas
        in_profile = {a.area.id.upper() for a in areas}
        posture = report.posture
        b = self._assets.branding

        meta = {
            "product": b.product,
            "profile": "Basic" if self._profile is ScanProfile.BASIC else "Advanced",
            "profileTitle": report.profile_title,
            "customer": report.domain if _blank(self._options.customer) else self._options.customer,
            "domain": report.domain,
            "date": date_long(report.completed_at, self._de),
            "author": None if _blank(self._options.author) else self._options.author,
            "mode": ("Simulation" if report.simulation
                     else self._l("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)") if report.passive else "Live"),
            "version": "AD-Security-Scanner " + report.tool_version,
            "language": "de" if self._de else "en",
            "company": b.company,
            "address": b.address,
            "phone": b.phone,
            "email": b.email,
            "web": b.web,
            "logo": self._assets.logo,
            "simulated": report.simulation,
        }

        no_grade = posture.grade == "N/A"
        posture_model = {
            "index": None if no_grade else posture.index,
            "grade": "–" if no_grade else posture.grade,
            "checks": len(results),
            "assessed": sum(1 for r in results if r.outcome not in (CheckOutcome.NOT_APPLICABLE, CheckOutcome.ERROR)),
            "passed": sum(1 for r in results if r.outcome is CheckOutcome.PASS),
            "failed": sum(1 for r in results if r.outcome is CheckOutcome.FAIL),
            "warnings": sum(1 for r in results if r.outcome is CheckOutcome.WARNING),
            "accepted": sum(1 for r in results if r.outcome is CheckOutcome.ACCEPTED),
            "notAssessed": sum(1 for r in results if r.outcome in (CheckOutcome.NOT_APPLICABLE, CheckOutcome.ERROR)),
            "critical": sum(1 for r in results if r.outcome is CheckOutcome.FAIL and r.definition.severity is CheckSeverity.CRITICAL),
            "objects": sum(r.displayed_affected_count for r in results),
        }

        area_models = [{
            "id": a.area.id,
            "title": self._tx(a.area.title),
            "short": self._tx(a.area.short),
            "summary": self._tx(a.area.summary),
            "status": a.status,
            "index": a.index,
            "grade": PostureScoring.grade(a.index) if a.index is not None else "–",
            "checks": a.checks,
            "assessed": a.assessed,
            "passed": a.passed,
            "failed": a.failed,
            "warnings": a.warnings,
            "accepted": a.accepted,
            "notAssessed": a.not_assessed,
            "basic": self._profile is ScanProfile.ADVANCED and a.area.is_in(ScanProfile.BASIC),
            "checkIds": list(a.check_ids),
            "manual": [self._tx(m) for m in a.area.manual_review],
        } for a in areas]

        unique: dict[str, Finding] = {}
        for r in results:
            unique.setdefault(r.definition.id.upper(), r)
        findings = [self._finding(r, in_profile) for r in unique.values()]
        findings.sort(key=lambda f: (_status_rank(f["status"]), -f["severityRank"], -f["weight"], f["id"].upper()))

        paths: list[dict[str, Any]] = []
        path_result = next((r for r in results if r.definition.id == ATTACK_PATH_CHECK_ID), None)
        if path_result is not None and len(path_result.attack_paths) > 0:
            for p in path_result.attack_paths:
                paths.append({
                    "entry": p.entry,
                    "kind": p.entry_kind,
                    "exposed": p.exposed_users,
                    "length": p.length,
                    "steps": [{"relation": Loc.fragment(s.relation), "to": "Tier 0" if s.to_kind == "tier0" else s.to, "tier0": s.to_kind == "tier0"}
                              for s in p.steps],
                })

        plan = report.plan
        plan_model = {
            "indexNow": plan.index_now,
            "phases": [{
                "number": p.number,
                "title": p.title,
                "when": p.when,
                "indexAfter": p.index_after,
                "packages": [{
                    "id": k.id,
                    "title": k.title,
                    "goal": k.goal,
                    "owner": k.owner,
                    "effort": self._effort(k.effort),
                    "failed": k.failed,
                    "warnings": k.warnings,
                    "objects": k.objects,
                    "indexBefore": k.index_before,
                    "indexAfter": k.index_after,
                    "findings": list(k.findings),
                } for k in p.packages],
            } for p in plan.phases],
        }

        notes: list[str] = []
        if report.simulation:
            notes.append(self._l("Die Ergebnisse stammen aus der Simulation (Demodaten), nicht aus einer echten Domäne.",
                                 "The results come from the simulation (demo data), not from a real domain."))
        if report.passive:
            notes.append(self._l("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.",
                                 "Passive mode: checks that need a connection to individual servers were skipped."))
        notes.extend(Loc.t(w) for w in report.collection_warnings[:50])

        return {
            "meta": meta,
            "posture": posture_model,
            "summary": ReportRenderer.management_summary_text(report),
            "labels": self._labels(),
            "areas": area_models,
            "findings": findings,
            "attackPaths": paths,
            "plan": plan_model,
            "notes": notes,
        }

    def _finding(self, result: Finding, in_profile: set[str]) -> dict[str, Any]:
        definition = result.definition
        area = self._report.area_of(definition)
        risk = definition.risk_and_impact if not _blank(definition.risk_and_impact) else result.technical_background
        mitigation = definition.mitigation_guidance if not _blank(definition.mitigation_guidance) else ""
        is_path_check = definition.id == ATTACK_PATH_CHECK_ID
        details = [] if is_path_check else [Loc.t(d) for d in result.finding_details[:MAX_DETAILS]]
        references: list[str] = []
        seen: set[str] = set()
        for r in [result.best_practice_reference, *definition.additional_references]:
            if not _blank(r) and r.upper() not in seen:
                seen.add(r.upper())
                references.append(r)
        return {
            "id": definition.id,
            "title": Loc.t(definition.title),
            "area": area.id if area is not None else "",
            "areas": [a for a in definition.audit_area_ids if a.upper() in in_profile],
            "status": _status(result.outcome),
            "severity": definition.severity.name.lower(),
            "severityRank": int(definition.severity),
            "cvss": definition.cvss_score,
            "weight": PostureScoring.weight(definition),
            "summary": Loc.t(result.summary),
            "affected": result.displayed_affected_count,
            "details": details,
            "moreDetails": 0 if is_path_check else max(0, len(result.finding_details) - len(details)),
            "riskHtml": "" if _blank(risk) else markdown_lite.to_html(Loc.t(risk)),
            "mitigationHtml": "" if _blank(mitigation) else markdown_lite.to_html(Loc.t(mitigation)),
            "remediation": Loc.t(result.remediation),
            "references": references,
            "mitre": list(definition.mitre_attack_techniques),
            "category": definition.category,
        }

    def _effort(self, effort: str) -> str:
        if effort == "quick":
            return self._l("Kurzfristig (Stunden–Tage)", "Quick (hours–days)")
        if effort == "medium":
            return self._l("Mittel (Tage–Wochen)", "Medium (days–weeks)")
        return self._l("Projekt (Wochen–Monate)", "Project (weeks–months)")

    def _labels(self) -> dict[str, str]:
        """The texts of the user interface in the language of the run."""
        l = self._l
        return {
            "navOverview": l("Übersicht", "Overview"),
            "navAreas": l("Prüfgebiete", "Audit areas"),
            "navFindings": l("Alle Befunde", "All findings"),
            "navPaths": l("Angriffspfade", "Attack paths"),
            "navPlan": l("Maßnahmenplan", "Action plan"),
            "navManual": l("Manuelle Prüfpunkte", "Manual review"),
            "navMethod": l("Methodik & Info", "Method & info"),
            "menu": l("Menü", "Menu"),
            "confidential": l("Vertraulich", "Confidential"),
            "managementSummary": "Management Summary",
            "overallIndex": l("Gesamtindex", "Overall index"),
            "grade": l("Note", "Grade"),
            "areas": l("Prüfgebiete", "Audit areas"),
            "checks": "Checks",
            "assessed": l("Bewertet", "Assessed"),
            "findings": l("Befunde", "Findings"),
            "critical": l("Kritisch", "Critical"),
            "criticalFindings": l("Kritische Befunde", "Critical findings"),
            "affectedObjects": l("Betroffene Objekte", "Affected objects"),
            "indexPerArea": l("Index je Prüfgebiet", "Index per audit area"),
            "indexPerAreaSub": l("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area"),
            "resultsPerArea": l("Ergebnisse je Prüfgebiet", "Results per audit area"),
            "resultsPerAreaSub": l("Anzahl Checks nach Status", "Number of checks by status"),
            "openBySeverity": l("Offene Befunde nach Schwere", "Open findings by severity"),
            "openBySeveritySub": l("Nicht und teilweise erfüllte Checks", "Checks not met and partly met"),
            "statusSplit": l("Status aller Checks", "Status of all checks"),
            "topFindings": l("Top-Befunde", "Top findings"),
            "topFindingsSub": l("Nicht erfüllte Checks mit der höchsten Schwere", "Unmet checks with the highest severity"),
            "showAll": l("Alle anzeigen", "Show all"),
            "fail": l("Nicht erfüllt", "Not met"),
            "warn": l("Teilweise erfüllt", "Partly met"),
            "pass": l("Erfüllt", "Met"),
            "acc": l("Risiko akzeptiert", "Risk accepted"),
            "na": l("Nicht bewertbar", "Not assessed"),
            "sevCritical": l("Kritisch", "Critical"),
            "sevHigh": l("Hoch", "High"),
            "sevMedium": l("Mittel", "Medium"),
            "sevLow": l("Niedrig", "Low"),
            "sevInfo": "Info",
            "severity": l("Schwere", "Severity"),
            "status": "Status",
            "area": l("Prüfgebiet", "Audit area"),
            "allAreas": l("Alle Prüfgebiete", "All audit areas"),
            "allSeverities": l("Alle Schweregrade", "All severities"),
            "search": l("Suchen (ID, Titel, Objekt) …", "Search (ID, title, object) …"),
            "title": l("Titel", "Title"),
            "objects": l("Objekte", "Objects"),
            "noMatch": l("Keine Befunde für diese Auswahl.", "No findings for this selection."),
            "resetFilters": l("Filter zurücksetzen", "Reset filters"),
            "ofTotal": l("von", "of"),
            "scope": l("Prüfumfang", "Scope"),
            "openFindings": l("Offene Befunde", "Open findings"),
            "requirementsMet": l("Erfüllte Anforderungen", "Requirements met"),
            "notAssessedChecks": l("Nicht bewertbare Checks", "Checks not assessed"),
            "manualReview": l("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor"),
            "checksAssessed": l("Checks bewertet", "checks assessed"),
            "noOpen": l("Keine offenen Befunde in diesem Prüfgebiet.", "No open findings in this audit area."),
            "description": l("Befund", "Finding"),
            "risk": l("Risiko und Auswirkung", "Risk and impact"),
            "mitigation": l("Maßnahmen", "Remediation"),
            "recommendation": l("Empfehlung", "Recommendation"),
            "references": l("Referenzen", "References"),
            "moreInJson": l("weitere in der Befund-JSON", "more in the findings JSON"),
            "close": l("Schließen", "Close"),
            "copy": l("Kopieren", "Copy"),
            "copied": l("Kopiert", "Copied"),
            "prev": l("Vorheriger Befund", "Previous finding"),
            "next": l("Nächster Befund", "Next finding"),
            "alsoIn": l("Auch relevant für", "Also relevant for"),
            "pathsLead": l("Kürzeste Wege von gewöhnlichen Konten und Gruppen zu Tier 0 (Domänen-Admins, Domänencontroller und gleichwertige Objekte). Jeder Schritt ist eine Berechtigung oder Mitgliedschaft, die ein Angreifer ausnutzen kann.",
                           "Shortest routes from ordinary accounts and groups to Tier 0 (domain admins, domain controllers and equivalent objects). Each step is a permission or membership an attacker can abuse."),
            "paths": l("Pfade", "Paths"),
            "broadPaths": l("Für jedes Konto erreichbar", "Open to every account"),
            "shortest": l("Kürzester Pfad", "Shortest path"),
            "steps": l("Schritte", "steps"),
            "entry": l("Einstieg", "Entry"),
            "kindBroad": l("jedes Konto der Domäne", "every account of the domain"),
            "kindGroup": l("Gruppe", "group"),
            "kindUser": l("Benutzer", "user"),
            "kindComputer": "Computer",
            "kindPrincipal": l("Prinzipal", "principal"),
            "allKinds": l("Alle Einstiege", "All entries"),
            "viaMembership": l("Benutzer über Mitgliedschaft", "user(s) through membership"),
            "noPaths": l("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", "The attack path analysis found no path to Tier 0."),
            "pathsAdvancedOnly": l("Die Angriffspfadanalyse ist Teil des Advanced Checks.", "The attack path analysis is part of the advanced check."),
            "planLead": l("Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet. Der Index nach jedem Paket zeigt die Wirkung.",
                          "The open findings are grouped into work packages with a common cause and ordered in three phases. The index after each package shows the effect."),
            "indexToday": l("Index heute", "Index today"),
            "indexAfterPlan": l("Index nach Umsetzung", "Index after the plan"),
            "packages": l("Arbeitspakete", "Work packages"),
            "indexCourse": l("Entwicklung des Index", "Course of the index"),
            "indexCourseSub": l("Index nach jedem umgesetzten Arbeitspaket", "Index after each work package"),
            "phase": "Phase",
            "owner": l("Verantwortlich", "Owner"),
            "effort": l("Aufwand", "Effort"),
            "indexAfter": l("Index danach", "Index after"),
            "now": l("Heute", "Today"),
            "noPlan": l("Keine offenen Befunde – kein Maßnahmenplan nötig.", "No open findings – no action plan needed."),
            "manualLead": l("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar. Der Prüfer bewertet diese Punkte im Gespräch oder anhand von Unterlagen: Bewertung, Schwere und Kommentar. Nicht und teilweise erfüllte Punkte erscheinen unter „Alle Befunde“ und im Maßnahmenplan. Die Bewertungen werden in diesem Browser gespeichert; über „Bewertungen sichern“ und „Importieren“ lassen sie sich sichern und auf einem anderen Rechner fortsetzen.",
                            "Concepts, processes and the installed patch level are not visible in the directory. The auditor rates these items in interviews or from documents: rating, severity and comment. Items not met or partly met appear under \"All findings\" and in the action plan. The ratings are stored in this browser; use \"Save ratings\" and \"Import\" to back them up and continue on another computer."),
            "reviewOpen": l("Offen", "Open"),
            "reviewNa": l("Nicht zutreffend", "Not applicable"),
            "reviewed": l("bewertet", "rated"),
            "rating": l("Bewertung", "Rating"),
            "reviewItem": l("Prüfpunkt", "Review item"),
            "rateNow": l("Bewerten", "Rate"),
            "editReview": l("Bewertung bearbeiten", "Edit rating"),
            "comment": l("Kommentar des Prüfers", "Auditor comment"),
            "commentPlaceholder": l("Kommentar, Nachweis oder vereinbarte Maßnahme …", "Comment, evidence or agreed action …"),
            "lastChanged": l("zuletzt geändert", "last changed"),
            "manualTag": l("MANUELL", "MANUAL"),
            "manualSource": l("Manuelle Prüfung", "Manual review"),
            "automatedSource": l("Automatisiert", "Automated"),
            "source": l("Quelle", "Source"),
            "allSources": l("Alle Quellen", "All sources"),
            "entries": l("Einträgen", "entries"),
            "manualActions": l("Maßnahmen aus der manuellen Prüfung", "Actions from the manual review"),
            "manualActionsLead": l("Prüfpunkte, die der Prüfer als nicht oder teilweise erfüllt bewertet hat, mit Schwere und Kommentar.", "Review items the auditor rated as not met or partly met, with severity and comment."),
            "noManualActions": l("Noch kein manueller Prüfpunkt ist als nicht oder teilweise erfüllt bewertet.", "No manual review item is rated as not met or partly met yet."),
            "reviewsBackup": l("Bewertungen", "Ratings"),
            "saveReviews": l("Bewertungen sichern (JSON)", "Save ratings (JSON)"),
            "importReviews": l("Importieren …", "Import …"),
            "importDone": l("{0} Bewertung(en) übernommen.", "{0} rating(s) imported."),
            "importFailed": l("Die Datei enthält keine Bewertungen.", "The file contains no ratings."),
            "storageWarning": l("Dieser Browser speichert keine Daten (z. B. privates Fenster). Bewertungen gehen beim Schließen verloren – vorher sichern oder exportieren.",
                                "This browser does not store data (for example a private window). Ratings are lost when the page is closed – save or export them first."),
            "export": l("Export", "Export"),
            "exportScope": l("Nur aktuelle Auswahl", "Current selection only"),
            "exportedAt": l("Exportiert am", "Exported on"),
            "package": l("Arbeitspaket", "Work package"),
            "objectsList": l("Betroffene Objekte (Liste)", "Affected objects (list)"),
            "details": l("Details", "Details"),
            "overview": l("Übersicht", "Overview"),
            "findingsFile": l("Befunde", "Findings"),
            "reviewsFile": l("Bewertungen", "Ratings"),
            "confirmed": l("bestätigt", "confirmed"),
            "methodSteps": l("Durchführung", "Procedure"),
            "ratingScale": l("Bewertungsskala", "Rating scale"),
            "interpretation": l("Hinweise zur Interpretation", "Notes on interpretation"),
            "runInfo": l("Angaben zum Lauf", "About this run"),
            "customer": l("Kunde", "Customer"),
            "domain": l("Domäne", "Domain"),
            "date": l("Datum", "Date"),
            "profile": l("Profil", "Profile"),
            "author": l("Autor", "Author"),
            "mode": l("Modus", "Mode"),
            "version": "Version",
            "notes": l("Hinweise der Datenerhebung", "Collection notes"),
            "contact": l("Kontakt", "Contact"),
            "simulationBanner": l("Simulation – Demodaten", "Simulation – demo data"),
            "step1": l("Vorbereitung|Domäne, Profil und Prüfkonto festlegen; SOC informieren", "Preparation|Domain, profile and reading account agreed; SOC informed"),
            "step2": l("Datenerhebung|Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Collection|Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs"),
            "step3": l("Analyse|Automatisierte Checks je Prüfgebiet", "Analysis|Automated checks per audit area"),
            "step4": l("Bewertung|CVSS-gewichteter Index je Prüfgebiet und gesamt", "Rating|CVSS weighted index per audit area and overall"),
            "step5": l("Bericht|Bericht, Anhang, Dashboard und Befund-JSON", "Report|Report, appendix, dashboard and findings JSON"),
            "scalePass": l("Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
            "scaleWarn": l("Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."),
            "scaleFail": l("Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."),
            "scaleAcc": l("Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
            "scaleNa": l("Daten nicht lesbar oder Komponente nicht vorhanden.", "Data not readable or component not present."),
            "note1": l("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein kritischer Befund begrenzt den Gesamtindex. Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
                       "The index (0–100) is computed from the assessed checks weighted by CVSS; a critical finding caps the overall index. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F."),
            "note2": l("Nicht bewertbare Checks fließen nicht in den Index ein.", "Checks that could not be assessed do not count towards the index."),
            "note3": l("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.", "The results reflect the state at the time of collection and are confidential."),
            "tableView": l("Als Tabelle", "As table"),
            "chartView": l("Als Grafik", "As chart"),
            "index": "Index",
            "claim": l("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands"),
        }
