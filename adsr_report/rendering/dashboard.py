"""The interactive dashboard of every scanner: one self-contained HTML file in the look of the report, drawn from the internal model
(model/document.py). The results are embedded as JSON (already translated, #dashboard-data); resources/dashboard.js draws the common views in the
browser (overview, areas, all entries with filters and export, action plan, manual review, method) and the module of the scanner adds its own
views: dashboard-ad.js the attack paths and the details of a finding, dashboard-baseline.js how the settings are implemented and the details of a
setting. The dashboards stay separate documents per scanner; they only share this render path.

The model builder is common too (_Builder). The parts of one scanner come from its subclass (_AdBuilder, _BaselineBuilder), which reads the raw
dictionaries of the file (Item.data, Document.scanner_data). Every text that describes the scan comes from the document; the renderer keeps only the
labels of the user interface."""

from __future__ import annotations

import os
import re
from decimal import Decimal
from typing import Any, Mapping, Optional

from .. import output_protection
from ..model.document import (
    Application,
    Area,
    DisplayStatus,
    Document,
    Item,
    Loc,
    Package,
    Phase,
    ReportOptions,
    Severity,
    layout_at_least,
)
from . import assets as _assets
from . import markdown_lite
from .text import date_long, esc, json_relaxed, plural

#: Most affected objects listed per finding; the findings JSON has all of them.
MAX_DETAILS = 250
#: The check of the AD-Security Scanner that carries the attack paths (check.data.attackPaths).
ATTACK_PATH_CHECK_ID = "PC-PATH-001"
#: The note of the renderer itself under "Notes on interpretation", after those of the scanner: (German, English).
CONFIDENTIAL_NOTE = ("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.",
                     "The results reflect the state at the time of collection and are confidential.")
#: The names of the display statuses when the scale of the file has no label for one (German, English).
_STATUS_NAMES = {
    DisplayStatus.PASS: ("Erfüllt", "Met"),
    DisplayStatus.FAIL: ("Nicht erfüllt", "Not met"),
    DisplayStatus.ACCEPTED: ("Risiko akzeptiert", "Risk accepted"),
    DisplayStatus.MANUAL: ("Manuell zu prüfen", "Manual review"),
    DisplayStatus.NOT_ASSESSABLE: ("Nicht bewertbar", "Not assessable"),
    DisplayStatus.NOT_APPLICABLE: ("Nicht zutreffend", "Not applicable"),
}
#: The kinds of implementation of a setting (implementation.kind) in the order the documents list them, with the key of byImplementation and the
#: class of the badge.
_IMPLEMENTATION = (("GroupPolicy", "groupPolicy", "gp"), ("LocalPolicy", "localPolicy", "lp"), ("Mdm", "mdm", "mdm"),
                   ("LocalSetting", "localSetting", "ls"), ("Default", "default", "df"), ("Unknown", "unknown", "uk"))
_IMPL_CSS = {kind: css for kind, _, css in _IMPLEMENTATION}


def dashboard_path(report_path: str) -> str:
    """The path of the dashboard next to the report: name-Dashboard.html."""
    directory, name = os.path.split(report_path)
    return os.path.join(directory, os.path.splitext(name)[0] + "-Dashboard.html")


def _blank(text: Optional[str]) -> bool:
    return text is None or not text.strip()


def _natural(item_id: str) -> tuple:
    return tuple((0, int(p), "") if p.isdecimal() else (1, 0, p.upper()) for p in re.split(r"(\d+)", item_id))


class DashboardRenderer:
    """Renders the dashboard of a document of any scanner."""

    def write_to_file(self, document: Document, path: str, options: Optional[ReportOptions] = None) -> None:
        html = self.render(document, options)
        directory = os.path.dirname(path)
        if directory.strip():
            os.makedirs(directory, exist_ok=True)
        output_protection.write_restricted(path, html)

    def render(self, document: Document, options: Optional[ReportOptions] = None) -> str:
        options = options or ReportOptions()
        with Loc.use(document.language):
            assets = _assets.shared()
            builder = (_BaselineBuilder if document.is_baseline else _AdBuilder)(document, assets, options)
            model = builder.build()
            data = json_relaxed(model).replace("</", "<\\/").replace("<!--", "\\u003c!--")
            de = document.german
            title = f"{document.report_title} · Dashboard · {model['meta']['customer']}"
            css, script = _assets.dashboard_files(builder.MODULE)
            noscript = ("Das Dashboard benötigt JavaScript. Der Bericht (HTML/PDF) enthält dieselben Ergebnisse." if de
                        else "The dashboard needs JavaScript. The report (HTML/PDF) contains the same results.")
            return "".join([
                '<!doctype html><html lang="', "de" if de else "en", '"><head><meta charset="utf-8">',
                '<meta name="viewport" content="width=device-width, initial-scale=1">',
                '<meta name="color-scheme" content="light">',
                "<title>", esc(title), "</title><style>", css, "</style></head><body>",
                '<noscript><p class="noscript">', noscript, "</p></noscript>",
                '<div id="app"></div>',
                '<script type="application/json" id="dashboard-data">', data, "</script>",
                "<script>", script, "</script></body></html>",
            ])


class _Builder:
    """Builds the model that dashboard.js reads, the same for every scanner. The dictionaries keep the order of the fields and use camelCase
    names. The subclass of a scanner adds its parts through the methods marked as hooks."""

    #: the module script and style sheet of the scanner (assets.dashboard_files)
    MODULE = ""
    #: the route of the list of all entries
    ITEMS_ROUTE = "findings"
    #: the chart of the scores per area: "radar" (index 0-100) or "bars" (percent)
    AREA_CHART = "radar"
    #: the statuses the status split always shows, also when none has them
    ALWAYS_SHOWN = (DisplayStatus.FAIL, DisplayStatus.PASS)
    #: whether lists show the code of an area before its short title (AD: PG03; the baseline areas have no codes of the scanner)
    LIST_AREA_CODES = False

    def __init__(self, document: Document, assets: _assets.Assets, options: ReportOptions) -> None:
        self.doc = document
        self.content = document.content
        self.assets = assets
        self.options = options
        self.de = document.german
        self.known_areas = {a.id.upper() for a in document.areas}
        #: collective notes on entries (notes with ids): the key of the group of each entry
        self.groups: dict[str, str] = {}
        self.group_notes: list[dict[str, Any]] = []
        for n, note in enumerate(x for x in document.notes if x.ids):
            key = f"g{n + 1}"
            self.group_notes.append({"key": key, "ids": list(note.ids), "text": note.text})
            for i in note.ids:
                self.groups.setdefault(i.upper(), key)

    # ------------------------------------------------------------------ helpers

    def _l(self, de: str, en: str) -> str:
        return de if self.de else en

    def _p(self, n: int, one: str, many: str) -> str:
        return plural(n, one, many)

    def status_label(self, status: str) -> str:
        return self.content.scale_label(status) or self._l(*_STATUS_NAMES.get(status, (status, status)))

    @property
    def customer(self) -> str:
        return self.doc.target.name if _blank(self.options.customer) else self.options.customer

    def items(self) -> list[Item]:
        """Every entry once, the most urgent first: display status, severity, id; the members of a collective note stand together."""
        unique: dict[str, Item] = {}
        for i in self.doc.items:
            unique.setdefault(i.id.upper(), i)
        ordered = sorted(unique.values(), key=lambda i: (DisplayStatus.rank(i.display_status), -i.severity_rank, _natural(i.id)))
        out: list[Item] = []
        placed: set[str] = set()
        for item in ordered:
            key = self.groups.get(item.id.upper())
            if key is None:
                out.append(item)
            elif key not in placed:
                placed.add(key)
                out.extend(sorted((x for x in ordered if self.groups.get(x.id.upper()) == key), key=lambda x: _natural(x.id)))
        return out

    # ------------------------------------------------------------------ model

    def build(self) -> dict[str, Any]:
        doc = self.doc
        items = self.items()
        model: dict[str, Any] = {
            "kind": doc.kind,
            "itemsRoute": self.ITEMS_ROUTE,
            "areaChart": self.AREA_CHART,
            "listAreaCodes": self.LIST_AREA_CODES,
            "meta": self.meta(),
            "posture": self.posture(),
            "summary": doc.management_summary,
            "labels": self.labels(),
            "statusLabels": {s: self.status_label(s) for s in DisplayStatus.SCALE},
            "statusShown": [s for s in ("fail", "manual", "pass", "accepted", "notAssessable", "notApplicable")
                            if s in self.ALWAYS_SHOWN or doc.rating.counts.get(s, 0) > 0],
            "severities": self.severities(),
            "unrated": {"label": self.content.unrated_label, "tip": self.content.unrated_tip},
            "kpis": self.kpis(),
            "areas": [self.area(a) for a in doc.areas],
            "items": [self.item(i) for i in items],
            "groups": self.group_notes,
            "manualReview": [{"id": m.id, "area": a.id, "index": n, "title": m.title, "text": m.text}
                             for a in doc.areas for n, m in enumerate(a.manual_review)],
            "plan": self.plan(),
            "banners": [x.banner for x in doc.limitations if x.banner],
            "notes": [*(x.text for x in doc.limitations), *list(doc.collection_warnings)[:50]],
            "method": {
                "title": self.content.method_title,
                "steps": [[s.title, s.text] for s in self.content.steps],
                "notes": [*self.content.notes, self._l(*CONFIDENTIAL_NOTE)],
                "identifiers": [[r.id, r.meaning] for r in self.content.identifiers],
                "identifierNotes": list(self.content.identifier_notes),
            },
            "scale": [[e.status, e.label or self.status_label(e.status), e.text] for e in self.content.scale],
            "runInfo": [[k, v] for k, v in self.run_info() if v],
        }
        model.update(self.extra(items))
        return model

    def meta(self) -> dict[str, Any]:
        doc = self.doc
        b = self.assets.branding
        return {
            "product": doc.tool.product,
            "tool": doc.tool.name,
            "toolVersion": doc.tool.version,
            "title": doc.report_title,
            "subject": self.content.subject,
            # the key of the profile (exports, storage of the manual review); the names shown come from the scanner
            "profile": doc.profile.capitalize() if doc.profile else self.content.profile,
            "badge": self.content.badge,
            "filePrefix": self.content.file_prefix,
            "profileTitle": doc.profile_title,
            "customer": self.customer,
            "domain": self.domain(),
            # the line under the customer in the sidebar and in the head of every view
            "context": self.context(),
            "contextLine": self.context_line(),
            "date": date_long(doc.completed_at, self.de),
            "author": None if _blank(self.options.author) else self.options.author,
            "mode": self.content.mode,
            "version": doc.tool_label,
            "language": "de" if self.de else "en",
            "company": b.company,
            "address": b.address,
            "phone": b.phone,
            "email": b.email,
            "web": b.web,
            "logo": self.assets.logo,
            "simulated": doc.simulation,
            "anonymized": doc.anonymized,
            **self.meta_extra(),
        }

    def posture(self) -> dict[str, Any]:
        r = self.doc.rating
        c = r.counts
        other = c.get("accepted", 0) + c.get("manual", 0) + c.get("notAssessable", 0) + c.get("notApplicable", 0)
        return {
            "index": r.shown_score,
            "grade": "–" if r.grade == "N/A" else r.grade,
            "total": c.get("total", 0),
            "assessed": c.get("pass", 0) + c.get("fail", 0) + c.get("accepted", 0),
            **{s: c.get(s, 0) for s in DisplayStatus.SCALE},
            "other": other,
            "failBySeverity": dict(r.fail_by_severity),
            **self.posture_extra(),
        }

    def area(self, a: Area) -> dict[str, Any]:
        c = a.counts
        return {
            "id": a.id,
            "code": self.area_code(a),
            "title": a.title,
            "short": a.short_title,
            "summary": a.summary,
            "status": a.status_css,
            "index": a.score,
            "grade": a.grade or "–",
            "total": c.get("total", 0),
            "assessed": c.get("pass", 0) + c.get("fail", 0) + c.get("accepted", 0),
            **{s: c.get(s, 0) for s in DisplayStatus.SCALE},
            "other": c.get("accepted", 0) + c.get("manual", 0) + c.get("notAssessable", 0) + c.get("notApplicable", 0),
            "itemIds": list(a.item_ids),
            "review": [m.id for m in a.manual_review],
            **self.area_extra(a),
        }

    def item(self, i: Item) -> dict[str, Any]:
        area = i.area if i.area.upper() in self.known_areas else ""
        areas = [x for x in (i.areas or [i.area]) if x.upper() in self.known_areas]
        model: dict[str, Any] = {
            "id": i.id,
            "title": self.item_title(i),
            "area": area,
            "areas": areas or ([area] if area else []),
            "status": i.display_status,
            # the status of the scanner (Warning, Deviates, NotConfigured ...): a filter of its own, never a class
            "raw": i.status,
            "label": self.doc.status_label(i),
            "severity": i.severity,
            "severityRank": i.severity_rank,
            "summary": i.summary,
        }
        key = self.groups.get(i.id.upper())
        if key is not None:
            model["group"] = key
        model.update(self.item_extra(i))
        return model

    def plan(self) -> dict[str, Any]:
        plan = self.doc.plan
        phases = [p for p in plan.phases if p.packages]
        last = phases[-1].score_after if phases else plan.score_now
        scores = [plan.score_now, *(x for p in phases for k in p.packages for x in (k.score_before, k.score_after))]
        return {
            "scoreNow": plan.score_now,
            "scoreAfter": last,
            # the course of the score: only when every package has a score before and after
            "course": all(s is not None for s in scores) and bool(phases),
            "note": plan.note,
            "phases": [{
                "number": p.number,
                "title": p.title,
                "when": p.when,
                "scoreAfter": p.score_after,
                "packages": [self.package(p, n + 1, k) for n, k in enumerate(p.packages)],
            } for p in phases],
        }

    def package(self, phase: Phase, number: int, k: Package) -> dict[str, Any]:
        model: dict[str, Any] = {
            "id": k.id,
            "no": f"{phase.number}.{number}",
            "title": k.title,
            "goal": k.goal,
            "owner": k.owner,
            "effort": self.effort(k.effort),
            "fail": k.fail,
            "objects": k.objects,
            "scoreBefore": k.score_before,
            "scoreAfter": k.score_after,
            "items": list(k.item_ids),
            # the Group Policy object of a package (baseline): the link comes from this field only
            "gpo": None if k.gpo is None else {"name": str(k.gpo.get("name") or ""), "id": k.gpo.get("id") or "", "link": k.gpo.get("link") or ""},
        }
        model.update(self.package_extra(k))
        return model

    def effort(self, effort: str) -> str:
        if effort == "quick":
            return self._l("Kurzfristig (Stunden–Tage)", "Quick (hours–days)")
        if effort == "medium":
            return self._l("Mittel (Tage–Wochen)", "Medium (days–weeks)")
        if effort == "project":
            return self._l("Projekt (Wochen–Monate)", "Project (weeks–months)")
        return ""

    def kpi(self, label: str, value: Any, href: str, crit: bool = False) -> dict[str, Any]:
        return {"label": label, "value": value, "href": href, "crit": crit}

    def items_href(self, **params: str) -> str:
        query = "&".join(f"{k}={v}" for k, v in params.items())
        return f"#/{self.ITEMS_ROUTE}" + (f"?{query}" if query else "")

    # ------------------------------------------------------------------ hooks of a scanner

    def domain(self) -> str:
        return self.doc.target.domain or self.doc.target.name

    def context(self) -> str:
        return self.domain()

    def context_line(self) -> str:
        return f"{self._l('Domäne', 'Domain')}: {self.domain()}"

    def meta_extra(self) -> dict[str, Any]:
        return {}

    def posture_extra(self) -> dict[str, Any]:
        return {}

    def area_code(self, a: Area) -> str:
        return a.id

    def area_extra(self, a: Area) -> dict[str, Any]:
        return {}

    def item_title(self, i: Item) -> str:
        return i.title

    def item_extra(self, i: Item) -> dict[str, Any]:
        return {}

    def package_extra(self, k: Package) -> dict[str, Any]:
        return {}

    def severities(self) -> list[str]:
        return [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]

    def kpis(self) -> list[dict[str, Any]]:
        return []

    def run_info(self) -> list[tuple[str, Any]]:
        return []

    def extra(self, items: list[Item]) -> dict[str, Any]:
        return {}

    # ------------------------------------------------------------------ labels

    def labels(self) -> dict[str, str]:
        """The texts of the user interface in the language of the document; the scanner (subclass) adds and replaces its own words."""
        l = self._l
        lead = self.content.manual_review_lead
        return {
            "navOverview": l("Übersicht", "Overview"),
            "navPlan": l("Maßnahmenplan", "Action plan"),
            "navManual": l("Manuelle Prüfpunkte", "Manual review"),
            "navMethod": l("Methodik & Info", "Method & info"),
            "menu": l("Menü", "Menu"),
            "confidential": l("Vertraulich", "Confidential"),
            "managementSummary": "Management Summary",
            "grade": l("Note", "Grade"),
            "index": "Index",
            "assessed": l("Bewertet", "Assessed"),
            "showAll": l("Alle anzeigen", "Show all"),
            "sevCritical": l("Kritisch", "Critical"),
            "sevHigh": l("Hoch", "High"),
            "sevMedium": l("Mittel", "Medium"),
            "sevLow": l("Niedrig", "Low"),
            "sevInfo": "Info",
            "severity": l("Schwere", "Severity"),
            "status": "Status",
            "title": l("Titel", "Title"),
            "allSeverities": l("Alle Schweregrade", "All severities"),
            "resetFilters": l("Filter zurücksetzen", "Reset filters"),
            "ofTotal": l("von", "of"),
            # a label before the counts: "Einträge: 5 von 86" (nominative), not "5 von 86 Einträgen"
            "entries": l("Einträge", "Entries"),
            "export": l("Export", "Export"),
            "close": l("Schließen", "Close"),
            "copy": l("Kopieren", "Copy"),
            "copied": l("Kopiert", "Copied"),
            "alsoIn": l("Auch relevant für", "Also relevant for"),
            "recommendation": l("Empfehlung", "Recommendation"),
            "statusSplit": l("Status aller Checks", "Status of all checks"),
            "tableView": l("Als Tabelle", "As table"),
            "chartView": l("Als Grafik", "As chart"),
            # the action plan
            "planTitle": self.content.plan_title or l("Maßnahmenplan", "Action plan"),
            "planLead": self.content.plan_lead,
            "packages": l("Arbeitspakete", "Work packages"),
            "package": l("Arbeitspaket", "Work package"),
            "phase": "Phase",
            "owner": l("Verantwortlich", "Owner"),
            "effort": l("Aufwand", "Effort"),
            "now": l("Heute", "Today"),
            # the manual review: the first sentence is the scanner's (what the tool cannot see), the rest explains the ratings of the dashboard
            "manualLead": lead,
            "manualHowTo": l("Der Prüfer bewertet diese Punkte im Gespräch oder anhand von Unterlagen: Bewertung, Schwere und Kommentar. Nicht und teilweise erfüllte Punkte erscheinen unter „{0}“ und im Maßnahmenplan. Die Bewertungen werden in diesem Browser gespeichert; über „Bewertungen sichern“ und „Importieren“ lassen sie sich sichern und auf einem anderen Rechner fortsetzen.",
                             "The auditor rates these items in interviews or from documents: rating, severity and comment. Items not met or partly met appear under \"{0}\" and in the action plan. The ratings are stored in this browser; use \"Save ratings\" and \"Import\" to back them up and continue on another computer."),
            "manualReview": l("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor"),
            # the ratings of the auditor: their own values, never a display status of the scanner
            "rvOpen": l("Offen", "Open"),
            "rvPass": l("Erfüllt", "Met"),
            "rvPartial": l("Teilweise erfüllt", "Partly met"),
            "rvFail": l("Nicht erfüllt", "Not met"),
            "rvNa": l("Nicht zutreffend", "Not applicable"),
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
            "manualActions": l("Maßnahmen aus der manuellen Prüfung", "Actions from the manual review"),
            "manualActionsLead": l("Prüfpunkte, die der Prüfer als nicht oder teilweise erfüllt bewertet hat, mit Schwere und Kommentar.", "Review items the auditor rated as not met or partly met, with severity and comment."),
            "noManualActions": l("Noch kein manueller Prüfpunkt ist als nicht oder teilweise erfüllt bewertet.", "No manual review item is rated as not met or partly met yet."),
            "manualEntries": l("Von Hand zu prüfende Einträge", "Entries to check by hand"),
            "reviewsBackup": l("Bewertungen", "Ratings"),
            "saveReviews": l("Bewertungen sichern (JSON)", "Save ratings (JSON)"),
            "importReviews": l("Importieren …", "Import …"),
            "importDone": l("{0} Bewertungen übernommen.", "{0} ratings imported."),
            "importDoneOne": l("1 Bewertung übernommen.", "1 rating imported."),
            "importFailed": l("Die Datei enthält keine Bewertungen.", "The file contains no ratings."),
            "storageWarning": l("Dieser Browser speichert keine Daten (z. B. privates Fenster). Bewertungen gehen beim Schließen verloren – vorher sichern oder exportieren.",
                                "This browser does not store data (for example a private window). Ratings are lost when the page is closed – save or export them first."),
            "reviewsFile": l("Bewertungen", "Ratings"),
            # method and run
            "methodSteps": l("Durchführung", "Procedure"),
            "ratingScale": l("Bewertungsskala", "Rating scale"),
            "interpretation": l("Hinweise zur Interpretation", "Notes on interpretation"),
            "idColumn": l("Kennung", "Identifier"),
            "idMeaning": l("Bedeutung", "Meaning"),
            "runInfo": l("Angaben zum Lauf", "About this run"),
            "contact": l("Kontakt", "Contact"),
            "notes": l("Hinweise der Datenerhebung", "Collection notes"),
            "customer": l("Kunde", "Customer"),
            "domain": l("Domäne", "Domain"),
            "date": l("Datum", "Date"),
            "author": l("Autor", "Author"),
            "mode": l("Modus", "Mode"),
            "product": l("Produkt", "Product"),
            "version": "Version",
            "description": l("Befund", "Finding"),
            "details": l("Details", "Details"),
            "overview": l("Übersicht", "Overview"),
            "exportedAt": l("Exportiert am", "Exported on"),
            "exportScope": l("Nur aktuelle Auswahl", "Current selection only"),
        }


# ====================================================================== AD-Security Scanner

class _AdBuilder(_Builder):
    MODULE = "ad"
    ITEMS_ROUTE = "findings"
    AREA_CHART = "radar"
    ALWAYS_SHOWN = (DisplayStatus.FAIL, DisplayStatus.PASS, DisplayStatus.ACCEPTED, DisplayStatus.NOT_ASSESSABLE)
    LIST_AREA_CODES = True

    def __init__(self, document: Document, assets: _assets.Assets, options: ReportOptions) -> None:
        super().__init__(document, assets, options)
        # from layout 3.1 on, the scanner writes the steps for the outcome (for a passed check "keep the state ..."); before, they were the
        # remediation of the failure whatever the outcome
        layout = document.source_layout
        self.outcome_specific_steps = layout_at_least(layout, 3, 1) or not layout.startswith("3")
        self.advanced = document.profile.lower() == "advanced"

    def objects(self) -> int:
        total = 0
        for i in self.doc.items:
            value = i.data.get("affectedCount")
            if isinstance(value, int) and not isinstance(value, bool):
                total += value
        return total

    def posture_extra(self) -> dict[str, Any]:
        return {"objects": self.objects()}

    def area_extra(self, a: Area) -> dict[str, Any]:
        profiles = a.extra.get("profiles")
        return {"basic": self.advanced and isinstance(profiles, list) and "basic" in profiles}

    def kpis(self) -> list[dict[str, Any]]:
        l = self._l
        p = self.posture()
        critical = p["failBySeverity"].get("critical", 0)
        return [
            self.kpi(l("Prüfgebiete", "Audit areas"), len(self.doc.areas), "#/areas"),
            self.kpi("Checks", p["total"], self.items_href()),
            self.kpi(l("Bewertet", "Assessed"), p["assessed"], self.items_href(status="fail,accepted,pass")),
            self.kpi(l("Befunde", "Findings"), p["fail"], self.items_href(status="fail")),
            self.kpi(l("Kritische Befunde", "Critical findings"), critical, self.items_href(status="fail", sev="critical"), critical > 0),
            self.kpi(l("Betroffene Objekte", "Affected objects"), p["objects"], self.items_href(status="fail")),
        ]

    def run_info(self) -> list[tuple[str, Any]]:
        l = self._l
        return [(l("Kunde", "Customer"), self.customer), (l("Domäne", "Domain"), self.domain()), (l("Datum", "Date"), date_long(self.doc.completed_at, self.de)),
                (l("Profil", "Profile"), self.doc.profile_title), ("Checks", str(self.doc.rating.counts.get("total", 0))),
                (l("Autor", "Author"), None if _blank(self.options.author) else self.options.author), (l("Modus", "Mode"), self.content.mode),
                (l("Produkt", "Product"), self.doc.tool.product), ("Version", self.doc.tool_label)]

    def item_extra(self, i: Item) -> dict[str, Any]:
        c = i.data
        is_path_check = i.id == ATTACK_PATH_CHECK_ID
        details_all = [x for x in c.get("details", []) if isinstance(x, str)] if isinstance(c.get("details"), list) else []
        details = [] if is_path_check else details_all[:MAX_DETAILS]
        references: list[str] = []
        seen: set[str] = set()
        extra_refs = c.get("additionalReferences") if isinstance(c.get("additionalReferences"), list) else []
        for r in [c.get("referenceUrl"), *extra_refs]:
            if isinstance(r, str) and not _blank(r) and r.upper() not in seen:
                seen.add(r.upper())
                references.append(r)
        risk = self._risk_text(c)
        mitigation = _text(c, "mitigationGuidance")
        status = i.display_status
        # the recommendation: for findings and accepted risks; for passed checks only when the scanner writes the steps for the outcome; never
        # for not assessable or not applicable checks
        steps_shown = not _blank(i.recommendation) and (
            status in (DisplayStatus.FAIL, DisplayStatus.ACCEPTED) or (status == DisplayStatus.PASS and self.outcome_specific_steps))
        cvss = c.get("cvssScore")
        model: dict[str, Any] = {
            "cvss": cvss if isinstance(cvss, (int, Decimal)) and not isinstance(cvss, bool) else 0,
            "affected": c.get("affectedCount") if isinstance(c.get("affectedCount"), int) else 0,
            "details": details,
            "moreDetails": 0 if is_path_check else max(0, len(details_all) - len(details)),
            "riskHtml": "" if _blank(risk) else markdown_lite.to_html(risk),
            "mitigationHtml": "" if _blank(mitigation) else markdown_lite.to_html(mitigation),
            "remediation": markdown_lite.to_plain(i.recommendation),
            "remediationHtml": markdown_lite.to_html(i.recommendation) if steps_shown else "",
            "rec": markdown_lite.to_plain(i.recommendation) if steps_shown else "",
            "collectionNoteHtml": "" if _blank(_text(c, "collectionNote")) else markdown_lite.to_html(_text(c, "collectionNote")),
            "references": references,
            "mitre": [x for x in c.get("mitreAttackTechniques", []) if isinstance(x, str)] if isinstance(c.get("mitreAttackTechniques"), list) else [],
            "category": _text(c, "category"),
        }
        # the note on a check that could be assessed only in parts: a note on the collection, not a rating
        if c.get("assessment") == "partial" and self.content.partial_note:
            model["tag"] = self.content.partial_note
        table = c.get("table")
        if isinstance(table, dict) and isinstance(table.get("columns"), list) and table["columns"] and not is_path_check:
            columns = [_cell(x) for x in table["columns"]]
            rows = []
            for row in table.get("rows") if isinstance(table.get("rows"), list) else []:
                if isinstance(row, list):
                    cells = [_cell(x) for x in row[: len(columns)]]
                    rows.append(cells + [""] * (len(columns) - len(cells)))
            # the affected objects as a table with the columns of the file; "more": rows only in the findings JSON
            model["table"] = {"columns": columns, "rows": rows[:MAX_DETAILS], "more": max(0, len(rows) - MAX_DETAILS)}
        tracking = c.get("tracking") if isinstance(c.get("tracking"), dict) else {}
        shown = {k: tracking.get(k) for k in ("owner", "due", "ticket", "note") if isinstance(tracking.get(k), str) and tracking.get(k).strip()}
        if shown or (isinstance(tracking.get("status"), str) and tracking["status"] not in ("", "open")):
            model["tracking"] = {"status": tracking.get("status") or "", **shown}
        return model

    @staticmethod
    def _risk_text(c: Mapping[str, Any]) -> str:
        """riskAndImpact; when it is blank, a check without a collection note falls back to the technical background, one with a note to the
        extended description (the technical background is methodology there and lives in the collection note)."""
        if not _blank(_text(c, "riskAndImpact")):
            return _text(c, "riskAndImpact")
        if _blank(_text(c, "collectionNote")):
            return _text(c, "technicalBackground")
        return _text(c, "extendedDescription")

    def extra(self, items: list[Item]) -> dict[str, Any]:
        paths: list[dict[str, Any]] = []
        check = next((i for i in items if i.id == ATTACK_PATH_CHECK_ID), None)
        data = check.data.get("data") if check is not None else None
        target = self.content.attack_paths.target
        if isinstance(data, dict) and isinstance(data.get("attackPaths"), list):
            for p in data["attackPaths"]:
                if not isinstance(p, dict):
                    continue
                steps = [s for s in p.get("steps", []) if isinstance(s, dict)] if isinstance(p.get("steps"), list) else []
                paths.append({
                    "entry": _text(p, "entry"),
                    "kind": _text(p, "entryKind"),
                    "exposed": p.get("exposedUsers") if isinstance(p.get("exposedUsers"), int) else 0,
                    "length": p.get("length") if isinstance(p.get("length"), int) else len(steps),
                    "steps": [{"relation": _text(s, "relation"), "to": (target or _text(s, "to")) if s.get("toKind") == "tier0" else _text(s, "to"),
                               "tier0": s.get("toKind") == "tier0"} for s in steps],
                })
        return {"ad": {"pathCheck": check is not None, "pathCheckId": ATTACK_PATH_CHECK_ID, "attackPaths": paths}}

    def labels(self) -> dict[str, str]:
        l = self._l
        n = self.content.attack_paths
        return {
            **super().labels(),
            "navAreas": l("Prüfgebiete", "Audit areas"),
            "navItems": l("Alle Befunde", "All findings"),
            "navPaths": l("Angriffspfade", "Attack paths"),
            "overallIndex": l("Gesamtindex", "Overall index"),
            "areas": l("Prüfgebiete", "Audit areas"),
            "area": l("Prüfgebiet", "Audit area"),
            "allAreas": l("Alle Prüfgebiete", "All audit areas"),
            "checks": "Checks",
            "findings": l("Befunde", "Findings"),
            "affectedObjects": l("Betroffene Objekte", "Affected objects"),
            "indexPerArea": l("Index je Prüfgebiet", "Index per audit area"),
            "indexPerAreaSub": l("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area"),
            "areasLead": l("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area"),
            "areaScore": "Index",
            "resultsPerArea": l("Ergebnisse je Prüfgebiet", "Results per audit area"),
            "resultsPerAreaSub": l("Anzahl Checks nach Status", "Number of checks by status"),
            "openBySeverity": l("Offene Befunde nach Schwere", "Open findings by severity"),
            "openBySeveritySub": l("Nicht erfüllte Checks", "Checks not met"),
            "topItems": l("Top-Befunde", "Top findings"),
            "topItemsSub": l("Nicht erfüllte Checks mit der höchsten Schwere", "Unmet checks with the highest severity"),
            "search": l("Suchen (ID, Titel, Objekt) …", "Search (ID, title, object) …"),
            "objects": l("Objekte", "Objects"),
            "noMatch": l("Keine Befunde für diese Auswahl.", "No findings for this selection."),
            "scope": l("Prüfumfang", "Scope"),
            "openItems": l("Offene Befunde", "Open findings"),
            "requirementsMet": l("Erfüllte Anforderungen", "Requirements met"),
            "secAccepted": l("Akzeptierte Risiken", "Accepted risks"),
            "secManual": l("Manuell zu prüfende Checks", "Checks to review by hand"),
            "secNotAssessable": l("Nicht bewertbare Checks", "Checks not assessable"),
            "secNotApplicable": l("Nicht zutreffende Checks", "Checks not applicable"),
            "assessedOfTotal": l("Checks bewertet", "checks assessed"),
            "assessedOfTotalOne": l("Check bewertet", "check assessed"),
            "noOpen": l("Keine offenen Befunde in diesem Prüfgebiet.", "No open findings in this audit area."),
            "risk": l("Risiko und Auswirkung", "Risk and impact"),
            "riskIfDeviates": l("Risiko bei Abweichung", "Risk if it deviates"),
            "collectionNote": l("Hinweis zur Erhebung", "Collection note"),
            "mitigation": l("Maßnahmen", "Remediation"),
            "mitigationIfDeviates": l("Maßnahmen bei Abweichung", "Measures if it deviates"),
            "references": l("Referenzen", "References"),
            "tracking": l("Nachverfolgung", "Tracking"),
            "moreInJson": l("weitere Einträge in der Befund-JSON", "more entries in the findings JSON"),
            "moreInJsonOne": l("weiterer Eintrag in der Befund-JSON", "more entry in the findings JSON"),
            "objectColumn": l("Objekt", "Object"),
            "objectsFile": l("betroffene-objekte", "affected-objects"),
            "rowsOmitted": l("Hinweis: {0} weitere Zeilen sind nicht im Dashboard enthalten; sie stehen in der Befund-JSON.",
                             "Note: {0} more rows are not included in the dashboard; they are in the findings JSON."),
            "rowsOmittedOne": l("Hinweis: 1 weitere Zeile ist nicht im Dashboard enthalten; sie steht in der Befund-JSON.",
                                "Note: 1 more row is not included in the dashboard; it is in the findings JSON."),
            "nItems": l("Checks", "checks"),
            "nItemsOne": l("Check", "check"),
            "nFindings": l("Befunde", "findings"),
            "nFindingsOne": l("Befund", "finding"),
            "nObjects": l("Objekte", "objects"),
            "nObjectsOne": l("Objekt", "object"),
            "prev": l("Vorheriger Befund", "Previous finding"),
            "next": l("Nächster Befund", "Next finding"),
            "pathsLead": n.lead,
            "paths": l("Pfade", "Paths"),
            "broadPaths": l("Für jedes Konto erreichbar", "Open to every account"),
            "shortest": l("Kürzester Pfad", "Shortest path"),
            "steps": l("Schritte", "steps"),
            "stepsOne": l("Schritt", "step"),
            "entry": l("Einstieg", "Entry"),
            "kindBroad": n.broad_entry or l("jedes Konto", "every account"),
            "kindGroup": l("Gruppe", "group"),
            "kindUser": l("Benutzer", "user"),
            "kindComputer": "Computer",
            "kindPrincipal": l("Prinzipal", "principal"),
            "allKinds": l("Alle Einstiege", "All entries"),
            "viaMembership": l("Benutzer über Mitgliedschaft", "users through membership"),
            "viaMembershipOne": l("Benutzer über Mitgliedschaft", "user through membership"),
            "noPaths": n.none,
            "pathsAdvancedOnly": n.not_run,
            "scoreToday": l("Index heute", "Index today"),
            "scoreAfterPlan": l("Index nach Umsetzung", "Index after the plan"),
            "scoreCourse": l("Entwicklung des Index", "Course of the index"),
            "scoreCourseSub": l("Index nach jedem umgesetzten Arbeitspaket", "Index after each work package"),
            "scoreAfter": l("Index danach", "Index after"),
            "noPlan": l("Keine offenen Befunde – kein Maßnahmenplan nötig.", "No open findings – no action plan needed."),
            "objectsList": l("Betroffene Objekte (Liste)", "Affected objects (list)"),
            "findingsFile": l("Befunde", "Findings"),
            "itemsFile": l("Befunde", "Findings"),
            "idTable": l("Kennungen der Prüfungen", "Check identifiers"),
            "profile": l("Profil", "Profile"),
        }


# ====================================================================== Baseline-Security Scanner

class _BaselineBuilder(_Builder):
    MODULE = "baseline"
    ITEMS_ROUTE = "settings"
    AREA_CHART = "bars"

    def __init__(self, document: Document, assets: _assets.Assets, options: ReportOptions) -> None:
        super().__init__(document, assets, options)
        s = document.scanner_data
        self.baseline = _obj(s, "baseline")
        self.host = _obj(s, "host")
        self.os = _obj(s, "os")
        self.policy = s.get("policy") if isinstance(s.get("policy"), dict) else None
        self.has_implementation = any(isinstance(i.data.get("implementation"), dict) for i in document.items)
        self.order = {a.id: n for n, a in enumerate(document.areas)}

    def impl_label(self, kind: str) -> str:
        return (self.content.implementation_kinds.get(kind) or (kind, ""))[0] or kind

    def impl_text(self, kind: str) -> str:
        return (self.content.implementation_kinds.get(kind) or ("", ""))[1]

    @staticmethod
    def impl_css(kind: str) -> str:
        return _IMPL_CSS.get(kind, "uk")

    def domain(self) -> str:
        joined = self.host.get("joined") is True or (not self.host and bool(self.doc.target.domain))
        domain = _text(self.host, "domain") or self.doc.target.domain
        return domain if joined and domain else self._l("Arbeitsgruppe", "Workgroup")

    def baseline_name(self) -> str:
        return _text(self.baseline, "name") or self.content.baseline_label

    def context(self) -> str:
        return self.baseline_name()

    def context_line(self) -> str:
        return self.baseline_name()

    def os_text(self) -> str:
        caption = _text(self.os, "caption")
        return f"{caption} ({_text(self.os, 'build')})".strip() if caption else _text(self.os, "family")

    def system_name(self) -> str:
        """The system that was checked without its edition, for example Windows 10 1809 (the side bar). Older files name the version of Windows 11 only."""
        return f"{_text(self.os, 'family')} {_text(self.os, 'featureRelease') or _text(self.os, 'windows11Release')}".strip()

    def role(self) -> str:
        role = _text(self.host, "role")
        return self.content.roles.get(role) or role

    def meta_extra(self) -> dict[str, Any]:
        return {
            "host": _text(self.host, "name") or self.doc.target.name,
            "os": self.os_text(),
            "role": self.role(),
            "baseline": self.baseline_name(),
            "baselineLabel": self.content.baseline_label or self.baseline_name(),
            "baselineId": _text(self.baseline, "id"),
            "level": self.baseline.get("level") if isinstance(self.baseline.get("level"), int) else 1,
        }

    def posture_extra(self) -> dict[str, Any]:
        percent = next((s.value for s in self.doc.rating.secondary if s.key == "compliancePercent"), None)
        return {"percent": percent}

    def area_code(self, a: Area) -> str:
        return f"A{self.order.get(a.id, 0) + 1:02d}"

    def area_extra(self, a: Area) -> dict[str, Any]:
        by = a.extra.get("byImplementation")
        return {"impl": {kind: by.get(key) for kind, key, _ in _IMPLEMENTATION} if isinstance(by, dict) else None}

    def severities(self) -> list[str]:
        return [Severity.HIGH, Severity.MEDIUM, Severity.LOW]

    def kpis(self) -> list[dict[str, Any]]:
        l = self._l
        p = self.posture()
        deviates = [i for i in self.doc.items if i.status == "Deviates"]
        high = sum(1 for i in deviates if i.severity == Severity.HIGH)
        not_configured = sum(1 for i in self.doc.items if i.status == "NotConfigured")
        return [
            self.kpi(l("Einstellungen", "Settings"), p["total"], self.items_href()),
            self.kpi(l("Bewertet", "Assessed"), p["assessed"], self.items_href(status="fail,accepted,pass")),
            self.kpi(l("Erfüllt", "Met"), p["pass"], self.items_href(status="pass")),
            self.kpi(l("Abweichungen", "Deviations"), len(deviates), self.items_href(st="Deviates"), high > 0),
            self.kpi(l("Davon hoch", "of them high"), high, self.items_href(st="Deviates", sev="high"), high > 0),
            self.kpi(l("Nicht konfiguriert", "Not configured"), not_configured, self.items_href(st="NotConfigured")),
        ]

    def run_info(self) -> list[tuple[str, Any]]:
        l = self._l
        excluded = _obj(self.baseline, "excluded")
        counts = [excluded.get(k) if isinstance(excluded.get(k), int) else 0 for k in ("byLevel", "byRole", "byVersion")]
        reasons = self.content.excluded_reasons
        listed = (f"{counts[0]} {reasons.get('byLevel', '')}, {counts[1]} {reasons.get('byRole', '')}, {counts[2]} {reasons.get('byVersion', '')}"
                  if sum(counts) > 0 else "")
        return [(l("Kunde", "Customer"), self.customer), (l("Rechner", "Computer"), _text(self.host, "name") or self.doc.target.name),
                (l("Domäne", "Domain"), self.domain()), (l("System", "System"), self.os_text()), (l("Rolle", "Role"), self.role()),
                ("Baseline", self.content.baseline_label or self.baseline_name()), (l("Datum", "Date"), date_long(self.doc.completed_at, self.de)),
                (l("Autor", "Author"), None if _blank(self.options.author) else self.options.author), (l("Modus", "Mode"), self.content.mode),
                (l("Produkt", "Product"), self.doc.tool.product), ("Version", self.doc.tool_label), (l("Nicht aufgeführt", "Not listed"), listed)]

    def item_title(self, i: Item) -> str:
        """The title in the language of the file when the scanner translated it (explanation.title), else the title of the catalog."""
        explanation = i.data.get("explanation") if isinstance(i.data.get("explanation"), dict) else {}
        return _text(explanation, "title") or i.title

    def _layer(self, layer: Any) -> Optional[dict[str, Any]]:
        if not isinstance(layer, dict):
            return None
        return {"kind": _text(layer, "kind"), "name": _text(layer, "name"), "id": _text(layer, "id"), "link": _text(layer, "link"),
                "precedence": layer.get("precedence") if isinstance(layer.get("precedence"), int) else None}

    def _impl(self, impl: Any) -> Optional[dict[str, Any]]:
        if not isinstance(impl, dict):
            return None
        kind = _text(impl, "kind") or "Unknown"
        confidence = _text(impl, "confidence")
        basis = _text(impl, "basis")
        overridden = [o for o in impl.get("overridden", []) if isinstance(o, dict)] if isinstance(impl.get("overridden"), list) else []
        return {
            "kind": kind, "label": self.impl_label(kind), "css": self.impl_css(kind), "confidence": confidence,
            "confLabel": self._l("bestätigt", "confirmed") if confidence == "confirmed" else self._l("abgeleitet", "inferred"),
            "basis": basis, "basisText": self.content.basis.get(basis) or basis, "layer": self._layer(impl.get("layer")),
            "overridden": [{"layer": self._layer(o.get("layer")), "value": _text(o, "value")} for o in overridden if isinstance(o.get("layer"), dict)],
            "note": _text(impl, "note"),
        }

    def item_extra(self, i: Item) -> dict[str, Any]:
        s = i.data
        source = s.get("source") if isinstance(s.get("source"), dict) else None
        explanation = s.get("explanation") if isinstance(s.get("explanation"), dict) else None
        return {
            "cisId": _text(s, "cisId"),
            "profile": _text(s, "profile"),
            "expected": _raw(s, "expected"),
            "actual": _raw(s, "actual"),
            "recommendation": i.recommendation,
            "rec": i.recommendation,
            "source": None if source is None else {k: _raw(source, k) for k in ("collector", "path", "name", "type", "note")},
            "controls": list(i.controls),
            "explanation": None if explanation is None else {k: _text(explanation, k) for k in ("description", "why", "impact")},
            "impl": self._impl(s.get("implementation")),
            "settingNote": _text(s, "note"),
            "section": _text(s, "section"),
        }

    def application(self, app: Application) -> dict[str, Any]:
        """An application checked next to the baseline of the system (Microsoft Office, Google Chrome ...): the installation, the rating, the areas
        of its benchmark (for Office the products) with their results and the entries. The entries keep their own areas; they are not part of the
        list of all settings. Each application has its own page: Microsoft Office at #/office, the others at #/app-<id>."""
        l = self._l
        inst = app.installation
        install_type = _text(inst, "installType")
        facts = [(l("Produkt", "Product"), _text(inst, "product")), ("Version", _text(inst, "version")),
                 (l("Installation", "Installation"), "Click-to-Run" if install_type == "ClickToRun" else install_type),
                 (l("Plattform", "Platform"), _text(inst, "platform")), (l("Updatekanal", "Update channel"), _text(inst, "channel")),
                 ("Baseline", _text(app.baseline, "name"))]
        r = app.rating
        c = r.counts if r is not None else {}
        percent = next((x.value for x in r.secondary if x.key == "compliancePercent"), None) if r is not None else None
        items = sorted(app.items, key=lambda i: (DisplayStatus.rank(i.display_status), -i.severity_rank, _natural(i.id)))
        models = []
        for i in items:
            m = self.item(i)
            m["area"] = i.area
            m["areas"] = [i.area]
            models.append(m)
        office = app.id == "microsoft-office"
        return {
            "id": app.id,
            "route": "office" if office else f"app-{app.id}",
            "icon": "office" if office else "app",
            "title": app.title,
            # the areas of the Office benchmark are its products (Microsoft Excel, ...), those of the other benchmarks their sections
            "areaLabel": l("Anwendung", "Application") if office else l("Bereich", "Area"),
            "areasTitle": l("Ergebnis je Anwendung", "Result per application") if office else l("Ergebnis je Bereich", "Result per area"),
            "allAreas": l("Alle Anwendungen", "All applications") if office else l("Alle Bereiche", "All areas"),
            "text": app.text,
            "assessed": app.assessed,
            "facts": [[k, v] for k, v in facts if v],
            "posture": None if r is None else {
                "index": r.shown_score, "grade": "–" if r.grade == "N/A" else r.grade, "percent": percent, "total": c.get("total", 0),
                **{st: c.get(st, 0) for st in DisplayStatus.SCALE},
                "failBySeverity": dict(r.fail_by_severity),
            },
            "areas": [{"id": a.id, "title": a.title, "index": a.score, "status": a.status_css, "total": a.counts.get("total", 0),
                       **{st: a.counts.get(st, 0) for st in DisplayStatus.SCALE}} for a in app.areas],
            "items": models,
        }

    def package_extra(self, k: Package) -> dict[str, Any]:
        # the group of a package: a wrong value of a GPO, a GPO overridden by a local value, or a kind of implementation (the id of the package)
        group = "gpo" if k.id.startswith("gpo:") else "override" if k.id.startswith("override:") else k.id if k.id in _IMPL_CSS else ""
        kind = {"gpo": "GroupPolicy", "override": "LocalSetting"}.get(group, group)
        items = [i for i in (self.doc.item(x) for x in k.item_ids) if i is not None]
        return {
            "group": group,
            "css": self.impl_css(kind) if self.has_implementation and kind else "",
            "kindLabel": self._l("Gruppenrichtlinie", "Group Policy") if group == "gpo" else self.impl_label(kind) if kind else "",
            **{sev: sum(1 for i in items if i.severity == sev) for sev in ("high", "medium", "low")},
        }

    def extra(self, items: list[Item]) -> dict[str, Any]:
        by = _obj(_obj(self.doc.scanner_data, "summary"), "byImplementation")
        impl_items = [{"kind": kind, "label": self.impl_label(kind), "css": css, "text": self.impl_text(kind),
                       "n": by.get(key) if isinstance(by.get(key), int) else 0} for kind, key, css in _IMPLEMENTATION]
        pol = self.policy
        policy = None
        if pol is not None:
            mdm = _obj(pol, "mdm")
            local_gpo = _obj(pol, "localGpo")
            gpos = [g for g in pol.get("appliedGpos", []) if isinstance(g, dict) and isinstance(g.get("layer"), dict)] if isinstance(pol.get("appliedGpos"), list) else []
            incomplete = self.doc.limitation("policySourcesIncomplete")
            mode = _text(pol, "securityPolicy")
            policy = {
                "readable": pol.get("readable") is not False, "problem": _text(pol, "problem"), "domainJoined": pol.get("domainJoined") is True,
                "securityPolicy": self.content.security_policy.get(mode) or self.content.security_policy.get("unavailable") or mode,
                "complete": pol.get("complete") is not False, "mdm": mdm.get("enrolled") is True, "mdmProvider": _text(mdm, "provider"),
                "localGpo": local_gpo.get("present") is True, "localGpoSettings": local_gpo.get("settings") if isinstance(local_gpo.get("settings"), int) else 0,
                "gpos": [{"name": _text(g["layer"], "name"), "id": _text(g["layer"], "id"), "link": _text(g["layer"], "link"),
                          "precedence": g["layer"].get("precedence") if isinstance(g["layer"].get("precedence"), int) else 0,
                          "settings": g.get("settings") if isinstance(g.get("settings"), int) else 0} for g in gpos],
                "incompleteNote": incomplete.text if incomplete is not None else "",
            }
        names: set[str] = set()
        for i in [*self.doc.items, *(x for a in self.doc.applications for x in a.items)]:
            impl = i.data.get("implementation") if isinstance(i.data.get("implementation"), dict) else None
            if impl is None:
                continue
            for layer in [impl.get("layer"), *(o.get("layer") for o in _dicts(impl.get("overridden")))]:
                if isinstance(layer, dict) and layer.get("kind") == "domain-gpo" and _text(layer, "name"):
                    names.add(_text(layer, "name"))
        collectors = [c for c in self.doc.scanner_data.get("collectors", []) if isinstance(c, dict)] if isinstance(self.doc.scanner_data.get("collectors"), list) else []
        return {"baseline": {
            "applications": [self.application(a) for a in self.doc.applications],
            "impl": {"enabled": self.has_implementation, "items": impl_items, "policy": policy, "gpos": sorted(names),
                     "hints": [{"key": n.key, "count": n.count, "text": n.text} for n in self.doc.notes if not n.ids]},
            "collectors": [{"collector": _text(c, "collector"), **{k: c.get(k) if isinstance(c.get(k), int) else 0 for k in ("read", "notFound", "failed")}}
                           for c in collectors],
        }}

    def labels(self) -> dict[str, str]:
        l = self._l
        return {
            **super().labels(),
            "navAreas": l("Bereiche", "Areas"),
            "allBaselines": l("Alle Baselines", "All baselines"),
            "navSystem": self.system_name() or l("Bereiche", "Areas"),
            "navItems": l("Alle Einstellungen", "All settings"),
            "navImpl": l("Umsetzung", "Implementation"),
            "overallIndex": l("Konformität (gewichtet)", "Conformity (weighted)"),
            "areas": l("Bereiche", "Areas"),
            "area": l("Bereich", "Area"),
            "allAreas": l("Alle Bereiche", "All areas"),
            "checks": l("Einstellungen", "Settings"),
            "findings": l("Einstellungen", "Settings"),
            "indexPerArea": l("Erfüllungsgrad je Bereich", "Conformity per area"),
            "indexPerAreaSub": l("Anteil erfüllter, bewertbarer Einstellungen · Klick öffnet den Bereich", "Share of met, assessable settings · click opens the area"),
            "areasLead": l("Anteil erfüllter, bewertbarer Einstellungen · Klick öffnet den Bereich", "Share of met, assessable settings · click opens the area"),
            "areaScore": l("Erfüllt", "Met"),
            "met": l("Erfüllt", "Met"),
            "resultsPerArea": l("Ergebnisse je Bereich", "Results per area"),
            "resultsPerAreaSub": l("Anzahl Einstellungen nach Status", "Number of settings by status"),
            "statusSplit": l("Verteilung nach Status", "Split by status"),
            "openBySeverity": l("Offene Einstellungen nach Schwere", "Open settings by severity"),
            "openBySeveritySub": l("Abweichung oder nicht konfiguriert", "Deviation or not configured"),
            "topItems": l("Wichtigste Abweichungen", "Main deviations"),
            "topItemsSub": l("Nach Schwere", "By severity"),
            "search": l("Suchen (ID, Titel, Wert, Gruppenrichtlinie)", "Search (ID, title, value, Group Policy)"),
            "noMatch": l("Keine Einstellung passt zu den Filtern.", "No setting matches the filters."),
            "exportScope": l("Nur die gefilterten Einstellungen", "Only the filtered settings"),
            "scope": l("Bereich", "Area"),
            "openItems": l("Offene Einstellungen", "Open settings"),
            "requirementsMet": l("Erfüllte Anforderungen", "Requirements met"),
            "secAccepted": self.status_label(DisplayStatus.ACCEPTED),
            "secManual": self.status_label(DisplayStatus.MANUAL),
            "secNotAssessable": self.status_label(DisplayStatus.NOT_ASSESSABLE),
            "secNotApplicable": self.status_label(DisplayStatus.NOT_APPLICABLE),
            "assessedOfTotal": l("Einstellungen", "settings"),
            "assessedOfTotalOne": l("Einstellung", "setting"),
            "noOpen": l("Keine offene Einstellung.", "No open setting."),
            "nItems": l("Einstellungen", "settings"),
            "nItemsOne": l("Einstellung", "setting"),
            "nFindings": l("Einstellungen", "settings"),
            "nFindingsOne": l("Einstellung", "setting"),
            "prev": l("Vorherige Einstellung", "Previous setting"),
            "next": l("Nächste Einstellung", "Next setting"),
            "scoreToday": l("Konformität heute", "Conformity today"),
            "scoreAfterPlan": l("Konformität nach Umsetzung", "Conformity after the plan"),
            "scoreCourse": l("Entwicklung der Konformität", "Course of the conformity"),
            "scoreCourseSub": l("Gewichtete Konformität nach jedem umgesetzten Arbeitspaket", "Weighted conformity after each work package"),
            "scoreAfter": l("Konformität danach", "Conformity after"),
            "noPlan": self.content.no_open_items or l("Es gibt keine offenen Einstellungen.", "There are no open settings."),
            "openInList": l("In der Liste öffnen", "Open in the list"),
            "affectedObjects": l("Einstellungen", "Settings"),
            "rowsOmitted": l("{0} Zeilen stehen nur in der Befund-JSON.", "{0} rows are in the findings JSON only."),
            "rowsOmittedOne": l("1 Zeile steht nur in der Befund-JSON.", "1 row is in the findings JSON only."),
            "itemsFile": l("Einstellungen", "settings"),
            "idCol": "ID", "cisCol": "CIS", "gpoCol": l("Gruppenrichtlinie", "Group Policy"), "recCol": l("Empfehlung", "Recommendation"),
            "expected": l("Soll", "Expected"), "actual": l("Ist", "Actual"), "implementation": l("Umsetzung", "Implementation"),
            "gpo": l("Gruppenrichtlinie", "Group Policy"), "allGpos": l("Alle Gruppenrichtlinien", "All Group Policy objects"),
            "valueSource": l("Quelle des Werts", "Source of the value"), "note": l("Hinweis", "Note"), "confidence": l("Zuordnung", "Attribution"),
            "description": l("Beschreibung", "Description"), "why": l("Warum", "Why"), "impact": l("Auswirkung", "Impact"),
            "controls": self.content.controls_label or l("Kontrollen", "Controls"),
            "implDetails": l("Wie der Wert gesetzt ist", "How the value is set"), "precedence": l("Rang", "Precedence"), "linkedTo": l("Verknüpft mit", "Linked to"),
            "overridden": l("Weitere Quelle mit anderem Wert", "Another source with a different value"),
            "implTitle": l("Umsetzung der Einstellungen", "Implementation of the settings"),
            "implLead": self.content.implementation_lead,
            "implSplit": l("Wie die Einstellungen umgesetzt sind", "How the settings are implemented"),
            "implSplitSub": l("Klick zeigt die Einstellungen · unabhängig von der Bewertung", "Click shows the settings · independent of the rating"),
            "kind": l("Umsetzung", "Implementation"), "count": l("Einstellungen", "Settings"), "share": l("Anteil", "Share"), "meaning": l("Bedeutung", "Meaning"),
            "sources": l("Quellen auf dem Rechner", "Sources on the computer"), "appliedGpos": l("Angewendete Gruppenrichtlinien (stärkste zuerst)", "Applied Group Policy objects (strongest first)"),
            "appliedGposShort": l("Angewendete Gruppenrichtlinien", "Applied Group Policy objects"),
            "noGpos": l("Keine Gruppenrichtlinie der Domäne angewendet.", "No Group Policy object of the domain is applied."),
            "domainMember": l("Domänenmitglied", "Domain member"), "localGpo": l("Lokale Gruppenrichtlinie", "Local Group Policy"), "securityPolicy": l("Sicherheitsrichtlinie", "Security policy"),
            "mdm": "MDM", "complete": l("Quellen vollständig gelesen", "Sources read completely"), "yes": l("ja", "yes"), "no": l("nein", "no"), "none": l("keine", "none"),
            "present": l("vorhanden", "present"), "enrolled": l("eingeschrieben", "enrolled"), "notEnrolled": l("nicht eingeschrieben", "not enrolled"),
            "hints": l("Hinweise (nicht gewertet)", "Hints (not rated)"), "matrix": l("Umsetzung je Bereich", "Implementation per area"), "name": l("Name", "Name"),
            "idTable": l("Kennungen der Einstellungen", "Setting identifiers"),
            "notes": l("Hinweise der Datenerhebung", "Collection warnings"),
            "collectors": l("Gelesene Werte je Datensammler", "Values read per collector"), "collector": l("Datensammler", "Collector"), "read": l("gelesen", "read"),
            "notFound": l("nicht gefunden", "not found"), "failed": l("fehlgeschlagen", "failed"),
            "officeInstallation": l("Gefundene Installation", "Installation found"),
            "officeRating": l("Ergebnis der Baseline der Anwendung", "Result of the baseline of the application"),
            "officeRatingSub": l("Gewertet getrennt von der Baseline des Betriebssystems", "Rated apart from the baseline of the operating system"),
            "officeProductsSub": l("Anteil erfüllter, bewertbarer Einstellungen · Klick filtert die Liste", "Share of met, assessable settings · click filters the list"),
            "officeSettings": l("Einstellungen der Baseline der Anwendung", "Settings of the baseline of the application"),
            "officeAllStatus": l("Jeder Status", "Every status"),
            "officeOpenOnly": l("Nur offene", "Open only"),
            "officeSection": l("Abschnitt", "Section"),
        }


# ====================================================================== helpers

def _obj(e: Any, name: str) -> dict:
    v = e.get(name) if isinstance(e, Mapping) else None
    return v if isinstance(v, dict) else {}


def _dicts(value: Any) -> list[dict]:
    """The objects of a list; a missing or null list has none."""
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _raw(e: Any, name: str) -> str:
    v = e.get(name) if isinstance(e, Mapping) else None
    return v if isinstance(v, str) else ""


def _text(e: Any, name: str) -> str:
    v = e.get(name) if isinstance(e, Mapping) else None
    return v.strip() if isinstance(v, str) else ""


def _cell(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)
