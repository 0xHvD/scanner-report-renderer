"""Turns a findings file of an older layout into a document of format 4.0: the AD-Security Scanner up to layout 3.x and the Baseline-Security Scanner
up to layout 1.x. The renderer has one render path: it reads only format 4.0 (reader.py), and this module brings the older files there.

The rules are those of the scanners for format 4.0, so that an older file and a file of format 4.0 of the same run give the same documents:

* every entry gets a display status (pass, fail, accepted, manual, notAssessable, notApplicable). An AD warning is not met (fail); a check that could be
  assessed only partly is met or not met by its outcome. A baseline setting that is not configured is not met.
* the counters, the areas and their open entries follow the display status;
* the action plan of a baseline file is built as the Baseline-Security Scanner builds it for format 4.0 (one phase per kind of package, the weighted
  conformity before and after each package, the Group Policy object of a package);
* the texts of the scanner come from reportContent of the file (layout 3.4 and 1.4). A file of an older layout has none: it gets the texts the
  renderer showed for it before. The texts that format 4.0 added (the line of an empty list, the text of an entry that is not rated, the notes on the
  run as a whole) are those of the scanners for format 4.0.

The result is a dictionary like a parsed file of format 4.0. For a file of layout 3.4 or 1.4 it follows resources/findings.schema.json; for an older
layout it may miss what the file does not have (a management summary, a collection note ...), and the reader takes defaults for it."""

from __future__ import annotations

import re
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Callable, Iterable, Optional, Sequence

#: The major version of the layouts of the AD-Security Scanner before format 4.0.
AD_MAJOR_VERSION = 3
#: The major version of the layouts of the Baseline-Security Scanner before format 4.0.
BASELINE_MAJOR_VERSION = 1


class LegacyFileError(Exception):
    """The file of an older layout cannot be turned into format 4.0 (for example a baseline file with more than one baseline)."""


def to_format_4(root: dict) -> dict:
    """The document of format 4.0 of a parsed findings file of layout 3.x (AD) or 1.x (baseline)."""
    if "baselines" in root and "findings" not in root:
        return _Baseline(root).document()
    return _Ad(root).document()


# ------------------------------------------------------------------ shared

#: The labels of the display statuses as the scanners write them in the scale (German, English).
LABELS = {
    "pass": ("Erfüllt", "Met"),
    "fail": ("Nicht erfüllt", "Not met"),
    "accepted": ("Risiko akzeptiert", "Risk accepted"),
    "manual": ("Manuell zu prüfen", "Review by hand"),
    "notAssessable": ("Nicht bewertbar", "Not assessable"),
    "notApplicable": ("Nicht zutreffend", "Not applicable"),
}
SCALE_ORDER = ("pass", "fail", "accepted", "manual", "notAssessable", "notApplicable")
_COUNT_KEYS = ("total", "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable")


def _plural(n: int, one: str, many: str) -> str:
    return (one if n == 1 else many).replace("{n}", str(n))


def counts_of(statuses: Iterable[str], manual_review: int = 0) -> dict:
    statuses = list(statuses)
    out = {"total": len(statuses)}
    for key in _COUNT_KEYS[1:]:
        out[key] = sum(1 for s in statuses if s == key)
    out["manualReview"] = manual_review
    return out


def fail_by_severity(entries: Iterable[tuple[str, str]]) -> dict:
    failed = [sev.lower() for status, sev in entries if status == "fail"]
    return {k: sum(1 for s in failed if s == k) for k in ("critical", "high", "medium", "low", "info")}


def _scale(texts: dict, german: bool) -> list[dict]:
    return [{"status": s, "label": LABELS[s][0 if german else 1], "text": texts[s]} for s in SCALE_ORDER if texts.get(s)]


def _obj(e: Any, name: str) -> dict:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, dict) else {}


def _objs(e: Any, name: str) -> list[dict]:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _str(e: Any, name: str) -> str:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, str) else ""


def _strings(e: Any, name: str) -> list[str]:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _int(e: Any, name: str) -> Optional[int]:
    v = e.get(name) if isinstance(e, dict) else None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, (Decimal, float)) and v == int(v):
        return int(v)
    return None


def _layout_at_least(schema: str, major: int, minor: int) -> bool:
    parts = (schema or "").split(".")
    try:
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0) >= (major, minor)
    except ValueError:
        return False


def _ad_natural(text: str) -> tuple:
    return tuple(int(p) if p.isdecimal() else p.upper() for p in re.split(r"(\d+)", text))


def _baseline_natural(text: str) -> tuple:
    return tuple((0, int(p)) if p.isdecimal() else (1, p.lower()) for p in re.split(r"(\d+)", text) if p)


def id_range(ids: Sequence[str], german: bool) -> str:
    """"PC-GPB-301 bis PC-GPB-308" for three or more consecutive numbers of one prefix, else "A, B und C"."""
    split = [re.match(r"^(.*?)(\d+)$", i) for i in ids]
    if len(ids) >= 3 and all(split) and len({m.group(1) for m in split}) == 1:
        numbers = [int(m.group(2)) for m in split]
        if numbers == list(range(numbers[0], numbers[0] + len(numbers))):
            return f"{ids[0]} {'bis' if german else 'to'} {ids[-1]}"
    return ", ".join(ids[:-1]) + (" und " if german else " and ") + ids[-1]


# ------------------------------------------------------------------ AD-Security Scanner 3.x

#: The texts of the AD-Security Scanner that format 4.0 added: (German, English).
AD_TEXTS = {
    "planTitle": ("Maßnahmenplan", "Action plan"),
    "planTeaser": ("Arbeitspakete", "Work packages"),
    "noOpenItems": ("Kein Check ist fehlgeschlagen.", "No check failed."),
    "unratedLabel": ("nicht gewertet", "not rated"),
    "unratedTip": ("Schwere und CVSS gelten nur für einen bewerteten Check und werden hier nicht gewertet.",
                   "Severity and CVSS apply only to a rated check and are not rated here."),
    "partial": ("nur teilweise bewertbar", "partially assessable"),
    "manualReviewLead": ("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar.",
                         "Concepts, processes and the installed patch level are not visible in the directory."),
    "scoreLabel": ("Sicherheitsindex", "Security index"),
    "criticalFailures": ("Fehlgeschlagene Checks mit CVSS ab 9,0 (Deckelung)", "Failed checks with CVSS 9.0 or more (cap)"),
    "simulation": ("Die Ergebnisse stammen aus der Simulation (Demodaten).", "The results come from the simulation (demo data)."),
    "simulationBanner": ("Simulation – Demodaten", "Simulation – demo data"),
    "passive": ("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.",
                "Passive mode: checks that need a connection to individual servers were skipped."),
    "passiveBanner": ("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)"),
}

#: The rating scale of the AD-Security Scanner: the texts of format 4.0 (German, English). A file keeps its own texts where it has them; the text of
#: "not met" is that of format 4.0 when the file still explained warnings ("partly met") apart, because a warning is now not met.
AD_SCALE = {
    "pass": ("Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
    "fail": ("Anforderung nicht oder nur mit Einschränkungen umgesetzt; Handlungsbedarf.",
             "Requirement not implemented or only with limitations; action required."),
    "accepted": ("Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
    "manual": ("Im Verzeichnis nicht sichtbar; der Prüfer bewertet den Prüfpunkt im Gespräch oder anhand von Unterlagen.",
               "Not visible in the directory; the auditor rates the review item in interviews or from documents."),
    "notAssessable": ("Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.", "Data not readable or not collected in this run."),
    "notApplicable": ("Die geprüfte Komponente ist in der Umgebung nicht vorhanden.", "The checked component is not present in the environment."),
}

#: The note of the method page on the checks whose severity is not rated: as the files up to 3.4 wrote it and as format 4.0 writes it.
AD_UNRATED_NOTE_OLD = ("Bei teilweise bewerteten, nicht bewertbaren und nicht zutreffenden Checks werden Schwere und CVSS nicht gewertet; sie "
                       "zählen nicht zu den offenen Befunden nach Schwere.",
                       "For partly assessed, not assessable and not applicable checks, severity and CVSS are not rated; they do not count as "
                       "open findings by severity.")
AD_UNRATED_NOTE = ("Bei nicht bewertbaren und nicht zutreffenden Checks werden Schwere und CVSS nicht gewertet; sie zählen nicht zu den "
                   "offenen Befunden nach Schwere.",
                   "For checks that are not assessable or not applicable, severity and CVSS are not rated; they do not count as open findings "
                   "by severity.")

AD_CONCEPTS_NOTE = ("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
                    "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter.")

AD_INDEX_NOTE = ("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein offener kritischer Befund begrenzt den "
                 "Gesamtindex (Deckelung). Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
                 "The index (0–100) is computed from the assessed checks weighted by CVSS; an open critical finding caps the overall index. "
                 "Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F.")


def ad_cap_note(capping: int, critical: int, german: bool) -> str:
    """The note of the method page when the cap of the index counts other checks than the critical findings (format 4.0)."""
    if german:
        return (f"Die Deckelung des Gesamtindex zählt nur fehlgeschlagene Checks (keine Warnungen) mit einem Gewicht ab 9,0 (CVSS), in diesem "
                f"Lauf {capping}. Die Zahl der kritischen Befunde ({critical}) folgt dagegen der Schwere und "
                "schließt Warnungen ein; beide Zahlen können daher voneinander abweichen.")
    return (f"The cap of the overall index counts only failed checks (no warnings) with a weight of 9.0 or more (CVSS), {capping} "
            f"in this run. The number of critical findings ({critical}) follows the severity instead and includes warnings; "
            "the two numbers can therefore differ.")


def ad_plan_note(packages: Sequence[tuple[Optional[int], Optional[int]]], german: bool) -> str:
    """The note under the action plan why a package can show no change of the index; "" without packages."""
    if not packages:
        return ""
    same = next((after for before, after in packages if before == after), None)
    if german:
        example = "" if same is None else f" (z. B. „{same} → {same}“)"
        return ("Solange kritische Befunde offen sind, begrenzen sie den Gesamtindex (Deckelung). Der Gesamtindex steigt daher erst, "
                f"wenn alle kritischen Befunde behoben sind; bis dahin können Arbeitspakete keine Veränderung des Index zeigen{example}, "
                "obwohl sie Risiken beseitigen.")
    example = "" if same is None else f" (for example \"{same} → {same}\")"
    return ("As long as critical findings are open, they cap the overall index. The overall index therefore rises only when all critical "
            f"findings are fixed; until then work packages can show no change of the index{example} although they remove risks.")


#: The identifier families of the checks (layout before 3.4): ((identifier German, English), (meaning German, English)).
AD_ID_FAMILIES = (
    (("AEnnn", "AEnnn"), ("Prüfungen aus den Risk Packs 1–10 und 91–99", "Checks from the Risk Packs 1–10 and 91–99")),
    (("PC-xxx-nnn (z. B. PC-ACC, PC-PA, PC-KRB, PC-ADCS, PC-GPO, PC-TRUST, PC-OPS …)",
      "PC-xxx-nnn (for example PC-ACC, PC-PA, PC-KRB, PC-ADCS, PC-GPO, PC-TRUST, PC-OPS …)"),
     ("Prüfungen aus den Risk Packs 11–30 und eigene Prüfungen des Scanners, nach Thema benannt",
      "Checks from the Risk Packs 11–30 and the scanner's own checks, named by topic")),
    (("PC-GPB-1xx / 2xx / 3xx", "PC-GPB-1xx / 2xx / 3xx"),
     ("Abgleich der Gruppenrichtlinien mit der Microsoft Security Baseline Windows Server 2022 (DC), dem CIS Microsoft Windows "
      "Server 2022 Benchmark v3.0.0 (DC) und dem CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0",
      "Comparison of the Group Policies with the Microsoft Security Baseline Windows Server 2022 (DC), the CIS Microsoft Windows "
      "Server 2022 Benchmark v3.0.0 (DC) and the CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0")),
    (("CP-AD-nnn", "CP-AD-nnn"), ("Prüfungen aus den Risk Packs 51–90", "Checks from the Risk Packs 51–90")),
    (("ACCnnn, PAnnn, VAnnn, DCnnn, INFnnn", "ACCnnn, PAnnn, VAnnn, DCnnn, INFnnn"),
     ("Ältere Kennungen aus der Zeit vor der Risk-Pack-Nummerierung (bleiben zur Vergleichbarkeit mit früheren Berichten erhalten)",
      "Older identifiers from before the Risk Pack numbering (kept for comparability with earlier reports)")),
    (("PKI-ESCnn", "PKI-ESCnn"), ("Missbrauchsklassen der AD-Zertifikatdienste (ESC10–ESC16)", "Abuse classes of AD Certificate Services (ESC10–ESC16)")),
)

AD_BASELINE_CONFLICT_NOTE = (
    "PC-GPB-1xx und PC-GPB-2xx vergleichen dieselben Gruppenrichtlinien der Domänencontroller mit zwei Baselines, der Microsoft Security "
    "Baseline und dem CIS Benchmark. Für einige Einstellungen verlangen beide unterschiedliche Sollwerte, zum Beispiel für die "
    "Kontosperrschwelle (Microsoft: 1 bis 10 Fehlversuche, CIS: 1 bis 5). Ein Domänencontroller kann dann nur eine der beiden Vorgaben "
    "erfüllen, und dieselbe Einstellung kann in beiden Befunden als Abweichung erscheinen. Solche Einstellungen tragen im Befund einen "
    "Hinweis mit dem Sollwert der anderen Baseline. Welche Baseline führend ist, legt die Organisation fest.",
    "PC-GPB-1xx and PC-GPB-2xx compare the same Group Policy of the domain controllers with two baselines, the Microsoft Security Baseline "
    "and the CIS Benchmark. For some settings the two expect different values, for example for the account lockout threshold "
    "(Microsoft: 1 to 10 failed attempts, CIS: 1 to 5). A domain controller can then meet only one of the two, and the same setting can "
    "appear as a deviation in both findings. Such settings carry a note in the finding with the value of the other baseline. Which "
    "baseline is binding is for the organisation to decide.")

_DC_BASELINE = re.compile(r"^PC-GPB-[12]\d\d$", re.IGNORECASE)
_COLLECTIVE_FAMILIES = ((re.compile(r"^PC-GPB-3\d\d$", re.IGNORECASE), "CIS Windows 11"),)
_ASSESSMENTS = ("complete", "partial", "notReadable", "notPresent")


def ad_display_status(outcome: str, assessment: str) -> str:
    """The display status of a check: the assessment first, then the outcome (format 4.0)."""
    if assessment == "notPresent":
        return "notApplicable"
    if assessment == "notReadable":
        return "notAssessable"
    return {"pass": "pass", "fail": "fail", "warning": "fail", "accepted": "accepted"}.get(outcome.lower(), "notAssessable")


class _Ad:
    def __init__(self, root: dict) -> None:
        self.root = root
        self.meta = _obj(root, "metadata")
        self.schema = _str(self.meta, "schemaVersion") or "3.0"
        self.de = (_str(self.meta, "language") or "en").lower() == "de"
        self.profile = "basic" if _str(self.meta, "profile").lower() == "basic" else "advanced"
        self.findings = [f for f in root.get("findings", []) if isinstance(f, dict)]
        self.posture = _obj(root, "posture")
        self.rated = (_str(self.posture, "grade") or "N/A") != "N/A"
        self.content = root.get("reportContent") if isinstance(root.get("reportContent"), dict) else None
        self.passive = self.meta.get("passiveMode") is True
        self.simulation = self.meta.get("simulation") is True
        # the entries in the order of the file: (finding, outcome, assessment, display status)
        self.entries = []
        for f in self.findings:
            outcome = _str(f, "outcome") or "Error"
            # the reader was always lenient with the case of the assessment ("NOTPRESENT")
            assessment = next((a for a in _ASSESSMENTS if a.lower() == _str(f, "assessment").lower()), "")
            if not assessment:
                # layout 3.0 states no assessment: NotApplicable was "not readable", everything else complete
                assessment = "notReadable" if outcome.lower() == "notapplicable" else "complete"
            self.entries.append((f, outcome, assessment, ad_display_status(outcome, assessment)))
        self.by_id: dict[str, tuple] = {}
        for e in self.entries:
            self.by_id.setdefault(_str(e[0], "id").upper(), e)

    def l(self, pair: tuple[str, str]) -> str:
        return pair[0] if self.de else pair[1]

    def score(self, value: Optional[int]) -> Optional[int]:
        return value if self.rated else None

    def text(self, value: Any) -> str:
        """A text of the area catalog: {de, en} in the language of the file."""
        if isinstance(value, dict):
            return _str(value, "de" if self.de else "en")
        return value if isinstance(value, str) else ""

    def document(self) -> dict:
        critical = fail_by_severity((e[3], _str(e[0], "severity")) for e in self.entries)
        areas = [self.area(a) for a in _objs(self.root, "auditAreas")]
        manual_review = sum(len(a["manualReview"]) for a in areas)
        profile_title = _str(self.meta, "profileTitle") or (
            "" if _layout_at_least(self.schema, 3, 4) else ("Basic AD Security Check" if self.profile == "basic" else "Advanced AD Security Check"))
        domain = _str(self.meta, "domain")
        summary = _obj(self.root, "managementSummary")
        plan = self.plan()
        return {
            "metadata": {
                "schemaVersion": "4.0",
                "documentKind": "findings",
                "tool": {"product": _str(_obj(self.meta, "tool"), "product").strip(), "name": _str(_obj(self.meta, "tool"), "name"),
                         "version": _str(_obj(self.meta, "tool"), "version") or "unknown"},
                "reportTitle": _str(self.meta, "reportTitle") or profile_title,
                "profileTitle": profile_title,
                "profile": self.profile,
                "language": _str(self.meta, "language") or "en",
                "startedAt": _str(self.meta, "startedAt") or _str(self.meta, "completedAt"),
                "completedAt": _str(self.meta, "completedAt"),
                "simulation": self.simulation,
                "anonymized": self.meta.get("anonymized") is True,
                "target": {"kind": "domain", "name": domain, "displayName": domain, "domain": domain, "forest": _str(self.meta, "forest") or domain},
            },
            "managementSummary": {"grade": _str(summary, "grade") or _str(self.posture, "grade") or "N/A", "text": _str(summary, "text").strip()},
            "rating": {
                "score": self.score(_int(self.posture, "index")),
                "scoreLabel": self.l(AD_TEXTS["scoreLabel"]),
                "grade": _str(self.posture, "grade") or "N/A",
                "coverage": _int(self.posture, "coverage") or 0,
                "counts": counts_of((e[3] for e in self.entries), manual_review),
                "failBySeverity": critical,
                "secondary": ([{"key": "criticalFailures", "label": self.l(AD_TEXTS["criticalFailures"]), "value": _int(self.posture, "criticalFailures")}]
                              if _int(self.posture, "criticalFailures") is not None else []),
            },
            "collection": {"warnings": _strings(self.meta, "collectionWarnings"), "limitations": self.limitations()},
            "reportContent": self.report_content(len(areas), critical["critical"], plan),
            "areas": areas,
            "actionPlan": plan,
            "notes": self.notes(),
            "items": [self.item(e) for e in self.entries],
            "scannerData": self.scanner_data(),
        }

    # -------------------------------------------------------------- parts

    def limitations(self) -> list[dict]:
        out = []
        if self.simulation:
            out.append({"key": "simulation", "text": self.l(AD_TEXTS["simulation"]), "banner": self.l(AD_TEXTS["simulationBanner"])})
        if self.passive:
            out.append({"key": "passiveMode", "text": self.l(AD_TEXTS["passive"]), "banner": self.l(AD_TEXTS["passiveBanner"])})
        partial = [_str(e[0], "id") for e in self.entries if e[2] == "partial"]
        if partial:
            named = partial[0] if len(partial) == 1 else id_range(partial, self.de)
            text = ((f"Der Check {named} war nur teilweise bewertbar; sein Ergebnis gilt für den bewerteten Teil.",
                     f"The check {named} was only partially assessable; its result applies to the assessed part.") if len(partial) == 1 else
                    (f"Die Checks {named} waren nur teilweise bewertbar; ihr Ergebnis gilt jeweils für den bewerteten Teil.",
                     f"The checks {named} were only partially assessable; each result applies to the assessed part."))
            out.append({"key": "partialAssessment", "text": self.l(text), "ids": partial})
        return out

    def area(self, a: dict) -> dict:
        area_id = _str(a, "id")
        ids = _strings(a, "checkIds")
        found = [self.by_id.get(i.upper()) for i in ids]
        manual = [m for m in (a.get("manualReview") if isinstance(a.get("manualReview"), list) else [])]
        review = []
        for n, m in enumerate(manual):
            title = self.text(m).strip()
            if title:
                review.append({"id": f"{area_id}-MR-{n + 1:02d}", "title": title})
        if ids and all(found):
            counts = counts_of((e[3] for e in found), len(review))
        else:
            # an id of the area without a finding: the counters of the file
            counts = counts_of([], len(review))
            counts.update({"pass": _int(a, "passed") or 0, "fail": (_int(a, "failed") or 0) + (_int(a, "warnings") or 0),
                           "accepted": _int(a, "accepted") or 0, "notAssessable": _int(a, "notAssessed") or 0})
            counts["total"] = sum(counts[k] for k in _COUNT_KEYS[1:])
        status = "fail" if counts["fail"] > 0 else "pass" if counts["pass"] + counts["accepted"] > 0 else "notAssessed"
        open_entries = [e for e in found if e is not None and e[3] == "fail"]
        open_entries.sort(key=lambda e: (0 if e[1].lower() == "fail" else 1, -_SEVERITY_RANK.get(_str(e[0], "severity").lower(), 0),
                                         _str(e[0], "id").upper()))
        index = _int(a, "index")
        title = self.text(a.get("title"))
        return {
            "id": area_id,
            "order": _int(a, "order") or 0,
            "title": title,
            "shortTitle": self.text(a.get("shortTitle")) or title,
            "summary": self.text(a.get("summary")),
            "status": status,
            "score": index,
            "grade": _str(a, "grade") or (None if index is None else _grade(index)),
            "counts": counts,
            "itemIds": ids,
            "openItemIds": [_str(e[0], "id") for e in open_entries],
            "manualReview": review,
            "profiles": [p.lower() for p in _strings(a, "profiles")],
        }

    def plan(self) -> dict:
        plan = _obj(self.root, "actionPlan")
        phases = []
        pairs = []
        for p in _objs(plan, "phases"):
            packages = []
            for k in _objs(p, "packages"):
                before, after = self.score(_int(k, "indexBefore")), self.score(_int(k, "indexAfter"))
                pairs.append((before, after))
                package = {"id": _str(k, "id"), "title": _str(k, "title"), "goal": _str(k, "goal")}
                if _str(k, "owner"):
                    package["owner"] = _str(k, "owner")
                if _str(k, "effort"):
                    package["effort"] = _str(k, "effort")
                package.update({"fail": (_int(k, "failed") or 0) + (_int(k, "warnings") or 0), "objects": _int(k, "objects") or 0,
                                "scoreBefore": before, "scoreAfter": after, "itemIds": _strings(k, "findings")})
                packages.append(package)
            phases.append({"number": _int(p, "number") or len(phases) + 1, "title": _str(p, "title"), "when": _str(p, "when"),
                           "scoreAfter": self.score(_int(p, "indexAfter")), "packages": packages})
        if self.content is not None and _layout_at_least(self.schema, 3, 4):
            note = _str(self.content, "planNote").strip()
        else:
            note = ad_plan_note(pairs, self.de)
        if not self.rated:
            note = ""
        return {"scoreNow": self.score(_int(plan, "indexNow")), "note": note, "phases": phases}

    def notes(self) -> list[dict]:
        if self.content is not None:
            groups = [(_strings(g, "ids"), _str(g, "text").strip()) for g in _objs(self.content, "collectiveNotes")]
        elif _layout_at_least(self.schema, 3, 4):
            groups = []
        else:
            groups = self.collective_notes()
        return [{"key": "collective", "ids": ids, "text": text} for ids, text in groups if ids and text]

    def collective_notes(self) -> list[tuple[list[str], str]]:
        """The collective notes the renderer built for a file before layout 3.4."""
        groups: dict[tuple[str, str], list[str]] = {}
        for f, _, _, display in self.entries:
            summary = _str(f, "summary").strip()
            if display != "notAssessable" or not summary:
                continue
            for pattern, family in _COLLECTIVE_FAMILIES:
                if pattern.match(_str(f, "id")):
                    ids = groups.setdefault((family, summary), [])
                    if _str(f, "id") not in ids:
                        ids.append(_str(f, "id"))
                    break
        out = []
        for (family, summary), ids in groups.items():
            if len(ids) < 2:
                continue
            ids.sort(key=_ad_natural)
            reason = summary.rstrip(" .")
            out.append((ids, f"Hinweis: Die Prüfungen {id_range(ids, True)} ({family}) konnten nicht bewertet werden: {reason}." if self.de
                        else f"Note: The checks {id_range(ids, False)} ({family}) could not be assessed: {reason}."))
        return out

    def report_content(self, area_count: int, critical: int, plan: dict) -> dict:
        c = self.content if self.content is not None else (None if _layout_at_least(self.schema, 3, 4) else self.legacy_content(area_count, plan))
        c = c or {}
        method = _obj(c, "method")
        file_scale = {_str(s, "status"): _str(s, "text").strip() for s in _objs(method, "scale")}
        scale_texts = {}
        for status in SCALE_ORDER:
            own = file_scale.get(status, "")
            if status == "fail" and "warn" in file_scale:
                own = ""
            if status == "manual":
                own = self.l(AD_SCALE["manual"]) if any(_objs_or_texts(a, "manualReview") for a in _objs(self.root, "auditAreas")) else ""
                scale_texts[status] = own
                continue
            scale_texts[status] = own or (self.l(AD_SCALE[status]) if method else "")
        notes = []
        for n in _strings(method, "notes"):
            n = n.strip()
            if n in AD_UNRATED_NOTE_OLD:
                n = self.l(AD_UNRATED_NOTE)
            if n:
                notes.append(n)
        capping = _int(self.posture, "criticalFailures")
        if notes and capping is not None and capping != critical:
            # after the note on the manual review items (else after the note on checks that are not rated), as format 4.0 writes it
            at = next((i + 1 for i, n in enumerate(notes) if n == self.l(AD_CONCEPTS_NOTE)),
                      next((i + 1 for i, n in enumerate(notes) if n == self.l(AD_UNRATED_NOTE)), len(notes)))
            notes.insert(at, ad_cap_note(capping, critical, self.de))
        paths = _obj(c, "attackPaths")
        cis = _str(self.meta, "cisControlsVersion") or "v8.1"
        return {
            "subject": _str(c, "subject"), "claim": _str(c, "claim"), "closing": _str(c, "closing"),
            "profile": _str(c, "profile") or ("Basic" if self.profile == "basic" else "Advanced"),
            "badge": _str(c, "badge") or ("Basic Check" if self.profile == "basic" else "Advanced Check"),
            "mode": _str(c, "mode") or ("Simulation" if self.simulation else self.l(AD_TEXTS["passiveBanner"]) if self.passive else "Live"),
            "filePrefix": _str(c, "filePrefix") or ("AD-Security-Scanner-Basic" if self.profile == "basic" else "AD-Security-Scanner-Advanced"),
            "areasLead": _str(c, "areasLead"), "planLead": _str(c, "planLead"),
            "planTitle": self.l(AD_TEXTS["planTitle"]), "planTeaser": self.l(AD_TEXTS["planTeaser"]),
            "manualReviewLead": _str(c, "manualReviewLead") or self.l(AD_TEXTS["manualReviewLead"]),
            "controlsLabel": f"CIS Controls {cis}",
            "noOpenItems": self.l(AD_TEXTS["noOpenItems"]),
            "unrated": {"label": self.l(AD_TEXTS["unratedLabel"]), "tip": self.l(AD_TEXTS["unratedTip"])},
            "method": {
                "title": _str(method, "title"),
                "steps": [{"title": _str(s, "title").strip(), "text": _str(s, "text").strip()} for s in _objs(method, "steps")],
                "scale": _scale(scale_texts, self.de),
                "notes": notes,
                "identifiers": [{"id": _str(r, "id").strip(), "meaning": _str(r, "meaning").strip()} for r in _objs(method, "identifiers")],
                "identifierNotes": [n.strip() for n in _strings(method, "identifierNotes") if n.strip()],
            },
            "statusLabels": {},
            "assessmentNotes": {"partial": self.l(AD_TEXTS["partial"])},
            "attackPaths": {k: _str(paths, k).strip() for k in ("title", "lead", "target", "broadEntry", "none", "notRun")},
        }

    def legacy_content(self, area_count: int, plan: dict) -> dict:
        """The texts of the AD-Security Scanner for a file before layout 3.4, as the renderer built them itself."""
        l = self.l
        de = self.de
        checks = len(self.entries)
        profile = "Basic" if self.profile == "basic" else "Advanced"
        analysis = (_plural(checks, "1 automatisierter Check", "{n} automatisierte Checks") + _plural(area_count, " in 1 Prüfgebiet", " in {n} Prüfgebieten") if de
                    else _plural(checks, "1 automated check", "{n} automated checks") + _plural(area_count, " in 1 audit area", " in {n} audit areas"))
        notes = [l(AD_INDEX_NOTE),
                 l(("Nicht bewertbare und nicht zutreffende Checks fließen nicht in den Index ein.",
                    "Checks that are not assessable or not applicable do not count towards the index.")),
                 l(AD_UNRATED_NOTE_OLD),
                 l(("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
                    "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter."))]
        if self.passive:
            notes.append(l(AD_TEXTS["passive"]))
        warnings = len(_strings(self.meta, "collectionWarnings"))
        if warnings:
            notes.append(_plural(warnings, "1 Hinweis der Datenerhebung (z. B. ein nicht lesbarer Bereich) liegt in der Befund-JSON vor.",
                                 "{n} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.") if de
                         else _plural(warnings, "1 collection warning (for example an unreadable part) is listed in the findings JSON.",
                                      "{n} collection warnings (for example unreadable parts) are listed in the findings JSON."))
        ids = {_str(e[0], "id").upper() for e in self.entries}
        families = {i[7] for i in ids if _DC_BASELINE.match(i)}
        index_now = plan["scoreNow"] if plan["scoreNow"] is not None else (_int(_obj(self.root, "actionPlan"), "indexNow") or 0)
        tool = re.sub(r"\s+", "-", _str(_obj(self.meta, "tool"), "name"))
        old_scale = (("pass", "Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
                     ("warn", "Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."),
                     ("fail", "Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."),
                     ("accepted", "Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
                     ("notAssessable", "Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.", "Data not readable or not collected in this run."),
                     ("notApplicable", "Die geprüfte Komponente ist in der Umgebung nicht vorhanden.", "The checked component is not present in the environment."))
        return {
            "subject": "Active Directory Security",
            "claim": l(("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands")),
            "closing": l(("Ihr Active Directory.", "Your directory.")),
            "profile": profile,
            "badge": f"{profile} Check",
            "mode": "Simulation" if self.simulation else l(AD_TEXTS["passiveBanner"]) if self.passive else "Live",
            "filePrefix": "-".join(part for part in (tool, profile) if part),
            "areasLead": (f"Der {profile}-Check bewertet {_plural(area_count, '1 Prüfgebiet', '{n} Prüfgebiete')} mit "
                          f"{_plural(checks, '1 automatisierten Check', '{n} automatisierten Checks')}. Der Index je Prüfgebiet reicht von 0 bis 100 und "
                          "gewichtet jeden Check nach seiner Schwere (CVSS)." if de else
                          f"The {profile} check rates {_plural(area_count, '1 audit area', '{n} audit areas')} with "
                          f"{_plural(checks, '1 automated check', '{n} automated checks')}. The index per audit area ranges from 0 to 100 and weights each "
                          "check by its severity (CVSS)."),
            "planLead": l(("Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet: zuerst Wege zur Übernahme "
                           f"der Domäne, dann die Angriffsfläche, zuletzt Härtung und Betrieb. Der Index nach jedem Paket zeigt die Wirkung (heute {index_now}).",
                           "The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, "
                           f"then the attack surface, finally hardening and operations. The index after each package shows the effect (today {index_now}).")),
            "manualReviewLead": l(AD_TEXTS["manualReviewLead"]),
            "method": {
                "title": l(("Durchführung des AD-Security-Checks", "How the AD security check is performed")),
                "steps": [
                    {"title": l(("Vorbereitung", "Preparation")), "text": l(("Festlegung von Domäne, Profil und Prüfkonto; Abstimmung mit dem SOC", "Domain, profile and reading account agreed; SOC informed"))},
                    {"title": l(("Datenerhebung", "Collection")), "text": l(("Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs"))},
                    {"title": l(("Analyse", "Analysis")), "text": analysis},
                    {"title": l(("Bewertung", "Rating")), "text": l(("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", "CVSS weighted index per audit area and overall, attack paths to Tier 0"))},
                    {"title": l(("Bericht", "Report")), "text": l(("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items"))},
                ],
                "scale": [{"status": s, "text": l((d, e))} for s, d, e in old_scale],
                "notes": notes,
                "identifiers": [{"id": l(i), "meaning": l(m)} for i, m in AD_ID_FAMILIES],
                "identifierNotes": [l(AD_BASELINE_CONFLICT_NOTE)] if families >= {"1", "2"} else [],
            },
            "attackPaths": {
                "title": l(("Angriffspfade zu Tier 0", "Attack paths to Tier 0")),
                "lead": l(("Kürzeste Wege von Konten und Gruppen außerhalb von Tier 0 zu Tier 0 (Domänen-Admins, Domänencontroller und gleichwertige Objekte). "
                           "Jeder Schritt ist eine Berechtigung oder Mitgliedschaft, die ein Angreifer ausnutzen kann.",
                           "Shortest routes from accounts and groups outside Tier 0 to Tier 0 (domain admins, domain controllers and equivalent objects). "
                           "Each step is a permission or membership an attacker can abuse.")),
                "target": "Tier 0",
                "broadEntry": l(("jedes Konto der Domäne", "every account of the domain")),
                "none": l(("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", "The attack path analysis found no path to Tier 0.")),
                "notRun": l(("Die Angriffspfadanalyse ist Teil des Advanced Checks.", "The attack path analysis is part of the advanced check.")),
            },
        }

    def item(self, entry: tuple) -> dict:
        f, outcome, assessment, display = entry
        cis = [c for c in f.get("cisControls", []) if isinstance(c, dict)] if isinstance(f.get("cisControls"), list) else []
        controls = []
        for c in cis:
            safeguard = _str(c, "safeguard") or _str(c, "id")
            title = _str(c, "title")
            if safeguard:
                controls.append(f"{safeguard} {title}".strip())
        tracking = f.get("tracking") if isinstance(f.get("tracking"), dict) else {}
        check = {
            "category": _str(f, "category"),
            "riskArea": f.get("area"),
            "package": f.get("package"),
            "tier": f.get("tier"),
            "assessment": assessment,
            "riskAndImpact": _str(f, "riskAndImpact"),
            "collectionNote": _str(f, "collectionNote"),
            "details": _strings(f, "details"),
            "table": f.get("table") if isinstance(f.get("table"), dict) else None,
            "mitreAttackTechniques": _strings(f, "mitreAttackTechniques"),
            "cvssScore": f.get("cvssScore", 0),
            "cvssVector": f.get("cvssVector"),
            "riskScore": _int(f, "riskScore") or 0,
            "affectedCount": _int(f, "affectedCount") or 0,
            "postureWeight": f.get("postureWeight", f.get("cvssScore", 0)),
            "cisControls": [{"safeguard": _str(c, "safeguard") or _str(c, "id"), "control": c.get("control"), "title": _str(c, "title")} for c in cis],
            "tracking": {"status": tracking.get("status", f.get("status") if isinstance(f.get("status"), str) else None),
                         **{k: tracking.get(k) for k in ("owner", "due", "ticket", "note")},
                         **{k: v for k, v in tracking.items() if k not in ("status", "owner", "due", "ticket", "note")}},
            "trend": f.get("trend"),
            "acceptedRisk": f.get("acceptedRisk"),
        }
        for key in ("extendedDescription", "detectionGuidance", "validationSteps", "mitigationGuidance", "tierImpact", "technicalBackground",
                    "referenceUrl", "referenceSource", "additionalReferences", "data"):
            if key in f:
                check[key] = f[key]
        return {
            "id": _str(f, "id"),
            "kind": "check",
            "title": _str(f, "title"),
            "area": _str(f, "auditArea") or None,
            "areas": _strings(f, "auditAreas"),
            "severity": _str(f, "severity") or "Low",
            "status": outcome,
            "displayStatus": display,
            "summary": _str(f, "summary"),
            "description": _str(f, "description"),
            "recommendation": _str(f, "mitigationSteps"),
            "controls": controls,
            "check": check,
        }

    def scanner_data(self) -> dict:
        m = self.meta
        posture = self.posture
        return {
            "passiveMode": self.passive,
            "scope": _str(m, "scope"),
            "checksRun": _int(m, "checksRun") if _int(m, "checksRun") is not None else len(self.entries),
            "auditAreaCatalogVersion": _int(m, "auditAreaCatalogVersion") or 1,
            "cisControlsVersion": _str(m, "cisControlsVersion") or "v8.1",
            "exceptionsFile": m.get("exceptionsFile"),
            "trackingFile": m.get("trackingFile"),
            "historyRuns": m.get("historyRuns"),
            "totalFindings": m.get("totalFindings"),
            "averageRiskScore": m.get("averageRiskScore"),
            "posture": {
                "rawIndex": _int(posture, "rawIndex") if self.rated else None,
                "ceilingApplied": posture.get("ceilingApplied"),
                "scoringModel": _int(posture, "scoringModel") or 1,
                "areas": _objs(posture, "areas"),
                "categories": _objs(posture, "categories"),
            },
            "history": self.root.get("history") if isinstance(self.root.get("history"), dict) else None,
        }


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _objs_or_texts(e: Any, name: str) -> list:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, (dict, str))] if isinstance(v, list) else []


def _grade(index: int) -> str:
    return "A" if index >= 90 else "B" if index >= 80 else "C" if index >= 70 else "D" if index >= 50 else "F"


# ------------------------------------------------------------------ Baseline-Security Scanner 1.x

#: The texts of the Baseline-Security Scanner that format 4.0 added or changed: (German, English).
BASELINE_TEXTS = {
    "manualReviewLead": ("Diese Einstellungen lassen sich nicht automatisch prüfen und sind von Hand zu prüfen.",
                         "These settings cannot be checked automatically and have to be reviewed by hand."),
    "noOpenItems": ("Es gibt keine offenen Einstellungen.", "There are no open settings."),
    "unratedLabel": ("nicht gewertet", "not rated"),
    "unratedTip": ("Die Schwere gilt nur für eine bewertete Einstellung und wird hier nicht gewertet.",
                   "The severity applies only to a rated setting and is not rated here."),
    "scoreLabel": ("Gewichtete Konformität", "Weighted conformity"),
    "compliance": ("Konformität", "Conformity"),
    "simulation": ("Die Ergebnisse stammen aus der Simulation (Demodaten), nicht von einem echten Rechner.",
                   "The results come from the simulation (demo data), not from a real computer."),
    "simulationBanner": ("Simulation – Demodaten", "Simulation – demo data"),
    "notElevated": ("Der Scanner lief ohne Administratorrechte: Die Sicherheitsrichtlinie, die Überwachungsrichtlinie und einige Registry-Werte waren nicht lesbar.",
                    "The scanner did not run as administrator: the security policy, the audit policy and some registry values could not be read."),
    "notElevatedBanner": ("Ohne Administratorrechte", "Not elevated"),
    "incompleteSources": ("Nicht alle Richtlinienquellen waren lesbar. Bei Einstellungen, die keine lesbare Quelle beansprucht, ist die Umsetzung "
                          "„nicht ermittelbar“ statt „lokale Einstellung“.",
                          "Not all policy sources could be read. For settings that no readable source claims the implementation is “not "
                          "determinable” instead of “local setting”."),
    "doesNotFit": ("Die gewählte Baseline ist nicht für diesen Rechner geschrieben; die Ergebnisse können irreführend sein.",
                   "The chosen baseline is not written for this computer; the results may be misleading."),
    "doesNotFitBanner": ("Baseline passt nicht zum Rechner", "Baseline does not fit the computer"),
}

#: The rating scale of the Baseline-Security Scanner (format 4.0; up to layout 1.4 the scale was by the status of a setting).
BASELINE_SCALE = {
    "pass": ("Der Wert erfüllt die Baseline, auch wenn nichts konfiguriert ist und der Windows-Standard sie bereits erfüllt.",
             "The value meets the baseline, also when nothing is configured and the Windows default already meets it."),
    "fail": ("Der Wert ist gesetzt und weicht von der Baseline ab (Abweichung), oder nichts ist konfiguriert und der Windows-Standard erfüllt die Baseline "
             "nicht oder ist nicht bekannt (nicht konfiguriert); Handlungsbedarf.",
             "The value is set and differs from the baseline (deviation), or nothing is configured and the Windows default does not meet the baseline or "
             "is not known (not configured); action required."),
    "accepted": ("Abweichung bekannt, Risiko bewusst akzeptiert; nicht in der Bewertung.", "Deviation known, risk deliberately accepted; not part of the score."),
    "manual": ("Die Empfehlung lässt sich nicht automatisch prüfen; von Hand prüfen.", "The recommendation cannot be checked automatically; check it by hand."),
    "notAssessable": ("Der Wert war nicht lesbar (zum Beispiel ohne Administratorrechte); es wird nichts über ihn behauptet.",
                      "The value could not be read (for example without administrator rights); nothing is claimed about it."),
    "notApplicable": ("Die Einstellung betrifft eine Serverrolle, die auf diesem Rechner nicht installiert ist.",
                      "The setting concerns a server role that is not installed on this computer."),
}
#: The status of a setting whose text the scale of layout 1.4 had for each display status (pass and fail are those of format 4.0).
_BASELINE_SCALE_SOURCE = {"accepted": "Accepted", "manual": "Manual", "notAssessable": "NotAssessable", "notApplicable": "NotApplicable"}

BASELINE_STATUS_LABELS = {
    "Compliant": ("Erfüllt", "Met"),
    "DefaultCompliant": ("Erfüllt (Windows-Standard)", "Met (Windows default)"),
    "Deviates": ("Abweichung", "Deviation"),
    "NotConfigured": ("Nicht konfiguriert", "Not configured"),
}

PHASE_TITLES = {
    "gpo": ("Gruppenrichtlinien anpassen", "Adjust the Group Policy objects"),
    "override": ("Übersteuerte Gruppenrichtlinien durchsetzen", "Enforce the overridden Group Policy objects"),
    "LocalPolicy": ("Lokale Richtlinie anpassen", "Adjust the local policy"),
    "Mdm": ("MDM-Profile anpassen", "Adjust the MDM profiles"),
    "LocalSetting": ("Lokale Einstellungen zentral vorgeben", "Set the local settings centrally"),
    "Default": ("Fehlende Richtlinien anlegen", "Create the missing policies"),
    "Unknown": ("Quelle klären", "Find out the source"),
    "area": ("Abweichungen je Bereich beheben", "Fix the deviations per area"),
}

#: The titles and goals of the groups of work packages (layout before 1.4; from 1.4 on reportContent.packages): (German title, English title,
#: German goal, English goal).
LEGACY_PACKAGES = {
    "gpo": ("", "", "Die Werte in dieser Gruppenrichtlinie anpassen.", "Adjust the values in this Group Policy object."),
    "override": ("", "", "Ein lokaler Wert übersteuert diese Gruppenrichtlinie: lokalen Wert entfernen oder die Richtlinie erzwingen.",
                 "A local value overrides this Group Policy object: remove the local value or enforce the policy."),
    "LocalPolicy": ("Lokale Richtlinie", "Local policy", "In die Domänen-GPO übernehmen oder lokal anpassen.", "Move to a domain GPO or adjust locally."),
    "Mdm": ("MDM (Intune)", "MDM (Intune)", "Im MDM-Konfigurationsprofil anpassen.", "Adjust in the MDM configuration profile."),
    "LocalSetting": ("Lokale Einstellungen ohne Richtlinie", "Local settings without a policy",
                     "Per Gruppenrichtlinie vorgeben, damit der Wert zentral gilt.", "Set by Group Policy so that the value applies centrally."),
    "Default": ("Nichts konfiguriert (Windows-Standard)", "Nothing configured (Windows default)",
                "Eine Richtlinie anlegen, die den Wert setzt.", "Create a policy that sets the value."),
    "Unknown": ("Quelle nicht ermittelbar", "Source not determinable", "Zuerst die Quelle klären (siehe Hinweis der Einstellung).",
                "Find out the source first (see the note of the setting)."),
    "area": ("", "", "Die Abweichungen dieses Bereichs beheben.", "Fix the deviations of this area."),
}

_GROUP_ORDER = ("gpo", "override", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown", "area")
_KINDS = ("GroupPolicy", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown")
_RATED = ("Compliant", "DefaultCompliant", "Deviates", "NotConfigured")
_WEIGHT = {"high": 3, "medium": 2}

_IMPLEMENTATION = {
    "GroupPolicy": ("Gruppenrichtlinie", "Group Policy", "Eine Gruppenrichtlinie der Domäne setzt den Wert; das Ergebnis nennt die GPO.",
                    "A Group Policy object of the domain sets the value; the result names the GPO."),
    "LocalPolicy": ("Lokale Richtlinie", "Local policy", "Die lokale Gruppenrichtlinie (gpedit.msc) oder die lokale Sicherheitsrichtlinie (secpol.msc) setzt den Wert.",
                    "The local Group Policy (gpedit.msc) or the local security policy (secpol.msc) sets the value."),
    "Mdm": ("MDM", "MDM", "Der Rechner wird per MDM (zum Beispiel Intune) verwaltet, und keine Gruppenrichtlinie setzt den Wert. Abgeleitet, nicht bewiesen.",
            "The computer is managed by MDM (for example Intune) and no Group Policy sets the value. Inferred, not proven."),
    "LocalSetting": ("Lokale Einstellung", "Local setting",
                     "Der Wert wurde direkt gesetzt (Skript, Einstellungen-App, netsh, Installer): Keine Richtlinie beansprucht ihn, oder er weicht vom Wert der Richtlinie ab.",
                     "The value was set directly (script, settings app, netsh, installer): no policy claims it, or it differs from what the policy says."),
    "Default": ("Windows-Standard", "Windows default", "Nichts ist konfiguriert; es gilt der Standardwert von Windows.", "Nothing is configured; the Windows default applies."),
    "Unknown": ("Nicht ermittelbar", "Not determinable", "Die Quelle des Werts ließ sich nicht sicher bestimmen; das Werkzeug rät nicht.",
                "The source of the value could not be determined with certainty; the scanner does not guess."),
}

_BASIS = {
    "policy-cache": ("In der Richtliniendatei der GPO gefunden.", "Found in the policy file of the GPO."),
    "local-gpo": ("In der lokalen Gruppenrichtlinie gefunden.", "Found in the local Group Policy."),
    "local-security-policy": ("Steht in der lokalen Sicherheitsrichtlinie.", "Is in the local security policy."),
    "no-policy-claims": ("Keine Richtlinie beansprucht den Wert.", "No policy claims the value."),
    "differs-from-policy": ("Der Wert weicht vom Wert der Richtlinie ab.", "The value differs from what the policy says."),
    "mdm-enrollment": ("Der Rechner ist per MDM verwaltet, keine GPO beansprucht den Wert.", "The computer is managed by MDM and no GPO claims the value."),
    "windows-default": ("Der Wert entspricht dem Windows-Standard.", "The value equals the Windows default."),
    "not-set": ("Der Wert ist nicht gesetzt.", "The value is not set."),
    "policy-not-in-force": ("Eine Richtlinie definiert den Wert, er ist aber noch nicht wirksam.", "A policy defines the value, but it is not in force yet."),
    "policy-sources-incomplete": ("Nicht alle Richtliniendateien waren lesbar.", "Not all policy files could be read."),
    "policy-sources-not-readable": ("Die Richtlinienquellen waren nicht lesbar.", "The policy sources could not be read."),
    "value-not-readable": ("Der Wert war nicht lesbar.", "The value could not be read."),
    "no-profile-loaded": ("Es ist kein Benutzerprofil geladen.", "No user profile is loaded."),
}

_ROLES = {"workstation": ("Arbeitsplatzrechner", "workstation"), "member-server": ("Mitgliedsserver", "member server"),
          "domain-controller": ("Domänencontroller", "domain controller")}
_SECURITY_POLICY = {"merged": ("Domäne und lokal zusammengeführt (Werte in Kraft)", "domain and local merged (values in force)"),
                    "localOnly": ("nur lokal lesbar; Werte einer Domänenrichtlinie können fehlen", "readable locally only; values of a domain policy may be missing"),
                    "unavailable": ("nicht lesbar", "not readable")}


def baseline_display_status(status: str) -> str:
    return {"Compliant": "pass", "DefaultCompliant": "pass", "Deviates": "fail", "NotConfigured": "fail", "Accepted": "accepted", "Manual": "manual",
            "NotApplicable": "notApplicable"}.get(status, "notAssessable")


def area_id(name: str) -> str:
    """The id of a baseline area: a slug of its (English) name, for example account-policy."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _weight(severity: str) -> int:
    return _WEIGHT.get(severity.lower(), 1)


def baseline_score(results: Sequence[dict], met: set) -> Optional[int]:
    """The weighted conformity if the settings in `met` met the baseline; None when no setting could be rated."""
    assessed = [r for r in results if _str(r, "status") in _RATED]
    total = sum(_weight(_str(r, "severity")) for r in assessed)
    if not assessed or total == 0:
        return None
    good = sum(_weight(_str(r, "severity")) for r in assessed if _str(r, "status") in ("Compliant", "DefaultCompliant") or _str(r, "id") in met)
    return int((Decimal(good * 100) / Decimal(total)).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def baseline_plan(results: Sequence[dict], packages: dict, german: bool) -> dict:
    """The action plan of format 4.0 from the settings of a baseline file: the open settings grouped by where they have to be changed, one phase per kind
    of group, the weighted conformity before and after each package (BaselineActionPlan of the scanner). `packages`: group -> (title, goal)."""
    groups: dict[str, dict] = {}

    def group(key: str, kind: str, title: str, layer: Optional[dict] = None) -> dict:
        if key not in groups:
            own_title, goal = packages.get(kind, ("", ""))
            shown = title or own_title or kind
            groups[key] = {"id": key, "group": kind, "title": shown, "goal": goal or shown, "layer": layer, "results": []}
        return groups[key]

    for r in results:
        if baseline_display_status(_str(r, "status")) != "fail":
            continue
        impl = r.get("implementation") if isinstance(r.get("implementation"), dict) else None
        if impl is None:
            group("area:" + _str(r, "area"), "area", _str(r, "area"))["results"].append(r)
            continue
        kind = _str(impl, "kind")
        layer = impl.get("layer") if isinstance(impl.get("layer"), dict) else None
        first = next((o["layer"] for o in _objs(impl, "overridden") if isinstance(o.get("layer"), dict)), None)
        if kind == "GroupPolicy" and layer is not None:
            group("gpo:" + (_str(layer, "id") or _str(layer, "name")), "gpo", _str(layer, "name"), layer)["results"].append(r)
        elif kind == "LocalSetting" and first is not None:
            group("override:" + (_str(first, "id") or _str(first, "name")), "override", _str(first, "name"), first)["results"].append(r)
        else:
            kind = kind if kind in _KINDS and kind != "GroupPolicy" else "Unknown"
            group(kind, kind, "")["results"].append(r)

    def weight(p: dict) -> int:
        return sum(_weight(_str(r, "severity")) for r in p["results"])

    ordered = sorted(groups.values(), key=lambda p: (_GROUP_ORDER.index(p["group"]), -weight(p), -len(p["results"]), p["title"].lower()))
    for p in ordered:
        p["results"].sort(key=lambda r: (-_weight(_str(r, "severity")), _baseline_natural(_str(r, "id"))))
    now = baseline_score(results, set())
    met: set = set()
    current = now
    phases = []
    for kind in _GROUP_ORDER:
        documents = []
        for p in (x for x in ordered if x["group"] == kind):
            met.update(_str(r, "id") for r in p["results"])
            after = baseline_score(results, met)
            package = {"id": p["id"], "title": p["title"], "goal": p["goal"], "fail": len(p["results"]), "objects": len(p["results"]),
                       "scoreBefore": current, "scoreAfter": after, "itemIds": [_str(r, "id") for r in p["results"]]}
            if p["layer"] is not None:
                layer = p["layer"]
                package["gpo"] = {"name": _str(layer, "name"), "id": layer.get("id") if isinstance(layer.get("id"), str) else None,
                                  "link": layer.get("link") if isinstance(layer.get("link"), str) else None}
            documents.append(package)
            current = after
        if documents:
            phases.append({"number": len(phases) + 1, "title": PHASE_TITLES[kind][0 if german else 1], "when": "", "scoreAfter": current,
                           "packages": documents})
    open_count = sum(len(p["results"]) for p in ordered)
    return {"scoreNow": now, "note": baseline_plan_note(open_count, len(ordered), german), "phases": phases}


def baseline_plan_note(open_settings: int, packages: int, german: bool) -> str:
    if packages == 0:
        return ""
    if german:
        settings = "1 offene Einstellung" if open_settings == 1 else f"{open_settings} offene Einstellungen"
        groups = "1 Arbeitspaket" if packages == 1 else f"{packages} Arbeitspaketen"
        return f"{settings} in {groups}. Die Pakete zeigen, wo etwas zu ändern ist; sie bewerten nicht, was zuerst zu tun ist."
    settings = "1 open setting" if open_settings == 1 else f"{open_settings} open settings"
    groups = "1 work package" if packages == 1 else f"{packages} work packages"
    return f"{settings} in {groups}. The packages show where to change something; they do not rank what to do first."


class _Baseline:
    def __init__(self, root: dict) -> None:
        self.root = root
        self.meta = _obj(root, "metadata")
        self.schema = _str(self.meta, "schemaVersion") or "1.0"
        self.de = (_str(self.meta, "language") or "en").lower() == "de"
        baselines = root.get("baselines")
        if not isinstance(baselines, list) or len(baselines) != 1 or not isinstance(baselines[0], dict):
            count = len(baselines) if isinstance(baselines, list) else 0
            raise LegacyFileError(
                f"The findings file contains {count} baselines; a report covers exactly one. "
                "Run the baseline scanner again with one baseline (--benchmark <id>, or choose one in its dialog).")
        self.b = baselines[0]
        if not isinstance(self.b.get("results"), list):
            raise LegacyFileError("The baseline entry of the findings file has no 'results'.")
        self.results = [r for r in self.b["results"] if isinstance(r, dict)]
        self.content = root.get("reportContent") if isinstance(root.get("reportContent"), dict) else None
        self.summary = _obj(self.b, "summary")
        self.policy = _obj(self.meta, "policy")
        self.simulation = self.meta.get("simulation") is True
        self.elevated = self.meta.get("elevated") is True
        self.anonymized = self.meta.get("anonymized") is True

    def l(self, pair: tuple) -> str:
        return pair[0] if self.de else pair[1]

    @property
    def has_implementation(self) -> bool:
        return any(isinstance(r.get("implementation"), dict) for r in self.results)

    @property
    def sources_complete(self) -> bool:
        return not self.policy or (self.policy.get("readable") is not False and self.policy.get("complete") is not False)

    def document(self) -> dict:
        displays = [baseline_display_status(_str(r, "status")) for r in self.results]
        name = _str(self.b, "name")
        host = _obj(self.meta, "host")
        host_name = _str(host, "name")
        domain = _str(host, "domain")
        tool = _obj(self.meta, "tool")
        summary = _obj(self.b, "managementSummary")
        rated = (_int(self.summary, "assessed") or 0) > 0
        packages = self.packages()
        profile_title = _str(self.meta, "profileTitle") or (
            _str(self.meta, "reportTitle") if _layout_at_least(self.schema, 1, 4) else ("Baseline-Check · " if self.de else "Baseline check · ") + name)
        return {
            "metadata": {
                "schemaVersion": "4.0",
                "documentKind": "baseline",
                "tool": {"product": _str(tool, "product").strip(), "name": _str(tool, "name"), "version": _str(tool, "version") or "unknown"},
                "reportTitle": _str(self.meta, "reportTitle") or _str(tool, "name"),
                "profileTitle": profile_title,
                "profile": "baseline",
                "language": _str(self.meta, "language") or "en",
                "startedAt": _str(self.meta, "startedAt") or _str(self.meta, "completedAt"),
                "completedAt": _str(self.meta, "completedAt"),
                "simulation": self.simulation,
                "anonymized": self.anonymized,
                "target": {"kind": "host", "name": host_name, "displayName": f"{host_name} ({domain})" if domain else host_name, "domain": domain},
            },
            "managementSummary": {"grade": _str(summary, "grade") or _str(self.summary, "grade") or "N/A", "text": _str(summary, "text").strip()},
            "rating": {
                "score": _int(self.summary, "weightedCompliancePercent") if rated else None,
                "scoreLabel": self.l(BASELINE_TEXTS["scoreLabel"]),
                "grade": _str(self.summary, "grade") or "N/A",
                "coverage": _int(self.summary, "coverage") or 0,
                "counts": counts_of(displays),
                "failBySeverity": fail_by_severity(zip(displays, (_str(r, "severity") for r in self.results))),
                "secondary": [{"key": "compliancePercent", "label": self.l(BASELINE_TEXTS["compliance"]), "value": _int(self.summary, "compliancePercent") or 0}],
            },
            "collection": {"warnings": _strings(self.meta, "collectionWarnings"), "limitations": self.limitations()},
            "reportContent": self.report_content(),
            "areas": [self.area(a, n + 1) for n, a in enumerate(self.area_list())],
            "actionPlan": baseline_plan(self.results, packages, self.de),
            "notes": self.notes(),
            "items": [self.item(r) for r in self.results],
            "scannerData": self.scanner_data(),
        }

    def limitations(self) -> list[dict]:
        out = []
        if self.simulation:
            out.append({"key": "simulation", "text": self.l(BASELINE_TEXTS["simulation"]), "banner": self.l(BASELINE_TEXTS["simulationBanner"])})
        if not self.elevated:
            out.append({"key": "notElevated", "text": self.l(BASELINE_TEXTS["notElevated"]), "banner": self.l(BASELINE_TEXTS["notElevatedBanner"])})
        if not self.sources_complete:
            note = _str(self.content, "incompleteSourcesNote").strip() if self.content else ""
            out.append({"key": "policySourcesIncomplete", "text": note or self.l(BASELINE_TEXTS["incompleteSources"])})
        if self.b.get("fitsComputer") is False:
            out.append({"key": "baselineDoesNotFit", "text": self.l(BASELINE_TEXTS["doesNotFit"]), "banner": self.l(BASELINE_TEXTS["doesNotFitBanner"])})
        return out

    def area_list(self) -> list[dict]:
        areas = [a for a in self.b.get("areas", []) if isinstance(a, dict) and _str(a, "name")] if isinstance(self.b.get("areas"), list) else []
        known = {_str(a, "name") for a in areas}
        for r in self.results:
            if _str(r, "area") not in known:
                known.add(_str(r, "area"))
                areas.append({"name": _str(r, "area")})
        return areas

    def area(self, a: dict, order: int) -> dict:
        name = _str(a, "name")
        in_area = [r for r in self.results if _str(r, "area") == name]
        counts = counts_of(baseline_display_status(_str(r, "status")) for r in in_area)
        open_ = [r for r in in_area if baseline_display_status(_str(r, "status")) == "fail"]
        open_.sort(key=lambda r: (-_weight(_str(r, "severity")), 0 if _str(r, "status") == "Deviates" else 1, _baseline_natural(_str(r, "id"))))
        assessed = _int(a, "assessed")
        out = {
            "id": area_id(name),
            "order": order,
            "title": name,
            "shortTitle": name,
            "summary": "",
            "status": "fail" if counts["fail"] > 0 else "pass" if counts["pass"] + counts["accepted"] > 0 else "notAssessed",
            "score": _int(a, "compliancePercent") if assessed else None,
            "grade": None,
            "counts": counts,
            "itemIds": [_str(r, "id") for r in in_area],
            "openItemIds": [_str(r, "id") for r in open_],
        }
        if isinstance(a.get("byImplementation"), dict):
            out["byImplementation"] = a["byImplementation"]
        return out

    def packages(self) -> dict:
        if self.content is not None:
            # layout 1.4: the titles and goals of the scanner, none of the renderer
            packages = self.content.get("packages") if isinstance(self.content.get("packages"), dict) else {}
            return {k: (_str(v, "title").strip(), _str(v, "goal").strip()) for k, v in packages.items() if isinstance(v, dict)}
        return {k: (v[0], v[2]) if self.de else (v[1], v[3]) for k, v in LEGACY_PACKAGES.items()}

    def notes(self) -> list[dict]:
        if self.content is not None:
            hints = [(_str(h, "key"), _int(h, "count") or 0, _str(h, "text").strip()) for h in _objs(self.content, "hints")]
        elif _layout_at_least(self.schema, 1, 4):
            hints = []
        else:
            hints = self.legacy_hints()
        return [{"key": k, "count": n, "text": t} for k, n, t in hints if t]

    def legacy_hints(self) -> list[tuple[str, int, str]]:
        """The hints of the scanner before layout 1.4."""
        def kind(r: dict) -> str:
            return _str(r.get("implementation"), "kind")

        with_impl = [r for r in self.results if isinstance(r.get("implementation"), dict)]
        met = [r for r in with_impl if baseline_display_status(_str(r, "status")) == "pass"]
        out = []

        def add(key: str, items: list, de_text: str, en_text: str) -> None:
            if items:
                out.append((key, len(items), (de_text if self.de else en_text).replace("{n}", str(len(items)))))

        add("default-only", [r for r in met if kind(r) == "Default"],
            "{n} Einstellungen erfüllen die Baseline nur durch den Windows-Standard. Das gilt, bis ein Windows-Update oder eine andere Version den Standard ändert; eine Richtlinie macht es verbindlich.",
            "{n} settings meet the baseline only through the Windows default. That holds until a Windows update or another version changes the default; a policy makes it binding.")
        add("local-only", [r for r in met if kind(r) == "LocalSetting"],
            "{n} Einstellungen erfüllen die Baseline nur durch eine lokale Einstellung, die keine Richtlinie vorgibt. Sie sind nicht zentral erzwungen und können sich ändern.",
            "{n} settings meet the baseline only through a local setting that no policy specifies. They are not enforced centrally and can change.")
        add("mdm-inferred", [r for r in with_impl if kind(r) == "Mdm"],
            "{n} Einstellungen stammen vermutlich aus MDM. Das Werkzeug liest den MDM-Speicher nicht; die Zuordnung ist abgeleitet.",
            "{n} settings probably come from MDM. The scanner does not read the MDM store; the attribution is inferred.")
        add("overridden", [r for r in with_impl if kind(r) == "LocalSetting" and any(isinstance(o.get("layer"), dict) for o in _objs(r["implementation"], "overridden"))],
            "{n} Einstellungen weichen vom Wert einer Richtlinie ab: ein lokaler Wert übersteuert sie oder die Richtlinie ist nicht angewendet.",
            "{n} settings differ from what a policy says: a local value overrides it or the policy has not been applied.")
        add("unknown", [r for r in with_impl if kind(r) == "Unknown"],
            "Bei {n} Einstellungen ließ sich die Quelle nicht sicher bestimmen (siehe Hinweis der Einstellung).",
            "For {n} settings the source could not be determined with certainty (see the note of the setting).")
        return out

    def report_content(self) -> dict:
        c = self.content if self.content is not None else ({} if _layout_at_least(self.schema, 1, 4) else self.legacy_content())
        method = _obj(c, "method")
        file_scale = {_str(s, "status"): _str(s, "text").strip() for s in _objs(method, "scale")}
        scale_texts = {}
        if method:
            for status in SCALE_ORDER:
                source = _BASELINE_SCALE_SOURCE.get(status)
                scale_texts[status] = (file_scale.get(source, "") if source else "") or self.l(BASELINE_SCALE[status])
        # the labels the renderer always had for the statuses of the scanner; "met by the Windows default" came only from the file (defaultCompliantLabel)
        labels = {k: self.l(v) for k, v in BASELINE_STATUS_LABELS.items() if k != "DefaultCompliant"}
        if _str(c, "defaultCompliantLabel").strip():
            labels["DefaultCompliant"] = _str(c, "defaultCompliantLabel").strip()
        kinds = _obj(c, "implementationKinds")
        return {
            "subject": _str(c, "subject"), "claim": _str(c, "claim"), "closing": _str(c, "closing"),
            # a file of layout 1.4 names itself in its block (a file before 1.4 gets the names of legacy_content); there are no defaults
            "profile": _str(c, "profile"), "badge": _str(c, "badge"), "mode": _str(c, "mode"), "filePrefix": _str(c, "filePrefix"),
            "areasLead": _str(c, "areasLead"), "planLead": _str(c, "planLead"), "planTitle": _str(c, "planTitle"), "planTeaser": _str(c, "planTeaser"),
            "manualReviewLead": self.l(BASELINE_TEXTS["manualReviewLead"]),
            "controlsLabel": _str(c, "controlsLabel"),
            "noOpenItems": self.l(BASELINE_TEXTS["noOpenItems"]),
            "unrated": {"label": self.l(BASELINE_TEXTS["unratedLabel"]), "tip": self.l(BASELINE_TEXTS["unratedTip"])},
            "method": {
                "title": _str(method, "title"),
                "steps": [{"title": _str(s, "title").strip(), "text": _str(s, "text").strip()} for s in _objs(method, "steps")],
                "scale": _scale(scale_texts, self.de),
                "notes": [n.strip() for n in _strings(method, "notes") if n.strip()],
                "identifiers": [{"id": _str(r, "id").strip(), "meaning": _str(r, "meaning").strip()} for r in _objs(method, "identifiers")],
                "identifierNotes": [n.strip() for n in _strings(method, "identifierNotes") if n.strip()],
            },
            "statusLabels": labels,
            "baselineLabel": _str(c, "baselineLabel"),
            "implementationLead": _str(c, "implementationLead"),
            "implementationKinds": {k: {"label": _str(v, "label"), "text": _str(v, "text")} for k, v in kinds.items() if isinstance(v, dict)},
            "basis": {k: v for k, v in _obj(c, "basis").items() if isinstance(v, str)},
            "roles": {k: v for k, v in _obj(c, "roles").items() if isinstance(v, str)},
            "securityPolicy": {k: v for k, v in _obj(c, "securityPolicy").items() if isinstance(v, str)},
            "excludedReasons": {k: v for k, v in _obj(c, "excludedReasons").items() if isinstance(v, str)},
        }

    def legacy_content(self) -> dict:
        """The texts of the Baseline-Security Scanner for a file before layout 1.4, as the renderer built them itself."""
        l = self.l
        de = self.de
        total = _int(self.summary, "total") or 0
        name = _str(self.b, "name")
        areas = len(self.area_list())
        excluded = _obj(self.b, "excluded")
        by_level, by_role, by_version = (_int(excluded, k) or 0 for k in ("byLevel", "byRole", "byVersion"))
        notes = [l(n) for n in (
            ("Der Wert in Kraft wird lokal gelesen (Registry, Sicherheitsrichtlinie, Überwachungsrichtlinie) und mit dem Sollwert der Baseline verglichen. Das Werkzeug liest nur und ändert nichts.",
             "The value in force is read locally (registry, security policy, audit policy) and compared with the expected value of the baseline. The scanner only reads and changes nothing."),
            ("Die Note ergibt sich aus dem nach Schwere gewichteten Anteil erfüllter Einstellungen (hoch 3, mittel 2, niedrig 1). Nicht bewertbare, nicht zutreffende, manuelle und akzeptierte Einstellungen zählen nicht; unter 50 % lesbaren Einstellungen gibt es keine Note.",
             "The grade is the share of met settings weighted by severity (high 3, medium 2, low 1). Settings that are not assessable, not applicable, manual or accepted do not count; below 50% readable settings there is no grade."),
            ("Die Umsetzung (Gruppenrichtlinie, lokale Richtlinie, MDM, lokale Einstellung, Windows-Standard) sagt, woher ein Wert kommt. Sie ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
             "The implementation (Group Policy, local policy, MDM, local setting, Windows default) says where a value comes from. It is independent of the rating and does not enter the grade."),
            ("„Bestätigt“ heißt: Die Quelle steht in einer Richtliniendatei. „Abgeleitet“ heißt: Sie ergibt sich nur daraus, dass keine andere Quelle den Wert beansprucht. Was sich nicht sicher bestimmen lässt, ist „nicht ermittelbar“.",
             "“Confirmed” means the source is in a policy file. “Inferred” means it only follows from the fact that no other source claims the value. What cannot be determined with certainty is “not determinable”."),
            ("Einstellungen, die für andere Rollen, Windows-Versionen oder CIS-Level geschrieben sind, werden gezählt und nicht aufgeführt.",
             "Settings that are written for other roles, Windows versions or CIS levels are counted and not listed."))]
        if by_level + by_role + by_version > 0:
            notes.append(f"Nicht aufgeführt: {by_level} wegen des CIS-Levels, {by_role} wegen der Rolle, {by_version} wegen der Windows-Version." if de
                         else f"Not listed: {by_level} because of the CIS level, {by_role} because of the role, {by_version} because of the Windows version.")
        if self.anonymized:
            notes.append(l(("Rechnername, Domäne und die Namen der Gruppenrichtlinien sind durch feste Bezeichnungen ersetzt (--anonymize).",
                            "The computer name, the domain and the names of the Group Policy objects are replaced by fixed labels (--anonymize).")))
        warnings = len(_strings(self.meta, "collectionWarnings"))
        if warnings:
            notes.append(_plural(warnings, "1 Hinweis der Datenerhebung steht in der Befund-JSON und unten in diesem Dokument.",
                                 "{n} Hinweise der Datenerhebung stehen in der Befund-JSON und unten in diesem Dokument.") if de
                         else _plural(warnings, "1 collection warning is in the findings JSON and listed in this document.",
                                      "{n} collection warnings are in the findings JSON and listed in this document."))
        tool = re.sub(r"\s+", "-", _str(_obj(self.meta, "tool"), "name"))
        return {
            "subject": "Windows Security Baseline",
            "claim": l(("Wissen, wo Ihr Rechner steht", "Know where your computer stands")),
            "closing": l(("Ihre Rechner.", "Your computers.")),
            "controlsLabel": "CIS Controls v8.1",
            "profile": "Baseline",
            "badge": "Baseline Check",
            "mode": ("Simulation" if self.simulation else "Live") + (l((" · Administrator", " · administrator")) if self.elevated
                                                                     else l((" · ohne Administratorrechte", " · not elevated"))),
            "filePrefix": "-".join(part for part in (tool, "Baseline") if part),
            "areasLead": (f"Die Baseline „{name}“ prüft {total} Einstellungen in {_plural(areas, '1 Bereich', '{n} Bereichen')}. "
                          "Der Erfüllungsgrad je Bereich ist der Anteil erfüllter, bewertbarer Einstellungen." if de else
                          f"The baseline “{name}” checks {total} settings in {_plural(areas, '1 area', '{n} areas')}. "
                          "The conformity per area is the share of met, assessable settings."),
            "planLead": (l(("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind danach gruppiert, wo sie geändert werden müssen: zuerst die "
                            "Gruppenrichtlinien, die einen Wert falsch setzen, dann lokale Werte, die eine Richtlinie übersteuern, dann lokale Richtlinie, MDM, "
                            "lokale Einstellungen und fehlende Richtlinien.",
                            "The open settings (deviation or not configured) are grouped by where they have to be changed: first the Group Policy objects that "
                            "set a value wrongly, then local values that override a policy, then local policy, MDM, local settings and missing policies."))
                         if self.has_implementation else
                         l(("Die offenen Einstellungen (Abweichung oder nicht konfiguriert) sind nach Bereichen gruppiert.",
                            "The open settings (deviation or not configured) are grouped by area."))),
            "baselineLabel": name + (f" · {l(('Stufe', 'Level'))} {_int(self.b, 'level') or 1}" if _str(self.b, "id").lower().startswith("cis") else ""),
            "planTitle": l(("Maßnahmenplan nach Gruppenrichtlinie", "Action plan by Group Policy object")),
            "planTeaser": l(("Arbeitspakete nach Gruppenrichtlinie", "Work packages by Group Policy object")),
            "implementationLead": l(("Zu jeder Einstellung zeigt das Werkzeug, woher der Wert kommt: aus einer Gruppenrichtlinie der Domäne, der lokalen Richtlinie, "
                                     "MDM, einer lokalen Einstellung oder dem Windows-Standard. Das ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
                                     "For every setting the scanner shows where the value comes from: a Group Policy object of the domain, the local policy, MDM, a "
                                     "local setting or the Windows default. This is independent of the rating and does not enter the grade.")),
            "incompleteSourcesNote": l(BASELINE_TEXTS["incompleteSources"]),
            "defaultCompliantLabel": l(("Erfüllt (Windows-Standard)", "Met (Windows default)")),
            "method": {
                "title": l(("Durchführung des Baseline-Checks", "How the baseline check is performed")),
                "steps": [
                    {"title": l(("Vorbereitung", "Preparation")), "text": l(("Rechner und Baseline festgelegt, Start mit Administratorrechten", "Computer and baseline chosen, run as administrator"))},
                    {"title": l(("Datenerhebung", "Collection")), "text": l(("Nur lesend: Registry, Sicherheits- und Überwachungsrichtlinie, Richtliniendateien", "Read only: registry, security and audit policy, policy files"))},
                    {"title": l(("Analyse", "Analysis")), "text": _plural(total, "1 Einstellung der Baseline", "{n} Einstellungen der Baseline") if de
                     else _plural(total, "1 setting of the baseline", "{n} settings of the baseline")},
                    {"title": l(("Bewertung", "Rating")), "text": l(("Nach Schwere gewichtete Konformität, Umsetzung je Einstellung", "Conformity weighted by severity, implementation per setting"))},
                    {"title": l(("Bericht", "Report")), "text": l(("Abweichungen, Maßnahmenpakete nach Gruppenrichtlinie, technischer Anhang", "Deviations, work packages by Group Policy object, technical appendix"))},
                ],
                "scale": [{"status": s, "text": ""} for s in ("Compliant", "Deviates", "NotConfigured", "Accepted", "Manual", "NotAssessable", "NotApplicable")],
                "notes": notes,
                "identifiers": [{"id": "CIS-x.y.z", "meaning": l(("Empfehlung des CIS Benchmarks (Nummer des Benchmarks)", "Recommendation of the CIS Benchmark (number in the benchmark)"))},
                                {"id": "CISW11-x.y.z", "meaning": l(("Empfehlung des CIS Benchmarks für Windows 11", "Recommendation of the CIS Benchmark for Windows 11"))},
                                {"id": "GPB-…", "meaning": l(("Einstellung der Microsoft Security Baseline", "Setting of the Microsoft Security Baseline"))}],
            },
            "implementationKinds": {k: {"label": v[0] if de else v[1], "text": v[2] if de else v[3]} for k, v in _IMPLEMENTATION.items()},
            "basis": {k: l(v) for k, v in _BASIS.items()},
            "roles": {k: l(v) for k, v in _ROLES.items()},
            "securityPolicy": {k: l(v) for k, v in _SECURITY_POLICY.items()},
            "excludedReasons": {"byLevel": l(("wegen des CIS-Levels", "because of the CIS level")), "byRole": l(("wegen der Rolle", "because of the role")),
                                "byVersion": l(("wegen der Windows-Version", "because of the Windows version"))},
            "packages": {k: {"title": v[0] if de else v[1], "goal": v[2] if de else v[3]} for k, v in LEGACY_PACKAGES.items()},
        }

    def recommendation(self, r: dict) -> str:
        """The recommendation of a setting: the scanner's (layout 1.4), else the one the renderer built by how the setting is implemented."""
        if isinstance(r.get("recommendation"), str):
            return r["recommendation"].strip()
        if baseline_display_status(_str(r, "status")) != "fail":
            return ""
        de = self.de
        target = f"Sollwert: {_str(r, 'expected')}" if de else f"Expected: {_str(r, 'expected')}"
        impl = r.get("implementation") if isinstance(r.get("implementation"), dict) else None
        if impl is None:
            return f"{target}; Istwert: {_str(r, 'actual')}." if de else f"{target}; actual: {_str(r, 'actual')}."
        kind = _str(impl, "kind")
        layer = impl.get("layer") if isinstance(impl.get("layer"), dict) else None
        if kind == "GroupPolicy" and layer is not None:
            link = _str(layer, "link")
            return (f"In der Gruppenrichtlinie „{_str(layer, 'name')}“{f' (verknüpft mit {link})' if link else ''} ändern. {target}." if de
                    else f"Change it in the Group Policy “{_str(layer, 'name')}”{f' (linked to {link})' if link else ''}. {target}.")
        first = next((o for o in _objs(impl, "overridden") if isinstance(o.get("layer"), dict)), None)
        if kind == "LocalSetting" and first is not None:
            n, v = _str(first["layer"], "name"), _str(first, "value")
            return (f"Ein lokaler Wert übersteuert die Gruppenrichtlinie „{n}“ (sie sagt {v}). Lokalen Wert entfernen oder die Richtlinie erzwingen. {target}." if de
                    else f"A local value overrides the Group Policy “{n}” (it says {v}). Remove the local value or enforce the policy. {target}.")
        texts = {
            "LocalSetting": ("Den Wert zentral per Gruppenrichtlinie vorgeben; die lokale Einstellung wird dann abgelöst.", "Set the value centrally by Group Policy; it then replaces the local setting."),
            "LocalPolicy": ("In der lokalen Richtlinie ändern, besser in eine Domänen-GPO übernehmen.", "Change it in the local policy, better move it to a domain GPO."),
            "Mdm": ("Im MDM-Konfigurationsprofil anpassen.", "Adjust it in the MDM configuration profile."),
            "Default": ("Nichts ist konfiguriert: per Richtlinie setzen.", "Nothing is configured: set it by policy."),
        }
        text = texts.get(kind, ("Zuerst die Quelle klären (siehe Hinweis), dann den Wert setzen.", "Find out the source first (see the note), then set the value."))
        return f"{self.l(text)} {target}."

    def item(self, r: dict) -> dict:
        explanation = r.get("explanation") if isinstance(r.get("explanation"), dict) else None
        slug = area_id(_str(r, "area"))
        severity = _str(r, "severity").lower()
        return {
            "id": _str(r, "id"),
            "kind": "setting",
            "title": _str(r, "title"),
            "area": slug,
            "areas": [slug],
            "severity": {"high": "High", "medium": "Medium"}.get(severity, "Low"),
            "status": _str(r, "status") or "NotAssessable",
            "displayStatus": baseline_display_status(_str(r, "status")),
            "summary": _str(explanation, "why"),
            "description": _str(explanation, "description"),
            "recommendation": self.recommendation(r),
            "controls": _strings(r, "controls"),
            "setting": {
                "expected": r.get("expected"),
                "actual": r.get("actual"),
                "cisId": r.get("cisId") or None,
                "profile": r.get("profile") or None,
                "source": r.get("source") if isinstance(r.get("source"), dict) else None,
                "explanation": explanation,
                "implementation": r.get("implementation") if isinstance(r.get("implementation"), dict) else None,
                "note": r.get("note"),
            },
        }

    def scanner_data(self) -> dict:
        s = self.summary
        summary = {k: s[k] for k in ("total", "assessed", "compliant", "deviates", "notConfigured", "defaultCompliant", "accepted", "manual", "notAssessable",
                                     "notApplicable", "compliancePercent", "deviatesBySeverity", "byImplementation") if k in s}
        excluded = _obj(self.b, "excluded")
        return {
            "baseline": {"id": _str(self.b, "id"), "name": _str(self.b, "name"), "source": _str(self.b, "source"),
                         "catalogVersion": _int(self.b, "catalogVersion") or 1, "level": _int(self.b, "level") or 1,
                         "fitsComputer": self.b.get("fitsComputer") is not False,
                         "excluded": {k: _int(excluded, k) or 0 for k in ("byLevel", "byRole", "byVersion")}},
            "summary": summary,
            "host": self.meta.get("host"),
            "os": self.meta.get("os"),
            "level": _int(self.meta, "level") or 1,
            "elevated": self.elevated,
            "policy": self.meta.get("policy"),
            "installedRoles": _strings(self.meta, "installedRoles"),
            "exceptionsFile": self.meta.get("exceptionsFile"),
            "collectors": _objs(self.meta, "collectors"),
        }
