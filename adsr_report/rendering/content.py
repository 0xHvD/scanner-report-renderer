"""Texts and rules that the report, the technical appendix and the dashboard share, so that the three documents say the same:
the labels of the display statuses, the texts of the scanner (reportContent: cover, closing page, method chapter, collective notes) and
the notes of the renderer itself.

From layout 3.4 on the scanner writes its texts into the findings file (reportContent) and the renderer shows them. The constants
SCALE, INDEX_NOTE, UNRATED_NOTE, ID_FAMILIES and BASELINE_CONFLICT_NOTE and the collective notes computed here are the texts of the
AD-Security Scanner before layout 3.4: the renderer uses them only for a file of an older layout (legacy_report_content)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence, TypeVar

from ..model import (ActionPlan, AttackPathTexts, DisplayStatus, Finding, GroupNote, IdentifierRow, MethodStep, ReportContent, ScaleEntry, ScanData,
                     ScanProfile, layout_at_least)
from .text import plural

T = TypeVar("T")

# ------------------------------------------------------------------ statuses

#: The label of each display status: (German, English).
STATUS_LABELS: dict[str, tuple[str, str]] = {
    DisplayStatus.FAIL: ("Nicht erfüllt", "Not met"),
    DisplayStatus.WARN: ("Teilweise erfüllt", "Partly met"),
    DisplayStatus.PARTIAL: ("Teilweise bewertet", "Partly assessed"),
    DisplayStatus.ACCEPTED: ("Risiko akzeptiert", "Risk accepted"),
    DisplayStatus.NOT_ASSESSABLE: ("Nicht bewertbar", "Not assessable"),
    DisplayStatus.NOT_APPLICABLE: ("Nicht zutreffend", "Not applicable"),
    DisplayStatus.PASS: ("Erfüllt", "Met"),
}

#: The rating scale of the method page, in the order it is explained: (status, German text, English text).
SCALE: tuple[tuple[str, str, str], ...] = (
    (DisplayStatus.PASS, "Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
    (DisplayStatus.WARN, "Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."),
    (DisplayStatus.FAIL, "Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."),
    (DisplayStatus.ACCEPTED, "Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
    (DisplayStatus.PARTIAL, "Teile der Prüfung konnten nicht bewertet werden; das Ergebnis gilt nur für den bewerteten Teil.",
     "Parts of the check could not be assessed; the result applies only to the assessed part."),
    (DisplayStatus.NOT_ASSESSABLE, "Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.",
     "Data not readable or not collected in this run."),
    (DisplayStatus.NOT_APPLICABLE, "Die geprüfte Komponente ist in der Umgebung nicht vorhanden.",
     "The checked component is not present in the environment."),
)


def status_label(status: str, german: bool) -> str:
    de, en = STATUS_LABELS.get(status, STATUS_LABELS[DisplayStatus.NOT_ASSESSABLE])
    return de if german else en


# ------------------------------------------------------------------ the texts of the scanner

#: The notes of the renderer itself under "Notes on interpretation", after those of the scanner: (German, English).
APPENDIX_NOTE = ("Betroffene Objekte, Risiko und Maßnahmen je Befund stehen im technischen Anhang, der als separate Datei ausgegeben wird.",
                 "Affected objects, risk and remediation of each finding are in the technical appendix, which is written as a separate file.")
CONFIDENTIAL_NOTE = ("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.",
                     "The results reflect the state at the time of collection and are confidential.")


def report_content(report: ScanData, german: bool) -> ReportContent:
    """The texts of the scanner: reportContent of the file (layout 3.4). A file of layout 3.4 or later without the block gets none (the
    documents leave those parts out); a file of an older layout gets the texts the renderer showed for it before 3.4."""
    if report.report_content is not None:
        return report.report_content
    if layout_at_least(report.schema_version, 3, 4):
        return ReportContent()
    return legacy_report_content(report, german)


def legacy_report_content(report: ScanData, german: bool) -> ReportContent:
    """The texts of the AD-Security Scanner for a file before layout 3.4, as the renderer built them itself."""
    de = german

    def l(de_text: str, en_text: str) -> str:
        return de_text if de else en_text

    checks, areas = len(report.findings), len(report.areas)
    profile = "Basic" if report.profile is ScanProfile.BASIC else "Advanced"
    analysis = (plural(checks, "1 automatisierter Check", "{n} automatisierte Checks") + plural(areas, " in 1 Prüfgebiet", " in {n} Prüfgebieten") if de
                else plural(checks, "1 automated check", "{n} automated checks") + plural(areas, " in 1 audit area", " in {n} audit areas"))
    steps = (
        MethodStep(l("Vorbereitung", "Preparation"), l("Festlegung von Domäne, Profil und Prüfkonto; Abstimmung mit dem SOC", "Domain, profile and reading account agreed; SOC informed")),
        MethodStep(l("Datenerhebung", "Collection"), l("Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs")),
        MethodStep(l("Analyse", "Analysis"), analysis),
        MethodStep(l("Bewertung", "Rating"), l("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", "CVSS weighted index per audit area and overall, attack paths to Tier 0")),
        MethodStep(l("Bericht", "Report"), l("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items")),
    )
    notes = [l(*INDEX_NOTE),
             l("Nicht bewertbare und nicht zutreffende Checks fließen nicht in den Index ein.", "Checks that are not assessable or not applicable do not count towards the index."),
             l(*UNRATED_NOTE),
             l("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
               "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter.")]
    if report.passive:
        notes.append(l("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.",
                       "Passive mode: checks that need a connection to individual servers were skipped."))
    warnings = len(report.collection_warnings)
    if warnings > 0:
        notes.append(plural(warnings, "1 Hinweis der Datenerhebung (z. B. ein nicht lesbarer Bereich) liegt in der Befund-JSON vor.",
                            "{n} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.") if de
                     else plural(warnings, "1 collection warning (for example an unreadable part) is listed in the findings JSON.",
                                 "{n} collection warnings (for example unreadable parts) are listed in the findings JSON."))
    unique: dict[str, Finding] = {}
    for f in report.findings:
        unique.setdefault(f.definition.id.upper(), f)
    conflict = baseline_conflict_note(unique.keys(), de)
    return ReportContent(
        subject="Active Directory Security",
        claim=l("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands"),
        closing=l("Ihr Active Directory.", "Your directory."),
        method_title=l("Durchführung des AD-Security-Checks", "How the AD security check is performed"),
        steps=steps,
        scale=tuple(ScaleEntry(status, l(de_text, en_text)) for status, de_text, en_text in SCALE),
        notes=tuple(notes),
        identifiers=tuple(IdentifierRow(ids, text) for ids, text in id_families(de)),
        identifier_notes=() if conflict is None else (conflict,),
        collective_notes=tuple(GroupNote(n.ids, n.text) for n in collective_notes(unique.values(), de)),
        plan_note=plan_cap_note(report.plan, de) if any(p.packages for p in report.plan.phases) else "",
        profile=profile,
        badge=f"{profile} Check",
        mode=("Simulation" if report.simulation else l("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)") if report.passive else "Live"),
        file_prefix="-".join(part for part in (re.sub(r"\s+", "-", report.tool_name), profile) if part),
        areas_lead=(f"Der {profile}-Check bewertet {plural(areas, '1 Prüfgebiet', '{n} Prüfgebiete')} mit "
                    f"{plural(checks, '1 automatisierten Check', '{n} automatisierten Checks')}. Der Index je Prüfgebiet reicht von 0 bis 100 und "
                    "gewichtet jeden Check nach seiner Schwere (CVSS)." if de else
                    f"The {profile} check rates {plural(areas, '1 audit area', '{n} audit areas')} with "
                    f"{plural(checks, '1 automated check', '{n} automated checks')}. The index per audit area ranges from 0 to 100 and weights each "
                    "check by its severity (CVSS)."),
        plan_lead=l("Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet: zuerst Wege zur Übernahme "
                    f"der Domäne, dann die Angriffsfläche, zuletzt Härtung und Betrieb. Der Index nach jedem Paket zeigt die Wirkung (heute {report.plan.index_now}).",
                    "The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, "
                    f"then the attack surface, finally hardening and operations. The index after each package shows the effect (today {report.plan.index_now})."),
        manual_review_lead=l("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar.",
                             "Concepts, processes and the installed patch level are not visible in the directory."),
        attack_paths=AttackPathTexts(
            title=l("Angriffspfade zu Tier 0", "Attack paths to Tier 0"),
            lead=l("Kürzeste Wege von Konten und Gruppen außerhalb von Tier 0 zu Tier 0 (Domänen-Admins, Domänencontroller und gleichwertige Objekte). "
                   "Jeder Schritt ist eine Berechtigung oder Mitgliedschaft, die ein Angreifer ausnutzen kann.",
                   "Shortest routes from accounts and groups outside Tier 0 to Tier 0 (domain admins, domain controllers and equivalent objects). "
                   "Each step is a permission or membership an attacker can abuse."),
            target="Tier 0",
            broad_entry=l("jedes Konto der Domäne", "every account of the domain"),
            none=l("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", "The attack path analysis found no path to Tier 0."),
            not_run=l("Die Angriffspfadanalyse ist Teil des Advanced Checks.", "The attack path analysis is part of the advanced check."),
        ),
    )


def collective_notes_of(content: ReportContent) -> list["CollectiveNote"]:
    """The collective notes of the scanner with the keys the documents use to link a finding to its note."""
    return [CollectiveNote(f"group-{i + 1}", g.ids, g.text) for i, g in enumerate(content.collective_notes)]


# ------------------------------------------------------------------ the index cap (method page and action plan)

#: The note of the method page on how the index is computed; "Deckelung"/"cap" is the word the action plan refers to (layout before 3.4).
INDEX_NOTE = ("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein offener kritischer Befund begrenzt den "
              "Gesamtindex (Deckelung). Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
              "The index (0–100) is computed from the assessed checks weighted by CVSS; an open critical finding caps the overall index. "
              "Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F.")

def plan_cap_note(plan: ActionPlan, german: bool) -> str:
    """The explanation in the action plan why a work package can show no change of the index ("49 → 49"); the example is the first
    package of the plan without a change, and is left out when every package changes the index."""
    same = next((k.index_after for p in plan.phases for k in p.packages if k.index_before == k.index_after), None)
    if german:
        example = "" if same is None else f" (z. B. „{same} → {same}“)"
        return ("Solange kritische Befunde offen sind, begrenzen sie den Gesamtindex (Deckelung). Der Gesamtindex steigt daher erst, "
                f"wenn alle kritischen Befunde behoben sind; bis dahin können Arbeitspakete keine Veränderung des Index zeigen{example}, "
                "obwohl sie Risiken beseitigen.")
    example = "" if same is None else f" (for example \"{same} → {same}\")"
    return ("As long as critical findings are open, they cap the overall index. The overall index therefore rises only when all critical "
            f"findings are fixed; until then work packages can show no change of the index{example} although they remove risks.")

#: The note of the method page on the statuses whose severity is not rated.
UNRATED_NOTE = ("Bei teilweise bewerteten, nicht bewertbaren und nicht zutreffenden Checks werden Schwere und CVSS nicht gewertet; sie "
                "zählen nicht zu den offenen Befunden nach Schwere.",
                "For partly assessed, not assessable and not applicable checks, severity and CVSS are not rated; they do not count as "
                "open findings by severity.")

# ------------------------------------------------------------------ identifiers of the checks

#: The identifier families of the checks for the table "Kennungen der Prüfungen" / "Check identifiers":
#: ((identifier German, identifier English), (meaning German, meaning English)).
ID_FAMILIES: tuple[tuple[tuple[str, str], tuple[str, str]], ...] = (
    (("AEnnn", "AEnnn"),
     ("Prüfungen aus den Risk Packs 1–10 und 91–99", "Checks from the Risk Packs 1–10 and 91–99")),
    (("PC-xxx-nnn (z. B. PC-ACC, PC-PA, PC-KRB, PC-ADCS, PC-GPO, PC-TRUST, PC-OPS …)",
      "PC-xxx-nnn (for example PC-ACC, PC-PA, PC-KRB, PC-ADCS, PC-GPO, PC-TRUST, PC-OPS …)"),
     ("Prüfungen aus den Risk Packs 11–30 und eigene Prüfungen des Scanners, nach Thema benannt",
      "Checks from the Risk Packs 11–30 and the scanner's own checks, named by topic")),
    (("PC-GPB-1xx / 2xx / 3xx", "PC-GPB-1xx / 2xx / 3xx"),
     ("Abgleich der Gruppenrichtlinien mit der Microsoft Security Baseline Windows Server 2022 (DC), dem CIS Microsoft Windows "
      "Server 2022 Benchmark v3.0.0 (DC) und dem CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0",
      "Comparison of the Group Policies with the Microsoft Security Baseline Windows Server 2022 (DC), the CIS Microsoft Windows "
      "Server 2022 Benchmark v3.0.0 (DC) and the CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0")),
    (("CP-AD-nnn", "CP-AD-nnn"),
     ("Prüfungen aus den Risk Packs 51–90", "Checks from the Risk Packs 51–90")),
    (("ACCnnn, PAnnn, VAnnn, DCnnn, INFnnn", "ACCnnn, PAnnn, VAnnn, DCnnn, INFnnn"),
     ("Ältere Kennungen aus der Zeit vor der Risk-Pack-Nummerierung (bleiben zur Vergleichbarkeit mit früheren Berichten erhalten)",
      "Older identifiers from before the Risk Pack numbering (kept for comparability with earlier reports)")),
    (("PKI-ESCnn", "PKI-ESCnn"),
     ("Missbrauchsklassen der AD-Zertifikatdienste (ESC10–ESC16)", "Abuse classes of AD Certificate Services (ESC10–ESC16)")),
)


def id_families(german: bool) -> list[tuple[str, str]]:
    return [(ids[0] if german else ids[1], text[0] if german else text[1]) for ids, text in ID_FAMILIES]


#: The note under the identifier table on the two baselines for domain controllers: PC-GPB-1xx (Microsoft) and PC-GPB-2xx (CIS) compare the
#: same Group Policy with target values that partly contradict each other. The report does not decide which baseline is binding.
BASELINE_CONFLICT_NOTE = (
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


def baseline_conflict_note(check_ids: Iterable[str], german: bool) -> str | None:
    """The note on the two baselines for domain controllers, when the report has checks of both families (PC-GPB-1xx and 2xx)."""
    families = {i.upper()[7] for i in check_ids if _DC_BASELINE.match(i)}
    return (BASELINE_CONFLICT_NOTE[0] if german else BASELINE_CONFLICT_NOTE[1]) if families >= {"1", "2"} else None


# ------------------------------------------------------------------ collective notes

#: Families of checks that get one collective note when two or more of them are not assessable for the same reason (same summary):
#: (pattern of the id, name of the family in the note). Extend the list for further families.
_COLLECTIVE_FAMILIES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^PC-GPB-3\d\d$", re.IGNORECASE), "CIS Windows 11"),
)


@dataclass(frozen=True)
class CollectiveNote:
    """One note for a group of not assessable checks of the same family with the same summary. The findings stay separate."""

    key: str
    ids: tuple[str, ...]
    text: str


def collective_notes(findings: Iterable[Finding], german: bool) -> list[CollectiveNote]:
    groups: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        if f.status != DisplayStatus.NOT_ASSESSABLE or not f.summary.strip():
            continue
        for pattern, family in _COLLECTIVE_FAMILIES:
            if pattern.match(f.definition.id):
                ids = groups.setdefault((family, f.summary.strip()), [])
                if f.definition.id not in ids:
                    ids.append(f.definition.id)
                break
    notes: list[CollectiveNote] = []
    for (family, summary), ids in groups.items():
        if len(ids) < 2:
            continue
        ids.sort(key=_natural)
        reason = summary.rstrip(" .")
        text = (f"Hinweis: Die Prüfungen {_id_range(ids, german)} ({family}) konnten nicht bewertet werden: {reason}." if german
                else f"Note: The checks {_id_range(ids, german)} ({family}) could not be assessed: {reason}.")
        notes.append(CollectiveNote(f"group-{len(notes) + 1}", tuple(ids), text))
    return notes


def note_of(notes: Sequence[CollectiveNote], finding_id: str) -> Optional[CollectiveNote]:
    return next((n for n in notes if finding_id in n.ids), None)


def group_together(items: Sequence[T], key_of: Callable[[T], Optional[str]], id_of: Callable[[T], str]) -> list[T]:
    """The items in their order, except that the members of a group stand together at the place of the first member, in the order
    of their ids (PC-GPB-301, PC-GPB-302 ...)."""
    out: list[T] = []
    placed: set[str] = set()
    for item in items:
        key = key_of(item)
        if key is None:
            out.append(item)
        elif key not in placed:
            placed.add(key)
            out.extend(sorted((x for x in items if key_of(x) == key), key=lambda x: _natural(id_of(x))))
    return out


def _natural(finding_id: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p.upper() for p in re.split(r"(\d+)", finding_id))


def _id_range(ids: Sequence[str], german: bool) -> str:
    """"PC-GPB-301 bis PC-GPB-308" for three or more consecutive numbers of one prefix, else "A, B und C"."""
    split = [re.match(r"^(.*?)(\d+)$", i) for i in ids]
    if len(ids) >= 3 and all(split) and len({m.group(1) for m in split}) == 1:
        numbers = [int(m.group(2)) for m in split]
        if numbers == list(range(numbers[0], numbers[0] + len(numbers))):
            return f"{ids[0]} {'bis' if german else 'to'} {ids[-1]}"
    return ", ".join(ids[:-1]) + (" und " if german else " and ") + ids[-1]
