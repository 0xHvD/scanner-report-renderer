"""Texts and rules that the baseline report, its technical appendix and the baseline dashboard share, so that the three documents say the same:
the labels of the statuses and of the six kinds of implementation, the texts of the scanner (reportContent: cover, closing page, method chapter,
controls label; the recommendation of a setting), the work packages grouped by Group Policy object and the hints on how settings are implemented.
From layout 1.4 on the scanner writes its texts into the findings file and the renderer shows them; SCALE, method_notes, id_families and the
recommendation built here are the texts of the Baseline-Security Scanner before layout 1.4, used only for a file of an older layout. The management summary is not written here: the scanner writes it into the findings file. The titles, expected and actual values of the settings are
those of the findings file (English, see docs/baseline-findings-contract.md); everything written here follows the language of the file."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional, Sequence

from ..model import (BaselineData, BaselineResult, BaselineStatus, Display, IdentifierRow, Kind, MethodStep, ReportContent, ScaleEntry, Severity,
                     layout_at_least)
from .text import plural

# ------------------------------------------------------------------ statuses

#: The label of each display status: (German, English).
STATUS_LABELS: dict[str, tuple[str, str]] = {
    Display.FAIL: ("Abweichung", "Deviation"),
    Display.NOT_CONFIGURED: ("Nicht konfiguriert", "Not configured"),
    Display.MANUAL: ("Manuell zu prüfen", "Review by hand"),
    Display.ACCEPTED: ("Risiko akzeptiert", "Risk accepted"),
    Display.NOT_ASSESSABLE: ("Nicht bewertbar", "Not assessable"),
    Display.NOT_APPLICABLE: ("Nicht zutreffend", "Not applicable"),
    Display.PASS: ("Erfüllt", "Met"),
}

#: The rating scale of the method page: (status, German text, English text).
SCALE: tuple[tuple[str, str, str], ...] = (
    (Display.PASS, "Der Wert erfüllt die Baseline, auch wenn nichts konfiguriert ist und der Windows-Standard sie bereits erfüllt.",
     "The value meets the baseline, also when nothing is configured and the Windows default already meets it."),
    (Display.FAIL, "Der Wert ist gesetzt und weicht von der Baseline ab; Handlungsbedarf.",
     "The value is set and differs from the baseline; action required."),
    (Display.NOT_CONFIGURED, "Nichts ist konfiguriert, und der Windows-Standard erfüllt die Baseline nicht (oder ist nicht bekannt); der Wert zählt als nicht erfüllt.",
     "Nothing is configured and the Windows default does not meet the baseline (or is not known); the setting counts as not met."),
    (Display.ACCEPTED, "Abweichung bekannt, Risiko bewusst akzeptiert; nicht in der Bewertung.",
     "Deviation known, risk deliberately accepted; not part of the score."),
    (Display.MANUAL, "Die Empfehlung lässt sich nicht automatisch prüfen; von Hand prüfen.",
     "The recommendation cannot be checked automatically; check it by hand."),
    (Display.NOT_ASSESSABLE, "Der Wert war nicht lesbar (zum Beispiel ohne Administratorrechte); es wird nichts über ihn behauptet.",
     "The value could not be read (for example without administrator rights); nothing is claimed about it."),
    (Display.NOT_APPLICABLE, "Die Einstellung betrifft eine Serverrolle, die auf diesem Rechner nicht installiert ist.",
     "The setting concerns a server role that is not installed on this computer."),
)


def status_label(status: str, german: bool) -> str:
    de, en = STATUS_LABELS.get(status, ("Unbekannt", "Unknown"))
    return de if german else en


def result_label(result: BaselineResult, german: bool) -> str:
    """The status label of one result; a setting that meets the baseline only through the Windows default says so."""
    if result.status == BaselineStatus.DEFAULT_COMPLIANT:
        return "Erfüllt (Windows-Standard)" if german else "Met (Windows default)"
    return status_label(result.display, german)


def severity_label(severity: Severity, german: bool) -> str:
    return {Severity.HIGH: ("Hoch", "High"), Severity.MEDIUM: ("Mittel", "Medium"), Severity.LOW: ("Niedrig", "Low")}[severity][0 if german else 1]


# ------------------------------------------------------------------ implementation

#: (German label, English label, German explanation, English explanation, CSS class of the badge) of each kind of implementation.
IMPLEMENTATION: dict[str, tuple[str, str, str, str, str]] = {
    Kind.GROUP_POLICY: ("Gruppenrichtlinie", "Group Policy",
                        "Eine Gruppenrichtlinie der Domäne setzt den Wert; das Ergebnis nennt die GPO.",
                        "A Group Policy object of the domain sets the value; the result names the GPO.", "gp"),
    Kind.LOCAL_POLICY: ("Lokale Richtlinie", "Local policy",
                        "Die lokale Gruppenrichtlinie (gpedit.msc) oder die lokale Sicherheitsrichtlinie (secpol.msc) setzt den Wert.",
                        "The local Group Policy (gpedit.msc) or the local security policy (secpol.msc) sets the value.", "lp"),
    Kind.MDM: ("MDM", "MDM",
               "Der Rechner wird per MDM (zum Beispiel Intune) verwaltet, und keine Gruppenrichtlinie setzt den Wert. Abgeleitet, nicht bewiesen.",
               "The computer is managed by MDM (for example Intune) and no Group Policy sets the value. Inferred, not proven.", "mdm"),
    Kind.LOCAL_SETTING: ("Lokale Einstellung", "Local setting",
                         "Der Wert wurde direkt gesetzt (Skript, Einstellungen-App, netsh, Installer): Keine Richtlinie beansprucht ihn, oder er weicht vom Wert der Richtlinie ab.",
                         "The value was set directly (script, settings app, netsh, installer): no policy claims it, or it differs from what the policy says.", "ls"),
    Kind.DEFAULT: ("Windows-Standard", "Windows default",
                   "Nichts ist konfiguriert; es gilt der Standardwert von Windows.",
                   "Nothing is configured; the Windows default applies.", "df"),
    Kind.UNKNOWN: ("Nicht ermittelbar", "Not determinable",
                   "Die Quelle des Werts ließ sich nicht sicher bestimmen; das Werkzeug rät nicht.",
                   "The source of the value could not be determined with certainty; the scanner does not guess.", "uk"),
}


def impl_label(kind: str, german: bool) -> str:
    entry = IMPLEMENTATION.get(kind, IMPLEMENTATION[Kind.UNKNOWN])
    return entry[0] if german else entry[1]


def impl_text(kind: str, german: bool) -> str:
    entry = IMPLEMENTATION.get(kind, IMPLEMENTATION[Kind.UNKNOWN])
    return entry[2] if german else entry[3]


def impl_css(kind: str) -> str:
    return IMPLEMENTATION.get(kind, IMPLEMENTATION[Kind.UNKNOWN])[4]


def confidence_label(confidence: str, german: bool) -> str:
    return {"confirmed": ("bestätigt", "confirmed"), "inferred": ("abgeleitet", "inferred")}.get(confidence, ("abgeleitet", "inferred"))[0 if german else 1]


#: What the decision of the scanner rests on (implementation.basis): (German, English).
BASIS: dict[str, tuple[str, str]] = {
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


def basis_text(basis: str, german: bool) -> str:
    entry = BASIS.get(basis)
    return (entry[0] if german else entry[1]) if entry else basis


# ------------------------------------------------------------------ recommendation

def recommendation(result: BaselineResult, german: bool) -> str:
    """What to do about a setting that does not meet the baseline: the recommendation of the scanner (layout 1.4); for an older file the one
    the renderer built by how the setting is implemented. Plain text; "" when nothing has to be done."""
    if result.recommendation is not None:
        return result.recommendation
    if not result.is_open:
        return ""
    de = german
    expected = result.expected
    impl = result.implementation
    target = (f"Sollwert: {expected}" if de else f"Expected: {expected}")
    if impl is None:
        return (f"{target}; Istwert: {result.actual}." if de else f"{target}; actual: {result.actual}.")
    layer = impl.layer
    if impl.kind == Kind.GROUP_POLICY and layer is not None:
        return (f"In der Gruppenrichtlinie „{layer.name}“{f' (verknüpft mit {layer.link})' if layer.link else ''} ändern. {target}." if de
                else f"Change it in the Group Policy “{layer.name}”{f' (linked to {layer.link})' if layer.link else ''}. {target}.")
    if impl.kind == Kind.LOCAL_SETTING and impl.overridden:
        first = impl.overridden[0]
        return (f"Ein lokaler Wert übersteuert die Gruppenrichtlinie „{first.layer.name}“ (sie sagt {first.value}). Lokalen Wert entfernen oder die Richtlinie erzwingen. {target}."
                if de else
                f"A local value overrides the Group Policy “{first.layer.name}” (it says {first.value}). Remove the local value or enforce the policy. {target}.")
    if impl.kind == Kind.LOCAL_SETTING:
        return (f"Den Wert zentral per Gruppenrichtlinie vorgeben; die lokale Einstellung wird dann abgelöst. {target}." if de
                else f"Set the value centrally by Group Policy; it then replaces the local setting. {target}.")
    if impl.kind == Kind.LOCAL_POLICY:
        return (f"In der lokalen Richtlinie ändern, besser in eine Domänen-GPO übernehmen. {target}." if de
                else f"Change it in the local policy, better move it to a domain GPO. {target}.")
    if impl.kind == Kind.MDM:
        return (f"Im MDM-Konfigurationsprofil anpassen. {target}." if de else f"Adjust it in the MDM configuration profile. {target}.")
    if impl.kind == Kind.DEFAULT:
        return (f"Nichts ist konfiguriert: per Richtlinie setzen. {target}." if de else f"Nothing is configured: set it by policy. {target}.")
    return (f"Zuerst die Quelle klären (siehe Hinweis), dann den Wert setzen. {target}." if de
            else f"Find out the source first (see the note), then set the value. {target}.")


# ------------------------------------------------------------------ work packages by Group Policy object

@dataclass
class Package:
    """The settings that have to be changed in one place: a Group Policy object, the local policy, MDM, or a new policy."""

    key: str
    kind: str
    title: str
    goal: str
    link: str = ""
    results: list[BaselineResult] = field(default_factory=list)

    @property
    def high(self) -> int:
        return sum(1 for r in self.results if r.severity is Severity.HIGH)

    @property
    def medium(self) -> int:
        return sum(1 for r in self.results if r.severity is Severity.MEDIUM)

    @property
    def low(self) -> int:
        return sum(1 for r in self.results if r.severity is Severity.LOW)

    @property
    def weight(self) -> int:
        """The severity weights of the scanner (high 3, medium 2, low 1): the order of the packages of one kind."""
        return 3 * self.high + 2 * self.medium + self.low


#: The order of the groups: what can be changed most directly first.
_GROUP_ORDER = ("gpo", "override", Kind.LOCAL_POLICY, Kind.MDM, Kind.LOCAL_SETTING, Kind.DEFAULT, Kind.UNKNOWN, "area")


def work_packages(data: BaselineData, german: bool) -> list[Package]:
    """The open settings (deviation or not configured), grouped by where they have to be changed. Without the implementation (layout 1.0) by area."""
    de = german
    groups: dict[str, Package] = {}

    def package(key: str, kind: str, title: str, goal: str, link: str = "") -> Package:
        if key not in groups:
            groups[key] = Package(key, kind, title, goal, link)
        return groups[key]

    for result in data.baseline.results:
        if not result.is_open:
            continue
        impl = result.implementation
        if impl is None:
            package("area:" + result.area, "area", result.area, "Die Abweichungen dieses Bereichs beheben." if de else "Fix the deviations of this area.").results.append(result)
        elif impl.kind == Kind.GROUP_POLICY and impl.layer is not None:
            layer = impl.layer
            package("gpo:" + (layer.id or layer.name), "gpo", layer.name,
                    "Die Werte in dieser Gruppenrichtlinie anpassen." if de else "Adjust the values in this Group Policy object.", layer.link or "").results.append(result)
        elif impl.kind == Kind.LOCAL_SETTING and impl.overridden:
            first = impl.overridden[0].layer
            package("override:" + (first.id or first.name), "override", first.name,
                    "Ein lokaler Wert übersteuert diese Gruppenrichtlinie: lokalen Wert entfernen oder die Richtlinie erzwingen." if de
                    else "A local value overrides this Group Policy object: remove the local value or enforce the policy.", first.link or "").results.append(result)
        else:
            titles = {
                Kind.LOCAL_POLICY: ("Lokale Richtlinie", "Local policy", "In die Domänen-GPO übernehmen oder lokal anpassen.", "Move to a domain GPO or adjust locally."),
                Kind.MDM: ("MDM (Intune)", "MDM (Intune)", "Im MDM-Konfigurationsprofil anpassen.", "Adjust in the MDM configuration profile."),
                Kind.LOCAL_SETTING: ("Lokale Einstellungen ohne Richtlinie", "Local settings without a policy",
                                     "Per Gruppenrichtlinie vorgeben, damit der Wert zentral gilt.", "Set by Group Policy so that the value applies centrally."),
                Kind.DEFAULT: ("Nichts konfiguriert (Windows-Standard)", "Nothing configured (Windows default)",
                               "Eine Richtlinie anlegen, die den Wert setzt.", "Create a policy that sets the value."),
                Kind.UNKNOWN: ("Quelle nicht ermittelbar", "Source not determinable", "Zuerst die Quelle klären (siehe Hinweis der Einstellung).",
                               "Find out the source first (see the note of the setting)."),
            }
            kind = impl.kind if impl.kind in titles else Kind.UNKNOWN
            t = titles[kind]
            package(kind, kind, t[0] if de else t[1], t[2] if de else t[3]).results.append(result)

    ordered = sorted(groups.values(), key=lambda p: (_GROUP_ORDER.index(p.kind), -p.weight, -len(p.results), p.title.lower()))
    for p in ordered:
        p.results.sort(key=lambda r: (-int(r.severity), _natural(r.id)))
    return ordered


def _natural(text: str) -> tuple:
    return tuple((0, int(part)) if part.isdigit() else (1, part.lower()) for part in re.split(r"(\d+)", text) if part)


def sort_results(results: Sequence[BaselineResult]) -> list[BaselineResult]:
    """Most urgent first: the display status, then the severity, then the id in natural order."""
    return sorted(results, key=lambda r: (Display.rank(r.display), -int(r.severity), _natural(r.id)))


# ------------------------------------------------------------------ hints and summary

@dataclass(frozen=True)
class Hint:
    key: str
    count: int
    text: str


def hints(data: BaselineData, german: bool) -> list[Hint]:
    """Notes on how the settings are implemented. They are not rated and do not change the score: they say where the state is fragile or not managed."""
    de = german
    results = data.baseline.results
    met = [r for r in results if r.display == Display.PASS and r.implementation is not None]
    out: list[Hint] = []

    def add(key: str, items: Sequence[BaselineResult], de_text: str, en_text: str) -> None:
        if items:
            out.append(Hint(key, len(items), (de_text if de else en_text).replace("{n}", str(len(items)))))

    add("default-only", [r for r in met if r.implementation.kind == Kind.DEFAULT],
        "{n} Einstellungen erfüllen die Baseline nur durch den Windows-Standard. Das gilt, bis ein Windows-Update oder eine andere Version den Standard ändert; eine Richtlinie macht es verbindlich.",
        "{n} settings meet the baseline only through the Windows default. That holds until a Windows update or another version changes the default; a policy makes it binding.")
    add("local-only", [r for r in met if r.implementation.kind == Kind.LOCAL_SETTING],
        "{n} Einstellungen erfüllen die Baseline nur durch eine lokale Einstellung, die keine Richtlinie vorgibt. Sie sind nicht zentral erzwungen und können sich ändern.",
        "{n} settings meet the baseline only through a local setting that no policy specifies. They are not enforced centrally and can change.")
    add("mdm-inferred", [r for r in results if r.implementation is not None and r.implementation.kind == Kind.MDM],
        "{n} Einstellungen stammen vermutlich aus MDM. Das Werkzeug liest den MDM-Speicher nicht; die Zuordnung ist abgeleitet.",
        "{n} settings probably come from MDM. The scanner does not read the MDM store; the attribution is inferred.")
    add("overridden", [r for r in results if r.implementation is not None and r.implementation.kind == Kind.LOCAL_SETTING and r.implementation.overridden],
        "{n} Einstellungen weichen vom Wert einer Richtlinie ab: ein lokaler Wert übersteuert sie oder die Richtlinie ist nicht angewendet.",
        "{n} settings differ from what a policy says: a local value overrides it or the policy has not been applied.")
    add("unknown", [r for r in results if r.implementation is not None and r.implementation.kind == Kind.UNKNOWN],
        "Bei {n} Einstellungen ließ sich die Quelle nicht sicher bestimmen (siehe Hinweis der Einstellung).",
        "For {n} settings the source could not be determined with certainty (see the note of the setting).")
    return out


# ------------------------------------------------------------------ the texts of the scanner

#: The note of the renderer itself at the end of "Notes on interpretation": (German, English).
CONFIDENTIAL_NOTE = ("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.",
                     "The results reflect the state at the time of collection and are confidential.")


def report_content(data: BaselineData, german: bool) -> ReportContent:
    """The texts of the scanner: reportContent of the file (layout 1.4). A file of layout 1.4 or later without the block gets none (the
    documents leave those parts out); a file of an older layout gets the texts the renderer showed for it before 1.4."""
    if data.report_content is not None:
        return data.report_content
    if layout_at_least(data.schema_version, 1, 4):
        return ReportContent()
    return legacy_report_content(data, german)


def legacy_report_content(data: BaselineData, german: bool) -> ReportContent:
    """The texts of the Baseline-Security Scanner for a file before layout 1.4, as the renderer built them itself."""
    de = german

    def l(de_text: str, en_text: str) -> str:
        return de_text if de else en_text

    total = data.baseline.summary.total
    steps = (
        MethodStep(l("Vorbereitung", "Preparation"), l("Rechner und Baseline festgelegt, Start mit Administratorrechten", "Computer and baseline chosen, run as administrator")),
        MethodStep(l("Datenerhebung", "Collection"), l("Nur lesend: Registry, Sicherheits- und Überwachungsrichtlinie, Richtliniendateien", "Read only: registry, security and audit policy, policy files")),
        MethodStep(l("Analyse", "Analysis"), plural(total, "1 Einstellung der Baseline", "{n} Einstellungen der Baseline") if de
                   else plural(total, "1 setting of the baseline", "{n} settings of the baseline")),
        MethodStep(l("Bewertung", "Rating"), l("Nach Schwere gewichtete Konformität, Umsetzung je Einstellung", "Conformity weighted by severity, implementation per setting")),
        MethodStep(l("Bericht", "Report"), l("Abweichungen, Maßnahmenpakete nach Gruppenrichtlinie, technischer Anhang", "Deviations, work packages by Group Policy object, technical appendix")),
    )
    return ReportContent(
        subject="Windows Security Baseline",
        claim=l("Wissen, wo Ihr Rechner steht", "Know where your computer stands"),
        closing=l("Ihre Rechner.", "Your computers."),
        method_title=l("Durchführung des Baseline-Checks", "How the baseline check is performed"),
        steps=steps,
        scale=tuple(ScaleEntry(status, l(de_text, en_text)) for status, de_text, en_text in SCALE),
        notes=tuple(method_notes(data, de)),
        identifiers=tuple(IdentifierRow(ids, text) for ids, text in id_families(de)),
        controls_label="CIS Controls v8.1",
    )


# ------------------------------------------------------------------ method (layout before 1.4)

ROLE_NAMES = {"workstation": ("Arbeitsplatzrechner", "workstation"), "member-server": ("Mitgliedsserver", "member server"),
              "domain-controller": ("Domänencontroller", "domain controller")}


def role_name(role: str, german: bool) -> str:
    entry = ROLE_NAMES.get(role, (role, role))
    return entry[0] if german else entry[1]


def method_notes(data: BaselineData, german: bool) -> list[str]:
    """The notes on interpretation of the scanner before layout 1.4 (the note on confidentiality is the renderer's own, CONFIDENTIAL_NOTE)."""
    de = german
    notes = [
        ("Der Wert in Kraft wird lokal gelesen (Registry, Sicherheitsrichtlinie, Überwachungsrichtlinie) und mit dem Sollwert der Baseline verglichen. Das Werkzeug liest nur und ändert nichts.",
         "The value in force is read locally (registry, security policy, audit policy) and compared with the expected value of the baseline. The scanner only reads and changes nothing."),
        ("Die Note ergibt sich aus dem nach Schwere gewichteten Anteil erfüllter Einstellungen (hoch 3, mittel 2, niedrig 1). Nicht bewertbare, nicht zutreffende, manuelle und akzeptierte Einstellungen zählen nicht; unter 50 % lesbaren Einstellungen gibt es keine Note.",
         "The grade is the share of met settings weighted by severity (high 3, medium 2, low 1). Settings that are not assessable, not applicable, manual or accepted do not count; below 50% readable settings there is no grade."),
        ("Die Umsetzung (Gruppenrichtlinie, lokale Richtlinie, MDM, lokale Einstellung, Windows-Standard) sagt, woher ein Wert kommt. Sie ist unabhängig von der Bewertung und fließt nicht in die Note ein.",
         "The implementation (Group Policy, local policy, MDM, local setting, Windows default) says where a value comes from. It is independent of the rating and does not enter the grade."),
        ("„Bestätigt“ heißt: Die Quelle steht in einer Richtliniendatei. „Abgeleitet“ heißt: Sie ergibt sich nur daraus, dass keine andere Quelle den Wert beansprucht. Was sich nicht sicher bestimmen lässt, ist „nicht ermittelbar“.",
         "“Confirmed” means the source is in a policy file. “Inferred” means it only follows from the fact that no other source claims the value. What cannot be determined with certainty is “not determinable”."),
        ("Einstellungen, die für andere Rollen, Windows-Versionen oder CIS-Level geschrieben sind, werden gezählt und nicht aufgeführt.",
         "Settings that are written for other roles, Windows versions or CIS levels are counted and not listed."),
    ]
    out = [n[0] if de else n[1] for n in notes]
    b = data.baseline
    if b.excluded_by_level + b.excluded_by_role + b.excluded_by_version > 0:
        out.append((f"Nicht aufgeführt: {b.excluded_by_level} wegen des CIS-Levels, {b.excluded_by_role} wegen der Rolle, {b.excluded_by_version} wegen der Windows-Version." if de
                    else f"Not listed: {b.excluded_by_level} because of the CIS level, {b.excluded_by_role} because of the role, {b.excluded_by_version} because of the Windows version."))
    if data.anonymized:
        out.append(("Rechnername, Domäne und die Namen der Gruppenrichtlinien sind durch feste Bezeichnungen ersetzt (--anonymize)." if de
                    else "The computer name, the domain and the names of the Group Policy objects are replaced by fixed labels (--anonymize)."))
    if data.collection_warnings:
        out.append(plural(len(data.collection_warnings), "1 Hinweis der Datenerhebung steht in der Befund-JSON und unten in diesem Dokument.",
                          "{n} Hinweise der Datenerhebung stehen in der Befund-JSON und unten in diesem Dokument.") if de
                   else plural(len(data.collection_warnings), "1 collection warning is in the findings JSON and listed in this document.",
                               "{n} collection warnings are in the findings JSON and listed in this document."))
    return out


def id_families(german: bool) -> list[tuple[str, str]]:
    return [("CIS-x.y.z", "Empfehlung des CIS Benchmarks (Nummer des Benchmarks)" if german else "Recommendation of the CIS Benchmark (number in the benchmark)"),
            ("CISW11-x.y.z", "Empfehlung des CIS Benchmarks für Windows 11" if german else "Recommendation of the CIS Benchmark for Windows 11"),
            ("GPB-…", "Einstellung der Microsoft Security Baseline" if german else "Setting of the Microsoft Security Baseline")]


def security_policy_text(mode: str, german: bool) -> str:
    return {"merged": ("Domäne und lokal zusammengeführt (Werte in Kraft)", "domain and local merged (values in force)"),
            "localOnly": ("nur lokal lesbar; Werte einer Domänenrichtlinie können fehlen", "readable locally only; values of a domain policy may be missing"),
            }.get(mode, ("nicht lesbar", "not readable"))[0 if german else 1]
