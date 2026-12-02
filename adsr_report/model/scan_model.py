"""The model of the renderer: exactly what the findings JSON of the scanner contains (docs/findings-contract.md)."""

from __future__ import annotations

import contextlib
import contextvars
import enum
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Iterator, Optional, Sequence

from .report_content import ReportContent


class CheckOutcome(enum.IntEnum):
    PASS = 0
    WARNING = 1
    FAIL = 2
    NOT_APPLICABLE = 3
    ERROR = 4
    ACCEPTED = 5


class CheckSeverity(enum.IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3


class ScanProfile(enum.Enum):
    BASIC = "Basic"
    ADVANCED = "Advanced"


class Assessment:
    """How far a check could be assessed (`findings[].assessment`, layout 3.1). Files of layout 3.0 do not carry it; then it is derived
    from the outcome (see derive)."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    NOT_READABLE = "notReadable"
    NOT_PRESENT = "notPresent"
    ALL = (COMPLETE, PARTIAL, NOT_READABLE, NOT_PRESENT)

    @staticmethod
    def derive(outcome: "CheckOutcome") -> str:
        """The assessment of a finding whose file does not state it: NotApplicable was "not readable", everything else complete."""
        return Assessment.NOT_READABLE if outcome is CheckOutcome.NOT_APPLICABLE else Assessment.COMPLETE


class DisplayStatus:
    """The status a document shows for a finding: derived from the outcome and the assessment (display_status)."""

    FAIL = "fail"              # Nicht erfüllt / Not met
    WARN = "warn"              # Teilweise erfüllt / Partly met
    PARTIAL = "partial"        # Teilweise bewertet / Partly assessed
    ACCEPTED = "acc"           # Risiko akzeptiert / Risk accepted
    NOT_ASSESSABLE = "na"      # Nicht bewertbar / Not assessable (data not readable or not collected)
    NOT_APPLICABLE = "nr"      # Nicht zutreffend / Not applicable (component not present)
    PASS = "pass"              # Erfüllt / Met

    #: The sort order of all lists: the most urgent first.
    ORDER = (FAIL, WARN, PARTIAL, ACCEPTED, NOT_ASSESSABLE, NOT_APPLICABLE, PASS)
    #: Open findings: they count as findings, by severity, and go into the action plan.
    OPEN = frozenset({FAIL, WARN})
    #: Statuses whose severity and CVSS score are not rated (greyed out or hidden, never counted).
    UNRATED = frozenset({PARTIAL, NOT_ASSESSABLE, NOT_APPLICABLE})

    @staticmethod
    def rank(status: str) -> int:
        try:
            return DisplayStatus.ORDER.index(status)
        except ValueError:
            return len(DisplayStatus.ORDER)


def display_status(outcome: "CheckOutcome", assessment: Optional[str]) -> str:
    """The display status of a finding. The assessment wins over the outcome: partial is "partly assessed" whatever the outcome,
    notReadable is "not assessable", notPresent is "not applicable". A complete assessment shows the outcome."""
    effective = assessment if assessment in Assessment.ALL else Assessment.derive(outcome)
    if effective == Assessment.PARTIAL:
        return DisplayStatus.PARTIAL
    if effective == Assessment.NOT_PRESENT:
        return DisplayStatus.NOT_APPLICABLE
    if effective == Assessment.NOT_READABLE:
        return DisplayStatus.NOT_ASSESSABLE
    return {
        CheckOutcome.FAIL: DisplayStatus.FAIL,
        CheckOutcome.WARNING: DisplayStatus.WARN,
        CheckOutcome.PASS: DisplayStatus.PASS,
        CheckOutcome.ACCEPTED: DisplayStatus.ACCEPTED,
    }.get(outcome, DisplayStatus.NOT_ASSESSABLE)


@dataclass(frozen=True)
class AuditText:
    """A text in both languages (the audit areas carry both in the findings file)."""

    de: str
    en: str


@dataclass(frozen=True)
class AuditArea:
    id: str
    order: int
    title: AuditText
    short: AuditText
    summary: AuditText
    profiles: Sequence[ScanProfile]
    manual_review: Sequence[AuditText]

    def is_in(self, profile: ScanProfile) -> bool:
        return profile in self.profiles


@dataclass(frozen=True)
class AuditAreaResult:
    area: AuditArea
    status: str
    index: Optional[int]
    checks: int
    assessed: int
    passed: int
    failed: int
    warnings: int
    accepted: int
    not_assessed: int
    check_ids: Sequence[str]


@dataclass(frozen=True)
class FindingDefinition:
    """The static part of a finding (what the scanner calls the check definition)."""

    id: str
    title: str
    category: str
    severity: CheckSeverity
    cvss_score: Decimal
    posture_weight: Decimal
    risk_and_impact: str
    mitigation_guidance: str
    additional_references: Sequence[str]
    mitre_attack_techniques: Sequence[str]
    audit_area_id: Optional[str]
    audit_area_ids: Sequence[str]


@dataclass(frozen=True)
class AttackPathStep:
    from_: str
    from_kind: str
    relation: str
    to: str
    to_kind: str


@dataclass(frozen=True)
class AttackPath:
    entry: str
    entry_kind: str
    length: int
    steps: Sequence[AttackPathStep]
    exposed_users: int


@dataclass(frozen=True)
class FindingTable:
    """The affected objects as a table (`findings[].table`, layout 3.1): column titles in the language of the file and one row per
    object; every row has exactly as many cells as there are columns."""

    columns: Sequence[str]
    rows: Sequence[Sequence[str]]


@dataclass(frozen=True)
class Finding:
    definition: FindingDefinition
    outcome: CheckOutcome
    summary: str
    remediation: str
    technical_background: str
    best_practice_reference: str
    displayed_affected_count: int
    finding_details: Sequence[str]
    attack_paths: Sequence[AttackPath]
    #: How the scanner collected the data and the limits of the check (layout 3.1); "" when the file has none.
    collection_note: str = ""
    #: The assessment as the file states it (one of Assessment.ALL); None when the file does not state it (layout 3.0).
    assessment: Optional[str] = None
    #: The affected objects as a table (layout 3.1); None when the file has only the single-column details.
    table: Optional[FindingTable] = None
    #: The extended description of the check; the risk section falls back to it in files with a collection note.
    extended_description: str = ""

    @property
    def effective_assessment(self) -> str:
        return self.assessment if self.assessment in Assessment.ALL else Assessment.derive(self.outcome)

    @property
    def status(self) -> str:
        """The display status (DisplayStatus)."""
        return display_status(self.outcome, self.assessment)

    @property
    def is_open(self) -> bool:
        """Not met or partly met: an open finding that counts by severity."""
        return self.status in DisplayStatus.OPEN

    @property
    def is_rated(self) -> bool:
        """False for partly assessed, not assessable and not applicable checks: their severity and CVSS score are not rated."""
        return self.status not in DisplayStatus.UNRATED

    @property
    def has_findings(self) -> bool:
        """The check found something (Fail or Warning) and the result is not overridden by "not readable" or "not present". A partly
        assessed check with findings has affected objects and remediation like an open finding, but is not counted by severity."""
        return self.outcome in (CheckOutcome.FAIL, CheckOutcome.WARNING) and self.status in (
            DisplayStatus.FAIL, DisplayStatus.WARN, DisplayStatus.PARTIAL)

    @property
    def risk_text(self) -> str:
        """The text of the risk section. riskAndImpact; when it is blank, files without a collection note (layout 3.0) fall back to
        the technical background, files with one to the extended description (the technical background is methodology there and
        lives in the collection note). "" when there is nothing to show."""
        if self.definition.risk_and_impact.strip():
            return self.definition.risk_and_impact
        if not self.collection_note.strip():
            return self.technical_background if self.technical_background.strip() else ""
        return self.extended_description if self.extended_description.strip() else ""


@dataclass(frozen=True)
class ReportOptions:
    """What the person who renders adds to the findings: the name of the customer and the author on the cover."""

    customer: Optional[str] = None
    author: Optional[str] = None


@dataclass(frozen=True)
class PostureScore:
    index: int
    grade: str
    coverage: int


@dataclass(frozen=True)
class PlanPackage:
    id: str
    title: str
    goal: str
    owner: str
    effort: str
    failed: int
    warnings: int
    objects: int
    index_before: int
    index_after: int
    findings: Sequence[str]


@dataclass(frozen=True)
class PlanPhase:
    number: int
    title: str
    when: str
    index_after: int
    packages: Sequence[PlanPackage]


@dataclass(frozen=True)
class ActionPlan:
    index_now: int
    phases: Sequence[PlanPhase]


@dataclass(frozen=True)
class ScanData:
    """One findings file, read completely."""

    language: str
    profile: ScanProfile
    profile_title: str
    domain: str
    completed_at: datetime
    tool_version: str
    simulation: bool
    passive: bool
    posture: PostureScore
    collection_warnings: Sequence[str]
    areas: Sequence[AuditAreaResult]
    findings: Sequence[Finding]
    plan: ActionPlan
    #: metadata.schemaVersion, for example "3.0" or "3.3".
    schema_version: str = "3.0"
    #: The text of the management summary as the scanner wrote it (managementSummary.text, layout 3.2); "" in a file that has none. The renderer builds no text of its own.
    management_summary: str = ""
    #: The title of the documents (metadata.reportTitle, layout 3.2); for an older file the profile title.
    report_title: str = ""
    #: metadata.tool.name: the name of the tool that wrote the file, for example "AD-Security Scanner".
    tool_name: str = ""
    #: metadata.tool.product (layout 3.3): the name of the whole project, for example "r-tec Security Scanner"; "" in an older file.
    tool_product: str = ""
    #: reportContent (layout 3.4): the texts of the scanner for cover, closing page and method chapter; None in an older file.
    report_content: Optional[ReportContent] = None

    @property
    def tool_label(self) -> str:
        """The tool and its version as the file names them, for example "AD-Security Scanner v0.9.0" (cover, dashboard)."""
        return f"{self.tool_name} {self.tool_version}".strip()

    @property
    def product_line(self) -> str:
        """The project and the tool, for example "r-tec Security Scanner · AD-Security Scanner"; the tool alone in a file without a product."""
        return " · ".join(part for part in (self.tool_product, self.tool_name) if part)

    #: Id of the check whose findings carry the attack paths.
    ATTACK_PATH_CHECK_ID = "PC-PATH-001"

    def area_of(self, definition: FindingDefinition) -> Optional[AuditArea]:
        """The audit area a finding belongs to in this profile; None when it belongs to none."""
        wanted = definition.audit_area_id
        if wanted is None:
            return None
        wanted = wanted.upper()
        for result in self.areas:
            if result.area.id.upper() == wanted:
                return result.area
        return None

    @property
    def index(self) -> Optional[int]:
        """The index as the report shows it: None when too little could be assessed for a grade."""
        return None if self.posture.grade == "N/A" else self.posture.index

    @property
    def layout_minor(self) -> int:
        """The minor version of the layout (0 for "3.0", 1 for "3.1"); 0 when it cannot be read."""
        parts = self.schema_version.split(".")
        minor = parts[1] if len(parts) > 1 else "0"
        return int(minor) if minor.isascii() and minor.isdigit() else 0

    @property
    def outcome_specific_steps(self) -> bool:
        """From layout 3.1 on, the scanner writes mitigationSteps for the outcome (for a passed check, for example, "keep the state and
        watch for changes"); before, they were the remediation of the failure whatever the outcome."""
        return self.layout_minor >= 1

    def area_counts(self, area: AuditAreaResult) -> dict[str, int]:
        """The checks of an audit area by display status (DisplayStatus keys). Derived from the findings of the area (checkIds), so
        that the new statuses partial and nr are counted; when an id of the area has no finding, the counters of the file are used."""
        by_id: dict[str, Finding] = {}
        for f in self.findings:
            by_id.setdefault(f.definition.id.upper(), f)
        counts = {s: 0 for s in DisplayStatus.ORDER}
        ids = [i.upper() for i in area.check_ids]
        if not ids or any(i not in by_id for i in ids):
            counts.update({DisplayStatus.PASS: area.passed, DisplayStatus.WARN: area.warnings, DisplayStatus.FAIL: area.failed,
                           DisplayStatus.ACCEPTED: area.accepted, DisplayStatus.NOT_ASSESSABLE: area.not_assessed})
            return counts
        for i in ids:
            counts[by_id[i].status] += 1
        return counts


class PostureScoring:
    """The scoring functions the report needs (the grade table is part of the scoring model of the scanner)."""

    @staticmethod
    def grade(index: int) -> str:
        if index >= 90:
            return "A"
        if index >= 80:
            return "B"
        if index >= 70:
            return "C"
        if index >= 50:
            return "D"
        return "F"

    @staticmethod
    def weight(definition: FindingDefinition) -> Decimal:
        return definition.posture_weight


class Loc:
    """The language of the document that is rendered; set from metadata.language of the findings file."""

    _current: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("adsr_language", default=None)

    @classmethod
    def is_german(cls) -> bool:
        value = cls._current.get()
        return value is not None and value.lower() == "de"

    @staticmethod
    def t(text: str) -> str:
        return text

    @staticmethod
    def fragment(text: str) -> str:
        return text

    @classmethod
    @contextlib.contextmanager
    def use(cls, language: Optional[str]) -> Iterator[None]:
        token = cls._current.set(language)
        try:
            yield
        finally:
            cls._current.reset(token)
