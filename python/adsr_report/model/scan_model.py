"""The model of the renderer: exactly what the findings JSON of the scanner contains (docs/findings-contract.md)."""

from __future__ import annotations

import contextlib
import contextvars
import enum
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Iterator, Optional, Sequence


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
