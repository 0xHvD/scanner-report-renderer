"""The internal model of the renderer: one findings document of format 4.0 (resources/findings.schema.json), whatever scanner wrote it.

A file of format 4.0 is read as it is (reader.py). A file of an older layout (AD-Security Scanner 3.x, Baseline-Security Scanner 1.x) is first turned
into a document of format 4.0 (legacy_adapter.py) and then read the same way. The documents are drawn from this model only: there is one render path.

The core (metadata, rating, collection, reportContent, areas, actionPlan, notes, items) is typed. The parts of one scanner (items[].check,
items[].setting, scannerData) stay as the dictionaries of the file: only the module of that scanner reads them (rendering/ad_attack_paths.py,
rendering/baseline_implementation.py)."""

from __future__ import annotations

import contextlib
import contextvars
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator, Mapping, Optional, Sequence


class DisplayStatus:
    """The status a document shows for an entry (items[].displayStatus). The names are also the CSS classes of the status squares. An automated
    result is only met or not met; there is no third rating."""

    PASS = "pass"
    FAIL = "fail"
    ACCEPTED = "accepted"
    MANUAL = "manual"
    NOT_ASSESSABLE = "notAssessable"
    NOT_APPLICABLE = "notApplicable"

    #: The order of the rating scale and of the counters.
    SCALE = (PASS, FAIL, ACCEPTED, MANUAL, NOT_ASSESSABLE, NOT_APPLICABLE)
    #: The sort order of all lists: the most urgent first.
    ORDER = (FAIL, ACCEPTED, MANUAL, NOT_ASSESSABLE, NOT_APPLICABLE, PASS)
    #: Statuses whose severity is not rated (shown greyed out, never counted by severity).
    UNRATED = frozenset({NOT_ASSESSABLE, NOT_APPLICABLE})

    @staticmethod
    def rank(status: str) -> int:
        try:
            return DisplayStatus.ORDER.index(status)
        except ValueError:
            return len(DisplayStatus.ORDER)


class Severity:
    """The values of items[].severity (lower case) in the order of their weight."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    ORDER = (CRITICAL, HIGH, MEDIUM, LOW, INFO)

    @staticmethod
    def rank(severity: str) -> int:
        """critical 4 ... info 0."""
        try:
            return len(Severity.ORDER) - 1 - Severity.ORDER.index(severity)
        except ValueError:
            return 0


class DocumentKind:
    FINDINGS = "findings"
    BASELINE = "baseline"


@dataclass(frozen=True)
class Tool:
    product: str
    name: str
    version: str


@dataclass(frozen=True)
class Target:
    """What was checked: a domain (AD) or a computer (baseline)."""

    kind: str
    name: str
    display_name: str
    domain: str = ""
    forest: str = ""


@dataclass(frozen=True)
class Secondary:
    key: str
    label: str
    value: Any


@dataclass(frozen=True)
class Rating:
    score: Optional[int]
    score_label: str
    grade: str
    coverage: int
    #: total, pass, fail, accepted, manual, notAssessable, notApplicable, manualReview
    counts: Mapping[str, int]
    #: critical, high, medium, low, info: the entries with displayStatus fail
    fail_by_severity: Mapping[str, int]
    secondary: Sequence[Secondary] = ()

    @property
    def shown_score(self) -> Optional[int]:
        """The score as the documents show it: None when there is none or too little could be assessed for a grade."""
        return None if self.grade == "N/A" else self.score


@dataclass(frozen=True)
class Limitation:
    """A limit of the run as a whole (collection.limitations): the text, the short form of the dashboard banner and the entries it is about."""

    key: str
    text: str
    banner: str = ""
    ids: Sequence[str] = ()


@dataclass(frozen=True)
class MethodStep:
    title: str
    text: str


@dataclass(frozen=True)
class ScaleEntry:
    """One line of the rating scale: a display status, its label and what it means."""

    status: str
    label: str
    text: str


@dataclass(frozen=True)
class IdentifierRow:
    id: str
    meaning: str


@dataclass(frozen=True)
class AttackPathTexts:
    """The texts of the attack paths (AD-Security Scanner)."""

    title: str = ""
    lead: str = ""
    target: str = ""
    broad_entry: str = ""
    none: str = ""
    not_run: str = ""


@dataclass(frozen=True)
class ReportContent:
    """reportContent: the texts of the scanner in the language of the file. The renderer shows them and writes none of its own (see W3)."""

    subject: str = ""
    claim: str = ""
    closing: str = ""
    profile: str = ""
    badge: str = ""
    mode: str = ""
    file_prefix: str = ""
    areas_lead: str = ""
    plan_lead: str = ""
    plan_title: str = ""
    plan_teaser: str = ""
    manual_review_lead: str = ""
    controls_label: str = ""
    no_open_items: str = ""
    unrated_label: str = ""
    unrated_tip: str = ""
    method_title: str = ""
    steps: tuple[MethodStep, ...] = ()
    scale: tuple[ScaleEntry, ...] = ()
    notes: tuple[str, ...] = ()
    identifiers: tuple[IdentifierRow, ...] = ()
    identifier_notes: tuple[str, ...] = ()
    #: status of the scanner -> label, only where it differs from the label of the scale (baseline: Compliant, DefaultCompliant, Deviates, NotConfigured)
    status_labels: Mapping[str, str] = field(default_factory=dict)
    #: AD: assessmentNotes.partial, the note on a partly assessable check ("nur teilweise bewertbar")
    partial_note: str = ""
    attack_paths: AttackPathTexts = field(default_factory=AttackPathTexts)
    #: baseline: the name of the baseline on the cover, the lead of the implementation chapter and the meaning of the values of the file
    baseline_label: str = ""
    implementation_lead: str = ""
    implementation_kinds: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    basis: Mapping[str, str] = field(default_factory=dict)
    roles: Mapping[str, str] = field(default_factory=dict)
    security_policy: Mapping[str, str] = field(default_factory=dict)
    excluded_reasons: Mapping[str, str] = field(default_factory=dict)

    def scale_label(self, status: str) -> str:
        return next((e.label for e in self.scale if e.status == status), "")


@dataclass(frozen=True)
class ReviewItem:
    """A manual review item of an area: a stable id, the short item and, optionally, what to check."""

    id: str
    title: str
    text: str = ""


@dataclass(frozen=True)
class Area:
    id: str
    order: int
    title: str
    short_title: str
    summary: str
    #: pass, fail or notAssessed
    status: str
    score: Optional[int]
    grade: Optional[str]
    counts: Mapping[str, int]
    item_ids: Sequence[str]
    open_item_ids: Sequence[str]
    manual_review: Sequence[ReviewItem] = ()
    #: the fields of a scanner (AD: profiles; baseline: byImplementation)
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def status_css(self) -> str:
        """The class of the status square: notAssessed is shown like a not assessable entry."""
        return DisplayStatus.NOT_ASSESSABLE if self.status not in (DisplayStatus.PASS, DisplayStatus.FAIL) else self.status


@dataclass(frozen=True)
class Package:
    id: str
    title: str
    goal: str
    owner: str
    effort: str
    fail: int
    objects: int
    score_before: Optional[int]
    score_after: Optional[int]
    item_ids: Sequence[str]
    #: baseline: the Group Policy object of the package {name, id, link}; None otherwise
    gpo: Optional[Mapping[str, Any]] = None


@dataclass(frozen=True)
class Phase:
    number: int
    title: str
    when: str
    score_after: Optional[int]
    packages: Sequence[Package]


@dataclass(frozen=True)
class ActionPlan:
    score_now: Optional[int]
    note: str
    phases: Sequence[Phase]

    @property
    def packages(self) -> list[tuple[Phase, int, Package]]:
        """Every package with its phase and its number within the phase (1, 2 ...)."""
        return [(p, i + 1, k) for p in self.phases for i, k in enumerate(p.packages)]


@dataclass(frozen=True)
class Note:
    """A note of the scanner on a group of entries (AD: a collective note; baseline: a hint on how the settings are implemented). Not rated."""

    key: str
    text: str
    ids: Sequence[str] = ()
    count: Optional[int] = None


@dataclass(frozen=True)
class Item:
    """One entry: a check (AD) or a setting (baseline)."""

    id: str
    kind: str
    title: str
    area: str
    areas: Sequence[str]
    #: lower case: critical, high, medium, low, info
    severity: str
    #: the status of the scanner: the outcome (AD) or the status of the setting (baseline)
    status: str
    display_status: str
    summary: str
    description: str
    recommendation: str
    controls: Sequence[str]
    #: items[].check or items[].setting as written in the file
    data: Mapping[str, Any] = field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        return Severity.rank(self.severity)

    @property
    def is_open(self) -> bool:
        """Not met: an open entry that counts by severity and goes into the action plan."""
        return self.display_status == DisplayStatus.FAIL

    @property
    def is_rated(self) -> bool:
        return self.display_status not in DisplayStatus.UNRATED


@dataclass(frozen=True)
class ReportOptions:
    """What the person who renders adds to the findings: the name of the customer and the author on the cover."""

    customer: Optional[str] = None
    author: Optional[str] = None


@dataclass(frozen=True)
class Document:
    """One findings document of format 4.0, read completely."""

    schema_version: str
    kind: str
    tool: Tool
    report_title: str
    profile_title: str
    profile: str
    language: str
    started_at: datetime
    completed_at: datetime
    simulation: bool
    anonymized: bool
    target: Target
    management_summary: str
    rating: Rating
    collection_warnings: Sequence[str]
    limitations: Sequence[Limitation]
    content: ReportContent
    areas: Sequence[Area]
    plan: ActionPlan
    notes: Sequence[Note]
    items: Sequence[Item]
    scanner_data: Mapping[str, Any] = field(default_factory=dict)
    #: applications checked in addition to the baseline of the operating system (applicationBaselines, Baseline-Security Scanner): Microsoft Office
    applications: Sequence["Application"] = ()
    #: the layout of the file as it was read: "4.0", or the layout of an older file that the legacy adapter turned into 4.0 ("3.4", "1.3" ...)
    source_layout: str = "4.0"

    @property
    def german(self) -> bool:
        return self.language.lower() == "de"

    @property
    def is_baseline(self) -> bool:
        return self.kind == DocumentKind.BASELINE

    @property
    def tool_label(self) -> str:
        """The tool and its version, for example "AD-Security Scanner v0.9.0" (cover, dashboard)."""
        return f"{self.tool.name} {self.tool.version}".strip()

    @property
    def product_line(self) -> str:
        """The project and the tool, for example "r-tec Security Scanner · AD-Security Scanner"; the tool alone without a product."""
        return " · ".join(part for part in (self.tool.product, self.tool.name) if part)

    def item(self, item_id: str) -> Optional[Item]:
        return self._by_id().get(item_id.upper())

    def _by_id(self) -> dict[str, Item]:
        cache = self.__dict__.get("_items_by_id")
        if cache is None:
            cache = {}
            for i in self.items:
                cache.setdefault(i.id.upper(), i)
            object.__setattr__(self, "_items_by_id", cache)
        return cache

    def area(self, area_id: str) -> Optional[Area]:
        return next((a for a in self.areas if a.id.upper() == (area_id or "").upper()), None)

    def items_of(self, area: Area) -> list[Item]:
        """The entries of an area in the order of the file (itemIds); ids without an entry are left out."""
        return [i for i in (self.item(x) for x in area.item_ids) if i is not None]

    def limitation(self, key: str) -> Optional[Limitation]:
        return next((x for x in self.limitations if x.key == key), None)

    def status_label(self, item: Item) -> str:
        """The label of the status of an entry: the label of the scanner for its own status (statusLabels), else the label of its display status in
        the scale."""
        return self.content.status_labels.get(item.status) or self.content.scale_label(item.display_status) or item.display_status

    @property
    def manual_review(self) -> list[tuple[Area, ReviewItem]]:
        return [(a, m) for a in self.areas for m in a.manual_review]


@dataclass(frozen=True)
class Application:
    """An application checked in addition to the baseline of the operating system (applicationBaselines[]): what was found, the baseline, the
    rating, the areas (for Office the products of the benchmark) and the entries. Its entries are not part of Document.items."""

    id: str
    title: str
    text: str
    installation: Mapping[str, Any]
    assessed: bool
    baseline: Mapping[str, Any]
    rating: Optional[Rating]
    areas: Sequence[Area]
    items: Sequence[Item]

    @property
    def areas_are_products(self) -> bool:
        """The areas of the Office benchmark are its products (Microsoft Excel, Microsoft Word ...); those of other benchmarks are sections."""
        return self.id == "microsoft-office"

    def items_of(self, area: Area) -> list[Item]:
        by_id = {i.id.upper(): i for i in self.items}
        return [by_id[x.upper()] for x in area.item_ids if x.upper() in by_id]


class Loc:
    """The language of the document that is rendered (metadata.language)."""

    _current: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("adsr_language", default=None)

    @classmethod
    def is_german(cls) -> bool:
        value = cls._current.get()
        return value is not None and value.lower() == "de"

    @classmethod
    @contextlib.contextmanager
    def use(cls, language: Optional[str]) -> Iterator[None]:
        token = cls._current.set(language)
        try:
            yield
        finally:
            cls._current.reset(token)


def layout_at_least(schema_version: str, major: int, minor: int) -> bool:
    """True when metadata.schemaVersion ("3.4", "1.4") is at least major.minor; an unreadable version counts as older."""
    parts = (schema_version or "").split(".")
    try:
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0) >= (major, minor)
    except ValueError:
        return False
