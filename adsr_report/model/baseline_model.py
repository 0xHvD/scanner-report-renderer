"""The model of the findings file of the local Baseline-Security Scanner (layout 1.x; docs/baseline-findings-contract.md).
One file describes one computer and exactly one baseline."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Sequence

from .report_content import ReportContent


class BaselineStatus:
    """The values of results[].status as the scanner writes them."""

    COMPLIANT = "Compliant"
    DEFAULT_COMPLIANT = "DefaultCompliant"
    DEVIATES = "Deviates"
    NOT_CONFIGURED = "NotConfigured"
    NOT_ASSESSABLE = "NotAssessable"
    ACCEPTED = "Accepted"
    MANUAL = "Manual"
    NOT_APPLICABLE = "NotApplicable"
    ALL = (COMPLIANT, DEFAULT_COMPLIANT, DEVIATES, NOT_CONFIGURED, NOT_ASSESSABLE, ACCEPTED, MANUAL, NOT_APPLICABLE)


class Display:
    """The status a document shows for a setting. The keys are the CSS classes of the status squares."""

    FAIL = "fail"                # Abweichung / Deviation
    NOT_CONFIGURED = "warn"      # Nicht konfiguriert / Not configured (nothing is set and the Windows default does not meet the baseline)
    MANUAL = "open"              # Manuell zu prüfen / Review by hand
    ACCEPTED = "acc"             # Risiko akzeptiert / Risk accepted
    NOT_ASSESSABLE = "na"        # Nicht bewertbar / Not assessable
    NOT_APPLICABLE = "nr"        # Nicht zutreffend / Not applicable
    PASS = "pass"                # Erfüllt / Met (also when the Windows default meets the baseline)

    #: The sort order of all lists: the most urgent first.
    ORDER = (FAIL, NOT_CONFIGURED, MANUAL, ACCEPTED, NOT_ASSESSABLE, NOT_APPLICABLE, PASS)
    #: Open: counts as a finding and goes into the work packages.
    OPEN = frozenset({FAIL, NOT_CONFIGURED})

    @staticmethod
    def rank(status: str) -> int:
        try:
            return Display.ORDER.index(status)
        except ValueError:
            return len(Display.ORDER)


_DISPLAY = {
    BaselineStatus.COMPLIANT: Display.PASS,
    BaselineStatus.DEFAULT_COMPLIANT: Display.PASS,
    BaselineStatus.DEVIATES: Display.FAIL,
    BaselineStatus.NOT_CONFIGURED: Display.NOT_CONFIGURED,
    BaselineStatus.NOT_ASSESSABLE: Display.NOT_ASSESSABLE,
    BaselineStatus.ACCEPTED: Display.ACCEPTED,
    BaselineStatus.MANUAL: Display.MANUAL,
    BaselineStatus.NOT_APPLICABLE: Display.NOT_APPLICABLE,
}


class Kind:
    """The values of implementation.kind (layout 1.1): how a setting is implemented."""

    GROUP_POLICY = "GroupPolicy"
    LOCAL_POLICY = "LocalPolicy"
    MDM = "Mdm"
    LOCAL_SETTING = "LocalSetting"
    DEFAULT = "Default"
    UNKNOWN = "Unknown"
    #: In the order the documents list them.
    ALL = (GROUP_POLICY, LOCAL_POLICY, MDM, LOCAL_SETTING, DEFAULT, UNKNOWN)


class Severity(enum.IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2


@dataclass(frozen=True)
class LayerRef:
    """A source of policy values: a Group Policy object, the local Group Policy or the local security policy."""

    kind: str          # domain-gpo, local-gpo, local-security-policy
    name: str
    id: Optional[str]
    link: Optional[str]
    precedence: int


@dataclass(frozen=True)
class OverriddenValue:
    layer: LayerRef
    value: str


@dataclass(frozen=True)
class Implementation:
    kind: str
    confidence: str    # confirmed, inferred
    basis: str
    layer: Optional[LayerRef]
    overridden: Sequence[OverriddenValue]
    note: str


@dataclass(frozen=True)
class SettingSource:
    collector: str
    path: str
    name: str
    type: str
    note: str


@dataclass(frozen=True)
class Explanation:
    title: str
    description: str
    why: str
    impact: str


@dataclass(frozen=True)
class BaselineResult:
    id: str
    cis_id: str
    profile: str
    area: str
    title: str
    severity: Severity
    status: str
    expected: str
    actual: str
    source: Optional[SettingSource]
    controls: Sequence[str]
    explanation: Optional[Explanation]
    #: None when the file has none: layout 1.0, or a setting that is not assessed (Manual, NotApplicable).
    implementation: Optional[Implementation]
    note: str
    #: What to do about the setting as the scanner wrote it (layout 1.4; "" when nothing has to be done); None in an older file.
    recommendation: Optional[str] = None

    @property
    def display(self) -> str:
        return _DISPLAY.get(self.status, Display.NOT_ASSESSABLE)

    @property
    def is_open(self) -> bool:
        """Deviates or NotConfigured: the setting does not meet the baseline."""
        return self.display in Display.OPEN

    @property
    def shown_title(self) -> str:
        """The title in the language of the file when the scanner translated it (explanation.title), else the English title of the catalog."""
        return self.explanation.title if self.explanation is not None and self.explanation.title.strip() else self.title


@dataclass(frozen=True)
class ByImplementation:
    """Counts of settings by implementation; informational, never part of the score."""

    group_policy: int = 0
    local_policy: int = 0
    mdm: int = 0
    local_setting: int = 0
    default: int = 0
    unknown: int = 0

    def get(self, kind: str) -> int:
        return {Kind.GROUP_POLICY: self.group_policy, Kind.LOCAL_POLICY: self.local_policy, Kind.MDM: self.mdm,
                Kind.LOCAL_SETTING: self.local_setting, Kind.DEFAULT: self.default, Kind.UNKNOWN: self.unknown}.get(kind, 0)

    @property
    def total(self) -> int:
        return self.group_policy + self.local_policy + self.mdm + self.local_setting + self.default + self.unknown


@dataclass(frozen=True)
class AreaSummary:
    name: str
    assessed: int
    compliant: int
    deviates: int
    compliance_percent: int
    by_implementation: Optional[ByImplementation]


@dataclass(frozen=True)
class BaselineSummary:
    total: int
    assessed: int
    compliant: int
    deviates: int
    not_configured: int
    default_compliant: int
    accepted: int
    manual: int
    not_assessable: int
    not_applicable: int
    compliance_percent: int
    weighted_compliance_percent: int
    coverage: int
    grade: str
    deviates_high: int
    deviates_medium: int
    deviates_low: int
    by_implementation: Optional[ByImplementation]


@dataclass(frozen=True)
class AppliedGpo:
    layer: LayerRef
    settings: int


@dataclass(frozen=True)
class PolicyInfo:
    """metadata.policy (layout 1.1): the sources of the policy values that the scanner could read on the computer."""

    readable: bool
    problem: str
    domain_joined: bool
    security_policy: str        # merged, localOnly, unavailable
    complete: bool
    mdm_enrolled: bool
    mdm_provider: str
    applied_gpos: Sequence[AppliedGpo]
    local_gpo_present: bool
    local_gpo_settings: int
    local_security_policy: bool


@dataclass(frozen=True)
class Baseline:
    id: str
    name: str
    source: str
    catalog_version: int
    #: False when the baseline was chosen although it is written for another system or role.
    fits_computer: bool
    level: int
    excluded_by_level: int
    excluded_by_role: int
    excluded_by_version: int
    summary: BaselineSummary
    areas: Sequence[AreaSummary]
    results: Sequence[BaselineResult]
    #: The text of the management summary as the scanner wrote it (baselines[].managementSummary.text, layout 1.2); "" in a file that has none.
    #: The renderer builds no text of its own.
    management_summary: str = ""


@dataclass(frozen=True)
class CollectorStat:
    collector: str
    read: int
    not_found: int
    failed: int


@dataclass(frozen=True)
class BaselineData:
    """One baseline findings file, read completely."""

    language: str
    schema_version: str
    tool_version: str
    started_at: datetime
    completed_at: datetime
    host_name: str
    host_domain: str
    host_joined: bool
    host_role: str              # workstation, member-server, domain-controller
    role_set_by_user: bool
    os_family: str
    os_caption: str
    os_edition: str
    os_build: str
    os_architecture: str
    level: int
    elevated: bool
    simulation: bool
    anonymized: bool
    installed_roles: Sequence[str]
    collection_warnings: Sequence[str]
    collectors: Sequence[CollectorStat]
    policy: Optional[PolicyInfo]
    baseline: Baseline
    #: The title of the documents (metadata.reportTitle, layout 1.2); for an older file the name of the scanner.
    report_title: str = ""
    #: metadata.tool.name: the name of the tool that wrote the file, for example "Baseline-Security Scanner".
    tool_name: str = ""
    #: metadata.tool.product (layout 1.3): the name of the whole project, for example "r-tec Security Scanner"; "" in an older file.
    tool_product: str = ""
    #: metadata.profileTitle (layout 1.4): the title of the run in the dashboard, for example "Baseline check · CIS ..."; "" in an older file.
    profile_title: str = ""
    #: reportContent (layout 1.4): the texts of the scanner for cover, closing page and method chapter; None in an older file.
    report_content: Optional[ReportContent] = None

    @property
    def tool_label(self) -> str:
        """The tool and its version as the file names them, for example "AD-Security Scanner v0.9.0" (cover, dashboard)."""
        return f"{self.tool_name} {self.tool_version}".strip()

    @property
    def product_line(self) -> str:
        """The project and the tool, for example "r-tec Security Scanner · AD-Security Scanner"; the tool alone in a file without a product."""
        return " · ".join(part for part in (self.tool_product, self.tool_name) if part)

    @property
    def layout_minor(self) -> int:
        parts = self.schema_version.split(".")
        minor = parts[1] if len(parts) > 1 else "0"
        return int(minor) if minor.isascii() and minor.isdigit() else 0

    @property
    def has_implementation(self) -> bool:
        """Whether the file says how the settings are implemented (layout 1.1)."""
        return any(r.implementation is not None for r in self.baseline.results)

    def counts(self) -> dict[str, int]:
        """The settings by display status (Display keys)."""
        counts = {s: 0 for s in Display.ORDER}
        for r in self.baseline.results:
            counts[r.display] += 1
        return counts
