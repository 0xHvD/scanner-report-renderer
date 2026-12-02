"""The texts of a findings file that belong to one scanner (`reportContent`, layout 3.4 of the AD-Security Scanner and 1.4 of the
Baseline-Security Scanner): the subject and claim of the cover, the closing line, the method chapter (steps, rating scale, notes,
identifiers), the collective notes, the note under the action plan, the label of the controls, the names of the run (profile, badge,
mode, file prefix), the leads of the chapters and the meaning of the values of the file (implementation, basis, roles ...). The scanner writes them in the language of the file; the renderer
only shows them. Files of older layouts have no such block: the renderer then uses the texts it has always shown (see
`rendering/content.py` and `rendering/baseline_content.py`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional


@dataclass(frozen=True)
class MethodStep:
    """One step of "How the check is performed"."""

    title: str
    text: str


@dataclass(frozen=True)
class ScaleEntry:
    """One line of the rating scale: the display status (the key of the renderer, also the CSS class) and what it means."""

    status: str
    text: str


@dataclass(frozen=True)
class IdentifierRow:
    """One row of the table of identifiers: a family of ids and what it means."""

    id: str
    meaning: str


@dataclass(frozen=True)
class GroupNote:
    """One note for a group of findings that could not be assessed for the same reason (reportContent.collectiveNotes)."""

    ids: tuple[str, ...]
    text: str


@dataclass(frozen=True)
class AttackPathTexts:
    """The texts of the attack path view (AD only): the heading, the lead, the name of the target (a step that reaches it), the name of an
    entry that every account has, and the notes when the analysis found nothing or did not run."""

    title: str = ""
    lead: str = ""
    target: str = ""
    broad_entry: str = ""
    none: str = ""
    not_run: str = ""


@dataclass(frozen=True)
class Hint:
    """A note on how the settings are implemented (baseline only); not rated."""

    key: str
    count: int
    text: str


@dataclass(frozen=True)
class ReportContent:
    """reportContent of a findings file. Every field may be empty: the renderer leaves out what has no text."""

    subject: str = ""
    claim: str = ""
    closing: str = ""
    method_title: str = ""
    steps: tuple[MethodStep, ...] = ()
    scale: tuple[ScaleEntry, ...] = ()
    notes: tuple[str, ...] = ()
    identifiers: tuple[IdentifierRow, ...] = ()
    identifier_notes: tuple[str, ...] = ()
    collective_notes: tuple[GroupNote, ...] = ()
    #: The note under the action plan (AD only), for example why the index does not change while critical findings are open.
    plan_note: str = ""
    #: The name of the controls framework of the settings (baseline only), for example "CIS Controls v8.1".
    controls_label: str = ""
    #: The name of the profile of the run (cover, dashboard), for example "Advanced" or "Baseline".
    profile: str = ""
    #: The badge of the dashboard, for example "Advanced Check" (shown in capitals).
    badge: str = ""
    #: How the run was made, for example "Live", "Passive (LDAP/SYSVOL)" or "Live · administrator".
    mode: str = ""
    #: The beginning of the names of the files exported from the dashboard, for example "AD-Security-Scanner-Advanced".
    file_prefix: str = ""
    #: The lead of the chapter on the areas and of the action plan.
    areas_lead: str = ""
    plan_lead: str = ""
    #: AD only: the first sentence of the lead of the manual review items and the texts of the attack paths.
    manual_review_lead: str = ""
    attack_paths: AttackPathTexts = field(default_factory=AttackPathTexts)
    #: Baseline only: the baseline as the cover names it, the titles and leads of the plan and the implementation, the warning on incomplete
    #: policy sources, the label of a setting met only by the default, and the meaning of the values of the file.
    baseline_label: str = ""
    plan_title: str = ""
    plan_teaser: str = ""
    implementation_lead: str = ""
    incomplete_sources_note: str = ""
    default_compliant_label: str = ""
    #: implementation.kind -> (label, explanation)
    implementation_kinds: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    #: implementation.basis -> text
    basis: Mapping[str, str] = field(default_factory=dict)
    #: metadata.host.role -> name
    roles: Mapping[str, str] = field(default_factory=dict)
    #: metadata.policy.securityPolicy -> text
    security_policy: Mapping[str, str] = field(default_factory=dict)
    #: byLevel, byRole, byVersion -> reason
    excluded_reasons: Mapping[str, str] = field(default_factory=dict)
    #: group of the work packages (gpo, override, area or an implementation kind) -> (title, goal)
    packages: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    hints: tuple[Hint, ...] = ()


def layout_at_least(schema_version: str, major: int, minor: int) -> bool:
    """True when metadata.schemaVersion ("3.4", "1.4") is at least major.minor; an unreadable version counts as older."""
    parts = (schema_version or "").split(".")
    try:
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0) >= (major, minor)
    except ValueError:
        return False


def parse_report_content(root: Any, statuses: Mapping[str, str]) -> Optional[ReportContent]:
    """Reads reportContent; None when the file has no such block. `statuses` maps the status names of the file (compared case-insensitively)
    to the display statuses of the renderer; a scale line with an unknown status is left out."""
    block = root.get("reportContent") if isinstance(root, dict) else None
    if not isinstance(block, dict):
        return None
    method = block.get("method") if isinstance(block.get("method"), dict) else {}
    paths = _mapping(block, "attackPaths")
    lookup = {k.lower(): v for k, v in statuses.items()}

    steps = tuple(MethodStep(_text(s, "title"), _text(s, "text")) for s in _objects(method, "steps"))
    scale = tuple(ScaleEntry(lookup[_text(s, "status").lower()], _text(s, "text")) for s in _objects(method, "scale")
                  if _text(s, "status").lower() in lookup)
    identifiers = tuple(IdentifierRow(_text(r, "id"), _text(r, "meaning")) for r in _objects(method, "identifiers"))
    groups = tuple(GroupNote(tuple(i for i in g.get("ids", []) if isinstance(i, str)), _text(g, "text")) for g in _objects(block, "collectiveNotes"))
    return ReportContent(
        subject=_text(block, "subject"),
        claim=_text(block, "claim"),
        closing=_text(block, "closing"),
        method_title=_text(method, "title"),
        steps=steps,
        scale=scale,
        notes=_strings(method, "notes"),
        identifiers=identifiers,
        identifier_notes=_strings(method, "identifierNotes"),
        collective_notes=tuple(g for g in groups if g.ids and g.text),
        plan_note=_text(block, "planNote"),
        controls_label=_text(block, "controlsLabel"),
        profile=_text(block, "profile"),
        badge=_text(block, "badge"),
        mode=_text(block, "mode"),
        file_prefix=_text(block, "filePrefix"),
        areas_lead=_text(block, "areasLead"),
        plan_lead=_text(block, "planLead"),
        manual_review_lead=_text(block, "manualReviewLead"),
        attack_paths=AttackPathTexts(*(_text(paths, k) for k in ("title", "lead", "target", "broadEntry", "none", "notRun"))),
        baseline_label=_text(block, "baselineLabel"),
        plan_title=_text(block, "planTitle"),
        plan_teaser=_text(block, "planTeaser"),
        implementation_lead=_text(block, "implementationLead"),
        incomplete_sources_note=_text(block, "incompleteSourcesNote"),
        default_compliant_label=_text(block, "defaultCompliantLabel"),
        implementation_kinds={k: (_text(v, "label"), _text(v, "text")) for k, v in _mapping(block, "implementationKinds").items() if isinstance(v, dict)},
        basis={k: v.strip() for k, v in _mapping(block, "basis").items() if isinstance(v, str)},
        roles={k: v.strip() for k, v in _mapping(block, "roles").items() if isinstance(v, str)},
        security_policy={k: v.strip() for k, v in _mapping(block, "securityPolicy").items() if isinstance(v, str)},
        excluded_reasons={k: v.strip() for k, v in _mapping(block, "excludedReasons").items() if isinstance(v, str)},
        packages={k: (_text(v, "title"), _text(v, "goal")) for k, v in _mapping(block, "packages").items() if isinstance(v, dict)},
        hints=tuple(Hint(_text(h, "key"), h["count"] if isinstance(h.get("count"), int) else 0, _text(h, "text"))
                    for h in _objects(block, "hints") if _text(h, "text")),
    )


def _mapping(obj: Any, key: str) -> dict:
    value = obj.get(key) if isinstance(obj, dict) else None
    return value if isinstance(value, dict) else {}


def _text(obj: Any, key: str) -> str:
    value = obj.get(key) if isinstance(obj, dict) else None
    return value.strip() if isinstance(value, str) else ""


def _strings(obj: Any, key: str) -> tuple[str, ...]:
    value = obj.get(key) if isinstance(obj, dict) else None
    return tuple(v.strip() for v in value if isinstance(v, str) and v.strip()) if isinstance(value, list) else ()


def _objects(obj: Any, key: str) -> list[dict]:
    value = obj.get(key) if isinstance(obj, dict) else None
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []
