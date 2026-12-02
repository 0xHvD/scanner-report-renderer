"""The texts of a findings file that belong to one scanner (`reportContent`, layout 3.4 of the AD-Security Scanner and 1.4 of the
Baseline-Security Scanner): the subject and claim of the cover, the closing line, the method chapter (steps, rating scale, notes,
identifiers), the collective notes, the note under the action plan and the label of the controls. The scanner writes them in the language of the file; the renderer
only shows them. Files of older layouts have no such block: the renderer then uses the texts it has always shown (see
`rendering/content.py` and `rendering/baseline_content.py`)."""

from __future__ import annotations

from dataclasses import dataclass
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
    )


def _text(obj: Any, key: str) -> str:
    value = obj.get(key) if isinstance(obj, dict) else None
    return value.strip() if isinstance(value, str) else ""


def _strings(obj: Any, key: str) -> tuple[str, ...]:
    value = obj.get(key) if isinstance(obj, dict) else None
    return tuple(v.strip() for v in value if isinstance(v, str) and v.strip()) if isinstance(value, list) else ()


def _objects(obj: Any, key: str) -> list[dict]:
    value = obj.get(key) if isinstance(obj, dict) else None
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []
