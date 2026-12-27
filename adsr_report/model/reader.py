"""Reads a findings file into the internal model (document.py). A file of format 4.0 is read as it is; a file of an older layout (AD-Security
Scanner 3.x, Baseline-Security Scanner 1.x) is first turned into a document of format 4.0 by the legacy adapter. Every file is checked against the
schema of its own layout before (findings_schema.py)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Optional

from . import findings_schema, legacy_adapter
from .document import (
    Application,
    ActionPlan,
    Area,
    AttackPathTexts,
    DisplayStatus,
    Document,
    IdentifierRow,
    Item,
    Limitation,
    MethodStep,
    Note,
    Package,
    Phase,
    Rating,
    ReportContent,
    ReviewItem,
    ScaleEntry,
    Secondary,
    Target,
    Tool,
)

#: The major version of format 4.
SUPPORTED_MAJOR_VERSION = 4
#: The major versions of the older layouts that the legacy adapter turns into format 4.0: AD-Security Scanner 3.x, Baseline-Security Scanner 1.x.
LEGACY_MAJOR_VERSIONS = (legacy_adapter.AD_MAJOR_VERSION, legacy_adapter.BASELINE_MAJOR_VERSION)


class InvalidDataError(Exception):
    """The file is not a findings file of the scanner or has an unsupported version."""


def refuse_constant(name: str) -> Any:
    """NaN and Infinity are no JSON, although json.load takes them."""
    raise ValueError(f"{name} is not a JSON value")


def load(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8-sig") as stream:
            # parse_float=Decimal keeps the scale of numbers such as 9.0
            text = stream.read()
        root = json.loads(text, parse_float=Decimal, parse_constant=refuse_constant)
        return _without_lone_surrogates(root) if "\\ud" in text.lower() else root
    except (ValueError, RecursionError) as ex:
        raise InvalidDataError(f"'{path}' is not valid JSON: {ex}") from ex


def _without_lone_surrogates(value: Any) -> Any:
    """Half of a surrogate pair ("\\ud800") is valid in JSON, but no document can be written with it: it becomes the replacement character."""
    if isinstance(value, str):
        return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    if isinstance(value, list):
        return [_without_lone_surrogates(x) for x in value]
    if isinstance(value, dict):
        return {_without_lone_surrogates(k): _without_lone_surrogates(v) for k, v in value.items()}
    return value


def read_document(path: str) -> Document:
    """Reads a findings file of any scanner and layout the renderer knows."""
    return read_document_checked(path)[0]


def read_document_checked(path: str) -> tuple[Document, list[str]]:
    """Reads a findings file like read_document and checks it against the schema of its layout. The second value lists where the file departs from
    the schema; it is empty for a file that follows it and for a layout older than the schemas (3.3, 1.3 and before). A departure does not stop the
    reading: the reader takes defaults for what is missing."""
    root = load(path)
    try:
        document = parse_document(root)
    except (KeyError, TypeError, AttributeError) as ex:
        raise InvalidDataError(f"'{path}' is not a findings file of the r-tec Security Scanner: {ex}") from ex
    return document, findings_schema.document_violations(root)


def major_of(root: Any) -> Optional[int]:
    meta = root.get("metadata") if isinstance(root, dict) else None
    version = meta.get("schemaVersion") if isinstance(meta, dict) else None
    text = version.split(".")[0] if isinstance(version, str) else ""
    return int(text) if text.isascii() and text.isdigit() else None


def parse_document(root: Any) -> Document:
    """The document of a parsed findings file (the result of json.load with parse_float=Decimal)."""
    if not isinstance(root, dict) or not isinstance(root.get("metadata"), dict):
        raise InvalidDataError("The file has no 'metadata': it is not a findings file of the r-tec Security Scanner.")
    meta = root["metadata"]
    schema = meta.get("schemaVersion") if isinstance(meta.get("schemaVersion"), str) else "0"
    major = major_of(root)
    if major == SUPPORTED_MAJOR_VERSION:
        return parse(root)
    if findings_schema.is_baseline_document(root) and "baselines" in root:
        if major != legacy_adapter.BASELINE_MAJOR_VERSION:
            raise InvalidDataError(
                f"The baseline findings file has the layout version {schema}; this renderer reads format 4.x and the older layout "
                f"{legacy_adapter.BASELINE_MAJOR_VERSION}.x. Create the file again with a matching scanner.")
    elif "findings" in root:
        if major != legacy_adapter.AD_MAJOR_VERSION:
            raise InvalidDataError(
                f"The findings file has the layout version {schema}; this renderer reads format 4.x and the older layout "
                f"{legacy_adapter.AD_MAJOR_VERSION}.x. Create the file again with a matching scanner.")
    else:
        raise InvalidDataError(
            f"The file has the layout version {schema} and neither 'items' (format 4) nor 'findings' or 'baselines' (older layouts): it is not a "
            "findings file of the r-tec Security Scanner, or one of a version this renderer does not read.")
    try:
        converted = legacy_adapter.to_format_4(root)
    except legacy_adapter.LegacyFileError as ex:
        raise InvalidDataError(str(ex)) from ex
    return parse(converted, source_layout=schema)


# ------------------------------------------------------------------ format 4.0

def parse(root: dict, source_layout: Optional[str] = None) -> Document:
    meta = root["metadata"]
    if not isinstance(root.get("items"), list):
        raise InvalidDataError("The findings file of format 4 has no 'items'.")
    tool = _obj(meta, "tool")
    target = _obj(meta, "target")
    rating = _obj(root, "rating")
    collection = _obj(root, "collection")
    summary = _obj(root, "managementSummary")
    plan = _obj(root, "actionPlan")
    completed = _date(meta.get("completedAt"), "completedAt")
    return Document(
        schema_version=_str(meta, "schemaVersion") or "4.0",
        kind=_str(meta, "documentKind") or ("baseline" if any(_str(i, "kind") == "setting" for i in _objs(root, "items")) else "findings"),
        tool=Tool(_str(tool, "product"), _str(tool, "name"), _str(tool, "version") or "unknown"),
        report_title=_str(meta, "reportTitle") or _str(meta, "profileTitle"),
        profile_title=_str(meta, "profileTitle") or _str(meta, "reportTitle"),
        profile=_str(meta, "profile"),
        language=_str(meta, "language") or "en",
        started_at=_date(meta.get("startedAt"), "startedAt", completed),
        completed_at=completed,
        simulation=meta.get("simulation") is True,
        anonymized=meta.get("anonymized") is True,
        target=Target(_str(target, "kind"), _str(target, "name"), _str(target, "displayName") or _str(target, "name"),
                      _str(target, "domain"), _str(target, "forest")),
        management_summary=_str(summary, "text"),
        rating=_rating(rating),
        collection_warnings=tuple(_strings(collection, "warnings")),
        limitations=tuple(Limitation(_str(x, "key"), _str(x, "text"), _str(x, "banner"), tuple(_strings(x, "ids")))
                          for x in _objs(collection, "limitations") if _str(x, "text")),
        content=_content(_obj(root, "reportContent")),
        areas=tuple(_area(a) for a in _objs(root, "areas")),
        plan=ActionPlan(_int(plan, "scoreNow"), _str(plan, "note"), tuple(_phase(p) for p in _objs(plan, "phases"))),
        notes=tuple(Note(_str(n, "key"), _str(n, "text"), tuple(_strings(n, "ids")), _int(n, "count")) for n in _objs(root, "notes") if _str(n, "text")),
        items=tuple(_item(i) for i in _objs(root, "items")),
        scanner_data=_obj(root, "scannerData"),
        applications=tuple(_application(a) for a in _objs(root, "applicationBaselines") if _str(a, "id")),
        source_layout=source_layout or _str(meta, "schemaVersion") or "4.0",
    )


def _rating(rating: dict) -> Rating:
    return Rating(
        score=_int(rating, "score"),
        score_label=_str(rating, "scoreLabel"),
        grade=_str(rating, "grade") or "N/A",
        coverage=_int(rating, "coverage") or 0,
        counts={k: _int(_obj(rating, "counts"), k) or 0 for k in _COUNTS},
        fail_by_severity={k: _int(_obj(rating, "failBySeverity"), k) or 0 for k in ("critical", "high", "medium", "low", "info")},
        secondary=tuple(Secondary(_str(s, "key"), _str(s, "label"), s.get("value")) for s in _objs(rating, "secondary")),
    )


def _application(a: dict) -> Application:
    """An entry of applicationBaselines (an optional addition of format 4.0): Microsoft Office checked next to the baseline of the system."""
    rating = a.get("rating")
    return Application(
        id=_str(a, "id"), title=_str(a, "title") or _str(a, "id"), text=_str(a, "text"), installation=_obj(a, "installation"),
        assessed=a.get("assessed") is True, baseline=_obj(a, "baseline"), rating=_rating(rating) if isinstance(rating, dict) else None,
        areas=tuple(_area(x) for x in _objs(a, "areas")), items=tuple(_item(i) for i in _objs(a, "items")))


_COUNTS = ("total", "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable", "manualReview")


def _content(c: dict) -> ReportContent:
    method = _obj(c, "method")
    paths = _obj(c, "attackPaths")
    unrated = _obj(c, "unrated")
    return ReportContent(
        subject=_text(c, "subject"), claim=_text(c, "claim"), closing=_text(c, "closing"), profile=_text(c, "profile"), badge=_text(c, "badge"),
        mode=_text(c, "mode"), file_prefix=_text(c, "filePrefix"), areas_lead=_text(c, "areasLead"), plan_lead=_text(c, "planLead"),
        plan_title=_text(c, "planTitle"), plan_teaser=_text(c, "planTeaser"), manual_review_lead=_text(c, "manualReviewLead"),
        controls_label=_text(c, "controlsLabel"), no_open_items=_text(c, "noOpenItems"), unrated_label=_text(unrated, "label"),
        unrated_tip=_text(unrated, "tip"), method_title=_text(method, "title"),
        steps=tuple(MethodStep(_text(s, "title"), _text(s, "text")) for s in _objs(method, "steps")),
        scale=tuple(ScaleEntry(_text(s, "status"), _text(s, "label"), _text(s, "text")) for s in _objs(method, "scale") if _text(s, "status")),
        notes=tuple(x.strip() for x in _strings(method, "notes") if x.strip()),
        identifiers=tuple(IdentifierRow(_text(r, "id"), _text(r, "meaning")) for r in _objs(method, "identifiers")),
        identifier_notes=tuple(x.strip() for x in _strings(method, "identifierNotes") if x.strip()),
        status_labels={k: v.strip() for k, v in _obj(c, "statusLabels").items() if isinstance(v, str) and v.strip()},
        partial_note=_text(_obj(c, "assessmentNotes"), "partial"),
        attack_paths=AttackPathTexts(*(_text(paths, k) for k in ("title", "lead", "target", "broadEntry", "none", "notRun"))),
        baseline_label=_text(c, "baselineLabel"),
        implementation_lead=_text(c, "implementationLead"),
        implementation_kinds={k: (_text(v, "label"), _text(v, "text")) for k, v in _obj(c, "implementationKinds").items() if isinstance(v, dict)},
        basis={k: v.strip() for k, v in _obj(c, "basis").items() if isinstance(v, str)},
        roles={k: v.strip() for k, v in _obj(c, "roles").items() if isinstance(v, str)},
        security_policy={k: v.strip() for k, v in _obj(c, "securityPolicy").items() if isinstance(v, str)},
        excluded_reasons={k: v.strip() for k, v in _obj(c, "excludedReasons").items() if isinstance(v, str)},
    )


def _area(a: dict) -> Area:
    known = {"id", "order", "title", "shortTitle", "summary", "status", "score", "grade", "counts", "itemIds", "openItemIds", "manualReview"}
    return Area(
        id=_str(a, "id"), order=_int(a, "order") or 0, title=_str(a, "title"), short_title=_str(a, "shortTitle") or _str(a, "title"),
        summary=_str(a, "summary"), status=_str(a, "status") or "notAssessed", score=_int(a, "score"),
        grade=_str(a, "grade") or None, counts={k: _int(_obj(a, "counts"), k) or 0 for k in _COUNTS},
        item_ids=tuple(_strings(a, "itemIds")), open_item_ids=tuple(_strings(a, "openItemIds")),
        manual_review=tuple(ReviewItem(_str(m, "id"), _str(m, "title"), _str(m, "text")) for m in _objs(a, "manualReview") if _str(m, "title")),
        extra={k: v for k, v in a.items() if k not in known},
    )


def _phase(p: dict) -> Phase:
    return Phase(_int(p, "number") or 0, _str(p, "title"), _str(p, "when"), _int(p, "scoreAfter"), tuple(
        Package(_str(k, "id"), _str(k, "title"), _str(k, "goal"), _str(k, "owner"), _str(k, "effort"), _int(k, "fail") or 0, _int(k, "objects") or 0,
                _int(k, "scoreBefore"), _int(k, "scoreAfter"), tuple(_strings(k, "itemIds")),
                k.get("gpo") if isinstance(k.get("gpo"), dict) else None)
        for k in _objs(p, "packages")))


def _item(i: dict) -> Item:
    kind = _str(i, "kind") or ("setting" if isinstance(i.get("setting"), dict) else "check")
    # the status becomes a CSS class of the documents: only the values of the format are taken
    display = _str(i, "displayStatus")
    if display not in DisplayStatus.SCALE:
        display = DisplayStatus.NOT_ASSESSABLE
    data = i.get(kind) if isinstance(i.get(kind), dict) else {}
    return Item(
        id=_str(i, "id"), kind=kind, title=_str(i, "title"), area=_str(i, "area"), areas=tuple(_strings(i, "areas")),
        severity=(_str(i, "severity") or "low").lower(), status=_str(i, "status"), display_status=display,
        summary=_str(i, "summary"), description=_str(i, "description"), recommendation=_str(i, "recommendation"),
        controls=tuple(_strings(i, "controls")), data=data)


# ------------------------------------------------------------------ helpers

def _date(value: Any, name: str, fallback: Optional[datetime] = None) -> datetime:
    if not isinstance(value, str):
        return fallback if fallback is not None else datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # the scanner writes up to 7 fractional digits, without trailing zeros; Python 3.10 reads only 3 or 6
    text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        return datetime.fromisoformat(text)
    except ValueError as ex:
        raise InvalidDataError(f"'metadata.{name}' is not a valid date: '{value}'") from ex


def _obj(e: Any, name: str) -> dict:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, dict) else {}


def _objs(e: Any, name: str) -> list[dict]:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _str(e: Any, name: str) -> str:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, str) else ""


def _text(e: Any, name: str) -> str:
    return _str(e, name).strip()


def _strings(e: Any, name: str) -> list[str]:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _int(e: Any, name: str) -> Optional[int]:
    v = e.get(name) if isinstance(e, dict) else None
    if isinstance(v, bool) or not isinstance(v, (int, Decimal)):
        return None
    if isinstance(v, Decimal) or not (-2**31 <= v < 2**31):
        raise InvalidDataError(f"'{name}' must be an integer, found {v}.")
    return v
