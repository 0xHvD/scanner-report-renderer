"""Reads a findings file of the scanner (schema 3.x) into ScanData."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Optional

from . import findings_schema
from .baseline_model import BaselineData
from .report_content import layout_at_least, parse_report_content
from .baseline_reader import InvalidBaselineDataError, is_baseline_document, parse_baseline
from .scan_model import (
    ActionPlan,
    Assessment,
    AttackPath,
    AttackPathStep,
    AuditArea,
    AuditAreaResult,
    AuditText,
    CheckOutcome,
    CheckSeverity,
    DisplayStatus,
    Finding,
    FindingDefinition,
    FindingTable,
    PlanPackage,
    PlanPhase,
    PostureScore,
    ScanData,
    ScanProfile,
)

#: The major version of the file layout the renderer understands.
SUPPORTED_MAJOR_VERSION = 3

#: The status names of reportContent.method.scale and the display status each one shows.
_SCALE_STATUSES = {
    "pass": DisplayStatus.PASS, "warn": DisplayStatus.WARN, "fail": DisplayStatus.FAIL, "accepted": DisplayStatus.ACCEPTED,
    "partial": DisplayStatus.PARTIAL, "notAssessable": DisplayStatus.NOT_ASSESSABLE, "notApplicable": DisplayStatus.NOT_APPLICABLE,
}


class InvalidDataError(Exception):
    """The file is not a findings file of the scanner or has an unsupported version."""


def _load(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8-sig") as stream:
            # parse_float=Decimal keeps the scale of numbers such as 9.0
            return json.load(stream, parse_float=Decimal)
    except (json.JSONDecodeError, UnicodeDecodeError) as ex:
        raise InvalidDataError(f"'{path}' is not valid JSON: {ex}") from ex


def read(path: str) -> ScanData:
    """Reads a findings file of the Active Directory scanner (Basic or Advanced, layout 3.x)."""
    document = _load(path)
    try:
        return parse(document)
    except KeyError as ex:
        raise InvalidDataError(f"'{path}' is not a findings file of the r-tec Security Scanner: {ex}") from ex


def read_document(path: str) -> "ScanData | BaselineData":
    """Reads a findings file of either scanner: the Active Directory scanner (ScanData) or the local baseline scanner (BaselineData)."""
    return _read_document(path)[1]


def read_document_checked(path: str) -> "tuple[ScanData | BaselineData, list[str]]":
    """Reads a findings file of either scanner like read_document and checks it against the schema (findings.schema.json). The second
    value lists where the file departs from the schema; it is empty for a file that follows it and for a layout older than the schema
    (3.3, 1.3 and before). A departure does not stop the reading: the reader takes defaults for what is missing."""
    document, data = _read_document(path)
    return data, findings_schema.document_violations(document)


def _read_document(path: str) -> "tuple[Any, ScanData | BaselineData]":
    document = _load(path)
    try:
        return document, parse_document(document)
    except KeyError as ex:
        raise InvalidDataError(f"'{path}' is not a findings file of the r-tec Security Scanner: {ex}") from ex


def parse_document(root: Any) -> "ScanData | BaselineData":
    """Tells the two kinds of file apart by their content: `baselines` is the baseline scanner, `findings` the Active Directory scanner."""
    if is_baseline_document(root):
        try:
            return parse_baseline(root)
        except InvalidBaselineDataError as ex:
            raise InvalidDataError(str(ex)) from ex
    return parse(root)


def parse(root: Any) -> ScanData:
    if not isinstance(root, dict) or "metadata" not in root or "findings" not in root:
        raise InvalidDataError("The file has no 'metadata' and 'findings' (Active Directory scanner) and no 'baselines' (baseline scanner): it is not a findings file of the r-tec Security Scanner.")
    meta = root["metadata"]
    findings = root["findings"]

    schema = _str(meta, "schemaVersion") or "0"
    major_text = schema.split(".")[0]
    if not (major_text.isascii() and major_text.isdigit()) or int(major_text) != SUPPORTED_MAJOR_VERSION:
        raise InvalidDataError(
            f"The findings file has the layout version {schema}; this renderer reads version {SUPPORTED_MAJOR_VERSION}.x. "
            "Create the file again with a matching scanner.")

    profile = ScanProfile.BASIC if (_str(meta, "profile") or "").lower() == "basic" else ScanProfile.ADVANCED
    posture = root["posture"]
    areas = [_area(a) for a in root["auditAreas"]]
    plan = root["actionPlan"]

    tool = meta["tool"]
    version = tool.get("version") if isinstance(tool, dict) else None
    tool_name = tool.get("name") if isinstance(tool, dict) else None
    tool_product = tool.get("product") if isinstance(tool, dict) else None
    summary = root.get("managementSummary")
    # from layout 3.4 on every name comes from the file; an older file without profileTitle gets the names of the AD-Security Scanner
    legacy_title = "" if layout_at_least(schema, 3, 4) else ("Basic AD Security Check" if profile is ScanProfile.BASIC else "Advanced AD Security Check")
    profile_title = _str(meta, "profileTitle") or legacy_title

    return ScanData(
        language=_str(meta, "language") or "en",
        profile=profile,
        profile_title=profile_title,
        domain=_str(meta, "domain") or "",
        completed_at=_completed_at(meta.get("completedAt")),
        tool_version=version if isinstance(version, str) else "unknown",
        simulation=_bool(meta, "simulation"),
        passive=_bool(meta, "passiveMode"),
        posture=PostureScore(_int(posture, "index") or 0, _str(posture, "grade") or "N/A", _int(posture, "coverage") or 0),
        collection_warnings=_strings(meta, "collectionWarnings"),
        areas=areas,
        findings=[_finding(f) for f in findings],
        plan=ActionPlan(_int(plan, "indexNow") or 0, [_phase(p) for p in plan["phases"]]),
        schema_version=schema,
        management_summary=(_str(summary, "text") or "").strip() if isinstance(summary, dict) else "",
        report_title=_str(meta, "reportTitle") or profile_title,
        tool_name=tool_name if isinstance(tool_name, str) else "",
        tool_product=tool_product.strip() if isinstance(tool_product, str) else "",
        report_content=parse_report_content(root, _SCALE_STATUSES),
    )


def _completed_at(value: Any) -> datetime:
    if not isinstance(value, str):
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # the scanner writes up to 7 fractional digits, Python reads at most 6
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        return datetime.fromisoformat(text)
    except ValueError as ex:
        raise InvalidDataError(f"'metadata.completedAt' is not a valid date: '{value}'") from ex


def _profile(name: str) -> ScanProfile:
    return ScanProfile.BASIC if name.lower() == "basic" else ScanProfile.ADVANCED


def _area(a: dict) -> AuditAreaResult:
    manual = a.get("manualReview")
    return AuditAreaResult(
        AuditArea(
            _str(a, "id") or "",
            _int(a, "order") or 0,
            _text(a["title"]),
            _text(a["shortTitle"]) if "shortTitle" in a else _text(a["title"]),
            _text(a["summary"]),
            [_profile(p) for p in _strings(a, "profiles")],
            [_text(m) for m in manual] if isinstance(manual, list) else []),
        _str(a, "status") or "na",
        _int(a, "index"),
        _int(a, "checks") or 0,
        _int(a, "assessed") or 0,
        _int(a, "passed") or 0,
        _int(a, "failed") or 0,
        _int(a, "warnings") or 0,
        _int(a, "accepted") or 0,
        _int(a, "notAssessed") or 0,
        _strings(a, "checkIds"))


_SEVERITIES = {s.name.lower(): s for s in CheckSeverity}
_OUTCOMES = {"pass": CheckOutcome.PASS, "warning": CheckOutcome.WARNING, "fail": CheckOutcome.FAIL,
             "notapplicable": CheckOutcome.NOT_APPLICABLE, "error": CheckOutcome.ERROR, "accepted": CheckOutcome.ACCEPTED}


def _finding(f: dict) -> Finding:
    severity = _SEVERITIES.get((_str(f, "severity") or "").lower(), CheckSeverity.LOW)
    outcome = _OUTCOMES.get((_str(f, "outcome") or "").lower(), CheckOutcome.ERROR)
    definition = FindingDefinition(
        _str(f, "id") or "",
        _str(f, "title") or "",
        _str(f, "category") or "",
        severity,
        _dec(f, "cvssScore"),
        _dec(f, "postureWeight"),
        _str(f, "riskAndImpact") or "",
        _str(f, "mitigationGuidance") or "",
        _strings(f, "additionalReferences"),
        _strings(f, "mitreAttackTechniques"),
        _str(f, "auditArea"),
        _strings(f, "auditAreas"))

    paths: list[AttackPath] = []
    data = f.get("data")
    if isinstance(data, dict) and isinstance(data.get("attackPaths"), list):
        for p in data["attackPaths"]:
            steps = [AttackPathStep(_str(x, "from") or "", _str(x, "fromKind") or "", _str(x, "relation") or "",
                                    _str(x, "to") or "", _str(x, "toKind") or "") for x in p["steps"]]
            paths.append(AttackPath(_str(p, "entry") or "", _str(p, "entryKind") or "", _int(p, "length") or 0, steps,
                                    _int(p, "exposedUsers") or 0))

    return Finding(
        definition,
        outcome,
        _str(f, "summary") or "",
        _str(f, "mitigationSteps") or "",
        _str(f, "technicalBackground") or "",
        _str(f, "referenceUrl") or "",
        _int(f, "affectedCount") or 0,
        _strings(f, "details"),
        paths,
        collection_note=_str(f, "collectionNote") or "",
        assessment=_ASSESSMENTS.get((_str(f, "assessment") or "").lower()),
        table=_table(f.get("table")),
        extended_description=_str(f, "extendedDescription") or "")


#: The values of findings[].assessment (layout 3.1), compared case-insensitively; anything else is read as "not stated".
_ASSESSMENTS = {a.lower(): a for a in Assessment.ALL}


def _table(value: Any) -> Optional[FindingTable]:
    """findings[].table: { "columns": [...], "rows": [[...], ...] }. None without columns; every row is cut or padded to the columns."""
    if not isinstance(value, dict) or not isinstance(value.get("columns"), list) or not value["columns"]:
        return None
    columns = [_cell(c) for c in value["columns"]]
    rows: list[list[str]] = []
    for row in value.get("rows") if isinstance(value.get("rows"), list) else []:
        if isinstance(row, list):
            cells = [_cell(c) for c in row[: len(columns)]]
            rows.append(cells + [""] * (len(columns) - len(cells)))
    return FindingTable(columns, rows)


def _cell(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if _is_number(value):
        return str(value)
    return json.dumps(value, ensure_ascii=False, default=str)


def _phase(p: dict) -> PlanPhase:
    return PlanPhase(
        _int(p, "number") or 0,
        _str(p, "title") or "",
        _str(p, "when") or "",
        _int(p, "indexAfter") or 0,
        [PlanPackage(
            _str(k, "id") or "",
            _str(k, "title") or "",
            _str(k, "goal") or "",
            _str(k, "owner") or "",
            _str(k, "effort") or "",
            _int(k, "failed") or 0,
            _int(k, "warnings") or 0,
            _int(k, "objects") or 0,
            _int(k, "indexBefore") or 0,
            _int(k, "indexAfter") or 0,
            _strings(k, "findings")) for k in p["packages"]])


def _text(e: dict) -> AuditText:
    return AuditText(_str(e, "de") or "", _str(e, "en") or "")


def _str(e: dict, name: str) -> Optional[str]:
    v = e.get(name)
    return v if isinstance(v, str) else None


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, Decimal)) and not isinstance(v, bool)


def _int(e: dict, name: str) -> Optional[int]:
    v = e.get(name)
    if not _is_number(v):
        return None
    if isinstance(v, Decimal) or not (-2**31 <= v < 2**31):
        raise InvalidDataError(f"'{name}' must be an integer, found {v}.")
    return v


def _dec(e: dict, name: str) -> Decimal:
    v = e.get(name)
    return Decimal(v) if _is_number(v) else Decimal(0)


def _bool(e: dict, name: str) -> bool:
    return e.get(name) is True


def _strings(e: dict, name: str) -> list[str]:
    v = e.get(name)
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
