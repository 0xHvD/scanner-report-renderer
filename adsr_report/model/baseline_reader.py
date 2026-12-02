"""Reads a findings file of the baseline scanner (layout 1.x) into BaselineData."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from .baseline_model import (
    AppliedGpo,
    AreaSummary,
    Baseline,
    BaselineData,
    BaselineResult,
    BaselineStatus,
    BaselineSummary,
    ByImplementation,
    CollectorStat,
    Display,
    Explanation,
    Implementation,
    LayerRef,
    OverriddenValue,
    PolicyInfo,
    SettingSource,
    Severity,
)
from . import findings_schema
from .report_content import parse_report_content

#: The major version of the baseline file layout the renderer understands.
SUPPORTED_BASELINE_MAJOR_VERSION = 1


class InvalidBaselineDataError(Exception):
    """The file is not a findings file of the baseline scanner or has an unsupported layout. The caller maps it to the common error type."""


def is_baseline_document(root: Any) -> bool:
    """A baseline file has `baselines` and no `findings`: the test isBaselineDocument of the schema (findings.schema.json). The name of the tool
    is not part of the test: the scanner may carry another name."""
    return findings_schema.is_baseline_document(root)


def parse_baseline(root: Any) -> BaselineData:
    if not is_baseline_document(root):
        raise InvalidBaselineDataError("The file is not a findings file of the baseline scanner (it has no 'baselines').")
    meta = root["metadata"] if isinstance(root.get("metadata"), dict) else {}
    schema = _str(meta, "schemaVersion") or "0"
    major_text = schema.split(".")[0]
    if not (major_text.isascii() and major_text.isdigit()) or int(major_text) != SUPPORTED_BASELINE_MAJOR_VERSION:
        raise InvalidBaselineDataError(
            f"The findings file of the baseline scanner has the layout version {schema}; this renderer reads version {SUPPORTED_BASELINE_MAJOR_VERSION}.x. "
            "Create the file again with a matching scanner.")

    baselines = root["baselines"]
    if len(baselines) != 1:
        raise InvalidBaselineDataError(
            f"The findings file contains {len(baselines)} baselines; a report covers exactly one. "
            "Run the baseline scanner again with one baseline (--benchmark <id>, or choose one in its dialog).")

    host = _obj(meta, "host")
    os_ = _obj(meta, "os")
    tool = _obj(meta, "tool")
    return BaselineData(
        language=_str(meta, "language") or "en",
        schema_version=schema,
        tool_version=_str(tool, "version") or "unknown",
        started_at=_time(meta.get("startedAt")),
        completed_at=_time(meta.get("completedAt")),
        host_name=_str(host, "name") or "",
        host_domain=_str(host, "domain") or "",
        host_joined=_bool(host, "joined"),
        host_role=_str(host, "role") or "workstation",
        role_set_by_user=_bool(host, "roleSetByUser"),
        os_family=_str(os_, "family") or "",
        os_caption=_str(os_, "caption") or "",
        os_edition=_str(os_, "edition") or "",
        os_build=_str(os_, "build") or "",
        os_architecture=_str(os_, "architecture") or "",
        level=_int(meta, "level") or 1,
        elevated=_bool(meta, "elevated"),
        simulation=_bool(meta, "simulation"),
        anonymized=_bool(meta, "anonymized"),
        installed_roles=_strings(meta, "installedRoles"),
        collection_warnings=_strings(meta, "collectionWarnings"),
        collectors=[CollectorStat(_str(c, "collector") or "", _int(c, "read") or 0, _int(c, "notFound") or 0, _int(c, "failed") or 0)
                    for c in meta.get("collectors", []) if isinstance(c, dict)],
        policy=_policy(meta.get("policy")),
        baseline=_baseline(baselines[0]),
        report_title=_str(meta, "reportTitle") or _str(tool, "name") or "",
        tool_name=_str(tool, "name") or "",
        tool_product=(_str(tool, "product") or "").strip(),
        profile_title=_str(meta, "profileTitle") or "",
        report_content=parse_report_content(root, _SCALE_STATUSES),
    )


def _baseline(b: Any) -> Baseline:
    if not isinstance(b, dict):
        raise InvalidBaselineDataError("The baseline entry of the findings file is not an object.")
    excluded = _obj(b, "excluded")
    results = b.get("results")
    if not isinstance(results, list):
        raise InvalidBaselineDataError("The baseline entry of the findings file has no 'results'.")
    return Baseline(
        id=_str(b, "id") or "",
        name=_str(b, "name") or "",
        source=_str(b, "source") or "",
        catalog_version=_int(b, "catalogVersion") or 1,
        fits_computer=b.get("fitsComputer") is not False,
        level=_int(b, "level") or 1,
        excluded_by_level=_int(excluded, "byLevel") or 0,
        excluded_by_role=_int(excluded, "byRole") or 0,
        excluded_by_version=_int(excluded, "byVersion") or 0,
        summary=_summary(_obj(b, "summary")),
        areas=[AreaSummary(_str(a, "name") or "", _int(a, "assessed") or 0, _int(a, "compliant") or 0, _int(a, "deviates") or 0,
                           _int(a, "compliancePercent") or 0, _by_impl(a.get("byImplementation")))
               for a in b.get("areas", []) if isinstance(a, dict)],
        results=[_result(r) for r in results if isinstance(r, dict)],
        management_summary=(_str(b.get("managementSummary"), "text") or "").strip(),
    )


def _summary(s: dict) -> BaselineSummary:
    severity = _obj(s, "deviatesBySeverity")
    return BaselineSummary(
        total=_int(s, "total") or 0, assessed=_int(s, "assessed") or 0, compliant=_int(s, "compliant") or 0, deviates=_int(s, "deviates") or 0,
        not_configured=_int(s, "notConfigured") or 0, default_compliant=_int(s, "defaultCompliant") or 0, accepted=_int(s, "accepted") or 0,
        manual=_int(s, "manual") or 0, not_assessable=_int(s, "notAssessable") or 0, not_applicable=_int(s, "notApplicable") or 0,
        compliance_percent=_int(s, "compliancePercent") or 0, weighted_compliance_percent=_int(s, "weightedCompliancePercent") or 0,
        coverage=_int(s, "coverage") or 0, grade=_str(s, "grade") or "N/A",
        deviates_high=_int(severity, "high") or 0, deviates_medium=_int(severity, "medium") or 0, deviates_low=_int(severity, "low") or 0,
        by_implementation=_by_impl(s.get("byImplementation")))


#: The status names of reportContent.method.scale (the statuses of results[].status) and the display status each one shows.
_SCALE_STATUSES = {
    BaselineStatus.COMPLIANT: Display.PASS, BaselineStatus.DEFAULT_COMPLIANT: Display.PASS, BaselineStatus.DEVIATES: Display.FAIL,
    BaselineStatus.NOT_CONFIGURED: Display.NOT_CONFIGURED, BaselineStatus.ACCEPTED: Display.ACCEPTED, BaselineStatus.MANUAL: Display.MANUAL,
    BaselineStatus.NOT_ASSESSABLE: Display.NOT_ASSESSABLE, BaselineStatus.NOT_APPLICABLE: Display.NOT_APPLICABLE,
}

_SEVERITIES = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


def _result(r: dict) -> BaselineResult:
    source = r.get("source")
    explanation = r.get("explanation")
    return BaselineResult(
        id=_str(r, "id") or "",
        cis_id=_str(r, "cisId") or "",
        profile=_str(r, "profile") or "",
        area=_str(r, "area") or "",
        title=_str(r, "title") or "",
        severity=_SEVERITIES.get((_str(r, "severity") or "").lower(), Severity.LOW),
        status=_str(r, "status") or "NotAssessable",
        expected=_str(r, "expected") or "",
        actual=_str(r, "actual") or "",
        source=SettingSource(_str(source, "collector") or "", _str(source, "path") or "", _str(source, "name") or "",
                             _str(source, "type") or "", _str(source, "note") or "") if isinstance(source, dict) else None,
        controls=_strings(r, "controls"),
        explanation=Explanation(_str(explanation, "title") or "", _str(explanation, "description") or "", _str(explanation, "why") or "",
                                _str(explanation, "impact") or "") if isinstance(explanation, dict) else None,
        implementation=_implementation(r.get("implementation")),
        note=_str(r, "note") or "",
        recommendation=r["recommendation"].strip() if isinstance(r.get("recommendation"), str) else None,
    )


def _layer(value: Any) -> Optional[LayerRef]:
    if not isinstance(value, dict):
        return None
    return LayerRef(_str(value, "kind") or "domain-gpo", _str(value, "name") or "", _str(value, "id"), _str(value, "link"), _int(value, "precedence") or 0)


def _implementation(value: Any) -> Optional[Implementation]:
    if not isinstance(value, dict):
        return None
    overridden = []
    for o in value.get("overridden", []) if isinstance(value.get("overridden"), list) else []:
        layer = _layer(o.get("layer")) if isinstance(o, dict) else None
        if layer is not None:
            overridden.append(OverriddenValue(layer, _str(o, "value") or ""))
    return Implementation(_str(value, "kind") or "Unknown", _str(value, "confidence") or "inferred", _str(value, "basis") or "",
                          _layer(value.get("layer")), overridden, _str(value, "note") or "")


def _by_impl(value: Any) -> Optional[ByImplementation]:
    if not isinstance(value, dict):
        return None
    return ByImplementation(_int(value, "groupPolicy") or 0, _int(value, "localPolicy") or 0, _int(value, "mdm") or 0,
                            _int(value, "localSetting") or 0, _int(value, "default") or 0, _int(value, "unknown") or 0)


def _policy(value: Any) -> Optional[PolicyInfo]:
    if not isinstance(value, dict):
        return None
    mdm = _obj(value, "mdm")
    local = _obj(value, "localGpo")
    gpos = []
    for g in value.get("appliedGpos", []) if isinstance(value.get("appliedGpos"), list) else []:
        layer = _layer(g.get("layer")) if isinstance(g, dict) else None
        if layer is not None:
            gpos.append(AppliedGpo(layer, _int(g, "settings") or 0))
    return PolicyInfo(
        readable=value.get("readable") is not False, problem=_str(value, "problem") or "", domain_joined=_bool(value, "domainJoined"),
        security_policy=_str(value, "securityPolicy") or "unavailable", complete=value.get("complete") is not False,
        mdm_enrolled=_bool(mdm, "enrolled"), mdm_provider=_str(mdm, "provider") or "", applied_gpos=gpos,
        local_gpo_present=_bool(local, "present"), local_gpo_settings=_int(local, "settings") or 0,
        local_security_policy=_bool(value, "localSecurityPolicy"))


def _time(value: Any) -> datetime:
    if not isinstance(value, str):
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        return datetime.fromisoformat(text)
    except ValueError as ex:
        raise InvalidBaselineDataError(f"A time of the findings file is not a valid date: '{value}'") from ex


def _obj(e: Any, name: str) -> dict:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, dict) else {}


def _str(e: Any, name: str) -> Optional[str]:
    v = e.get(name) if isinstance(e, dict) else None
    return v if isinstance(v, str) else None


def _int(e: Any, name: str) -> Optional[int]:
    v = e.get(name) if isinstance(e, dict) else None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and v != int(v):
        return None
    return int(v)


def _bool(e: Any, name: str) -> bool:
    return isinstance(e, dict) and e.get(name) is True


def _strings(e: Any, name: str) -> list[str]:
    v = e.get(name) if isinstance(e, dict) else None
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
