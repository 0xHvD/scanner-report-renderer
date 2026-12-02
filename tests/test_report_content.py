"""Tests of reportContent (AD-Security Scanner layout 3.4, Baseline-Security Scanner layout 1.4): the texts that belong to one scanner come
from the findings file, the renderer only shows them. A file of an older layout keeps the texts the renderer showed before; a file of the
new layout without the block gets none of them. Standard library only: python -m unittest discover -s tests -t ."""

import copy
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.model import BaselineData, DisplayStatus, Display, ScanData, layout_at_least, parse_document  # noqa: E402
from adsr_report.rendering import (BaselineDashboardRenderer, BaselineReportRenderer, DashboardRenderer, ReportPart,  # noqa: E402
                                   ReportRenderer, baseline_content as bc, content)

AD_FILE = ROOT / "tests" / "fixtures" / "sample-en-Findings.json"
BASELINE_FILE = ROOT / "example" / "baseline-win11-en" / "Baseline-en-Findings.json"

AD_CONTENT = {
    "subject": "Example Subject",
    "claim": "Know where your example stands",
    "closing": "Your examples.",
    "planNote": "Example plan note.",
    "method": {
        "title": "How the example check is performed",
        "steps": [{"title": "Step one", "text": "First text"}, {"title": "Step two", "text": "Second text"}],
        "scale": [{"status": "pass", "text": "Example pass."}, {"status": "notAssessable", "text": "Example not assessable."},
                  {"status": "nonsense", "text": "Left out."}],
        "notes": ["Example note one.", "Example note two."],
        "identifiers": [{"id": "EX-nnn", "meaning": "Example checks"}],
        "identifierNotes": ["Example identifier note."],
    },
    "collectiveNotes": [{"ids": ["EX-001", "EX-002"], "text": "Note: example group."}],
}

BASELINE_CONTENT = {
    "subject": "Example Baseline",
    "claim": "Know where your example computer stands",
    "closing": "Your example computers.",
    "controlsLabel": "Example Controls v1",
    "method": {
        "title": "How the example baseline check is performed",
        "steps": [{"title": "Only step", "text": "Only text"}],
        "scale": [{"status": "Compliant", "text": "Example met."}, {"status": "NotConfigured", "text": "Example not configured."},
                  {"status": "manual", "text": "Example manual."}],
        "notes": ["Example baseline note."],
        "identifiers": [{"id": "EXB-x.y", "meaning": "Example settings"}],
        "identifierNotes": [],
    },
}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def ad_document(version: str = "3.4", block: dict | None = AD_CONTENT) -> dict:
    d = load(AD_FILE)
    d["metadata"]["schemaVersion"] = version
    d.pop("reportContent", None)
    if block is not None:
        d["reportContent"] = copy.deepcopy(block)
    return d


def baseline_document(version: str = "1.4", block: dict | None = BASELINE_CONTENT) -> dict:
    d = load(BASELINE_FILE)
    d["metadata"]["schemaVersion"] = version
    d.pop("reportContent", None)
    for r in d["baselines"][0]["results"]:
        r.pop("recommendation", None)
    if block is not None:
        d["reportContent"] = copy.deepcopy(block)
    return d


def ad(document: dict) -> ScanData:
    data = parse_document(document)
    assert isinstance(data, ScanData)
    return data


def baseline(document: dict) -> BaselineData:
    data = parse_document(document)
    assert isinstance(data, BaselineData)
    return data


def dashboard_data(html: str) -> dict:
    match = re.search(r'<script type="application/json" id="dashboard-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1).replace("<\\/", "</").replace("<\\!--", "<!--"))


class LayoutTests(unittest.TestCase):
    def test_layout_versions_are_compared_by_number(self):
        self.assertTrue(layout_at_least("3.4", 3, 4))
        self.assertTrue(layout_at_least("3.10", 3, 4))
        self.assertFalse(layout_at_least("3.3", 3, 4))
        self.assertTrue(layout_at_least("1.4", 1, 4))
        self.assertFalse(layout_at_least("", 1, 4))
        self.assertFalse(layout_at_least("x.y", 1, 4))


class AdReportContentTests(unittest.TestCase):
    def test_the_block_is_read(self):
        c = ad(ad_document()).report_content
        self.assertEqual("Example Subject", c.subject)
        self.assertEqual(["Step one", "Step two"], [s.title for s in c.steps])
        # the status names of the file become the display statuses of the renderer; an unknown status is left out
        self.assertEqual([DisplayStatus.PASS, DisplayStatus.NOT_ASSESSABLE], [e.status for e in c.scale])
        self.assertEqual(("EX-001", "EX-002"), c.collective_notes[0].ids)
        self.assertEqual("Example plan note.", c.plan_note)

    def test_report_appendix_and_dashboard_show_the_texts_of_the_file(self):
        data = ad(ad_document())
        report = ReportRenderer().render(data)
        for text in ("Example Subject", "Know where your example stands<i>.</i>", "Your examples.", "How the example check is performed",
                     "<h4>Step one</h4><p>First text</p>", "Met</b> — Example pass.", "Not assessable</b> — Example not assessable.",
                     "<li>Example note one.</li>", '<td class="mono">EX-nnn</td><td>Example checks</td>', "Example identifier note.",
                     # the renderer's own notes follow those of the scanner
                     "<li>Example note two.</li><li>Affected objects, risk and remediation"):
            self.assertIn(text, report)
        # the last step is highlighted
        self.assertIn('<div class="step on"><div class="b">2</div><h4>Step two</h4>', report)
        for old in ("Active Directory Security", "Know where your Active Directory stands", "Your directory.", "Risk Packs",
                    "Read-only access to LDAP and SYSVOL", "Left out."):
            self.assertNotIn(old, report, old)
        self.assertIn("Example Subject", ReportRenderer().render(data, part=ReportPart.APPENDIX))

        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example Subject", model["meta"]["subject"])
        self.assertEqual([["Step one", "First text"], ["Step two", "Second text"]], model["method"]["steps"])
        self.assertEqual(["Example note one.", "Example note two.", content.CONFIDENTIAL_NOTE[1]], model["method"]["notes"])
        self.assertEqual([["EX-nnn", "Example checks"]], model["method"]["identifiers"])
        self.assertEqual([[DisplayStatus.PASS, "Example pass."], [DisplayStatus.NOT_ASSESSABLE, "Example not assessable."]], model["scale"])
        self.assertEqual([{"key": "group-1", "ids": ["EX-001", "EX-002"], "text": "Note: example group."}], model["groups"])
        self.assertEqual("Example plan note.", model["planNote"])

    def test_a_file_of_layout_3_4_without_the_block_gets_no_texts_of_a_scanner(self):
        data = ad(ad_document(block=None))
        self.assertIsNone(data.report_content)
        report = ReportRenderer().render(data)
        for old in ("Active Directory Security", "Know where your Active Directory stands", "Risk Packs", "Check identifiers",
                    "Read-only access to LDAP and SYSVOL", "CVSS weighted index"):
            self.assertNotIn(old, report, old)
        self.assertNotIn('<div class="claim"><i>.</i>', report)
        # the renderer's own notes stay
        self.assertIn("The results reflect the state at the time of collection and are confidential.", report)
        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("", model["meta"]["subject"])
        self.assertEqual([], model["method"]["steps"])
        self.assertEqual([], model["groups"])

    def test_a_file_of_an_older_layout_keeps_the_texts_of_the_renderer(self):
        data = ad(ad_document("3.3", block=None))
        report = ReportRenderer().render(data)
        for text in ("Active Directory Security", "Know where your Active Directory stands", "Your directory.", "How the AD security check is performed",
                     "Checks from the Risk Packs 51–90", "Read-only access to LDAP and SYSVOL"):
            self.assertIn(text, report)
        legacy = content.legacy_report_content(data, False)
        self.assertEqual(5, len(legacy.steps))
        self.assertEqual([s for s, _, _ in content.SCALE], [e.status for e in legacy.scale])


class BaselineReportContentTests(unittest.TestCase):
    def test_the_block_is_read(self):
        c = baseline(baseline_document()).report_content
        self.assertEqual([Display.PASS, Display.NOT_CONFIGURED, Display.MANUAL], [e.status for e in c.scale])
        self.assertEqual("Example Controls v1", c.controls_label)

    def test_report_appendix_and_dashboard_show_the_texts_of_the_file(self):
        data = baseline(baseline_document())
        report = BaselineReportRenderer().render(data)
        for text in ("Example Baseline", "Know where your example computer stands<i>.</i>", "Your example computers.",
                     "How the example baseline check is performed", '<div class="step on"><div class="b">1</div><h4>Only step</h4><p>Only text</p>',
                     "Not configured</b> — Example not configured.", "<li>Example baseline note.</li>", "EXB-x.y"):
            self.assertIn(text, report)
        for old in ("Windows Security Baseline", "Know where your computer stands", "Your computers.", "CISW11-x.y.z"):
            self.assertNotIn(old, report, old)
        appendix = BaselineReportRenderer().render(data, part=ReportPart.APPENDIX)
        self.assertIn('<div class="refs">Example Controls v1: ', appendix)
        self.assertNotIn("CIS Controls v8.1", appendix)

        model = dashboard_data(BaselineDashboardRenderer().render(data))
        self.assertEqual("Example Baseline", model["meta"]["subject"])
        self.assertEqual([["Only step", "Only text"]], model["method"]["steps"])
        self.assertEqual(["Example baseline note.", bc.CONFIDENTIAL_NOTE[1]], model["method"]["notes"])
        self.assertEqual("Example Controls v1", model["labels"]["controls"])

    def test_the_recommendation_of_the_file_is_shown_as_written(self):
        document = baseline_document()
        results = document["baselines"][0]["results"]
        open_result = next(r for r in results if r["status"] in ("Deviates", "NotConfigured"))
        open_result["recommendation"] = "Example: do this."
        met = next(r for r in results if r["status"] == "Compliant")
        met["recommendation"] = ""
        data = baseline(document)
        by_id = {r.id: r for r in data.baseline.results}
        self.assertEqual("Example: do this.", bc.recommendation(by_id[open_result["id"]], False))
        self.assertEqual("", bc.recommendation(by_id[met["id"]], False))
        self.assertIn("Example: do this.", BaselineReportRenderer().render(data, part=ReportPart.APPENDIX))
        model = dashboard_data(BaselineDashboardRenderer().render(data))
        self.assertEqual("Example: do this.", next(r for r in model["results"] if r["id"] == open_result["id"])["recommendation"])
        # a result without the field (older layout) gets the recommendation the renderer builds
        other = next(r for r in data.baseline.results if r.is_open and r.id != open_result["id"])
        self.assertIsNone(other.recommendation)
        self.assertTrue(bc.recommendation(other, False))

    def test_a_file_of_layout_1_4_without_the_block_gets_no_texts_of_a_scanner(self):
        data = baseline(baseline_document(block=None))
        report = BaselineReportRenderer().render(data)
        for old in ("Windows Security Baseline", "Know where your computer stands", "Setting identifiers", "Read only: registry"):
            self.assertNotIn(old, report, old)
        self.assertNotIn("CIS Controls v8.1", BaselineReportRenderer().render(data, part=ReportPart.APPENDIX))

    def test_a_file_of_an_older_layout_keeps_the_texts_of_the_renderer(self):
        data = baseline(baseline_document("1.3", block=None))
        report = BaselineReportRenderer().render(data)
        for text in ("Windows Security Baseline", "Know where your computer stands", "Your computers.", "How the baseline check is performed",
                     "Setting identifiers", "Read only: registry, security and audit policy, policy files"):
            self.assertIn(text, report)
        self.assertIn("CIS Controls v8.1: ", BaselineReportRenderer().render(data, part=ReportPart.APPENDIX))


if __name__ == "__main__":
    unittest.main()
