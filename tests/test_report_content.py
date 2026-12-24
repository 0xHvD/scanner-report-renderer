"""Tests of reportContent: the texts that belong to one scanner come from the findings file, the renderer only shows them (W3).
A file of format 4.0 carries them in reportContent. A file of layout 3.4 / 1.4 carries them in its own reportContent block, which the legacy adapter
takes over; a file of an older layout keeps the texts the renderer showed before (the adapter writes them); a file of layout 3.4 / 1.4 without the
block gets none of them. Standard library only: python -m unittest discover -s tests -t ."""

import copy
import dataclasses
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.model.document import Document, DisplayStatus, layout_at_least  # noqa: E402
from adsr_report.model.reader import parse_document  # noqa: E402
from adsr_report.rendering.dashboard import DashboardRenderer  # noqa: E402
from adsr_report.rendering.report import CONFIDENTIAL_NOTE, ReportPart, ReportRenderer  # noqa: E402

AD_FILE = ROOT / "tests" / "fixtures" / "sample-en-Findings.json"
BASELINE_FILE = ROOT / "tests" / "fixtures" / "legacy" / "baseline-win11-en" / "Baseline-en-Findings.json"
AD_4 = ROOT / "example" / "basic-en" / "Basic-en-Findings.json"
BASELINE_4 = ROOT / "example" / "baseline-win11-en" / "Baseline-en-Findings.json"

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
                  {"status": "Manual", "text": "Example manual."}],
        "notes": ["Example baseline note."],
        "identifiers": [{"id": "EXB-x.y", "meaning": "Example settings"}],
        "identifierNotes": [],
    },
}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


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


def ad(document: dict) -> Document:
    data = parse_document(document)
    assert not data.is_baseline
    return data


def baseline(document: dict) -> Document:
    data = parse_document(document)
    assert data.is_baseline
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
        self.assertTrue(layout_at_least("4.0", 1, 4))
        self.assertFalse(layout_at_least("", 1, 4))
        self.assertFalse(layout_at_least("x.y", 1, 4))


class Format4ContentTests(unittest.TestCase):
    """A file of format 4.0: every text of reportContent is shown as written, the renderer adds none of its own."""

    def test_the_texts_of_the_file_are_shown_in_report_and_dashboard(self):
        for path in (AD_4, BASELINE_4):
            with self.subTest(path.name):
                document = load(path)
                c = document["reportContent"]
                c.update(subject="Format Subject", claim="Format claim", closing="Format closing.", planTitle="Format plan title",
                         planLead="Format plan lead.", noOpenItems="Format: nothing open.")
                c["method"].update(title="Format method", notes=["Format note."])
                c["method"]["scale"][0]["label"] = "Format met"
                c["method"]["scale"][0]["text"] = "Format met text."
                data = parse_document(document)
                report = ReportRenderer().render(data)
                for text in ("Format Subject", "Format claim<i>.</i>", "Format closing.", "Format method", "<li>Format note.</li>", "Format plan lead.",
                             "Format met</b> — Format met text."):
                    self.assertIn(text, report)
                model = dashboard_data(DashboardRenderer().render(data))
                self.assertEqual("Format Subject", model["meta"]["subject"])
                self.assertEqual(["Format note.", CONFIDENTIAL_NOTE[1]], model["method"]["notes"])
                self.assertEqual(["pass", "Format met", "Format met text."], model["scale"][0])
                self.assertEqual("Format met", model["statusLabels"]["pass"])

    def test_the_label_of_a_status_of_the_scanner_wins_over_the_label_of_the_scale(self):
        data = parse_document(load(BASELINE_4))
        model = dashboard_data(DashboardRenderer().render(data))
        labels = {i["raw"]: i["label"] for i in model["items"]}
        self.assertEqual("Not configured", labels["NotConfigured"])
        self.assertEqual("Deviation", labels["Deviates"])
        self.assertEqual(data.content.scale_label("fail"), DisplayStatus.FAIL and model["statusLabels"]["fail"])
        ad_data = parse_document(load(AD_4))
        warning = next(i for i in ad_data.items if i.status == "Warning")
        # the AD-Security Scanner labels a warning like a failed check: not met
        self.assertEqual(ad_data.content.scale_label("fail"), ad_data.status_label(warning))


class AdReportContentTests(unittest.TestCase):
    def test_the_block_is_read(self):
        data = ad(ad_document())
        c = data.content
        self.assertEqual("Example Subject", c.subject)
        self.assertEqual(["Step one", "Step two"], [s.title for s in c.steps])
        # the status names of the file become the display statuses; an unknown status is left out, a known one without a text of the file gets the
        # text of format 4.0
        statuses = [e.status for e in c.scale]
        self.assertEqual([s for s in DisplayStatus.SCALE if s in statuses], statuses)
        self.assertNotIn("nonsense", statuses)
        self.assertEqual("Example pass.", next(e.text for e in c.scale if e.status == DisplayStatus.PASS))
        self.assertEqual("Example not assessable.", next(e.text for e in c.scale if e.status == DisplayStatus.NOT_ASSESSABLE))
        self.assertEqual(("EX-001", "EX-002"), tuple(next(n for n in data.notes if n.ids).ids))
        self.assertEqual("Example plan note.", data.plan.note)

    def test_report_appendix_and_dashboard_show_the_texts_of_the_file(self):
        data = ad(ad_document())
        report = ReportRenderer().render(data)
        for text in ("Example Subject", "Know where your example stands<i>.</i>", "Your examples.", "How the example check is performed",
                     "<h4>Step one</h4><p>First text</p>", "Met</b> — Example pass.", "Not assessable</b> — Example not assessable.",
                     "<li>Example note one.</li><li>Example note two.</li>", '<td class="mono">EX-nnn</td><td>Example checks</td>', "Example identifier note."):
            self.assertIn(text, report)
        # the renderer's own notes follow those of the scanner (the legacy adapter may add the note on the cap of the index in between, as format
        # 4.0 writes it: F6)
        appendix_note = "<li>Affected objects, risk and remediation"
        self.assertLess(report.index("<li>Example note two.</li>"), report.index(appendix_note))
        self.assertLess(report.index(appendix_note), report.index("<li>The results reflect the state at the time of collection"))
        # the last step is highlighted
        self.assertIn('<div class="step on"><div class="b">2</div><h4>Step two</h4>', report)
        for old in ("Active Directory Security", "Know where your Active Directory stands", "Your directory.", "Risk Packs",
                    "Read-only access to LDAP and SYSVOL", "Left out."):
            self.assertNotIn(old, report, old)
        self.assertIn("Example Subject", ReportRenderer().render(data, part=ReportPart.APPENDIX))

        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example Subject", model["meta"]["subject"])
        self.assertEqual([["Step one", "First text"], ["Step two", "Second text"]], model["method"]["steps"])
        notes = model["method"]["notes"]
        self.assertEqual(["Example note one.", "Example note two."], notes[:2])
        self.assertEqual(CONFIDENTIAL_NOTE[1], notes[-1])
        self.assertTrue(all(n.startswith("The cap of the overall index") for n in notes[2:-1]))
        self.assertEqual([["EX-nnn", "Example checks"]], model["method"]["identifiers"])
        scale = {s: t for s, _, t in model["scale"]}
        self.assertEqual("Example pass.", scale[DisplayStatus.PASS])
        self.assertEqual("Example not assessable.", scale[DisplayStatus.NOT_ASSESSABLE])
        self.assertEqual([{"key": "g1", "ids": ["EX-001", "EX-002"], "text": "Note: example group."}], model["groups"])
        self.assertEqual("Example plan note.", model["plan"]["note"])

    def test_a_file_of_layout_3_4_without_the_block_gets_no_texts_of_a_scanner(self):
        data = ad(ad_document(block=None))
        self.assertEqual("", data.content.subject)
        self.assertEqual((), data.content.steps)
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
        self.assertEqual(5, len(data.content.steps))
        # the scale of the older layout becomes the scale of format 4.0: no warn, no partial
        statuses = [e.status for e in data.content.scale]
        self.assertEqual([s for s in DisplayStatus.SCALE if s in statuses], statuses)
        self.assertIn(DisplayStatus.FAIL, statuses)


class BaselineReportContentTests(unittest.TestCase):
    def test_the_block_is_read(self):
        c = baseline(baseline_document()).content
        statuses = [e.status for e in c.scale]
        self.assertEqual([s for s in DisplayStatus.SCALE if s in statuses], statuses)
        self.assertEqual("Example manual.", next(e.text for e in c.scale if e.status == DisplayStatus.MANUAL))
        self.assertEqual("Example Controls v1", c.controls_label)

    def test_report_appendix_and_dashboard_show_the_texts_of_the_file(self):
        data = baseline(baseline_document())
        report = ReportRenderer().render(data)
        for text in ("Example Baseline", "Know where your example computer stands<i>.</i>", "Your example computers.",
                     "How the example baseline check is performed", '<div class="step on"><div class="b">1</div><h4>Only step</h4><p>Only text</p>',
                     "<li>Example baseline note.</li>", "EXB-x.y"):
            self.assertIn(text, report)
        for old in ("Windows Security Baseline", "Know where your computer stands", "Your computers.", "CISW11-x.y.z"):
            self.assertNotIn(old, report, old)
        appendix = ReportRenderer().render(data, part=ReportPart.APPENDIX)
        self.assertIn('<div class="refs">Example Controls v1: ', appendix)
        self.assertNotIn("CIS Controls v8.1", appendix)

        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example Baseline", model["meta"]["subject"])
        self.assertEqual([["Only step", "Only text"]], model["method"]["steps"])
        self.assertEqual(["Example baseline note.", CONFIDENTIAL_NOTE[1]], model["method"]["notes"])
        self.assertEqual("Example Controls v1", model["labels"]["controls"])

    def test_the_recommendation_of_the_file_is_shown_as_written(self):
        document = baseline_document()
        results = document["baselines"][0]["results"]
        open_result = next(r for r in results if r["status"] in ("Deviates", "NotConfigured"))
        open_result["recommendation"] = "Example: do this."
        met = next(r for r in results if r["status"] == "Compliant")
        met["recommendation"] = ""
        data = baseline(document)
        self.assertEqual("Example: do this.", data.item(open_result["id"]).recommendation)
        self.assertEqual("", data.item(met["id"]).recommendation)
        self.assertIn("Example: do this.", ReportRenderer().render(data, part=ReportPart.APPENDIX))
        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example: do this.", next(i for i in model["items"] if i["id"] == open_result["id"])["recommendation"])
        # a result without the field (older layout) gets the recommendation the legacy adapter builds
        other = next(i for i in data.items if i.is_open and i.id != open_result["id"])
        self.assertNotIn("recommendation", next(r for r in results if r["id"] == other.id))
        self.assertTrue(other.recommendation)

    def test_a_file_of_layout_1_4_without_the_block_gets_no_texts_of_a_scanner(self):
        data = baseline(baseline_document(block=None))
        report = ReportRenderer().render(data)
        for old in ("Windows Security Baseline", "Know where your computer stands", "Setting identifiers", "Read only: registry"):
            self.assertNotIn(old, report, old)
        self.assertNotIn("CIS Controls v8.1", ReportRenderer().render(data, part=ReportPart.APPENDIX))

    def test_a_file_of_an_older_layout_keeps_the_texts_of_the_renderer(self):
        data = baseline(baseline_document("1.3", block=None))
        report = ReportRenderer().render(data)
        for text in ("Windows Security Baseline", "Know where your computer stands", "Your computers.", "How the baseline check is performed",
                     "Setting identifiers", "Read only: registry, security and audit policy, policy files"):
            self.assertIn(text, report)
        self.assertIn("CIS Controls v8.1: ", ReportRenderer().render(data, part=ReportPart.APPENDIX))


IDENTITY_AD = {
    "profile": "Example Profile", "badge": "Example Badge", "mode": "Example Mode", "filePrefix": "Example-Scanner-X",
    "areasLead": "Example areas lead.", "planLead": "Example plan lead.", "manualReviewLead": "Example manual lead.",
    "attackPaths": {"title": "Example paths", "lead": "Example paths lead.", "target": "Example Target", "broadEntry": "every example account",
                    "none": "No example path.", "notRun": "Example analysis not run."},
}

IDENTITY_BASELINE = {
    "profile": "Example Baseline Profile", "badge": "Example Baseline Badge", "mode": "Example Baseline Mode", "filePrefix": "Example-Baseline-Scanner",
    "areasLead": "Example baseline areas lead.", "planLead": "Example baseline plan lead.", "baselineLabel": "Example Benchmark · Tier X",
    "planTitle": "Example plan title", "planTeaser": "Example plan teaser", "implementationLead": "Example implementation lead.",
    "incompleteSourcesNote": "Example incomplete sources.", "defaultCompliantLabel": "Met (example default)",
    "implementationKinds": {k: {"label": f"Example {k}", "text": f"Example {k} text."} for k in ("GroupPolicy", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown")},
    "basis": {}, "roles": {"workstation": "Example workstation", "member-server": "Example member", "domain-controller": "Example DC"},
    "securityPolicy": {"merged": "Example merged", "localOnly": "Example local", "unavailable": "Example unavailable"},
    "excludedReasons": {"byLevel": "example level", "byRole": "example role", "byVersion": "example version"},
    "packages": {k: {"title": f"Example group {k}" if k not in ("gpo", "override", "area") else "", "goal": f"Example goal {k}."}
                 for k in ("gpo", "override", "LocalPolicy", "Mdm", "LocalSetting", "Default", "Unknown", "area")},
    "hints": [{"key": "default-only", "count": 3, "text": "Example hint on 3 settings."}],
}


def package_group(package_id: str) -> str:
    prefix = package_id.split(":", 1)[0]
    return prefix if prefix in ("gpo", "override", "area") else package_id


class IdentityTests(unittest.TestCase):
    """Names, titles, file names and leads of the scanner come from reportContent; the renderer has none of its own for a file of layout 3.4/1.4."""

    def test_the_ad_documents_take_profile_mode_badge_file_prefix_and_leads_from_the_file(self):
        data = ad(ad_document(block={**AD_CONTENT, **IDENTITY_AD}))
        report = ReportRenderer().render(data)
        for text in ("<td>Example Profile · ", "<td>Example Mode</td>", '<p class="lead">Example areas lead.</p>', '<p class="lead">Example plan lead.</p>'):
            self.assertIn(text, report)
        for old in ("Advanced · ", "The Advanced check rates", "first the paths to domain takeover"):
            self.assertNotIn(old, report)
        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example Badge", model["meta"]["badge"])
        self.assertEqual("Example-Scanner-X", model["meta"]["filePrefix"])
        self.assertEqual("Example Mode", model["meta"]["mode"])
        self.assertEqual("Example paths lead.", model["labels"]["pathsLead"])
        self.assertEqual("Example analysis not run.", model["labels"]["pathsAdvancedOnly"])
        self.assertEqual("every example account", model["labels"]["kindBroad"])
        # the lead of the manual review is the scanner's; how the dashboard rates and stores the items is a text of the renderer (F8)
        self.assertEqual("Example manual lead.", model["labels"]["manualLead"])
        self.assertTrue(model["labels"]["manualHowTo"])
        self.assertEqual("Example plan lead.", model["labels"]["planLead"])

    def test_the_attack_paths_are_named_by_the_file(self):
        data = ad(ad_document(block={**AD_CONTENT, **IDENTITY_AD}))
        path = {"entry": "Everyone", "entryKind": "broad", "exposedUsers": 0, "length": 1,
                "steps": [{"from": "Everyone", "fromKind": "group", "relation": "owns", "to": "T0 (raw)", "toKind": "tier0"}]}
        target = data.item("PC-PATH-001")
        self.assertIsNotNone(target)
        check = {**target.data, "data": {**(target.data.get("data") or {}), "attackPaths": [path]}}
        data = dataclasses.replace(data, items=tuple(dataclasses.replace(i, data=check) if i is target else i for i in data.items))
        report = ReportRenderer().render(data)
        self.assertIn("Example paths (1)", report)
        self.assertIn("every example account", report)
        self.assertIn('<span class="node t0">Example Target</span>', report)
        self.assertNotIn('<span class="node t0">Tier 0</span>', report)

    def test_the_baseline_documents_take_names_vocabulary_packages_and_hints_from_the_file(self):
        document = baseline_document(block={**BASELINE_CONTENT, **IDENTITY_BASELINE})
        document["metadata"]["profileTitle"] = "Example profile title"
        data = baseline(document)
        role = (data.scanner_data.get("host") or {}).get("role")
        report = ReportRenderer().render(data)
        for text in ("<td>Example Baseline Mode</td>", "<td>Example Benchmark · Tier X</td>", "Example baseline areas lead.", "Example implementation lead.",
                     "Example baseline plan lead.", "Example hint on 3 settings.", "Example GroupPolicy", "Example member" if role == "member-server" else "Example workstation"):
            self.assertIn(text, report)
        for old in ("Met (Windows default)", "Group Policy object of the domain sets the value", "MDM (Intune)", "Level 1", "not elevated", "administrator</td>"):
            self.assertNotIn(old, report, old)
        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("Example Baseline Badge", model["meta"]["badge"])
        self.assertEqual("Example-Baseline-Scanner", model["meta"]["filePrefix"])
        self.assertEqual("Example profile title", model["meta"]["profileTitle"])
        self.assertEqual("Example Benchmark · Tier X", model["meta"]["baselineLabel"])
        self.assertEqual("Example plan title", model["labels"]["planTitle"])
        self.assertIn("example level", dict(model["runInfo"])["Not listed"])
        self.assertEqual("Met (example default)", data.content.status_labels["DefaultCompliant"])
        default = next((i for i in model["items"] if i["raw"] == "DefaultCompliant"), None)
        if default is not None:
            self.assertEqual("Met (example default)", default["label"])
        self.assertEqual([{"key": "default-only", "count": 3, "text": "Example hint on 3 settings."}], model["baseline"]["impl"]["hints"])
        packages = [k for p in model["plan"]["phases"] for k in p["packages"]]
        self.assertTrue(packages)
        for k in packages:
            kind = package_group(k["id"])
            self.assertEqual(f"Example goal {kind}.", k["goal"])
            if kind not in ("gpo", "override", "area"):
                self.assertEqual(f"Example group {kind}", k["title"])

    def test_a_file_of_the_new_layout_without_the_names_gets_none_from_the_renderer(self):
        data = baseline(baseline_document())
        report = ReportRenderer().render(data)
        # the management summary of the scanner names "Windows default" itself; the renderer must not
        for old in ("Met (Windows default)", "Nothing configured (Windows default)", "MDM (Intune)", "Group Policy object of the domain sets the value", "not elevated"):
            self.assertNotIn(old, report, old)
        model = dashboard_data(DashboardRenderer().render(data))
        self.assertEqual("", model["meta"]["badge"])
        self.assertEqual("", model["meta"]["filePrefix"])
        self.assertEqual([], model["baseline"]["impl"]["hints"])


if __name__ == "__main__":
    unittest.main()
