"""Tests of the documents of the baseline scanner (Baseline-Security Scanner): reader, texts, work packages, report, appendix and dashboard.
Standard library only: python -m unittest discover -s tests -t . The example files in example/baseline-* are files that the scanner wrote
in its simulation (data/baseline/*.json of the scanner repository); they are the fixtures of these tests."""

import contextlib
import dataclasses
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.cli import main  # noqa: E402
from adsr_report.model import (  # noqa: E402
    BaselineData, BaselineStatus, Display, InvalidDataError, Kind, ReportOptions, ScanData, parse_document, read, read_document)
from adsr_report.rendering import BaselineDashboardRenderer, BaselineReportRenderer, ReportPart, baseline_content as bc  # noqa: E402
from adsr_report.rendering.text import esc  # noqa: E402

EXAMPLES = ROOT / "example"
MEMBER_DE = EXAMPLES / "baseline-member-de" / "Baseline-de-Findings.json"
WIN11_EN = EXAMPLES / "baseline-win11-en" / "Baseline-en-Findings.json"
AD_SAMPLE = ROOT / "tests" / "fixtures" / "sample-en-Findings.json"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def read_baseline(path: Path = MEMBER_DE) -> BaselineData:
    data = read_document(str(path))
    assert isinstance(data, BaselineData)
    return data


def parse_baseline_json(document: dict) -> BaselineData:
    data = parse_document(document)
    assert isinstance(data, BaselineData)
    return data


def run_main(*args: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main(list(args))


def as_layout_10(document: dict) -> dict:
    """What a scanner of layout 1.0 wrote: no implementation, no policy, no counts by implementation."""
    d = copy.deepcopy(document)
    d["metadata"]["schemaVersion"] = "1.0"
    d["metadata"].pop("policy", None)
    for b in d["baselines"]:
        b["summary"].pop("byImplementation", None)
        for a in b["areas"]:
            a.pop("byImplementation", None)
        for r in b["results"]:
            r.pop("implementation", None)
    return d


class ReaderTests(unittest.TestCase):
    def test_a_baseline_file_is_recognised_and_read_completely(self):
        data = read_baseline()
        self.assertEqual("de", data.language)
        self.assertEqual("SIM-MS01", data.host_name)
        self.assertEqual("cis-server2022", data.baseline.id)
        self.assertTrue(data.baseline.fits_computer)
        self.assertEqual(343, len(data.baseline.results))
        self.assertEqual(343, data.baseline.summary.total)
        self.assertEqual(22, len(data.baseline.areas))
        self.assertEqual(4, data.layout_minor)
        self.assertTrue(data.has_implementation)
        self.assertEqual(2, len(data.policy.applied_gpos))
        self.assertEqual("CIS Member Server Hardening", data.policy.applied_gpos[0].layer.name)
        self.assertEqual(1, data.policy.applied_gpos[0].layer.precedence)
        counts = data.counts()
        self.assertEqual(343, sum(counts.values()))
        self.assertEqual(data.baseline.summary.deviates, counts[Display.FAIL])
        self.assertEqual(data.baseline.summary.not_configured, counts[Display.NOT_CONFIGURED])

    def test_the_counts_by_implementation_are_those_of_the_file_and_add_up(self):
        data = read_baseline()
        by = data.baseline.summary.by_implementation
        results = [r for r in data.baseline.results if r.implementation is not None]
        for kind in Kind.ALL:
            self.assertEqual(sum(1 for r in results if r.implementation.kind == kind), by.get(kind), kind)
        self.assertEqual(by.total, len(results))

    def test_the_win11_file_has_mdm_and_is_english(self):
        data = read_baseline(WIN11_EN)
        self.assertEqual("en", data.language)
        self.assertTrue(data.policy.mdm_enrolled)
        self.assertEqual("MS DM Server", data.policy.mdm_provider)
        self.assertTrue(any(r.implementation is not None and r.implementation.kind == Kind.MDM for r in data.baseline.results))

    def test_the_status_of_the_scanner_becomes_a_display_status(self):
        data = read_baseline()
        expected = {BaselineStatus.COMPLIANT: Display.PASS, BaselineStatus.DEFAULT_COMPLIANT: Display.PASS, BaselineStatus.DEVIATES: Display.FAIL,
                    BaselineStatus.NOT_CONFIGURED: Display.NOT_CONFIGURED, BaselineStatus.NOT_ASSESSABLE: Display.NOT_ASSESSABLE,
                    BaselineStatus.ACCEPTED: Display.ACCEPTED, BaselineStatus.MANUAL: Display.MANUAL, BaselineStatus.NOT_APPLICABLE: Display.NOT_APPLICABLE}
        seen = set()
        for r in data.baseline.results:
            self.assertEqual(expected[r.status], r.display, r.id)
            seen.add(r.status)
        self.assertGreaterEqual(len(seen), 4)
        # "not configured" counts as not met: it is open, like a deviation
        self.assertTrue(all(r.is_open for r in data.baseline.results if r.status in (BaselineStatus.DEVIATES, BaselineStatus.NOT_CONFIGURED)))

    def test_a_file_of_layout_10_is_read_without_the_implementation(self):
        data = parse_baseline_json(as_layout_10(load_json(MEMBER_DE)))
        self.assertEqual(0, data.layout_minor)
        self.assertFalse(data.has_implementation)
        self.assertIsNone(data.policy)
        self.assertIsNone(data.baseline.summary.by_implementation)

    def test_several_baselines_in_one_file_are_refused_with_a_message_that_says_what_to_do(self):
        document = load_json(MEMBER_DE)
        document["baselines"].append(copy.deepcopy(document["baselines"][0]))
        with self.assertRaises(InvalidDataError) as caught:
            parse_document(document)
        self.assertIn("2 baselines", str(caught.exception))
        self.assertIn("--benchmark", str(caught.exception))

    def test_another_major_version_is_refused(self):
        document = load_json(MEMBER_DE)
        document["metadata"]["schemaVersion"] = "2.0"
        with self.assertRaises(InvalidDataError) as caught:
            parse_document(document)
        self.assertIn("2.0", str(caught.exception))
        self.assertIn("1.x", str(caught.exception))

    def test_a_baseline_without_results_is_refused(self):
        document = load_json(MEMBER_DE)
        del document["baselines"][0]["results"]
        with self.assertRaises(InvalidDataError):
            parse_document(document)

    def test_the_two_kinds_of_file_are_told_apart(self):
        self.assertIsInstance(read_document(str(AD_SAMPLE)), ScanData)
        self.assertIsInstance(read_document(str(MEMBER_DE)), BaselineData)
        with self.assertRaises(InvalidDataError):
            read(str(MEMBER_DE))   # read() is the reader of the Active Directory scanner
        with self.assertRaises(InvalidDataError):
            parse_document({"metadata": {}})


class ContentTests(unittest.TestCase):
    def setUp(self):
        self.data = read_baseline()

    def test_work_packages_are_grouped_by_the_group_policy_object(self):
        packages = bc.work_packages(self.data, bc.report_content(self.data, True))
        open_results = [r for r in self.data.baseline.results if r.is_open]
        self.assertEqual(len(open_results), sum(len(p.results) for p in packages))
        self.assertEqual(len({r.id for r in open_results}), len({r.id for p in packages for r in p.results}))
        first = packages[0]
        self.assertEqual("gpo", first.kind)
        self.assertEqual("CIS Member Server Hardening", first.title)
        self.assertEqual("OU=Servers,DC=corp,DC=example,DC=com", first.link)
        self.assertTrue(all(r.implementation.layer.name == first.title for r in first.results))
        # the groups of the Group Policy objects come before the other kinds
        kinds = [p.kind for p in packages]
        self.assertEqual(kinds, sorted(kinds, key=lambda k: bc._GROUP_ORDER.index(k)))
        # inside a package the most severe settings come first
        for p in packages:
            self.assertEqual(sorted((-int(r.severity) for r in p.results)), [-int(r.severity) for r in p.results])
        self.assertEqual(first.high + first.medium + first.low, len(first.results))

    def test_a_setting_that_a_local_value_overrides_is_grouped_under_the_group_policy_object_it_overrides(self):
        document = load_json(MEMBER_DE)
        target = next(r for r in document["baselines"][0]["results"] if r["status"] == "Deviates")
        target["implementation"] = {"kind": "LocalSetting", "confidence": "inferred", "basis": "differs-from-policy", "layer": None, "note": None,
                                    "overridden": [{"layer": {"kind": "domain-gpo", "name": "Server Baseline", "id": "{AAAAAAAA-0000-0000-0000-000000000001}", "link": "DC=x", "precedence": 1}, "value": "1"}]}
        data = parse_baseline_json(document)
        packages = bc.work_packages(data, bc.report_content(data, False))
        override = [p for p in packages if p.kind == "override"]
        self.assertEqual(1, len(override))
        self.assertEqual("Server Baseline", override[0].title)
        self.assertIn(target["id"], [r.id for r in override[0].results])
        # the goal is the scanner's (reportContent.packages), in the language of the file
        self.assertIn("übersteuert", override[0].goal)

    def test_without_the_implementation_the_packages_are_the_areas(self):
        data = parse_baseline_json(as_layout_10(load_json(MEMBER_DE)))
        packages = bc.work_packages(data, bc.report_content(data, True))
        self.assertTrue(packages)
        self.assertTrue(all(p.kind == "area" for p in packages))
        self.assertEqual(sum(1 for r in data.baseline.results if r.is_open), sum(len(p.results) for p in packages))

    def test_the_recommendation_follows_the_implementation(self):
        # layout 1.4: the scanner writes the recommendation, the renderer shows it as written
        results = {r.implementation.kind: r for r in self.data.baseline.results if r.is_open and r.implementation is not None and r.implementation.layer is not None}
        gpo = results[Kind.GROUP_POLICY]
        self.assertTrue(gpo.recommendation)
        self.assertEqual(gpo.recommendation, bc.recommendation(gpo, False))
        # an older file has none: the renderer builds it by how the setting is implemented
        legacy = dataclasses.replace(gpo, recommendation=None)
        text = bc.recommendation(legacy, True)
        self.assertIn(gpo.implementation.layer.name, text)
        self.assertIn(gpo.expected, text)
        self.assertEqual(gpo.recommendation, text)
        english = bc.recommendation(legacy, False)
        self.assertIn("Change it in the Group Policy", english)
        if gpo.implementation.layer.link:
            self.assertIn(" (linked to ", english)
        self.assertNotIn("verknüpft", english)
        for r in self.data.baseline.results:
            if r.is_open and r.implementation is not None and r.implementation.kind == Kind.DEFAULT:
                self.assertIn("Richtlinie", bc.recommendation(dataclasses.replace(r, recommendation=None), True))
                break
        met = next(r for r in self.data.baseline.results if r.display == Display.PASS)
        self.assertEqual("", bc.recommendation(met, True))
        self.assertEqual("", bc.recommendation(dataclasses.replace(met, recommendation=None), True))

    def test_the_hints_count_what_is_fragile_and_do_not_touch_the_score(self):
        hints = {h.key: h for h in bc.report_content(self.data, True).hints}
        met = [r for r in self.data.baseline.results if r.display == Display.PASS and r.implementation is not None]
        self.assertEqual(sum(1 for r in met if r.implementation.kind == Kind.DEFAULT), hints["default-only"].count)
        self.assertEqual(sum(1 for r in met if r.implementation.kind == Kind.LOCAL_SETTING), hints["local-only"].count)
        self.assertIn(str(hints["local-only"].count), hints["local-only"].text)


class DocumentTests(unittest.TestCase):
    def render(self, path: Path, part: ReportPart = ReportPart.MAIN, **options) -> str:
        return BaselineReportRenderer().render(read_baseline(path), ReportOptions(**options), part)

    def model(self, path: Path) -> dict:
        html = BaselineDashboardRenderer().render(read_baseline(path), ReportOptions())
        return json.loads(html.split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))

    def test_the_report_has_the_chapters_in_the_language_of_the_file(self):
        german = self.render(MEMBER_DE, customer="Beispiel GmbH", author="H. van Dorsten")
        for text in ("Management Summary", "Bereiche im Überblick", "Umsetzung", "Maßnahmenplan", "Methodik", "Beispiel GmbH", "H. van Dorsten", "Gruppenrichtlinie",
                     "CIS Member Server Hardening", "Wissen, wo Ihr Rechner steht"):
            self.assertIn(text, german, text)
        self.assertIn('<html lang="de">', german)
        english = self.render(WIN11_EN, customer="Example Ltd")
        for text in ("Areas at a glance", "Implementation", "Action plan", "Method", "Example Ltd", "Know where your computer stands", "MDM"):
            self.assertIn(text, english, text)
        self.assertIn('<html lang="en">', english)
        self.assertNotIn("Maßnahmenplan", english)

    def test_the_customer_is_the_computer_without_an_option(self):
        self.assertIn("SIM-MS01", self.render(MEMBER_DE))

    def test_the_management_summary_is_the_text_of_the_file_and_the_renderer_adds_none(self):
        for path in (MEMBER_DE, WIN11_EN):
            data = read_baseline(path)
            text = data.baseline.management_summary
            self.assertTrue(text)
            self.assertEqual(text, BaselineReportRenderer.management_summary_text(data))
            self.assertIn('<p class="summary-text">' + esc(text) + "</p>", self.render(path))
            model = self.model(path)
            self.assertEqual(text, model["summary"])
        # the text is that of the scanner, graded by the grade of the file; the renderer does not derive it
        document = load_json(MEMBER_DE)
        document["baselines"][0]["managementSummary"] = {"grade": "F", "text": "Ein Text des Scanners <b>ohne</b> Logik des Renderers."}
        data = parse_baseline_json(document)
        html = BaselineReportRenderer().render(data, ReportOptions())
        self.assertIn("Ein Text des Scanners &lt;b&gt;ohne&lt;/b&gt; Logik des Renderers.", html)
        self.assertNotIn("entspricht der Baseline", html.split("Management Summary")[1].split("</section>")[0])

    def test_a_file_without_a_summary_shows_none(self):
        document = load_json(MEMBER_DE)
        del document["baselines"][0]["managementSummary"]
        data = parse_baseline_json(document)
        self.assertEqual("", data.baseline.management_summary)
        self.assertNotIn('class="summary-text"', BaselineReportRenderer().render(data, ReportOptions()))
        payload = json.loads(BaselineDashboardRenderer().render(data, ReportOptions()).split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))
        self.assertEqual("", payload["summary"])

    def test_the_title_comes_from_the_file_in_all_documents(self):
        document = load_json(MEMBER_DE)
        document["metadata"]["reportTitle"] = "Mein Rechnerbericht"
        document["metadata"]["tool"].update(product="Mein Produkt", name="Mein-Scanner", version="v7.8.9")
        data = parse_baseline_json(document)
        self.assertEqual("Mein Rechnerbericht", data.report_title)
        report = BaselineReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        appendix = BaselineReportRenderer().render(data, ReportOptions(customer="Kunde AG"), ReportPart.APPENDIX)
        dashboard = BaselineDashboardRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn("<title>Mein Rechnerbericht · Kunde AG</title>", report)
        self.assertIn('<h1 class="cover-title">Mein Rechnerbericht</h1>', report)
        self.assertIn("MEIN RECHNERBERICHT · Kunde AG", report)
        self.assertIn('<div class="cover-sub">Mein Produkt · Mein-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>Mein-Scanner v7.8.9</td>", report)
        self.assertIn("<title>Mein Rechnerbericht · Technischer Anhang · Kunde AG</title>", appendix)
        self.assertIn("<title>Mein Rechnerbericht · Dashboard · Kunde AG</title>", dashboard)
        model = json.loads(dashboard.split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))["meta"]
        self.assertEqual("Mein Rechnerbericht", model["title"])
        self.assertEqual(("Mein Produkt", "Mein-Scanner", "v7.8.9", "Mein-Scanner v7.8.9"),
                         (model["product"], model["tool"], model["toolVersion"], model["version"]))
        self.assertNotIn("AD-Security-Scanner", report.split("<title>")[1].split("</title>")[0])
        for name in ("r-tec Security Scanner", "Baseline-Security Scanner"):
            self.assertNotIn(name, report.split("</style>")[1], name)

    def test_an_older_file_without_product_shows_the_name_alone_and_the_version_as_written(self):
        document = load_json(MEMBER_DE)
        document["metadata"]["tool"] = {"name": "AD-Security-Scanner-Baseline", "version": "1.0.0"}
        data = parse_baseline_json(document)
        self.assertEqual("", data.tool_product)
        self.assertEqual("AD-Security-Scanner-Baseline", data.product_line)
        self.assertEqual("AD-Security-Scanner-Baseline 1.0.0", data.tool_label)
        report = BaselineReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">AD-Security-Scanner-Baseline</div>', report)
        payload = json.loads(BaselineDashboardRenderer().render(data, ReportOptions()).split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))
        self.assertEqual(("", "1.0.0"), (payload["meta"]["product"], payload["meta"]["toolVersion"]))

    def test_a_file_without_a_title_uses_the_name_of_the_scanner(self):
        document = load_json(MEMBER_DE)
        del document["metadata"]["reportTitle"]
        self.assertEqual(document["metadata"]["tool"]["name"], parse_baseline_json(document).report_title)

    def test_the_appendix_lists_source_implementation_and_explanation(self):
        appendix = self.render(MEMBER_DE, ReportPart.APPENDIX)
        for text in ("Technischer<br>Anhang", "Quelle des Werts", "secedit", "Umsetzung", "Beschreibung", "Warum", "Auswirkung", "CIS Controls v8.1"):
            self.assertIn(text, appendix, text)
        self.assertNotIn("Management Summary", appendix)

    def test_the_appendix_names_the_sources_that_define_another_value(self):
        document = load_json(MEMBER_DE)
        target = next(r for r in document["baselines"][0]["results"] if r["status"] == "Deviates")
        target["implementation"] = {"kind": "LocalSetting", "confidence": "inferred", "basis": "differs-from-policy", "layer": None, "note": "A local value wins.",
                                    "overridden": [{"layer": {"kind": "domain-gpo", "name": "Server Baseline", "id": None, "link": None, "precedence": 1}, "value": "7"}]}
        appendix = BaselineReportRenderer().render(parse_baseline_json(document), ReportOptions(), ReportPart.APPENDIX)
        self.assertIn("Weitere Quelle mit anderem Wert: Server Baseline → 7", appendix)
        self.assertIn("A local value wins.", appendix)

    def test_without_the_implementation_the_report_has_no_implementation_chapter(self):
        data = parse_baseline_json(as_layout_10(load_json(MEMBER_DE)))
        html = BaselineReportRenderer().render(data, ReportOptions())
        self.assertNotIn("Wie die Einstellungen umgesetzt sind", html)
        self.assertNotIn('data-title="Umsetzung"', html)
        self.assertIn("Maßnahmenplan", html)
        dashboard = BaselineDashboardRenderer().render(data, ReportOptions())
        self.assertIn('"enabled":false', dashboard)

    def test_incomplete_sources_and_a_baseline_that_does_not_fit_are_visible_in_all_documents(self):
        document = load_json(MEMBER_DE)
        document["baselines"][0]["fitsComputer"] = False
        document["metadata"]["policy"]["complete"] = False
        document["metadata"]["policy"]["problem"] = "The cached policy files of 'Broken GPO' were not found."
        data = parse_baseline_json(document)
        report = BaselineReportRenderer().render(data, ReportOptions())
        self.assertIn("Nicht alle Richtlinienquellen waren lesbar", report)
        self.assertIn("Broken GPO", report)
        dashboard = BaselineDashboardRenderer().render(data, ReportOptions())
        self.assertIn("Broken GPO", dashboard)
        self.assertIn('"fits":false', dashboard)

    def test_text_of_the_file_is_html_encoded_in_all_documents(self):
        document = load_json(MEMBER_DE)
        evil = "<script>alert(1)</script>"
        document["metadata"]["host"]["name"] = evil
        document["metadata"]["policy"]["appliedGpos"][0]["layer"]["name"] = evil
        document["metadata"]["collectionWarnings"].append(evil)
        result = document["baselines"][0]["results"][0]
        result["title"] = evil
        result["expected"] = evil
        result["actual"] = evil
        result["explanation"] = {"title": evil, "description": evil, "why": evil, "impact": evil}
        result["implementation"]["layer"] = {"kind": "domain-gpo", "name": evil, "id": None, "link": evil, "precedence": 1}
        data = parse_baseline_json(document)
        report = BaselineReportRenderer().render(data, ReportOptions(customer=evil))
        appendix = BaselineReportRenderer().render(data, ReportOptions(), ReportPart.APPENDIX)
        dashboard = BaselineDashboardRenderer().render(data, ReportOptions(customer=evil))
        for name, html in (("report", report), ("appendix", appendix)):
            self.assertNotIn("<script>alert(1)", html, name)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html, name)
        # the dashboard carries the text as JSON in a script element: it must not be able to close that element or to open a comment
        self.assertNotIn("<!--", dashboard.split('id="dashboard-data">')[1].split("</script>")[0])
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", dashboard.split("<title>")[1].split("</title>")[0])
        payload = dashboard.split('id="dashboard-data">')[1].split("</script>")[0]
        self.assertNotIn("</", payload)
        shown = next(r for r in json.loads(payload.replace("<\\/", "</"))["results"] if r["id"] == result["id"])
        self.assertEqual(evil, shown["title"])
        self.assertEqual(evil, shown["impl"]["layer"]["name"])

    def test_the_dashboard_model_is_consistent(self):
        html = BaselineDashboardRenderer().render(read_baseline(), ReportOptions(customer="Beispiel GmbH"))
        payload = json.loads(html.split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))
        data = read_baseline()
        self.assertEqual(343, len(payload["results"]))
        self.assertEqual(sum(a["total"] for a in payload["areas"]), len(payload["results"]))
        ids = {r["id"] for r in payload["results"]}
        for package in payload["packages"]:
            self.assertEqual(package["count"], len(package["ids"]))
            self.assertTrue(set(package["ids"]) <= ids)
        self.assertEqual(sum(p["count"] for p in payload["packages"]), sum(1 for r in payload["results"] if r["status"] in ("fail", "warn")))
        self.assertEqual(sum(k["n"] for k in payload["impl"]["items"]), sum(1 for r in payload["results"] if r["impl"]))
        self.assertEqual(data.baseline.summary.weighted_compliance_percent, payload["posture"]["index"])
        self.assertEqual("Beispiel GmbH", payload["meta"]["customer"])
        self.assertEqual("de", payload["meta"]["language"])
        # every key of the labels that the script reads exists in both languages
        for path in (MEMBER_DE, WIN11_EN):
            other = json.loads(BaselineDashboardRenderer().render(read_baseline(path), ReportOptions()).split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))
            self.assertEqual(set(payload["labels"]), set(other["labels"]))

    def test_the_dashboard_script_is_valid_javascript_and_uses_only_known_labels(self):
        script = (ROOT / "adsr_report" / "resources" / "baseline-dashboard.js").read_text(encoding="utf-8")
        used = set(re.findall(r"\bL\.([A-Za-z0-9_]+)", script)) | set(re.findall(r"\bL\[['\"]([A-Za-z0-9_]+)['\"]\]", script))
        html = BaselineDashboardRenderer().render(read_baseline(), ReportOptions())
        labels = set(json.loads(html.split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))["labels"])
        # keys that the script builds from other values ('sev' + severity, 'step' + n, the status keys) are in the labels as well
        self.assertEqual(set(), {u for u in used if u not in labels} - {"toLowerCase"}, "labels used by the script but missing")
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        result = subprocess.run([node, "--check", str(ROOT / "adsr_report" / "resources" / "baseline-dashboard.js")], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_no_document_names_another_tool_or_the_former_project_name(self):
        pattern = re.compile("castlepong|pingcastle|purple knight|audittap", re.IGNORECASE)
        for path in (MEMBER_DE, WIN11_EN):
            for html in (self.render(path), self.render(path, ReportPart.APPENDIX), BaselineDashboardRenderer().render(read_baseline(path), ReportOptions())):
                self.assertIsNone(pattern.search(html))


class CommandLineTests(unittest.TestCase):
    def test_the_command_line_writes_the_documents_of_both_kinds_of_file(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(0, run_main(str(MEMBER_DE), str(AD_SAMPLE), "--output-dir", out))
            names = sorted(os.listdir(out))
            self.assertIn("Baseline-de-Report.html", names)
            self.assertIn("Baseline-de-Anhang.html", names)
            self.assertIn("Baseline-de-Dashboard.html", names)
            self.assertIn("sample-en-Report.html", names)
            baseline = (Path(out) / "Baseline-de-Report.html").read_text(encoding="utf-8")
            ad = (Path(out) / "sample-en-Report.html").read_text(encoding="utf-8")
            self.assertIn("Windows Security Baseline", baseline)
            self.assertIn("Active Directory Security", ad)

    def test_only_selects_documents_for_a_baseline_file_too(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(0, run_main(str(WIN11_EN), "--output-dir", out, "--only", "dashboard"))
            self.assertEqual(["Baseline-en-Dashboard.html"], sorted(os.listdir(out)))

    def test_a_file_with_several_baselines_is_an_error_with_exit_code_1(self):
        document = load_json(MEMBER_DE)
        document["baselines"].append(copy.deepcopy(document["baselines"][0]))
        with tempfile.TemporaryDirectory() as out:
            path = Path(out) / "two-Findings.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            error = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(error):
                code = main([str(path), "--output-dir", out])
            self.assertEqual(1, code)
            self.assertIn("2 baselines", error.getvalue())
            self.assertEqual(["two-Findings.json"], sorted(os.listdir(out)))


class GoldenFileTests(unittest.TestCase):
    """The documents in example/baseline-* are the reference: the documents the renderer writes have to be identical byte for byte."""

    def setUp(self):
        self._tz = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Berlin"
        time.tzset()

    def tearDown(self):
        if self._tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self._tz
        time.tzset()

    def test_the_documents_are_identical_to_the_examples(self):
        cases = [
            ("baseline-member-de", "Baseline-de", "Beispiel GmbH", ["Report", "Anhang", "Dashboard"]),
            ("baseline-win11-en", "Baseline-en", "Example Ltd", ["Report", "Appendix", "Dashboard"]),
        ]
        for folder, stem, customer, documents in cases:
            with self.subTest(example=folder), tempfile.TemporaryDirectory() as out:
                self.assertEqual(0, run_main(str(EXAMPLES / folder / f"{stem}-Findings.json"), "--output-dir", out, "--customer", customer, "--author", "H. van Dorsten"))
                for document in documents:
                    name = f"{stem}-{document}.html"
                    self.assertEqual((EXAMPLES / folder / name).read_bytes(), (Path(out) / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
