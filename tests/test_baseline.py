"""Tests of the documents of the baseline scanner (Baseline-Security Scanner): reader, action plan, texts, report, appendix and dashboard.
Standard library only: python -m unittest discover -s tests -t . The example files in example/baseline-* are files of format 4.0 that the scanner
wrote in its simulation (data/baseline/*.json of the scanner repository). The files of layout 1.4 in tests/fixtures/legacy are read through the
legacy adapter; the tests of what only an older file can hold (layout 1.0, several baselines, a recommendation built by the renderer) use them."""

import contextlib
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
from adsr_report.model import legacy_adapter  # noqa: E402
from adsr_report.model.document import Document, DisplayStatus, ReportOptions  # noqa: E402
from adsr_report.model.reader import InvalidDataError, parse_document, read_document  # noqa: E402
from adsr_report.rendering.dashboard import DashboardRenderer  # noqa: E402
from adsr_report.rendering.report import ReportPart, ReportRenderer  # noqa: E402
from adsr_report.rendering.text import esc  # noqa: E402

EXAMPLES = ROOT / "example"
MEMBER_DE = EXAMPLES / "baseline-member-de" / "Baseline-de-Findings.json"
WIN11_EN = EXAMPLES / "baseline-win11-en" / "Baseline-en-Findings.json"
LEGACY = ROOT / "tests" / "fixtures" / "legacy"
LEGACY_MEMBER_DE = LEGACY / "baseline-member-de" / "Baseline-de-Findings.json"
LEGACY_WIN11_EN = LEGACY / "baseline-win11-en" / "Baseline-en-Findings.json"
AD_SAMPLE = ROOT / "tests" / "fixtures" / "sample-en-Findings.json"

#: the kind of an implementation and its key in the counts by implementation
IMPLEMENTATION_KEYS = {"GroupPolicy": "groupPolicy", "LocalPolicy": "localPolicy", "Mdm": "mdm", "LocalSetting": "localSetting", "Default": "default",
                       "Unknown": "unknown"}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_baseline(path: Path = MEMBER_DE) -> Document:
    data = read_document(str(path))
    assert data.is_baseline
    return data


def parse_baseline_json(document: dict) -> Document:
    data = parse_document(document)
    assert data.is_baseline
    return data


def implementation(item) -> dict | None:
    impl = item.data.get("implementation")
    return impl if isinstance(impl, dict) else None


def dashboard_model(html: str) -> dict:
    return json.loads(html.split('id="dashboard-data">')[1].split("</script>")[0].replace("<\\/", "</"))


def run_main(*args: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main(list(args))


def as_layout_10(document: dict) -> dict:
    """What a scanner of layout 1.0 wrote: no implementation, no policy, no counts by implementation."""
    d = copy.deepcopy(document)
    d["metadata"]["schemaVersion"] = "1.0"
    d["metadata"].pop("policy", None)
    d.pop("reportContent", None)
    for b in d["baselines"]:
        b["summary"].pop("byImplementation", None)
        for a in b["areas"]:
            a.pop("byImplementation", None)
        for r in b["results"]:
            r.pop("implementation", None)
            r.pop("recommendation", None)
    return d


class ReaderTests(unittest.TestCase):
    def test_a_baseline_file_is_recognised_and_read_completely(self):
        data = read_baseline()
        self.assertEqual("de", data.language)
        self.assertEqual("4.0", data.source_layout)
        self.assertEqual("SIM-MS01", data.target.name)
        self.assertEqual("SIM-MS01 (corp.example.com)", data.target.display_name)
        baseline = data.scanner_data["baseline"]
        self.assertEqual("cis-server2022", baseline["id"])
        self.assertTrue(baseline["fitsComputer"])
        self.assertEqual(343, len(data.items))
        self.assertEqual(343, data.rating.counts["total"])
        self.assertEqual(22, len(data.areas))
        self.assertTrue(any(implementation(i) is not None for i in data.items))
        gpos = data.scanner_data["policy"]["appliedGpos"]
        self.assertEqual(2, len(gpos))
        self.assertEqual("CIS Member Server Hardening", gpos[0]["layer"]["name"])
        self.assertEqual(1, gpos[0]["layer"]["precedence"])
        counts = data.rating.counts
        self.assertEqual(343, sum(counts[s] for s in DisplayStatus.SCALE))
        summary = data.scanner_data["summary"]
        # not configured counts as not met, like a deviation
        self.assertEqual(summary["deviates"] + summary["notConfigured"], counts["fail"])
        self.assertEqual(sum(1 for i in data.items if i.is_open), counts["fail"])

    def test_the_counts_by_implementation_are_those_of_the_file_and_add_up(self):
        data = read_baseline()
        by = data.scanner_data["summary"]["byImplementation"]
        kinds = [implementation(i)["kind"] for i in data.items if implementation(i) is not None]
        for kind, key in IMPLEMENTATION_KEYS.items():
            self.assertEqual(kinds.count(kind), by[key], kind)
        self.assertEqual(sum(by.values()), len(kinds))

    def test_the_win11_file_has_mdm_and_is_english(self):
        data = read_baseline(WIN11_EN)
        self.assertEqual("en", data.language)
        mdm = data.scanner_data["policy"]["mdm"]
        self.assertTrue(mdm["enrolled"])
        self.assertEqual("MS DM Server", mdm["provider"])
        self.assertTrue(any((implementation(i) or {}).get("kind") == "Mdm" for i in data.items))

    def test_the_status_of_the_scanner_becomes_a_display_status(self):
        expected = {"Compliant": "pass", "DefaultCompliant": "pass", "Deviates": "fail", "NotConfigured": "fail", "NotAssessable": "notAssessable",
                    "Accepted": "accepted", "Manual": "manual", "NotApplicable": "notApplicable"}
        for path in (MEMBER_DE, LEGACY_MEMBER_DE):
            with self.subTest(path.parent.name):
                data = read_baseline(path)
                seen = set()
                for i in data.items:
                    self.assertEqual(expected[i.status], i.display_status, i.id)
                    seen.add(i.status)
                self.assertGreaterEqual(len(seen), 4)
                # "not configured" counts as not met: it is open, like a deviation
                self.assertTrue(all(i.is_open for i in data.items if i.status in ("Deviates", "NotConfigured")))
                # the label of the scanner names what the shared display status does not tell apart
                item = next(i for i in data.items if i.status == "NotConfigured")
                self.assertEqual("Nicht konfiguriert", data.status_label(item))

    def test_a_legacy_file_is_read_into_the_same_document_as_the_file_of_format_4(self):
        legacy, current = read_baseline(LEGACY_MEMBER_DE), read_baseline(MEMBER_DE)
        self.assertEqual("1.4", legacy.source_layout)
        self.assertEqual([(i.id, i.status, i.display_status, i.severity) for i in current.items],
                         [(i.id, i.status, i.display_status, i.severity) for i in legacy.items])
        self.assertEqual(current.rating.counts, legacy.rating.counts)
        self.assertEqual(current.rating.fail_by_severity, legacy.rating.fail_by_severity)
        self.assertEqual((current.rating.score, current.rating.grade), (legacy.rating.score, legacy.rating.grade))
        self.assertEqual([a.id for a in current.areas], [a.id for a in legacy.areas])

    def test_a_file_of_layout_10_is_read_without_the_implementation(self):
        data = parse_baseline_json(as_layout_10(load_json(LEGACY_MEMBER_DE)))
        self.assertEqual("1.0", data.source_layout)
        self.assertFalse(any(implementation(i) is not None for i in data.items))
        self.assertIsNone(data.scanner_data["policy"])
        self.assertNotIn("byImplementation", data.scanner_data["summary"])

    def test_several_baselines_in_one_file_are_refused_with_a_message_that_says_what_to_do(self):
        document = load_json(LEGACY_MEMBER_DE)
        document["baselines"].append(copy.deepcopy(document["baselines"][0]))
        with self.assertRaises(InvalidDataError) as caught:
            parse_document(document)
        self.assertIn("2 baselines", str(caught.exception))
        self.assertIn("--benchmark", str(caught.exception))

    def test_another_major_version_is_refused(self):
        document = load_json(LEGACY_MEMBER_DE)
        document["metadata"]["schemaVersion"] = "2.0"
        with self.assertRaises(InvalidDataError) as caught:
            parse_document(document)
        self.assertIn("2.0", str(caught.exception))
        self.assertIn("1.x", str(caught.exception))

    def test_a_baseline_without_results_is_refused(self):
        document = load_json(LEGACY_MEMBER_DE)
        del document["baselines"][0]["results"]
        with self.assertRaises(InvalidDataError):
            parse_document(document)

    def test_the_two_kinds_of_file_are_told_apart(self):
        self.assertFalse(read_document(str(AD_SAMPLE)).is_baseline)
        self.assertTrue(read_document(str(MEMBER_DE)).is_baseline)
        self.assertTrue(read_document(str(LEGACY_MEMBER_DE)).is_baseline)
        with self.assertRaises(InvalidDataError):
            parse_document({"metadata": {}})


def package_group(package_id: str) -> str:
    """The group of a work package by its id: gpo, override, area or the kind of implementation."""
    prefix = package_id.split(":", 1)[0]
    return prefix if prefix in ("gpo", "override", "area") else package_id


class PlanTests(unittest.TestCase):
    """The work packages of the baseline. The scanner writes them (format 4.0); for an older file the legacy adapter builds them the same way."""

    def test_work_packages_are_grouped_by_the_group_policy_object(self):
        for path in (MEMBER_DE, LEGACY_MEMBER_DE):
            with self.subTest(path.parent.name):
                data = read_baseline(path)
                packages = [k for _, _, k in data.plan.packages]
                open_items = [i for i in data.items if i.is_open]
                self.assertEqual(len(open_items), sum(len(k.item_ids) for k in packages))
                self.assertEqual({i.id for i in open_items}, {x for k in packages for x in k.item_ids})
                first = packages[0]
                self.assertEqual("gpo", package_group(first.id))
                self.assertEqual("CIS Member Server Hardening", first.title)
                self.assertEqual("OU=Servers,DC=corp,DC=example,DC=com", first.gpo["link"])
                self.assertTrue(all(implementation(data.item(x))["layer"]["name"] == first.title for x in first.item_ids))
                # the groups of the Group Policy objects come before the other kinds, one phase per kind of group
                groups = [package_group(k.id) for k in packages]
                order = legacy_adapter._GROUP_ORDER
                self.assertEqual(groups, sorted(groups, key=order.index))
                self.assertEqual(len(data.plan.phases), len(dict.fromkeys(groups)))
                self.assertTrue(all(p.when == "" for p in data.plan.phases))
                # inside a package the most severe settings come first
                for k in packages:
                    ranks = [data.item(x).severity_rank for x in k.item_ids]
                    self.assertEqual(sorted(ranks, reverse=True), ranks)
                    self.assertEqual(len(k.item_ids), k.fail)
                # the score goes up from package to package and ends where every open setting is met
                scores = [data.plan.score_now] + [k.score_after for k in packages]
                self.assertEqual(scores, sorted(scores))
                self.assertEqual(data.rating.score, data.plan.score_now)
                self.assertEqual(100, scores[-1])

    def test_the_legacy_adapter_builds_the_plan_the_scanner_writes(self):
        for current, legacy in ((MEMBER_DE, LEGACY_MEMBER_DE), (WIN11_EN, LEGACY_WIN11_EN)):
            with self.subTest(current.parent.name):
                a, b = read_baseline(current).plan, read_baseline(legacy).plan
                self.assertEqual((a.score_now, a.note), (b.score_now, b.note))
                self.assertEqual([(p.number, p.title, p.when, p.score_after) for p in a.phases], [(p.number, p.title, p.when, p.score_after) for p in b.phases])
                self.assertEqual([(k.id, k.title, k.goal, k.fail, k.score_before, k.score_after, tuple(k.item_ids), k.gpo) for _, _, k in a.packages],
                                 [(k.id, k.title, k.goal, k.fail, k.score_before, k.score_after, tuple(k.item_ids), k.gpo) for _, _, k in b.packages])

    def test_a_setting_that_a_local_value_overrides_is_grouped_under_the_group_policy_object_it_overrides(self):
        document = load_json(LEGACY_MEMBER_DE)
        target = next(r for r in document["baselines"][0]["results"] if r["status"] == "Deviates")
        target["implementation"] = {"kind": "LocalSetting", "confidence": "inferred", "basis": "differs-from-policy", "layer": None, "note": None,
                                    "overridden": [{"layer": {"kind": "domain-gpo", "name": "Server Baseline", "id": "{AAAAAAAA-0000-0000-0000-000000000001}", "link": "DC=x", "precedence": 1}, "value": "1"}]}
        data = parse_baseline_json(document)
        override = [k for _, _, k in data.plan.packages if package_group(k.id) == "override"]
        self.assertEqual(1, len(override))
        self.assertEqual("Server Baseline", override[0].title)
        self.assertEqual({"name": "Server Baseline", "id": "{AAAAAAAA-0000-0000-0000-000000000001}", "link": "DC=x"}, dict(override[0].gpo))
        self.assertIn(target["id"], override[0].item_ids)
        # the goal is the scanner's (reportContent.packages of layout 1.4), in the language of the file
        self.assertIn("übersteuert", override[0].goal)

    def test_without_the_implementation_the_packages_are_the_areas(self):
        data = parse_baseline_json(as_layout_10(load_json(LEGACY_MEMBER_DE)))
        packages = [k for _, _, k in data.plan.packages]
        self.assertTrue(packages)
        self.assertTrue(all(package_group(k.id) == "area" and k.gpo is None for k in packages))
        self.assertEqual(sum(1 for i in data.items if i.is_open), sum(len(k.item_ids) for k in packages))

    def test_the_recommendation_follows_the_implementation(self):
        # format 4.0 and layout 1.4: the scanner writes the recommendation, the renderer shows it as written
        data = read_baseline()
        document = load_json(MEMBER_DE)
        for item, written in zip(data.items, document["items"]):
            self.assertEqual(written["recommendation"], item.recommendation, item.id)
        dashboard = {i["id"]: i for i in dashboard_model(DashboardRenderer().render(data))["items"]}
        gpo_item = next(i for i in data.items if i.is_open and (implementation(i) or {}).get("kind") == "GroupPolicy")
        self.assertTrue(gpo_item.recommendation)
        self.assertEqual(gpo_item.recommendation, dashboard[gpo_item.id]["rec"])

        # a file before layout 1.4 has none: the legacy adapter builds it by how the setting is implemented, as the scanner does
        legacy = load_json(LEGACY_MEMBER_DE)
        results = legacy["baselines"][0]["results"]
        gpo = next(r for r in results if r["status"] == "Deviates" and r["implementation"]["kind"] == "GroupPolicy" and r["implementation"]["layer"])
        default = next(r for r in results if r["status"] in ("Deviates", "NotConfigured") and r["implementation"]["kind"] == "Default")
        met = next(r for r in results if r["status"] == "Compliant")
        written = gpo["recommendation"]
        for r in (gpo, default, met):
            del r["recommendation"]

        def built(document: dict) -> dict:
            return {i["id"]: i["recommendation"] for i in legacy_adapter.to_format_4(document)["items"]}

        german = built(legacy)
        self.assertIn(gpo["implementation"]["layer"]["name"], german[gpo["id"]])
        self.assertIn(gpo["expected"], german[gpo["id"]])
        self.assertEqual(written, german[gpo["id"]])
        self.assertIn("Richtlinie", german[default["id"]])
        self.assertEqual("", german[met["id"]])
        legacy["metadata"]["language"] = "en"
        english = built(legacy)[gpo["id"]]
        self.assertIn("Change it in the Group Policy", english)
        if gpo["implementation"]["layer"].get("link"):
            self.assertIn(" (linked to ", english)
        self.assertNotIn("verknüpft", english)

    def test_the_hints_count_what_is_fragile_and_do_not_touch_the_score(self):
        for path in (MEMBER_DE, LEGACY_MEMBER_DE):
            with self.subTest(path.parent.name):
                data = read_baseline(path)
                hints = {n.key: n for n in data.notes if not n.ids}
                met = [i for i in data.items if i.display_status == DisplayStatus.PASS and implementation(i) is not None]
                self.assertEqual(sum(1 for i in met if implementation(i)["kind"] == "Default"), hints["default-only"].count)
                self.assertEqual(sum(1 for i in met if implementation(i)["kind"] == "LocalSetting"), hints["local-only"].count)
                self.assertIn(str(hints["local-only"].count), hints["local-only"].text)
                # the hints are notes on the run; the dashboard shows them in the implementation view
                model = dashboard_model(DashboardRenderer().render(data))
                self.assertEqual([h.key for h in hints.values()], [h["key"] for h in model["baseline"]["impl"]["hints"]])


class DocumentTests(unittest.TestCase):
    def render(self, path: Path, part: ReportPart = ReportPart.MAIN, **options) -> str:
        return ReportRenderer().render(read_baseline(path), ReportOptions(**options), part)

    def model(self, path: Path) -> dict:
        return dashboard_model(DashboardRenderer().render(read_baseline(path), ReportOptions()))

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
            text = data.management_summary
            self.assertTrue(text)
            self.assertEqual(text, ReportRenderer.management_summary_text(data))
            self.assertIn('<p class="summary-text">' + esc(text) + "</p>", self.render(path))
            self.assertEqual(text, self.model(path)["summary"])
        # the text is that of the scanner, graded by the grade of the file; the renderer does not derive it
        document = load_json(MEMBER_DE)
        document["managementSummary"] = {"grade": "F", "text": "Ein Text des Scanners <b>ohne</b> Logik des Renderers."}
        html = ReportRenderer().render(parse_baseline_json(document), ReportOptions())
        self.assertIn("Ein Text des Scanners &lt;b&gt;ohne&lt;/b&gt; Logik des Renderers.", html)
        self.assertNotIn("entspricht der Baseline", html.split("Management Summary")[1].split("</section>")[0])

    def test_a_file_without_a_summary_shows_none(self):
        for path, delete in ((MEMBER_DE, lambda d: d.pop("managementSummary")), (LEGACY_MEMBER_DE, lambda d: d["baselines"][0].pop("managementSummary"))):
            with self.subTest(path.parent.name):
                document = load_json(path)
                delete(document)
                data = parse_baseline_json(document)
                self.assertEqual("", data.management_summary)
                self.assertNotIn('class="summary-text"', ReportRenderer().render(data, ReportOptions()))
                self.assertEqual("", dashboard_model(DashboardRenderer().render(data, ReportOptions()))["summary"])

    def test_the_title_comes_from_the_file_in_all_documents(self):
        document = load_json(MEMBER_DE)
        document["metadata"]["reportTitle"] = "Mein Rechnerbericht"
        document["metadata"]["tool"].update(product="Mein Produkt", name="Mein-Scanner", version="v7.8.9")
        data = parse_baseline_json(document)
        self.assertEqual("Mein Rechnerbericht", data.report_title)
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        appendix = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"), ReportPart.APPENDIX)
        dashboard = DashboardRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn("<title>Mein Rechnerbericht · Kunde AG</title>", report)
        self.assertIn('<h1 class="cover-title">Mein Rechnerbericht</h1>', report)
        self.assertIn("MEIN RECHNERBERICHT · Kunde AG", report)
        self.assertIn('<div class="cover-sub">Mein Produkt · Mein-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>Mein-Scanner v7.8.9</td>", report)
        self.assertIn("<title>Mein Rechnerbericht · Technischer Anhang · Kunde AG</title>", appendix)
        self.assertIn("<title>Mein Rechnerbericht · Dashboard · Kunde AG</title>", dashboard)
        model = dashboard_model(dashboard)["meta"]
        self.assertEqual("Mein Rechnerbericht", model["title"])
        self.assertEqual(("Mein Produkt", "Mein-Scanner", "v7.8.9", "Mein-Scanner v7.8.9"),
                         (model["product"], model["tool"], model["toolVersion"], model["version"]))
        self.assertNotIn("AD-Security-Scanner", report.split("<title>")[1].split("</title>")[0])
        for name in ("r-tec Security Scanner", "Baseline-Security Scanner"):
            self.assertNotIn(name, report.split("</style>")[1], name)

    def test_an_older_file_without_product_shows_the_name_alone_and_the_version_as_written(self):
        document = load_json(LEGACY_MEMBER_DE)
        document["metadata"]["tool"] = {"name": "AD-Security-Scanner-Baseline", "version": "1.0.0"}
        data = parse_baseline_json(document)
        self.assertEqual("", data.tool.product)
        self.assertEqual("AD-Security-Scanner-Baseline", data.product_line)
        self.assertEqual("AD-Security-Scanner-Baseline 1.0.0", data.tool_label)
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">AD-Security-Scanner-Baseline</div>', report)
        meta = dashboard_model(DashboardRenderer().render(data, ReportOptions()))["meta"]
        self.assertEqual(("", "1.0.0"), (meta["product"], meta["toolVersion"]))

    def test_a_file_without_a_title_uses_the_name_of_the_scanner(self):
        document = load_json(LEGACY_MEMBER_DE)
        del document["metadata"]["reportTitle"]
        self.assertEqual(document["metadata"]["tool"]["name"], parse_baseline_json(document).report_title)

    def test_the_appendix_lists_source_implementation_and_explanation(self):
        appendix = self.render(MEMBER_DE, ReportPart.APPENDIX)
        for text in ("Technischer<br>Anhang", "Quelle des Werts", "secedit", "Umsetzung", "Beschreibung", "Warum", "Auswirkung", "CIS Controls v8.1"):
            self.assertIn(text, appendix, text)
        self.assertNotIn("Management Summary", appendix)

    def test_the_appendix_names_the_sources_that_define_another_value(self):
        document = load_json(MEMBER_DE)
        target = next(i for i in document["items"] if i["status"] == "Deviates")
        target["setting"]["implementation"] = {
            "kind": "LocalSetting", "confidence": "inferred", "basis": "differs-from-policy", "layer": None, "note": "A local value wins.",
            "overridden": [{"layer": {"kind": "domain-gpo", "name": "Server Baseline", "id": None, "link": None, "precedence": 1}, "value": "7"}]}
        appendix = ReportRenderer().render(parse_baseline_json(document), ReportOptions(), ReportPart.APPENDIX)
        self.assertIn("Weitere Quelle mit anderem Wert: Server Baseline → 7", appendix)
        self.assertIn("A local value wins.", appendix)

    def test_without_the_implementation_the_report_has_no_implementation_chapter(self):
        data = parse_baseline_json(as_layout_10(load_json(LEGACY_MEMBER_DE)))
        html = ReportRenderer().render(data, ReportOptions())
        self.assertNotIn("Wie die Einstellungen umgesetzt sind", html)
        self.assertNotIn('data-title="Umsetzung"', html)
        self.assertIn("Maßnahmenplan", html)
        self.assertFalse(dashboard_model(DashboardRenderer().render(data, ReportOptions()))["baseline"]["impl"]["enabled"])

    def test_incomplete_sources_and_a_baseline_that_does_not_fit_are_visible_in_all_documents(self):
        # format 4.0: the scanner writes both as limitations of the run; layout 1.4: the legacy adapter writes them from the file
        current = load_json(MEMBER_DE)
        current["scannerData"]["baseline"]["fitsComputer"] = False
        current["scannerData"]["policy"].update(complete=False, problem="The cached policy files of 'Broken GPO' were not found.")
        current["collection"]["limitations"] += [
            {"key": "policySourcesIncomplete", "text": "Nicht alle Richtlinienquellen waren lesbar: 'Broken GPO' fehlt."},
            {"key": "baselineDoesNotFit", "text": "Die gewählte Baseline ist nicht für diesen Rechner geschrieben.", "banner": "Baseline passt nicht zum Rechner"}]
        legacy = load_json(LEGACY_MEMBER_DE)
        legacy["baselines"][0]["fitsComputer"] = False
        legacy["metadata"]["policy"]["complete"] = False
        legacy["metadata"]["policy"]["problem"] = "The cached policy files of 'Broken GPO' were not found."
        for name, document in (("4.0", current), ("1.4", legacy)):
            with self.subTest(name):
                data = parse_baseline_json(document)
                self.assertEqual({"policySourcesIncomplete", "baselineDoesNotFit"}, {x.key for x in data.limitations} & {"policySourcesIncomplete", "baselineDoesNotFit"})
                report = ReportRenderer().render(data, ReportOptions())
                self.assertIn("Nicht alle Richtlinienquellen waren lesbar", report)
                self.assertIn("Broken GPO", report)
                model = dashboard_model(DashboardRenderer().render(data, ReportOptions()))
                self.assertIn("Broken GPO", model["baseline"]["impl"]["policy"]["problem"])
                self.assertFalse(model["baseline"]["impl"]["policy"]["complete"])
                self.assertIn("Baseline passt nicht zum Rechner", model["banners"])

    def test_text_of_the_file_is_html_encoded_in_all_documents(self):
        document = load_json(MEMBER_DE)
        evil = "<script>alert(1)</script>"
        document["metadata"]["target"].update(name=evil, displayName=evil)
        document["scannerData"]["host"]["name"] = evil
        document["scannerData"]["policy"]["appliedGpos"][0]["layer"]["name"] = evil
        document["collection"]["warnings"].append(evil)
        item = document["items"][0]
        item["title"] = evil
        setting = item["setting"]
        setting["expected"] = evil
        setting["actual"] = evil
        setting["explanation"] = {"title": evil, "description": evil, "why": evil, "impact": evil}
        setting["implementation"]["layer"] = {"kind": "domain-gpo", "name": evil, "id": None, "link": evil, "precedence": 1}
        data = parse_baseline_json(document)
        report = ReportRenderer().render(data, ReportOptions(customer=evil))
        appendix = ReportRenderer().render(data, ReportOptions(), ReportPart.APPENDIX)
        dashboard = DashboardRenderer().render(data, ReportOptions(customer=evil))
        for name, html in (("report", report), ("appendix", appendix)):
            self.assertNotIn("<script>alert(1)", html, name)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html, name)
        # the dashboard carries the text as JSON in a script element: it must not be able to close that element or to open a comment
        payload = dashboard.split('id="dashboard-data">')[1].split("</script>")[0]
        self.assertNotIn("<!--", payload)
        self.assertNotIn("</", payload)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", dashboard.split("<title>")[1].split("</title>")[0])
        shown = next(i for i in json.loads(payload.replace("<\\/", "</"))["items"] if i["id"] == item["id"])
        self.assertEqual(evil, shown["title"])
        self.assertEqual(evil, shown["impl"]["layer"]["name"])

    def test_the_dashboard_model_is_consistent(self):
        data = read_baseline()
        payload = dashboard_model(DashboardRenderer().render(data, ReportOptions(customer="Beispiel GmbH")))
        self.assertEqual(343, len(payload["items"]))
        self.assertEqual(sum(a["total"] for a in payload["areas"]), len(payload["items"]))
        ids = {i["id"] for i in payload["items"]}
        packages = [k for p in payload["plan"]["phases"] for k in p["packages"]]
        for package in packages:
            self.assertEqual(package["fail"], len(package["items"]))
            self.assertEqual(package["fail"], package["high"] + package["medium"] + package["low"])
            self.assertTrue(set(package["items"]) <= ids)
        self.assertEqual(sum(k["fail"] for k in packages), sum(1 for i in payload["items"] if i["status"] == "fail"))
        self.assertEqual(sum(k["n"] for k in payload["baseline"]["impl"]["items"]), sum(1 for i in payload["items"] if i["impl"]))
        self.assertEqual(data.rating.score, payload["posture"]["index"])
        self.assertEqual("Beispiel GmbH", payload["meta"]["customer"])
        self.assertEqual("de", payload["meta"]["language"])
        # there is no status warn: the classes are the display statuses
        self.assertTrue({i["status"] for i in payload["items"]} <= set(DisplayStatus.SCALE))
        # every key of the labels that the script reads exists in both languages
        for path in (MEMBER_DE, WIN11_EN):
            self.assertEqual(set(payload["labels"]), set(self.model(path)["labels"]))

    def test_the_dashboard_script_is_valid_javascript_and_uses_only_known_labels(self):
        resources = ROOT / "adsr_report" / "resources"
        scripts = [resources / "dashboard-baseline.js", resources / "dashboard.js"]
        used = set()
        for script in scripts:
            text = script.read_text(encoding="utf-8")
            used |= set(re.findall(r"\bL\.([A-Za-z0-9_]+)", text)) | set(re.findall(r"\bL\[['\"]([A-Za-z0-9_]+)['\"]\]", text))
        labels = set(self.model(MEMBER_DE)["labels"])
        # keys that the script builds from other values ('sev' + severity, 'step' + n, the status keys) are in the labels as well
        self.assertEqual(set(), {u for u in used if u not in labels} - {"toLowerCase"}, "labels used by the script but missing")
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        for script in scripts:
            result = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
            self.assertEqual(0, result.returncode, result.stderr)

    def test_no_document_names_another_tool_or_the_former_project_name(self):
        pattern = re.compile("castlepong|pingcastle|purple knight|audittap", re.IGNORECASE)
        for path in (MEMBER_DE, WIN11_EN, LEGACY_MEMBER_DE):
            for html in (self.render(path), self.render(path, ReportPart.APPENDIX), DashboardRenderer().render(read_baseline(path), ReportOptions())):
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
        document = load_json(LEGACY_MEMBER_DE)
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


@unittest.skipUnless(hasattr(time, "tzset"), "needs time.tzset")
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



def with_office(document: dict) -> dict:
    """A baseline file of format 4.0 with Microsoft Office checked next to the baseline of the system (applicationBaselines): two settings of Excel."""
    d = copy.deepcopy(document)
    counts = {"total": 2, "pass": 1, "fail": 1, "accepted": 0, "manual": 0, "manualReview": 0, "notAssessable": 0, "notApplicable": 0}

    def item(item_id: str, status: str, display: str) -> dict:
        return {"id": item_id, "kind": "setting", "title": f"Ensure '{item_id}' is set to 'Enabled'", "area": "microsoft-excel", "areas": ["microsoft-excel"],
                "severity": "High", "status": status, "displayStatus": display, "summary": "", "description": "", "recommendation": "", "controls": [],
                "setting": {"expected": "1", "actual": "1" if display == "pass" else "0", "cisId": item_id[7:], "section": "Excel Options > Security",
                            "profile": "L1", "source": {"collector": "registry", "path": "HKU\\S-1-5-21-1-2-3-1001\\software\\policies\\microsoft\\office\\16.0\\excel\\security",
                                                        "name": "x", "type": "REG_DWORD", "note": None},
                            "explanation": None, "implementation": None, "note": None}}

    d["applicationBaselines"] = [{
        "id": "microsoft-office", "title": "Microsoft Office", "assessed": True,
        "text": "Gefunden: Microsoft 365 Apps for enterprise 16.0.1 (Click-to-Run).",
        "installation": {"product": "Microsoft 365 Apps for enterprise", "version": "16.0.1", "installType": "ClickToRun", "registryVersion": "16.0",
                         "platform": "x64", "channel": "Current Channel", "productIds": ["O365ProPlusRetail"]},
        "baseline": {"id": "cis-office", "name": "CIS Microsoft Office Enterprise Benchmark v2.0.1", "source": "CIS Benchmark", "catalogVersion": 1, "level": 1,
                     "excluded": {"byLevel": 11, "byRole": 0, "byVersion": 0}},
        "rating": {"score": 75, "scoreLabel": "Gewichtete Konformität", "grade": "C", "coverage": 100, "counts": counts,
                   "failBySeverity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                   "secondary": [{"key": "compliancePercent", "label": "Konformität", "value": 50}]},
        "areas": [{"id": "microsoft-excel", "order": 1, "title": "Microsoft Excel", "shortTitle": "Microsoft Excel", "summary": "", "status": "fail", "score": 50,
                   "grade": None, "counts": counts, "itemIds": ["CISOFF-2.2.1", "CISOFF-2.2.2"], "openItemIds": ["CISOFF-2.2.2"]}],
        "items": [item("CISOFF-2.2.1", "Compliant", "pass"), item("CISOFF-2.2.2", "Deviates", "fail")],
    }]
    return d


class OfficeTests(unittest.TestCase):
    """Microsoft Office, checked by the scanner next to the baseline of the operating system (applicationBaselines)."""

    def test_office_is_read_apart_from_the_entries_of_the_system(self):
        source = load_json(MEMBER_DE)
        doc = parse_baseline_json(with_office(source))
        office = doc.applications[0]
        self.assertEqual("microsoft-office", office.id)
        self.assertTrue(office.assessed)
        self.assertEqual("C", office.rating.grade)
        self.assertEqual(["CISOFF-2.2.1", "CISOFF-2.2.2"], [i.id for i in office.items_of(office.areas[0])])
        self.assertIsNone(doc.item("CISOFF-2.2.1"))
        self.assertEqual(len(source["items"]), len(doc.items))

    def test_the_dashboard_has_a_page_of_microsoft_office_with_its_products_and_settings(self):
        doc = parse_baseline_json(with_office(load_json(MEMBER_DE)))
        html = DashboardRenderer().render(doc)
        model = dashboard_model(html)
        office = model["baseline"]["applications"][0]
        self.assertEqual("Microsoft Office", office["title"])
        self.assertIn(["Updatekanal", "Current Channel"], office["facts"])
        self.assertEqual(75, office["posture"]["index"])
        self.assertEqual("Microsoft Excel", office["areas"][0]["title"])
        # the open setting first, with its section and its own area
        self.assertEqual(["CISOFF-2.2.2", "CISOFF-2.2.1"], [i["id"] for i in office["items"]])
        self.assertEqual("Excel Options > Security", office["items"][0]["section"])
        self.assertEqual("microsoft-excel", office["items"][0]["area"])
        # the settings of Office are not in the list of all settings
        self.assertNotIn("CISOFF-2.2.1", {i["id"] for i in model["items"]})
        self.assertEqual("office", office["route"])
        self.assertEqual("Anwendung", office["areaLabel"])

    def test_the_side_bar_names_the_system_and_folds_the_areas(self):
        data = load_json(MEMBER_DE)
        self.assertEqual("Windows Server 2022", dashboard_model(DashboardRenderer().render(parse_baseline_json(data)))["labels"]["navSystem"])
        data["scannerData"]["os"].update(family="Windows 11", windows11Release="26H2")
        self.assertEqual("Windows 11 26H2", dashboard_model(DashboardRenderer().render(parse_baseline_json(data)))["labels"]["navSystem"])
        data["scannerData"]["os"].update(family="Windows 10", windows11Release=None, featureRelease="1809")
        self.assertEqual("Windows 10 1809", dashboard_model(DashboardRenderer().render(parse_baseline_json(data)))["labels"]["navSystem"])
        data["scannerData"]["os"].update(family=None, featureRelease=None)
        self.assertEqual("Bereiche", dashboard_model(DashboardRenderer().render(parse_baseline_json(data)))["labels"]["navSystem"])
        resources = ROOT / "adsr_report" / "resources"
        script = (resources / "dashboard-baseline.js").read_text(encoding="utf-8")
        self.assertIn("api.navGroup('areas', 'areas', L.navSystem", script)
        self.assertIn("api.navGroup(app.route", script)
        self.assertIn('aria-expanded="false"', (resources / "dashboard.js").read_text(encoding="utf-8"))
        # the list of all settings holds those of the applications as well, with a filter by baseline
        self.assertIn("moreItems: checked.length", script)
        self.assertIn('id="f-base"', (resources / "dashboard.js").read_text(encoding="utf-8"))
        # a setting of an application opens the drawer, like one of the system: the styles of its headings belong to the drawer
        self.assertIn('class="o-item" data-finding=', script)
        self.assertIn("api.setList(shown)", script)
        # a cell with display: flex leaves the row of the table and breaks its line
        self.assertNotIn('<td class="o-cell"', script)

    def test_the_open_settings_of_the_areas_add_up_to_those_of_the_application(self):
        # the side bar shows the number of settings that are not met: per area and, as their sum, per application
        for app in dashboard_model(DashboardRenderer().render(parse_baseline_json(self.with_browser())))["baseline"]["applications"]:
            self.assertEqual(sum(1 for i in app["items"] if i["status"] == "fail"), app["posture"]["fail"])
            for area in app["areas"]:
                self.assertEqual(sum(1 for i in app["items"] if i["status"] == "fail" and i["area"] == area["id"]), area["fail"])

    def test_a_file_without_office_has_no_page_of_office(self):
        model = dashboard_model(DashboardRenderer().render(read_baseline()))
        self.assertEqual([], model["baseline"]["applications"])

    def test_the_findings_file_with_office_follows_the_schema_copy(self):
        from adsr_report.model.findings_schema import document_violations
        self.assertEqual([], list(document_violations(with_office(load_json(MEMBER_DE))))[:5])

    def render_office(self, part: ReportPart, assessed: bool = True) -> str:
        data = with_office(load_json(MEMBER_DE))
        if not assessed:
            office = data["applicationBaselines"][0]
            office.update(assessed=False, rating=None, areas=[], items=[])
        return ReportRenderer().render(parse_baseline_json(data), ReportOptions(), part)

    def test_the_report_has_a_chapter_of_microsoft_office_with_the_settings_not_met(self):
        html = self.render_office(ReportPart.MAIN)
        self.assertIn('data-title="Microsoft Office"', html)
        self.assertIn("Gefunden: Microsoft 365 Apps for enterprise 16.0.1 (Click-to-Run).", html)
        for text in ("Gefundene Installation", "Current Channel", "Ergebnis je Anwendung", "Microsoft Excel (1)", "Excel Options &gt; Security"):
            self.assertIn(text, html, text)
        # the open setting is listed, the setting met only counted
        self.assertIn(">CISOFF-2.2.2<", html)
        self.assertNotIn(">CISOFF-2.2.1<", html)
        self.assertIn("1 erfüllte Einstellung ist hier nicht einzeln aufgeführt", html)
        # after the chapters of the areas, before the method
        self.assertLess(html.index('data-title="Microsoft Office"'), html.index('data-title="Methodik"'))
        # the cover names the product found
        self.assertIn("<tr><td>Microsoft Office</td><td>Microsoft 365 Apps for enterprise</td></tr>", html)

    def test_the_appendix_has_a_chapter_of_microsoft_office(self):
        html = self.render_office(ReportPart.APPENDIX)
        self.assertIn('data-kicker="B · Microsoft Office"', html)
        self.assertIn(">CISOFF-2.2.2<", html)
        self.assertNotIn(">CISOFF-2.2.1<", html)
        self.assertIn("HKU\\S-1-5-21-1-2-3-1001", html)

    def test_office_that_was_not_assessed_shows_only_what_was_found(self):
        html = self.render_office(ReportPart.MAIN, assessed=False)
        self.assertIn('data-title="Microsoft Office"', html)
        self.assertIn("Gefundene Installation", html)
        self.assertNotIn("Ergebnis je Anwendung", html)
        self.assertNotIn('data-kicker="B · Microsoft Office"', self.render_office(ReportPart.APPENDIX, assessed=False))

    def with_browser(self) -> dict:
        """Office and a second application with product and version only, its area a section of the benchmark."""
        data = with_office(load_json(MEMBER_DE))
        browser = copy.deepcopy(data["applicationBaselines"][0])
        browser.update(id="google-chrome", title="Google Chrome", text="Gefunden: Google Chrome 128.0.6613.120.",
                       installation={"product": "Google Chrome", "version": "128.0.6613.120"})
        browser["baseline"]["name"] = "CIS Google Chrome Benchmark v3.0.0"
        browser["areas"][0].update(id="google-chrome", title="Google Chrome", shortTitle="Google Chrome", itemIds=["CISCHR-1.1", "CISCHR-1.2"], openItemIds=["CISCHR-1.2"])
        for item, new_id in zip(browser["items"], ("CISCHR-1.1", "CISCHR-1.2")):
            item.update(id=new_id, area="google-chrome", areas=["google-chrome"])
            item["setting"]["source"]["path"] = "HKLM\\software\\policies\\google\\chrome"
        data["applicationBaselines"].append(browser)
        return data

    def test_a_second_application_has_its_own_page_chapter_and_appendix_chapter(self):
        from adsr_report.model.findings_schema import document_violations
        data = self.with_browser()
        self.assertEqual([], list(document_violations(data))[:5])
        doc = parse_baseline_json(data)
        self.assertEqual(["microsoft-office", "google-chrome"], [a.id for a in doc.applications])
        apps = dashboard_model(DashboardRenderer().render(doc))["baseline"]["applications"]
        self.assertEqual(["office", "app-google-chrome"], [a["route"] for a in apps])
        chrome = apps[1]
        self.assertEqual("Bereich", chrome["areaLabel"])
        self.assertEqual("Ergebnis je Bereich", chrome["areasTitle"])
        # product and version only: no row for the kind of installation, the platform or the channel
        self.assertEqual([["Produkt", "Google Chrome"], ["Version", "128.0.6613.120"], ["Baseline", "CIS Google Chrome Benchmark v3.0.0"]], chrome["facts"])

        main = ReportRenderer().render(doc, ReportOptions(), ReportPart.MAIN)
        self.assertLess(main.index('data-title="Microsoft Office"'), main.index('data-title="Google Chrome"'))
        self.assertIn("Ergebnis je Bereich", main)
        self.assertIn(">CISCHR-1.2<", main)
        self.assertIn("<tr><td>Google Chrome</td><td>Google Chrome</td></tr>", main)
        appendix = ReportRenderer().render(doc, ReportOptions(), ReportPart.APPENDIX)
        self.assertIn('data-kicker="C · Google Chrome"', appendix)
        self.assertIn("geordnet nach Bereich", appendix)

    def test_a_firefox_preference_is_a_known_collector_and_shows_its_file(self):
        from adsr_report.model.findings_schema import document_violations
        data = self.with_browser()
        firefox = data["applicationBaselines"][1]
        firefox.update(id="mozilla-firefox", title="Mozilla Firefox", installation={"product": "Mozilla Firefox ESR", "version": "102.15.1", "platform": "x64", "channel": "ESR"})
        source = firefox["items"][1]["setting"]["source"]
        source.update(collector="firefox-prefs", path="C:\\Program Files\\Mozilla Firefox\\mozilla.cfg", name="signon.rememberSignons", type="bool")
        self.assertEqual([], list(document_violations(data))[:5])
        appendix = ReportRenderer().render(parse_baseline_json(data), ReportOptions(), ReportPart.APPENDIX)
        self.assertIn("firefox-prefs · C:\\Program Files\\Mozilla Firefox\\mozilla.cfg · signon.rememberSignons · bool", appendix)
        source["collector"] = "preferences"
        self.assertTrue(any("collector" in v for v in document_violations(data)))

    def test_microsoft_edge_has_a_chapter_per_benchmark_chapter_and_shows_the_note_on_a_user_policy(self):
        # the scanner checks Edge against the CIS Microsoft Edge Benchmark: two areas (Microsoft Edge, Microsoft Edge Update), the first with the
        # id of the application; a computer policy that is missing while a user policy sets it carries a note
        from adsr_report.model.findings_schema import document_violations
        data = self.with_browser()
        edge = data["applicationBaselines"][1]
        edge.update(id="microsoft-edge", title="Microsoft Edge", text="Gefunden: Microsoft Edge 131.0.2903.112.",
                    installation={"product": "Microsoft Edge", "version": "131.0.2903.112"})
        edge["baseline"]["name"] = "CIS Microsoft Edge Benchmark v5.0.1"
        update_area = copy.deepcopy(edge["areas"][0])
        edge["areas"][0].update(id="microsoft-edge", title="Microsoft Edge", shortTitle="Microsoft Edge", itemIds=["CISEDGE-1.11.1"], openItemIds=["CISEDGE-1.11.1"])
        update_area.update(id="microsoft-edge-update", title="Microsoft Edge Update", shortTitle="Microsoft Edge Update", order=2,
                           itemIds=["CISEDGE-3.1.1"], openItemIds=[])
        edge["areas"].append(update_area)
        note = ("A user policy sets the value (profile S-1-5-21-1-2-3-1001: 1); the application applies it to these users only. "
                "The benchmark checks the computer policy, so the rating follows the computer policy.")
        # the second item is the open one
        for item, new_id, area in zip(edge["items"], ("CISEDGE-3.1.1", "CISEDGE-1.11.1"), ("microsoft-edge-update", "microsoft-edge")):
            item.update(id=new_id, area=area, areas=[area])
            item["setting"]["source"]["path"] = "HKLM\\software\\policies\\microsoft\\edge"
        edge["items"][1]["setting"]["note"] = note
        self.assertEqual([], list(document_violations(data))[:5])
        doc = parse_baseline_json(data)
        apps = dashboard_model(DashboardRenderer().render(doc))["baseline"]["applications"]
        self.assertEqual(["office", "app-microsoft-edge"], [a["route"] for a in apps])
        main = ReportRenderer().render(doc, ReportOptions(), ReportPart.MAIN)
        self.assertIn('data-title="Microsoft Edge"', main)
        self.assertIn("Microsoft Edge Update", main)
        appendix = ReportRenderer().render(doc, ReportOptions(), ReportPart.APPENDIX)
        self.assertIn('data-kicker="C · Microsoft Edge"', appendix)
        self.assertIn("A user policy sets the value", appendix)

    def test_defender_in_passive_mode_has_a_chapter_with_the_reason_and_no_entries(self):
        # the scanner lists Microsoft Defender Antivirus without a rating in passive mode, or next to a baseline that is not from CIS
        from adsr_report.model.findings_schema import document_violations
        data = self.with_browser()
        reason = "Defender ist auf den passiven Modus gestellt: Den Echtzeitschutz übernimmt ein anderes Produkt."
        data["applicationBaselines"][1].update(
            id="microsoft-defender-antivirus", title="Microsoft Defender Antivirus", text=reason, assessed=False, baseline=None, rating=None, areas=[], items=[],
            installation={"product": "Microsoft Defender Antivirus", "version": "4.18.24090.11"})
        self.assertEqual([], list(document_violations(data))[:5])
        doc = parse_baseline_json(data)
        apps = dashboard_model(DashboardRenderer().render(doc))["baseline"]["applications"]
        self.assertEqual("app-microsoft-defender-antivirus", apps[1]["route"])
        main = ReportRenderer().render(doc, ReportOptions(), ReportPart.MAIN)
        self.assertIn('data-title="Microsoft Defender Antivirus"', main)
        self.assertIn(reason, main)
        self.assertNotIn("· Microsoft Defender Antivirus", ReportRenderer().render(doc, ReportOptions(), ReportPart.APPENDIX))

    def test_an_unknown_application_departs_from_the_schema(self):
        from adsr_report.model.findings_schema import document_violations
        data = self.with_browser()
        data["applicationBaselines"][1]["id"] = "notepad"
        self.assertTrue(any("applicationBaselines[1].id" in v for v in document_violations(data)))

    def test_a_file_without_office_has_no_chapter_of_office(self):
        for part in (ReportPart.MAIN, ReportPart.APPENDIX):
            html = ReportRenderer().render(read_baseline(), ReportOptions(), part)
            self.assertNotIn("Microsoft Office", html)


if __name__ == "__main__":
    unittest.main()
