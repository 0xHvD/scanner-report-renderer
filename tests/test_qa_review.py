"""Tests of the display rules of the QA review (findings layout 3.1): statuses, severity counts, risk and collection note, the
management summary, the export of the affected objects, plural forms, collective notes and the method page.

The 3.1 fixture tests/fixtures/TESTDATA-layout31-de-Findings.json is synthetic TEST DATA (domain testdaten.invalid, simulation)."""

import dataclasses
import json
import re
import shutil
import subprocess
import sys
import unittest
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.model import (  # noqa: E402
    Assessment, AttackPath, AttackPathStep, CheckOutcome, DisplayStatus, InvalidDataError, Loc, ScanData, display_status, parse, read)
from adsr_report.rendering import DashboardRenderer, ReportPart, ReportRenderer  # noqa: E402
from adsr_report.rendering import content  # noqa: E402
from adsr_report.rendering.dashboard_renderer import _ModelBuilder  # noqa: E402
from adsr_report.rendering import assets  # noqa: E402
from adsr_report.model import ReportOptions  # noqa: E402
from adsr_report.rendering.text import esc, plural  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
TESTDATA = FIXTURES / "TESTDATA-layout31-de-Findings.json"
RESOURCES = ROOT / "adsr_report" / "resources"


def testdata(language: str = "de") -> ScanData:
    data = read(str(TESTDATA))
    return data if language == "de" else dataclasses.replace(data, language=language)


def finding(data: ScanData, finding_id: str):
    return next(f for f in data.findings if f.definition.id == finding_id)


def replace_finding(data: ScanData, finding_id: str, **changes) -> ScanData:
    return dataclasses.replace(data, findings=[dataclasses.replace(f, **changes) if f.definition.id == finding_id else f for f in data.findings])


def dashboard_model(data: ScanData) -> dict:
    with Loc.use(data.language):
        return _ModelBuilder(data, assets.shared(), ReportOptions()).build()


def embedded_model(html: str) -> dict:
    match = re.search(r'<script type="application/json" id="dashboard-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1).replace("<\\/", "</").replace("<\\!--", "<!--"))


def summary(data: ScanData) -> str:
    with Loc.use(data.language):
        return ReportRenderer.management_summary_text(data)


def with_paths(data: ScanData, *paths: AttackPath) -> ScanData:
    return replace_finding(data, ScanData.ATTACK_PATH_CHECK_ID, attack_paths=list(paths))


def path(entry: str, kind: str = "user") -> AttackPath:
    return AttackPath(entry, kind, 1, [AttackPathStep(entry, kind, "DCSync", "Tier 0", "tier0")], 1)


class PluralTests(unittest.TestCase):
    def test_plural_takes_the_singular_only_for_one(self):
        self.assertEqual("Pfad", plural(1, "Pfad", "Pfade"))
        self.assertEqual("Pfade", plural(0, "Pfad", "Pfade"))
        self.assertEqual("Pfade", plural(2, "Pfad", "Pfade"))

    def test_plural_puts_the_number_into_the_phrase(self):
        self.assertEqual("1 Bewertung übernommen.", plural(1, "1 Bewertung übernommen.", "{n} Bewertungen übernommen."))
        self.assertEqual("12 Bewertungen übernommen.", plural(12, "1 Bewertung übernommen.", "{n} Bewertungen übernommen."))


class StatusTests(unittest.TestCase):
    def test_the_assessment_wins_over_the_outcome(self):
        self.assertEqual("partial", display_status(CheckOutcome.FAIL, "partial"))
        self.assertEqual("partial", display_status(CheckOutcome.PASS, "partial"))
        self.assertEqual("na", display_status(CheckOutcome.NOT_APPLICABLE, "notReadable"))
        self.assertEqual("nr", display_status(CheckOutcome.NOT_APPLICABLE, "notPresent"))
        self.assertEqual("fail", display_status(CheckOutcome.FAIL, "complete"))
        self.assertEqual("warn", display_status(CheckOutcome.WARNING, "complete"))
        self.assertEqual("pass", display_status(CheckOutcome.PASS, "complete"))
        self.assertEqual("acc", display_status(CheckOutcome.ACCEPTED, "complete"))

    def test_a_missing_assessment_is_derived_from_the_outcome(self):
        self.assertEqual(Assessment.NOT_READABLE, Assessment.derive(CheckOutcome.NOT_APPLICABLE))
        self.assertEqual(Assessment.COMPLETE, Assessment.derive(CheckOutcome.FAIL))
        self.assertEqual("na", display_status(CheckOutcome.NOT_APPLICABLE, None))
        self.assertEqual("na", display_status(CheckOutcome.ERROR, None))
        self.assertEqual("fail", display_status(CheckOutcome.FAIL, None))
        self.assertEqual("pass", display_status(CheckOutcome.PASS, "something-new"))

    def test_the_sort_order(self):
        self.assertEqual(("fail", "warn", "partial", "acc", "na", "nr", "pass"), DisplayStatus.ORDER)

    def test_the_reader_reads_assessment_table_and_collection_note(self):
        data = testdata()
        self.assertEqual("3.1", data.schema_version)
        self.assertEqual("nr", finding(data, "CP-AD-078").status)
        self.assertEqual("partial", finding(data, "PC-GPO-002").status)
        self.assertEqual("na", finding(data, "PC-GPB-301").status)
        self.assertIsNone(finding(data, "ACC001").assessment)
        table = finding(data, "CP-AD-119").table
        self.assertEqual(["OU", "Distinguished Name", "Schutz"], list(table.columns))
        self.assertIn(["Testlabor", "OU=Testlabor,DC=testdaten,DC=invalid", "Nein"], [list(r) for r in table.rows])
        self.assertTrue(finding(data, "CP-AD-119").collection_note.startswith("TESTTEXT Erhebung"))

    def test_the_reader_is_lenient_with_assessment_and_table(self):
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        first = root["findings"][0]
        first["assessment"] = "NOTPRESENT"
        first["table"] = {"columns": ["A", "B"], "rows": [["1"], ["1", "2", "3"], "no row", [None, 7]]}
        data = parse(json.loads(json.dumps(root), parse_float=Decimal))
        self.assertEqual("nr", data.findings[0].status)
        self.assertEqual([["1", ""], ["1", "2"], ["", "7"]], [list(r) for r in data.findings[0].table.rows])

    def test_layout_3_0_and_3_1_are_read_and_another_major_version_is_refused(self):
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        for version in ("3.0", "3.1"):
            root["metadata"]["schemaVersion"] = version
            self.assertEqual(version, parse(json.loads(json.dumps(root))).schema_version)
        root["metadata"]["schemaVersion"] = "4.0"
        with self.assertRaises(InvalidDataError):
            parse(root)

    def test_files_of_layout_3_0_get_the_derived_statuses(self):
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        root["metadata"]["schemaVersion"] = "3.0"
        for f in root["findings"]:
            f.pop("assessment", None)
        data = parse(json.loads(json.dumps(root), parse_float=Decimal))
        not_applicable = [f for f in data.findings if f.outcome is CheckOutcome.NOT_APPLICABLE]
        self.assertTrue(not_applicable)
        self.assertTrue(all(f.status == "na" and f.assessment is None for f in not_applicable))
        self.assertFalse(any(f.status in ("partial", "nr") for f in data.findings))


class SeverityCountTests(unittest.TestCase):
    def test_partly_assessed_checks_do_not_count_by_severity(self):
        data = replace_finding(testdata(), ScanData.ATTACK_PATH_CHECK_ID, assessment="partial")
        model = dashboard_model(data)

        self.assertEqual(0, model["posture"]["critical"])
        self.assertEqual(2, model["posture"]["partial"])
        self.assertEqual(2, model["posture"]["failed"])
        self.assertEqual("partial", next(f for f in model["findings"] if f["id"] == "PC-PATH-001")["status"])

    def test_open_counts_take_only_not_met_and_partly_met(self):
        model = dashboard_model(testdata())
        posture = model["posture"]
        self.assertEqual((3, 0, 1, 1, 3, 1, 1), (posture["failed"], posture["warnings"], posture["partial"], posture["notPresent"],
                                                  posture["notAssessed"], posture["passed"], posture["critical"]))
        self.assertEqual(5, posture["assessed"])

    def test_area_counts_are_derived_from_the_findings(self):
        data = testdata()
        pg09 = next(a for a in data.areas if a.area.id == "PG09")
        counts = data.area_counts(pg09)
        self.assertEqual(1, counts["partial"])
        self.assertEqual(3, counts["na"])
        pg08 = next(a for a in dashboard_model(data)["areas"] if a["id"] == "PG08")
        self.assertEqual((0, 1), (pg08["notAssessed"], pg08["notPresent"]))

    def test_the_findings_are_sorted_by_status_and_a_group_stays_together(self):
        ids = [f["id"] for f in dashboard_model(testdata())["findings"]]
        statuses = [f["status"] for f in dashboard_model(testdata())["findings"]]
        self.assertEqual(statuses, sorted(statuses, key=DisplayStatus.rank))
        start = ids.index("PC-GPB-301")
        self.assertEqual(["PC-GPB-301", "PC-GPB-302", "PC-GPB-303"], ids[start:start + 3])

    def test_unrated_severity_is_greyed_in_the_appendix(self):
        data = testdata()
        appendix = ReportRenderer().render(data, None, ReportPart.APPENDIX)
        # status and severity are two separate values
        self.assertRegex(appendix, r'<span class="fv"><span class="fk">Status</span>Teilweise bewertet</span><span class="fv"><span class="fk">Schwere</span>'
                                   r'<span class="unrated"[^>]*>Hoch · CVSS 7\.5 · nicht gewertet</span></span>')
        self.assertIn('<span class="fv"><span class="fk">Status</span>Nicht erfüllt</span><span class="fv"><span class="fk">Schwere</span>Niedrig · CVSS 3.8</span>',
                      appendix)
        self.assertNotIn("Nicht erfüllt · Niedrig", appendix)

    def test_status_and_severity_are_separate_values_in_the_report(self):
        report = ReportRenderer().render(testdata(), None, ReportPart.MAIN)
        self.assertNotRegex(report, r'class="lbl">[^<]*· (Kritisch|Hoch|Mittel|Niedrig)')
        self.assertIn('<th>Status</th><th>Schwere</th>', report)
        self.assertRegex(report, r'<span class="fk">Status</span>Erfüllt</span><span class="fv"><span class="fk">Schwere</span>')
        self.assertRegex(report, r'<span class="fk">Status</span>Teilweise bewertet</span><span class="fv"><span class="fk">Schwere</span><span class="unrated"[^>]*>nicht gewertet</span>')


class RiskAndCollectionNoteTests(unittest.TestCase):
    def test_the_risk_section_falls_back_by_the_rules(self):
        data = testdata()
        f = finding(data, "CP-AD-119")
        # collection note present: the extended description, never the technical background
        self.assertTrue(f.risk_text.startswith("TESTTEXT Risiko"))
        self.assertEqual("", dataclasses.replace(f, extended_description="").risk_text)
        # no collection note (layout 3.0): the technical background, as before
        self.assertTrue(dataclasses.replace(f, collection_note="").risk_text.startswith("TESTTEXT Methodik"))
        # riskAndImpact always wins
        definition = dataclasses.replace(f.definition, risk_and_impact="Eigenes Risiko")
        self.assertEqual("Eigenes Risiko", dataclasses.replace(f, definition=definition).risk_text)

    def test_methodology_is_never_shown_as_risk_when_a_collection_note_exists(self):
        data = testdata()
        documents = [ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX), DashboardRenderer().render(data)]
        for html in documents:
            self.assertNotIn("TESTTEXT Methodik", html)
        model = dashboard_model(replace_finding(data, "CP-AD-119", extended_description=""))
        self.assertEqual("", next(f for f in model["findings"] if f["id"] == "CP-AD-119")["riskHtml"])

    def test_the_collection_note_follows_the_risk_in_every_document(self):
        data = testdata()
        appendix = ReportRenderer().render(data, None, ReportPart.APPENDIX)
        report = ReportRenderer().render(data)
        model = dashboard_model(data)

        entry = appendix[appendix.index("CP-AD-119"):]
        self.assertLess(entry.index(">Risiko<"), entry.index(">Hinweis zur Erhebung<"))
        self.assertIn("Hinweis zur Erhebung", report)
        self.assertIn("<strong>Domain Controllers</strong>", next(f for f in model["findings"] if f["id"] == "CP-AD-119")["collectionNoteHtml"])
        self.assertEqual("", next(f for f in model["findings"] if f["id"] == "ACC001")["collectionNoteHtml"])
        self.assertEqual("Hinweis zur Erhebung", model["labels"]["collectionNote"])

    def test_the_recommendation_is_rendered_as_markdown(self):
        model = dashboard_model(testdata())
        f = next(x for x in model["findings"] if x["id"] == "CP-AD-119")
        self.assertIn("<strong>Bei neuen OUs:</strong>", f["remediationHtml"])
        self.assertNotIn("**", f["remediation"])
        self.assertIn("<strong>Bei neuen OUs:</strong>", ReportRenderer().render(testdata()))

    def test_passed_checks_get_the_headings_if_it_deviates(self):
        model = dashboard_model(testdata())
        passed = next(x for x in model["findings"] if x["id"] == "PC-KRB-003")
        self.assertEqual("pass", passed["status"])
        self.assertIn("<strong>Bei Abweichung:</strong>", passed["remediationHtml"])   # layout 3.1: steps for the outcome
        self.assertTrue(passed["mitigationHtml"])
        self.assertEqual("Risiko bei Abweichung", model["labels"]["riskIfDeviates"])
        self.assertEqual("Maßnahmen bei Abweichung", model["labels"]["mitigationIfDeviates"])
        self.assertIn("passed ? L.riskIfDeviates : L.risk", (RESOURCES / "dashboard.js").read_text(encoding="utf-8"))
        self.assertIn("passed ? L.mitigationIfDeviates : L.mitigation", (RESOURCES / "dashboard.js").read_text(encoding="utf-8"))
        # layout 3.0: the steps of a passed check are the remediation of a failure and stay hidden
        old = dashboard_model(dataclasses.replace(testdata(), schema_version="3.0"))
        self.assertEqual("", next(x for x in old["findings"] if x["id"] == "PC-KRB-003")["remediationHtml"])


class ManagementSummaryTests(unittest.TestCase):
    """The text of the management summary and the title of the documents are written by the scanner into the file (layout 3.2); the renderer shows them
    and builds neither. The logic that decides the wording (by grade, attack paths, counts) is tested in the scanner."""

    def test_the_text_is_the_one_of_the_file_in_all_three_documents(self):
        for language in ("de", "en"):
            data = testdata(language)
            self.assertTrue(data.management_summary)
            self.assertEqual(data.management_summary, summary(data))
            report = ReportRenderer().render(data)
            self.assertIn('<p class="summary-text">' + esc(data.management_summary) + "</p>", report)
            self.assertEqual(data.management_summary, dashboard_model(data)["summary"])
            self.assertEqual(data.management_summary, embedded_model(DashboardRenderer().render(data))["summary"])

    def test_the_renderer_writes_no_wording_of_its_own(self):
        text = "Ein Text des Scanners, der in keiner Logik des Renderers vorkommt."
        data = dataclasses.replace(testdata(), management_summary=text)
        self.assertIn(text, ReportRenderer().render(data))
        self.assertEqual(text, summary(data))
        # whatever the grade and the attack paths say: the text of the file is shown, nothing is added or replaced
        for grade in ("A", "C", "F", "N/A"):
            changed = dataclasses.replace(data, posture=dataclasses.replace(data.posture, grade=grade))
            self.assertEqual(text, summary(changed))
            self.assertNotIn("unzureichend abgesichert", ReportRenderer().render(changed))

    def test_a_file_without_a_summary_shows_none(self):
        data = dataclasses.replace(testdata(), management_summary="")
        self.assertEqual("", summary(data))
        self.assertNotIn('class="summary-text"', ReportRenderer().render(data))
        self.assertEqual("", dashboard_model(data)["summary"])

    def test_the_reader_takes_the_text_from_the_file_and_is_lenient(self):
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        self.assertEqual(root["managementSummary"]["text"], parse(json.loads(json.dumps(root))).management_summary)
        for broken in (None, "text", {"grade": "A"}, {"text": 7}, []):
            root["managementSummary"] = broken
            self.assertEqual("", parse(json.loads(json.dumps(root))).management_summary)
        del root["managementSummary"]
        self.assertEqual("", parse(json.loads(json.dumps(root))).management_summary)
        root["managementSummary"] = {"text": "  Mit Leerraum.  \n"}
        self.assertEqual("Mit Leerraum.", parse(json.loads(json.dumps(root))).management_summary)

    def test_the_text_of_the_file_is_html_encoded(self):
        evil = "<script>alert(1)</script> & \"quote\""
        data = dataclasses.replace(testdata(), management_summary=evil)
        report = ReportRenderer().render(data)
        self.assertNotIn("<script>alert(1)", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quote&quot;", report)
        self.assertEqual(evil, embedded_model(DashboardRenderer().render(data))["summary"])


class ReportTitleTests(unittest.TestCase):
    """The title of the documents comes from the file (metadata.reportTitle, layout 3.2), not from the renderer."""

    def test_the_title_of_the_file_is_the_title_of_every_document(self):
        data = dataclasses.replace(testdata(), report_title="Mein Prüfbericht", tool_name="Mein-Scanner", tool_product="Mein Produkt", tool_version="v7.8.9")
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        appendix = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"), ReportPart.APPENDIX)
        dashboard = DashboardRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn("<title>Mein Prüfbericht · Kunde AG</title>", report)
        self.assertIn('<h1 class="cover-title">Mein Prüfbericht</h1>', report)
        self.assertIn("MEIN PRÜFBERICHT · Kunde AG", report)
        self.assertIn("<title>Mein Prüfbericht · Technischer Anhang · Kunde AG</title>", appendix)
        self.assertIn("Anhang zum Bericht „Mein Prüfbericht“", appendix)
        self.assertIn("<title>Mein Prüfbericht · Dashboard · Kunde AG</title>", dashboard)
        model = embedded_model(dashboard)
        self.assertEqual("Mein Prüfbericht", model["meta"]["title"])
        self.assertEqual("Mein Produkt", model["meta"]["product"])
        self.assertEqual("Mein-Scanner", model["meta"]["tool"])
        self.assertEqual("v7.8.9", model["meta"]["toolVersion"])
        self.assertEqual("Mein-Scanner v7.8.9", model["meta"]["version"])
        self.assertIn('<div class="cover-sub">Mein Produkt · Mein-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>Mein-Scanner v7.8.9</td>", report)

    def test_the_renderer_names_no_product_of_its_own(self):
        data = dataclasses.replace(testdata(), report_title="Titel A", tool_name="Scanner B", profile_title="Profil C")
        for html in (ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX)):
            head = html.split("</style>")[0]
            self.assertNotIn("AD-Security-Scanner", head.split("<title>")[1].split("</title>")[0])
            body = html.split("</style>")[1]
            self.assertNotIn("AD-SECURITY-SCANNER", body)
            for name in ("r-tec Security Scanner", "AD-Security Scanner", "Baseline-Security Scanner"):
                self.assertNotIn(name, body, name)
            self.assertNotIn("AD Security Advanced Check", body)

    def test_the_reader_takes_title_and_tool_name_from_the_file_and_falls_back_to_the_profile_title(self):
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        data = parse(json.loads(json.dumps(root)))
        self.assertEqual(root["metadata"]["reportTitle"], data.report_title)
        self.assertEqual(root["metadata"]["tool"]["name"], data.tool_name)
        del root["metadata"]["reportTitle"]
        self.assertEqual(root["metadata"]["profileTitle"], parse(json.loads(json.dumps(root))).report_title)
        del root["metadata"]["profileTitle"]
        self.assertEqual("Advanced AD Security Check", parse(json.loads(json.dumps(root))).report_title)


class ToolNameAndVersionTests(unittest.TestCase):
    """metadata.tool of layout 3.3 is {product, name, version}: the renderer shows all three as the file writes them."""

    @staticmethod
    def with_tool(**tool) -> ScanData:
        root = json.loads(TESTDATA.read_text(encoding="utf-8"))
        root["metadata"]["schemaVersion"] = "3.3"
        root["metadata"]["tool"] = tool
        return parse(root)

    def test_the_reader_takes_product_name_and_version_from_the_file(self):
        data = self.with_tool(product="r-tec Security Scanner", name="AD-Security Scanner", version="v0.9.0")
        self.assertEqual(("r-tec Security Scanner", "AD-Security Scanner", "v0.9.0"), (data.tool_product, data.tool_name, data.tool_version))
        self.assertEqual("AD-Security Scanner v0.9.0", data.tool_label)
        self.assertEqual("r-tec Security Scanner · AD-Security Scanner", data.product_line)

    def test_report_and_dashboard_show_product_name_and_version(self):
        data = self.with_tool(product="r-tec Security Scanner", name="AD-Security Scanner", version="v0.9.0")
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">r-tec Security Scanner · AD-Security Scanner</div>', report)
        self.assertIn("<td>Version</td><td>AD-Security Scanner v0.9.0</td>", report)
        meta = embedded_model(DashboardRenderer().render(data, ReportOptions(customer="Kunde AG")))["meta"]
        self.assertEqual(("r-tec Security Scanner", "AD-Security Scanner", "v0.9.0", "AD-Security Scanner v0.9.0"),
                         (meta["product"], meta["tool"], meta["toolVersion"], meta["version"]))

    def test_an_older_file_without_product_shows_the_name_alone_and_the_version_as_written(self):
        data = self.with_tool(name="AD-Security-Scanner", version="1.0.0")
        self.assertEqual("", data.tool_product)
        self.assertEqual("AD-Security-Scanner", data.product_line)
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">AD-Security-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>AD-Security-Scanner 1.0.0</td>", report)
        meta = embedded_model(DashboardRenderer().render(data, ReportOptions(customer="Kunde AG")))["meta"]
        self.assertEqual("", meta["product"])
        self.assertEqual("1.0.0", meta["toolVersion"])

    def test_the_exports_of_the_dashboard_name_product_tool_and_version(self):
        export = (RESOURCES / "dashboard-export.js").read_text(encoding="utf-8")
        self.assertIn("product: m.product", export)
        self.assertIn("tool: m.tool", export)
        self.assertIn("version: m.toolVersion", export)
        self.assertIn("product=\"' + xmlEsc(m.product)", export)
        self.assertIn("tool=\"' + xmlEsc(m.tool)", export)
        # the names of exported files begin with the prefix of the scanner (reportContent.filePrefix), not with a name built by the renderer
        for script in ("dashboard.js", "baseline-dashboard.js"):
            self.assertIn("M.filePrefix", (RESOURCES / script).read_text(encoding="utf-8"), script)
        self.assertEqual("AD-Security-Scanner-Advanced", dashboard_model(testdata())["meta"]["filePrefix"])


class AffectedObjectsExportTests(unittest.TestCase):
    """R5/R6: one export per table of affected objects, with exactly the columns and rows shown."""

    def setUp(self):
        self.html = DashboardRenderer().render(testdata(), ReportOptions("Testkunde GmbH"))
        self.model = embedded_model(self.html)

    def test_the_table_of_cp_ad_119_and_the_export_button_are_in_the_dashboard(self):
        cp = next(f for f in self.model["findings"] if f["id"] == "CP-AD-119")
        self.assertEqual("fail", cp["status"])
        self.assertEqual(["OU", "Distinguished Name", "Schutz"], cp["table"]["columns"])
        self.assertTrue(any(row[2] == "Nein" for row in cp["table"]["rows"]))
        self.assertEqual(0, cp["table"]["more"])
        plain = next(f for f in self.model["findings"] if f["id"] == "ACC001")
        self.assertNotIn("table", plain)
        self.assertEqual(3, len(plain["details"]))
        # the export button (one per table, five formats) and the export function are part of the script
        self.assertIn("data-obj-export", self.html)
        self.assertIn("function objectExportMenu()", self.html)
        self.assertIn("function buildTable(", self.html)
        self.assertEqual("betroffene-objekte", self.model["labels"]["objectsFile"])
        self.assertEqual("Objekt", self.model["labels"]["objectColumn"])

    @unittest.skipUnless(shutil.which("node"), "needs Node.js to run the export library")
    def test_the_export_holds_only_the_columns_and_rows_shown(self):
        cp = next(f for f in self.model["findings"] if f["id"] == "CP-AD-119")
        plain = next(f for f in self.model["findings"] if f["id"] == "ACC001")
        tables = {
            "table": {"id": cp["id"], "title": cp["title"], "columns": cp["table"]["columns"], "rows": cp["table"]["rows"], "omitted": 0},
            "plain": {"id": plain["id"], "title": plain["title"], "columns": [self.model["labels"]["objectColumn"]],
                      "rows": [[d] for d in plain["details"]], "omitted": 2},
        }
        out = run_export(self.model, tables)
        csv = out["table"]["csv"]
        self.assertTrue(csv.startswith("﻿"))
        lines = csv.lstrip("﻿").split("\r\n")
        self.assertEqual('"OU";"Distinguished Name";"Schutz"', lines[0])
        self.assertEqual('"Testlabor";"OU=Testlabor,DC=testdaten,DC=invalid";"Nein"', lines[1])
        self.assertEqual(4, len(lines))   # header, two rows, end of file
        exported = json.loads(out["table"]["json"])
        self.assertEqual({"schema", "finding", "title", "columns", "rows", "omittedRows", "note"}, set(exported))
        self.assertEqual(cp["table"]["rows"], exported["rows"])
        self.assertIn("| OU | Distinguished Name | Schutz |", out["table"]["md"])
        self.assertIn('<cell column="Schutz">Nein</cell>', out["table"]["xml"])
        self.assertTrue(out["table"]["xlsx"].startswith("PK"))
        for document in out["table"].values():
            for secret in ("Testkunde", "testdaten.invalid", "0.0.0-testdata"):   # customer, domain, run
                self.assertNotIn(secret, document)
        # plain details: one column "Objekt"; rows that are only in the findings JSON are stated
        self.assertTrue(out["plain"]["csv"].lstrip("﻿").startswith('"Objekt"\r\n"test.user1 (Benutzerkonto)"'))
        self.assertIn("2 weitere Zeilen", out["plain"]["csv"])
        self.assertEqual(2, json.loads(out["plain"]["json"])["omittedRows"])
        self.assertIn('omitted="2"', out["plain"]["xml"])

    @unittest.skipUnless(shutil.which("node"), "needs Node.js to run the export library")
    def test_the_findings_export_leaves_out_the_cvss_of_unrated_checks(self):
        nr = next(f for f in self.model["findings"] if f["id"] == "CP-AD-078")
        rated = next(f for f in self.model["findings"] if f["id"] == "CP-AD-119")
        script = ("const X = require(process.argv[1]); const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
                  "const ctx = { meta: d.meta, posture: d.posture, labels: d.labels, areas: d.areas, packageOf: () => '', exportedAt: 'x' };"
                  "process.stdout.write(X.build('json', ctx, d.list, { reviews: [] }).content);")
        result = subprocess.run(["node", "-e", script, str(RESOURCES / "dashboard-export.js")], capture_output=True, text=True, check=True,
                                input=json.dumps({**self.model, "list": [nr, rated]}))
        exported = {f["id"]: f for f in json.loads(result.stdout)["findings"]}
        self.assertIsNone(exported["CP-AD-078"]["cvss"])
        self.assertEqual(3.8, exported["CP-AD-119"]["cvss"])


def run_export(model: dict, tables: dict) -> dict:
    """Runs ADSSExport.buildTable of dashboard-export.js in Node.js for every format; XLSX comes back as latin-1 text."""
    script = r"""
const X = require(process.argv[1]);
const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const ctx = { meta: d.meta, labels: d.labels, exportedAt: '2026-11-20T10:00:00Z' };
const out = {};
for (const name of Object.keys(d.tables)) {
  out[name] = {};
  for (const format of X.formats) {
    const r = X.buildTable(format, ctx, d.tables[name]);
    out[name][format] = typeof r.content === 'string' ? r.content : Buffer.from(r.content).toString('latin1');
  }
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(["node", "-e", script, str(RESOURCES / "dashboard-export.js")], capture_output=True, text=True, check=True,
                            input=json.dumps({"meta": model["meta"], "labels": model["labels"], "tables": tables}))
    return json.loads(result.stdout)


class LabelAndWordingTests(unittest.TestCase):
    def test_labels_have_singular_and_plural_forms(self):
        de = dashboard_model(testdata())["labels"]
        en = dashboard_model(testdata("en"))["labels"]
        self.assertEqual("Einträge", de["entries"])
        self.assertEqual(("1 Bewertung übernommen.", "{0} Bewertungen übernommen."), (de["importDoneOne"], de["importDone"]))
        self.assertEqual(("1 rating imported.", "{0} ratings imported."), (en["importDoneOne"], en["importDone"]))
        for labels in (de, en):
            for key in ("steps", "viaMembership", "moreInJson", "nChecks", "nFindings", "nObjects", "checksAssessed", "rowsOmitted"):
                self.assertIn(key + "One", labels)
        script = (RESOURCES / "dashboard.js").read_text(encoding="utf-8")
        self.assertIn("pl(count, 'importDone')", script)
        self.assertIn("L.entries + ': ' + list.length + ' ' + L.ofTotal + ' ' + everything.length", script)

    def test_no_bracket_plurals_and_no_forbidden_words(self):
        bracket = re.compile(r"\w\((?:e|en|n|s|er)\)")
        forbidden = re.compile(r"Passwort|Seitwärtsbewegung|Azure AD", re.IGNORECASE)
        for language in ("de", "en"):
            data = testdata(language)
            model = dashboard_model(data)
            texts = [ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX),
                     json.dumps(model["labels"], ensure_ascii=False), model["summary"], model["planNote"]]
            for text in texts:
                visible = re.sub(r"<(script|style)\b.*?</\1>", "", text, flags=re.S)
                self.assertIsNone(bracket.search(visible), bracket.search(visible) and bracket.search(visible).group(0))
                self.assertIsNone(forbidden.search(visible))

    def test_attack_path_counts_agree_in_number(self):
        report = ReportRenderer().render(testdata())
        self.assertIn("1 Benutzer über Mitgliedschaft · 1 Schritt", report)
        self.assertIn("1 user through membership · 1 step", ReportRenderer().render(testdata("en")))


class MethodPageAndPlanTests(unittest.TestCase):
    def test_the_rating_scale_has_the_new_statuses(self):
        report = ReportRenderer().render(testdata())
        for text in ("Teilweise bewertet</b> — Teile der Prüfung konnten nicht bewertet werden; das Ergebnis gilt nur für den bewerteten Teil.",
                     "Nicht bewertbar</b> — Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.",
                     "Nicht zutreffend</b> — Die geprüfte Komponente ist in der Umgebung nicht vorhanden."):
            self.assertIn(text, report)
        self.assertNotIn("Daten nicht lesbar oder Komponente nicht vorhanden.", report)
        english = ReportRenderer().render(testdata("en"))
        self.assertIn("Not assessable</b> — Data not readable or not collected in this run.", english)
        self.assertIn("Not applicable</b> — The checked component is not present in the environment.", english)
        self.assertEqual([s for s, _, _ in content.SCALE], [s for s, _ in dashboard_model(testdata())["scale"]])

    def test_the_check_identifiers_are_explained(self):
        report = ReportRenderer().render(testdata())
        self.assertIn("Kennungen der Prüfungen", report)
        self.assertIn("Prüfungen aus den Risk Packs 51–90", report)
        self.assertIn("Missbrauchsklassen der AD-Zertifikatdienste (ESC10–ESC16)", report)
        families = dashboard_model(testdata("en"))["method"]["identifiers"]
        self.assertEqual(6, len(families))
        self.assertIn(["CP-AD-nnn", "Checks from the Risk Packs 51–90"], families)
        self.assertIn("Check identifiers", ReportRenderer().render(testdata("en")))

    def test_the_conflict_of_the_two_dc_baselines_is_explained_once(self):
        ids = {f.definition.id for f in testdata().findings}
        note = content.baseline_conflict_note(ids, True)
        if note is None:   # the fixture has no checks of both families: the note needs both
            self.assertFalse({i[:8] for i in ids if i.startswith("PC-GPB-")} >= {"PC-GPB-1", "PC-GPB-2"})
        else:
            report = ReportRenderer().render(testdata())
            self.assertEqual(1, report.count(note))
        self.assertIn("Welche Baseline führend ist, legt die Organisation fest.",
                      content.baseline_conflict_note(["PC-GPB-102", "PC-GPB-206"], True))
        self.assertIn("Which baseline is binding", content.baseline_conflict_note(["PC-GPB-102", "PC-GPB-206"], False))
        self.assertIsNone(content.baseline_conflict_note(["PC-GPB-102", "PC-GPB-301"], True))
        self.assertIsNone(content.baseline_conflict_note(["PC-GPB-206"], True))

    def test_the_plan_explains_the_cap(self):
        report = ReportRenderer().render(testdata())
        note = dashboard_model(testdata())["planNote"]
        self.assertIn("begrenzen sie den Gesamtindex (Deckelung)", note)
        self.assertIn("„35 → 35“", note)
        self.assertIn(note, report)
        self.assertIn("(Deckelung)", content.INDEX_NOTE[0])   # the method page uses the same word
        self.assertIn("they cap the overall index", dashboard_model(testdata("en"))["planNote"])
        self.assertIn("caps the overall index", content.INDEX_NOTE[1])

    def test_one_collective_note_for_the_windows_11_checks(self):
        data = testdata()
        report = ReportRenderer().render(data)
        note = ("Hinweis: Die Prüfungen PC-GPB-301 bis PC-GPB-303 (CIS Windows 11) konnten nicht bewertet werden: "
                "Im Verzeichnis wurde kein aktivierter Windows-11-Computer gefunden (Testdaten).")
        self.assertEqual(1, report.count(note))
        for check in ("PC-GPB-301", "PC-GPB-302", "PC-GPB-303"):
            self.assertIn(f'<div class="id">{check}</div>', report)   # the findings stay separate
        model = dashboard_model(data)
        self.assertEqual([{"key": "group-1", "ids": ["PC-GPB-301", "PC-GPB-302", "PC-GPB-303"], "text": note}], model["groups"])
        self.assertEqual({"PC-GPB-301", "PC-GPB-302", "PC-GPB-303"}, {f["id"] for f in model["findings"] if f.get("group")})
        english = content.collective_notes(testdata("en").findings, False)[0].text
        self.assertTrue(english.startswith("Note: The checks PC-GPB-301 to PC-GPB-303 (CIS Windows 11) could not be assessed: "))

    def test_no_collective_note_for_a_single_check_or_different_reasons(self):
        data = replace_finding(testdata(), "PC-GPB-302", summary="Ein anderer Grund.")
        data = replace_finding(data, "PC-GPB-303", assessment="complete", outcome=CheckOutcome.FAIL)
        self.assertEqual([], content.collective_notes(data.findings, True))
        self.assertNotIn("Hinweis: Die Prüfungen", ReportRenderer().render(data))


if __name__ == "__main__":
    unittest.main()
