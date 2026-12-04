"""Tests of the display rules of the QA review: statuses, severity counts, risk and collection note, the management summary, the export of the
affected objects, plural forms, collective notes and the method page.

The fixture tests/fixtures/TESTDATA-layout31-de-Findings.json is synthetic TEST DATA of layout 3.1 (domain testdaten.invalid, simulation). It is
read as every older file is: the legacy adapter turns it into a document of format 4.0 (model/legacy_adapter.py), and the documents are drawn
from that model. The statuses follow format 4.0: a warning is not met, a check assessed only in parts is met or not met by its outcome (F6) and
carries a note, notReadable is not assessable and notPresent is not applicable."""

import copy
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

from adsr_report.model import legacy_adapter  # noqa: E402
from adsr_report.model.document import DisplayStatus, Document, ReportOptions  # noqa: E402
from adsr_report.model.reader import InvalidDataError, parse_document  # noqa: E402
from adsr_report.rendering.dashboard import DashboardRenderer  # noqa: E402
from adsr_report.rendering.report import ReportPart, ReportRenderer  # noqa: E402
from adsr_report.rendering.text import esc, plural  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
TESTDATA = FIXTURES / "TESTDATA-layout31-de-Findings.json"
RESOURCES = ROOT / "adsr_report" / "resources"

COLLECTIVE_NOTE = ("Hinweis: Die Prüfungen PC-GPB-301 bis PC-GPB-303 (CIS Windows 11) konnten nicht bewertet werden: "
                   "Im Verzeichnis wurde kein aktivierter Windows-11-Computer gefunden (Testdaten).")


def raw(language: str = "de") -> dict:
    """The fixture as the file holds it; the language of the documents changed in metadata.language."""
    root = json.loads(TESTDATA.read_text(encoding="utf-8"), parse_float=Decimal)
    root["metadata"]["language"] = language
    return root


def finding(root: dict, finding_id: str) -> dict:
    return next(f for f in root["findings"] if f["id"] == finding_id)


def change(root: dict, finding_id: str, **fields) -> dict:
    """Changes fields of one finding of the file; None removes the field."""
    f = finding(root, finding_id)
    for key, value in fields.items():
        if value is None:
            f.pop(key, None)
        else:
            f[key] = value
    return root


def read(root: dict) -> Document:
    return parse_document(copy.deepcopy(root))


def testdata(language: str = "de") -> Document:
    return read(raw(language))


def embedded_model(html: str) -> dict:
    match = re.search(r'<script type="application/json" id="dashboard-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1).replace("<\\/", "</").replace("<\\!--", "<!--"))


def dashboard_model(data: Document, options: ReportOptions | None = None) -> dict:
    return embedded_model(DashboardRenderer().render(data, options))


def item(model: dict, item_id: str) -> dict:
    return next(f for f in model["items"] if f["id"] == item_id)


def summary(data: Document) -> str:
    return ReportRenderer.management_summary_text(data)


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
        status = legacy_adapter.ad_display_status
        # a check assessed only in parts is met or not met by its outcome (F6)
        self.assertEqual("fail", status("Fail", "partial"))
        self.assertEqual("pass", status("Pass", "partial"))
        self.assertEqual("notAssessable", status("NotApplicable", "notReadable"))
        self.assertEqual("notApplicable", status("NotApplicable", "notPresent"))
        self.assertEqual("fail", status("Fail", "complete"))
        self.assertEqual("fail", status("Warning", "complete"))   # a warning is not met
        self.assertEqual("pass", status("Pass", "complete"))
        self.assertEqual("accepted", status("Accepted", "complete"))

    def test_a_missing_assessment_is_derived_from_the_outcome(self):
        root = raw()
        change(root, "PC-GPB-301", assessment=None)
        change(root, "CP-AD-119", assessment=None, outcome="Error")
        change(root, "PC-GPO-002", assessment=None)
        change(root, "PC-KRB-003", assessment="something-new")
        data = read(root)
        self.assertEqual(("notReadable", "notAssessable"), (data.item("PC-GPB-301").data["assessment"], data.item("PC-GPB-301").display_status))
        self.assertEqual("notAssessable", data.item("CP-AD-119").display_status)
        self.assertEqual(("complete", "fail"), (data.item("PC-GPO-002").data["assessment"], data.item("PC-GPO-002").display_status))
        self.assertEqual(("complete", "pass"), (data.item("PC-KRB-003").data["assessment"], data.item("PC-KRB-003").display_status))
        self.assertEqual("complete", data.item("ACC001").data["assessment"])   # the fixture writes none

    def test_the_sort_order(self):
        self.assertEqual(("fail", "accepted", "manual", "notAssessable", "notApplicable", "pass"), DisplayStatus.ORDER)

    def test_the_reader_reads_assessment_table_and_collection_note(self):
        data = testdata()
        self.assertEqual("3.1", data.source_layout)
        self.assertEqual("4.0", data.schema_version)
        self.assertEqual("notApplicable", data.item("CP-AD-078").display_status)
        self.assertEqual(("Warning", "fail"), (data.item("PC-GPO-002").status, data.item("PC-GPO-002").display_status))
        self.assertEqual("partial", data.item("PC-GPO-002").data["assessment"])
        self.assertEqual("notAssessable", data.item("PC-GPB-301").display_status)
        table = data.item("CP-AD-119").data["table"]
        self.assertEqual(["OU", "Distinguished Name", "Schutz"], list(table["columns"]))
        self.assertIn(["Testlabor", "OU=Testlabor,DC=testdaten,DC=invalid", "Nein"], [list(r) for r in table["rows"]])
        self.assertTrue(data.item("CP-AD-119").data["collectionNote"].startswith("TESTTEXT Erhebung"))

    def test_the_reader_is_lenient_with_assessment_and_table(self):
        root = raw()
        first = root["findings"][0]
        first["assessment"] = "NOTPRESENT"
        first["table"] = {"columns": ["A", "B"], "rows": [["1"], ["1", "2", "3"], "no row", [None, 7]]}
        data = read(root)
        self.assertEqual("notApplicable", data.item(first["id"]).display_status)
        self.assertEqual([["1", ""], ["1", "2"], ["", "7"]], item(dashboard_model(data), first["id"])["table"]["rows"])

    def test_layout_3_0_and_3_1_are_read_and_a_legacy_file_with_major_4_is_refused(self):
        root = raw()
        for version in ("3.0", "3.1"):
            root["metadata"]["schemaVersion"] = version
            self.assertEqual(version, read(root).source_layout)
        root["metadata"]["schemaVersion"] = "4.0"
        with self.assertRaises(InvalidDataError):
            read(root)

    def test_files_of_layout_3_0_get_the_derived_statuses(self):
        root = raw()
        root["metadata"]["schemaVersion"] = "3.0"
        for f in root["findings"]:
            f.pop("assessment", None)
        data = read(root)
        not_applicable = [i for i in data.items if i.status == "NotApplicable"]
        self.assertTrue(not_applicable)
        self.assertTrue(all(i.display_status == "notAssessable" and i.data["assessment"] == "notReadable" for i in not_applicable))
        self.assertNotIn("notApplicable", {i.display_status for i in data.items})
        self.assertFalse(any(i.data["assessment"] == "partial" for i in data.items))


class SeverityCountTests(unittest.TestCase):
    def test_partly_assessed_checks_count_by_severity(self):
        data = read(change(raw(), "PC-PATH-001", assessment="partial"))
        model = dashboard_model(data)
        self.assertEqual(1, model["posture"]["failBySeverity"]["critical"])
        self.assertEqual(4, model["posture"]["fail"])
        path = item(model, "PC-PATH-001")
        self.assertEqual("fail", path["status"])
        self.assertEqual("nur teilweise bewertbar", path["tag"])

    def test_the_counts_follow_the_display_status(self):
        posture = dashboard_model(testdata())["posture"]
        self.assertEqual((4, 1, 3, 1, 0), (posture["fail"], posture["pass"], posture["notAssessable"], posture["notApplicable"], posture["accepted"]))
        self.assertEqual({"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 0}, posture["failBySeverity"])
        self.assertEqual((9, 5), (posture["total"], posture["assessed"]))
        counts = testdata().rating.counts
        self.assertEqual((9, 1, 4, 3, 1, 1), (counts["total"], counts["pass"], counts["fail"], counts["notAssessable"], counts["notApplicable"],
                                               counts["manualReview"]))

    def test_area_counts_follow_the_display_status(self):
        data = testdata()
        pg09 = data.area("PG09")
        self.assertEqual((1, 3), (pg09.counts["fail"], pg09.counts["notAssessable"]))
        self.assertEqual("fail", pg09.status_css)
        areas = {a["id"]: a for a in dashboard_model(data)["areas"]}
        self.assertEqual((0, 1), (areas["PG08"]["notAssessable"], areas["PG08"]["notApplicable"]))
        self.assertEqual((1, 3), (areas["PG09"]["fail"], areas["PG09"]["notAssessable"]))

    def test_the_findings_are_sorted_by_status_and_a_group_stays_together(self):
        items = dashboard_model(testdata())["items"]
        ids = [f["id"] for f in items]
        statuses = [f["status"] for f in items]
        self.assertEqual(statuses, sorted(statuses, key=DisplayStatus.rank))
        start = ids.index("PC-GPB-301")
        self.assertEqual(["PC-GPB-301", "PC-GPB-302", "PC-GPB-303"], ids[start:start + 3])

    def test_status_and_severity_are_separate_values_in_the_appendix(self):
        appendix = ReportRenderer().render(testdata(), None, ReportPart.APPENDIX)
        # a check assessed only in parts is rated: not met, with severity and CVSS
        self.assertIn('<span class="fv"><span class="fk">Status</span>Nicht erfüllt</span><span class="fv"><span class="fk">Schwere</span>Hoch · CVSS 7.5</span>',
                      appendix)
        self.assertIn('<span class="fv"><span class="fk">Status</span>Nicht erfüllt</span><span class="fv"><span class="fk">Schwere</span>Niedrig · CVSS 3.8</span>',
                      appendix)
        self.assertNotIn("Nicht erfüllt · Niedrig", appendix)
        self.assertIn("nur teilweise bewertbar", appendix)
        # the appendix holds the findings only: unrated checks are not in it
        for check in ("CP-AD-078", "PC-GPB-301", "PC-KRB-003"):
            self.assertNotIn(f'<div class="id">{check}</div>', appendix)

    def test_status_and_severity_are_separate_values_in_the_report(self):
        report = ReportRenderer().render(testdata(), None, ReportPart.MAIN)
        self.assertNotRegex(report, r'class="lbl">[^<]*· (Kritisch|Hoch|Mittel|Niedrig)')
        self.assertIn('<th>Status</th><th>Schwere</th>', report)
        self.assertRegex(report, r'<span class="fk">Status</span>Erfüllt</span><span class="fv"><span class="fk">Schwere</span>')
        for status in ("Nicht zutreffend", "Nicht bewertbar"):
            self.assertRegex(report, '<span class="fk">Status</span>' + status
                             + r'</span><span class="fv"><span class="fk">Schwere</span><span class="unrated" title="[^"]+">nicht gewertet</span>')
        self.assertIn("nur teilweise bewertbar", report)
        self.assertNotIn("Teilweise", report)


class RiskAndCollectionNoteTests(unittest.TestCase):
    @staticmethod
    def risk(root: dict) -> str:
        return item(dashboard_model(read(root)), "CP-AD-119")["riskHtml"]

    def test_the_risk_section_falls_back_by_the_rules(self):
        # collection note present: the extended description, never the technical background
        self.assertTrue(self.risk(raw()).startswith("<p>TESTTEXT Risiko"))
        self.assertEqual("", self.risk(change(raw(), "CP-AD-119", extendedDescription="")))
        # no collection note (layout 3.0): the technical background, as before
        self.assertTrue(self.risk(change(raw(), "CP-AD-119", collectionNote="")).startswith("<p>TESTTEXT Methodik"))
        # riskAndImpact always wins
        self.assertEqual("<p>Eigenes Risiko</p>\n", self.risk(change(raw(), "CP-AD-119", riskAndImpact="Eigenes Risiko")))

    def test_methodology_is_never_shown_as_risk_when_a_collection_note_exists(self):
        data = testdata()
        documents = [ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX), DashboardRenderer().render(data)]
        for html in documents:
            self.assertNotIn("TESTTEXT Methodik", html)

    def test_the_collection_note_follows_the_risk_in_every_document(self):
        data = testdata()
        appendix = ReportRenderer().render(data, None, ReportPart.APPENDIX)
        report = ReportRenderer().render(data)
        model = dashboard_model(data)

        entry = appendix[appendix.index("CP-AD-119"):]
        self.assertLess(entry.index(">Risiko<"), entry.index(">Hinweis zur Erhebung<"))
        self.assertIn("Hinweis zur Erhebung", report)
        self.assertIn("<strong>Domain Controllers</strong>", item(model, "CP-AD-119")["collectionNoteHtml"])
        self.assertEqual("", item(model, "ACC001")["collectionNoteHtml"])
        self.assertEqual("Hinweis zur Erhebung", model["labels"]["collectionNote"])

    def test_the_recommendation_is_rendered_as_markdown(self):
        f = item(dashboard_model(testdata()), "CP-AD-119")
        self.assertIn("<strong>Bei neuen OUs:</strong>", f["remediationHtml"])
        self.assertNotIn("**", f["remediation"])
        self.assertIn("<strong>Bei neuen OUs:</strong>", ReportRenderer().render(testdata()))

    def test_passed_checks_get_the_headings_if_it_deviates(self):
        model = dashboard_model(testdata())
        passed = item(model, "PC-KRB-003")
        self.assertEqual("pass", passed["status"])
        self.assertIn("<strong>Bei Abweichung:</strong>", passed["remediationHtml"])   # layout 3.1: steps for the outcome
        self.assertTrue(passed["mitigationHtml"])
        self.assertEqual("Risiko bei Abweichung", model["labels"]["riskIfDeviates"])
        self.assertEqual("Maßnahmen bei Abweichung", model["labels"]["mitigationIfDeviates"])
        script = (RESOURCES / "dashboard-ad.js").read_text(encoding="utf-8")
        self.assertIn("passed ? L.riskIfDeviates : L.risk", script)
        self.assertIn("passed ? L.mitigationIfDeviates : L.mitigation", script)
        # layout 3.0: the steps of a passed check are the remediation of a failure and stay hidden
        root = raw()
        root["metadata"]["schemaVersion"] = "3.0"
        self.assertEqual("", item(dashboard_model(read(root)), "PC-KRB-003")["remediationHtml"])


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

    def test_the_renderer_writes_no_wording_of_its_own(self):
        text = "Ein Text des Scanners, der in keiner Logik des Renderers vorkommt."
        root = raw()
        root["managementSummary"]["text"] = text
        self.assertIn(text, ReportRenderer().render(read(root)))
        self.assertEqual(text, summary(read(root)))
        # whatever the grade says: the text of the file is shown, nothing is added or replaced
        for grade in ("A", "C", "F", "N/A"):
            root["managementSummary"]["grade"] = grade
            root["posture"]["grade"] = grade
            changed = read(root)
            self.assertEqual(text, summary(changed))
            self.assertNotIn("unzureichend abgesichert", ReportRenderer().render(changed))

    def test_a_file_without_a_summary_shows_none(self):
        root = raw()
        root["managementSummary"]["text"] = ""
        data = read(root)
        self.assertEqual("", summary(data))
        self.assertNotIn('class="summary-text"', ReportRenderer().render(data))
        self.assertEqual("", dashboard_model(data)["summary"])

    def test_the_reader_takes_the_text_from_the_file_and_is_lenient(self):
        root = raw()
        self.assertEqual(root["managementSummary"]["text"], read(root).management_summary)
        for broken in (None, "text", {"grade": "A"}, {"text": 7}, []):
            root["managementSummary"] = broken
            self.assertEqual("", read(root).management_summary)
        del root["managementSummary"]
        self.assertEqual("", read(root).management_summary)
        root["managementSummary"] = {"text": "  Mit Leerraum.  \n"}
        self.assertEqual("Mit Leerraum.", read(root).management_summary)

    def test_the_text_of_the_file_is_html_encoded(self):
        evil = "<script>alert(1)</script> & \"quote\""
        root = raw()
        root["managementSummary"]["text"] = evil
        data = read(root)
        report = ReportRenderer().render(data)
        self.assertNotIn("<script>alert(1)", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quote&quot;", report)
        self.assertEqual(evil, dashboard_model(data)["summary"])


def with_tool(**tool) -> Document:
    """The fixture as a file of layout 3.3, whose metadata.tool is {product, name, version}."""
    root = raw()
    root["metadata"]["schemaVersion"] = "3.3"
    root["metadata"]["tool"] = tool
    return read(root)


class ReportTitleTests(unittest.TestCase):
    """The title of the documents comes from the file (metadata.reportTitle, layout 3.2), not from the renderer."""

    def test_the_title_of_the_file_is_the_title_of_every_document(self):
        root = raw()
        root["metadata"]["schemaVersion"] = "3.3"
        root["metadata"]["reportTitle"] = "Mein Prüfbericht"
        root["metadata"]["tool"] = {"product": "Mein Produkt", "name": "Mein-Scanner", "version": "v7.8.9"}
        data = read(root)
        options = ReportOptions(customer="Kunde AG")
        report = ReportRenderer().render(data, options)
        appendix = ReportRenderer().render(data, options, ReportPart.APPENDIX)
        dashboard = DashboardRenderer().render(data, options)
        self.assertIn("<title>Mein Prüfbericht · Kunde AG</title>", report)
        self.assertIn('<h1 class="cover-title">Mein Prüfbericht</h1>', report)
        self.assertIn("MEIN PRÜFBERICHT · Kunde AG", report)
        self.assertIn("<title>Mein Prüfbericht · Technischer Anhang · Kunde AG</title>", appendix)
        self.assertIn("Anhang zum Bericht „Mein Prüfbericht“", appendix)
        self.assertIn("<title>Mein Prüfbericht · Dashboard · Kunde AG</title>", dashboard)
        meta = embedded_model(dashboard)["meta"]
        self.assertEqual(("Mein Prüfbericht", "Mein Produkt", "Mein-Scanner", "v7.8.9", "Mein-Scanner v7.8.9"),
                         (meta["title"], meta["product"], meta["tool"], meta["toolVersion"], meta["version"]))
        self.assertIn('<div class="cover-sub">Mein Produkt · Mein-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>Mein-Scanner v7.8.9</td>", report)

    def test_the_renderer_names_no_product_of_its_own(self):
        root = raw()
        root["metadata"].update({"reportTitle": "Titel A", "profileTitle": "Profil C"})
        root["metadata"]["tool"]["name"] = "Scanner B"
        data = read(root)
        for html in (ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX)):
            head = html.split("</style>")[0]
            self.assertNotIn("AD-Security-Scanner", head.split("<title>")[1].split("</title>")[0])
            body = html.split("</style>")[1]
            self.assertNotIn("AD-SECURITY-SCANNER", body)
            for name in ("r-tec Security Scanner", "AD-Security Scanner", "Baseline-Security Scanner"):
                self.assertNotIn(name, body, name)
            self.assertNotIn("AD Security Advanced Check", body)

    def test_the_reader_takes_title_and_tool_name_from_the_file_and_falls_back_to_the_profile_title(self):
        root = raw()
        data = read(root)
        self.assertEqual(root["metadata"]["reportTitle"], data.report_title)
        self.assertEqual(root["metadata"]["tool"]["name"], data.tool.name)
        del root["metadata"]["reportTitle"]
        self.assertEqual(root["metadata"]["profileTitle"], read(root).report_title)
        del root["metadata"]["profileTitle"]
        self.assertEqual("Advanced AD Security Check", read(root).report_title)


class ToolNameAndVersionTests(unittest.TestCase):
    """metadata.tool of layout 3.3 is {product, name, version}: the renderer shows all three as the file writes them."""

    def test_the_reader_takes_product_name_and_version_from_the_file(self):
        data = with_tool(product="r-tec Security Scanner", name="AD-Security Scanner", version="v0.9.0")
        self.assertEqual(("r-tec Security Scanner", "AD-Security Scanner", "v0.9.0"), (data.tool.product, data.tool.name, data.tool.version))
        self.assertEqual("AD-Security Scanner v0.9.0", data.tool_label)
        self.assertEqual("r-tec Security Scanner · AD-Security Scanner", data.product_line)

    def test_report_and_dashboard_show_product_name_and_version(self):
        data = with_tool(product="r-tec Security Scanner", name="AD-Security Scanner", version="v0.9.0")
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">r-tec Security Scanner · AD-Security Scanner</div>', report)
        self.assertIn("<td>Version</td><td>AD-Security Scanner v0.9.0</td>", report)
        meta = dashboard_model(data, ReportOptions(customer="Kunde AG"))["meta"]
        self.assertEqual(("r-tec Security Scanner", "AD-Security Scanner", "v0.9.0", "AD-Security Scanner v0.9.0"),
                         (meta["product"], meta["tool"], meta["toolVersion"], meta["version"]))

    def test_an_older_file_without_product_shows_the_name_alone_and_the_version_as_written(self):
        data = with_tool(name="AD-Security-Scanner", version="1.0.0")
        self.assertEqual("", data.tool.product)
        self.assertEqual("AD-Security-Scanner", data.product_line)
        report = ReportRenderer().render(data, ReportOptions(customer="Kunde AG"))
        self.assertIn('<div class="cover-sub">AD-Security-Scanner</div>', report)
        self.assertIn("<td>Version</td><td>AD-Security-Scanner 1.0.0</td>", report)
        meta = dashboard_model(data, ReportOptions(customer="Kunde AG"))["meta"]
        self.assertEqual("", meta["product"])
        self.assertEqual("1.0.0", meta["toolVersion"])

    def test_the_exports_of_the_dashboard_name_product_tool_and_version(self):
        export = (RESOURCES / "dashboard-export.js").read_text(encoding="utf-8")
        self.assertIn("product: m.product", export)
        self.assertIn("tool: m.tool", export)
        self.assertIn("version: m.toolVersion", export)
        self.assertIn("product=\"' + xmlEsc(m.product)", export)
        self.assertIn("tool=\"' + xmlEsc(m.tool)", export)
        # the names of exported files begin with the prefix of the scanner (reportContent.filePrefix), not with a name built by the renderer;
        # the shared script builds them for every scanner
        self.assertIn("M.filePrefix", (RESOURCES / "dashboard.js").read_text(encoding="utf-8"))
        self.assertEqual("AD-Security-Scanner-Advanced", dashboard_model(testdata())["meta"]["filePrefix"])


#: The status values of the export files (schema dashboard-export/1), as dashboard.js hands them to the export library.
EXPORT_STATUS = {"pass": "pass", "fail": "fail", "accepted": "acc", "manual": "manual", "notAssessable": "na", "notApplicable": "nr"}


class AffectedObjectsExportTests(unittest.TestCase):
    """R5/R6: one export per table of affected objects, with exactly the columns and rows shown."""

    def setUp(self):
        self.html = DashboardRenderer().render(testdata(), ReportOptions("Testkunde GmbH"))
        self.model = embedded_model(self.html)

    def test_the_table_of_cp_ad_119_and_the_export_button_are_in_the_dashboard(self):
        cp = item(self.model, "CP-AD-119")
        self.assertEqual("fail", cp["status"])
        self.assertEqual(["OU", "Distinguished Name", "Schutz"], cp["table"]["columns"])
        self.assertTrue(any(row[2] == "Nein" for row in cp["table"]["rows"]))
        self.assertEqual(0, cp["table"]["more"])
        plain = item(self.model, "ACC001")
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
        cp = item(self.model, "CP-AD-119")
        plain = item(self.model, "ACC001")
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
        script = (RESOURCES / "dashboard.js").read_text(encoding="utf-8")
        self.assertIn("var EXPORT_STATUS = { pass: 'pass', fail: 'fail', accepted: 'acc', manual: 'manual', notAssessable: 'na', notApplicable: 'nr' };",
                      script)
        listed = [dict(f, status=EXPORT_STATUS[f["status"]]) for f in (item(self.model, "CP-AD-078"), item(self.model, "PC-GPB-301"),
                                                                       item(self.model, "CP-AD-119"))]
        run = ("const X = require(process.argv[1]); const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
               "const ctx = { meta: d.meta, posture: d.posture, labels: d.labels, areas: d.areas, packageOf: () => '', exportedAt: 'x' };"
               "process.stdout.write(X.build('json', ctx, d.list, { reviews: [] }).content);")
        result = subprocess.run(["node", "-e", run, str(RESOURCES / "dashboard-export.js")], capture_output=True, text=True, check=True,
                                input=json.dumps({**self.model, "list": listed}))
        exported = {f["id"]: f for f in json.loads(result.stdout)["findings"]}
        self.assertIsNone(exported["CP-AD-078"]["cvss"])
        self.assertIsNone(exported["PC-GPB-301"]["cvss"])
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
            for key in ("steps", "viaMembership", "moreInJson", "nItems", "nFindings", "nObjects", "assessedOfTotal", "rowsOmitted"):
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
                     json.dumps(model["labels"], ensure_ascii=False), model["summary"], model["plan"]["note"]]
            for text in texts:
                visible = re.sub(r"<(script|style)\b.*?</\1>", "", text, flags=re.S)
                self.assertIsNone(bracket.search(visible), bracket.search(visible) and bracket.search(visible).group(0))
                self.assertIsNone(forbidden.search(visible))

    def test_attack_path_counts_agree_in_number(self):
        self.assertIn("1 Benutzer über Mitgliedschaft · 1 Schritt", ReportRenderer().render(testdata()))
        self.assertIn("1 user through membership · 1 step", ReportRenderer().render(testdata("en")))


class MethodPageAndPlanTests(unittest.TestCase):
    def test_the_rating_scale_has_the_statuses_of_format_4(self):
        report = ReportRenderer().render(testdata())
        for text in ("Nicht bewertbar</b> — Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.",
                     "Nicht zutreffend</b> — Die geprüfte Komponente ist in der Umgebung nicht vorhanden."):
            self.assertEqual(1, report.count(text), text)
        self.assertNotIn("Teilweise bewertet", report)
        self.assertNotIn("Daten nicht lesbar oder Komponente nicht vorhanden.", report)
        english = ReportRenderer().render(testdata("en"))
        self.assertIn("Not assessable</b> — Data not readable or not collected in this run.", english)
        self.assertIn("Not applicable</b> — The checked component is not present in the environment.", english)
        # no third rating: the scale of the dashboard is the scale of format 4.0 (manual because the file has manual review points)
        self.assertEqual(list(DisplayStatus.SCALE), [s for s, _, _ in dashboard_model(testdata())["scale"]])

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
        def renamed(language: str, *ids: str) -> str:
            root = raw(language)
            for old, new in zip(("PC-GPB-301", "PC-GPB-302"), ids):
                finding(root, old)["id"] = new
            return ReportRenderer().render(read(root))

        # the fixture has no checks of both families: no note
        self.assertNotIn(esc(legacy_adapter.AD_BASELINE_CONFLICT_NOTE[0]), ReportRenderer().render(testdata()))
        self.assertEqual(1, renamed("de", "PC-GPB-102", "PC-GPB-206").count(esc(legacy_adapter.AD_BASELINE_CONFLICT_NOTE[0])))
        self.assertIn("Welche Baseline führend ist, legt die Organisation fest.", legacy_adapter.AD_BASELINE_CONFLICT_NOTE[0])
        self.assertEqual(1, renamed("en", "PC-GPB-102", "PC-GPB-206").count(esc(legacy_adapter.AD_BASELINE_CONFLICT_NOTE[1])))
        self.assertIn("Which baseline is binding", legacy_adapter.AD_BASELINE_CONFLICT_NOTE[1])
        self.assertNotIn(esc(legacy_adapter.AD_BASELINE_CONFLICT_NOTE[0]), renamed("de", "PC-GPB-102"))
        self.assertNotIn(esc(legacy_adapter.AD_BASELINE_CONFLICT_NOTE[0]), renamed("de", "PC-GPB-206"))

    def test_the_plan_explains_the_cap(self):
        report = ReportRenderer().render(testdata())
        note = dashboard_model(testdata())["plan"]["note"]
        self.assertIn("begrenzen sie den Gesamtindex (Deckelung)", note)
        self.assertIn("„35 → 35“", note)
        self.assertIn(esc(note), report)
        self.assertIn("(Deckelung)", legacy_adapter.AD_INDEX_NOTE[0])   # the method page uses the same word
        self.assertIn("they cap the overall index", dashboard_model(testdata("en"))["plan"]["note"])
        self.assertIn("caps the overall index", legacy_adapter.AD_INDEX_NOTE[1])

    def test_one_collective_note_for_the_windows_11_checks(self):
        data = testdata()
        report = ReportRenderer().render(data)
        self.assertEqual(1, report.count(COLLECTIVE_NOTE))
        for check in ("PC-GPB-301", "PC-GPB-302", "PC-GPB-303"):
            self.assertIn(f'<div class="id">{check}</div>', report)   # the findings stay separate
        model = dashboard_model(data)
        self.assertEqual([{"key": "g1", "ids": ["PC-GPB-301", "PC-GPB-302", "PC-GPB-303"], "text": COLLECTIVE_NOTE}], model["groups"])
        self.assertEqual({"PC-GPB-301", "PC-GPB-302", "PC-GPB-303"}, {f["id"] for f in model["items"] if f.get("group")})
        english = testdata("en").notes[0].text
        self.assertTrue(english.startswith("Note: The checks PC-GPB-301 to PC-GPB-303 (CIS Windows 11) could not be assessed: "))

    def test_no_collective_note_for_a_single_check_or_different_reasons(self):
        root = change(raw(), "PC-GPB-302", summary="Ein anderer Grund.")
        change(root, "PC-GPB-303", assessment="complete", outcome="Fail")
        data = read(root)
        self.assertEqual([], [n for n in data.notes if n.ids])
        self.assertNotIn("Hinweis: Die Prüfungen", ReportRenderer().render(data))


if __name__ == "__main__":
    unittest.main()
