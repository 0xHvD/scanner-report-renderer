"""Tests of the one schema of the findings file (adsr_report/resources/findings.schema.json) and of its validator.
Standard library only: python -m unittest discover -s tests -t ."""

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.cli import main  # noqa: E402
from adsr_report.model import BaselineData, ScanData, parse_document, read_document_checked  # noqa: E402
from adsr_report.model import findings_schema as fs  # noqa: E402

EXAMPLES = ROOT / "example"
ADVANCED_DE = EXAMPLES / "advanced-de" / "Advanced-de-Findings.json"
BASIC_EN = EXAMPLES / "basic-en" / "Basic-en-Findings.json"
BASELINE_DE = EXAMPLES / "baseline-member-de" / "Baseline-de-Findings.json"
BASELINE_EN = EXAMPLES / "baseline-win11-en" / "Baseline-en-Findings.json"
CURRENT = (ADVANCED_DE, BASIC_EN, BASELINE_DE, BASELINE_EN)
OLDER = sorted((ROOT / "tests" / "fixtures").glob("*-Findings.json"))


def load(path: Path) -> dict:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream, parse_float=Decimal)


class SchemaFileTests(unittest.TestCase):
    def test_the_validator_knows_every_keyword_and_reference_of_the_schema(self):
        fs.check_schema()

    def test_an_unknown_keyword_is_refused(self):
        with self.assertRaises(fs.SchemaError):
            list(fs._check(fs.schema(), {"uniqueItems": True}, [], "$"))

    def test_both_kinds_of_document_and_both_scanners_are_in_the_one_schema(self):
        defs = fs.schema()["$defs"]
        for name in ("findingsDocument", "baselineDocument", "isBaselineDocument", "adSecurityScanner", "baselineSecurityScanner",
                     "tool", "managementSummary", "methodStep", "identifierRow"):
            self.assertIn(name, defs)

    def test_the_package_ships_the_schema(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('adsr_report = ["resources/*"]', pyproject)
        self.assertTrue((ROOT / "adsr_report" / "resources" / fs.SCHEMA_FILE).is_file())


class ExampleTests(unittest.TestCase):
    def test_the_examples_of_layout_3_4_and_1_4_follow_the_schema(self):
        for path in CURRENT:
            with self.subTest(path.name):
                self.assertEqual(fs.violations(load(path)), [])

    def test_the_kind_of_the_schema_is_the_kind_the_renderer_reads(self):
        for path in CURRENT + tuple(OLDER):
            with self.subTest(path.name):
                document = load(path)
                expected = BaselineData if fs.is_baseline_document(document) else ScanData
                self.assertIsInstance(parse_document(document), expected)

    def test_a_layout_older_than_the_schema_is_not_checked(self):
        for path in OLDER:
            with self.subTest(path.name):
                document = load(path)
                self.assertTrue(fs.violations(document))
                self.assertEqual(fs.document_violations(document), [])


class FindingsDocumentTests(unittest.TestCase):
    def setUp(self):
        self.document = load(ADVANCED_DE)

    def test_a_wrong_value_is_named_with_its_path(self):
        self.document["findings"][2]["severity"] = "Severe"
        self.assertEqual(fs.violations(self.document),
                         ["$.findings[2].severity: is 'Severe', expected one of 'Info', 'Low', 'Medium', 'High', 'Critical'"])

    def test_a_missing_field_is_named(self):
        del self.document["metadata"]["reportTitle"]
        self.assertEqual(fs.violations(self.document), ["$.metadata: lacks the required field 'reportTitle'"])

    def test_report_content_is_optional_but_complete_when_it_is_there(self):
        del self.document["reportContent"]["planNote"]
        self.assertEqual(fs.violations(self.document), ["$.reportContent: lacks the required field 'planNote'"])
        del self.document["reportContent"]
        self.assertEqual(fs.violations(self.document), [])

    def test_a_number_with_a_fraction_is_not_an_integer(self):
        self.document["posture"]["index"] = Decimal("55.0")
        self.assertEqual(fs.violations(self.document), ["$.posture.index: is a number with a fraction, expected integer or null"])

    def test_the_names_of_the_ad_security_scanner_are_its_own(self):
        self.document["reportContent"]["profile"] = "Baseline"
        self.document["metadata"]["profile"] = "pro"
        self.document["auditAreas"][0]["id"] = "AREA-1"
        self.assertEqual(fs.violations(self.document), [
            "$.metadata.profile: is 'pro', expected one of 'basic', 'advanced'",
            "$.reportContent.profile: is 'Baseline', expected one of 'Basic', 'Advanced'",
            "$.auditAreas[0].id: is 'AREA-1', which does not match ^PG\\d{2}$"])

    def test_another_scanner_may_write_a_findings_document_with_names_of_its_own(self):
        self.document["metadata"]["tool"]["name"] = "Example Scanner"
        self.document["metadata"]["profile"] = "pro"
        self.document["reportContent"].update(profile="Pro", badge="Pro Check", filePrefix="Example-Scanner")
        self.document["auditAreas"][0]["id"] = "AREA-1"
        self.assertEqual(fs.violations(self.document), [])

    def test_the_product_is_the_same_in_every_file(self):
        self.document["metadata"]["tool"]["product"] = "Example Suite"
        self.assertEqual(fs.violations(self.document), ["$.metadata.tool.product: is 'Example Suite', expected 'r-tec Security Scanner'"])

    def test_a_later_minor_layout_is_described_by_the_same_rules(self):
        self.document["metadata"]["schemaVersion"] = "3.5"
        self.assertEqual(fs.violations(self.document), [])
        self.document["metadata"]["schemaVersion"] = "3.3x"
        self.assertTrue(fs.violations(self.document))


class BaselineDocumentTests(unittest.TestCase):
    def setUp(self):
        self.document = load(BASELINE_EN)

    def test_true_is_not_the_level_1(self):
        self.document["metadata"]["level"] = True
        self.assertEqual(fs.violations(self.document), ["$.metadata.level: is true, expected one of 1, 2"])

    def test_the_names_of_the_baseline_security_scanner_are_its_own(self):
        self.document["reportContent"]["filePrefix"] = "AD-Security-Scanner-Basic"
        self.assertEqual(fs.violations(self.document),
                         ["$.reportContent.filePrefix: is 'AD-Security-Scanner-Basic', expected 'Baseline-Security-Scanner'"])

    def test_the_ad_security_scanner_does_not_write_a_baseline_document(self):
        self.document["metadata"]["tool"]["name"] = "AD-Security Scanner"
        found = fs.violations(self.document)
        self.assertIn("$: lacks the required field 'findings'", found)
        self.assertIn("$: must not match isBaselineDocument", found)

    def test_a_result_is_checked_in_the_baseline(self):
        self.document["baselines"][0]["results"][0]["status"] = "Fine"
        found = fs.violations(self.document)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("$.baselines[0].results[0].status: is 'Fine', expected one of 'Compliant'"))

    def test_a_key_with_a_hyphen_is_part_of_the_path(self):
        self.document["reportContent"]["roles"]["member-server"] = ""
        self.assertEqual(fs.violations(self.document), ["$.reportContent.roles.member-server: is empty"])


class CommandLineTests(unittest.TestCase):
    def run_main(self, document: dict) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Test-Findings.json"
            path.write_text(json.dumps(document, default=float), encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = main([str(path), "--only", "report"])
            return code, err.getvalue()

    def test_a_file_that_follows_the_schema_gives_no_warning(self):
        for path in (BASIC_EN, BASELINE_DE):
            with self.subTest(path.name):
                self.assertEqual(self.run_main(load(path)), (0, ""))

    def test_a_departure_is_listed_and_the_documents_are_written_anyway(self):
        document = load(BASIC_EN)
        del document["metadata"]["reportTitle"]
        document["findings"][0]["outcome"] = "Maybe"
        code, err = self.run_main(document)
        self.assertEqual(code, 0)
        self.assertIn("departs from the schema of the findings file (findings.schema.json) in 2 place(s)", err)
        self.assertIn("[WARN]   $.metadata: lacks the required field 'reportTitle'", err)
        self.assertIn("[WARN]   $.findings[0].outcome: is 'Maybe'", err)

    def test_many_departures_are_cut_short(self):
        document = load(BASELINE_EN)
        for result in document["baselines"][0]["results"][:25]:
            result["severity"] = "Severe"
        code, err = self.run_main(document)
        self.assertEqual(code, 0)
        self.assertIn("in 25 place(s)", err)
        self.assertIn("[WARN]   ... and 5 more", err)

    def test_read_document_checked_gives_the_data_and_the_departures(self):
        data, violations = read_document_checked(str(BASELINE_DE))
        self.assertIsInstance(data, BaselineData)
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
