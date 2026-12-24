"""Tests of the schemas of the findings file (adsr_report/resources/findings.schema.json for format 4.0, findings-legacy.schema.json for the
layouts 3.x and 1.x) and of their validator.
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

from adsr_report import validate  # noqa: E402
from adsr_report.cli import main  # noqa: E402
from adsr_report.model.document import Document  # noqa: E402
from adsr_report.model.reader import parse_document, read_document_checked  # noqa: E402
from adsr_report.model import findings_schema as fs  # noqa: E402

EXAMPLES = ROOT / "example"
ADVANCED_DE = EXAMPLES / "advanced-de" / "Advanced-de-Findings.json"
BASIC_EN = EXAMPLES / "basic-en" / "Basic-en-Findings.json"
BASELINE_DE = EXAMPLES / "baseline-member-de" / "Baseline-de-Findings.json"
BASELINE_EN = EXAMPLES / "baseline-win11-en" / "Baseline-en-Findings.json"
CURRENT = (ADVANCED_DE, BASIC_EN, BASELINE_DE, BASELINE_EN)
# the files of layout 3.4 and 1.4 that the scanners wrote in Phase 0 of format 4.0 (the references of tools/compare_reports.py)
LEGACY = ROOT / "tests" / "fixtures" / "legacy"
LEGACY_ADVANCED_DE = LEGACY / "ad-advanced-de" / "AD-Advanced-de-Findings.json"
LEGACY_BASIC_EN = LEGACY / "ad-basic-en" / "AD-Basic-en-Findings.json"
LEGACY_BASELINE_DE = LEGACY / "baseline-member-de" / "Baseline-de-Findings.json"
LEGACY_BASELINE_EN = LEGACY / "baseline-win11-en" / "Baseline-en-Findings.json"
LEGACY_CURRENT = (LEGACY_ADVANCED_DE, LEGACY_BASIC_EN, LEGACY_BASELINE_DE, LEGACY_BASELINE_EN)
OLDER = sorted((ROOT / "tests" / "fixtures").glob("*-Findings.json"))
# documents of format 4.0 made by hand from the examples of layout 3.4 and 1.4 (shortened), and the cases shared with the validator of the scanner
# tests: a byte-for-byte copy of docs/schema/examples of the scanner repository
FORMAT_4 = ROOT / "tests" / "fixtures" / "format-4.0"
AD_4 = FORMAT_4 / "ad-advanced-en.json"
BASELINE_4 = FORMAT_4 / "baseline-member-de.json"


def load(path: Path) -> dict:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream, parse_float=Decimal)


def legacy_violations(document: dict) -> list[str]:
    return fs.violations(document, name=fs.LEGACY_SCHEMA_FILE)


class SchemaFileTests(unittest.TestCase):
    def test_the_validator_knows_every_keyword_and_reference_of_both_schemas(self):
        fs.check_schema()
        for name in fs.SCHEMA_FILES:
            fs.check_schema(name)

    def test_an_unknown_keyword_is_refused(self):
        with self.assertRaises(fs.SchemaError):
            list(fs._check(fs.schema(), {"uniqueItems": True}, [], "$"))

    def test_the_core_both_kinds_of_document_and_both_scanners_are_in_the_schema_of_format_4(self):
        defs = fs.schema(fs.SCHEMA_FILE)["$defs"]
        for name in ("coreMetadata", "coreRating", "coreCollection", "coreReportContent", "coreArea", "coreActionPlan", "coreNote", "coreItem",
                     "documentKindFindings", "documentKindBaseline", "adSecurityScanner", "baselineSecurityScanner", "displayStatus"):
            self.assertIn(name, defs)
        self.assertEqual(defs["displayStatus"]["enum"], ["pass", "fail", "accepted", "manual", "notAssessable", "notApplicable"])

    def test_both_kinds_of_document_and_both_scanners_are_in_the_legacy_schema(self):
        defs = fs.schema(fs.LEGACY_SCHEMA_FILE)["$defs"]
        for name in ("findingsDocument", "baselineDocument", "isBaselineDocument", "adSecurityScanner", "baselineSecurityScanner",
                     "tool", "managementSummary", "methodStep", "identifierRow"):
            self.assertIn(name, defs)

    def test_the_package_ships_the_schema(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('adsr_report = ["resources/*"]', pyproject)
        for name in fs.SCHEMA_FILES:
            self.assertTrue((ROOT / "adsr_report" / "resources" / name).is_file())


class ExampleTests(unittest.TestCase):
    def test_the_examples_follow_the_schema_of_format_4(self):
        for path in CURRENT:
            with self.subTest(path.name):
                document = load(path)
                self.assertEqual(document["metadata"]["schemaVersion"], "4.0")
                self.assertEqual(fs.violations(document), [])
                self.assertEqual(fs.document_violations(document), [])

    def test_the_files_of_layout_3_4_and_1_4_follow_the_legacy_schema(self):
        for path in LEGACY_CURRENT:
            with self.subTest(path.name):
                document = load(path)
                self.assertEqual(legacy_violations(document), [])
                self.assertEqual(fs.document_violations(document), [])

    def test_the_schema_of_format_4_does_not_take_a_legacy_file(self):
        for path in LEGACY_CURRENT:
            with self.subTest(path.name):
                self.assertIn("$: lacks the required field 'items'", fs.violations(load(path)))

    def test_the_kind_of_the_schema_is_the_kind_the_renderer_reads(self):
        for path in CURRENT + LEGACY_CURRENT + tuple(OLDER):
            with self.subTest(path.name):
                document = load(path)
                data = parse_document(document)
                self.assertIsInstance(data, Document)
                self.assertEqual(fs.is_baseline_document(document), data.is_baseline)

    def test_a_layout_older_than_the_schema_is_not_checked(self):
        for path in OLDER:
            with self.subTest(path.name):
                document = load(path)
                self.assertTrue(legacy_violations(document))
                self.assertFalse(fs.is_described(document))
                self.assertEqual(fs.document_violations(document), [])


class FindingsDocumentTests(unittest.TestCase):
    """The findings document of layout 3.4 by the legacy schema."""

    def setUp(self):
        self.document = load(LEGACY_ADVANCED_DE)

    def test_a_wrong_value_is_named_with_its_path(self):
        self.document["findings"][2]["severity"] = "Severe"
        self.assertEqual(legacy_violations(self.document),
                         ["$.findings[2].severity: is 'Severe', expected one of 'Info', 'Low', 'Medium', 'High', 'Critical'"])

    def test_a_missing_field_is_named(self):
        del self.document["metadata"]["reportTitle"]
        self.assertEqual(legacy_violations(self.document), ["$.metadata: lacks the required field 'reportTitle'"])

    def test_report_content_is_optional_but_complete_when_it_is_there(self):
        del self.document["reportContent"]["planNote"]
        self.assertEqual(legacy_violations(self.document), ["$.reportContent: lacks the required field 'planNote'"])
        del self.document["reportContent"]
        self.assertEqual(legacy_violations(self.document), [])

    def test_a_number_with_a_fraction_is_not_an_integer(self):
        self.document["posture"]["index"] = Decimal("55.0")
        self.assertEqual(legacy_violations(self.document), ["$.posture.index: is a number with a fraction, expected integer or null"])

    def test_the_names_of_the_ad_security_scanner_are_its_own(self):
        self.document["reportContent"]["profile"] = "Baseline"
        self.document["metadata"]["profile"] = "pro"
        self.document["auditAreas"][0]["id"] = "AREA-1"
        self.assertEqual(legacy_violations(self.document), [
            "$.metadata.profile: is 'pro', expected one of 'basic', 'advanced'",
            "$.reportContent.profile: is 'Baseline', expected one of 'Basic', 'Advanced'",
            "$.auditAreas[0].id: is 'AREA-1', which does not match ^PG\\d{2}$"])

    def test_another_scanner_may_write_a_findings_document_with_names_of_its_own(self):
        self.document["metadata"]["tool"]["name"] = "Example Scanner"
        self.document["metadata"]["profile"] = "pro"
        self.document["reportContent"].update(profile="Pro", badge="Pro Check", filePrefix="Example-Scanner")
        self.document["auditAreas"][0]["id"] = "AREA-1"
        self.assertEqual(legacy_violations(self.document), [])

    def test_the_product_is_the_same_in_every_file(self):
        self.document["metadata"]["tool"]["product"] = "Example Suite"
        self.assertEqual(legacy_violations(self.document), ["$.metadata.tool.product: is 'Example Suite', expected 'r-tec Security Scanner'"])

    def test_a_later_minor_layout_is_described_by_the_same_rules(self):
        self.document["metadata"]["schemaVersion"] = "3.5"
        self.assertEqual(legacy_violations(self.document), [])
        self.document["metadata"]["schemaVersion"] = "3.3x"
        self.assertTrue(legacy_violations(self.document))


class BaselineDocumentTests(unittest.TestCase):
    """The baseline document of layout 1.4 by the legacy schema."""

    def setUp(self):
        self.document = load(LEGACY_BASELINE_EN)

    def test_true_is_not_the_level_1(self):
        self.document["metadata"]["level"] = True
        self.assertEqual(legacy_violations(self.document), ["$.metadata.level: is true, expected one of 1, 2"])

    def test_the_names_of_the_baseline_security_scanner_are_its_own(self):
        self.document["reportContent"]["filePrefix"] = "AD-Security-Scanner-Basic"
        self.assertEqual(legacy_violations(self.document),
                         ["$.reportContent.filePrefix: is 'AD-Security-Scanner-Basic', expected 'Baseline-Security-Scanner'"])

    def test_the_ad_security_scanner_does_not_write_a_baseline_document(self):
        self.document["metadata"]["tool"]["name"] = "AD-Security Scanner"
        found = legacy_violations(self.document)
        self.assertIn("$: lacks the required field 'findings'", found)
        self.assertIn("$: must not match isBaselineDocument", found)

    def test_a_result_is_checked_in_the_baseline(self):
        self.document["baselines"][0]["results"][0]["status"] = "Fine"
        found = legacy_violations(self.document)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("$.baselines[0].results[0].status: is 'Fine', expected one of 'Compliant'"))

    def test_a_key_with_a_hyphen_is_part_of_the_path(self):
        self.document["reportContent"]["roles"]["member-server"] = ""
        self.assertEqual(legacy_violations(self.document), ["$.reportContent.roles.member-server: is empty"])


def first(document: dict, **match) -> int:
    """The index of the first entry of items whose fields (check.<name> for the check) have the given values."""
    for i, item in enumerate(document["items"]):
        if all((item.get("check") or {}).get(k[6:]) == v if k.startswith("check_") else item.get(k) == v for k, v in match.items()):
            return i
    raise AssertionError(f"no entry with {match}")


class Format4Tests(unittest.TestCase):
    """The core of format 4.0, the kinds of document and the rules of both scanners."""

    def setUp(self):
        self.ad = load(AD_4)
        self.baseline = load(BASELINE_4)

    def test_the_documents_of_both_scanners_follow_the_schema(self):
        for document in (self.ad, self.baseline):
            with self.subTest(document["metadata"]["tool"]["name"]):
                self.assertEqual(fs.violations(document), [])
                self.assertTrue(fs.is_described(document))
                self.assertEqual(fs.document_violations(document), [])

    def test_the_kind_of_document_is_named_in_the_metadata(self):
        self.assertFalse(fs.is_baseline_document(self.ad))
        self.assertTrue(fs.is_baseline_document(self.baseline))
        # a 4.0 file is not told apart by its content any more
        self.baseline["baselines"] = []
        self.assertTrue(fs.is_baseline_document(self.baseline))
        self.ad["metadata"]["documentKind"] = "baseline"
        self.assertTrue(fs.is_baseline_document(self.ad))

    def test_the_schema_follows_the_layout(self):
        self.assertEqual(fs.schema_file_for("4.0"), fs.SCHEMA_FILE)
        self.assertEqual(fs.schema_file_for("4.7"), fs.SCHEMA_FILE)
        self.assertEqual(fs.schema_file_for("3.4"), fs.LEGACY_SCHEMA_FILE)
        self.assertEqual(fs.schema_file_for("1.4"), fs.LEGACY_SCHEMA_FILE)
        self.assertEqual(fs.schema_file_for(None), fs.LEGACY_SCHEMA_FILE)

    def test_a_later_minor_layout_is_described_by_the_same_rules(self):
        self.ad["metadata"]["schemaVersion"] = "4.1"
        self.assertEqual(fs.violations(self.ad), [])
        self.ad["metadata"]["schemaVersion"] = "4"
        self.assertEqual(fs.violations(self.ad), ["$.metadata.schemaVersion: is '4', which does not match ^4\\.(0|[1-9][0-9]*)$"])

    def test_there_is_no_warn_and_no_partial(self):
        index = first(self.ad, status="Fail")
        for status in ("warn", "partial"):
            with self.subTest(status):
                self.ad["items"][index]["displayStatus"] = status
                self.assertIn(f"$.items[{index}].displayStatus: is '{status}', expected one of 'pass', 'fail', 'accepted', 'manual', 'notAssessable', "
                              "'notApplicable'", fs.violations(self.ad))
        del self.ad["rating"]["counts"]["fail"]
        self.ad["rating"]["counts"]["warnings"] = 0
        found = fs.violations(self.ad)
        self.assertIn("$.rating.counts: lacks the required field 'fail'", found)
        self.assertIn("$.rating.counts.warnings: is not allowed here", found)

    def test_a_warning_of_the_ad_security_scanner_is_shown_as_not_met(self):
        index = first(self.ad, status="Warning", check_assessment="complete")
        self.ad["items"][index]["displayStatus"] = "pass"
        self.assertEqual(fs.violations(self.ad), [f"$.items[{index}].displayStatus: is 'pass', expected 'fail'"])

    def test_a_partly_assessable_check_is_met_or_not_met(self):
        index = first(self.ad, check_assessment="partial")
        self.assertIn(self.ad["items"][index]["displayStatus"], ("pass", "fail"))
        self.ad["items"][index]["displayStatus"] = "notAssessable"
        self.assertEqual(len(fs.violations(self.ad)), 1)

    def test_the_assessment_wins_over_the_outcome(self):
        index = first(self.ad, check_assessment="notReadable")
        self.ad["items"][index]["displayStatus"] = "fail"
        self.assertEqual(fs.violations(self.ad), [f"$.items[{index}].displayStatus: is 'fail', expected 'notAssessable'"])
        index = first(self.ad, check_assessment="notPresent")
        self.ad["items"][index]["status"] = "Fail"
        self.assertEqual(len(fs.violations(self.ad)), 1)

    def test_the_ad_security_scanner_writes_no_manual_entry_and_numbered_review_items(self):
        index = first(self.ad, status="Fail")
        self.ad["items"][index]["displayStatus"] = "manual"
        area = next(i for i, a in enumerate(self.ad["areas"]) if a["manualReview"])
        self.ad["areas"][area]["manualReview"][0]["id"] = "MR-1"
        found = fs.violations(self.ad)
        self.assertIn(f"$.areas[{area}].manualReview[0].id: is 'MR-1', which does not match ^PG[0-9]{{2}}-MR-[0-9]{{2}}$", found)
        self.assertTrue(any(f.startswith(f"$.items[{index}].displayStatus: is 'manual', expected one of 'pass'") for f in found))

    def test_a_setting_not_configured_is_shown_as_not_met(self):
        index = first(self.baseline, status="NotConfigured")
        self.baseline["items"][index]["displayStatus"] = "manual"
        self.assertEqual(fs.violations(self.baseline), [f"$.items[{index}].displayStatus: is 'manual', expected 'fail'"])

    def test_every_status_of_a_setting_has_its_display_status(self):
        expected = {"Compliant": "pass", "DefaultCompliant": "pass", "Deviates": "fail", "NotConfigured": "fail", "Accepted": "accepted",
                    "Manual": "manual", "NotAssessable": "notAssessable", "NotApplicable": "notApplicable"}
        item = self.baseline["items"][0]
        for status, display in expected.items():
            with self.subTest(status):
                item.update(status=status, displayStatus=display)
                self.assertEqual(fs.violations(self.baseline), [])

    def test_the_baseline_security_scanner_labels_its_statuses_and_knows_no_critical_setting(self):
        del self.baseline["reportContent"]["statusLabels"]["NotConfigured"]
        self.baseline["reportContent"]["statusLabels"]["Warning"] = "Warnung"
        self.baseline["rating"]["failBySeverity"]["critical"] = 1
        self.assertEqual(fs.violations(self.baseline), [
            "$.rating.failBySeverity.critical: is 1, expected 0",
            "$.reportContent.statusLabels: lacks the required field 'NotConfigured'",
            "$.reportContent.statusLabels.Warning: is not allowed here"])

    def test_the_entries_are_of_the_kind_of_the_document(self):
        self.ad["items"][0]["kind"] = "setting"
        found = fs.violations(self.ad)
        self.assertIn("$.items[0].kind: is 'setting', expected 'check'", found)
        self.assertIn("$.items[0]: lacks the required field 'setting'", found)
        self.assertIn("$.items[0]: must not match the schema of 'not'", found)

    def test_the_core_needs_every_text_of_the_report(self):
        for name in ("noOpenItems", "unrated", "manualReviewLead", "planTitle", "statusLabels"):
            with self.subTest(name):
                document = load(BASELINE_4)
                del document["reportContent"][name]
                self.assertEqual(fs.violations(document), [f"$.reportContent: lacks the required field '{name}'"])

    def test_the_scale_has_a_label_for_every_display_status(self):
        del self.ad["reportContent"]["method"]["scale"][0]["label"]
        self.assertEqual(fs.violations(self.ad), ["$.reportContent.method.scale[0]: lacks the required field 'label'"])

    def test_another_scanner_writes_the_core_with_names_of_its_own(self):
        self.ad["metadata"]["tool"]["name"] = "Example Scanner"
        self.ad["metadata"]["profile"] = "pro"
        self.ad["reportContent"].update(profile="Pro", badge="Pro Check", filePrefix="Example-Scanner")
        self.ad["areas"][0]["id"] = "AREA-1"
        self.ad["scannerData"] = {}
        self.assertEqual(fs.violations(self.ad), [])

    def test_the_tool_is_the_tool_of_its_kind_of_document(self):
        self.ad["metadata"]["tool"]["name"] = "Baseline-Security Scanner"
        found = fs.violations(self.ad)
        self.assertIn("$.metadata.documentKind: is 'findings', expected 'baseline'", found)
        self.assertIn("$.metadata.profile: is 'advanced', expected 'baseline'", found)


class ValidatorCaseTests(unittest.TestCase):
    """The validator against the cases it shares with the C# validator of the scanner tests (tests/ADSecurityScanner.Schema.Tests of the scanner
    repository). tests/fixtures/format-4.0 is a byte-for-byte copy of docs/schema/examples of the scanner repository: copy the folder again when
    the cases change there. Each case gives whether the value is valid and the JSON paths of the violations, so the two validators cannot drift
    apart unnoticed."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = load(FORMAT_4 / "validator-cases.json")

    @staticmethod
    def paths(violations: list[str]) -> list[str]:
        return list(dict.fromkeys(v.split(": ", 1)[0] for v in violations))

    @staticmethod
    def apply(document: dict, edits: list[dict]) -> dict:
        document = copy.deepcopy(document)
        for edit in edits:
            parts = [p.replace("~1", "/").replace("~0", "~") for p in edit["pointer"].split("/")[1:]]
            node = document
            for part in parts[:-1]:
                node = node[int(part)] if isinstance(node, list) else node[part]
            last = int(parts[-1]) if isinstance(node, list) else parts[-1]
            if edit.get("remove"):
                del node[last]
            else:
                node[last] = edit["value"]
        return document

    def test_every_keyword_case_gives_the_expected_result(self) -> None:
        for case in self.cases["keywords"]:
            with self.subTest(case["name"]):
                found = fs.violations_of(case["schema"], case["data"])
                self.assertEqual(case["valid"], not found)
                self.assertEqual(case["paths"], self.paths(found))

    def test_every_refused_schema_is_refused(self) -> None:
        for case in self.cases["refused"]:
            with self.subTest(case["name"]), self.assertRaises(fs.SchemaError):
                fs.check_schema_of(case["schema"])

    def test_every_document_case_gives_the_expected_result(self) -> None:
        for case in self.cases["documents"]:
            with self.subTest(case["name"]):
                found = fs.violations(self.apply(load(FORMAT_4 / case["base"]), case["edits"]))
                self.assertEqual(case["valid"], not found)
                self.assertEqual(case["paths"], self.paths(found))

    def test_every_keyword_of_the_validator_has_a_case(self) -> None:
        used: set[str] = set()

        def collect(node: object) -> None:
            if isinstance(node, dict):
                used.update(node)
                for value in node.values():
                    collect(value)
            elif isinstance(node, list):
                for value in node:
                    collect(value)

        for case in self.cases["keywords"]:
            collect(case["schema"])
        self.assertEqual(set(), fs._KEYWORDS - used)


class ValidateCommandTests(unittest.TestCase):
    def run_validate(self, *paths: Path) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = validate.main([str(p) for p in paths])
        return code, out.getvalue()

    def test_files_of_both_schemas_are_checked_and_an_old_layout_is_skipped(self):
        code, out = self.run_validate(AD_4, BASELINE_4, LEGACY_BASIC_EN, LEGACY_BASELINE_DE, OLDER[0])
        self.assertEqual(code, 0)
        self.assertIn("layout 4.0, follows findings.schema.json", out)
        self.assertIn("layout 3.4, follows findings-legacy.schema.json", out)
        self.assertIn("layout 1.4, follows findings-legacy.schema.json", out)
        self.assertIn("[SKIP]", out)

    def test_every_departure_is_listed_and_fails(self):
        document = load(AD_4)
        document["items"][0]["displayStatus"] = "warn"
        document["rating"]["counts"]["partial"] = 0
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Test-Findings.json"
            path.write_text(json.dumps(document, default=float), encoding="utf-8")
            code, out = self.run_validate(path)
        self.assertEqual(code, 1)
        # core enum, the enum of the AD-Security Scanner and its rule for a failed check each name the display status
        self.assertIn("4 departures from findings.schema.json", out)
        self.assertIn("[FAIL]   $.rating.counts.partial: is not allowed here", out)
        self.assertIn("[FAIL]   $.items[0].displayStatus: is 'warn'", out)

    def test_without_a_file_it_shows_the_usage(self):
        self.assertEqual(self.run_validate()[0], 2)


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
        for path in CURRENT + (LEGACY_BASIC_EN, LEGACY_BASELINE_DE):
            with self.subTest(path.name):
                self.assertEqual(self.run_main(load(path)), (0, ""))

    def test_a_departure_is_listed_and_the_documents_are_written_anyway(self):
        document = load(LEGACY_BASIC_EN)
        del document["metadata"]["reportTitle"]
        document["findings"][0]["outcome"] = "Maybe"
        code, err = self.run_main(document)
        self.assertEqual(code, 0)
        self.assertIn("departs from the schema of the findings file (findings-legacy.schema.json) in 2 places", err)
        self.assertIn("[WARN]   $.metadata: lacks the required field 'reportTitle'", err)
        self.assertIn("[WARN]   $.findings[0].outcome: is 'Maybe'", err)

    def test_many_departures_are_cut_short(self):
        document = load(LEGACY_BASELINE_EN)
        for result in document["baselines"][0]["results"][:25]:
            result["severity"] = "Severe"
        code, err = self.run_main(document)
        self.assertEqual(code, 0)
        self.assertIn("in 25 places", err)
        self.assertIn("[WARN]   ... and 5 more", err)

    def test_read_document_checked_gives_the_data_and_the_departures(self):
        for path in (BASELINE_DE, LEGACY_BASELINE_DE):
            with self.subTest(path.name):
                data, violations = read_document_checked(str(path))
                self.assertTrue(data.is_baseline)
                self.assertEqual(violations, [])

    def test_a_file_of_format_4_that_departs_is_listed_against_its_own_schema(self):
        document = load(BASIC_EN)
        document["items"][0]["displayStatus"] = "warn"
        code, err = self.run_main(document)
        self.assertEqual(code, 0)
        self.assertIn("(findings.schema.json)", err)
        self.assertIn("[WARN]   $.items[0].displayStatus: is 'warn'", err)


if __name__ == "__main__":
    unittest.main()
