"""The comparison with the references of Phase 0 (W12): every legacy fixture in tests/fixtures/legacy is rendered and compared with its reduced
report and appendix by tools/compare_reports.py. No difference may be left that the list of expected differences does not explain. The key
figures of the management summary are checked against the numbers counted in the findings files, so that a wrong number cannot hide behind the
rule that lets them change. Standard library only: python -m unittest discover -s tests -t ."""

import glob
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import compare_reports  # noqa: E402
from adsr_report.model.document import ReportOptions  # noqa: E402
from adsr_report.model.reader import read_document  # noqa: E402
from adsr_report.rendering.report import ReportPart, ReportRenderer, appendix_path  # noqa: E402

LEGACY = ROOT / "tests" / "fixtures" / "legacy"
FOLDERS = sorted(p.name for p in LEGACY.iterdir() if p.is_dir())
OPTIONS = ReportOptions(customer="Beispiel GmbH", author="H. van Dorsten")


def counted(findings_file: Path) -> dict[str, tuple[int, int]]:
    """The key figures of an AD findings file as (reference, format 4.0), counted from the findings: the reference counted failures and warnings
    without the partly assessed ones, format 4.0 counts every warning and failure that could be assessed (1, 9); critical findings alike."""
    findings = json.loads(findings_file.read_text(encoding="utf-8-sig"))["findings"]
    open_old = [f for f in findings if f["outcome"] in ("Fail", "Warning") and f.get("assessment") != "partial"]
    open_new = [f for f in findings if f["outcome"] in ("Fail", "Warning") and f.get("assessment") not in ("notReadable", "notPresent")]
    critical = lambda entries: sum(1 for f in entries if f["severity"] == "Critical")   # noqa: E731
    critical_old = sum(1 for f in findings if f["outcome"] == "Fail" and f["severity"] == "Critical" and f.get("assessment") != "partial")
    return {"findings": (len(open_old), len(open_new)), "critical": (critical_old, critical(open_new))}


@unittest.skipUnless(hasattr(time, "tzset"), "needs time.tzset")
class LegacyReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tz = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Berlin"
        time.tzset()
        cls._tmp = tempfile.TemporaryDirectory()
        cls.pairs: dict[str, list[tuple[str, str]]] = {}
        for folder in FOLDERS:
            source = next((LEGACY / folder).glob("*-Findings.json"))
            document = read_document(str(source))
            report = os.path.join(cls._tmp.name, folder, source.name.replace("-Findings.json", "-Report.html"))
            ReportRenderer().write_to_file(document, report, OPTIONS, ReportPart.MAIN)
            ReportRenderer().write_to_file(document, appendix_path(report, document.language), OPTIONS, ReportPart.APPENDIX)
            pairs = []
            for reference in sorted(glob.glob(str(LEGACY / folder / "*.html.gz"))):
                kind = reference.rsplit("-", 1)[1].replace(".gz", "")
                pairs.append((reference, next(iter(glob.glob(os.path.join(cls._tmp.name, folder, "*-" + kind))))))
            cls.pairs[folder] = pairs

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()
        if cls._tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = cls._tz
        time.tzset()

    def test_every_fixture_has_a_report_and_an_appendix_reference(self):
        self.assertEqual(9, len(FOLDERS))
        for folder in FOLDERS:
            self.assertEqual(2, len(self.pairs[folder]), folder)

    def test_every_difference_is_an_expected_one(self):
        for folder in FOLDERS:
            for reference, new in self.pairs[folder]:
                with self.subTest(document=os.path.basename(new), folder=folder):
                    unexplained = [f"{c.where}: -{c.old[:3]} +{c.new[:3]}" for c in compare_reports.compare(reference, new) if not c.rule]
                    self.assertEqual([], unexplained)

    def test_the_key_figures_of_the_ad_summaries_are_the_counted_ones(self):
        labels = {"findings": ("Findings", "Befunde"), "critical": ("Kritische Findings", "Kritische Befunde", "Critical findings")}
        for folder in (f for f in FOLDERS if f.startswith("ad-")):
            with self.subTest(folder=folder):
                expected = counted(next((LEGACY / folder).glob("*-Findings.json")))
                reference, new = next(p for p in self.pairs[folder] if p[0].endswith("-Report.html.gz"))
                changes = [c for c in compare_reports.compare(reference, new) if c.where == "Management Summary" and c.context in compare_reports.KEY_FIGURES]
                shown = {key: (int(c.old[0]), int(c.new[0])) for c in changes for key, names in labels.items() if c.context in names}
                # a figure that does not change is no difference; it must then be the same in both counts
                for key, (old, new_value) in expected.items():
                    self.assertEqual((old, new_value), shown.get(key, (old, old)), key)

    def test_the_key_figures_match_the_numbers_of_phase_2(self):
        # PHASE2-Bericht: critical findings Basic 15 -> 20, Advanced 31 -> 39
        self.assertEqual((15, 20), counted(LEGACY / "ad-basic-de" / "AD-Basic-de-Findings.json")["critical"])
        self.assertEqual((31, 39), counted(LEGACY / "ad-advanced-de" / "AD-Advanced-de-Findings.json")["critical"])


class RuleTests(unittest.TestCase):
    """The rules on the management summary are narrow."""

    @staticmethod
    def rule(old, new, context=""):
        return compare_reports.classify(compare_reports.Change("Management Summary", old, new, context=context))

    def test_a_key_figure_may_only_grow_and_needs_its_label(self):
        self.assertTrue(self.rule(["31"], ["39"], "Kritische Findings"))
        self.assertEqual("", self.rule(["39"], ["31"], "Kritische Findings"))
        self.assertEqual("", self.rule(["13"], ["14"], "Prüfgebiete"))
        self.assertEqual("", self.rule(["5"], ["3"], "Critical findings"))

    def test_the_top_findings_hold_no_sentence_and_only_open_entries(self):
        self.assertTrue(self.rule([], ["Shadow Credentials (msDS-KeyCredentialLink)", "[fail]", "Nicht erfüllt", "Kritisch", "4"]))
        self.assertEqual("", self.rule([], ["Titel", "[pass]", "Erfüllt", "Kritisch"]))
        self.assertEqual("", self.rule(["Die Domäne ist gut abgesichert."], ["Die Domäne ist unzureichend abgesichert."]))


if __name__ == "__main__":
    unittest.main()
