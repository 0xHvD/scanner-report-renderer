"""Tests of the renderer; standard library only: python -m unittest discover -s tests -t . (or pytest)."""

import contextlib
import dataclasses
import io
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsr_report.cli import main  # noqa: E402
from adsr_report.model.document import DisplayStatus, ReportOptions  # noqa: E402
from adsr_report.model.reader import InvalidDataError, read_document as read  # noqa: E402
from adsr_report.rendering import markdown_lite  # noqa: E402
from adsr_report.rendering.ad_attack_paths import ATTACK_PATH_CHECK_ID  # noqa: E402
from adsr_report.rendering.dashboard import DashboardRenderer  # noqa: E402
from adsr_report.rendering.report import ReportPart, ReportRenderer  # noqa: E402
from adsr_report.rendering.text import fmt_num, html_encode, json_default, json_relaxed  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
EXAMPLES = ROOT / "example"
LANGUAGES = ("en", "de")


def fixture(language: str) -> str:
    return str(FIXTURES / f"sample-{language}-Findings.json")


def run_main(*args: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return main(list(args))


class RendererTests(unittest.TestCase):
    def test_the_findings_file_is_read_completely(self):
        for language in LANGUAGES:
            with self.subTest(language=language):
                data = read(fixture(language))

                self.assertEqual(language, data.language)
                self.assertEqual("advanced", data.profile)
                self.assertFalse(data.is_baseline)
                self.assertTrue(data.areas)
                self.assertTrue(data.items)
                self.assertTrue(data.plan.phases)
                self.assertTrue(any(i.status == "Fail" and i.display_status == DisplayStatus.FAIL for i in data.items))
                self.assertTrue(data.item(ATTACK_PATH_CHECK_ID).data["data"]["attackPaths"])

    def test_the_examples_of_format_4_are_read_completely(self):
        for path in (EXAMPLES / "advanced-de" / "Advanced-de-Findings.json", EXAMPLES / "basic-en" / "Basic-en-Findings.json"):
            with self.subTest(path.name):
                data = read(str(path))
                self.assertEqual("4.0", data.source_layout)
                self.assertFalse(data.is_baseline)
                self.assertEqual(data.rating.counts["total"], len(data.items))
                self.assertEqual(data.rating.counts["fail"], sum(1 for i in data.items if i.is_open))
                # a warning of the AD-Security Scanner is shown as not met; there is no partial display status
                self.assertTrue(all(i.display_status == DisplayStatus.FAIL for i in data.items if i.status == "Warning"))
                self.assertTrue({i.display_status for i in data.items} <= set(DisplayStatus.SCALE))
                self.assertTrue(data.plan.phases)

    def test_report_appendix_and_dashboard_are_rendered_in_the_language_of_the_file(self):
        for language in LANGUAGES:
            with self.subTest(language=language):
                data = read(fixture(language))
                options = ReportOptions("Muster GmbH", "Tester")
                renderer = ReportRenderer()

                report = renderer.render(data, options)
                appendix = renderer.render(data, options, ReportPart.APPENDIX)
                dashboard = DashboardRenderer().render(data, options)

                for html in (report, appendix, dashboard):
                    self.assertTrue(html.startswith("<!doctype html>"))
                    self.assertIn(f'lang="{language}"', html)
                    self.assertIn("Muster GmbH", html)
                    self.assertNotIn("<script src=", html)   # self-contained: no external resource

                self.assertIn("Maßnahmenplan" if language == "de" else "Action plan", report)
                self.assertIn("Technischer<br>Anhang" if language == "de" else "Technical<br>appendix", appendix)
                self.assertIn("dashboard-data", dashboard)

    def test_without_options_the_domain_names_the_customer(self):
        data = read(fixture("en"))

        self.assertIn(data.target.domain, ReportRenderer().render(data))

    def test_findings_text_is_html_encoded(self):
        data = read(fixture("en"))
        first = next(i for i in data.items if i.status == "Fail" and i.id != ATTACK_PATH_CHECK_ID)
        hostile = dataclasses.replace(
            data, items=tuple(dataclasses.replace(i, summary="<script>alert('x')</script>") if i is first else i for i in data.items))

        report = ReportRenderer().render(hostile)
        appendix = ReportRenderer().render(hostile, None, ReportPart.APPENDIX)
        dashboard = DashboardRenderer().render(hostile)

        for html in (report, appendix, dashboard):
            self.assertNotIn("<script>alert('x')</script>", html)

    def test_no_document_names_another_tool_or_the_former_project_name(self):
        pattern = re.compile("castlepong|pingcastle|purple knight|audittap", re.IGNORECASE)
        for language in LANGUAGES:
            data = read(fixture(language))
            documents = [ReportRenderer().render(data), ReportRenderer().render(data, None, ReportPart.APPENDIX), DashboardRenderer().render(data)]
            for html in documents:
                self.assertIsNone(pattern.search(html))

    def test_a_file_of_another_layout_version_is_refused_with_a_clear_message(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "old.json"
            path.write_text('{"metadata":{"schemaVersion":"2.0"},"findings":[]}', encoding="utf-8")

            with self.assertRaises(InvalidDataError) as ex:
                read(str(path))

            self.assertIn("2.0", str(ex.exception))

    def test_a_file_that_is_no_findings_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "other.json"
            path.write_text('{"hello":1}', encoding="utf-8")

            with self.assertRaises(InvalidDataError):
                read(str(path))

    def test_a_file_that_is_no_json_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "broken.json"
            path.write_text("{ not json", encoding="utf-8")

            with self.assertRaises(InvalidDataError):
                read(str(path))


class PiecesTests(unittest.TestCase):
    """The text helpers (HTML encoding, number and date formats)."""

    def test_html_encode_matches_webutility(self):
        self.assertEqual("a&lt;b&gt;&amp;&quot;&#39;", html_encode("a<b>&\"'"))
        self.assertEqual("Gr&#246;&#223;e – „x“", html_encode("Größe – „x“"))
        self.assertEqual("&#128512;", html_encode("\U0001F600"))

    def test_markdown_is_injection_safe_and_renders_the_basics(self):
        html = markdown_lite.to_html("**bold** `<c>` [x](https://a.example/?q=1&r=2)\n\n- one\n- two\n\n```\n<raw>\n```")

        self.assertIn("<strong>bold</strong>", html)
        self.assertIn("<code>&lt;c&gt;</code>", html)
        self.assertIn('href="https://a.example/?q=1&amp;r=2"', html)
        self.assertIn("<ul>", html)
        self.assertEqual(2, html.count("<li"))
        self.assertIn('<pre class="code"><code>&lt;raw&gt;</code></pre>', html)
        self.assertNotIn("<script", markdown_lite.to_html("<script>alert(1)</script>"))

    def test_a_numbered_list_keeps_its_number(self):
        self.assertIn('<ol start="3">', markdown_lite.to_html("3. three\n4. four"))

    def test_number_formats(self):
        self.assertEqual("125.66", fmt_num(125.66370614359172, 2))
        self.assertEqual("160", fmt_num(160.0, 0))
        self.assertEqual("97.5", fmt_num(97.5, 1))
        self.assertEqual("0.13", fmt_num(0.125, 2))   # halves are rounded away from zero

    def test_json_encoders_match_system_text_json(self):
        self.assertEqual('{"a":"M\\u00FCller \\u0026 \\u003CCo\\u003E \\u0027x\\u0027"}', json_default({"a": "Müller & <Co> 'x'"}))
        self.assertEqual('{"a":"Müller & <Co> \\"x\\"\\n"}', json_relaxed({"a": 'Müller & <Co> "x"\n'}))


class CommandLineTests(unittest.TestCase):
    def test_the_command_line_writes_the_documents(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "out"

            self.assertEqual(0, run_main(fixture("de"), "--output-dir", str(out), "--customer", "Muster GmbH"))

            names = sorted(p.name for p in out.iterdir())
            self.assertEqual(["sample-de-Anhang.html", "sample-de-Dashboard.html", "sample-de-Report.html"], names)
            if os.name == "posix":
                for name in names:
                    self.assertEqual(0o600, (out / name).stat().st_mode & 0o777)

    def test_only_option_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(0, run_main(fixture("en"), "--output-dir", folder, "--only", "report"))
            self.assertEqual(["sample-en-Report.html"], [p.name for p in Path(folder).iterdir()])

            self.assertEqual(2, run_main())
            self.assertEqual(2, run_main(fixture("en"), "--only", "pdf"))
            self.assertEqual(2, run_main(fixture("en"), "--bogus"))
            self.assertEqual(2, run_main("--output-dir", folder))
            self.assertEqual(1, run_main(str(Path(folder) / "missing.json")))
            self.assertEqual(0, run_main("--help"))


@unittest.skipUnless(hasattr(time, "tzset"), "needs time.tzset")
class GoldenFileTests(unittest.TestCase):
    """The documents in example/ are the reference: the Python documents have to be identical byte for byte."""

    def setUp(self):
        # the example documents were written in Central European time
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
            ("basic-en", "Basic-en", "Example Ltd", ["Report", "Appendix", "Dashboard"]),
            ("advanced-de", "Advanced-de", "Beispiel GmbH", ["Report", "Anhang", "Dashboard"]),
        ]
        for folder, stem, customer, documents in cases:
            with self.subTest(example=folder), tempfile.TemporaryDirectory() as out:
                self.assertEqual(0, run_main(str(EXAMPLES / folder / f"{stem}-Findings.json"), "--output-dir", out,
                                             "--customer", customer, "--author", "H. van Dorsten"))
                for document in documents:
                    name = f"{stem}-{document}.html"
                    self.assertEqual((EXAMPLES / folder / name).read_bytes(), (Path(out) / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
