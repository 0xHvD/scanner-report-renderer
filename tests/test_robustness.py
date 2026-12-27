"""Files that depart from the format, and texts with special characters, must not break a document or lose an entry."""

from __future__ import annotations

import copy
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from adsr_report import cli, output_protection, validate
from adsr_report.model import findings_schema, reader
from adsr_report.rendering import markdown_lite, text
from adsr_report.rendering.dashboard import DashboardRenderer
from adsr_report.rendering.report import ReportPart, ReportRenderer

ROOT = Path(__file__).resolve().parent.parent
AD = ROOT / "example" / "advanced-de" / "Advanced-de-Findings.json"
BASELINE = ROOT / "example" / "baseline-member-de" / "Baseline-de-Findings.json"


def report(root: dict, part: ReportPart = ReportPart.MAIN) -> str:
    return ReportRenderer().render(reader.parse_document(root), None, part)


def dashboard_data(root: dict) -> dict:
    html = DashboardRenderer().render(reader.parse_document(root))
    return json.loads(re.search(r'id="dashboard-data">(.*?)</script>', html, re.S).group(1))


class RobustnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._ad = reader.load(str(AD))
        cls._baseline = reader.load(str(BASELINE))

    def setUp(self) -> None:
        self.ad = copy.deepcopy(self._ad)
        self.baseline = copy.deepcopy(self._baseline)

    def test_the_dashboard_data_stay_valid_json_with_an_html_comment_in_a_text(self) -> None:
        self.ad["items"][0]["summary"] = "a <!-- b </script>"
        self.assertIn("a <!-- b </script>", [i["summary"] for i in dashboard_data(self.ad)["items"]])

    def test_an_unknown_display_status_is_not_assessable_and_never_reaches_the_markup(self) -> None:
        self.ad["items"][0]["displayStatus"] = '"><script>alert(1)</script>'
        self.assertEqual("notAssessable", reader.parse_document(self.ad).items[0].display_status)
        self.assertNotIn("<script>alert(1)", report(self.ad))

    def test_two_notes_with_the_same_key_keep_all_their_entries_in_the_report(self) -> None:
        ids = next(a["itemIds"] for a in self.ad["areas"] if len(a["itemIds"]) >= 4)[:4]
        for i in self.ad["items"]:
            if i["id"] in ids:
                i["displayStatus"] = "notAssessable"
        self.ad["notes"] = [{"key": "collective", "ids": ids[:2], "text": "Erste"}, {"key": "collective", "ids": ids[2:], "text": "Zweite"}]
        html = report(self.ad)
        for i in ids:
            self.assertIn(f'<div class="id">{i}</div>', html)
        self.assertIn('<div class="group-note">Zweite</div>', html)

    def test_null_lists_are_read_as_empty(self) -> None:
        for i in self.baseline["items"]:
            if isinstance(i["setting"].get("implementation"), dict):
                i["setting"]["implementation"]["overridden"] = None
        dashboard_data(self.baseline)
        report(self.baseline, ReportPart.APPENDIX)
        next(i for i in self.ad["items"] if i["id"] == "PC-PATH-001")["check"]["data"]["attackPaths"][0]["steps"] = None
        report(self.ad)

    def test_an_id_with_a_superscript_digit_can_be_sorted(self) -> None:
        self.ad["items"][0]["id"] = "²"
        dashboard_data(self.ad)

    def test_no_critical_finding_is_not_shown_as_critical(self) -> None:
        self.ad["rating"]["failBySeverity"]["critical"] = 0
        self.assertNotIn('class="v crit">0<', report(self.ad))

    def test_policy_sources_without_a_statement_are_complete(self) -> None:
        policy = self.baseline["scannerData"]["policy"]
        policy.pop("complete", None)
        policy.pop("readable", None)
        self.baseline["collection"]["limitations"] = []
        self.assertNotIn('<div class="warn-box">', report(self.baseline))

    def test_a_date_with_any_number_of_fraction_digits_is_read(self) -> None:
        for fraction, expected in ((".1", 100000), (".12345", 123450), (".1234567", 123456), ("", 0)):
            self.assertEqual(expected, reader._date(f"2026-01-02T03:04:05{fraction}+01:00", "x").microsecond)

    def test_markdown_links(self) -> None:
        self.assertIn("<code>foo</code></a>", markdown_lite.to_html("[`foo`](https://x.y)"))
        self.assertNotIn("\u0001", markdown_lite.to_html("https://x.y/`foo` [`a` b](https://x.y)"))
        self.assertIn('href="https://l.m/hh(v=ws.11)"', markdown_lite.to_html("[a](https://l.m/hh(v=ws.11)) b"))
        self.assertEqual("a (https://l.m/hh(v=ws.11)) b", markdown_lite.to_plain("[a](https://l.m/hh(v=ws.11)) b"))

    def test_a_version_without_a_minor_number_belongs_to_format_4(self) -> None:
        self.assertEqual(findings_schema.SCHEMA_FILE, findings_schema.schema_file_for("4"))
        self.assertEqual(4, findings_schema.major_of({"metadata": {"schemaVersion": "4"}}))

    def test_nan_is_not_valid_json_and_an_empty_file_is_no_findings_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.json")
            Path(path).write_text('{"metadata": {"schemaVersion": "3.4"}, "findings": [], "posture": {"index": NaN}}', encoding="utf-8")
            with self.assertRaises(reader.InvalidDataError):
                reader.read_document(path)
            Path(path).write_text("{}", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(1, validate.main([path]))

    def test_half_a_surrogate_pair_does_not_keep_the_documents_from_being_written(self) -> None:
        self.ad["items"][0]["title"] = "a \ud800 b \U0001f512"
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            path = os.path.join(folder, "x-Findings.json")
            Path(path).write_text(json.dumps(self.ad, default=float), encoding="utf-8")
            self.assertEqual("a \ufffd b \U0001f512", reader.read_document(path).items[0].title)
            self.assertEqual(0, cli.main([path, "--output-dir", folder]))

    def test_an_option_is_not_taken_as_the_value_of_the_option_before(self) -> None:
        with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
            self.assertEqual(2, cli.main([str(AD), "--customer", "--only", "report"]))
        self.assertIn("--customer", err.getvalue())

    def test_a_broken_file_does_not_keep_the_others_from_being_written(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
            bad = os.path.join(folder, "bad.json")
            Path(bad).write_text("broken", encoding="utf-8")
            self.assertEqual(1, cli.main([bad, str(AD), "--output-dir", folder, "--only", "dashboard"]))
            self.assertEqual(1, len([n for n in os.listdir(folder) if n.endswith("-Dashboard.html")]))
        self.assertIn("bad.json", err.getvalue())

    def test_two_files_of_the_same_name_do_not_overwrite_each_other(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
            copy = os.path.join(folder, AD.name)
            Path(copy).write_bytes(AD.read_bytes())
            self.assertEqual(1, cli.main([str(AD), copy, "--output-dir", folder, "--only", "dashboard"]))
        self.assertIn("would overwrite", err.getvalue())

    def test_the_first_day_of_the_calendar_has_a_text_in_every_time_zone(self) -> None:
        west = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=14)))   # before the year 1 in UTC
        self.assertEqual("1 Jan 1", text.date_short(west, german=False))

    @unittest.skipIf(sys.platform == "win32", "file modes of POSIX systems")
    def test_a_document_never_exists_with_wider_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.html")
            with mock.patch.object(output_protection, "restrict"):
                output_protection.write_restricted(path, "x")
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))

    def test_the_windows_user_without_a_domain_has_no_backslash(self) -> None:
        done = mock.Mock(returncode=0)
        with mock.patch.dict(os.environ, {"USERNAME": "anna"}, clear=True), mock.patch.object(output_protection.subprocess, "run", return_value=done) as run:
            output_protection._restrict_windows("x.html")
        self.assertIn("anna:(F)", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
