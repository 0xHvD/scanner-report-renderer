"""Tests of the rating of the manual review points by the auditor in the dashboard (F8).

The rule "met or not met only" (W2) holds for the automated checks: items[].displayStatus and every counter of the scanner. The rating of the
auditor keeps its values, "partly met" included (stored as "warn"), with labels and colours of its own (classes rv-*). Points rated not met or
partly met appear under all findings and in the action plan. Stored and imported ratings are never converted. This holds for every scanner that
writes manual review points (W6). Standard library only: python -m unittest discover -s tests -t ."""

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

from adsr_report.model.document import DisplayStatus  # noqa: E402
from adsr_report.model.reader import parse_document, read_document  # noqa: E402
from adsr_report.rendering.dashboard import DashboardRenderer  # noqa: E402

RESOURCES = ROOT / "adsr_report" / "resources"
AD_4 = ROOT / "example" / "advanced-de" / "Advanced-de-Findings.json"
BASELINE_4 = ROOT / "example" / "baseline-member-de" / "Baseline-de-Findings.json"


def embedded_model(html: str) -> dict:
    match = re.search(r'<script type="application/json" id="dashboard-data">(.*?)</script>', html, re.S)
    return json.loads(match.group(1).replace("<\\/", "</").replace("<\\!--", "<!--"))


def baseline_with_review_point() -> dict:
    """The baseline example with one manual review point in its first area: the core of format 4.0 allows it for every scanner (W6)."""
    root = json.loads(BASELINE_4.read_text(encoding="utf-8"), parse_float=Decimal)
    root["areas"][0]["manualReview"] = [{"id": "BL-MR-01", "title": "Konzept zur Härtung mit dem Betrieb abstimmen.", "text": ""}]
    root["rating"]["counts"]["manualReview"] = 1
    return root


class ModelTests(unittest.TestCase):
    def test_the_rating_has_labels_of_its_own_with_partly_met(self):
        for path, partly in ((AD_4, "Teilweise erfüllt"), (ROOT / "example" / "basic-en" / "Basic-en-Findings.json", "Partly met")):
            labels = embedded_model(DashboardRenderer().render(read_document(str(path))))["labels"]
            self.assertEqual(partly, labels["rvPartial"])
            for key in ("rvOpen", "rvPass", "rvFail", "rvNa", "manualLead", "manualHowTo"):
                self.assertTrue(labels[key], key)

    def test_partly_met_is_no_display_status(self):
        model = embedded_model(DashboardRenderer().render(read_document(str(AD_4))))
        self.assertNotIn("partial", DisplayStatus.SCALE)
        self.assertNotIn("warn", DisplayStatus.SCALE)
        self.assertEqual(set(DisplayStatus.SCALE), set(model["statusLabels"]))
        self.assertTrue({s for s, _, _ in model["scale"]} <= set(DisplayStatus.SCALE))
        self.assertTrue({f["status"] for f in model["items"]} <= set(DisplayStatus.SCALE))
        self.assertFalse({"partial", "warn"} & set(model["posture"]))

    def test_every_scanner_with_review_points_gets_the_rating(self):
        ad = embedded_model(DashboardRenderer().render(read_document(str(AD_4))))
        self.assertEqual(19, len(ad["manualReview"]))
        self.assertEqual({"id", "area", "index", "title", "text"}, set(ad["manualReview"][0]))
        baseline = embedded_model(DashboardRenderer().render(parse_document(baseline_with_review_point())))
        self.assertEqual(["BL-MR-01"], [m["id"] for m in baseline["manualReview"]])
        self.assertEqual("Teilweise erfüllt", baseline["labels"]["rvPartial"])

    def test_the_colours_of_the_rating_are_separate_from_the_display_status(self):
        css = (RESOURCES / "dashboard.css").read_text(encoding="utf-8")
        for cls in ("rv-open", "rv-pass", "rv-partial", "rv-fail", "rv-na"):
            self.assertIn(".sq." + cls, css)
        self.assertIn("--rv-partial:", css)
        script = (RESOURCES / "dashboard.js").read_text(encoding="utf-8")
        self.assertIn("var REVIEW = ['open', 'pass', 'warn', 'fail', 'na'];", script)
        self.assertIn("warn: 'rv-partial'", script)
        # the export files keep the stored value of the rating
        self.assertIn("var EXPORT_REVIEW = { pass: 'pass', warn: 'warn', fail: 'fail', na: 'na' };", script)


#: Runs the rating code of dashboard.js (from the stored values to the entries under all findings) with a stub of the browser storage.
HARNESS = r"""
const fs = require('fs');
const source = fs.readFileSync(process.argv[1], 'utf8');
const start = source.indexOf("  var REVIEW = ");
const end = source.indexOf("  function ratedCount()");
if (start < 0 || end < start) { throw new Error('rating code not found'); }
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const stored = new Map(Object.entries(input.stored));
const body = source.slice(start, end) + `
  return { reviews: reviews, manualFindings: manualFindings,
           clean: input.clean.map(function (r) { return cleanReview(r).status; }) };`;
const run = new Function('D', 'L', 'M', 'SEVRANK', 'storeKey', 'store', 'window', 'sq', 'updateBadges', 'input', body);
const store = { get: function (k) { return stored.has(k) ? stored.get(k) : null; }, set: function (k, v) { if (v == null) { stored.delete(k); } else { stored.set(k, v); } } };
const window = { localStorage: { setItem: function () {}, removeItem: function () {} } };
const out = run(input.D, input.D.labels, input.D.meta, { critical: 4, high: 3, medium: 2, low: 1, info: 0 }, 'k:', store, window,
                function () { return ''; }, function () {}, input);
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "needs Node.js to run the dashboard script")
class RatingScriptTests(unittest.TestCase):
    def run_rating(self, model: dict, stored: dict, clean: list) -> dict:
        data = {"manualReview": model["manualReview"], "items": model["items"], "labels": model["labels"], "meta": model["meta"]}
        result = subprocess.run(["node", "-e", HARNESS, str(RESOURCES / "dashboard.js")], capture_output=True, text=True, check=True,
                                input=json.dumps({"D": data, "stored": stored, "clean": clean}))
        return json.loads(result.stdout)

    def test_stored_ratings_are_read_as_they_are_and_partly_met_is_open(self):
        model = embedded_model(DashboardRenderer().render(read_document(str(AD_4))))
        first, second, third, fourth = model["manualReview"][:4]
        stored = {
            "k:review:" + first["id"]: json.dumps({"status": "warn", "severity": "high", "comment": "Nur teilweise dokumentiert."}),
            # a rating of an older dashboard, stored under the id before format 4.0 (area-M1)
            "k:review:" + f"{second['area']}-M{second['index'] + 1}": json.dumps({"status": "fail", "severity": "critical"}),
            "k:review:" + third["id"]: json.dumps({"status": "na"}),
            "k:review:" + fourth["id"]: json.dumps({"status": "pass"}),
        }
        out = self.run_rating(model, stored, [{"status": "warn"}, {"status": "partial"}, {"status": "fail"}])
        labels = model["labels"]
        # no conversion: the stored value stays "warn"
        self.assertEqual("warn", out["reviews"][first["id"]]["status"])
        self.assertEqual(["warn", "open", "fail"], out["clean"])
        found = out["manualFindings"]
        # not met and partly met are open entries (status fail: under all findings and in the action plan), with the label of the rating
        self.assertEqual(("fail", "warn", labels["rvPartial"], "high"),
                         (found[first["id"]]["status"], found[first["id"]]["review"], found[first["id"]]["label"], found[first["id"]]["severity"]))
        self.assertEqual(("fail", labels["rvFail"], "critical"),
                         (found[second["id"]]["status"], found[second["id"]]["label"], found[second["id"]]["severity"]))
        self.assertEqual(("notApplicable", labels["rvNa"]), (found[third["id"]]["status"], found[third["id"]]["label"]))
        self.assertEqual(("pass", labels["rvPass"]), (found[fourth["id"]]["status"], found[fourth["id"]]["label"]))
        self.assertTrue(all(f["manual"] for f in found.values()))
        self.assertEqual(4, len(found))   # the points without a rating are not entries

    def test_the_rating_works_for_a_baseline_with_review_points(self):
        model = embedded_model(DashboardRenderer().render(parse_document(baseline_with_review_point())))
        out = self.run_rating(model, {"k:review:BL-MR-01": json.dumps({"status": "warn", "severity": "medium"})}, [])
        entry = out["manualFindings"]["BL-MR-01"]
        self.assertEqual(("fail", "warn", "Teilweise erfüllt"), (entry["status"], entry["review"], entry["label"]))


@unittest.skipUnless(shutil.which("node"), "needs Node.js to check the dashboard scripts")
class ScriptSyntaxTests(unittest.TestCase):
    def test_the_inlined_script_of_the_dashboard_of_both_scanners_is_valid(self):
        import tempfile
        for path in (AD_4, BASELINE_4):
            html = DashboardRenderer().render(read_document(str(path)))
            scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
            self.assertEqual(1, len(scripts), path.name)
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "dashboard.js"
                target.write_text(scripts[0], encoding="utf-8")
                result = subprocess.run(["node", "--check", str(target)], capture_output=True, text=True)
                self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
