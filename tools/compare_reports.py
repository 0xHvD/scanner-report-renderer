"""Compares documents of the renderer with reference documents: the visible text and the status of every entry, not the bytes.

    python3 tools/compare_reports.py <reference.html> <new.html> [--show] [--all]
    python3 tools/compare_reports.py --dirs <reference folder> <new folder> [--show]
    python3 tools/compare_reports.py --reduce <reference.html> <reference.html.gz>

--reduce keeps of a reference only what the comparison reads (styles, scripts and embedded images are dropped) and compresses it; a reference may
be given as .html or .html.gz. The tests compare the legacy fixtures in tests/fixtures/legacy with such references.

A report is read as chapters (data-title). In a chapter every entry (a row with an id: a check, a setting, an entry of the appendix) is compared by
its id: status, label, severity and text; the rest of the chapter is compared line by line. The status squares become [status] tokens and the old
CSS classes are mapped to the display status of format 4.0, so that a renamed class is no difference (8). Reports and technical appendices are
compared; the dashboard draws its page in the browser from the data it embeds and is checked by the tests.

Every difference is checked against the list of expected differences of format 4.0 (W12). What no rule explains is listed as unexplained, and the
exit code is 1 when there is one. --show lists the explained differences too.

Expected differences:
  1  an AD warning is shown as not met (fail); the counters failed + warnings become fail
  2  baseline NotConfigured is shown as fail and counts by severity
  3  no display status partial any more
  4  the area status warning becomes fail; the management summary counts accordingly
  5  the baseline action plan has phase heads and a course of the score (W4)
  6  the common chapter manual review (W6)
  7  the AD audit areas are in one language
  8  renamed CSS classes and status classes
  9  a partly assessed fail counts by severity (PC-INF-004)
 10  the note on unrated checks changes and a note on the cap is added
Further differences of the common render path, each a rule of its own below:
  W3 the text of an unrated entry is the text of its status in the scale of the scanner (reportContent)
  W4 (4.0 files only) the course of the score of the baseline plan comes from the scanner; read by the rule of 5
  E1 the severity of a not assessable or not applicable baseline setting is not rated, as for an AD check
  S  (new scanner runs only) dates relative to the time of the run

The rules on the management summary are narrow: a key figure (findings, critical findings) may only grow, and a change of the top findings may
hold only ranks, [fail], severities, status labels and areas or titles, no sentence. tests/test_compare_reports.py also checks the key figures
of the AD references against the numbers counted in their findings files.
"""

from __future__ import annotations

import glob
import gzip
import os
import re
import sys
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from html.parser import HTMLParser
from typing import Callable, Optional

#: The old status classes and the display status they are shown as now (8). warn and partial were statuses of their own (1, 2, 3).
OLD_CLASSES = {"acc": "accepted", "na": "notAssessable", "nr": "notApplicable", "open": "manual", "warn": "fail", "partial": "fail"}
STATUSES = {"pass", "fail", "accepted", "manual", "notAssessable", "notApplicable"}
BLOCK = {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "caption", "section", "br", "table", "ul", "thead", "tbody", "td", "th", "span"}


@dataclass
class Row:
    id: str
    lines: list[str] = field(default_factory=list)


@dataclass
class Chapter:
    title: str
    lines: list[str] = field(default_factory=list)
    rows: dict[str, Row] = field(default_factory=dict)
    order: list[str] = field(default_factory=list)


class _Reader(HTMLParser):
    """Splits a document into chapters, the rows of a chapter and the other lines."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chapters: list[Chapter] = [Chapter("(start)")]
        self.cur: list[str] = []
        self.skip = 0
        self.stack: list[tuple[str, bool]] = []  # (tag, opens a row)
        self.row: Optional[Row] = None
        self.row_depth = 0
        self.want_id = False

    @property
    def chapter(self) -> Chapter:
        return self.chapters[-1]

    def _flush(self) -> None:
        text = re.sub(r"\s+", " ", "".join(self.cur)).strip()
        self.cur = []
        if not text:
            return
        if self.row is not None:
            if self.want_id and not self.row.id:
                self.row.id = text.split(" ")[0]
                self.want_id = False
            self.row.lines.append(text)
        else:
            self.chapter.lines.append(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self.skip += 1
            return
        if tag in BLOCK:
            self._flush()
        cls = (a.get("class") or "").split()
        if tag == "section":
            title = a.get("data-title") or ("cover" if "cover" in cls else "closing" if "closing" in cls else "(page)")
            self.chapters.append(Chapter(title))
        opens = tag == "div" and "row" in cls and "head" not in cls and self.row is None
        if opens:
            self.row = Row("")
            self.want_id = True
        if tag not in ("br", "img", "meta", "input", "i"):
            self.stack.append((tag, opens))
        if "sq" in cls:
            status = next((OLD_CLASSES.get(p, p) for p in cls if p in STATUSES or p in OLD_CLASSES), "?")
            self.cur.append(f"[{status}] ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip -= 1
            return
        if tag in BLOCK:
            self._flush()
        if tag in ("br", "img", "meta", "input", "i"):
            return
        while self.stack:
            t, opens = self.stack.pop()
            if opens:
                row = self.row
                self.row = None
                if row is not None:
                    key = row.id
                    n = 2
                    while key in self.chapter.rows:
                        key = f"{row.id}#{n}"
                        n += 1
                    self.chapter.rows[key] = row
                    self.chapter.order.append(key)
            if t == tag:
                break

    def handle_data(self, data):
        if not self.skip:
            self.cur.append(data)


def _text_of(path: str) -> str:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as stream:
        return stream.read()


def read(path: str) -> list[Chapter]:
    reader = _Reader()
    reader.feed(_text_of(path))
    reader._flush()
    return [c for c in reader.chapters if c.lines or c.rows]


def reduce(source: str, target: str) -> None:
    """Writes the reference without styles, scripts and embedded images, compressed: what the comparison reads stays."""
    text = _text_of(source)
    text = re.sub(r"<style>.*?</style>", "<style></style>", text, flags=re.S)
    text = re.sub(r"<script\b[^>]*>.*?</script>", "", text, flags=re.S)
    text = re.sub(r'src="data:[^"]*"', 'src=""', text)
    with gzip.GzipFile(target, "wb", mtime=0) as stream:
        stream.write(text.encode("utf-8"))


# ------------------------------------------------------------------ rules

@dataclass
class Change:
    where: str
    old: list[str]
    new: list[str]
    rule: str = ""
    #: the line before the change in the reference (the label of a key figure, for example)
    context: str = ""


def _strip_status(line: str) -> str:
    return re.sub(r"\[\w+\] ", "", line)


#: Status labels that the rules map: the old label of a warning, of a partly assessed check, of NotConfigured.
WARN_LABELS = ("Teilweise erfüllt", "Partly met")
PARTIAL_LABELS = ("Teilweise bewertet", "Partly assessed")
FAIL_LABELS = ("Nicht erfüllt", "Not met")


def _normalize_row_line(line: str) -> str:
    """A line of a row as it would read without the expected differences 1, 3 and 9."""
    if line in WARN_LABELS[:1] + PARTIAL_LABELS[:1]:
        return FAIL_LABELS[0]
    if line in WARN_LABELS[1:] + PARTIAL_LABELS[1:]:
        return FAIL_LABELS[1]
    # a partly assessed check had no rated severity (9)
    line = re.sub(r"^(Kritisch|Hoch|Mittel|Niedrig|Info|Critical|High|Medium|Low)( · CVSS [\d.,]+)? · (nicht gewertet|not rated)$", r"\1\2", line)
    return line


def classify(c: Change) -> str:
    """The number of the expected difference that explains a change, or "" when none does."""
    old, new = c.old, c.new
    text_old, text_new = " ".join(old), " ".join(new)
    for test, rule in RULES:
        try:
            if test(c, text_old, text_new):
                return rule
        except (ValueError, IndexError):
            continue
    return ""


def _counters(text: str) -> Optional[list[int]]:
    m = re.fullmatch(r"\d+( / \d+){2,4}", text.strip())
    return [int(x) for x in text.split(" / ")] if m else None


def _same_totals(old: list[int], new: list[int]) -> bool:
    return sum(old) == sum(new) and old[0] == new[0] and len(new) == 3


def _rule_counters(c: Change, a: str, b: str) -> bool:
    if len(c.old) != len(c.new):
        return False
    for x, y in zip(c.old, c.new):
        o, n = _counters(x), _counters(y)
        if o is None:
            o = [int(v) for v in re.findall(r"[✓~✗◐○—] ?(\d+)", x)] or None
            n = [int(v) for v in re.findall(r"[✓~✗◐○—] ?(\d+)", y)] or None
        if o is None or n is None or not _same_totals(o, n):
            return False
    return True


def _rule_legend(c: Change, a: str, b: str) -> bool:
    return all(("✓" in x or "~" in x) for x in c.old + c.new) and ("~" in a or "◐" in a or "○" in a)


def _rule_row_status(c: Change, a: str, b: str) -> bool:
    return len(c.old) == len(c.new) and all(_normalize_row_line(x) == _normalize_row_line(y) for x, y in zip(c.old, c.new)) and a != b


RULES: list[tuple[Callable[[Change, str, str], bool], str]] = []


def rule(number: str):
    def wrap(f):
        RULES.append((f, number))
        return f
    return wrap


rule("1/2/3 counters")(_rule_counters)
rule("1/2/3 counter legend")(_rule_legend)
rule("1/3/9 status of an entry")(_rule_row_status)


@rule("1/2/3 counter head")
def _counter_head(c, a, b):
    return bool(re.fullmatch(r"[✓~✗◐○—/ ]+", a)) and b.strip() == "✓ / ✗ / —"


@rule("1/2/3 counters of an area")
def _spaced(c, a, b):
    pat = re.compile(r"^[✓~✗◐○—] \d+$")
    if not all(pat.match(x) for x in c.old + c.new):
        return False
    total = lambda lines, syms: sum(int(x.split()[1]) for x in lines if x[0] in syms)
    return total(c.old, "~✗◐○") == total(c.new, "✗") and total(c.old, "✓—") == total(c.new, "✓—")


@rule("1 the findings of a work package: failed + warnings")
def _plan_counts(c, a, b):
    if len(c.old) != len(c.new):
        return False
    for x, y in zip(c.old, c.new):
        m, n = re.fullmatch(r"✗ (\d+) · ~ (\d+)", x), re.fullmatch(r"✗ (\d+)", y)
        if not m or not n or int(m[1]) + int(m[2]) != int(n[1]):
            return False
    return True


@rule("1/9 the severity of a partly assessed check is rated")
def _rated(c, a, b):
    return c.old in (["nicht gewertet"], ["not rated"]) and len(c.new) == 1 and c.new[0] in (
        "Kritisch", "Hoch", "Mittel", "Niedrig", "Critical", "High", "Medium", "Low")


#: The key figures of the management summary that the expected differences change: the findings (1, 9: warnings and partly assessed failures
#: count) and the critical findings (1, 9). They can only grow.
KEY_FIGURES = ("Findings", "Befunde", "Kritische Findings", "Kritische Befunde", "Critical findings")
SEVERITY_WORDS = ("Kritisch", "Hoch", "Mittel", "Niedrig", "Info", "Critical", "High", "Medium", "Low")
#: The labels an entry of the top findings can carry: not met, and the old labels of a warning or a partly assessed check (1, 3), the baseline
#: labels of a deviation and of a setting not configured (2).
TOP_LABELS = FAIL_LABELS + WARN_LABELS + PARTIAL_LABELS + ("Abweichung", "Deviation", "Nicht konfiguriert", "Not configured")


@rule("1/9 a key figure of the management summary")
def _key_figure(c, a, b):
    return (c.where == "Management Summary" and c.context in KEY_FIGURES and len(c.old) == len(c.new) == 1
            and c.old[0].isdigit() and c.new[0].isdigit() and int(c.new[0]) >= int(c.old[0]))


@rule("1/2/4/9 the top findings of the management summary: open entries move in, the ranks shift")
def _top_findings(c, a, b):
    def shape(line: str) -> bool:
        if line.startswith("["):
            return line == "[fail]"   # the top findings are open entries only
        if line.isdigit():
            return 1 <= int(line) <= 10   # a rank
        return line in SEVERITY_WORDS or line in TOP_LABELS or (len(line) < 120 and not line.endswith(".") and ". " not in line)   # an area or a title, never a sentence
    return (c.where == "Management Summary" and c.context not in KEY_FIGURES and bool(c.old + c.new)
            and all(shape(x) for x in c.old + c.new))


@rule("W3 the text of an unrated entry is the text of its status in the scale of the scanner")
def _unrated_row(c, a, b):
    scale = ("Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.", "Data not readable or not collected in this run.",
             "Die geprüfte Komponente ist in der Umgebung nicht vorhanden.", "The checked component is not present in the environment.")
    return len(c.old) == len(c.new) == 1 and c.new[0] in scale


@rule("6 the number of a chapter after the new chapter manual review")
def _chapter_number(c, a, b):
    # the method chapter is the only chapter after the manual review
    return c.where in ("Methodik", "Method") and len(c.old) == len(c.new) and all(re.fullmatch(r"\d\d", x) and re.fullmatch(r"\d\d", y) and int(y) - int(x) == 1
                                            for x, y in zip(c.old, c.new)) and len(c.old) > 0


@rule("5 phase heads and the course of the score in the baseline action plan")
def _phases(c, a, b):
    pat = re.compile(r"^(Phase \d+ · .+|(Konformität danach|Conformity after) \d+ %|\d+ → \d+ %)$")
    return c.where in ("Maßnahmenplan", "Action plan") and not c.old and all(pat.match(x) for x in c.new)


@rule("2 the scale: deviation and not configured are both not met")
def _baseline_scale(c, a, b):
    return c.where in ("Methodik", "Method") and ("Nicht konfiguriert —" in a or "Not configured —" in a) and ("Abweichung —" in a or "Deviation —" in a)


@rule("E1 the severity of a not assessable or not applicable setting is not rated, as for a check")
def _baseline_unrated(c, a, b):
    return c.old and len(c.old) == len(c.new) == 1 and c.new[0] in ("nicht gewertet", "not rated") and c.old[0] in (
        "Kritisch", "Hoch", "Mittel", "Niedrig", "Critical", "High", "Medium", "Low")


_DATE = re.compile(r"\d{4}-\d\d-\d\d([ T]\d\d:\d\d:\d\dZ?)?|\d{1,2}\.\d{1,2}\.\d{4}|\d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept|Oct|Nov|Dec) \d{4}")


@rule("S the dates of a simulation (relative to the time of the run)")
def _dates(c, a, b):
    return len(c.old) == len(c.new) and _DATE.search(a) is not None and _DATE.sub("<date>", a) == _DATE.sub("<date>", b)


@rule("4 the text of the management summary counts the areas with the new status")
def _summary_text(c, a, b):
    return c.where == "Management Summary" and len(c.old) == len(c.new) == 1 and a.split(". ")[0] == b.split(". ")[0]


@rule("6 manual review moved to its own chapter")
def _manual(c, a, b):
    return (not c.new and ("Manuelle Prüfpunkte" in a or "Manual review" in a)) or c.where.startswith(("Manuelle Prüfpunkte", "Manual review"))


@rule("10 notes on unrated checks and the cap")
def _unrated_note(c, a, b):
    return c.where in ("Methodik", "Method") and any(k in a + b for k in ("teilweise bewerteten", "partly assessed", "Deckelung", "cap ",
                                                                         "nicht bewertbaren und nicht zutreffenden", "not assessable and not applicable"))


@rule("3 scale without partly met / partly assessed")
def _scale(c, a, b):
    return c.where in ("Methodik", "Method") and any(k in a for k in WARN_LABELS + PARTIAL_LABELS)


@rule("3 a partly assessable check says so in its collection note")
def _partial_note(c, a, b):
    return not c.old and c.new[:1] in (["Hinweis zur Erhebung"], ["Collection note"]) and any(
        k in b for k in ("nur teilweise bewertbar", "only partly assessable", "partly assessable", "partially assessable"))


@rule("3/9 the appendix lists the partly assessed check among the open findings")
def _appendix_lead(c, a, b):
    return len(c.old) == len(c.new) == 1 and ("teilweise bewerteten Check" in a or "partly assessed check" in a) and (
        "Anhang zum Bericht" in a or "Appendix to the report" in a)


# ------------------------------------------------------------------ comparison

def compare(reference: str, new: str) -> list[Change]:
    old_chapters, new_chapters = read(reference), read(new)
    changes: list[Change] = []
    titles_old = [c.title for c in old_chapters]
    titles_new = [c.title for c in new_chapters]
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, titles_old, titles_new, autojunk=False).get_opcodes():
        if tag == "equal":
            for o, n in zip(old_chapters[i1:i2], new_chapters[j1:j2]):
                changes.extend(_compare_chapter(o, n))
            continue
        for o in old_chapters[i1:i2]:
            changes.append(Change(o.title, ["(chapter) " + o.title] + o.lines, []))
        for n in new_chapters[j1:j2]:
            changes.append(Change(n.title, [], ["(chapter) " + n.title] + n.lines + [l for r in n.rows.values() for l in r.lines]))
    for c in changes:
        c.rule = c.rule or classify(c)
    return changes


def _compare_chapter(o: Chapter, n: Chapter) -> list[Change]:
    out = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, o.lines, n.lines, autojunk=False).get_opcodes():
        if tag != "equal":
            out.append(Change(o.title, o.lines[i1:i2], n.lines[j1:j2], context=o.lines[i1 - 1] if i1 else ""))
    for key in o.order:
        if key not in n.rows:
            out.append(Change(f"{o.title} · {key}", o.rows[key].lines, []))
            continue
        a, b = o.rows[key].lines, n.rows[key].lines
        for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if tag != "equal":
                out.append(Change(f"{o.title} · {key}", a[i1:i2], b[j1:j2]))
    for key in n.order:
        if key not in o.rows:
            out.append(Change(f"{o.title} · {key}", [], n.rows[key].lines))
    common_old = [k for k in o.order if k in n.rows]
    common_new = [k for k in n.order if k in o.rows]
    if common_old != common_new:
        out.append(Change(f"{o.title} · order", [" ".join(common_old)], [" ".join(common_new)], rule="1/2 order: a warning or a setting not configured sorts with the failures"))
    return out


def report(reference: str, new: str, show: bool) -> int:
    changes = compare(reference, new)
    unexplained = [c for c in changes if not c.rule]
    print(f"{os.path.basename(new)}: {len(changes)} differences, {len(unexplained)} unexplained")
    for c in changes:
        if c.rule and not show:
            continue
        print(f"  [{c.rule or 'UNEXPLAINED'}] {c.where}")
        for line in c.old[:12]:
            print(f"      - {line[:200]}")
        for line in c.new[:12]:
            print(f"      + {line[:200]}")
    return 1 if unexplained else 0


def main(argv: list[str]) -> int:
    show = "--show" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if "--reduce" in argv and len(paths) == 2:
        reduce(paths[0], paths[1])
        return 0
    if "--dirs" in argv and len(paths) == 2:
        status = 0
        for ref in sorted(glob.glob(os.path.join(paths[0], "*-Report.html*")) + glob.glob(os.path.join(paths[0], "*-Anhang.html*")) +
                          glob.glob(os.path.join(paths[0], "*-Appendix.html*"))):
            kind = ref.rsplit("-", 1)[1].replace(".gz", "")
            match = glob.glob(os.path.join(paths[1], "*-" + kind))
            if match:
                status |= report(ref, match[0], show)
        return status
    if len(paths) != 2:
        print(__doc__)
        return 2
    return report(paths[0], paths[1], show)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
