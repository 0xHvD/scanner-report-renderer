# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

The r-tec Security Scanner report renderer (`adsr_report`). It reads one findings JSON file and writes three self-contained HTML documents: report (A4 landscape, printed to PDF from a browser), technical appendix (`-Appendix.html`, or `-Anhang.html` for a German file) and interactive dashboard. It reads two kinds of file:

- AD-Security Scanner, Basic or Advanced: layout 3.x, `ScanData`.
- Baseline-Security Scanner (one computer, one baseline): layout 1.x, `BaselineData`.

The scanners live in other repositories. The renderer knows only the findings file. Python 3.10+, standard library only: add no dependencies.

## Commands

```bash
python -m unittest discover -s tests -t .                                   # all tests
python -m unittest tests.test_renderer.GoldenFileTests                      # one class
python -m unittest tests.test_schema.SchemaFileTests.test_an_unknown_keyword_is_refused   # one test
python -m adsr_report <file>-Findings.json --output-dir out/ [--customer X] [--author Y] [--only report,appendix,dashboard]
```

On this machine only `python3` is on PATH: replace `python` with `python3` (also in the README commands). Exit codes: 0 done, 1 error, 2 invalid command line. Tests that run the dashboard scripts in Node.js are skipped when `node` is missing. There is no linter config.

## Golden files: the main constraint

`GoldenFileTests` renders every folder in `example/` and compares the output with the HTML there, **byte for byte**, in `TZ=Europe/Berlin`. Any change that touches the output fails this test until the examples are written again. After an intended change, regenerate the four example folders with the exact commands in `README.md` (section Development) and review the diff of the HTML.

This is why `rendering/text.py` reproduces .NET behaviour exactly (`WebUtility.HtmlEncode`, `System.Text.Json` escaping, `0.##` number format with halves away from zero): the renderer is a port and the reference output came from the .NET version. The reader loads JSON with `parse_float=Decimal` to keep the scale of numbers. Do not swap these helpers for the standard `html`/`json` functions.

## Architecture

Pipeline: `cli.py` → `model.read_document_checked()` → kind of file decides the renderer pair → `write_to_file()` → `output_protection.restrict()`.

- **Dispatch by content.** `findings_reader.parse_document()` uses `is_baseline_document()` (`baselines` key, from the schema test) to choose `baseline_reader.parse_baseline()` or `parse()`. Each reader refuses another major version (`SUPPORTED_MAJOR_VERSION = 3`, `SUPPORTED_BASELINE_MAJOR_VERSION = 1`). `cli.py` then picks `ReportRenderer`/`DashboardRenderer` or `BaselineReportRenderer`/`BaselineDashboardRenderer`.
- **Layout versions gate behaviour.** Use `layout_at_least(schema_version, major, minor)` for features of a minor layout. From 3.4 / 1.4 on, all scanner-specific texts (cover subject and claim, method chapter, rating scale, names of profile and tool, chapter leads, meaning of values) come from the `reportContent` block of the file (`model/report_content.py`). Older files get the texts the renderer always showed: `legacy_report_content()` in `rendering/content.py` and `rendering/baseline_content.py`. A 3.4+/1.4+ file without the block gets none of these texts. The report title (`metadata.reportTitle`) and the management summary text also come from the file. The renderer does not write such texts itself.
- **Schema check.** Two schemas, both copies of the files of the same name in `docs/schema/` of the scanner repository (change them there, then copy them here): `resources/findings.schema.json` describes format 4.0 (one core for every scanner, `metadata.documentKind`, rules per scanner via `metadata.tool.name`); `resources/findings-legacy.schema.json` describes layouts 3.x and 1.x. `schema_file_for(version)` picks the schema by the major layout. `model/findings_schema.py` is an own minimal validator. It supports only the keywords the schemas use and refuses all others (`tests/test_schema.py`). Extend the validator before a schema uses a new keyword. Only files of layout 3.4 / 1.4 and later are checked. `python3 -m adsr_report.validate <file>...` checks files without rendering. Readers still refuse major 4 until Phase 3 of the 4.0 work (plan: `../schema-4.0-reference/PLAN.md`, decisions: `PLAN-Antwort.md`). A departure prints `[WARN]` lines on stderr, the documents are written anyway and the exit code stays 0.
- **Report pages.** `rendering/layout.py` `PageBuilder` is the base of both report builders (`report_renderer._Builder`, `baseline_report_renderer._Builder`). It holds the chapter and page markup that `resources/report.js` reads to split chapters into A4 pages in the browser. Change that markup only in `layout.py`, together with `report.js`.
- **Dashboards.** The Python side builds a model dict (`_ModelBuilder`). It is embedded as JSON in `<script type="application/json" id="dashboard-data">`. `resources/dashboard.js` or `baseline-dashboard.js` draws the views. `dashboard-export.js` (export library) is put before them. All texts in the model are already translated.
- **Assets.** `rendering/assets.py` inlines CSS, JS, the logo (base64) and the DM Mono fonts (`{{FONT400}}`/`{{FONT500}}` placeholders in the CSS). The documents need no network. `resources/branding.json` holds the company data of the cover and the closing page.
- **Language.** Documents take `metadata.language` (`de` or `en`). Builders use `self._l(de, en)` and `self._p(n, ...)` for plurals; models use `Loc.use(language)`. Use `text.plural()` and never bracket plurals such as "Pfad(e)" or "path(s)".
- **Markdown.** Findings text goes through `rendering/markdown_lite.py`, a small injection-safe subset. Escape all other file text with `text.esc()`.

## Rules from the tests and docs

- No document may contain the names of other tools or a former project name (`test_no_document_names_another_tool_or_the_former_project_name`).
- Generated documents hold confidential directory data. The renderer sets them to mode 600 (icacls on Windows). `.gitignore` excludes `*-Report.html`, `*-Dashboard.html`, `*-Appendix.html` and `*-Anhang.html`, except in `example/`. Never commit real findings files or real documents: the `AD-Security-Scanner-*-Findings.json` files in the repository root and `reports/` are not for commits. Fixtures and examples use simulated data only (for example the domain `testdaten.invalid`).
- A change to the file format needs the docs changed too: `Schema.md` (full AD format), `docs/findings-contract.md`, `docs/baseline-findings-contract.md`, `docs/scanner-json-format.md` (German, for authors of other scanners). `docs/REPORT-STRUCTURE.md` and `docs/REPORT-AND-DASHBOARD.md` (German) describe the documents.
- Commit messages in this repository are one plain English sentence in the imperative, without a type prefix (for example "Show status and severity as two separate values").
