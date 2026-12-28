# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Part of the r-tec Security Scanner product; the umbrella guide is [`../CLAUDE.md`](../CLAUDE.md), the scanners that write the findings files
are in the repository next to this one at [`../security-scanner/`](../security-scanner/CLAUDE.md).

## What this is

The r-tec Security Scanner report renderer (`adsr_report`). It reads one findings JSON file and writes three self-contained HTML documents: report (A4 landscape, printed to PDF from a browser), technical appendix (`-Appendix.html`, or `-Anhang.html` for a German file) and interactive dashboard. It reads:

- Findings format **4.0**, the only format the scanners write: AD-Security Scanner (Basic, Advanced; `metadata.documentKind` `findings`) and Baseline-Security Scanner (one computer, one baseline; `documentKind` `baseline`).
- The old layouts AD 3.x and baseline 1.x, which the legacy adapter turns into a 4.0 document first.

The scanners live in another repository. The renderer knows only the findings file. Python 3.10+, standard library only: add no dependencies. The renderer used to be a C# project; it is a port, which is why some helpers copy .NET behaviour (see below).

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

- **One model, one render path.** `model/reader.py` reads the file (`SUPPORTED_MAJOR_VERSION = 4`) into the internal model of format 4.0 (`model/document.py`: `Document`, `Item`, `Area`, `ActionPlan`, `DisplayStatus`, ...). A file of layout 3.x or 1.x is first turned into a 4.0 dict by `model/legacy_adapter.to_format_4()`; only the adapter may still hold the texts the renderer used to write for old files. `cli.py` always uses `rendering/report.py` (`ReportRenderer`) and `rendering/dashboard.py` (`DashboardRenderer`).
- **Scanner modules.** What only one scanner has is drawn by its module: `rendering/ad_attack_paths.py` (attack paths, affected objects, CVSS, appendix entries; reads `items[].check` and `scannerData`) and `rendering/baseline_implementation.py` (implementation of the settings, work packages by Group Policy object; reads `items[].setting` and `scannerData`). In the dashboard the subclasses `_AdBuilder` / `_BaselineBuilder` and the scripts `dashboard-ad.js` / `dashboard-baseline.js` do the same. A new scanner adds one such module, not a second render path.
- **Display status.** Colours, filters, counters and charts go only by `displayStatus` (`pass`, `fail`, `accepted`, `partial`, `manual`, `notAssessable`, `notApplicable`); there is no `warn`. The scanner's own status (`status`) is only shown as text.
- **Texts come from the file.** The scanner writes every text that describes the scan (`reportContent`, `managementSummary`, `metadata.reportTitle`, area and item texts) in `metadata.language`. The renderer writes only the labels of its own layout. Do not add scanner texts here: add a field in the scanner's schema instead.
- **Schema check.** Two schemas, both copies of the files of the same name in `docs/schema/` of the scanner repository (change them there, then copy them here): `resources/findings.schema.json` (format 4.0) and `resources/findings-legacy.schema.json` (layouts 3.x and 1.x). `schema_file_for(version)` picks the schema by the major layout. `model/findings_schema.py` is an own minimal validator. It supports only the keywords the schemas use and refuses all others (`tests/test_schema.py`). Extend the validator before a schema uses a new keyword. `python3 -m adsr_report.validate <file>...` checks files without rendering. A departure prints `[WARN]` lines on stderr, the documents are written anyway and the exit code stays 0.
- **Reference comparison.** `tools/compare_reports.py` compares the documents of the legacy fixtures with the references of Phase 0 by text and status; `tests/test_compare_reports.py` runs it. The simulated 4.0 files in `../security-scanner/docs/schema/reference-runs/` are the end-to-end check against the current scanner.
- **Report pages.** `rendering/layout.py` `PageBuilder` is the base of the report builder (`report.Builder`). It holds the chapter and page markup that `resources/report.js` reads to split chapters into A4 pages in the browser. Change that markup only in `layout.py`, together with `report.js`.
- **Dashboards.** The Python side builds a model dict (`dashboard._Builder` and its scanner subclasses). It is embedded as JSON in `<script type="application/json" id="dashboard-data">`. `resources/dashboard.js` draws the common views, `dashboard-ad.js` or `dashboard-baseline.js` the views of the scanner. `dashboard-export.js` (export library) is put before them. All texts in the model are already translated.
- **Assets.** `rendering/assets.py` inlines CSS, JS, the logo (base64) and the DM Mono fonts (`{{FONT400}}`/`{{FONT500}}` placeholders in the CSS). The documents need no network. `resources/branding.json` holds the company data of the cover and the closing page.
- **Language.** Documents take `metadata.language` (`de` or `en`). Builders use `self._l(de, en)` and `self._p(n, ...)` for plurals; models use `Loc.use(language)`. Use `text.plural()` and never bracket plurals such as "Pfad(e)" or "path(s)".
- **Markdown.** Findings text goes through `rendering/markdown_lite.py`, a small injection-safe subset. Escape all other file text with `text.esc()`.

## Rules from the tests and docs

- No document may contain the names of other tools or a former project name (`test_no_document_names_another_tool_or_the_former_project_name`).
- Generated documents hold confidential directory data. The renderer sets them to mode 600 (icacls on Windows). `.gitignore` excludes `*-Report.html`, `*-Dashboard.html`, `*-Appendix.html` and `*-Anhang.html`, except in `example/`. Never commit real findings files or real documents: the `AD-Security-Scanner-*-Findings.json` files in the repository root and `reports/` are not for commits. Fixtures and examples use simulated data only (for example the domain `testdaten.invalid`).
- A change to the file format needs the docs changed too: `Schema.md` (full AD format), `docs/findings-contract.md`, `docs/baseline-findings-contract.md`, `docs/scanner-json-format.md` (German, for authors of other scanners). `docs/REPORT-STRUCTURE.md` and `docs/REPORT-AND-DASHBOARD.md` (German) describe the documents.
- Commit messages in this repository are one plain English sentence in the imperative, without a type prefix (for example "Show status and severity as two separate values").
