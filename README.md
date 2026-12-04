# r-tec Security Scanner Report Renderer

Makes the documents of an assessment from the findings file (JSON) of the AD-Security Scanner, Basic or Advanced, **or of the local Baseline-Security Scanner**
(`Baseline-Security-Scanner`, one computer and one baseline); the kind of file is recognised from its content:

| Document | File | Content |
| --- | --- | --- |
| Document | File | Content |
| --- | --- | --- |
| Report | `<name>-Report.html` | A4 landscape pages in the r-tec look: cover, management summary, audit areas, action plan, method. Print it to PDF from a browser ("Print / PDF", background graphics on). |
| Technical appendix | `<name>-Appendix.html` / `-Anhang.html` | Affected objects, risk, remediation and references of every open finding. Print it to PDF as well. |
| Dashboard | `<name>-Dashboard.html` | Interactive, self-contained, works offline: overview, audit areas, all findings with filters, attack paths, action plan, manual review, exports. |

For a **baseline file** the same three documents are made with their own content: management summary with the conformity and how the settings are implemented,
areas at a glance, a chapter on the implementation (Group Policy, local policy, MDM, local setting, Windows default; the applied Group Policy objects), the open settings
**grouped by Group Policy object** as work packages, one chapter per area with expected value, actual value and recommendation, method; the appendix lists the
source of each value, its implementation and the explanation; the dashboard has the views overview, areas, all settings (filters by status, severity, area,
implementation and Group Policy object, export), implementation, work packages and method. See [`docs/baseline-findings-contract.md`](docs/baseline-findings-contract.md).

The title of the documents (`metadata.reportTitle`) and the text of the management summary (`managementSummary`, graded by the rating) are written by the scanner into the
file; the renderer builds neither. The renderer knows nothing but the findings file (how an Active Directory file has to look: [`Schema.md`](Schema.md); short summary:
[`docs/findings-contract.md`](docs/findings-contract.md); the baseline file: [`docs/baseline-findings-contract.md`](docs/baseline-findings-contract.md)); the scanners live in their own
repositories. The documents have the language of the file (`metadata.language`).

The files of the layouts read today are described by **one JSON schema**, [`adsr_report/resources/findings-legacy.schema.json`](adsr_report/resources/findings-legacy.schema.json)
(a copy of `docs/schema/findings-legacy.schema.json` of the scanner repository). It holds both kinds of file, the findings document of the AD-Security Scanner (layout 3.x)
and the baseline document of the Baseline-Security Scanner (layout 1.x), the parts they share, and the rules of each scanner (selected by `metadata.tool.name`). The
renderer takes the kind of file from the test of the schema (`isBaselineDocument`) and checks every file of layout 3.4 or 1.4 and later against the schema before it
writes the documents. [`adsr_report/resources/findings.schema.json`](adsr_report/resources/findings.schema.json) describes format 4.0, the one layout that every scanner
will write (core, kind of document in `metadata.documentKind`, rules of each scanner); the renderer checks files of format 4.0 against it but does not read them yet.

## Usage

Python 3.10 or newer, standard library only (no dependencies):

```bash
python -m adsr_report reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --customer "Contoso GmbH" --author "Max Muster" --output-dir out/
```

Or install it (`pip install .`) and run `r-tec-Security-Scanner-Report`.

| Option | Meaning |
| --- | --- |
| `<findings.json> [...]` | One or more findings files; each gets its own documents. |
| `--output-dir <folder>` | Folder of the documents (default: the folder of the findings file). |
| `--customer <name>` | Customer on the cover (default: the domain; for a baseline file the computer name). |
| `--author <name>` | Author on the cover. |
| `--only report,appendix,dashboard` | Write only some documents. |

Exit codes: 0 done, 1 error (for example an unreadable file or an unsupported layout version), 2 invalid command line.

A file of layout 3.4 / 1.4 or later that departs from the schema gets a warning on stderr, `[WARN] '<file>' departs from the schema of the findings file
(findings-legacy.schema.json) in <n> place(s)`, followed by one line per place (`$.findings[2].severity: is 'Severe', expected one of ...`, at most 20). The documents are
written anyway, with the defaults of the reader for what is missing, and the exit code stays 0. A file of an older layout is not checked: the schema does not describe it.

## Development

```bash
python -m unittest discover -s tests -t .
```

The tests include a comparison with the documents in `example/`: the documents the renderer writes have to be identical byte for byte.
After an intended change of the documents, write the examples again (central European time, as the test does) and review the diff:

```bash
TZ=Europe/Berlin python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir example/basic-en \
    --customer "Example Ltd" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir example/advanced-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
```

The baseline documents are made from `example/baseline-member-de/` (German, member server) and `example/baseline-win11-en/` (English, Windows 11 with MDM), files
that the baseline scanner wrote in its simulation; they are the fixtures of `tests/test_baseline.py`. Write their documents again with:

```bash
TZ=Europe/Berlin python -m adsr_report example/baseline-member-de/Baseline-de-Findings.json --output-dir example/baseline-member-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/baseline-win11-en/Baseline-en-Findings.json --output-dir example/baseline-win11-en \
    --customer "Example Ltd" --author "H. van Dorsten"
```

The schemas `adsr_report/resources/findings.schema.json` (format 4.0) and `findings-legacy.schema.json` (layouts 3.x and 1.x) are the same files as in `docs/schema/`
of the scanner repository; change them there and copy them. The validator (`adsr_report/model/findings_schema.py`) knows only the keywords the schemas use and refuses
any other (`tests/test_schema.py` checks this): extend it before a schema uses a new keyword. The examples of layout 3.4 and 1.4 have to follow the legacy schema; the
documents of format 4.0 in `tests/fixtures/format-4.0/` (made by hand from the examples, shortened) have to follow the schema of format 4.0.

Check findings files against the schema of their layout without writing documents (exit code 1 when a file departs from it):

```bash
python -m adsr_report.validate <file>-Findings.json [...]
```

`tests/fixtures/TESTDATA-layout31-de-Findings.json` is a small synthetic file of layout 3.1 (domain `testdaten.invalid`, simulation) with
the new fields `assessment`, `collectionNote` and `table`. Some tests run the export library of the dashboard in Node.js; they are skipped
when `node` is not installed.

```text
adsr_report/
  model/        the models of the findings files (Active Directory scanner, baseline scanner), their readers and the validator of the schema (findings_schema.py)
  rendering/    report, appendix and dashboard of both kinds of file (layout.py: the pages they share; baseline_*: the baseline documents)
  resources/    CSS, scripts, fonts, logo, branding.json (company data of the cover and the closing page) and the schemas of the findings file (findings.schema.json for format 4.0, findings-legacy.schema.json for 3.x and 1.x)
  cli.py        command line
tests/          unittest tests with small findings files in fixtures/ (synthetic test data)
example/        example documents built from simulated scanner data
docs/           contract, structure of the report, report and dashboard
```

Documents contain confidential information about the directory: they are written readable for the current user only; store them encrypted.
