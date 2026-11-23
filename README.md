# AD-Security-Scanner Report Renderer

Makes the documents of an assessment from the findings file (JSON) of the AD-Security-Scanner Basic or Advanced:

| Document | File | Content |
| --- | --- | --- |
| Report | `<name>-Report.html` | A4 landscape pages in the r-tec look: cover, management summary, audit areas, action plan, method. Print it to PDF from a browser ("Print / PDF", background graphics on). |
| Technical appendix | `<name>-Appendix.html` / `-Anhang.html` | Affected objects, risk, remediation and references of every open finding. Print it to PDF as well. |
| Dashboard | `<name>-Dashboard.html` | Interactive, self-contained, works offline: overview, audit areas, all findings with filters, attack paths, action plan, manual review, exports. |

The renderer knows nothing but the findings file (how it has to look: [`Schema.md`](Schema.md); short summary: [`docs/findings-contract.md`](docs/findings-contract.md)); the scanner lives in its own
repository. The documents have the language of the file (`metadata.language`).

## Usage

Python 3.10 or newer, standard library only (no dependencies):

```bash
python -m adsr_report reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --customer "Contoso GmbH" --author "Max Muster" --output-dir out/
```

Or install it (`pip install .`) and run `AD-Security-Scanner-Report`.

| Option | Meaning |
| --- | --- |
| `<findings.json> [...]` | One or more findings files; each gets its own documents. |
| `--output-dir <folder>` | Folder of the documents (default: the folder of the findings file). |
| `--customer <name>` | Customer on the cover (default: the domain). |
| `--author <name>` | Author on the cover. |
| `--only report,appendix,dashboard` | Write only some documents. |

Exit codes: 0 done, 1 error (for example an unreadable file or an unsupported layout version), 2 invalid command line.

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

`tests/fixtures/TESTDATA-layout31-de-Findings.json` is a small synthetic file of layout 3.1 (domain `testdaten.invalid`, simulation) with
the new fields `assessment`, `collectionNote` and `table`. Some tests run the export library of the dashboard in Node.js; they are skipped
when `node` is not installed.

```text
adsr_report/
  model/        the model of the findings file and its reader
  rendering/    report, appendix and dashboard
  resources/    CSS, scripts, fonts, logo and branding.json (company data of the cover and the closing page)
  cli.py        command line
tests/          unittest tests with small findings files in fixtures/ (synthetic test data)
example/        example documents built from simulated scanner data
docs/           contract, structure of the report, report and dashboard
```

Documents contain confidential information about the directory: they are written readable for the current user only; store them encrypted.
