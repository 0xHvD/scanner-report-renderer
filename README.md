# r-tec Security Scanner Report Renderer

**Turns a findings file into a report, a technical appendix and an interactive dashboard. One file in, three self-contained HTML documents out.**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-2ea44f)
![Findings format 4.0](https://img.shields.io/badge/findings%20format-4.0-blue)
![Works offline](https://img.shields.io/badge/output-offline%20HTML-lightgrey)

The renderer reads the findings file (`*-Findings.json`) of the [r-tec Security Scanner](https://github.com/0xHvD/security-scanner) and writes the documents of
the assessment. It knows nothing but the file: the scanners live in their own repository, and the JSON is the only interface between the two tools.

```text
AD-Security Scanner (Basic / Advanced) ─┐
                                        ├─►  *-Findings.json  ─►  adsr_report  ─►  Report · Appendix · Dashboard (HTML)
Baseline-Security Scanner ──────────────┘
```

## What you get

| Document | File | Content |
| --- | --- | --- |
| **Report** | `<name>-Report.html` | A4 landscape pages in the r-tec look: cover, management summary, audit areas, action plan, method. Print it to PDF from a browser ("Print / PDF", background graphics on). |
| **Technical appendix** | `<name>-Appendix.html` (`-Anhang.html` for a German file) | Affected objects, risk, remediation and references of every open finding. Print it to PDF as well. |
| **Dashboard** | `<name>-Dashboard.html` | Interactive and self-contained, works offline: overview, audit areas, all findings with filters, attack paths, action plan, manual review and exports. |

Each scanner gets its own content. For a **baseline file** (one computer against one baseline) the documents show the conformity, how the settings are
implemented (Group Policy, local policy, MDM, local setting, Windows default), the open settings grouped by Group Policy object as work packages and, per area, the
expected value, the actual value and the recommendation.

## Quick start

You need Python 3.10 or newer. There is nothing to install.

```bash
python3 -m adsr_report reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --customer "Contoso GmbH" --author "Max Muster" --output-dir out/
```

Or install it (`pip install .`) and call `r-tec-Security-Scanner-Report`. Try it with the examples in [`example/`](example/README.md) (simulated data only):

```bash
python3 -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir out/
```

Open the `*-Dashboard.html` in a browser. To make a PDF, open the report, choose *Print* and turn on *Background graphics*.

All options, the validator and many more examples are in the **[HOW-TO](HOW-TO.md)**.

## Design

- **One render path.** Format 4.0 is read directly. Older layouts (AD 3.x, baseline 1.x) go through a legacy adapter into the same internal model.
- **Schema checked.** Every file is checked against the JSON schema of its layout. A departure prints a `[WARN]` on stderr, the documents are still written and the exit code stays 0.
- **The scanner writes the words.** Every statement about the scan comes from the file. The renderer adds only labels, confidentiality notes and the appendix notes.
- **Deterministic.** The same file gives byte-identical documents. The golden-file tests rely on this.
- **No dependencies.** Python standard library only. Fonts, logo, CSS and scripts are inlined, so the documents need no network.
- **German and English.** The documents take the language of the file (`metadata.language`).
- **Confidential by default.** Documents are written readable for the current user only (mode 600, `icacls` on Windows). Store them encrypted.

## Documentation

| Topic | Page |
| --- | --- |
| **All commands and flags with examples** | [`HOW-TO.md`](HOW-TO.md) |
| Full format of the Active Directory file | [`Schema.md`](Schema.md) |
| Short summary of the contract | [`docs/findings-contract.md`](docs/findings-contract.md) |
| Baseline file | [`docs/baseline-findings-contract.md`](docs/baseline-findings-contract.md) |
| For authors of other scanners (German) | [`docs/scanner-json-format.md`](docs/scanner-json-format.md) |
| Structure of the report (German) | [`docs/REPORT-STRUCTURE.md`](docs/REPORT-STRUCTURE.md) |
| Report and dashboard (German) | [`docs/REPORT-AND-DASHBOARD.md`](docs/REPORT-AND-DASHBOARD.md) |

## Repository layout

```text
adsr_report/
  cli.py         command line
  validate.py    schema check without rendering
  model/         reader, legacy adapter, internal document model, schema validator
  rendering/     report, appendix and dashboard; modules for AD attack paths and baseline implementation
  resources/     CSS, scripts, fonts, logo, branding.json and the JSON schemas
tests/           unittest tests with small synthetic findings files in fixtures/
example/         example findings files and the documents made from them (golden files)
tools/           helper scripts
docs/            contract and report documentation
```

## Development

```bash
python3 -m unittest discover -s tests -t .
```

The tests compare the documents in `example/` byte for byte, in the time zone `Europe/Berlin`. After an intended change, write the examples again and review the
diff of the HTML (commands in the [HOW-TO](HOW-TO.md#8-regenerate-the-examples)).

The JSON schemas are copies of the files in `docs/schema/` of the scanner repository. Change them there, then copy them here. The built-in validator knows only
the keywords the schemas use and rejects all others. Extend it before a schema uses a new keyword.

Findings files and generated documents hold confidential directory data. Never commit real ones. Fixtures and examples use simulated data only.

## License

See [`NOTICE.md`](NOTICE.md).
