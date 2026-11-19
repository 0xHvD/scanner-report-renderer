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

```bash
dotnet run --project src/ADSecurityScanner.Report -- reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --customer "Contoso GmbH" --author "Max Muster" --output-dir out/
```

| Option | Meaning |
| --- | --- |
| `<findings.json> [...]` | One or more findings files; each gets its own documents. |
| `--output-dir <folder>` | Folder of the documents (default: the folder of the findings file). |
| `--customer <name>` | Customer on the cover (default: the domain). |
| `--author <name>` | Author on the cover. |
| `--only report,appendix,dashboard` | Write only some documents. |

Exit codes: 0 done, 1 error (for example an unreadable file or an unsupported layout version), 2 invalid command line.

The renderer also exists as a Python port in [`python/`](python/) (same options, same documents, no dependencies; Python 3.10 or newer):

```bash
cd python
python -m adsr_report ../reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --customer "Contoso GmbH" --author "Max Muster" --output-dir out/
```

Publish as a single executable: `dotnet publish src/ADSecurityScanner.Report -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish`.

## Development

```bash
dotnet build ADSecurityScannerReport.slnx
dotnet test
```

Python port (standard library only):

```bash
cd python
python -m unittest discover -s tests -t .
```

The tests include a comparison with the documents in `example/`, which the C# renderer wrote: the Python documents have to be identical byte for byte.

```text
python/
  adsr_report/  the Python port: model/, rendering/, resources/ (copy of the C# resources), cli.py
  tests/        unittest tests; the findings files come from tests/ADSecurityScanner.Report.Tests/Fixtures and example/
src/ADSecurityScanner.Report/
  Model/        the model of the findings file and its reader
  Rendering/    report, appendix and dashboard
  Resources/    CSS, scripts, fonts, logo and branding.json (company data of the cover and the closing page)
tests/          renderer tests with small findings files in Fixtures/
docs/           contract, structure of the report, report and dashboard
```

Documents contain confidential information about the directory: they are written readable for the current user only; store them encrypted.
