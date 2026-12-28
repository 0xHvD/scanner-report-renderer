# HOW-TO: commands and options of the report renderer

This page lists every command and option of the renderer with examples. For an overview see the [README](README.md).

- [1. Install and run](#1-install-and-run)
- [2. Make the documents](#2-make-the-documents)
- [3. Options](#3-options)
- [4. Examples](#4-examples)
- [5. Check a file without rendering](#5-check-a-file-without-rendering)
- [6. Exit codes and messages](#6-exit-codes-and-messages)
- [7. Run the tests](#7-run-the-tests)
- [8. Regenerate the examples](#8-regenerate-the-examples)
- [9. Troubleshooting](#9-troubleshooting)

## 1. Install and run

Python 3.10 or newer, standard library only. Nothing to install: run it from the repository folder.

```bash
python3 -m adsr_report <findings.json> [...] [options]
```

Optional: install it and use the command `r-tec-Security-Scanner-Report`.

```bash
pip install .
r-tec-Security-Scanner-Report <findings.json> [options]
```

On Linux and macOS use `python3`. On Windows use `python` or `py -3`.

## 2. Make the documents

The input is the `*-Findings.json` of the [r-tec Security Scanner](https://github.com/0xHvD/security-scanner): format 4.0, or an older layout (AD 3.x,
baseline 1.x). The renderer detects the kind of file from its content. For each file it writes up to three documents next to it, or into `--output-dir`:

| Document | File name | Without `--only` |
| --- | --- | --- |
| Report | `<name>-Report.html` | written |
| Technical appendix | `<name>-Appendix.html`, or `<name>-Anhang.html` for a German file | written |
| Dashboard | `<name>-Dashboard.html` | written |

`<name>` is the file name without `-Findings.json`. The language of the documents is `metadata.language` of the file.

## 3. Options

| Option | Meaning | Default |
| --- | --- | --- |
| `<findings.json> [...]` | One or more findings files. Each gets its own documents. A file that cannot be read does not stop the others. | required |
| `--output-dir <folder>` | Folder for the documents. It is created when missing. | Folder of the findings file |
| `--customer <name>` | Customer on the cover. | The domain; for a baseline file the computer name |
| `--author <name>` | Author on the cover. | none |
| `--only <list>` | Write only some documents: `report`, `appendix`, `dashboard`, separated by commas. | all three |
| `--help`, `-h` | Show the usage. | |

An unknown option, an option without its value or an invalid `--only` value is an error (exit code 2). Two input files whose documents would overwrite
each other are refused: give them different `--output-dir` folders.

## 4. Examples

```bash
# All three documents, next to the findings file
python3 -m adsr_report reports/AD-Security-Scanner-Advanced-20261118-120000-Findings.json

# Into a folder, with customer and author on the cover
python3 -m adsr_report reports/AD-Security-Scanner-Basic-20261118-120000-Findings.json \
    --output-dir out/ --customer "Contoso GmbH" --author "Max Muster"

# Only the dashboard
python3 -m adsr_report reports/AD-Security-Scanner-Advanced-20261118-120000-Findings.json --only dashboard

# Report and appendix, no dashboard
python3 -m adsr_report reports/AD-Security-Scanner-Advanced-20261118-120000-Findings.json --only report,appendix

# Several files at once; each in its own folder so that nothing is overwritten
python3 -m adsr_report reports/a-Findings.json --output-dir out/a --customer "Contoso GmbH"
python3 -m adsr_report reports/b-Findings.json --output-dir out/b --customer "Contoso GmbH"

# A findings file of the baseline scanner
python3 -m adsr_report reports/Baseline-Security-Scanner-SRV01-20261220-093000-Findings.json --output-dir out/ --customer "Contoso GmbH"

# The English and the German file of one run
python3 -m adsr_report reports/corp-en-Findings.json reports/corp-de-Findings.json --output-dir out/
```

The last example works because the names differ (`corp-en` and `corp-de`).

### Print to PDF

The report and the appendix are made for A4 landscape. Open the HTML file in a browser, choose *Print* (or *Save as PDF*), set the paper to A4, the layout to
landscape, the margins to none, and turn on **background graphics**.

### Examples you can try

The folder [`example/`](example/README.md) holds four findings files from simulated scanner runs and the documents made from them.

```bash
python3 -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir out/ --customer "Example Ltd"
python3 -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir out/ --customer "Beispiel GmbH"
python3 -m adsr_report example/baseline-member-de/Baseline-de-Findings.json --output-dir out/
python3 -m adsr_report example/baseline-win11-en/Baseline-en-Findings.json --output-dir out/
```

## 5. Check a file without rendering

```bash
python3 -m adsr_report.validate <file>-Findings.json [...]
```

A file of format 4.0 is checked against `findings.schema.json`, a file of layout 3.4 or 1.4 and later against `findings-legacy.schema.json`. An older layout is
not checked. The command prints one line per file and one line per departure, all of them. The exit code is 0 when every file follows its schema, 1 when a file
departs from it or cannot be read, and 2 for an invalid command line.

```bash
# check every findings file in a folder (bash)
python3 -m adsr_report.validate reports/*-Findings.json
```

When you render a file that departs from its schema, the renderer prints `[WARN]` lines on stderr (at most 20 places), writes the documents anyway with
defaults for what is missing, and still exits with 0.

## 6. Exit codes and messages

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | Error: an unreadable file, an unsupported layout version, or a file whose documents would overwrite another one. |
| 2 | Invalid command line. |

| Message | Meaning |
| --- | --- |
| `[ERROR] ...` | The file was skipped. The other files are still processed, and the exit code is 1. |
| `[WARN] '<file>' departs from the schema ...` | The file does not follow its schema. The documents are written anyway. |
| `Unknown option or missing value: '--x'.` | A mistyped option or a value that is missing. |
| `No findings file given.` | Give at least one file. |
| `--only takes report, appendix and dashboard, separated by commas.` | Check the value of `--only`. |

## 7. Run the tests

```bash
python3 -m unittest discover -s tests -t .                                                # all tests
python3 -m unittest tests.test_renderer.GoldenFileTests                                   # one class
python3 -m unittest tests.test_schema.SchemaFileTests.test_an_unknown_keyword_is_refused  # one test
```

The golden-file tests render every folder in `example/` and compare the result with the HTML there, byte for byte, in the time zone `Europe/Berlin`. Tests that
run the dashboard scripts in Node.js are skipped when `node` is not installed.

## 8. Regenerate the examples

After an intended change of the documents, write the examples again with the options the test uses, in central European time. Then review the diff of the HTML.

```bash
TZ=Europe/Berlin python3 -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir example/basic-en \
    --customer "Example Ltd" --author "H. van Dorsten"
TZ=Europe/Berlin python3 -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir example/advanced-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
TZ=Europe/Berlin python3 -m adsr_report example/baseline-member-de/Baseline-de-Findings.json --output-dir example/baseline-member-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
TZ=Europe/Berlin python3 -m adsr_report example/baseline-win11-en/Baseline-en-Findings.json --output-dir example/baseline-win11-en \
    --customer "Example Ltd" --author "H. van Dorsten"
```

## 9. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `python: command not found` | Use `python3` (Linux, macOS) or `py -3` (Windows). |
| `[ERROR] ...` for a layout version | The file has a layout major version the renderer does not read. Make the file again with a current scanner. |
| `[WARN] ... departs from the schema` | The file has fields that are missing or have the wrong type. The documents are still written. Run `python3 -m adsr_report.validate <file>` for the full list. |
| `... would overwrite those of '<file>'` | Two input files have the same name. Use a different `--output-dir` for each. |
| The PDF has no colors | Turn on *Background graphics* in the print dialog. |
| The report pages break in an odd place | The pages are split in the browser by a script. Print with A4, landscape and no margins. |
| The documents are not readable by other users | By design: they are written for the current user only (mode 600, `icacls` on Windows). Copy them to a protected share if you need to pass them on. |

The documents contain confidential directory data. Store them encrypted and never commit real findings files or real documents.
