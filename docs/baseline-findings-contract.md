# The baseline findings file: the contract between the baseline scanner and the renderer

The renderer makes the report, the technical appendix and the dashboard of a **computer** from the findings file of the local Baseline-Security Scanner
(`Baseline-Security-Scanner`, file name `Baseline-Security-Scanner-<computer>-<time>-Findings.json`). It reads the file and nothing else; the scanner lives in
its own repository. The authoritative schema of layout 1.x is the legacy schema of every scanner, `docs/schema/findings-legacy.schema.json` there; the renderer has a copy,
[`findings-legacy.schema.json`](../adsr_report/resources/findings-legacy.schema.json). The baseline file is `$defs/baselineDocument` with the rules `$defs/baselineSecurityScanner`.
The renderer recognises the kind of file from its content by the test of the schema, `$defs/isBaselineDocument` (`baselines` instead of `findings`), so
`r-tec-Security-Scanner-Report` takes both kinds of file, also in one call. It checks a file of layout 1.4 or later against the schema and warns about every departure
on stderr; the documents are written anyway.

* **One baseline per file.** A run of the scanner checks exactly one baseline (the scanner asks in a dialog, the baseline that fits the computer is
  preselected). The file has one entry in `baselines[]`; a file with several is refused with the message to run the scanner again with one baseline.
* **Layout version:** `metadata.schemaVersion` must be `1.x`. `1.0`, `1.1`, `1.2`, `1.3` and `1.4` are read; another major version is refused. Layout 1.1 adds
  `results[].implementation`, `metadata.policy`, `byImplementation` and `baselines[].fitsComputer`; layout 1.2 adds `metadata.reportTitle` and
  `baselines[].managementSummary`; layout 1.3 changes `metadata.tool` to `product` (r-tec Security Scanner), `name` (Baseline-Security Scanner) and `version` (`vMAJOR.MINOR.PATCH`), shown as written; layout 1.4 adds `reportContent` (the texts of the scanner for the cover, the closing page, the method chapter, the
  label of `controls`, the names of the run, the leads of the chapters, the meaning of the values `implementation.kind`, `implementation.basis`, `host.role`
  and `policy.securityPolicy`, the titles and goals of the work packages and the hints; see [`scanner-json-format.md`](scanner-json-format.md), section 2a),
  `metadata.profileTitle` and `results[].recommendation` (what to do about the setting, `""` when nothing has to be
  done). A file of an older layout gets the texts and the recommendations the renderer built before 1.4; a 1.4 file without `reportContent` gets none of those texts. A 1.0 file is read as before: the documents then have no chapter, column or filter for the implementation, and the work
  packages are the areas.
* **Text and title are the scanner's:** the management summary (`baselines[].managementSummary.text`, graded by the grade: A almost completely, B largely,
  C only partly, D clearly deviates, F does not follow the baseline) and the title of the documents (`metadata.reportTitle`, for example `Baseline Check`) are
  written into the file by the scanner. The renderer builds no wording and no title of its own; a file without a summary shows none, a file without a title
  shows the name of the scanner (`metadata.tool.name`). The product and the name of the tool are printed on the cover (`r-tec Security Scanner · Baseline-Security Scanner`), the name and the version in the version line (`Baseline-Security Scanner v0.9.0`), as the file says it; a file without `metadata.tool.product` shows the name alone.
* **Language:** `metadata.language` (`en` or `de`). The texts of the renderer follow it, and so do `explanation.*` (and `explanation.title`, which the renderer
  prefers for the title when it is there). **Titles, expected and actual values and the notes of the scanner are English** in both languages; the German
  titles and recommendations of the settings follow in a later layout.
* **Numbers are read, not computed:** `summary` (conformity, weighted conformity, coverage, grade, counts, `deviatesBySeverity`) and `areas[]` come from the file. The
  renderer counts settings only for the lists it draws (for example the counters of an area), and they agree with the file.

## Status of a setting

| `results[].status` | Shown as | Counts as |
| --- | --- | --- |
| `Compliant` | Met (green) | met |
| `DefaultCompliant` | Met, label "Met (Windows default)" | met |
| `Deviates` | Deviation (red) | not met, open |
| `NotConfigured` | Not configured (yellow) | not met, open |
| `Accepted` | Risk accepted | not in the score |
| `Manual` | Review by hand | not in the score |
| `NotAssessable` | Not assessable | not in the score; nothing is claimed about the value |
| `NotApplicable` | Not applicable | not in the score |

Severity is `High`, `Medium` or `Low` (no CVSS, no "critical").

## How a setting is implemented (layout 1.1)

`results[].implementation.kind` is `GroupPolicy`, `LocalPolicy`, `Mdm`, `LocalSetting`, `Default` or `Unknown`; `confidence` is `confirmed` or `inferred`.
It is independent of the status and **never part of the score**. The documents show it as a badge, count it, list the applied Group Policy objects
(`metadata.policy.appliedGpos`) and word the recommendation after it. `implementation` is `null` for settings that are not assessed. With `--anonymize` the
scanner writes `GPO-1`, `GPO-2`, ... instead of the names of the Group Policy objects; the renderer shows what the file says.

## Work packages

Instead of an action plan with phases and an index after each package (the scanner has no such model), the open settings (`Deviates`, `NotConfigured`) are
grouped **by where they have to be changed**, in this order:

1. a Group Policy object that sets the value (`GroupPolicy`): change it in that GPO,
2. a Group Policy object that a local value overrides (`LocalSetting` with `overridden`): remove the local value or enforce the policy,
3. the local policy, 4. MDM, 5. local settings without a policy (set by Group Policy), 6. nothing configured (create a policy), 7. source not determinable.

Within a kind the packages are ordered by the severity weights of the scanner (high 3, medium 2, low 1). The packages say where to change something; they do
not rank what to do first.

## What the renderer needs and the file does not have

* No recommendation text per setting ("how to fix"): the renderer words it from expected value, actual value and implementation.
* No path of the setting in the Group Policy editor.
* No German titles of the settings.
