# Schema of the findings file

The report renderer reads **one** input: the findings file (`*-Findings.json`) of a scanner of the r-tec Security Scanner. Every scanner writes
**format 4.0**: one core for every scanner and one part per scanner. Two scanners write it today:

- the AD-Security Scanner (Basic, Advanced) writes a **findings document**: checks of one domain, rated in audit areas;
- the Baseline-Security Scanner writes a **baseline document**: one computer against one baseline, one entry per setting.

This page describes how a file of format 4.0 has to look so that the renderer can show it. It is derived from the reader
([`reader.py`](adsr_report/model/reader.py)) and the internal model ([`document.py`](adsr_report/model/document.py)). The complete description,
including fields the renderer ignores, is the schema [`findings.schema.json`](adsr_report/resources/findings.schema.json), a copy of
`docs/schema/findings.schema.json` in the scanner repository. The scanner repository also describes format 4.0 in prose and lists every change
from the older layouts (`docs/schema/FORMAT-4.0.md`). The renderer still reads the older layouts AD 3.x and baseline 1.x (section
[Older layouts](#older-layouts-3x-and-1x)). Short summaries: [`docs/findings-contract.md`](docs/findings-contract.md) (AD),
[`docs/baseline-findings-contract.md`](docs/baseline-findings-contract.md) (baseline). Complete files are in [`example/`](example/).

## Rules that apply to the whole file

| Rule | Meaning |
| --- | --- |
| Format version | `metadata.schemaVersion` is `"4.0"`. A later `4.x` only adds optional fields and is read too. A file of major version `3` (AD) or `1` (baseline) is read through the legacy adapter. Any other version is refused (exit code 1). |
| Kind of document | `metadata.documentKind` is `findings` (entries of kind `check`) or `baseline` (entries of kind `setting`). Without it the renderer takes `baseline` when an entry has `kind` `setting`, else `findings`. |
| Rules of a scanner | `metadata.tool.name` selects the rules of the scanner in the schema (`AD-Security Scanner`, `Baseline-Security Scanner`). The renderer chooses its module by the kind of document: a findings document gets the AD module, a baseline document the baseline module. |
| Texts come from the file | Every text that describes the run comes from the file: title, management summary, `reportContent`, `collection.limitations`, `notes`, `actionPlan.note`, the labels of the statuses. The renderer keeps only its own interface labels, the notes on confidentiality and on the appendix, the lead of the appendix, the legend of the counters and the words of the effort (quick, medium, project). |
| One language per file | `metadata.language` is `en` or `de`. Every text of the file is in that language. Exception: the title, the expected and the actual value of a baseline setting are always English. The renderer translates only its own labels. |
| Required vs optional | The renderer needs only `metadata` (an object) and `items` (an array). For every other key it takes a default (text `""`, number `0` or `null`, list `[]`, flag `false`). The schema requires much more: see [Schema check](#schema-check). |
| Unknown keys | The renderer ignores keys it does not use. The schema refuses unknown keys in some objects (for example `target`, `counts`, `manualReview[]`, `notes[]`). |
| Integers | A count, a score or a number of a phase is written without a fraction: `55`, not `55.0`. The renderer stops with an error otherwise. |
| Casing | `items[].severity` is compared case-insensitively. `displayStatus` and `status` are compared as written. |
| File name | `<name>-Findings.json`. The documents get the same `<name>`: `-Report.html`, `-Anhang.html` (German) or `-Appendix.html`, `-Dashboard.html`. |
| Encoding | UTF-8 JSON. |

## Top level

```json
{
  "metadata":          { },
  "managementSummary": { },
  "rating":            { },
  "collection":        { },
  "reportContent":     { },
  "areas":             [ ],
  "actionPlan":        { },
  "notes":             [ ],
  "items":             [ ],
  "scannerData":       { }
}
```

| Key | Type | Content |
| --- | --- | --- |
| `metadata` | object | Format, kind of document, tool, titles, profile, language, times, target. |
| `managementSummary` | object | `{ grade, text }`: the text of the management summary. |
| `rating` | object | Score, its name, grade, coverage, counts, failed entries by severity, further values. |
| `collection` | object | What could not be read and the limits of the run as a whole. |
| `reportContent` | object | Every text of the report that is not an entry: cover, leads, method, labels. |
| `areas` | array | The areas of the run: one chapter of the report each. |
| `actionPlan` | object | The open entries in work packages and phases. |
| `notes` | array | Notes of the scanner on groups of entries; not rated. |
| `items` | array | Every entry of the run: a check (AD) or a setting (baseline). |
| `scannerData` | object | The data of one scanner that has no place in the core. |

## `metadata`

| Key | Type | Used for |
| --- | --- | --- |
| `schemaVersion` | string | Version check: `"4.0"`. |
| `documentKind` | string | `findings` or `baseline`: which module draws the scanner's parts. |
| `tool` | object | `product` (always `r-tec Security Scanner`), `name` (for example `AD-Security Scanner`), `version` (`vMAJOR.MINOR.PATCH`, for example `v0.9.0`). The cover prints `product · name` (`r-tec Security Scanner · AD-Security Scanner`) and the version line `name version` (`AD-Security Scanner v0.9.0`). Without a version the line says `unknown`. |
| `reportTitle` | string | **The title of the documents**: window title, cover, footer, appendix and dashboard (for example `AD Security Advanced Check`). Without it: `profileTitle`. |
| `profileTitle` | string | The title of the run in the dashboard and on the closing page. |
| `profile` | string | `basic` or `advanced` (AD), `baseline`. In an Advanced report the areas of the Basic profile get the tag BASIC. |
| `language` | string | `en` or `de`. Default `en`. |
| `startedAt`, `completedAt` | string (ISO 8601) | `completedAt` is the date of the assessment. Up to seven fractional digits are read. Default: the time of rendering. |
| `simulation`, `anonymized` | boolean | Flags of the run. The documents state them only through the texts of the scanner (`collection.limitations`, `reportContent.mode`); the renderer adds no text of its own. |
| `target` | object | What was assessed: `kind` (`domain` or `host`), `name`, `displayName` (the finished text, for example `lab.local` or `SIM-MS01 (corp.example.com)`), `domain`, `forest`. `name` is the default customer on the cover. |

```json
"metadata": {
  "schemaVersion": "4.0",
  "documentKind": "findings",
  "tool": { "product": "r-tec Security Scanner", "name": "AD-Security Scanner", "version": "v0.9.0" },
  "reportTitle": "AD Security Basic Check",
  "profileTitle": "Basic AD Security Check",
  "profile": "basic",
  "language": "en",
  "startedAt": "2026-11-18T21:54:51.1201342+00:00",
  "completedAt": "2026-11-18T21:55:09.7409916+00:00",
  "simulation": true,
  "anonymized": false,
  "target": { "kind": "domain", "name": "lab.local", "displayName": "lab.local", "domain": "lab.local", "forest": "lab.local" }
}
```

## `managementSummary`

`{ "grade": "A"–"F" or "N/A", "text": "..." }`. The scanner writes the text in the language of the file and grades it by the rating. The renderer
shows `text` in the report and in the dashboard and builds no wording of its own. Without it the summary has no text.

## `rating`

| Key | Type | Content |
| --- | --- | --- |
| `score` | integer 0–100 or `null` | The score of the run: the posture index (AD) or the weighted conformity (baseline). `null`: see [Score null](#score-null). |
| `scoreLabel` | string | The name of the score, for example `Security index` or `Weighted conformity`. |
| `grade` | string | `A` to `F`, or `N/A` when too little could be assessed. With `N/A` the documents show no score. |
| `coverage` | integer 0–100 | The share of the entries that could be assessed. |
| `counts` | object | The entries by display status: `total`, `pass`, `fail`, `accepted`, `manual`, `notAssessable`, `notApplicable` (their sum is `total`), and `manualReview`, the manual review items of the areas (not part of `total`). |
| `failBySeverity` | object | `{ critical, high, medium, low, info }`: the entries with display status `fail` by severity. The documents take the number of critical and open findings from here. |
| `secondary[]` | array | `{ key, label, value }`: further values next to the score. AD: `criticalFailures` (the basis of the cap of the index; it may differ from `failBySeverity.critical`); baseline: `compliancePercent`. |

The renderer computes neither the score nor the grade. Each scanner computes them by its own model.

```json
"rating": {
  "score": 11, "scoreLabel": "Security index", "grade": "F", "coverage": 100,
  "counts": { "total": 85, "pass": 0, "fail": 85, "accepted": 0, "manual": 0, "manualReview": 10, "notAssessable": 0, "notApplicable": 0 },
  "failBySeverity": { "critical": 20, "high": 39, "medium": 25, "low": 1, "info": 0 },
  "secondary": [ { "key": "criticalFailures", "label": "Failed checks with CVSS 9.0 or more (cap)", "value": 16 } ]
}
```

## `collection`

| Key | Type | Content |
| --- | --- | --- |
| `warnings` | string[] | What the scanner could not read. The report lists them in the method chapter, the dashboard under "Collection notes". |
| `limitations[]` | array | `{ key, text, banner?, ids? }`: limits of the run as a whole. `text` is the whole note, `banner` a short form for the banner of the dashboard, `ids` the entries the limitation is about. The dashboard shows every `text` and every `banner`. Keys: AD `simulation`, `passiveMode`, `partialAssessment`; baseline `simulation`, `fromExport` (values from a file of the legacy collector, `--from-export`), `unsupportedOs` (Windows 7, 8.1 or XP, no security updates), `notElevated`, `policySourcesIncomplete` (also in the chapter on the implementation), `baselineDoesNotFit`. |

## `reportContent`

The texts of the scanner in the language of the file. The renderer shows them as written. A text that is missing or empty is left out; the
renderer writes no text in its place.

| Key | Where it appears |
| --- | --- |
| `subject` | Line above the title on the cover (report and appendix) and in the sidebar of the dashboard. |
| `claim` | Foot of the cover, without the final period (the renderer adds the coloured period). |
| `closing` | Third line of the closing page, after "Know. Protect.". |
| `profile` | Row "Profile" on the cover (AD, with the number of audit areas). |
| `badge` | Badge in the sidebar of the dashboard, in upper case. |
| `mode` | Row "Mode" on the cover and in the dashboard, for example `Simulation`, `Live`, `Passive (LDAP/SYSVOL)`. |
| `filePrefix` | Start of the names of the files exported from the dashboard. |
| `areasLead`, `planLead` | Leads of the area overview and of the action plan. |
| `planTitle`, `planTeaser` | Title of the action plan in the dashboard and the link to it on the overview. |
| `manualReviewLead` | The whole lead of the chapter and the view "Manual review" (section [Manual review items](#manual-review-items)). |
| `controlsLabel` | Name and version of the framework of `items[].controls`, for example `CIS Controls v8.1`. |
| `noOpenItems` | The text of an empty list of open entries and of an empty action plan. |
| `unrated` | `{ label, tip }`: shown in place of severity and CVSS of an entry that is not rated (`notAssessable`, `notApplicable`); `tip` on hover. |
| `method` | `title`, five `steps[]` `{ title, text }`, the rating `scale[]` `{ status, label, text }`, `notes[]` (notes on interpretation), `identifiers[]` `{ id, meaning }`, `identifierNotes[]`. The renderer adds only its notes on the technical appendix (AD) and on confidentiality. |
| `statusLabels` | Labels of single statuses of the scanner that differ from the label of their display status (section [Labels](#labels)). |

The parts of one scanner (`assessmentNotes`, `attackPaths`, `baselineLabel`, `implementationLead`, `implementationKinds`, `basis`, `roles`,
`securityPolicy`, `excludedReasons`) are described with the scanner below.

## `areas[]`

One entry per area, in the order of the chapters. The report has one chapter per area (the baseline report only for an area with entries).

| Key | Type | Content |
| --- | --- | --- |
| `id` | string | Id of the area, for example `PG01` (AD) or `account-policies` (baseline). An entry refers to it with `area`. |
| `order` | integer | Order of the area, from 1. |
| `title`, `shortTitle` | string | Full title and short title for charts, tables and tabs. |
| `summary` | string | What the area covers ("Scope"); may be empty. |
| `status` | string | `pass`, `fail` (an entry of the area has display status `fail`) or `notAssessed` (no entry could be rated; shown like `notAssessable`). |
| `score` | integer or `null` | The score of the area. `null` when no entry of the area was assessed: the documents show "n. b.". |
| `grade` | string or `null` | Grade of the area (AD). Without it the AD report derives it from `score`: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, else F. |
| `counts` | object | The same fields as `rating.counts`. |
| `itemIds` | string[] | The entries of the area. **Only these appear in the chapter of the area.** |
| `openItemIds` | string[] | The entries with display status `fail`, worst first. |
| `manualReview[]` | array | `{ id, title, text? }`: the manual review items of the area (section [Manual review items](#manual-review-items)). |

## `actionPlan`

| Key | Type | Content |
| --- | --- | --- |
| `scoreNow` | integer or `null` | The score of today (`rating.score`). |
| `note` | string | The note under the plan; empty when none is needed. |
| `phases[]` | array | `{ number, title, when, scoreAfter, packages[] }` in the order of execution. `when` may be empty; the renderer then shows no time. |

`phases[].packages[]`:

| Key | Type | Content |
| --- | --- | --- |
| `id`, `title`, `goal` | string | The package, what it achieves. |
| `owner` | string | Optional: the team (AD). |
| `effort` | string | Optional: `quick`, `medium` or `project` (AD). The renderer shows its own words for them ("Quick (hours–days)" ...). |
| `fail` | integer | The entries of the package with display status `fail`. |
| `objects` | integer | The affected objects of the package. |
| `scoreBefore`, `scoreAfter` | integer or `null` | The score before and after the package. Cumulative: `scoreAfter` counts this package and every package before it as done. |
| `itemIds` | string[] | The entries of the package. |
| `gpo` | object | Optional, baseline only: `{ name, id, link }`, the Group Policy object of the package (section [Baseline-Security Scanner](#baseline-security-scanner)). |

An empty plan shows `reportContent.noOpenItems`.

## `notes[]`

`{ key, ids?, count?, text }`: notes of the scanner on groups of entries. They are not rated. May be empty.

- **AD**, key `collective`: one note for two or more checks that could not be assessed for the same reason, for example "Note: the checks
  PC-GPB-301 to PC-GPB-308 (CIS Windows 11) could not be assessed: …". The documents show the note above the group, and the members stand
  together; the entries stay separate.
- **Baseline**, keys `default-only`, `local-only`, `mdm-inferred`, `overridden`, `unknown` with `count`: hints on how the settings are implemented.
  The report shows them at the end of the chapter on the implementation.

## `items[]`

One entry per check or setting, also for those that are met. All texts are in the language of the file.

| Key | Type | Content |
| --- | --- | --- |
| `id` | string | Unique id (case does not matter), for example `PC-KRB-003`. The areas, the action plan and the notes refer to it. |
| `kind` | string | `check` or `setting`. |
| `title` | string | Title of the entry. |
| `area` | string | Id of the area the entry is shown under. |
| `areas` | string[] | Ids of every area the entry belongs to ("Also relevant for" in the dashboard). |
| `severity` | string | `Critical`, `High`, `Medium`, `Low` or `Info`. Default `Low`. |
| `status` | string | The status of the scanner: the outcome of a check (`Pass`, `Warning`, `Fail`, `NotApplicable`, `Error`, `Accepted`) or the status of a setting (`Compliant`, `DefaultCompliant`, `Deviates`, `NotConfigured`, `Accepted`, `Manual`, `NotAssessable`, `NotApplicable`). |
| `displayStatus` | string | What the documents show (below). Missing: `notAssessable`. |
| `summary` | string | What was found in this run (AD) or why the setting matters (baseline). |
| `description` | string | Description of the check or the setting. |
| `recommendation` | string | What to do. Light Markdown for AD (paragraphs and `**bold**`). |
| `controls` | string[] | The safeguards of the framework named in `reportContent.controlsLabel`. |
| `check` / `setting` | object | The data of one scanner (sections [AD-Security Scanner](#ad-security-scanner) and [Baseline-Security Scanner](#baseline-security-scanner)). |

### Display status

`displayStatus` has six values. The renderer colours, filters, sorts and counts entries only by it. The value is also the CSS class of the
status square.

| Value | Meaning | AD-Security Scanner | Baseline-Security Scanner |
| --- | --- | --- | --- |
| `pass` | met | `Pass` | `Compliant`, `DefaultCompliant` |
| `fail` | not met | `Fail`, `Warning` | `Deviates`, `NotConfigured` |
| `accepted` | risk accepted | `Accepted` | `Accepted` |
| `manual` | to be reviewed by hand | – | `Manual` |
| `notAssessable` | the data could not be read | `Error`, `NotApplicable`, or `check.assessment` `notReadable` | `NotAssessable` |
| `notApplicable` | the checked component does not exist | `check.assessment` `notPresent` | `NotApplicable` |

There is no `warn` and no `partial`. An automated check is met or not met. For AD the assessment decides first: `notPresent` gives
`notApplicable`, `notReadable` gives `notAssessable`; with `complete` or `partial` the outcome decides. A check that could be assessed only in
parts is `pass` or `fail` by its outcome; the documents show `reportContent.assessmentNotes.partial` next to it as a note on the collection,
not as a rating. The schema checks this mapping.

- **Order:** every list is sorted `fail`, `accepted`, `manual`, `notAssessable`, `notApplicable`, `pass`, then by severity. The rating scale
  has the order `pass`, `fail`, `accepted`, `manual`, `notAssessable`, `notApplicable`.
- **Open:** only `fail` is open. It counts by severity, in the top findings and in the action plan.
- **Not rated:** for `notAssessable` and `notApplicable` severity and CVSS are not rated. The detail views show them greyed out with
  `reportContent.unrated.label`; lists show only the label.

### Labels

- `reportContent.method.scale[]` gives one `{ status, label, text }` per display status. A status the scanner never writes is left out.
- `reportContent.statusLabels` holds labels of single statuses of the scanner that differ from the label of their display status. The AD
  scanner writes none. The baseline scanner writes `Compliant`, `DefaultCompliant` ("Met (Windows default)"), `Deviates` ("Deviation") and
  `NotConfigured` ("Not configured").
- The documents show `statusLabels[status]`. Without one they show the label of `displayStatus` from the scale. A setting with `NotConfigured`
  has the colour of `fail` and its own label.

## Score null

`rating.score`, `areas[].score`, `actionPlan.scoreNow`, `phases[].scoreAfter`, `packages[].scoreBefore` and `packages[].scoreAfter` may be
`null`. The renderer then shows "–" and no course of the score. AD writes `null` when the grade is `N/A`; the baseline scanner when no setting
could be assessed. The score of an area is `null` when no entry of the area was assessed.

## Manual review items

What an automated tool cannot decide, the auditor confirms. Every scanner can hand such items to the report:

- `areas[].manualReview[]`: `{ id, title, text? }`. `id` is stable (for example `PG03-MR-01`), `title` is the short item, `text` the details.
- `counts.manualReview` counts these items; `counts.manual` counts only entries with display status `manual`.
- The report has one chapter and the dashboard one view "Manual review" for both: the items of `areas[].manualReview` and the entries with
  display status `manual`, grouped by area. The chapter appears only when there is at least one of them. Its lead is
  `reportContent.manualReviewLead`.

The AD scanner writes items per audit area and no entry with `manual`. The baseline scanner writes no items; its settings with `Manual` are
entries with display status `manual`.

## AD-Security Scanner

`metadata.documentKind` `findings`, `metadata.tool.name` `AD-Security Scanner`, `metadata.profile` `basic` or `advanced`, `target.kind`
`domain`. Module of the renderer: [`ad_attack_paths.py`](adsr_report/rendering/ad_attack_paths.py) (report), `_AdBuilder` in
[`dashboard.py`](adsr_report/rendering/dashboard.py) and `dashboard-ad.js` (dashboard).

- `reportContent.assessmentNotes.partial`: the note next to a check with `check.assessment` `partial`, for example "partially assessable".
- `reportContent.attackPaths`: `title` (the renderer appends the number of paths), `lead`, `target` (the name of a step that reaches Tier 0),
  `broadEntry` (the name of an entry every account has), `none` (no path found), `notRun` (the analysis was not run, Basic profile).
- `areas[]`: ids `PG01` to `PG13`, `profiles[]` (`basic`, `advanced`), `manualReview[]` with ids `PGnn-MR-nn`.
- `notes[]`: only key `collective`.
- The action plan has three phases with a time in `when`, and each package has `owner` and `effort`. An AD package has no `gpo`.

### `items[].check`

What the renderer reads; the schema (`$defs/adCheck`) describes more.

| Key | Type | Content |
| --- | --- | --- |
| `category` | string | Category (filter and detail view of the dashboard). |
| `assessment` | string | `complete`, `partial`, `notReadable` or `notPresent`; gives the display status with `status`. |
| `postureWeight` | number | Weight in the index; orders entries of the same status and severity. |
| `cvssScore` | number | CVSS v3.1 base score, shown after the severity. `0`: not shown. |
| `affectedCount` | integer | Number of affected objects. |
| `riskAndImpact` | string | Risk and impact (Markdown). When blank, see "Risk section" below. |
| `collectionNote` | string | How the data was collected and where the check ends (Markdown). Shown as "Collection note" after the risk. |
| `extendedDescription`, `technicalBackground` | string | Fallbacks of the risk section. |
| `mitigationGuidance` | string | General remediation (Markdown); the appendix shows it, else `recommendation`. |
| `table` | object | The affected objects as a table: `{ "columns": [...], "rows": [[...]] }`. Cells are text; every row is cut or padded to the number of columns. Without `columns` it is ignored. When present, it is shown instead of `details`. |
| `details` | string[] | One line per affected object, when there is no `table`. |
| `referenceUrl`, `additionalReferences` | string, string[] | References. |
| `mitreAttackTechniques` | string[] | For example `T1558.003`. |
| `tracking` | object | `{ status, owner, due, ticket, note }`; the dashboard shows it in the detail view. |
| `data` | object | Only `data.attackPaths` of the check `PC-PATH-001` is read (below). |

A check with `status` `Fail` or `Warning` and display status `fail` has findings: the report lists its first affected objects, and the
technical appendix has an entry for it. The dashboard embeds at most 250 objects per check; the rest is in the findings file.

**Risk section.** It shows `riskAndImpact`. When that is blank, a check without `collectionNote` falls back to `technicalBackground`, a check
with `collectionNote` to `extendedDescription` (`technicalBackground` is methodology there). When the fallback is blank too, the section is
left out.

### Attack paths (`check.data.attackPaths`)

The check with `id` **`PC-PATH-001`** may carry attack paths to Tier 0. The report draws them at the end of the chapter of the audit area that
lists the check; the dashboard has the view "Attack paths".

| Key | Type | Content |
| --- | --- | --- |
| `entry` | string | Where the path starts, for example `Domain Users`. |
| `entryKind` | string | `broad` (every account), `group`, `user`, `computer`; anything else is "principal". |
| `length` | integer | Number of steps. |
| `exposedUsers` | integer | Users that reach the entry through membership (not shown for `broad`). |
| `steps[]` | array | `from`, `fromKind`, `relation` (text in the language of the file), `to`, `toKind`. A `toKind` of `tier0` is shown with `reportContent.attackPaths.target` instead of the name. |

```json
"data": {
  "attackPaths": [{
    "entry": "Domain Users", "entryKind": "broad", "length": 2, "exposedUsers": 18, "exposedUserSample": [],
    "steps": [
      { "from": "Domain Users", "fromKind": "broad",  "relation": "GenericWrite on the object", "to": "OU=Servers", "toKind": "object" },
      { "from": "OU=Servers",   "fromKind": "object", "relation": "contains protected accounts", "to": "Tier 0 (control of the domain)", "toKind": "tier0" }
    ]
  }]
}
```

### `scannerData` (AD)

The renderer reads none of it. The scanner keeps there what has no place in the core: `passiveMode`, `scope`, `checksRun`, the versions of
the catalogs, `posture` (`rawIndex`, `ceilingApplied`, `scoringModel`, areas, categories) and `history`.

## Baseline-Security Scanner

`metadata.documentKind` `baseline`, `metadata.tool.name` `Baseline-Security Scanner`, `metadata.profile` `baseline`, `target.kind` `host`.
Module of the renderer: [`baseline_implementation.py`](adsr_report/rendering/baseline_implementation.py) (report), `_BaselineBuilder` in
[`dashboard.py`](adsr_report/rendering/dashboard.py) and `dashboard-baseline.js` (dashboard).

- `reportContent`: `baselineLabel` (the baseline on the cover, with its level), `implementationLead` (lead of the chapter on the
  implementation), `implementationKinds` (`{ label, text }` per value of `implementation.kind`), `basis` (text per value of
  `implementation.basis`), `roles` (name per value of `scannerData.host.role`), `securityPolicy` (text per value of
  `scannerData.policy.securityPolicy`), `excludedReasons` (`byLevel`, `byRole`, `byVersion`).
- `areas[]`: `id` is a slug of the English name (for example `account-policies`); `grade` is `null`; `byImplementation` counts the settings per
  kind of implementation.
- `items[]`: `recommendation` says what to do for a setting that is not met and is empty otherwise.
- `rating.failBySeverity` counts `Deviates` and `NotConfigured`; `critical` and `info` are always 0.

### `items[].setting`

| Key | Content |
| --- | --- |
| `expected`, `actual` | Expected and actual value, always English. |
| `cisId`, `profile` | Id in the benchmark and its profile. |
| `source` | `{ collector, path, name, type, note }`: where the value was read ("Source of the value" in the appendix). `collector` is `registry`, `secedit`, `auditpol` or `firefox-prefs` (an about:config preference of Firefox: `path` is the file that sets the value in force, mozilla.cfg, a file of `defaults\pref` or prefs.js of a profile, `type` bool, int or string); the renderer shows the fields as they are. |
| `explanation` | `{ title, description, why, impact }`. `title` in the language of the file is preferred to `items[].title`. |
| `implementation` | How the setting is implemented: `kind` (`GroupPolicy`, `LocalPolicy`, `Mdm`, `LocalSetting`, `Default`, `Unknown`), `confidence` (`confirmed` or `inferred`), `basis`, `layer` `{ kind, name, id, link, precedence }`, `overridden[]`, `note`. `null` for a setting that was not assessed. It is never part of the score. |
| `note` | A note of the scanner on the setting. |

### Action plan of the baseline

The scanner groups the open settings (`Deviates`, `NotConfigured`) by where they have to be changed. Each group is one phase, in this order;
an empty phase is left out:

| Group | Package `id` | Package |
| --- | --- | --- |
| `gpo` | `gpo:<GUID or name>` | the Group Policy object that sets a wrong value |
| `override` | `override:<GUID or name>` | the Group Policy object that a local value overrides |
| `LocalPolicy` | `LocalPolicy` | the local policy |
| `Mdm` | `Mdm` | MDM |
| `LocalSetting` | `LocalSetting` | local settings without a policy |
| `Default` | `Default` | nothing configured (Windows default) |
| `Unknown` | `Unknown` | source not determinable |
| `area` | `area:<area name>` | a setting without an implementation, by its area |

- `when` is always empty. The report shows the phase head without a time.
- `fail` and `objects` are both the number of settings of the package. There is no `owner` and no `effort`.
- `scoreBefore` and `scoreAfter` are the weighted conformity with this package and every package before it counted as met. The report shows
  them as "before → after %".
- A package of the groups `gpo` and `override` has `gpo { name, id, link }`: the name of the Group Policy object, its GUID in braces and where
  it is linked (a distinguished name or a site). `id` and `link` are `null` when not known. The renderer reads the link only from this field.

### `scannerData` (baseline)

The renderer reads `baseline` (`id`, `name`, `level`, `excluded`), `summary` (`total`, `assessed`, `deviates`, `notConfigured`,
`deviatesBySeverity`, `byImplementation`), `host` (`name`, `domain`, `joined`, `role`), `os` (`family`, `caption`, `build`, `featureRelease`, `windows11Release`), `policy`
(sources on the computer, applied Group Policy objects, MDM) and `collectors` (values read per collector).

## Schema check

The renderer checks every file against the schema of its layout before it writes the documents: a file of format 4.0 against
`findings.schema.json`, a file of layout 3.4 / 1.4 or later against `findings-legacy.schema.json`. A file of an older layout is not checked.
A departure prints `[WARN]` lines on stderr, one per place (at most 20). The documents are written anyway, with the defaults of the reader,
and the exit code stays 0.

`python -m adsr_report.validate <file>-Findings.json [...]` checks files without writing documents and ends with exit code 1 on a departure.

## Older layouts (3.x and 1.x)

The scanners no longer write the older layouts. The renderer still reads them: the legacy adapter
([`legacy_adapter.py`](adsr_report/model/legacy_adapter.py)) turns a file of layout 3.x (AD) or 1.x (baseline) into a document of format 4.0.
Then it is read and drawn like any file of format 4.0: there is one render path.

- **Kind of file.** A file with `baselines` and without `findings` is a baseline file (`$defs/isBaselineDocument` of the legacy schema), a file
  with `findings` an AD file. A baseline file must have exactly one entry in `baselines[]`; a file with several is refused.
- **Display status.** The adapter applies the rules of format 4.0: an AD warning and a baseline `NotConfigured` are `fail`, a partly assessed
  check is `pass` or `fail` by its outcome. The counters, the status of the areas (`warning` becomes `fail`) and the open entries follow.
- **AD areas.** The texts `{ de, en }` of `auditAreas[]` are taken in the language of the file.
- **Baseline action plan.** The adapter builds it as the scanner does for format 4.0: one phase per group, the weighted conformity before and
  after each package, the Group Policy object of a package.
- **Texts.** A file of layout 3.4 / 1.4 has `reportContent`; the adapter moves its texts to their place in format 4.0 (`collectiveNotes` to
  `notes`, `planNote` to `actionPlan.note`, `hints` to `notes` ...). A file of an older layout has none and gets the texts the renderer showed
  for it before. The texts that format 4.0 added (`noOpenItems`, `unrated`, the limitations) are those of the scanners for format 4.0.

The main places of the old fields in format 4.0:

| AD 3.x | Baseline 1.x | Format 4.0 |
| --- | --- | --- |
| `metadata.domain` | `metadata.host` | `metadata.target` |
| `metadata.collectionWarnings` | `metadata.collectionWarnings` | `collection.warnings` |
| `posture.index`, `grade`, `coverage` | `baselines[0].summary.weightedCompliancePercent`, `grade`, `coverage` | `rating.score`, `grade`, `coverage` |
| `auditAreas[]` | `baselines[0].areas[]` | `areas[]` |
| `actionPlan.indexNow`, `indexAfter`, `indexBefore` | – (built by the renderer) | `actionPlan.scoreNow`, `scoreAfter`, `scoreBefore` |
| `packages[].failed` + `warnings`, `findings` | – | `packages[].fail`, `itemIds` |
| `findings[]` | `baselines[0].results[]` | `items[]` |
| `findings[].outcome` | `results[].status` | `items[].status` and `items[].displayStatus` |
| `findings[].mitigationSteps` | `results[].recommendation` | `items[].recommendation` |
| the other fields of a finding | `expected`, `actual`, `source`, `explanation`, `implementation` ... | `items[].check.*` / `items[].setting.*` |
| `reportContent.collectiveNotes`, `planNote` | `reportContent.hints`, `defaultCompliantLabel`, `incompleteSourcesNote` | `notes[]`, `actionPlan.note`, `statusLabels`, `collection.limitations` |

The complete table is in `docs/schema/FORMAT-4.0.md` of the scanner repository, section 9.

## Minimal file

The smallest file the renderer accepts (it renders an empty report; the schema check lists the missing parts):

```json
{
  "metadata": { "schemaVersion": "4.0", "documentKind": "findings" },
  "items": []
}
```

## Errors

| Message | Cause |
| --- | --- |
| `... is not valid JSON` | The file cannot be parsed. |
| `The file has no 'metadata': ...` | The top level is not an object with `metadata`. |
| `The findings file of format 4 has no 'items'.` | `items` is missing or not an array. |
| `The findings file has the layout version X; this renderer reads format 4.x and the older layout 3.x.` | A file with `findings` has another major version. The baseline file gets the same message with `1.x`. |
| `The file has the layout version X and neither 'items' (format 4) nor 'findings' or 'baselines' (older layouts): ...` | The version is missing or unknown, and the file has none of these keys. |
| `The findings file contains N baselines; a report covers exactly one. ...` | A baseline file of layout 1.x with more or less than one baseline. |
| `'metadata.completedAt' is not a valid date: ...` | A date that is not ISO 8601. |
| `'<key>' must be an integer, found X.` | A count or a score with a fraction, for example `55.0`. |
| `... is not a findings file of the r-tec Security Scanner: ...` | A file of an older layout misses a key the adapter needs. |

All errors end the run with exit code 1.


## `applicationBaselines[]` (Baseline-Security Scanner, optional)

Applications checked in addition to the baseline of the operating system, one entry per application found, in the order of the file. `id` is one
of `microsoft-office`, `microsoft-defender-antivirus`, `microsoft-edge`, `google-chrome` and `mozilla-firefox` (a new one is a change of the schema).
Files without the field have none. The renderer reads `id`, `title`, `text` (the lead, written by the scanner), `installation` (`product` and
`version` always; `installType`, `platform` and `channel` where the application has them, today Microsoft Office), `assessed`, `baseline.name`,
`rating` (the layout of `rating`, or `null`), `areas[]` (the layout of `areas[]`: for Office the products of the benchmark, for the others its
sections) and `items[]` (the layout of `items[]`, kind `setting`, with the optional `setting.section`). The entries are not part of `items` and
do not enter the rating, the areas or the action plan of the document. The dashboard has one page per application: Microsoft Office at
`#/office`, every other one at `#/app-<id>`. The report has one chapter per application after the chapters of the areas (installation, rating,
result per product or area, the settings not met), the cover names the product found, and the appendix has one chapter per application (B, C,
...) with the settings it lists.
