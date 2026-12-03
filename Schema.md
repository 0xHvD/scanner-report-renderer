# Schema of the findings file

*This page is about the file of the Active Directory scanner (Basic, Advanced). The file of the local baseline scanner is described in
[`docs/baseline-findings-contract.md`](docs/baseline-findings-contract.md).*

The report renderer reads **one** input: the findings file (`*-Findings.json`) of the AD-Security Scanner, Basic or Advanced. This page
describes how that file has to look so that the renderer can read it. It is derived from the reader
([`findings_reader.py`](adsr_report/model/findings_reader.py)) and the model
([`scan_model.py`](adsr_report/model/scan_model.py)); the complete schema, including fields the renderer ignores, is the one schema of every scanner,
[`findings-legacy.schema.json`](adsr_report/resources/findings-legacy.schema.json) (`$defs/findingsDocument` and the rules of the scanner `$defs/adSecurityScanner`; a copy of
`docs/schema/findings-legacy.schema.json` in the scanner repository). The renderer checks a file of layout 3.4 or later against it and warns about every departure. A short summary is in [`docs/findings-contract.md`](docs/findings-contract.md),
and complete files are in [`example/`](example/).

## Rules that apply to the whole file

| Rule | Meaning |
| --- | --- |
| Layout version | `metadata.schemaVersion` must be `3.x`: `"3.0"`, `"3.1"`, `"3.2"`, `"3.3"` or `"3.4"`. Another major version is refused (exit code 1). Layout 3.1 adds the optional fields `assessment`, `collectionNote` and `table` to `findings[]` (below); layout 3.2 adds `managementSummary` and `metadata.reportTitle`; layout 3.3 changes `metadata.tool` to `product`, `name` and `version` (below). A file of an older layout without them is read as before. Unknown optional fields of a later 3.x are ignored. |
| Text and title come from the file | The renderer builds **no wording** of its own for the management summary and writes **no title** of its own: both are in the file (`managementSummary.text`, `metadata.reportTitle`). A file without a summary shows none; a file without a title shows the profile title. |
| One language per file | `metadata.language` is `en` or `de`. All texts of the file (titles, summaries, guidance, action plan) are written **in that language**. The renderer translates nothing but its own labels. |
| Exception: audit areas | The texts of `auditAreas[]` carry **both** languages as `{ "de": "...", "en": "..." }`. |
| Required vs optional | A missing **required** key stops the renderer with "not a findings file". A missing **optional** key gets a default (text `""`, number `0`, list `[]`, flag `false`). |
| Unknown keys | Ignored. The scanner writes many more fields (`cvssVector`, `cisControls`, `history`, `tracking`, ...) than the renderer uses. |
| Casing of enums | `severity` and `outcome` are compared case-insensitively. |
| File name | `<name>-Findings.json`. The documents get the same `<name>` (`-Report.html`, `-Anhang.html` or `-Appendix.html`, `-Dashboard.html`). |
| Encoding | UTF-8 JSON. |

## Top level

```json
{
  "metadata":   { },
  "posture":    { },
  "auditAreas": [ ],
  "actionPlan": { },
  "findings":   [ ],
  "reportContent": { }
}
```

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `metadata` | object | **yes** | Which run produced the file. |
| `posture` | object | **yes** | The overall score. |
| `auditAreas` | array | **yes** | The 13 (Advanced) or 6 (Basic) audit areas with their result. |
| `actionPlan` | object | **yes** | The work packages in phases. |
| `findings` | array | **yes** | One entry per executed check. |
| `managementSummary` | object | no (3.2) | `{ "grade": "A"–"F" or "N/A", "text": "..." }`: the text of the management summary, written by the scanner in the language of the file and graded by the rating. The renderer shows `text` in the report and in the dashboard and builds nothing of its own; without it the summary has no text. |
| `reportContent` | object | no (3.4) | The texts of the scanner that are not findings: `subject` (line above the title on the cover and in the dashboard), `claim` (cover, without the final period), `closing` (third line of the closing page), `method` (`title`, `steps[]` `{title, text}`, `scale[]` `{status, text}` with the statuses `pass`, `warn`, `fail`, `accepted`, `partial`, `notAssessable`, `notApplicable`, `notes[]`, `identifiers[]` `{id, meaning}`, `identifierNotes[]`), `collectiveNotes[]` `{ids, text}`, `planNote` (under the action plan), the names of the run (`profile`, `badge`, `mode`, `filePrefix` for the files exported from the dashboard), the leads `areasLead` and `planLead`, `manualReviewLead` and `attackPaths` (`title`, `lead`, `target`, `broadEntry`, `none`, `notRun`). The renderer shows them as written and adds only its own notes (technical appendix, confidentiality). A file of layout 3.3 or older gets the texts the renderer showed before; a file of 3.4 or later without the block gets none. See [`docs/scanner-json-format.md`](docs/scanner-json-format.md), section 2a. |

## `metadata`

| Key | Type | Required | Used for |
| --- | --- | --- | --- |
| `schemaVersion` | string | **yes** | Version check (`"3.0"`, `"3.1"`, `"3.2"`, `"3.3"` or `"3.4"`). From `"3.1"` on, `mitigationSteps` are written for the outcome (see `findings[]`). |
| `tool` | object | **yes** | Who made the file, as the scanner writes it. `tool.product` (string, optional, 3.3): the name of the whole project, for example `r-tec Security Scanner`; it is printed on the cover before the tool name (`r-tec Security Scanner · AD-Security Scanner`) and handed to the dashboard. `tool.name` (string, optional): the tool, for example `AD-Security Scanner`; on the cover and in the version line. `tool.version` (string, optional): the version of the project as `vMAJOR.MINOR.PATCH`, for example `v0.9.0`, in the version line (`AD-Security Scanner v0.9.0`); the renderer prints it as written, without it `unknown`. An older file has `name` `AD-Security-Scanner`, no `product` and a version without `v`; it is shown as it is. |
| `reportTitle` | string | no (3.2) | **The title of the documents**: window title, cover, footer, closing page, appendix and dashboard (for example `AD Security Advanced Check`). Default for an older file: `profileTitle`. |
| `profile` | string | no | `"basic"` is Basic, anything else is Advanced. |
| `profileTitle` | string | no | Name of the profile; the title of the documents for a file without `reportTitle`. Default: "Basic AD Security Check" or "Advanced AD Security Check". |
| `domain` | string | no | Domain on the cover; also the default customer name. |
| `completedAt` | string (ISO 8601) | no | Date of the assessment. Default: the time of rendering. |
| `language` | string | no | `en` or `de`. Default `en`. |
| `simulation` | boolean | no | `true` marks the documents as built from simulated data. |
| `passiveMode` | boolean | no | `true` is stated in the method chapter. |
| `collectionWarnings` | string[] | no | What the scanner could not read; shown in the report. |

```json
"metadata": {
  "schemaVersion": "3.4",
  "tool": { "product": "r-tec Security Scanner", "name": "AD-Security Scanner", "version": "v0.9.0" },
  "profile": "basic",
  "profileTitle": "Basic AD Security Check",
  "domain": "lab.local",
  "completedAt": "2026-11-18T21:55:09.7409916+00:00",
  "language": "en",
  "simulation": true,
  "passiveMode": false,
  "collectionWarnings": []
}
```

## `posture`

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `index` | integer 0-100 | no (0) | The posture index. |
| `grade` | string | no (`"N/A"`) | `A` (>= 90), `B` (>= 80), `C` (>= 70), `D` (>= 50), `F`; `"N/A"` when too little could be assessed. With `N/A` the documents show no index. |
| `coverage` | integer 0-100 | no (0) | Share of the checks that could be assessed, in percent. |

```json
"posture": { "index": 11, "grade": "F", "coverage": 100 }
```

## `auditAreas[]`

One entry per audit area of the profile. The order of the array does not matter; `order` sorts them.

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `id` | string | no | Id of the area, for example `PG01`. A finding refers to it with `auditArea`. |
| `order` | integer | no | Sort order (`1` to `13`). |
| `title` | `{de, en}` | **yes** | Full title. |
| `summary` | `{de, en}` | **yes** | One sentence on what the area covers. |
| `shortTitle` | `{de, en}` | no | Short title for charts and tabs. Default: `title`. |
| `profiles` | string[] | no | `["basic", "advanced"]` or `["advanced"]`: the profiles the area belongs to. |
| `status` | string | no (`"na"`) | `pass`, `warn`, `fail` or `na`; sets the colour. |
| `index` | integer or `null` | no | Index of the area; `null` when it could not be assessed. |
| `checks`, `assessed`, `passed`, `failed`, `warnings`, `accepted`, `notAssessed` | integer | no (0) | Counters of the area. |
| `checkIds` | string[] | no | Ids of the findings in the area. |
| `manualReview` | `{de, en}[]` | no | Points a tool cannot decide; shown as the checklist "manual review". |

```json
{
  "id": "PG01",
  "order": 1,
  "title":      { "de": "Domänen-, Gesamtstruktur- und Vertrauenskonfiguration", "en": "Domain, forest and trust configuration" },
  "shortTitle": { "de": "Domäne & Trusts", "en": "Domain & trusts" },
  "summary":    { "de": "Funktionsebenen sowie ...", "en": "Functional levels as well as ..." },
  "profiles": ["basic", "advanced"],
  "status": "fail",
  "index": 15,
  "checks": 14, "assessed": 14, "passed": 0, "failed": 9, "warnings": 5, "accepted": 0, "notAssessed": 0,
  "checkIds": ["PC-KRB-003", "CP-AD-071"],
  "manualReview": [ { "de": "Fachliche Notwendigkeit ...", "en": "Confirm the business need ..." } ]
}
```

## `actionPlan`

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `indexNow` | integer | no (0) | Index before any work package. |
| `phases` | array | **yes** | Phases in the order of execution. |

`phases[]`:

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `number` | integer | no | Number of the phase. |
| `title` | string | no | For example "Now: close the paths to domain takeover". |
| `when` | string | no | Time frame, for example "this week". |
| `indexAfter` | integer | no | Index after the phase. |
| `packages` | array | **yes** | The work packages of the phase. |

`phases[].packages[]`:

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `id` | string | no | Id of the package. |
| `title`, `goal`, `owner` | string | no | What, why, and which team. |
| `effort` | string | no | `quick` (hours to days), `medium` (days to weeks); anything else is read as `project` (weeks to months). |
| `failed`, `warnings`, `objects` | integer | no | Counters of the package. |
| `indexBefore`, `indexAfter` | integer | no | Index before and after the package. |
| `findings` | string[] | no | Ids of the findings in the package. |

```json
"actionPlan": {
  "indexNow": 11,
  "phases": [{
    "number": 1,
    "title": "Now: close the paths to domain takeover",
    "when": "this week",
    "indexAfter": 33,
    "packages": [{
      "id": "secrets", "title": "Remove stored passwords", "goal": "...", "owner": "Active Directory and Group Policy team",
      "effort": "quick", "failed": 4, "warnings": 0, "objects": 7, "indexBefore": 11, "indexAfter": 17,
      "findings": ["PC-ACC-004", "CP-AD-130"]
    }]
  }]
}
```

## `findings[]`

One entry per executed check, also for checks that passed. All texts are in the language of the file.

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `id` | string | no | Id of the check, for example `PC-KRB-003`. Must be unique; the action plan and the audit areas refer to it. |
| `title` | string | no | Title of the finding. |
| `category` | string | no | Category (for the filter of the dashboard). |
| `severity` | string | no (`Low`) | `Low`, `Medium`, `High` or `Critical`. |
| `outcome` | string | no (`Error`) | `Pass`, `Warning`, `Fail`, `NotApplicable`, `Error` or `Accepted`. Together with `assessment` it gives the display status (below). |
| `assessment` | string | no (derived) | Layout 3.1: how far the check could be assessed: `complete`, `partial`, `notReadable` (data not readable or not collected) or `notPresent` (the checked component is not present). Compared case-insensitively; missing or unknown: `notReadable` for the outcome `NotApplicable`, else `complete`. |
| `auditArea` | string | no | Id of the primary audit area (`PG01`...). |
| `auditAreas` | string[] | no | All related areas. |
| `postureWeight` | number | no (0) | Weight in the index. |
| `cvssScore` | number | no (0) | CVSS v3.1 base score. Not rated (greyed out, not exported) for the display statuses `partial`, `na` and `nr`. |
| `affectedCount` | integer | no (0) | Number of affected objects. |
| `summary` | string | no | What was found in this run. |
| `riskAndImpact` | string | no | Risk and impact ("Risiko und Auswirkung"). Markdown. When blank, see "Risk section" below. |
| `collectionNote` | string | no | Layout 3.1: how the scanner collected the data and the limits of the check ("Hinweis zur Erhebung" / "Collection note"). Markdown. Shown in every finding view directly after the risk section, only when not blank. |
| `extendedDescription` | string | no | Extended description of the check; the risk section falls back to it in files with a `collectionNote`. |
| `mitigationGuidance` | string | no | General remediation ("Maßnahmen"). Markdown. |
| `mitigationSteps` | string | no | Remediation for this environment ("Empfehlung"). Light Markdown: paragraphs separated by a blank line and `**bold**`, for example `"Zustand beibehalten und Änderungen überwachen.\n\n**Bei Abweichung:** …"`. From layout 3.1 on written for the outcome, so it is shown for passed checks as well. |
| `technicalBackground` | string | no | Technical background. In files without `collectionNote` (layout 3.0) the risk section falls back to it. |
| `details` | string[] | no | One line per affected object; listed when there is no `table`. Kept in 3.1 files for compatibility. |
| `table` | object | no | Layout 3.1: the affected objects as a table, `{ "columns": ["Konto", "Kontotyp"], "rows": [["dort0", "Benutzer"]] }`. Column titles are in the language of the file; cells are strings (numbers are shown as text). When present, the documents show this table instead of `details`; every row is cut or padded to the number of columns. Without `columns` it is ignored. |
| `referenceUrl` | string | no | Best-practice reference. |
| `additionalReferences` | string[] | no | More URLs. |
| `mitreAttackTechniques` | string[] | no | For example `T1558.003`. |
| `data` | object or `null` | no | Structured extra data. Only `data.attackPaths` of the check `PC-PATH-001` is read (below). |

Unknown values of `severity` are read as `Low`, unknown values of `outcome` as `Error`.

### Display status

The documents show one of seven statuses per finding. The assessment wins over the outcome:

| Status | German | English | When |
| --- | --- | --- | --- |
| `fail` | Nicht erfüllt | Not met | `assessment` complete and `outcome` `Fail` |
| `warn` | Teilweise erfüllt | Partly met | `assessment` complete and `outcome` `Warning` |
| `partial` | Teilweise bewertet | Partly assessed | `assessment` `partial`, whatever the outcome |
| `acc` | Risiko akzeptiert | Risk accepted | `assessment` complete and `outcome` `Accepted` |
| `na` | Nicht bewertbar | Not assessable | `assessment` `notReadable` (also derived for `NotApplicable` in 3.0 files), or the outcome `Error` |
| `nr` | Nicht zutreffend | Not applicable | `assessment` `notPresent` |
| `pass` | Erfüllt | Met | `assessment` complete and `outcome` `Pass` |

Every list is sorted in this order (then by severity). Only `fail` and `warn` are open findings: they count as findings, by severity
("Offene Befunde nach Schwere", critical findings) and in the top findings. For `partial`, `na` and `nr` severity and CVSS are not rated:
the detail views show them greyed out with "nicht gewertet" / "not rated", lists and exports leave them out. A `partial` check with the
outcome `Fail` or `Warning` still lists its affected objects and remediation and goes into the technical appendix. The index and the
grade are not computed by the renderer; they come from `posture`. The counters of the audit areas are taken from the findings of the
area (`checkIds`), so that `partial` and `nr` are counted; when an id of `checkIds` has no finding, the counters of the area are used.

### Risk section

The risk section ("Risiko und Auswirkung", "Risiko bei Abweichung" for a passed check) shows `riskAndImpact`. When it is blank:

| File | Fallback |
| --- | --- |
| no `collectionNote` (layout 3.0) | `technicalBackground` |
| with `collectionNote` | `extendedDescription`; `technicalBackground` is methodology there and is never shown as risk |

When the fallback is blank too, the risk section is left out.

### Collective notes

From layout 3.4 on the scanner writes the collective notes (`reportContent.collectiveNotes[]`: `{ "ids": [...], "text": "..." }`): one note for
checks that could not be assessed for the same reason, for example "Hinweis: Die Prüfungen PC-GPB-301 bis PC-GPB-308 (CIS Windows 11) konnten
nicht bewertet werden: …". The documents show the note above the group, and the members stand together; the findings stay separate. For a file
of layout 3.3 or older the renderer builds them itself: two or more checks `PC-GPB-3xx` (CIS Microsoft Windows 11 Enterprise Benchmark) that
are not assessable (`na`) with the same `summary` (`adsr_report/rendering/content.py`).

```json
{
  "id": "DC001",
  "title": "Domain Controller Replication Status",
  "category": "Domain Controller Health",
  "auditArea": "PG06",
  "auditAreas": ["PG06", "PG12"],
  "severity": "Medium",
  "outcome": "Warning",
  "postureWeight": 5.0,
  "cvssScore": 5.0,
  "affectedCount": 1,
  "summary": "Replication issues found on 1 of 2 domain controllers.",
  "riskAndImpact": "- **Security impact:** ...",
  "mitigationGuidance": "1. **Baseline and monitor replication** ...",
  "mitigationSteps": "Check the replication partners with repadmin ...",
  "technicalBackground": "Active Directory relies on multi-master replication ...",
  "details": ["DC02: replication error detected (last success more than 12 hours ago)"],
  "referenceUrl": "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/...",
  "additionalReferences": [],
  "mitreAttackTechniques": [],
  "data": null
}
```

A finding of layout 3.1 with the new fields:

```json
{
  "id": "CP-AD-119",
  "title": "Organisationseinheiten nicht vor versehentlichem Löschen geschützt",
  "auditArea": "PG12",
  "severity": "Low",
  "outcome": "Fail",
  "assessment": "complete",
  "summary": "2 von 5 Organisationseinheiten sind nicht vor versehentlichem Löschen geschützt.",
  "riskAndImpact": "",
  "extendedDescription": "Das Löschen einer Organisationseinheit löscht alles darunter ...",
  "collectionNote": "Gelesen wurden die eigenen Berechtigungen jeder OU über LDAP ...",
  "mitigationSteps": "Den Schutz vor versehentlichem Löschen aktivieren.\n\n**Bei neuen OUs:** den Schutz beim Anlegen setzen.",
  "details": ["OU=Labor,DC=example,DC=invalid", "OU=Archiv,DC=example,DC=invalid"],
  "table": {
    "columns": ["OU", "Distinguished Name", "Schutz"],
    "rows": [["Labor", "OU=Labor,DC=example,DC=invalid", "Nein"], ["Archiv", "OU=Archiv,DC=example,DC=invalid", "Nein"]]
  }
}
```

### Attack paths (`data.attackPaths`)

The finding with `id` **`PC-PATH-001`** may carry attack paths to Tier 0. They are drawn in the report and in the "attack paths" tab of the
dashboard.

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `entry` | string | no | Where the path starts, for example `Domain Users`. An entry whose sAMAccountName starts with `MSOL_` or `Sync_` (case-insensitive; also as `DOMAIN\name`, `name@domain` or `CN=name,...`) is taken as the Microsoft Entra Connect account. |
| `entryKind` | string | no | `broad` (every account), `group`, `user`, `computer`; anything else is "principal". |
| `length` | integer | no | Number of steps. |
| `exposedUsers` | integer | no | Users that reach the entry through membership (not shown for `broad`). |
| `steps` | array | **yes** | The steps in order. |

`steps[]`: `from`, `fromKind`, `relation` (text, in the language of the file), `to`, `toKind` (all strings). A `toKind` of `tier0` is drawn as
"Tier 0" instead of the name.

The management summary derives from the paths who can take over the domain: with at least one path of `entryKind` `broad` "an attacker
with an ordinary user account"; else, when an entry is the Entra Connect account, "an attacker who controls the Entra Connect account or a
privileged account"; else "an attacker who controls the entry account of an attack path or a privileged account"; without paths (or
without the check, as in the Basic profile) it makes no such claim.

```json
"data": {
  "attackPaths": [{
    "entry": "Domain Users", "entryKind": "broad", "length": 2, "exposedUsers": 18,
    "steps": [
      { "from": "Domain Users", "fromKind": "broad",  "relation": "GenericWrite on the object", "to": "OU=Servers", "toKind": "object" },
      { "from": "OU=Servers",   "fromKind": "object", "relation": "contains protected accounts", "to": "Tier 0 (control of the domain)", "toKind": "tier0" }
    ]
  }]
}
```

## Minimal file

The smallest file the renderer accepts (it renders an empty report):

```json
{
  "metadata": { "schemaVersion": "3.0", "tool": {} },
  "posture": {},
  "auditAreas": [],
  "actionPlan": { "phases": [] },
  "findings": []
}
```

## Errors

| Message | Cause |
| --- | --- |
| `... is not valid JSON` | The file cannot be parsed. |
| `The file has no 'metadata' and 'findings'` | The top level is not an object with these two keys. |
| `The findings file has the layout version X; this renderer reads version 3.x` | `metadata.schemaVersion` has another major version or is missing. Create the file again with a matching scanner. |
| `... is not a findings file of the r-tec Security Scanner: ...` | A required key is missing (`tool`, `posture`, `auditAreas`, `actionPlan`, `phases`, `packages`, `title` or `summary` of an area, `steps` of an attack path). |

All errors end the run with exit code 1.
