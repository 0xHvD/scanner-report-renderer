# Schema of the findings file

The report renderer reads **one** input: the findings file (`*-Findings.json`) of the AD-Security-Scanner Basic or Advanced. This page
describes how that file has to look so that the renderer can read it. It is derived from the reader
([`FindingsReader.cs`](src/ADSecurityScanner.Report/Model/FindingsReader.cs)) and the model
([`ScanModel.cs`](src/ADSecurityScanner.Report/Model/ScanModel.cs)); the complete schema, including fields the renderer ignores, is
`docs/schema/findings.schema.json` in the scanner repository. A short summary is in [`docs/findings-contract.md`](docs/findings-contract.md),
and complete files are in [`example/`](example/).

## Rules that apply to the whole file

| Rule | Meaning |
| --- | --- |
| Layout version | `metadata.schemaVersion` must be `3.x` (for example `"3.0"`). Another major version is refused (exit code 1). New optional fields in 3.x are ignored. |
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
  "findings":   [ ]
}
```

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `metadata` | object | **yes** | Which run produced the file. |
| `posture` | object | **yes** | The overall score. |
| `auditAreas` | array | **yes** | The 13 (Advanced) or 6 (Basic) audit areas with their result. |
| `actionPlan` | object | **yes** | The work packages in phases. |
| `findings` | array | **yes** | One entry per executed check. |

## `metadata`

| Key | Type | Required | Used for |
| --- | --- | --- | --- |
| `schemaVersion` | string | **yes** | Version check (`"3.0"`). |
| `tool` | object | **yes** | `tool.version` (string, optional) is printed in the footer; without it `unknown`. |
| `profile` | string | no | `"basic"` is Basic, anything else is Advanced. |
| `profileTitle` | string | no | Name on the cover. Default: "Basic AD Security Check" or "Advanced AD Security Check". |
| `domain` | string | no | Domain on the cover; also the default customer name. |
| `completedAt` | string (ISO 8601) | no | Date of the assessment. Default: the time of rendering. |
| `language` | string | no | `en` or `de`. Default `en`. |
| `simulation` | boolean | no | `true` marks the documents as built from simulated data. |
| `passiveMode` | boolean | no | `true` is stated in the method chapter. |
| `collectionWarnings` | string[] | no | What the scanner could not read; shown in the report. |

```json
"metadata": {
  "schemaVersion": "3.0",
  "tool": { "name": "AD-Security-Scanner", "version": "1.0.0" },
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
| `outcome` | string | no (`Error`) | `Pass`, `Warning`, `Fail`, `NotApplicable`, `Error` or `Accepted`. Only `Fail` and `Warning` are open findings and go into the appendix. |
| `auditArea` | string | no | Id of the primary audit area (`PG01`...). |
| `auditAreas` | string[] | no | All related areas. |
| `postureWeight` | number | no (0) | Weight in the index. |
| `cvssScore` | number | no (0) | CVSS v3.1 base score. |
| `affectedCount` | integer | no (0) | Number of affected objects. |
| `summary` | string | no | What was found in this run. |
| `riskAndImpact` | string | no | Risk and impact. Markdown. |
| `mitigationGuidance` | string | no | General remediation. Markdown. |
| `mitigationSteps` | string | no | Remediation for this environment. |
| `technicalBackground` | string | no | Technical background. |
| `details` | string[] | no | One line per affected object; listed in the appendix. |
| `referenceUrl` | string | no | Best-practice reference. |
| `additionalReferences` | string[] | no | More URLs. |
| `mitreAttackTechniques` | string[] | no | For example `T1558.003`. |
| `data` | object or `null` | no | Structured extra data. Only `data.attackPaths` of the check `PC-PATH-001` is read (below). |

Unknown values of `severity` are read as `Low`, unknown values of `outcome` as `Error`.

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

### Attack paths (`data.attackPaths`)

The finding with `id` **`PC-PATH-001`** may carry attack paths to Tier 0. They are drawn in the report and in the "attack paths" tab of the
dashboard.

| Key | Type | Required | Content |
| --- | --- | --- | --- |
| `entry` | string | no | Where the path starts, for example `Domain Users`. |
| `entryKind` | string | no | `broad` (every account), `group`, `user`, `computer`; anything else is "principal". |
| `length` | integer | no | Number of steps. |
| `exposedUsers` | integer | no | Users that reach the entry through membership (not shown for `broad`). |
| `steps` | array | **yes** | The steps in order. |

`steps[]`: `from`, `fromKind`, `relation` (text, in the language of the file), `to`, `toKind` (all strings). A `toKind` of `tier0` is drawn as
"Tier 0" instead of the name.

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
| `... is not a findings file of the AD-Security-Scanner: ...` | A required key is missing (`tool`, `posture`, `auditAreas`, `actionPlan`, `phases`, `packages`, `title` or `summary` of an area, `steps` of an attack path). |

All errors end the run with exit code 1.
