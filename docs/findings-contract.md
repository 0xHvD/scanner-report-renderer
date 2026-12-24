# The findings file: the contract between scanner and renderer

This page is about the file of the AD-Security Scanner, Basic or Advanced. The file of the local Baseline-Security Scanner (one computer, one baseline) has its own
contract: [`baseline-findings-contract.md`](baseline-findings-contract.md); the renderer tells the two apart.

The renderer reads **only** the findings file (`*-Findings.json`) of the AD-Security Scanner, Basic or Advanced. It does not reference any
scanner code. The authoritative description of layout 3.x is the legacy schema of every scanner, `docs/schema/findings-legacy.schema.json` in the scanner repository
(copy: [`findings-legacy.schema.json`](../adsr_report/resources/findings-legacy.schema.json); the file of the AD-Security Scanner is `$defs/findingsDocument` with the rules
`$defs/adSecurityScanner`); this page lists what the renderer uses. The renderer checks a file of layout 3.4 or later against the schema and warns about every
departure on stderr; the documents are written anyway. The details are in [`Schema.md`](../Schema.md).

* **Layout version:** `metadata.schemaVersion` must be `3.x`; `3.0`, `3.1`, `3.2`, `3.3` and `3.4` are read. Another major version is refused with a message; new
  optional fields in 3.x do not break the renderer. Layout 3.1 adds the optional `findings[]` fields `assessment`, `collectionNote` and
  `table`; layout 3.2 adds `managementSummary` and `metadata.reportTitle`; layout 3.3 changes `metadata.tool` to `product` (r-tec Security Scanner), `name` (AD-Security Scanner) and `version` (`vMAJOR.MINOR.PATCH`). The renderer shows all three as written and builds none of them. Layout 3.4 adds `reportContent`: the texts of the scanner for the cover (`subject`, `claim`), the closing page (`closing`), the method chapter (`method`: `title`, `steps`, `scale`, `notes`, `identifiers`, `identifierNotes`), the `collectiveNotes`, the `planNote` under the action plan, the names of the run (`profile`, `badge`, `mode`, `filePrefix`), the leads `areasLead`, `planLead` and `manualReviewLead`, and the texts of the attack paths (`attackPaths`). The renderer has no name, title or text of the scanner of its own. A file of an older layout without them is read as before; a file of an older layout gets the texts the renderer showed before 3.4, a file of 3.4 or later without `reportContent` gets none (see [`scanner-json-format.md`](scanner-json-format.md), section 2a).
* **Text and title are the scanner's:** the management summary (`managementSummary.text`, graded by the grade) and the title of the documents
  (`metadata.reportTitle`) are written into the file by the scanner. The renderer builds no wording and no title of its own; a file without a summary shows none, a file
  without a title shows `profileTitle`.
* **Language:** `metadata.language` (`en` or `de`). All texts are already in that language; the renderer translates nothing except its own
  labels, which exist in both languages. The documents have the language of the file.
* **Used fields:**
  `reportContent` (`subject`, `claim`, `closing`, `method`, `collectiveNotes`, `planNote`, `profile`, `badge`, `mode`, `filePrefix`, `areasLead`, `planLead`, `manualReviewLead`, `attackPaths`),
  `metadata` (`schemaVersion`, `reportTitle`, `profile`, `profileTitle`, `domain`, `completedAt`, `tool.product`, `tool.name`, `tool.version`, `simulation`, `passiveMode`, `collectionWarnings`, `language`),
  `managementSummary` (`text`),
  `posture` (`index`, `grade`, `coverage`),
  `auditAreas[]` (`id`, `order`, `title`, `shortTitle`, `summary`, `profiles`, `status`, `index`, counters, `checkIds`, `manualReview`),
  `actionPlan` (`indexNow`, `phases[].packages[]`),
  `findings[]` (`id`, `title`, `category`, `auditArea`, `auditAreas`, `severity`, `outcome`, `assessment`, `postureWeight`, `cvssScore`, `affectedCount`,
  `summary`, `riskAndImpact`, `collectionNote`, `extendedDescription`, `mitigationGuidance`, `mitigationSteps`, `technicalBackground`, `details`, `table`,
  `referenceUrl`, `additionalReferences`, `mitreAttackTechniques`, `data.attackPaths` of the check `PC-PATH-001`).
* **Display status:** outcome and assessment give one of `fail` (Nicht erfüllt / Not met), `warn` (Teilweise erfüllt / Partly met), `partial`
  (Teilweise bewertet / Partly assessed), `acc` (Risiko akzeptiert / Risk accepted), `na` (Nicht bewertbar / Not assessable), `nr`
  (Nicht zutreffend / Not applicable) and `pass` (Erfüllt / Met), sorted in this order. A missing `assessment` is `notReadable` for the
  outcome `NotApplicable`, else `complete`. Only `fail` and `warn` count as open findings and by severity; `partial`, `na` and `nr` have no
  rated severity or CVSS score.
* **Computed by the scanner, not by the renderer:** the index, the grade, the coverage and the index of the action plan.
* The customer name and the author are not part of the file; they are options of the renderer (`--customer`, `--author`).
