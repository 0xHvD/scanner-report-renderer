# The findings file: the contract between scanner and renderer

This page is about the file of the AD-Security-Scanner Basic or Advanced. The file of the local baseline scanner (one computer, one baseline) has its own
contract: [`baseline-findings-contract.md`](baseline-findings-contract.md); the renderer tells the two apart.

The renderer reads **only** the findings file (`*-Findings.json`) of the AD-Security-Scanner Basic or Advanced. It does not reference any
scanner code. The authoritative description is the JSON schema in the scanner repository (`docs/schema/findings.schema.json`); this page
lists what the renderer uses. The details are in [`Schema.md`](../Schema.md).

* **Layout version:** `metadata.schemaVersion` must be `3.x`; `3.0` and `3.1` are read. Another major version is refused with a message; new
  optional fields in 3.x do not break the renderer. Layout 3.1 adds the optional `findings[]` fields `assessment`, `collectionNote` and
  `table`; a 3.0 file without them is read as before.
* **Language:** `metadata.language` (`en` or `de`). All texts are already in that language; the renderer translates nothing except its own
  labels, which exist in both languages. The documents have the language of the file.
* **Used fields:**
  `metadata` (`schemaVersion`, `profile`, `profileTitle`, `domain`, `completedAt`, `tool.version`, `simulation`, `passiveMode`, `collectionWarnings`, `language`),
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
