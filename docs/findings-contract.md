# The findings file: the contract between scanner and renderer

The renderer reads **only** the findings file (`*-Findings.json`) of the AD-Security-Scanner Basic or Advanced. It does not reference any
scanner code. The authoritative description is the JSON schema in the scanner repository (`docs/schema/findings.schema.json`); this page
lists what the renderer uses.

* **Layout version:** `metadata.schemaVersion` must be `3.x`. Another major version is refused with a message; new optional fields in 3.x do not
  break the renderer.
* **Language:** `metadata.language` (`en` or `de`). All texts are already in that language; the renderer translates nothing except its own
  labels, which exist in both languages. The documents have the language of the file.
* **Used fields:**
  `metadata` (`profile`, `profileTitle`, `domain`, `completedAt`, `tool.version`, `simulation`, `passiveMode`, `collectionWarnings`, `language`),
  `posture` (`index`, `grade`, `coverage`),
  `auditAreas[]` (`id`, `order`, `title`, `shortTitle`, `summary`, `profiles`, `status`, `index`, counters, `checkIds`, `manualReview`),
  `actionPlan` (`indexNow`, `phases[].packages[]`),
  `findings[]` (`id`, `title`, `category`, `auditArea`, `auditAreas`, `severity`, `outcome`, `postureWeight`, `cvssScore`, `affectedCount`, `summary`,
  `riskAndImpact`, `mitigationGuidance`, `mitigationSteps`, `technicalBackground`, `details`, `referenceUrl`, `additionalReferences`,
  `mitreAttackTechniques`, `data.attackPaths` of the check `PC-PATH-001`).
* The customer name and the author are not part of the file; they are options of the renderer (`--customer`, `--author`).
