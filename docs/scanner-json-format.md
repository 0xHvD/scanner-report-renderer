# Findings-JSON für den r-tec Security Renderer: Format für Scanner

Wer einen Scanner baut, dessen Ergebnis als **Bericht, Anhang und Dashboard** erscheinen soll, schreibt eine JSON-Datei in diesem Format. Der Renderer
liest nur diese Datei. Stand: Layout **3.4** (Befund-Scanner) und **1.4** (Baseline-Scanner). Alles hier ist aus dem Reader des Renderers abgeleitet und
mit den Beispielen unten gegen ihn geprüft (`python -m adsr_report <datei>` erzeugt alle drei Dokumente).

## 1. Grundregeln

* **Eine Datei = ein Lauf**, UTF-8, Name `<name>-Findings.json`. Die Dokumente heißen `<name>-Report.html`, `-Appendix.html` (de: `-Anhang.html`) und `-Dashboard.html`.
* **Zwei Dokumentarten**, der Renderer erkennt sie am Inhalt: **A** hat `findings` (Prüfungen mit Ergebnis), **B** hat `baselines` und kein `findings` (ein Rechner gegen
  eine Referenz-Baseline).
* **Ein Schema für alle Scanner:** [`findings-legacy.schema.json`](../adsr_report/resources/findings-legacy.schema.json) (JSON Schema 2020-12). Es beschreibt beide Arten
  (`$defs/findingsDocument` = A, `$defs/baselineDocument` = B), die gemeinsamen Teile (`tool`, `reportTitle`, `managementSummary`, `methodStep`, `identifierRow` …)
  und die Regeln jedes Scanners, ausgewählt über `metadata.tool.name` (`adSecurityScanner`, `baselineSecurityScanner`: Profilnamen, Dateipräfix, Kennungen).
  Ein neuer Scanner schreibt eine der beiden Arten und trägt seine Regeln als eigenen Eintrag in `$defs` und `allOf` ein. Der Renderer prüft jede Datei ab
  Layout 3.4 / 1.4 dagegen und meldet Abweichungen als `[WARN]` mit JSON-Pfad; die Dokumente entstehen trotzdem. `metadata.tool.product` ist in jeder Datei
  `r-tec Security Scanner`.
* **Der Scanner liefert alles fertig.** Index, Note, Zähler, Management-Summary-Text, Titel, die Texte des Deckblatts und der Methodik (`reportContent`, Abschnitt 2a) und alle übrigen Texte stehen in der Datei, und zwar in **einer Sprache**
  (`metadata.language`: `en` oder `de`). Der Renderer rechnet und formuliert nichts, er übersetzt nur seine eigenen Beschriftungen und leitet aus
  `outcome` und `assessment` den Anzeigestatus ab.
* **Pflicht** heißt: fehlt der Schlüssel, bricht der Renderer mit Exit-Code 1 ab. **Empf.** (empfohlen) heißt: technisch optional, ohne ihn ist Bericht oder Dashboard
  leer oder zeigt einen Standardwert. **Nein** bekommt den Standard (`""`, `0`, `[]`, `false`). Unbekannte Felder werden ignoriert, `severity` und `outcome` sind
  nicht von der Schreibweise abhängig.
* **Version:** `metadata.schemaVersion` = `"MAJOR.MINOR"`; Typ A liest Major `3`, Typ B Major `1`. Neue optionale Felder erhöhen nur die Minor-Version; eine andere Major-Version wird abgelehnt.
* **Ganzzahlfelder** (Typ A: `index`, `coverage`, Zähler, `affectedCount` …) müssen ganzzahlig sein: `55`, nicht `55.0`. Das wird sonst als Fehler gemeldet.
* **Nicht in der Datei:** Kunde und Autor. Sie sind Optionen des Renderers (`--customer`, `--author`); Standard-Kunde ist `metadata.domain` (A) bzw. der Rechnername (B).
* Texte dürfen leichtes Markdown tragen, wo es unten steht: Absätze durch Leerzeile, `**fett**`, Listen mit `- `.

## 2. Kopf `metadata` (beide Arten)

| Feld | Pflicht | Inhalt |
| --- | --- | --- |
| `schemaVersion` | **ja** | `"3.4"` (A) oder `"1.4"` (B) |
| `tool` | **ja** (A: Objekt muss da sein, `{}` genügt) | wer die Datei schrieb |
| `tool.product` | empf. | Name der Produktfamilie, laut Schema in jeder Datei `r-tec Security Scanner`; steht auf dem Deckblatt vor dem Toolnamen |
| `tool.name` | empf. | das Tool, z. B. `AD-Security Scanner` |
| `tool.version` | empf. | `vMAJOR.MINOR.PATCH`, z. B. `v0.9.0`; wird so angezeigt, wie es dasteht (sonst `unknown`) |
| `reportTitle` | empf. | Titel aller Dokumente (Fenster, Deckblatt, Fuß, Dashboard); ohne ihn A: `profileTitle`, B: `tool.name` |
| `language` | empf. | `en` (Standard) oder `de` |
| `completedAt` | empf. | ISO 8601 mit Zeitzone, bis zu 7 Nachkommastellen erlaubt; ohne: die Zeit des Renderns (falsches Prüfdatum) |
| `simulation` | nein | `true` kennzeichnet die Dokumente als Simulation |
| `collectionWarnings` | nein | `string[]`: was nicht gelesen werden konnte; erscheint im Bericht |

```json
"metadata": {
  "schemaVersion": "3.4",
  "reportTitle": "Example Security Check",
  "tool": { "product": "r-tec Security Scanner", "name": "Example Scanner", "version": "v1.2.0" },
  "domain": "example.invalid",
  "completedAt": "2026-11-26T09:30:00+00:00",
  "language": "en"
}
```

## 2a. Texte des Scanners: `reportContent` (beide Arten, ab 3.4 / 1.4)

Alles, was nur für **diesen** Scanner gilt und nicht aus den Befunden folgt, schreibt der Scanner in den Block `reportContent` auf oberster Ebene (neben `metadata`),
in der Sprache der Datei. Der Renderer zeigt die Texte so, wie sie dastehen, und formuliert nichts davon selbst. Jedes Feld ist optional; was fehlt oder leer ist,
lässt der Renderer weg (kein Ersatztext). Eine Datei ab Layout 3.4 / 1.4 **ohne** den Block hat also kein Deckblatt-Motto, keinen Ablauf und keine Kennungstabelle.
Nur Dateien älterer Layouts (bis 3.3 / 1.3) bekommen die Texte, die der Renderer früher fest eingebaut hatte (AD-Security Scanner bzw. Baseline-Security Scanner).

| Feld | Inhalt | wo es erscheint |
| --- | --- | --- |
| `subject` | Thema des Scanners, z. B. `Active Directory Security` | Zeile über dem Titel auf dem Deckblatt (Bericht und Anhang), Seitenleiste des Dashboards |
| `claim` | Motto ohne Schlusspunkt, z. B. `Know where your Active Directory stands` (der Renderer setzt den farbigen Punkt) | Fuß des Deckblatts |
| `closing` | dritte Zeile der Schlussseite nach „Know. Protect.“, z. B. `Your directory.` | Schlussseite |
| `method.title` | Überschrift des Ablaufs, z. B. `How the AD security check is performed` | Methodik (Bericht, Dashboard) |
| `method.steps[]` | `{ title, text }`, in dieser Reihenfolge nummeriert; der letzte Schritt wird hervorgehoben. Zahlen (z. B. „160 automated checks in 13 audit areas“) schreibt der Scanner ein | Methodik |
| `method.scale[]` | `{ status, text }`: was jeder Status bei diesem Scanner bedeutet; die Beschriftung des Status ist die des Renderers. A: `pass`, `warn`, `fail`, `accepted`, `partial`, `notAssessable`, `notApplicable`; B: die Werte von `results[].status` (`Compliant`, `Deviates`, `NotConfigured`, `Accepted`, `Manual`, `NotAssessable`, `NotApplicable`). Ein unbekannter Status wird weggelassen | Bewertungsskala |
| `method.notes[]` | Hinweise zur Interpretation (Index, Note, Ausnahmen, Modus des Laufs …). Der Renderer hängt seine eigenen an: den Verweis auf den technischen Anhang (A, Bericht) und „The results reflect the state at the time of collection and are confidential.“ | Hinweise zur Interpretation |
| `method.identifiers[]` | `{ id, meaning }`: Kennungsfamilien der Prüfungen; sinnvollerweise nur die, die im Lauf vorkommen. Leer: keine Kennungstabelle | Kennungen der Prüfungen / Einstellungen |
| `method.identifierNotes[]` | Hinweise unter der Kennungstabelle (z. B. widersprüchliche Sollwerte zweier Baselines) | unter der Tabelle |
| `collectiveNotes[]` | nur A: `{ ids, text }`: ein Hinweis für mehrere Befunde, die aus demselben Grund nicht bewertet werden konnten. Die Befunde bleiben einzeln; im Bericht stehen sie zusammen, mit dem Hinweis | Kapitel, Dashboard |
| `planNote` | nur A: Hinweis unter dem Maßnahmenplan (z. B. warum der Index trotz Paket gleich bleibt) | Maßnahmenplan |
| `controlsLabel` | nur B: Name des Kontrollrahmens von `results[].controls`, z. B. `CIS Controls v8.1`. Leer: die Kontrollen stehen ohne Beschriftung da | Anhang, Dashboard |
| `profile` | Name des Profils bzw. der Variante, z. B. `Advanced`, `Basic`, `Baseline` | Infobox „Profil“ des Deckblatts |
| `badge` | Kennzeichen in der Seitenleiste des Dashboards, z. B. `Advanced Check` (wird in Großbuchstaben gezeigt) | Dashboard |
| `mode` | wie der Lauf gemacht wurde, z. B. `Live`, `Simulation`, `Passive (LDAP/SYSVOL)`, `Live · administrator` | Infobox „Modus“, Dashboard |
| `filePrefix` | Anfang der Dateinamen, die das Dashboard exportiert (CSV, JSON, XLSX, Markdown, XML, Bewertungen), z. B. `AD-Security-Scanner-Advanced`; danach folgen Kunde und Zeitstempel | Exporte des Dashboards |
| `areasLead` | Einleitung des Kapitels „Prüfgebiete / Bereiche im Überblick“, mit den Zahlen des Laufs | Bericht |
| `planLead` | Einleitung des Maßnahmenplans | Bericht, Dashboard |
| `manualReviewLead` | nur A: was das Werkzeug nicht sehen kann (erster Satz vor den manuellen Prüfpunkten); den Rest (Bewertung im Dashboard) schreibt der Renderer | Dashboard |
| `attackPaths` | nur A: Texte der Angriffspfade zu `data.attackPaths`: `title` (Überschrift, der Renderer hängt die Zahl an), `lead`, `target` (Name des Ziels eines Schritts mit `toKind: tier0`), `broadEntry` (Einstieg, den jedes Konto hat), `none` (kein Pfad gefunden), `notRun` (Analyse nicht Teil des Laufs) | Kapitel, Dashboard |
| `baselineLabel` | nur B: die Baseline, wie Deckblatt und Dashboard sie nennen, z. B. `CIS … Benchmark v4.0.0 · Level 1` | Infobox „Baseline“ |
| `planTitle`, `planTeaser` | nur B: Titel des Maßnahmenplans im Dashboard und Verweis darauf in der Übersicht | Dashboard |
| `implementationLead` | nur B: Einleitung des Kapitels „Umsetzung“ | Bericht, Dashboard |
| `incompleteSourcesNote` | nur B: Warnung, wenn nicht alle Richtlinienquellen lesbar waren (`metadata.policy.complete` false) | Umsetzung |
| `defaultCompliantLabel` | nur B: Status einer Einstellung mit `DefaultCompliant`, z. B. `Met (Windows default)` | überall, wo der Status steht |
| `implementationKinds` | nur B: je Wert von `implementation.kind` (`GroupPolicy`, `LocalPolicy`, `Mdm`, `LocalSetting`, `Default`, `Unknown`) `{ label, text }`. Fehlt ein Eintrag, steht der Schlüssel da | Umsetzung, Einstellungen |
| `basis` | nur B: je Wert von `implementation.basis` der Text („Found in the policy file of the GPO.“ …) | Einstellungen |
| `roles` | nur B: je Wert von `metadata.host.role` der Name | Infobox „Rolle“ |
| `securityPolicy` | nur B: je Wert von `metadata.policy.securityPolicy` (`merged`, `localOnly`, `unavailable`) der Text | Umsetzung |
| `excludedReasons` | nur B: `{ byLevel, byRole, byVersion }`, Grund der nicht aufgeführten Einstellungen | Dashboard „Angaben zum Lauf“ |
| `packages` | nur B: Titel und Ziel `{ title, goal }` je Gruppe der Arbeitspakete: `gpo` und `override` (Titel leer: die Gruppe heißt wie die GPO), die Arten der Umsetzung (`LocalPolicy` …) und `area` (Datei ohne Umsetzung) | Maßnahmenplan |
| `hints` | nur B: `{ key, count, text }[]`, Hinweise zur Umsetzung (nicht gewertet), z. B. wie viele Einstellungen die Baseline nur durch den Windows-Standard erfüllen | Umsetzung |

Bei Art B schreibt der Scanner zusätzlich **`metadata.profileTitle`** (Titel des Laufs im Dashboard, z. B. `Baseline check · CIS Microsoft Windows 11 Enterprise Benchmark v4.0.0`).

Zusätzlich bei Art B (1.4): **`results[].recommendation`**: was für diese Einstellung zu tun ist, vom Scanner aus der Umsetzung formuliert (Gruppenrichtlinie, lokaler Wert, MDM …);
`""`, wenn nichts zu tun ist. Fehlt das Feld (älteres Layout), baut der Renderer die Empfehlung wie bisher selbst.

```json
"reportContent": {
  "subject": "Example Security",
  "claim": "Know where your web servers stand",
  "closing": "Your web servers.",
  "method": {
    "title": "How the example check is performed",
    "steps": [ { "title": "Collection", "text": "Read-only HTTP requests" }, { "title": "Report", "text": "Findings and action plan" } ],
    "scale": [ { "status": "pass", "text": "Requirement fully implemented." }, { "status": "fail", "text": "Requirement not implemented." } ],
    "notes": [ "The index is the share of passed checks." ],
    "identifiers": [ { "id": "X-nnn", "meaning": "Checks of the example scanner" } ],
    "identifierNotes": []
  },
  "collectiveNotes": [],
  "planNote": ""
}
```

## 3. Art A: Befund-Scanner (Layout 3.x)

Oberste Ebene: `metadata`, `posture`, `auditAreas`, `actionPlan`, `findings` (alle **Pflicht**), `managementSummary` und `reportContent` (empf., Abschnitt 2a).

| Block | Felder |
| --- | --- |
| `metadata` (zusätzlich zu 2.) | `domain` (empf., Deckblatt), `profile` (nein: `"basic"` = Basic, alles andere = Advanced), `profileTitle`, `passiveMode` (nein) |
| `managementSummary` | `text` (empf.): der Text der Einschätzung, nach Note abgestuft vom Scanner geschrieben; `grade` ist Zusatzangabe. Ohne den Block gibt es keinen Text. |
| `posture` | `index` 0–100, `grade` `A`–`F` oder `"N/A"` (dann zeigt der Bericht keinen Index), `coverage` 0–100: alle empf. |
| `actionPlan` | `indexNow` (empf.), `phases[]` (**Pflicht**, darf leer sein): `number`, `title`, `when`, `indexAfter` und `packages[]` (**Pflicht**) |
| `phases[].packages[]` | `id`, `title`, `goal`, `owner`, `effort` (`quick` · `medium` · sonst Projekt), `failed`, `warnings`, `objects`, `indexBefore`, `indexAfter`, `findings` (`string[]` mit Befund-IDs) |

**Note aus Index:** A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F. Der Renderer leitet damit die Note je Prüfgebiet aus `index` ab; die Gesamtnote kommt aus `posture.grade`.
Der Scanner sollte dieselbe Skala benutzen.

### `auditAreas[]`: die Kapitel

| Feld | Pflicht | Inhalt |
| --- | --- | --- |
| `id` | empf. | Kennung des Gebiets; Befunde verweisen mit `auditArea` darauf |
| `order` | empf. | Reihenfolge der Kapitel |
| `title`, `summary` | **ja** | `{ "de": "…", "en": "…" }`; die Sprache der Datei muss gefüllt sein, die andere darf `""` sein |
| `shortTitle` | nein | kurzer Titel für Diagramme (Standard: `title`) |
| `status` | empf. | `pass`, `warn`, `fail` oder `na` (Farbe) |
| `index` | empf. | 0–100 oder `null`, wenn nicht bewertbar |
| `checks`, `assessed`, `passed`, `failed`, `warnings`, `accepted`, `notAssessed` | empf. | Zähler; der Renderer zählt aus `checkIds` nach, wenn alle IDs Befunde haben |
| `checkIds` | **de facto ja** | `string[]` mit den IDs der Befunde des Gebiets. **Nur diese erscheinen im Kapitel**; ein Befund, der in keinem Gebiet steht, fehlt im Bericht |
| `manualReview` | nein | `{de,en}[]`: Punkte, die ein Werkzeug nicht entscheiden kann (Checkliste im Dashboard) |

### `findings[]`: eine Prüfung je Eintrag, auch bestandene

| Feld | Pflicht | Inhalt |
| --- | --- | --- |
| `id` | **de facto ja** | eindeutig (Groß-/Kleinschreibung egal); `checkIds` und `packages[].findings` verweisen darauf |
| `title`, `category` | empf. | Titel; Kategorie (Filter im Dashboard) |
| `auditArea` | empf. | `id` des Gebiets; **der Anhang nimmt den Befund nur auf, wenn es mit dem Gebiet übereinstimmt, in dem er in `checkIds` steht** |
| `severity` | empf. | `Low` · `Medium` · `High` · `Critical` (Standard `Low`) |
| `outcome` | empf. | `Pass` · `Warning` · `Fail` · `NotApplicable` · `Error` · `Accepted` (Standard `Error`) |
| `assessment` | empf. | `complete` · `partial` · `notReadable` · `notPresent`; fehlt es: `notReadable` bei `NotApplicable`, sonst `complete` |
| `postureWeight`, `cvssScore` | nein | Gewicht im Index (ordnet Befunde gleicher Schwere in den Listen), CVSS 0–10 (`0` = nicht angezeigt) |
| `affectedCount` | nein | Zahl betroffener Objekte |
| `summary` | empf. | was in diesem Lauf gefunden wurde, ein bis zwei Sätze |
| `riskAndImpact` | empf. | Risiko und Auswirkung (Markdown); leer: der Bericht nimmt `extendedDescription` (mit `collectionNote`) oder `technicalBackground` (ohne) |
| `mitigationGuidance` | empf. | allgemeine Maßnahmen (Markdown) |
| `mitigationSteps` | empf. | Empfehlung für diese Umgebung, auch bei bestandenen Prüfungen (z. B. „Zustand beibehalten“) |
| `collectionNote` | nein | wie die Daten erhoben wurden und wo die Prüfung endet |
| `extendedDescription`, `technicalBackground` | nein | siehe `riskAndImpact` |
| `table` | nein | betroffene Objekte: `{ "columns": ["Host","Port"], "rows": [["web01","443"]] }`; Zellen als Text, Zeilen werden auf die Spaltenzahl gekürzt oder aufgefüllt; ersetzt `details` |
| `details` | nein | `string[]`, eine Zeile je Objekt, wenn es keine `table` gibt |
| `referenceUrl`, `additionalReferences`, `mitreAttackTechniques` | nein | Quellen und ATT&CK-Techniken |
| `data.attackPaths` | nein | nur für den AD-Befund `PC-PATH-001`; andere Scanner lassen es weg |

**Anzeigestatus** (die Bewertung `assessment` schlägt das Ergebnis `outcome`):

| Status | wenn | zählt |
| --- | --- | --- |
| Nicht erfüllt | `complete` + `Fail` | offen, nach Schwere |
| Teilweise erfüllt | `complete` + `Warning` | offen, nach Schwere |
| Teilweise bewertet | `partial`, egal welches Ergebnis | nicht gewertet (Befund mit Objekten bleibt im Anhang) |
| Risiko akzeptiert | `complete` + `Accepted` | nicht offen |
| Nicht bewertbar | `notReadable` oder `Error` | nicht gewertet |
| Nicht zutreffend | `notPresent` | nicht gewertet |
| Erfüllt | `complete` + `Pass` | erfüllt |

```json
{
  "metadata": { "schemaVersion": "3.4", "reportTitle": "Example Security Check",
                "tool": { "product": "r-tec Security Scanner", "name": "Example Scanner", "version": "v1.2.0" },
                "profile": "standard", "domain": "example.invalid", "checksRun": 2,
                "startedAt": "2026-11-26T09:00:00+00:00", "completedAt": "2026-11-26T09:30:00+00:00", "language": "en" },
  "managementSummary": { "grade": "D", "text": "One of two checks failed; the exposed admin interface is the most urgent." },
  "posture": { "index": 55, "grade": "D", "coverage": 100 },
  "auditAreas": [{
    "id": "A1", "order": 1, "status": "fail", "index": 55,
    "title": { "de": "Zugriff", "en": "Access" }, "summary": { "de": "Anmeldung und Rechte", "en": "Sign-in and permissions" },
    "checks": 2, "assessed": 2, "passed": 1, "failed": 1, "warnings": 0, "accepted": 0, "notAssessed": 0,
    "checkIds": ["X-001", "X-002"], "openFindings": ["X-001"], "manualReview": []
  }],
  "actionPlan": { "indexNow": 55, "phases": [{
    "number": 1, "title": "Now", "when": "this week", "indexAfter": 80,
    "packages": [{ "id": "P1", "title": "Close the admin interface", "goal": "No admin access from the internet", "owner": "Platform team",
                   "effort": "quick", "failed": 1, "warnings": 0, "objects": 2, "indexBefore": 55, "indexAfter": 80, "findings": ["X-001"] }]
  }] },
  "findings": [
    { "id": "X-001", "title": "Admin interface reachable from the internet", "category": "Exposure", "auditArea": "A1", "auditAreas": ["A1"],
      "severity": "High", "outcome": "Fail", "assessment": "complete", "postureWeight": 5, "cvssScore": 8.1, "affectedCount": 2,
      "summary": "2 hosts expose /admin.", "riskAndImpact": "Anyone can try to sign in as administrator.",
      "mitigationGuidance": "Restrict /admin to the management network.", "mitigationSteps": "Add an allow list.",
      "details": ["web01:443", "web02:443"], "data": null,
      "table": { "columns": ["Host", "Port"], "rows": [["web01", "443"], ["web02", "443"]] } },
    { "id": "X-002", "title": "TLS 1.0 disabled", "category": "Transport", "auditArea": "A1", "auditAreas": ["A1"],
      "severity": "Low", "outcome": "Pass", "assessment": "complete", "summary": "TLS 1.0 and 1.1 are off.", "details": [], "data": null }
  ]
}
```

## 4. Art B: Baseline-Scanner (Layout 1.x)

Ein Rechner, **eine** Baseline: `baselines[]` hat genau einen Eintrag, sonst Fehler. Oberste Ebene: `metadata`, `baselines` und `reportContent` (empf., Abschnitt 2a).

| Block | Felder |
| --- | --- |
| `metadata` (zusätzlich zu 2.) | `startedAt` (ISO 8601), `host` `{ name, domain, joined, role }` (`role`: `workstation`, `member-server` oder `domain-controller`; `host.name` ist der Standard-Kunde), `os` `{ family, caption, edition, build, architecture }`, `level` (Stufe), `elevated` (mit Administratorrechten gelaufen), `anonymized`, `collectionWarnings`: alle empf. Optional für das Kapitel „Umsetzung“: `policy`, `collectors`, `installedRoles`. |
| `baselines[0]` | `id`, `name`, `source`, `catalogVersion`, `level`, `fitsComputer` (`false` = passt nicht zum Rechner, mit Warnung), `excluded` `{ byLevel, byRole, byVersion }`: empf. |
| `.summary` | die Zahlen, die der Renderer **nur anzeigt**: `total`, `assessed`, `compliant`, `deviates`, `notConfigured`, `defaultCompliant`, `accepted`, `manual`, `notAssessable`, `notApplicable`, `compliancePercent`, `weightedCompliancePercent`, `coverage`, `grade` (`A`–`F`, `"N/A"`), `deviatesBySeverity` `{ high, medium, low }` |
| `.managementSummary` | `{ grade, text }`: der Text, vom Scanner nach Note abgestuft geschrieben (empf.) |
| `.areas[]` | `name`, `assessed`, `compliant`, `deviates`, `compliancePercent`: ein Kapitel je Bereich, der Einstellungen hat |
| `.results[]` | eine Einstellung je Eintrag, siehe unten (Pflicht, darf leer sein) |

**`results[]`:** `id`, `area`, `title`, `severity` (`High` · `Medium` · `Low`, Standard `Low`), `status`, `expected` (Sollwert), `actual` (Istwert), `controls` (`string[]`, z. B. CIS Controls): alle empf.
`area` muss **genau** dem `name` eines Bereichs in `areas[]` entsprechen, sonst erscheint die Einstellung in keinem Kapitel. Optional: `cisId`, `profile`, `note`, `source` `{ collector, path, name, type, note }`,
`recommendation` (was zu tun ist, `""` wenn nichts; ab 1.4), `explanation` `{ title, description, why, impact }`, `implementation` (wie umgesetzt: `kind` = `GroupPolicy` · `LocalPolicy` · `Mdm` · `LocalSetting` · `Default` · `Unknown`; fließt nie in den Index ein).

| `status` | Anzeige | zählt |
| --- | --- | --- |
| `Compliant`, `DefaultCompliant` | erfüllt | erfüllt |
| `Deviates`, `NotConfigured` | Abweichung, nicht konfiguriert | offen, Maßnahme |
| `Accepted`, `Manual`, `NotAssessable`, `NotApplicable` | akzeptiert, von Hand prüfen, nicht bewertbar, nicht zutreffend | nicht gewertet |

```json
{
  "metadata": { "schemaVersion": "1.4", "reportTitle": "Baseline Check",
                "tool": { "product": "r-tec Security Scanner", "name": "Example Baseline Scanner", "version": "v1.2.0" },
                "language": "en", "startedAt": "2026-11-26T09:00:00+00:00", "completedAt": "2026-11-26T09:02:00+00:00",
                "host": { "name": "PC-0815", "domain": "example.invalid", "joined": true, "role": "workstation", "roleSetByUser": false },
                "os": { "release": "win11", "family": "Windows", "caption": "Windows 11 Enterprise", "edition": "Enterprise", "build": "26100", "architecture": "x64" },
                "level": 1, "elevated": true, "simulation": false, "anonymized": false, "collectionWarnings": [],
                "policy": { "readable": true, "domainJoined": true, "securityPolicy": "merged", "complete": true, "mdm": { "enrolled": false },
                            "appliedGpos": [], "localGpo": { "present": false, "settings": 0 }, "localSecurityPolicy": true } },
  "baselines": [{
    "id": "cis-win11", "name": "CIS Microsoft Windows 11 Enterprise Benchmark", "source": "CIS", "catalogVersion": 1, "level": 1,
    "excluded": { "byLevel": 0, "byRole": 0, "byVersion": 0 },
    "summary": { "total": 2, "assessed": 2, "compliant": 1, "deviates": 1, "notConfigured": 0, "defaultCompliant": 0, "accepted": 0, "manual": 0,
                 "notAssessable": 0, "notApplicable": 0, "compliancePercent": 50, "weightedCompliancePercent": 25, "coverage": 100,
                 "grade": "F", "deviatesBySeverity": { "high": 1, "medium": 0, "low": 0 },
                 "byImplementation": { "groupPolicy": 0, "localPolicy": 0, "mdm": 0, "localSetting": 2, "default": 0, "unknown": 0 } },
    "managementSummary": { "grade": "F", "text": "The computer does not follow the baseline: one of two settings deviates." },
    "areas": [{ "name": "Account Policies", "assessed": 2, "compliant": 1, "deviates": 1, "compliancePercent": 50 }],
    "results": [
      { "id": "B-001", "area": "Account Policies", "title": "Minimum password length", "severity": "High", "status": "Deviates",
        "expected": ">= 14", "actual": "8", "controls": [], "recommendation": "Set the minimum password length by Group Policy. Expected: >= 14." },
      { "id": "B-002", "area": "Account Policies", "title": "Password history", "severity": "Low", "status": "Compliant",
        "expected": ">= 24", "actual": "24", "controls": [], "recommendation": "" }
    ]
  }]
}
```

## 5. Vor der Abgabe prüfen

1. Jede Befund-ID (A) steht in **genau einem** `checkIds`, und `auditArea` des Befunds ist die `id` dieses Gebiets. Jeder `results[].area` (B) ist der `name` eines Bereichs.
2. Die IDs in `packages[].findings` gibt es. Die Zähler der Gebiete stimmen mit den Befunden überein.
3. Index, Note, `coverage` und die Summen stimmen mit den Befunden überein; der Renderer prüft sie nicht, er zeigt sie.
4. Alle Texte sind in der Sprache von `metadata.language`; `title` und `summary` der Gebiete tragen `de` und `en`.
5. `python -m adsr_report <datei>` endet mit Exit-Code 0 und erzeugt Bericht, Anhang und Dashboard. Fehler stehen als `[ERROR] …` auf stderr (Exit-Code 1).
6. Auf stderr steht kein `[WARN] … departs from the schema of the findings file`: die Datei folgt dem Schema `findings-legacy.schema.json` (Abschnitt 1). Die Beispiele oben
   enthalten alle Pflichtfelder des Schemas; „empf.“ und „nein“ in den Tabellen sagen nur, was der **Renderer** braucht.

## 6. Was im Renderer bleibt

Das **JSON ist generisch**: die Beispiele oben stammen von keinem r-tec-Scanner und werden vollständig gerendert. Alles, was einen Scanner **benennt oder beschreibt**
(Titel, Thema, Motto, Profil, Kennzeichen, Modus, Dateinamen der Exporte, Methodik, Kennungen, Einleitungen der Kapitel, Angriffspfade, die Bedeutung der Werte von Art B,
Empfehlungen und Hinweise), kommt seit 3.4 / 1.4 aus der Datei (Abschnitt 2a). Im Renderer bleiben nur:

* die **Beschriftungen des Renderers selbst** (Kapitel wie „Management Summary“, „Maßnahmenplan“, „Methodik“, Spalten, Filter, Schaltflächen, die Anzeigestatus und ihre Farben),
  in Deutsch und Englisch;
* die **Beschriftungen der Felder des Formats** (z. B. „Domäne“ für `metadata.domain`, „Prüfgebiet“ für `auditAreas`, „Gruppenrichtlinie“ für `implementation.layer`,
  „Datenquellen“ für `metadata.policy`), weil die Felder Teil des Formats sind;
* die **Firmendaten** (Deckblatt, Schlussseite, Kontakt) aus `adsr_report/resources/branding.json`;
* die **Namen der Dokumente**: `<Name der Befund-Datei ohne -Findings.json>-Report.html`, `-Anhang.html`/`-Appendix.html` und `-Dashboard.html`; den Namen bestimmt also der Scanner
  über den Namen der Befund-Datei;
* die **Kennungen der Exportformate** des Dashboards (`ad-security-scanner/dashboard-export/1` usw.): sie benennen das Format des Renderers, nicht den Scanner, und bleiben
  wegen vorhandener Auswertungen unverändert.

Dateien älterer Layouts (bis 3.3 / 1.3) haben den Block nicht; für sie nimmt der Renderer die Texte, die er früher selbst geschrieben hat
(`legacy_report_content` in `adsr_report/rendering/content.py` und `baseline_content.py`). Diese Texte gelten nur für alte Dateien.

## Weiterführend

[`findings-legacy.schema.json`](../adsr_report/resources/findings-legacy.schema.json) (das eine JSON-Schema beider Arten, Abschnitt 1),
[`../Schema.md`](../Schema.md) (alle Felder von Art A mit Defaults), [`baseline-findings-contract.md`](baseline-findings-contract.md) (Art B),
[`findings-contract.md`](findings-contract.md) (Kurzfassung A), Beispiele in [`../example/`](../example/). Das maßgebliche Schema liegt im Scanner-Repository (`docs/schema/findings-legacy.schema.json`), der Renderer hat eine Kopie. Das künftige Format 4.0 für alle Scanner beschreibt [`findings.schema.json`](../adsr_report/resources/findings.schema.json); diese Seite wird mit Phase 4 darauf umgestellt.
