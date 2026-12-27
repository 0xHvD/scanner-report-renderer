# Bericht, Anhang und Dashboard des r-tec Security Scanner

Die Dokumente entstehen aus einer Befund-JSON des Scanners (siehe `findings-contract.md`). Der Renderer liest nur diese Datei. **Titel und Text der Management Summary
schreibt der Scanner in die Datei** (`metadata.reportTitle`, `managementSummary.text`, Layout 3.2; beim Baseline-Scanner `metadata.reportTitle` und
`baselines[].managementSummary.text`, Layout 1.2): Der Renderer erzeugt weder Wortlaut noch Titel. Der Text ist nach der Bewertung abgestuft (Note A bis F und „nicht
bewertet“); eine Datei ohne Text zeigt keinen.

**Alles, was den Scanner benennt oder beschreibt, steht ebenfalls in der Datei** (`reportContent`, Layout 3.4 bzw. 1.4; Felder in
[`scanner-json-format.md`](scanner-json-format.md), Abschnitt 2a): Thema und Motto des Deckblatts, die Schlusszeile, Profil, Kennzeichen und Modus des Laufs,
der Anfang der Dateinamen der Exporte, die Methodik, die Einleitungen der Kapitel, die Texte der Angriffspfade und beim Baseline-Scanner die Bedeutung der
Umsetzungsarten, Grundlagen, Rollen und Quellen, die Arbeitspakete, Hinweise und Empfehlungen. Der Renderer steuert nur seine eigenen Beschriftungen, die
Beschriftungen der Felder des Formats und die Firmendaten aus `branding.json` bei. Dateien älterer Layouts zeigen die Texte, die der Renderer früher selbst schrieb.

## Der Bericht

Eine eigenständige HTML-Datei ohne externe Ressourcen (Schrift, Logo, Skript eingebettet), aufgebaut aus A4-Querseiten im Look & Feel
des r-tec-CI: cremeweißes Papier, Regenbogen-Verlaufsleiste, Magenta- und Violett-Akzente, Arial/Arial Black und DM Mono für Labels,
Statusquadrate Rot/Gelb/Grün. Übernommen ist nur die Gestaltung, nicht Inhalt oder Texte der Vorlage.

| Kapitel | Inhalt |
| --- | --- |
| Deckblatt | Titel aus der Datei (`reportTitle`, zum Beispiel „AD Security Advanced Check“), darunter Produkt und Werkzeug aus der Datei (`metadata.tool.product` und `.name`, zum Beispiel „r-tec Security Scanner · AD-Security Scanner“), Kunde, Infobox (Datum, Domäne, Profil, Version als „AD-Security Scanner v0.9.0“ aus `tool.name` und `tool.version`, Autor, Modus, Einstufung), Logo; Thema über dem Titel und Motto im Fuß aus `reportContent.subject` und `.claim` |
| 01 Management Summary | Gesamtindex als Ring, Kennzahlen, Einschätzung (Text des Scanners), Radar der Prüfgebiete, Top-Findings |
| 02 Prüfgebiete im Überblick | Status, Index und Note, Zähler und Kapitelverweis je Prüfgebiet |
| 03 … | ein Kapitel je Prüfgebiet: Score-Box, Prüfumfang, Befunde (Status, Befund, betroffene Objekte – als Tabelle, wenn die Datei eine hat –, Hinweis zur Erhebung, Empfehlung), erfüllte Anforderungen, manuelle Prüfpunkte als Checkliste; PG13 mit allen Angriffspfaden als Kette bis Tier 0 |
| Maßnahmenplan | Arbeitspakete in drei Phasen mit Verantwortlichem, Aufwand und Index nach dem Paket; Hinweis, warum ein Paket den Index nicht verändern kann (Deckelung durch offene kritische Befunde; `reportContent.planNote`) |
| Methodik | Ablauf, Bewertungsskala, Hinweise zur Interpretation, Kennungen der Prüfungen: die Texte des Scanners aus `reportContent.method` (ab Layout 3.4), dazu die Hinweise des Renderers auf den Anhang und die Vertraulichkeit |
| Anhang | je offenem Befund und je teilweise bewertetem Check mit Befund: betroffene Objekte, Risiko, Hinweis zur Erhebung, Maßnahmen, Referenzen |
| Schlussseite | Aussage („Kennen. Schützen.“ und `reportContent.closing`), Adresse und Kontakt aus `adsr_report/resources/branding.json` |

Ein eingebettetes Skript verteilt die Kapitel auf feste Seiten, setzt Fortsetzungsköpfe und nummeriert „n / N“. Ohne Skript bleiben
die Kapitel als lange Seiten lesbar. Firmendaten und Logo stehen in `adsr_report/resources/`.

## Status, Schwere und Sammelhinweise (alle drei Dokumente)

| Status | Quadrat | Bedeutung |
| --- | --- | --- |
| Nicht erfüllt | rot | Anforderung nicht umgesetzt; Handlungsbedarf. |
| Teilweise erfüllt | gelb | Anforderung in Teilen umgesetzt oder mit Einschränkungen. |
| Teilweise bewertet | halb grau | Teile der Prüfung konnten nicht bewertet werden; das Ergebnis gilt nur für den bewerteten Teil. |
| Risiko akzeptiert | violetter Rahmen | Befund bekannt, Risiko bewusst akzeptiert. |
| Nicht bewertbar | grau | Daten nicht lesbar oder bei dieser Erhebung nicht erfasst. |
| Nicht zutreffend | durchgestrichen | Die geprüfte Komponente ist in der Umgebung nicht vorhanden. |
| Erfüllt | grün | Anforderung vollständig umgesetzt. |

Listen sind in dieser Reihenfolge sortiert. Nur „Nicht erfüllt“ und „Teilweise erfüllt“ zählen als offene Befunde und nach Schwere. Bei
„Teilweise bewertet“, „Nicht bewertbar“ und „Nicht zutreffend“ werden Schwere und CVSS nicht gewertet: Detailansichten (Detailpanel,
Anhang) zeigen sie ausgegraut mit „nicht gewertet“, Listen zeigen nur „nicht gewertet“, Exporte lassen sie weg.

Status und Schwere sind überall **zwei getrennte Werte**: im Bericht und im Anhang stehen sie über der Empfehlung als „Status …“ und „Schwere …“
(im Anhang mit CVSS), die Top-Findings-Tabelle und die Befundtabellen des Dashboards haben je eine Spalte „Status“ und „Schwere“. Die Schwere ist die
des Checks und steht auch bei erfüllten und akzeptierten Checks; bei Dateien des Baseline-Scanners steht die Schwere jeder Einstellung. Wie der Status aus `outcome` und `assessment`
entsteht, steht in [`Schema.md`](../Schema.md). Sind zwei oder mehr Prüfungen PC-GPB-3xx (CIS Windows 11) aus demselben Grund nicht
bewertbar, steht über der Gruppe ein Sammelhinweis („Hinweis: Die Prüfungen PC-GPB-301 bis PC-GPB-308 (CIS Windows 11) konnten nicht
bewertet werden: …“); die Befunde bleiben einzeln aufgeführt.

Der Abschnitt „Risiko und Auswirkung“ heißt bei erfüllten Checks „Risiko bei Abweichung“, „Maßnahmen“ entsprechend „Maßnahmen bei
Abweichung“. Direkt nach dem Risiko folgt, wenn vorhanden, der „Hinweis zur Erhebung“ (`collectionNote`). Die Zusammenfassung leitet die
Aussage über den Angreifer aus den Angriffspfaden ab (gewöhnliches Benutzerkonto nur, wenn ein Pfad für jedes Konto erreichbar ist).

## Das interaktive Dashboard

Neben Bericht und Anhang schreiben `AD-Security-Scanner.Basic` und `.Advanced` eine dritte HTML-Datei `<name>-Dashboard.html`.
Auch sie ist in sich geschlossen (Schrift, Logo, Daten und Skript eingebettet) und funktioniert offline per Doppelklick im Browser.
Sie hat dasselbe Look & Feel wie der Bericht, ist aber für den Bildschirm gebaut:

| Bereich (Seitenleiste) | Inhalt |
| --- | --- |
| Übersicht (Startseite) | Management Summary: Gesamtindex als Ring, Einschätzung, klickbare Kennzahlen; Radar „Index je Prüfgebiet“ (als Tabelle umschaltbar), gestapelte Balken „Ergebnisse je Prüfgebiet“, offene Befunde nach Schwere (ohne teilweise bewertete Checks), Status aller Checks, Mini-Verlauf des Maßnahmenplans, Top-Befunde |
| Prüfgebiete | Tabelle aller Gebiete mit Status, Index, Verteilung; darunter je Prüfgebiet ein eigener Menüpunkt mit Score-Box, Prüfumfang, offenen, teilweise bewerteten, nicht bewertbaren, nicht zutreffenden und erfüllten Checks, Angriffspfaden (PG13) und manuellen Prüfpunkten |
| Alle Befunde | Volltextsuche (ID, Titel, betroffene Objekte, Kommentar), Filter nach Status (alle sieben Status), Schwere, Prüfgebiet und Quelle (automatisiert/manuell), sortierbare Spalten; Filter stehen in der URL; Export (siehe unten) |
| Angriffspfade | nur Advanced: Kennzahlen, Filter nach Einstiegsart, alle Pfade als Kette bis Tier 0 |
| Maßnahmenplan | Index heute und nach Umsetzung, Hinweis zur Deckelung des Index, Verlauf des Index je Arbeitspaket, Pakete je Phase mit Sprung zu den Befunden; am Ende Block „M – Maßnahmen aus der manuellen Prüfung“; Export |
| Manuelle Prüfpunkte | Bewertung je Prüfpunkt (Offen, Erfüllt, Teilweise erfüllt, Nicht erfüllt, Nicht zutreffend), Schwere und Kommentar des Prüfers; Sichern/Importieren der Bewertungen als JSON |
| Methodik & Info | Ablauf, Bewertungsskala, Hinweise, Kennungen der Prüfungen, Angaben zum Lauf, Kontakt, Hinweise der Datenerhebung |

Ein Klick auf einen Befund öffnet von überall das Detailpanel: Befund, alle betroffenen Objekte (als Tabelle mit den Spalten der Datei
oder als Liste; kopierbar, bis 250, der Rest steht in der JSON) mit Export-Knopf, Risiko und Auswirkung, Hinweis zur Erhebung,
Empfehlung, ausführliche Maßnahmen, Referenzen und MITRE ATT&CK. Mit ↑/↓ blättert man durch die aktuelle Liste, Esc schließt das Panel.
Unter 900 px wird die Seitenleiste zum Menü.

**Export der betroffenen Objekte.** Jede Tabelle „Betroffene Objekte“ im Detailpanel hat einen Knopf „Export“ mit CSV, JSON, XLSX,
Markdown und XML (dieselbe Bibliothek wie der Export der Befunde). Exportiert werden genau die angezeigten Spalten – bei einer einfachen
Liste die Spalte „Objekt“ – und die Zeilen des Befunds, dazu ID und Titel des Befunds; keine Angaben zu Kunde, Domäne oder Lauf. Die Datei
heißt `<Befund-ID>-betroffene-objekte.<ext>` (englisch `-affected-objects`). Das Dashboard bettet höchstens 250 Zeilen je Befund ein
(`MAX_DETAILS`); fehlen Zeilen, sagt das der Export: CSV und Markdown mit einer Hinweiszeile am Ende, JSON mit `omittedRows` und `note`,
XML mit dem Attribut `omitted` und `<note>`, XLSX mit einer Hinweiszeile unter den Daten.

**Manuelle Bewertung.** Jeder Prüfpunkt bekommt die ID `<Prüfgebiet>-M<n>` (z. B. `PG01-M1`). Bewertete Punkte erscheinen unter „Alle
Befunde“ (Kennzeichen MANUELL, Status, Schwere, Kommentar) und im Prüfgebiet; nicht und teilweise erfüllte Punkte stehen zusätzlich im
Maßnahmenplan. Sie fließen nicht in den Index ein, der allein aus den automatisierten Checks berechnet wird. Gespeichert wird im Browser
(`localStorage`, je Profil, Kunde und Domäne). Weil das an Browser und Rechner hängt, gibt es „Bewertungen sichern (JSON)“ und
„Importieren …“; der Import akzeptiert diese Sicherung und ebenso einen JSON-Export der Befunde (Feld `manualReview`).

**Export.** Unter „Alle Befunde“ und im Maßnahmenplan lassen sich alle Befunde, automatisierte und manuell bewertete, herunterladen
(Option „Nur aktuelle Auswahl“ exportiert nur die gefilterten):

| Format | Inhalt |
| --- | --- |
| CSV | eine Zeile je Befund, 16 Spalten (u. a. Status, Schwere, CVSS, Empfehlung, Kommentar, Arbeitspaket, Objekte); Schwere und CVSS bleiben bei teilweise bewerteten, nicht bewertbaren und nicht zutreffenden Checks leer; UTF-8 mit BOM, Trennzeichen `;` (deutsch) bzw. `,`; Zellen, die mit `= + - @` beginnen, werden mit `'` entschärft |
| JSON | `schema: ad-security-scanner/dashboard-export/1`, Metadaten, Index, Befunde mit Objekten, Liste `manualReview` |
| XLSX | Arbeitsmappe mit den Blättern Befunde, Prüfgebiete, Maßnahmenplan, Manuelle Prüfpunkte; Kopfzeile fixiert, Autofilter |
| Markdown | Kopftabelle, Übersichtstabelle, Details je Befund (für Wiki/Ticket) |
| XML | Namensraum `urn:r-tec:ad-security-scanner:export:1`, ein `<finding>` je Befund |

Die Formate erzeugt `adsr_report/resources/dashboard-export.js` ohne Bibliothek im Browser (XLSX als SpreadsheetML in einem ZIP);
`ADSSExport.build` exportiert Befunde, `ADSSExport.buildTable` eine Tabelle betroffener Objekte.

Umsetzung: `adsr_report/rendering/dashboard_renderer.py` bereitet die Ergebnisse übersetzt als JSON auf
(`<script type="application/json" id="dashboard-data">`); `adsr_report/resources/dashboard.js` und `dashboard.css` zeichnen die Ansichten
ohne Fremdbibliothek. `--anonymize` wirkt auch auf das Dashboard.

## Bericht, Anhang und Dashboard des Baseline-Scanners

Aus der Befund-JSON des lokalen Baseline-Security Scanners (`Baseline-Security-Scanner`, ein Rechner, **eine** Baseline) entstehen dieselben drei Dokumente im selben
Look. Der Renderer erkennt die Dateiart am Inhalt (`baselines` statt `findings`, Test `isBaselineDocument` des einen Schemas
`adsr_report/resources/findings.schema.json`); ein Aufruf kann beide Dateiarten enthalten. Der Vertrag steht in `baseline-findings-contract.md`.

| Kapitel des Berichts | Inhalt |
| --- | --- |
| Deckblatt | „Baseline Check“, darunter „r-tec Security Scanner · Baseline-Security Scanner“ (`metadata.tool`), Kunde (Standard: Rechnername), Infobox mit Datum, Rechner, Domäne, System, Rolle, Baseline mit Stufe, bei geprüftem Office das gefundene Office-Produkt, Version („Baseline-Security Scanner v0.9.0“), Autor, Modus (Simulation oder Live, mit oder ohne Administratorrechte); Thema über dem Titel und Motto im Fuß aus `reportContent.subject` und `.claim` |
| 01 Management Summary | Konformität (nach Schwere gewichtet) und Note als Ring, Kennzahlen, Einschätzung, Verteilung nach Umsetzung, am schwächsten erfüllte Bereiche, wichtigste Abweichungen |
| 02 Bereiche im Überblick | Erfüllungsgrad, Zähler (✓ erfüllt, ✗ Abweichung, ○ nicht konfiguriert, — übrige) und Kapitelverweis je Bereich |
| 03 Umsetzung | Verteilung der sechs Arten (Gruppenrichtlinie, lokale Richtlinie, MDM, lokale Einstellung, Windows-Standard, nicht ermittelbar), Quellen auf dem Rechner, angewendete Gruppenrichtlinien, Hinweise ohne Wertung; fehlt bei Dateien ohne `implementation` |
| 04 Maßnahmenplan | die offenen Einstellungen **nach Gruppenrichtlinie gruppiert** (Reihenfolge: GPO, die falsch setzt; lokaler Wert, der eine GPO übersteuert; lokale Richtlinie; MDM; lokale Einstellung; nichts konfiguriert; Quelle unbekannt) mit Verknüpfung, Anzahl und Schwere je Paket |
| 05 … | ein Kapitel je Bereich: Score-Box, offene Einstellungen mit Soll, Ist, Umsetzung und Empfehlung, übrige und erfüllte Einstellungen |
| Microsoft Office | nur wenn die Datei `applicationBaselines` hat: Einleitung des Scanners, gefundene Installation (Produkt, Version, Installationsart, Plattform, Updatekanal, Baseline, Note), Ergebnis je Anwendung des Benchmarks und die nicht erfüllten Einstellungen je Anwendung mit Abschnitt, Soll, Ist, Umsetzung und Empfehlung; erfüllte Einstellungen werden nur gezählt. Getrennt bewertet, geht nicht in Konformität, Bereiche und Maßnahmenplan des Systems ein. Bei nicht geprüftem Office (2013 und älter) nur Einleitung und Installation |
| Methodik | Ablauf, Skala, Hinweise (Ehrlichkeitsregeln, „bestätigt“ und „abgeleitet“), Kennungen, Datensammler, Hinweise der Datenerhebung |
| Anhang | A: je offener, akzeptierter, nicht bewertbarer oder manueller Einstellung: Soll und Ist, Quelle des Werts, Umsetzung mit Grundlage und Gruppenrichtlinie, Erläuterung (Beschreibung, Warum, Auswirkung), Empfehlung, CIS Controls; B Microsoft Office: dasselbe für die Einstellungen der Office-Baseline, nach Anwendung |

Das **Dashboard** hat die Ansichten Übersicht, Bereiche, Alle Einstellungen (Suche, Filter nach Status, Schwere, Bereich, Umsetzung und Gruppenrichtlinie, Sortierung,
Export als CSV, JSON, XLSX, Markdown und XML), Umsetzung (Verteilung, Quellen, Matrix je Bereich), Maßnahmenplan, Microsoft Office (nur mit
`applicationBaselines`: Installation, Ergebnis, Ergebnis je Anwendung, Einstellungen nach Anwendung und Abschnitt) und Methodik; ein Klick auf eine Einstellung öffnet
die Seitenleiste mit Soll, Ist, Empfehlung, Umsetzung, Quelle und Erläuterung.

In der Navigation steht unter der Übersicht statt „Bereiche“ das geprüfte Betriebssystem (`scannerData.os`: `family` und `featureRelease`, in älteren Dateien `windows11Release`; z. B. „Windows 11 26H2“ oder „Windows 10 1809“),
darunter jede geprüfte Anwendung. Die Bereiche sind zugeklappt: Ein Klick auf den Namen öffnet die Seite und die Liste der Bereiche, ein weiterer Klick klappt sie
wieder zu. Die Zahl neben jedem Betriebssystem, jeder Anwendung und jedem Bereich ist die der nicht erfüllten Einstellungen; im AD-Dashboard ist es neben den
Prüfgebieten die der nicht erfüllten Prüfungen (eine Prüfung kann zu mehreren Gebieten gehören, die Summe der Gebiete ist dann höher). „Alle Einstellungen“ enthält
die Einstellungen des Betriebssystems und aller Anwendungen, mit einem Filter nach Baseline; Übersicht, Umsetzung und Maßnahmenplan gelten nur für das
Betriebssystem. Eine Anwendung ohne Bewertung hat keine Liste. Fehlt der Name des Betriebssystems in der Datei, heißt der Eintrag „Bereiche“.

Die Umsetzung fließt in keine Zahl ein: Konformität, Note und Abdeckung stehen in der Datei und werden nur angezeigt. Titel, Soll- und Istwerte und die Hinweise des
Scanners sind englisch (auch im deutschen Dokument); die deutschen Titel und Maßnahmentexte folgen in einer späteren Fassung des Scanners.
