# Bericht, Anhang und Dashboard des AD-Security-Scanner

Die Dokumente entstehen aus einer Befund-JSON des Scanners (siehe `findings-contract.md`). Der Renderer liest nur diese Datei.

## Der Bericht

Eine eigenständige HTML-Datei ohne externe Ressourcen (Schrift, Logo, Skript eingebettet), aufgebaut aus A4-Querseiten im Look & Feel
des r-tec-CI: cremeweißes Papier, Regenbogen-Verlaufsleiste, Magenta- und Violett-Akzente, Arial/Arial Black und DM Mono für Labels,
Statusquadrate Rot/Gelb/Grün. Übernommen ist nur die Gestaltung, nicht Inhalt oder Texte der Vorlage.

| Kapitel | Inhalt |
| --- | --- |
| Deckblatt | Titel „AD Security Basic/Advanced Check“, Kunde, Infobox (Datum, Domäne, Profil, Version, Autor, Modus, Einstufung), Logo |
| 01 Management Summary | Gesamtindex als Ring, Kennzahlen, automatisch formulierte Einschätzung, Radar der Prüfgebiete, Top-Findings |
| 02 Prüfgebiete im Überblick | Status, Index und Note, Zähler und Kapitelverweis je Prüfgebiet |
| 03 … | ein Kapitel je Prüfgebiet: Score-Box, Prüfumfang, Befunde (Status, Befund, betroffene Objekte – als Tabelle, wenn die Datei eine hat –, Hinweis zur Erhebung, Empfehlung), erfüllte Anforderungen, manuelle Prüfpunkte als Checkliste; PG13 mit allen Angriffspfaden als Kette bis Tier 0 |
| Maßnahmenplan | Arbeitspakete in drei Phasen mit Verantwortlichem, Aufwand und Index nach dem Paket; Hinweis, warum ein Paket den Index nicht verändern kann (Deckelung durch offene kritische Befunde) |
| Methodik | Ablauf, Bewertungsskala, Hinweise zur Interpretation, Kennungen der Prüfungen |
| Anhang | je offenem Befund und je teilweise bewertetem Check mit Befund: betroffene Objekte, Risiko, Hinweis zur Erhebung, Maßnahmen, Referenzen |
| Schlussseite | Aussage, Adresse und Kontakt aus `adsr_report/resources/branding.json` |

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
Anhang) zeigen sie ausgegraut mit „nicht gewertet“, Listen und Exporte lassen sie weg. Wie der Status aus `outcome` und `assessment`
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
