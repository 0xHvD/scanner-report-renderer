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
| 03 … | ein Kapitel je Prüfgebiet: Score-Box, Prüfumfang, Befunde (Status, Befund, betroffene Objekte, Empfehlung), erfüllte Anforderungen, manuelle Prüfpunkte als Checkliste; PG13 mit allen Angriffspfaden als Kette bis Tier 0 |
| Maßnahmenplan | Arbeitspakete in drei Phasen mit Verantwortlichem, Aufwand und Index nach dem Paket |
| Methodik | Ablauf, Bewertungsskala, Hinweise zur Interpretation |
| Anhang | je offenem Befund: betroffene Objekte, Risiko, Maßnahmen, Referenzen |
| Schlussseite | Aussage, Adresse und Kontakt aus `adsr_report/resources/branding.json` |

Ein eingebettetes Skript verteilt die Kapitel auf feste Seiten, setzt Fortsetzungsköpfe und nummeriert „n / N“. Ohne Skript bleiben
die Kapitel als lange Seiten lesbar. Firmendaten und Logo stehen in `adsr_report/resources/`.

## Das interaktive Dashboard

Neben Bericht und Anhang schreiben `AD-Security-Scanner.Basic` und `.Advanced` eine dritte HTML-Datei `<name>-Dashboard.html`.
Auch sie ist in sich geschlossen (Schrift, Logo, Daten und Skript eingebettet) und funktioniert offline per Doppelklick im Browser.
Sie hat dasselbe Look & Feel wie der Bericht, ist aber für den Bildschirm gebaut:

| Bereich (Seitenleiste) | Inhalt |
| --- | --- |
| Übersicht (Startseite) | Management Summary: Gesamtindex als Ring, Einschätzung, klickbare Kennzahlen; Radar „Index je Prüfgebiet“ (als Tabelle umschaltbar), gestapelte Balken „Ergebnisse je Prüfgebiet“, offene Befunde nach Schwere, Status aller Checks, Mini-Verlauf des Maßnahmenplans, Top-Befunde |
| Prüfgebiete | Tabelle aller Gebiete mit Status, Index, Verteilung; darunter je Prüfgebiet ein eigener Menüpunkt mit Score-Box, Prüfumfang, offenen, nicht bewertbaren und erfüllten Checks, Angriffspfaden (PG13) und manuellen Prüfpunkten |
| Alle Befunde | Volltextsuche (ID, Titel, betroffene Objekte, Kommentar), Filter nach Status, Schwere, Prüfgebiet und Quelle (automatisiert/manuell), sortierbare Spalten; Filter stehen in der URL; Export (siehe unten) |
| Angriffspfade | nur Advanced: Kennzahlen, Filter nach Einstiegsart, alle Pfade als Kette bis Tier 0 |
| Maßnahmenplan | Index heute und nach Umsetzung, Verlauf des Index je Arbeitspaket, Pakete je Phase mit Sprung zu den Befunden; am Ende Block „M – Maßnahmen aus der manuellen Prüfung“; Export |
| Manuelle Prüfpunkte | Bewertung je Prüfpunkt (Offen, Erfüllt, Teilweise erfüllt, Nicht erfüllt, Nicht zutreffend), Schwere und Kommentar des Prüfers; Sichern/Importieren der Bewertungen als JSON |
| Methodik & Info | Ablauf, Bewertungsskala, Hinweise, Angaben zum Lauf, Kontakt, Hinweise der Datenerhebung |

Ein Klick auf einen Befund öffnet von überall das Detailpanel: Befund, alle betroffenen Objekte (kopierbar, bis 250, der Rest steht in der
JSON), Risiko und Auswirkung, Empfehlung, ausführliche Maßnahmen, Referenzen und MITRE ATT&CK. Mit ↑/↓ blättert man durch die aktuelle
Liste, Esc schließt das Panel. Unter 900 px wird die Seitenleiste zum Menü.

**Manuelle Bewertung.** Jeder Prüfpunkt bekommt die ID `<Prüfgebiet>-M<n>` (z. B. `PG01-M1`). Bewertete Punkte erscheinen unter „Alle
Befunde“ (Kennzeichen MANUELL, Status, Schwere, Kommentar) und im Prüfgebiet; nicht und teilweise erfüllte Punkte stehen zusätzlich im
Maßnahmenplan. Sie fließen nicht in den Index ein, der allein aus den automatisierten Checks berechnet wird. Gespeichert wird im Browser
(`localStorage`, je Profil, Kunde und Domäne). Weil das an Browser und Rechner hängt, gibt es „Bewertungen sichern (JSON)“ und
„Importieren …“; der Import akzeptiert diese Sicherung und ebenso einen JSON-Export der Befunde (Feld `manualReview`).

**Export.** Unter „Alle Befunde“ und im Maßnahmenplan lassen sich alle Befunde, automatisierte und manuell bewertete, herunterladen
(Option „Nur aktuelle Auswahl“ exportiert nur die gefilterten):

| Format | Inhalt |
| --- | --- |
| CSV | eine Zeile je Befund, 16 Spalten (u. a. Status, Schwere, CVSS, Empfehlung, Kommentar, Arbeitspaket, Objekte); UTF-8 mit BOM, Trennzeichen `;` (deutsch) bzw. `,`; Zellen, die mit `= + - @` beginnen, werden mit `'` entschärft |
| JSON | `schema: ad-security-scanner/dashboard-export/1`, Metadaten, Index, Befunde mit Objekten, Liste `manualReview` |
| XLSX | Arbeitsmappe mit den Blättern Befunde, Prüfgebiete, Maßnahmenplan, Manuelle Prüfpunkte; Kopfzeile fixiert, Autofilter |
| Markdown | Kopftabelle, Übersichtstabelle, Details je Befund (für Wiki/Ticket) |
| XML | Namensraum `urn:r-tec:ad-security-scanner:export:1`, ein `<finding>` je Befund |

Die Formate erzeugt `adsr_report/resources/dashboard-export.js` ohne Bibliothek im Browser (XLSX als SpreadsheetML in einem ZIP).

Umsetzung: `adsr_report/rendering/dashboard_renderer.py` bereitet die Ergebnisse übersetzt als JSON auf
(`<script type="application/json" id="dashboard-data">`); `adsr_report/resources/dashboard.js` und `dashboard.css` zeichnen die Ansichten
ohne Fremdbibliothek. `--anonymize` wirkt auch auf das Dashboard.
