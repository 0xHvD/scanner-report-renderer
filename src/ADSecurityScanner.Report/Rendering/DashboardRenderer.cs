using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using ADSecurityScanner.Report.Model;

namespace ADSecurityScanner.Report.Rendering;

/// <summary>
/// The interactive dashboard of the AD-Security-Scanner (basic and advanced check): one self-contained HTML file in the look of the report.
/// The landing page shows the management summary with its charts; a sidebar leads to the audit areas, all findings, the attack paths, the
/// action plan, the manual review items and the method. The results are embedded as JSON (already translated); <c>dashboard.js</c> draws
/// the views in the browser, without any external resource.
/// </summary>
public sealed class DashboardRenderer
{
    /// <summary>Most affected objects listed per finding; the findings JSON has all of them.</summary>
    internal const int MaxDetails = 250;

    private static readonly Lazy<(string Css, string Script)> Files = new(() =>
    (
        ReportRenderer.Assets.Text("dashboard.css")
            .Replace("{{FONT400}}", ReportRenderer.Assets.Base64("dm-mono-400.woff2"), StringComparison.Ordinal)
            .Replace("{{FONT500}}", ReportRenderer.Assets.Base64("dm-mono-500.woff2"), StringComparison.Ordinal),
        ReportRenderer.Assets.Text("dashboard-export.js") + "\n" + ReportRenderer.Assets.Text("dashboard.js")
    ));

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>The path of the dashboard next to the report: <c>name-Dashboard.html</c>.</summary>
    public static string DashboardPath(string reportPath) =>
        Path.Combine(Path.GetDirectoryName(reportPath) ?? string.Empty, Path.GetFileNameWithoutExtension(reportPath) + "-Dashboard.html");

    public async Task WriteToFileAsync(ScanData report, string path, ReportOptions? options = null, CancellationToken cancellationToken = default)
    {
        var html = Render(report, options);
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await File.WriteAllTextAsync(path, html, new UTF8Encoding(false), cancellationToken);
        OutputProtection.Restrict(path);
    }

    public string Render(ScanData report, ReportOptions? options = null)
    {
        options ??= new ReportOptions();
        using var scope = Loc.Use(report.Language);
        var assets = ReportRenderer.SharedAssets;
        var model = new ModelBuilder(report, assets, options).Build();
        var data = JsonSerializer.Serialize(model, Json)
            .Replace("</", "<\\/", StringComparison.Ordinal)
            .Replace("<!--", "<\\!--", StringComparison.Ordinal);
        var de = Loc.IsGerman;
        var profile = report.Profile == ScanProfile.Basic ? "Basic" : "Advanced";
        var customer = string.IsNullOrWhiteSpace(options.Customer) ? report.Domain : options.Customer!;
        var title = $"{assets.Branding.Product} {profile} · Dashboard · {customer}";

        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"").Append(de ? "de" : "en").Append("\"><head><meta charset=\"utf-8\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
            .Append("<meta name=\"color-scheme\" content=\"light\">")
            .Append("<title>").Append(Escape(title)).Append("</title><style>").Append(Files.Value.Css).Append("</style></head><body>")
            .Append("<noscript><p class=\"noscript\">").Append(de ? "Das Dashboard benötigt JavaScript. Der Bericht (HTML/PDF) enthält dieselben Ergebnisse." : "The dashboard needs JavaScript. The report (HTML/PDF) contains the same results.").Append("</p></noscript>")
            .Append("<div id=\"app\"></div>")
            .Append("<script type=\"application/json\" id=\"dashboard-data\">").Append(data).Append("</script>")
            .Append("<script>").Append(Files.Value.Script).Append("</script></body></html>");
        var html = sb.ToString();
        return html;
    }

    private static string Escape(string text) =>
        text.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal).Replace("\"", "&quot;", StringComparison.Ordinal);

    // ------------------------------------------------------------------ model

    internal sealed record DashboardModel(
        MetaModel Meta,
        PostureModel Posture,
        string Summary,
        IReadOnlyDictionary<string, string> Labels,
        IReadOnlyList<AreaModel> Areas,
        IReadOnlyList<FindingModel> Findings,
        IReadOnlyList<PathModel> AttackPaths,
        PlanModel Plan,
        IReadOnlyList<string> Notes);

    internal sealed record MetaModel(
        string Product,
        string Profile,
        string ProfileTitle,
        string Customer,
        string Domain,
        string Date,
        string? Author,
        string Mode,
        string Version,
        string Language,
        string Company,
        IReadOnlyList<string> Address,
        string Phone,
        string Email,
        string Web,
        string Logo,
        bool Simulated);

    internal sealed record PostureModel(int? Index, string Grade, int Checks, int Assessed, int Passed, int Failed, int Warnings, int Accepted, int NotAssessed, int Critical, int Objects);

    internal sealed record AreaModel(
        string Id,
        string Title,
        string Short,
        string Summary,
        string Status,
        int? Index,
        string Grade,
        int Checks,
        int Assessed,
        int Passed,
        int Failed,
        int Warnings,
        int Accepted,
        int NotAssessed,
        bool Basic,
        IReadOnlyList<string> CheckIds,
        IReadOnlyList<string> Manual);

    internal sealed record FindingModel(
        string Id,
        string Title,
        string Area,
        IReadOnlyList<string> Areas,
        string Status,
        string Severity,
        int SeverityRank,
        decimal Cvss,
        decimal Weight,
        string Summary,
        int Affected,
        IReadOnlyList<string> Details,
        int MoreDetails,
        string RiskHtml,
        string MitigationHtml,
        string Remediation,
        IReadOnlyList<string> References,
        IReadOnlyList<string> Mitre,
        string Category);

    internal sealed record PathModel(string Entry, string Kind, int Exposed, int Length, IReadOnlyList<PathStepModel> Steps);

    internal sealed record PathStepModel(string Relation, string To, bool Tier0);

    internal sealed record PlanModel(int IndexNow, IReadOnlyList<PhaseModel> Phases);

    internal sealed record PhaseModel(int Number, string Title, string When, int IndexAfter, IReadOnlyList<PackageModel> Packages);

    internal sealed record PackageModel(string Id, string Title, string Goal, string Owner, string Effort, int Failed, int Warnings, int Objects, int IndexBefore, int IndexAfter, IReadOnlyList<string> Findings);

    private sealed class ModelBuilder
    {
        private readonly ScanData _report;
        private readonly ReportRenderer.Assets _assets;
        private readonly ScanProfile _profile;
        private readonly ReportOptions _options;
        private readonly bool _de = Loc.IsGerman;

        public ModelBuilder(ScanData report, ReportRenderer.Assets assets, ReportOptions options)
        {
            _report = report;
            _assets = assets;
            _profile = report.Profile;
            _options = options;
        }

        private string L(string de, string en) => _de ? de : en;

        private string Tx(AuditText text) => _de ? text.De : text.En;

        public DashboardModel Build()
        {
            var results = _report.Findings;
            var areas = _report.Areas;
            var inProfile = areas.Select(a => a.Area.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var posture = _report.Posture;
            var context = new { Customer = _options.Customer, Author = _options.Author, UseSimulation = _report.Simulation, Passive = _report.Passive };
            var b = _assets.Branding;
            var culture = CultureInfo.GetCultureInfo(_de ? "de-DE" : "en-GB");

            var meta = new MetaModel(
                b.Product,
                _profile == ScanProfile.Basic ? "Basic" : "Advanced",
                _report.ProfileTitle,
                string.IsNullOrWhiteSpace(context.Customer) ? _report.Domain : context.Customer!,
                _report.Domain,
                _report.CompletedAt.ToLocalTime().ToString(_de ? "d. MMMM yyyy, HH:mm" : "d MMMM yyyy, HH:mm", culture),
                string.IsNullOrWhiteSpace(context.Author) ? null : context.Author,
                context.UseSimulation ? "Simulation" : context.Passive ? L("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)") : "Live",
                "AD-Security-Scanner " + _report.ToolVersion,
                _de ? "de" : "en",
                b.Company,
                b.Address,
                b.Phone,
                b.Email,
                b.Web,
                _assets.Logo,
                context.UseSimulation);

            var postureModel = new PostureModel(
                posture.Grade == "N/A" ? null : posture.Index,
                posture.Grade == "N/A" ? "–" : posture.Grade,
                results.Count,
                results.Count(r => r.Outcome is not (CheckOutcome.NotApplicable or CheckOutcome.Error)),
                results.Count(r => r.Outcome == CheckOutcome.Pass),
                results.Count(r => r.Outcome == CheckOutcome.Fail),
                results.Count(r => r.Outcome == CheckOutcome.Warning),
                results.Count(r => r.Outcome == CheckOutcome.Accepted),
                results.Count(r => r.Outcome is CheckOutcome.NotApplicable or CheckOutcome.Error),
                results.Count(r => r.Outcome == CheckOutcome.Fail && r.Definition.Severity == CheckSeverity.Critical),
                results.Sum(r => r.DisplayedAffectedCount));

            var areaModels = areas.Select(a => new AreaModel(
                a.Area.Id,
                Tx(a.Area.Title),
                Tx(a.Area.Short),
                Tx(a.Area.Summary),
                a.Status,
                a.Index,
                a.Index is { } i ? PostureScoring.Grade(i) : "–",
                a.Checks,
                a.Assessed,
                a.Passed,
                a.Failed,
                a.Warnings,
                a.Accepted,
                a.NotAssessed,
                _profile == ScanProfile.Advanced && a.Area.IsIn(ScanProfile.Basic),
                a.CheckIds,
                a.Area.ManualReview.Select(Tx).ToList())).ToList();

            var findings = results
                .GroupBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .Select(r => Finding(r, inProfile))
                .OrderBy(f => StatusRank(f.Status))
                .ThenByDescending(f => f.SeverityRank)
                .ThenByDescending(f => f.Weight)
                .ThenBy(f => f.Id, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var paths = new List<PathModel>();
            var pathResult = results.FirstOrDefault(r => r.Definition.Id == ScanData.AttackPathCheckId);
            if (pathResult is { AttackPaths: { Count: > 0 } list })
            {
                paths.AddRange(list.Select(p => new PathModel(
                    p.Entry,
                    p.EntryKind,
                    p.ExposedUsers,
                    p.Length,
                    p.Steps.Select(s => new PathStepModel(Loc.Fragment(s.Relation), s.ToKind == "tier0" ? "Tier 0" : s.To, s.ToKind == "tier0")).ToList())));
            }

            var plan = _report.Plan;
            var planModel = new PlanModel(plan.IndexNow, plan.Phases.Select(p => new PhaseModel(
                p.Number,
                p.Title,
                p.When,
                p.IndexAfter,
                p.Packages.Select(k => new PackageModel(
                    k.Id,
                    k.Title,
                    k.Goal,
                    k.Owner,
                    Effort(k.Effort),
                    k.Failed,
                    k.Warnings,
                    k.Objects,
                    k.IndexBefore,
                    k.IndexAfter,
                    k.Findings)).ToList())).ToList());

            var notes = new List<string>();
            if (context.UseSimulation)
            {
                notes.Add(L("Die Ergebnisse stammen aus der Simulation (Demodaten), nicht aus einer echten Domäne.", "The results come from the simulation (demo data), not from a real domain."));
            }

            if (context.Passive)
            {
                notes.Add(L("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.", "Passive mode: checks that need a connection to individual servers were skipped."));
            }

            notes.AddRange(_report.CollectionWarnings.Take(50).Select(w => Loc.T(w)));

            return new DashboardModel(meta, postureModel, ReportRenderer.ManagementSummaryText(_report), Labels(), areaModels, findings, paths, planModel, notes);
        }

        private FindingModel Finding(Finding result, IReadOnlySet<string> inProfile)
        {
            var definition = result.Definition;
            var area = _report.AreaOf(definition);
            var risk = !string.IsNullOrWhiteSpace(definition.RiskAndImpact) ? definition.RiskAndImpact : result.TechnicalBackground;
            var mitigation = !string.IsNullOrWhiteSpace(definition.MitigationGuidance) ? definition.MitigationGuidance : string.Empty;
            var details = result.Definition.Id == ScanData.AttackPathCheckId ? new List<string>() : result.FindingDetails.Take(MaxDetails).Select(d => Loc.T(d)).ToList();
            var references = new[] { result.BestPracticeReference }.Concat(definition.AdditionalReferences)
                .Where(r => !string.IsNullOrWhiteSpace(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return new FindingModel(
                definition.Id,
                Loc.T(definition.Title),
                area?.Id ?? string.Empty,
                definition.AuditAreaIds.Where(inProfile.Contains).ToList(),
                Status(result.Outcome),
                definition.Severity.ToString().ToLowerInvariant(),
                (int)definition.Severity,
                definition.CvssScore,
                PostureScoring.Weight(result.Definition),
                Loc.T(result.Summary),
                result.DisplayedAffectedCount,
                details,
                result.Definition.Id == ScanData.AttackPathCheckId ? 0 : Math.Max(0, result.FindingDetails.Count - details.Count),
                string.IsNullOrWhiteSpace(risk) ? string.Empty : MarkdownLite.ToHtml(Loc.T(risk)),
                string.IsNullOrWhiteSpace(mitigation) ? string.Empty : MarkdownLite.ToHtml(Loc.T(mitigation)),
                Loc.T(result.Remediation),
                references,
                definition.MitreAttackTechniques,
                definition.Category);
        }

        private static string Status(CheckOutcome outcome) => outcome switch
        {
            CheckOutcome.Fail => "fail",
            CheckOutcome.Warning => "warn",
            CheckOutcome.Pass => "pass",
            CheckOutcome.Accepted => "acc",
            _ => "na"
        };

        private static int StatusRank(string status) => status switch
        {
            "fail" => 0,
            "warn" => 1,
            "acc" => 2,
            "na" => 3,
            _ => 4
        };

        private string Effort(string effort) => effort switch
        {
            "quick" => L("Kurzfristig (Stunden–Tage)", "Quick (hours–days)"),
            "medium" => L("Mittel (Tage–Wochen)", "Medium (days–weeks)"),
            _ => L("Projekt (Wochen–Monate)", "Project (weeks–months)")
        };

        /// <summary>The texts of the user interface in the language of the run.</summary>
        private Dictionary<string, string> Labels() => new()
        {
            ["navOverview"] = L("Übersicht", "Overview"),
            ["navAreas"] = L("Prüfgebiete", "Audit areas"),
            ["navFindings"] = L("Alle Befunde", "All findings"),
            ["navPaths"] = L("Angriffspfade", "Attack paths"),
            ["navPlan"] = L("Maßnahmenplan", "Action plan"),
            ["navManual"] = L("Manuelle Prüfpunkte", "Manual review"),
            ["navMethod"] = L("Methodik & Info", "Method & info"),
            ["menu"] = L("Menü", "Menu"),
            ["confidential"] = L("Vertraulich", "Confidential"),
            ["managementSummary"] = "Management Summary",
            ["overallIndex"] = L("Gesamtindex", "Overall index"),
            ["grade"] = L("Note", "Grade"),
            ["areas"] = L("Prüfgebiete", "Audit areas"),
            ["checks"] = "Checks",
            ["assessed"] = L("Bewertet", "Assessed"),
            ["findings"] = L("Befunde", "Findings"),
            ["critical"] = L("Kritisch", "Critical"),
            ["criticalFindings"] = L("Kritische Befunde", "Critical findings"),
            ["affectedObjects"] = L("Betroffene Objekte", "Affected objects"),
            ["indexPerArea"] = L("Index je Prüfgebiet", "Index per audit area"),
            ["indexPerAreaSub"] = L("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area"),
            ["resultsPerArea"] = L("Ergebnisse je Prüfgebiet", "Results per audit area"),
            ["resultsPerAreaSub"] = L("Anzahl Checks nach Status", "Number of checks by status"),
            ["openBySeverity"] = L("Offene Befunde nach Schwere", "Open findings by severity"),
            ["openBySeveritySub"] = L("Nicht und teilweise erfüllte Checks", "Checks not met and partly met"),
            ["statusSplit"] = L("Status aller Checks", "Status of all checks"),
            ["topFindings"] = L("Top-Befunde", "Top findings"),
            ["topFindingsSub"] = L("Nicht erfüllte Checks mit der höchsten Schwere", "Unmet checks with the highest severity"),
            ["showAll"] = L("Alle anzeigen", "Show all"),
            ["fail"] = L("Nicht erfüllt", "Not met"),
            ["warn"] = L("Teilweise erfüllt", "Partly met"),
            ["pass"] = L("Erfüllt", "Met"),
            ["acc"] = L("Risiko akzeptiert", "Risk accepted"),
            ["na"] = L("Nicht bewertbar", "Not assessed"),
            ["sevCritical"] = L("Kritisch", "Critical"),
            ["sevHigh"] = L("Hoch", "High"),
            ["sevMedium"] = L("Mittel", "Medium"),
            ["sevLow"] = L("Niedrig", "Low"),
            ["sevInfo"] = "Info",
            ["severity"] = L("Schwere", "Severity"),
            ["status"] = "Status",
            ["area"] = L("Prüfgebiet", "Audit area"),
            ["allAreas"] = L("Alle Prüfgebiete", "All audit areas"),
            ["allSeverities"] = L("Alle Schweregrade", "All severities"),
            ["search"] = L("Suchen (ID, Titel, Objekt) …", "Search (ID, title, object) …"),
            ["title"] = L("Titel", "Title"),
            ["objects"] = L("Objekte", "Objects"),
            ["noMatch"] = L("Keine Befunde für diese Auswahl.", "No findings for this selection."),
            ["resetFilters"] = L("Filter zurücksetzen", "Reset filters"),
            ["ofTotal"] = L("von", "of"),
            ["scope"] = L("Prüfumfang", "Scope"),
            ["openFindings"] = L("Offene Befunde", "Open findings"),
            ["requirementsMet"] = L("Erfüllte Anforderungen", "Requirements met"),
            ["notAssessedChecks"] = L("Nicht bewertbare Checks", "Checks not assessed"),
            ["manualReview"] = L("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor"),
            ["checksAssessed"] = L("Checks bewertet", "checks assessed"),
            ["noOpen"] = L("Keine offenen Befunde in diesem Prüfgebiet.", "No open findings in this audit area."),
            ["description"] = L("Befund", "Finding"),
            ["risk"] = L("Risiko und Auswirkung", "Risk and impact"),
            ["mitigation"] = L("Maßnahmen", "Remediation"),
            ["recommendation"] = L("Empfehlung", "Recommendation"),
            ["references"] = L("Referenzen", "References"),
            ["moreInJson"] = L("weitere in der Befund-JSON", "more in the findings JSON"),
            ["close"] = L("Schließen", "Close"),
            ["copy"] = L("Kopieren", "Copy"),
            ["copied"] = L("Kopiert", "Copied"),
            ["prev"] = L("Vorheriger Befund", "Previous finding"),
            ["next"] = L("Nächster Befund", "Next finding"),
            ["alsoIn"] = L("Auch relevant für", "Also relevant for"),
            ["pathsLead"] = L("Kürzeste Wege von gewöhnlichen Konten und Gruppen zu Tier 0 (Domänen-Admins, Domänencontroller und gleichwertige Objekte). Jeder Schritt ist eine Berechtigung oder Mitgliedschaft, die ein Angreifer ausnutzen kann.",
                "Shortest routes from ordinary accounts and groups to Tier 0 (domain admins, domain controllers and equivalent objects). Each step is a permission or membership an attacker can abuse."),
            ["paths"] = L("Pfade", "Paths"),
            ["broadPaths"] = L("Für jedes Konto erreichbar", "Open to every account"),
            ["shortest"] = L("Kürzester Pfad", "Shortest path"),
            ["steps"] = L("Schritte", "steps"),
            ["entry"] = L("Einstieg", "Entry"),
            ["kindBroad"] = L("jedes Konto der Domäne", "every account of the domain"),
            ["kindGroup"] = L("Gruppe", "group"),
            ["kindUser"] = L("Benutzer", "user"),
            ["kindComputer"] = "Computer",
            ["kindPrincipal"] = L("Prinzipal", "principal"),
            ["allKinds"] = L("Alle Einstiege", "All entries"),
            ["viaMembership"] = L("Benutzer über Mitgliedschaft", "user(s) through membership"),
            ["noPaths"] = L("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", "The attack path analysis found no path to Tier 0."),
            ["pathsAdvancedOnly"] = L("Die Angriffspfadanalyse ist Teil des Advanced Checks.", "The attack path analysis is part of the advanced check."),
            ["planLead"] = L("Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet. Der Index nach jedem Paket zeigt die Wirkung.",
                "The open findings are grouped into work packages with a common cause and ordered in three phases. The index after each package shows the effect."),
            ["indexToday"] = L("Index heute", "Index today"),
            ["indexAfterPlan"] = L("Index nach Umsetzung", "Index after the plan"),
            ["packages"] = L("Arbeitspakete", "Work packages"),
            ["indexCourse"] = L("Entwicklung des Index", "Course of the index"),
            ["indexCourseSub"] = L("Index nach jedem umgesetzten Arbeitspaket", "Index after each work package"),
            ["phase"] = "Phase",
            ["owner"] = L("Verantwortlich", "Owner"),
            ["effort"] = L("Aufwand", "Effort"),
            ["indexAfter"] = L("Index danach", "Index after"),
            ["now"] = L("Heute", "Today"),
            ["noPlan"] = L("Keine offenen Befunde – kein Maßnahmenplan nötig.", "No open findings – no action plan needed."),
            ["manualLead"] = L("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar. Der Prüfer bewertet diese Punkte im Gespräch oder anhand von Unterlagen: Bewertung, Schwere und Kommentar. Nicht und teilweise erfüllte Punkte erscheinen unter „Alle Befunde“ und im Maßnahmenplan. Die Bewertungen werden in diesem Browser gespeichert; über „Bewertungen sichern“ und „Importieren“ lassen sie sich sichern und auf einem anderen Rechner fortsetzen.",
                "Concepts, processes and the installed patch level are not visible in the directory. The auditor rates these items in interviews or from documents: rating, severity and comment. Items not met or partly met appear under \"All findings\" and in the action plan. The ratings are stored in this browser; use \"Save ratings\" and \"Import\" to back them up and continue on another computer."),
            ["reviewOpen"] = L("Offen", "Open"),
            ["reviewNa"] = L("Nicht zutreffend", "Not applicable"),
            ["reviewed"] = L("bewertet", "rated"),
            ["rating"] = L("Bewertung", "Rating"),
            ["reviewItem"] = L("Prüfpunkt", "Review item"),
            ["rateNow"] = L("Bewerten", "Rate"),
            ["editReview"] = L("Bewertung bearbeiten", "Edit rating"),
            ["comment"] = L("Kommentar des Prüfers", "Auditor comment"),
            ["commentPlaceholder"] = L("Kommentar, Nachweis oder vereinbarte Maßnahme …", "Comment, evidence or agreed action …"),
            ["lastChanged"] = L("zuletzt geändert", "last changed"),
            ["manualTag"] = L("MANUELL", "MANUAL"),
            ["manualSource"] = L("Manuelle Prüfung", "Manual review"),
            ["automatedSource"] = L("Automatisiert", "Automated"),
            ["source"] = L("Quelle", "Source"),
            ["allSources"] = L("Alle Quellen", "All sources"),
            ["entries"] = L("Einträgen", "entries"),
            ["manualActions"] = L("Maßnahmen aus der manuellen Prüfung", "Actions from the manual review"),
            ["manualActionsLead"] = L("Prüfpunkte, die der Prüfer als nicht oder teilweise erfüllt bewertet hat, mit Schwere und Kommentar.", "Review items the auditor rated as not met or partly met, with severity and comment."),
            ["noManualActions"] = L("Noch kein manueller Prüfpunkt ist als nicht oder teilweise erfüllt bewertet.", "No manual review item is rated as not met or partly met yet."),
            ["reviewsBackup"] = L("Bewertungen", "Ratings"),
            ["saveReviews"] = L("Bewertungen sichern (JSON)", "Save ratings (JSON)"),
            ["importReviews"] = L("Importieren …", "Import …"),
            ["importDone"] = L("{0} Bewertung(en) übernommen.", "{0} rating(s) imported."),
            ["importFailed"] = L("Die Datei enthält keine Bewertungen.", "The file contains no ratings."),
            ["storageWarning"] = L("Dieser Browser speichert keine Daten (z. B. privates Fenster). Bewertungen gehen beim Schließen verloren – vorher sichern oder exportieren.",
                "This browser does not store data (for example a private window). Ratings are lost when the page is closed – save or export them first."),
            ["export"] = L("Export", "Export"),
            ["exportScope"] = L("Nur aktuelle Auswahl", "Current selection only"),
            ["exportedAt"] = L("Exportiert am", "Exported on"),
            ["package"] = L("Arbeitspaket", "Work package"),
            ["objectsList"] = L("Betroffene Objekte (Liste)", "Affected objects (list)"),
            ["details"] = L("Details", "Details"),
            ["overview"] = L("Übersicht", "Overview"),
            ["findingsFile"] = L("Befunde", "Findings"),
            ["reviewsFile"] = L("Bewertungen", "Ratings"),
            ["confirmed"] = L("bestätigt", "confirmed"),
            ["methodSteps"] = L("Durchführung", "Procedure"),
            ["ratingScale"] = L("Bewertungsskala", "Rating scale"),
            ["interpretation"] = L("Hinweise zur Interpretation", "Notes on interpretation"),
            ["runInfo"] = L("Angaben zum Lauf", "About this run"),
            ["customer"] = L("Kunde", "Customer"),
            ["domain"] = L("Domäne", "Domain"),
            ["date"] = L("Datum", "Date"),
            ["profile"] = L("Profil", "Profile"),
            ["author"] = L("Autor", "Author"),
            ["mode"] = L("Modus", "Mode"),
            ["version"] = "Version",
            ["notes"] = L("Hinweise der Datenerhebung", "Collection notes"),
            ["contact"] = L("Kontakt", "Contact"),
            ["simulationBanner"] = L("Simulation – Demodaten", "Simulation – demo data"),
            ["step1"] = L("Vorbereitung|Domäne, Profil und Prüfkonto festlegen; SOC informieren", "Preparation|Domain, profile and reading account agreed; SOC informed"),
            ["step2"] = L("Datenerhebung|Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Collection|Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs"),
            ["step3"] = L("Analyse|Automatisierte Checks je Prüfgebiet", "Analysis|Automated checks per audit area"),
            ["step4"] = L("Bewertung|CVSS-gewichteter Index je Prüfgebiet und gesamt", "Rating|CVSS weighted index per audit area and overall"),
            ["step5"] = L("Bericht|Bericht, Anhang, Dashboard und Befund-JSON", "Report|Report, appendix, dashboard and findings JSON"),
            ["scalePass"] = L("Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
            ["scaleWarn"] = L("Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."),
            ["scaleFail"] = L("Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."),
            ["scaleAcc"] = L("Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
            ["scaleNa"] = L("Daten nicht lesbar oder Komponente nicht vorhanden.", "Data not readable or component not present."),
            ["note1"] = L("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein kritischer Befund begrenzt den Gesamtindex. Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
                "The index (0–100) is computed from the assessed checks weighted by CVSS; a critical finding caps the overall index. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F."),
            ["note2"] = L("Nicht bewertbare Checks fließen nicht in den Index ein.", "Checks that could not be assessed do not count towards the index."),
            ["note3"] = L("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.", "The results reflect the state at the time of collection and are confidential."),
            ["tableView"] = L("Als Tabelle", "As table"),
            ["chartView"] = L("Als Grafik", "As chart"),
            ["index"] = "Index",
            ["claim"] = L("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands")
        };
    }
}
