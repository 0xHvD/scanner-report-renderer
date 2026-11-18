using System.Globalization;
using System.Text;
using System.Text.Json;
using ADSecurityScanner.Report.Model;

namespace ADSecurityScanner.Report.Rendering;

/// <summary>
/// The report of the AD-Security-Scanner (basic and advanced check): one self-contained HTML file with A4 landscape pages in the r-tec look,
/// organised by the audit areas of the profile. Cover, management summary, overview of the audit areas, one chapter per audit area with its
/// findings and manual review items, action plan, method, technical appendix and closing page. Printing it from a browser gives the PDF.
/// </summary>
/// <summary>Which document of the AD-Security-Scanner report is rendered.</summary>
public enum ReportPart
{
    /// <summary>The report itself: cover, summary, audit areas, action plan, method.</summary>
    Main,

    /// <summary>The technical appendix, exported as a separate file: affected objects, risk, remediation and references of every open finding.</summary>
    Appendix
}

public sealed class ReportRenderer
{
    private const string ResourcePrefix = "ScannerReport.";

    private static readonly Lazy<Assets> Shared = new(Assets.Load);

    /// <summary>The path of the separate technical appendix next to the report: <c>name-Anhang.html</c> (German) or <c>name-Appendix.html</c>.</summary>
    public static string AppendixPath(string reportPath, string? language) =>
        Path.Combine(Path.GetDirectoryName(reportPath) ?? string.Empty,
            Path.GetFileNameWithoutExtension(reportPath) + (string.Equals(language, "de", StringComparison.OrdinalIgnoreCase) ? "-Anhang" : "-Appendix") + ".html");

    public async Task WriteToFileAsync(ScanData report, string path, ReportOptions? options = null, ReportPart part = ReportPart.Main, CancellationToken cancellationToken = default)
    {
        var html = Render(report, options, part);
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await File.WriteAllTextAsync(path, html, new UTF8Encoding(false), cancellationToken);
        OutputProtection.Restrict(path);
    }

    public string Render(ScanData report, ReportOptions? options = null, ReportPart part = ReportPart.Main)
    {
        using var scope = Loc.Use(report.Language);
        return new Builder(report, Shared.Value, part, options ?? new ReportOptions()).Build();
    }

    // ------------------------------------------------------------------ assets

    /// <summary>Logo, fonts and branding shared with the dashboard.</summary>
    internal static Assets SharedAssets => Shared.Value;

    /// <summary>The text of the management summary, in the current language (<see cref="Loc.Use"/>).</summary>
    internal static string ManagementSummaryText(ScanData report) => new Builder(report, Shared.Value, ReportPart.Main, new ReportOptions()).SummaryOnly();

    internal sealed record Branding(string Product, string Company, IReadOnlyList<string> Address, string Phone, string Email, string Web);

    internal sealed record Assets(string Css, string Script, string Logo, Branding Branding)
    {
        public static Assets Load()
        {
            var css = Text("report.css")
                .Replace("{{FONT400}}", Base64("dm-mono-400.woff2"), StringComparison.Ordinal)
                .Replace("{{FONT500}}", Base64("dm-mono-500.woff2"), StringComparison.Ordinal);
            using var branding = JsonDocument.Parse(Text("branding.json"));
            var root = branding.RootElement;
            return new Assets(
                css,
                Text("report.js"),
                "data:image/png;base64," + Base64("rtec-logo.png"),
                new Branding(
                    root.GetProperty("product").GetString() ?? "AD-Security-Scanner",
                    root.GetProperty("company").GetString() ?? string.Empty,
                    root.GetProperty("address").EnumerateArray().Select(a => a.GetString() ?? string.Empty).ToList(),
                    root.GetProperty("phone").GetString() ?? string.Empty,
                    root.GetProperty("email").GetString() ?? string.Empty,
                    root.GetProperty("web").GetString() ?? string.Empty));
        }

        internal static Stream Open(string name) =>
            typeof(ReportRenderer).Assembly.GetManifestResourceStream(ResourcePrefix + name)
            ?? throw new InvalidOperationException($"The report resource {name} is not embedded.");

        internal static string Text(string name)
        {
            using var reader = new StreamReader(Open(name), Encoding.UTF8);
            return reader.ReadToEnd();
        }

        internal static string Base64(string name)
        {
            using var stream = Open(name);
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            return Convert.ToBase64String(memory.ToArray());
        }
    }

    // ------------------------------------------------------------------ document

    private sealed class Builder
    {
        private readonly ScanData _report;
        private readonly Assets _assets;
        private readonly StringBuilder _sb = new();
        private readonly ScanProfile _profile;
        private readonly IReadOnlyList<AuditAreaResult> _areas;
        private readonly Dictionary<string, Finding> _results;
        private readonly bool _de = Loc.IsGerman;
        private readonly string _customer;
        private readonly CultureInfo _culture;
        private readonly ReportPart _part;
        private readonly ReportOptions _options;
        private int _chapter;

        public Builder(ScanData report, Assets assets, ReportPart part, ReportOptions options)
        {
            _part = part;
            _report = report;
            _assets = assets;
            _profile = report.Profile;
            _options = options;
            _areas = report.Areas;
            _results = report.Findings.GroupBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            _customer = string.IsNullOrWhiteSpace(options.Customer) ? report.Domain : options.Customer!;
            _culture = CultureInfo.GetCultureInfo(_de ? "de-DE" : "en-GB");
        }

        private string L(string de, string en) => _de ? de : en;

        private string Tx(AuditText text) => _de ? text.De : text.En;

        /// <summary>Escapes the HTML special characters; umlauts and typographic characters stay as they are (the file is UTF-8).</summary>
        private static string E(string? text) => string.IsNullOrEmpty(text)
            ? string.Empty
            : text.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
                .Replace("\"", "&quot;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal);

        private string ProfileName => _profile == ScanProfile.Basic ? "Basic" : "Advanced";

        private string Date(DateTimeOffset value) => value.ToLocalTime().ToString(_de ? "d.M.yyyy" : "d MMM yyyy", _culture);

        public string Build()
        {
            var title = $"{_assets.Branding.Product} {ProfileName}{(_part == ReportPart.Appendix ? " · " + L("Technischer Anhang", "Technical appendix") : string.Empty)} · {_customer}";
            _sb.Append("<!doctype html><html lang=\"").Append(_de ? "de" : "en").Append("\"><head><meta charset=\"utf-8\">")
                .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
                .Append("<title>").Append(E(title)).Append("</title><style>").Append(_assets.Css).Append("</style></head><body>");
            _sb.Append("<div class=\"toolbar screen-only\"><button id=\"print\" type=\"button\">").Append(L("Drucken / PDF", "Print / PDF")).Append("</button></div>");
            _sb.Append("<main id=\"doc\">");

            if (_part == ReportPart.Appendix)
            {
                Cover();
                Appendix();
            }
            else
            {
                Cover();
                ManagementSummary();
                AreaOverview();
                foreach (var area in _areas)
                {
                    AreaChapter(area);
                }

                ActionPlanChapter();
                MethodChapter();
                Closing();
            }

            _sb.Append("</main>");
            var meta = JsonSerializer.Serialize(new
            {
                customer = _customer,
                confidential = L("Vertraulich", "Confidential"),
                continued = L("Fortsetzung", "continued"),
                continuation = L("Fortsetzung", "Continued")
            });
            _sb.Append("<script type=\"application/json\" id=\"report-meta\">").Append(meta.Replace("</", "<\\/", StringComparison.Ordinal)).Append("</script>");
            _sb.Append("<script>").Append(_assets.Script).Append("</script></body></html>");
            return _sb.ToString();
        }

        // ---------------------------------------------------------- building blocks

        private void FixedPage(string cls, Action body)
        {
            _sb.Append("<section class=\"page fixed ").Append(cls).Append("\">");
            body();
            _sb.Append("</section>");
        }

        private string ChapterNumber() => (++_chapter).ToString("00", CultureInfo.InvariantCulture);

        /// <summary>Opens a chapter: the pagination script turns it into pages with the kicker in the head.</summary>
        private void BeginChapter(string number, string title, string? code, string? scoreBox, bool stacked)
        {
            _sb.Append("<section class=\"chapter\" data-kicker=\"").Append(E($"{number} · {title}")).Append("\" data-title=\"").Append(E(title)).Append("\">");
            _sb.Append("<div class=\"opener").Append(stacked ? " stacked" : string.Empty).Append("\"><div class=\"heading\"><div class=\"chap-num\">").Append(number).Append("</div><div>")
                .Append("<h2 class=\"chap-title\">").Append(E(title)).Append("</h2>");
            if (!string.IsNullOrWhiteSpace(code))
            {
                _sb.Append("<div class=\"chap-code\">").Append(E(code)).Append("</div>");
            }

            _sb.Append("</div></div>").Append(scoreBox ?? string.Empty).Append("</div><div class=\"flow\">");
        }

        private void EndChapter() => _sb.Append("</div></section>");

        private static (string Css, string De, string En) Status(CheckOutcome outcome) => outcome switch
        {
            CheckOutcome.Fail => ("fail", "Nicht erfüllt", "Not met"),
            CheckOutcome.Warning => ("warn", "Teilweise erfüllt", "Partly met"),
            CheckOutcome.Pass => ("pass", "Erfüllt", "Met"),
            CheckOutcome.Accepted => ("acc", "Risiko akzeptiert", "Risk accepted"),
            _ => ("na", "Nicht bewertbar", "Not assessed")
        };

        private static string AreaStatusCss(string status) => status switch
        {
            "fail" => "fail",
            "warning" => "warn",
            "pass" => "pass",
            _ => "na"
        };

        private string Severity(CheckSeverity severity) => severity switch
        {
            CheckSeverity.Critical => L("Kritisch", "Critical"),
            CheckSeverity.High => L("Hoch", "High"),
            CheckSeverity.Medium => L("Mittel", "Medium"),
            CheckSeverity.Low => L("Niedrig", "Low"),
            _ => "Info"
        };

        private static int Rank(CheckOutcome outcome) => outcome switch
        {
            CheckOutcome.Fail => 0,
            CheckOutcome.Warning => 1,
            CheckOutcome.Accepted => 2,
            CheckOutcome.NotApplicable or CheckOutcome.Error => 3,
            _ => 4
        };

        private IEnumerable<Finding> Ordered(IEnumerable<Finding> results) => results
            .OrderBy(r => Rank(r.Outcome))
            .ThenByDescending(r => r.Definition.Severity)
            .ThenByDescending(r => PostureScoring.Weight(r.Definition))
            .ThenBy(r => r.Definition.Id, StringComparer.OrdinalIgnoreCase);

        private string ScoreBox(int? index, int assessed, int checks, int passed, int warnings, int failed, int notAssessed)
        {
            var sb = new StringBuilder("<div class=\"scorebox\">");
            sb.Append("<div class=\"pct\">").Append(index is { } i ? $"{i} %" : "n. b.").Append("</div>");
            sb.Append("<div class=\"sub\">").Append(E(L($"{assessed} von {checks} Checks bewertet", $"{assessed} of {checks} checks assessed"))).Append("</div>");
            sb.Append("<div class=\"bar\"><i style=\"width:").Append(index ?? 0).Append("%\"></i></div>");
            sb.Append("<div class=\"counts\"><span>✓ ").Append(passed).Append("</span><span>~ ").Append(warnings).Append("</span><span>✗ ").Append(failed).Append("</span><span>— ").Append(notAssessed).Append("</span></div>");
            return sb.Append("</div>").ToString();
        }

        // ---------------------------------------------------------- cover

        private void Cover() => FixedPage("cover", () =>
        {
            var context = new { Author = _options.Author, UseSimulation = _report.Simulation, Passive = _report.Passive };
            _sb.Append("<div class=\"spectrum\"></div><div class=\"crop tl\"></div><div class=\"crop br\"></div>");
            _sb.Append("<div class=\"page-body\"><div class=\"cover-top\"><div>");
            _sb.Append("<div class=\"kicker\">Active Directory Security</div>");
            if (_part == ReportPart.Appendix)
            {
                _sb.Append("<h1 class=\"cover-title\">").Append(L("Technischer<br>Anhang", "Technical<br>appendix")).Append("</h1>");
                _sb.Append("<div class=\"accent-bar\"></div>");
                _sb.Append("<div class=\"cover-sub\">").Append(E($"{_assets.Branding.Product} · AD Security {ProfileName} Check")).Append("</div>");
            }
            else
            {
                _sb.Append("<h1 class=\"cover-title\">AD Security<br>").Append(_profile == ScanProfile.Basic ? "Basic Check" : "Advanced Check").Append("</h1>");
                _sb.Append("<div class=\"accent-bar\"></div>");
                _sb.Append("<div class=\"cover-sub\">").Append(E($"{_assets.Branding.Product} · {ProfileName}")).Append("</div>");
            }
            _sb.Append("<div class=\"cover-customer\">").Append(E(_customer)).Append("</div></div>");
            _sb.Append("<div class=\"meta-box\"><table>");
            Meta(L("Datum", "Date"), Date(_report.CompletedAt));
            Meta(L("Domäne", "Domain"), _report.Domain);
            Meta(L("Profil", "Profile"), $"{ProfileName} · {_areas.Count} {L("Prüfgebiete", "audit areas")}");
            Meta("Version", "AD-Security-Scanner " + _report.ToolVersion);
            if (!string.IsNullOrWhiteSpace(context.Author))
            {
                Meta(L("Autor", "Author"), context.Author!);
            }

            Meta(L("Modus", "Mode"), context.UseSimulation ? L("Simulation", "Simulation") : context.Passive ? L("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)") : L("Live", "Live"));
            Meta(L("Einstufung", "Classification"), L("Vertraulich", "Confidential"));
            _sb.Append("</table></div></div>");
            _sb.Append("<div class=\"cover-bottom\"><div class=\"claim\">").Append(E(L("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands"))).Append("<i>.</i></div>")
                .Append("<img class=\"logo\" alt=\"").Append(E(_assets.Branding.Company)).Append("\" src=\"").Append(_assets.Logo).Append("\"></div></div>");
            _sb.Append("<div class=\"page-foot\"><span>").Append(L("Vertraulich", "Confidential")).Append("</span><span>")
                .Append(E($"{_assets.Branding.Product.ToUpperInvariant()} {ProfileName.ToUpperInvariant()} · {_customer}")).Append("</span></div>");

            void Meta(string key, string value) => _sb.Append("<tr><td>").Append(E(key)).Append("</td><td>").Append(E(value)).Append("</td></tr>");
        });

        // ---------------------------------------------------------- management summary

        private void ManagementSummary()
        {
            var posture = _report.Posture;
            var results = _report.Findings;
            var failed = results.Count(r => r.Outcome == CheckOutcome.Fail);
            var warnings = results.Count(r => r.Outcome == CheckOutcome.Warning);
            var critical = results.Count(r => r.Outcome == CheckOutcome.Fail && r.Definition.Severity == CheckSeverity.Critical);
            var assessed = results.Count(r => r.Outcome is not (CheckOutcome.NotApplicable or CheckOutcome.Error));

            BeginChapter(ChapterNumber(), "Management Summary", null, null, stacked: true);
            _sb.Append("<div class=\"summary-top\"><div class=\"donut-wrap\">").Append(Donut(posture.Grade == "N/A" ? null : posture.Index, posture.Grade))
                .Append("<div class=\"cap\">").Append(L("Gesamtindex", "Overall index")).Append("</div></div><div>");
            _sb.Append("<p class=\"summary-text\">").Append(E(SummaryText(posture, failed, critical))).Append("</p>");
            _sb.Append("<div class=\"kpis\">");
            Kpi(L("Prüfgebiete", "Audit areas"), _areas.Count.ToString(CultureInfo.InvariantCulture));
            Kpi("Checks", results.Count.ToString(CultureInfo.InvariantCulture));
            Kpi(L("Bewertet", "Assessed"), assessed.ToString(CultureInfo.InvariantCulture));
            Kpi("Findings", (failed + warnings).ToString(CultureInfo.InvariantCulture));
            Kpi(L("Kritische Findings", "Critical findings"), critical.ToString(CultureInfo.InvariantCulture), "crit");
            _sb.Append("</div></div></div>");

            _sb.Append("<div class=\"summary-bottom\"><div>").Append(Radar()).Append("<div class=\"legend\">■ ").Append(L("Index je Prüfgebiet (0–100)", "Index per audit area (0–100)")).Append("</div></div>");
            _sb.Append("<table class=\"top-table\"><caption>Top-Findings</caption>");
            var n = 0;
            foreach (var result in Ordered(results.Where(r => r.Outcome == CheckOutcome.Fail)).Take(6))
            {
                var area = _report.AreaOf(result.Definition);
                _sb.Append("<tr><td class=\"n\">").Append(++n).Append("</td><td class=\"area\">").Append(E(area is null ? string.Empty : Tx(area.Short)))
                    .Append("</td><td>").Append(E(Loc.T(result.Definition.Title))).Append("</td><td class=\"st\"><span class=\"sq sm fail\"></span> ")
                    .Append(E(Severity(result.Definition.Severity))).Append("</td></tr>");
            }

            if (n == 0)
            {
                _sb.Append("<tr><td colspan=\"4\">").Append(L("Kein Check ist fehlgeschlagen.", "No check failed.")).Append("</td></tr>");
            }

            _sb.Append("</table></div>");
            EndChapter();

            void Kpi(string key, string value, string cls = "") =>
                _sb.Append("<div class=\"kpi\"><div class=\"k\">").Append(E(key)).Append("</div><div class=\"v ").Append(cls).Append("\">").Append(E(value)).Append("</div></div>");
        }

        public string SummaryOnly()
        {
            var results = _report.Findings;
            return SummaryText(_report.Posture,
                results.Count(r => r.Outcome == CheckOutcome.Fail),
                results.Count(r => r.Outcome == CheckOutcome.Fail && r.Definition.Severity == CheckSeverity.Critical));
        }

        private string SummaryText(PostureScore posture, int failed, int critical)
        {
            var text = new StringBuilder();
            if (posture.Grade == "N/A")
            {
                text.Append(L("Es konnten zu wenige Prüfungen bewertet werden, um einen Gesamtindex zu bilden. ",
                    "Too few checks could be assessed to compute an overall index. "));
            }
            else
            {
                text.Append(posture.Grade switch
                {
                    "A" or "B" => L("Die Active-Directory-Umgebung ist insgesamt gut abgesichert. Die verbleibenden Befunde betreffen einzelne Härtungsmaßnahmen. ",
                        "The Active Directory environment is well protected overall. The remaining findings concern individual hardening measures. "),
                    "C" or "D" => L("Die Active-Directory-Umgebung ist nur teilweise abgesichert. In mehreren Prüfgebieten bestehen Lücken, die Angreifern die Ausweitung ihrer Rechte erleichtern. ",
                        "The Active Directory environment is only partly protected. Several audit areas show gaps that make privilege escalation easier for attackers. "),
                    _ => L("Die Active-Directory-Umgebung ist unzureichend abgesichert. Es bestehen Schwachstellen, über die ein Angreifer mit einem gewöhnlichen Benutzerkonto die Kontrolle über die Domäne erlangen kann. ",
                        "The Active Directory environment is insufficiently protected. There are weaknesses through which an attacker with an ordinary user account can gain control of the domain. ")
                });
            }

            var weakest = _areas.Where(a => a.Index is not null).OrderBy(a => a.Index).Take(2).ToList();
            var failing = _areas.Count(a => a.Status == "fail");
            text.Append(L($"{failing} von {_areas.Count} Prüfgebieten enthalten nicht erfüllte Anforderungen, {critical} davon sind kritisch. ",
                $"{failing} of {_areas.Count} audit areas contain unmet requirements, {critical} of them critical. "));
            if (weakest.Count > 0)
            {
                text.Append(L("Am schwächsten bewertet: ", "Weakest: "))
                    .Append(string.Join(L(" und ", " and "), weakest.Select(a => $"{Tx(a.Area.Short)} ({a.Index})"))).Append(". ");
            }

            if (_results.TryGetValue(ScanData.AttackPathCheckId, out var paths) && paths.AttackPaths is { Count: > 0 } list)
            {
                var broad = list.Count(p => p.EntryKind == "broad");
                text.Append(L($"Die Angriffspfadanalyse zeigt {list.Count} Pfade zu Tier 0, {broad} davon sind für jedes Konto der Domäne erreichbar. ",
                    $"The attack path analysis shows {list.Count} paths to Tier 0, {broad} of them open to every account of the domain. "));
            }

            var notAssessed = _report.Findings.Count(r => r.Outcome is CheckOutcome.NotApplicable or CheckOutcome.Error);
            if (notAssessed > 0)
            {
                text.Append(L($"{notAssessed} Checks konnten nicht bewertet werden (fehlende Rechte oder nicht vorhandene Komponenten).",
                    $"{notAssessed} checks could not be assessed (missing rights or components that are not present)."));
            }

            return text.ToString().Trim();
        }

        private static string Donut(int? index, string grade)
        {
            const double r = 40;
            var circumference = 2 * Math.PI * r;
            var share = (index ?? 0) / 100.0;
            var dash = (circumference * share).ToString("0.##", CultureInfo.InvariantCulture);
            var c = circumference.ToString("0.##", CultureInfo.InvariantCulture);
            return "<svg viewBox=\"0 0 100 100\" width=\"44mm\" height=\"44mm\" role=\"img\" aria-label=\"Index\">"
                   + "<circle cx=\"50\" cy=\"50\" r=\"40\" fill=\"none\" stroke=\"#dcdcd9\" stroke-width=\"9\"/>"
                   + $"<circle cx=\"50\" cy=\"50\" r=\"40\" fill=\"none\" stroke=\"#6e2dc8\" stroke-width=\"9\" stroke-dasharray=\"{dash} {c}\" transform=\"rotate(-90 50 50)\"/>"
                   + $"<text x=\"50\" y=\"50\" text-anchor=\"middle\" font-family=\"Arial\" font-weight=\"700\" font-size=\"17\" fill=\"#1a1a1a\">{(index is { } i ? i.ToString(CultureInfo.InvariantCulture) : "–")}</text>"
                   + $"<text x=\"50\" y=\"63\" text-anchor=\"middle\" font-family=\"DM Mono, monospace\" font-size=\"6.5\" fill=\"#646463\">/ 100 · {E(grade)}</text></svg>";
        }

        private string Radar()
        {
            var n = _areas.Count;
            if (n < 3)
            {
                return string.Empty;
            }

            const double cx = 160, cy = 118, radius = 82;
            var inv = CultureInfo.InvariantCulture;
            (double X, double Y) Point(int i, double value)
            {
                var angle = -Math.PI / 2 + 2 * Math.PI * i / n;
                return (cx + Math.Cos(angle) * radius * value, cy + Math.Sin(angle) * radius * value);
            }

            string Poly(Func<int, double> value) => string.Join(" ", Enumerable.Range(0, n).Select(i => { var p = Point(i, value(i)); return $"{p.X.ToString("0.#", inv)},{p.Y.ToString("0.#", inv)}"; }));

            var sb = new StringBuilder("<svg viewBox=\"0 0 320 240\" width=\"112mm\" height=\"84mm\" role=\"img\" aria-label=\"Radar\">");
            foreach (var ring in new[] { 0.25, 0.5, 0.75, 1.0 })
            {
                sb.Append("<polygon points=\"").Append(Poly(_ => ring)).Append("\" fill=\"").Append(ring == 1.0 ? "#f7f6f3" : "none").Append("\" stroke=\"#dcdcd9\" stroke-width=\"0.7\"/>");
            }

            for (var i = 0; i < n; i++)
            {
                var p = Point(i, 1);
                sb.Append($"<line x1=\"{cx}\" y1=\"{cy}\" x2=\"{p.X.ToString("0.#", inv)}\" y2=\"{p.Y.ToString("0.#", inv)}\" stroke=\"#dcdcd9\" stroke-width=\"0.7\"/>");
            }

            sb.Append("<polygon points=\"").Append(Poly(i => (_areas[i].Index ?? 0) / 100.0)).Append("\" fill=\"#ded1eb\" fill-opacity=\"0.7\" stroke=\"#6e2dc8\" stroke-width=\"1.6\"/>");
            for (var i = 0; i < n; i++)
            {
                var p = Point(i, (_areas[i].Index ?? 0) / 100.0);
                sb.Append($"<rect x=\"{(p.X - 2).ToString("0.#", inv)}\" y=\"{(p.Y - 2).ToString("0.#", inv)}\" width=\"4\" height=\"4\" fill=\"#6e2dc8\"/>");
                var l = Point(i, 1.17);
                var anchor = Math.Abs(l.X - cx) < 8 ? "middle" : l.X < cx ? "end" : "start";
                sb.Append($"<text x=\"{l.X.ToString("0.#", inv)}\" y=\"{l.Y.ToString("0.#", inv)}\" text-anchor=\"{anchor}\" font-family=\"Arial\" font-size=\"7.4\" font-weight=\"700\" fill=\"#1a1a1a\">{E(Tx(_areas[i].Area.Short))}</text>");
                sb.Append($"<text x=\"{l.X.ToString("0.#", inv)}\" y=\"{(l.Y + 8).ToString("0.#", inv)}\" text-anchor=\"{anchor}\" font-family=\"DM Mono, monospace\" font-size=\"6.4\" fill=\"#6e2dc8\">{(_areas[i].Index is { } v ? v.ToString(inv) : "n. b.")}</text>");
            }

            return sb.Append("</svg>").ToString();
        }

        // ---------------------------------------------------------- area overview

        private void AreaOverview()
        {
            BeginChapter(ChapterNumber(), L("Prüfgebiete im Überblick", "Audit areas at a glance"), null, null, stacked: true);
            _sb.Append("<p class=\"lead\">").Append(E(L(
                $"Der {ProfileName}-Check bewertet {_areas.Count} Prüfgebiete mit {_report.Findings.Count} automatisierten Checks. Der Index je Prüfgebiet reicht von 0 bis 100 und gewichtet jeden Check nach seiner Schwere (CVSS).",
                $"The {ProfileName} check rates {_areas.Count} audit areas with {_report.Findings.Count} automated checks. The index per audit area ranges from 0 to 100 and weights each check by its severity (CVSS)."))).Append("</p>");
            _sb.Append("<table class=\"area-table\"><thead><tr><th></th><th></th><th>").Append(L("Prüfgebiet", "Audit area")).Append("</th><th>Index</th><th>✓ / ~ / ✗ / —</th><th>")
                .Append(L("Kapitel", "Chapter")).Append("</th></tr></thead><tbody>");
            var chapter = _chapter;
            foreach (var area in _areas)
            {
                chapter++;
                _sb.Append("<tr><td class=\"id\">").Append(E(area.Area.Id)).Append("</td><td><span class=\"sq sm ").Append(AreaStatusCss(area.Status)).Append("\"></span></td><td>")
                    .Append(E(Tx(area.Area.Title)));
                if (_profile == ScanProfile.Advanced && area.Area.IsIn(ScanProfile.Basic))
                {
                    _sb.Append("<span class=\"basic-tag\">BASIC</span>");
                }

                _sb.Append("</td><td class=\"pct\"><span class=\"bar\"><i style=\"width:").Append(area.Index ?? 0).Append("%\"></i></span>")
                    .Append(area.Index is { } i ? $"{i} · {PostureScoring.Grade(i)}" : "n. b.").Append("</td><td class=\"num\">")
                    .Append($"{area.Passed} / {area.Warnings} / {area.Failed} / {area.NotAssessed}").Append("</td><td class=\"num\">")
                    .Append(chapter.ToString("00", CultureInfo.InvariantCulture)).Append("</td></tr>");
            }

            _sb.Append("</tbody></table>");
            EndChapter();
        }

        // ---------------------------------------------------------- one chapter per audit area

        private void AreaChapter(AuditAreaResult area)
        {
            var box = ScoreBox(area.Index, area.Assessed, area.Checks, area.Passed, area.Warnings, area.Failed, area.NotAssessed);
            BeginChapter(ChapterNumber(), Tx(area.Area.Title), area.Area.Id, box, stacked: false);
            _sb.Append("<p class=\"lead\"><span class=\"muted\">").Append(L("Prüfumfang: ", "Scope: ")).Append("</span>").Append(E(Tx(area.Area.Summary))).Append("</p>");

            var results = Ordered(area.CheckIds.Where(_results.ContainsKey).Select(id => _results[id])).ToList();
            foreach (var result in results.Where(r => r.Outcome is not CheckOutcome.Pass))
            {
                Row(result, compact: false);
            }

            var passed = results.Where(r => r.Outcome == CheckOutcome.Pass).ToList();
            if (passed.Count > 0)
            {
                _sb.Append("<div class=\"subhead\">").Append(E(L($"Erfüllte Anforderungen ({passed.Count})", $"Requirements met ({passed.Count})"))).Append("</div>");
                foreach (var result in passed)
                {
                    Row(result, compact: true);
                }
            }

            if (_results.TryGetValue(ScanData.AttackPathCheckId, out var pathResult) && area.CheckIds.Contains(ScanData.AttackPathCheckId, StringComparer.OrdinalIgnoreCase))
            {
                AttackPaths(pathResult);
            }

            if (area.Area.ManualReview.Count > 0)
            {
                _sb.Append("<div class=\"box manual\"><div class=\"t\">").Append(L("Manuelle Prüfpunkte – durch den Prüfer zu bestätigen", "Manual review – to be confirmed by the auditor")).Append("</div><ul>");
                foreach (var item in area.Area.ManualReview)
                {
                    _sb.Append("<li>").Append(E(Tx(item))).Append("</li>");
                }

                _sb.Append("</ul></div>");
            }

            EndChapter();
        }

        private void Row(Finding result, bool compact)
        {
            var (css, de, en) = Status(result.Outcome);
            _sb.Append("<div class=\"row").Append(compact ? " compact" : string.Empty).Append("\"><div class=\"id\">").Append(E(result.Definition.Id)).Append("</div><div><span class=\"sq ")
                .Append(css).Append(compact ? " sm" : string.Empty).Append("\"></span></div><div><h4>").Append(E(Loc.T(result.Definition.Title))).Append("</h4>");
            if (!compact)
            {
                if (!string.IsNullOrWhiteSpace(result.Summary))
                {
                    _sb.Append("<p class=\"desc\">").Append(E(Loc.T(result.Summary))).Append("</p>");
                }

                if (result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning && result.FindingDetails.Count > 0 && result.Definition.Id != ScanData.AttackPathCheckId)
                {
                    _sb.Append("<div class=\"objs\">");
                    foreach (var detail in result.FindingDetails.Take(3))
                    {
                        _sb.Append(E(Loc.T(detail))).Append("<br>");
                    }

                    if (result.FindingDetails.Count > 3)
                    {
                        _sb.Append(E(L($"… {result.FindingDetails.Count - 3} weitere im technischen Anhang", $"… {result.FindingDetails.Count - 3} more in the technical appendix")));
                    }

                    _sb.Append("</div>");
                }
            }

            _sb.Append("</div><div class=\"rec\"><span class=\"lbl\">").Append(E(L(de, en)));
            if (result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning)
            {
                _sb.Append(" · ").Append(E(Severity(result.Definition.Severity)));
            }

            _sb.Append("</span>");
            if (!compact && result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning or CheckOutcome.Accepted && !string.IsNullOrWhiteSpace(result.Remediation))
            {
                _sb.Append(E(Loc.T(result.Remediation)));
            }
            else if (!compact && result.Outcome is CheckOutcome.NotApplicable or CheckOutcome.Error)
            {
                _sb.Append("<span class=\"muted\">").Append(E(L("Siehe Befund; bei fehlenden Rechten erneut mit erweiterten Leserechten prüfen.", "See the finding; with missing rights, run again with extended read rights."))).Append("</span>");
            }
            else
            {
                _sb.Append("—");
            }

            _sb.Append("</div></div>");
        }

        private void AttackPaths(Finding result)
        {
            if (result.AttackPaths is not { Count: > 0 } paths)
            {
                return;
            }

            _sb.Append("<div class=\"subhead\">").Append(E(L($"Angriffspfade zu Tier 0 ({paths.Count})", $"Attack paths to Tier 0 ({paths.Count})"))).Append("</div>");
            foreach (var path in paths)
            {
                var kind = path.EntryKind switch
                {
                    "broad" => L("jedes Konto der Domäne", "every account of the domain"),
                    "group" => L("Gruppe", "group"),
                    "user" => L("Benutzer", "user"),
                    "computer" => "Computer",
                    _ => L("Prinzipal", "principal")
                };
                var exposure = path.EntryKind != "broad" && path.ExposedUsers > 0 ? L($" · {path.ExposedUsers} Benutzer über Mitgliedschaft", $" · {path.ExposedUsers} user(s) through membership") : string.Empty;
                _sb.Append("<div class=\"path\"><div class=\"entry\"><b>").Append(E(path.Entry)).Append("</b><span>").Append(E(kind + exposure)).Append(" · ")
                    .Append(E(L($"{path.Length} Schritt(e)", $"{path.Length} step(s)"))).Append("</span></div><div class=\"chain\"><span class=\"node\">").Append(E(path.Entry)).Append("</span>");
                foreach (var step in path.Steps)
                {
                    _sb.Append("<span class=\"rel\">").Append(E(Loc.Fragment(step.Relation))).Append("</span><span class=\"node").Append(step.ToKind == "tier0" ? " t0" : string.Empty).Append("\">")
                        .Append(E(step.ToKind == "tier0" ? "Tier 0" : step.To)).Append("</span>");
                }

                _sb.Append("</div></div>");
            }
        }

        // ---------------------------------------------------------- action plan

        private void ActionPlanChapter()
        {
            var plan = _report.Plan;
            BeginChapter(ChapterNumber(), L("Maßnahmenplan", "Action plan"), null, null, stacked: true);
            _sb.Append("<p class=\"lead\">").Append(E(L(
                $"Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet: zuerst Wege zur Übernahme der Domäne, dann die Angriffsfläche, zuletzt Härtung und Betrieb. Der Index nach jedem Paket zeigt die Wirkung (heute {plan.IndexNow}).",
                $"The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, then the attack surface, finally hardening and operations. The index after each package shows the effect (today {plan.IndexNow})."))).Append("</p>");
            _sb.Append("<div class=\"plan-row head\"><span>").Append(L("Phase", "Phase")).Append("</span><span>").Append(L("Arbeitspaket", "Work package")).Append("</span><span>")
                .Append(L("Verantwortlich", "Owner")).Append("</span><span>").Append(L("Aufwand", "Effort")).Append("</span><span>").Append(L("Befunde", "Findings")).Append("</span><span>")
                .Append(L("Index danach", "Index after")).Append("</span></div>");
            foreach (var phase in plan.Phases)
            {
                foreach (var package in phase.Packages)
                {
                    _sb.Append("<div class=\"plan-row\"><span class=\"ph\">").Append(phase.Number).Append("</span><span><b>").Append(E(package.Title)).Append("</b><span class=\"goal\">")
                        .Append(E(package.Goal)).Append("</span></span><span>").Append(E(package.Owner)).Append("</span><span class=\"num\">")
                        .Append(E(Effort(package.Effort))).Append("</span><span class=\"num\">✗ ").Append(package.Failed).Append(" · ~ ").Append(package.Warnings)
                        .Append("</span><span class=\"num\">").Append(package.IndexBefore).Append(" → ").Append(package.IndexAfter).Append("</span></div>");
                }
            }

            EndChapter();
        }

        private string Effort(string effort) => effort switch
        {
            "quick" => L("Kurzfristig (Stunden–Tage)", "Quick (hours–days)"),
            "medium" => L("Mittel (Tage–Wochen)", "Medium (days–weeks)"),
            _ => L("Projekt (Wochen–Monate)", "Project (weeks–months)")
        };

        // ---------------------------------------------------------- method

        private void MethodChapter()
        {
            BeginChapter(ChapterNumber(), L("Methodik", "Method"), null, null, stacked: true);
            _sb.Append("<div class=\"subhead\">").Append(L("Durchführung des AD-Security-Checks", "How the AD security check is performed")).Append("</div><div class=\"steps\">");
            Step(1, L("Vorbereitung", "Preparation"), L("Festlegung von Domäne, Profil und Prüfkonto; Abstimmung mit dem SOC", "Domain, profile and reading account agreed; SOC informed"), false);
            Step(2, L("Datenerhebung", "Collection"), L("Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs"), false);
            Step(3, L("Analyse", "Analysis"), L($"{_report.Findings.Count} automatisierte Checks in {_areas.Count} Prüfgebieten", $"{_report.Findings.Count} automated checks in {_areas.Count} audit areas"), false);
            Step(4, L("Bewertung", "Rating"), L("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", "CVSS weighted index per audit area and overall, attack paths to Tier 0"), false);
            Step(5, L("Bericht", "Report"), L("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items"), true);
            _sb.Append("</div><div class=\"two\"><div class=\"box scale\"><div class=\"t\">").Append(L("Bewertungsskala", "Rating scale")).Append("</div><ul>");
            Scale("pass", L("Erfüllt", "Met"), L("Anforderung vollständig umgesetzt.", "Requirement fully implemented."));
            Scale("warn", L("Teilweise erfüllt", "Partly met"), L("Anforderung in Teilen umgesetzt oder mit Einschränkungen.", "Requirement partly implemented or with limitations."));
            Scale("fail", L("Nicht erfüllt", "Not met"), L("Anforderung nicht umgesetzt; Handlungsbedarf.", "Requirement not implemented; action required."));
            Scale("na", L("Nicht bewertbar", "Not assessed"), L("Daten nicht lesbar oder Komponente nicht vorhanden.", "Data not readable or component not present."));
            _sb.Append("</ul></div><div class=\"box notes\"><div class=\"t\">").Append(L("Hinweise zur Interpretation", "Notes on interpretation")).Append("</div><ul>");
            Note(L("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein kritischer Befund begrenzt den Gesamtindex. Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
                "The index (0–100) is computed from the assessed checks weighted by CVSS; a critical finding caps the overall index. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F."));
            Note(L("Nicht bewertbare Checks fließen nicht in den Index ein.", "Checks that could not be assessed do not count towards the index."));
            Note(L("Betroffene Objekte, Risiko und Maßnahmen je Befund stehen im technischen Anhang, der als separate Datei ausgegeben wird.",
                "Affected objects, risk and remediation of each finding are in the technical appendix, which is written as a separate file."));
            Note(L("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
                "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter."));
            if (_report.Passive)
            {
                Note(L("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.", "Passive mode: checks that need a connection to individual servers were skipped."));
            }

            if (_report.CollectionWarnings.Count > 0)
            {
                Note(L($"{_report.CollectionWarnings.Count} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.",
                    $"{_report.CollectionWarnings.Count} collection warnings (for example unreadable parts) are listed in the findings JSON."));
            }

            Note(L("Die Ergebnisse spiegeln den Stand zum Zeitpunkt der Erhebung wider und sind vertraulich zu behandeln.", "The results reflect the state at the time of collection and are confidential."));
            _sb.Append("</ul></div></div>");
            EndChapter();

            void Step(int n, string title, string text, bool on) =>
                _sb.Append("<div class=\"step").Append(on ? " on" : string.Empty).Append("\"><div class=\"b\">").Append(n).Append("</div><h4>").Append(E(title)).Append("</h4><p>").Append(E(text)).Append("</p></div>");

            void Scale(string css, string title, string text) =>
                _sb.Append("<li><span class=\"sq ").Append(css).Append("\"></span><span><b>").Append(E(title)).Append("</b> — ").Append(E(text)).Append("</span></li>");

            void Note(string text) => _sb.Append("<li>").Append(E(text)).Append("</li>");
        }

        // ---------------------------------------------------------- appendix

        private void Appendix()
        {
            var open = _areas
                .SelectMany(a => a.CheckIds.Where(_results.ContainsKey).Select(id => (Area: a.Area, Result: _results[id])))
                .Where(x => x.Result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning)
                .Where(x => string.Equals(x.Result.Definition.AuditAreaId, x.Area.Id, StringComparison.OrdinalIgnoreCase))
                .ToList();
            BeginChapter("A", L("Technische Details", "Technical details"), null, null, stacked: true);
            _sb.Append("<p class=\"lead\">").Append(E(L(
                $"Anhang zum Bericht „AD Security {ProfileName} Check“ vom {Date(_report.CompletedAt)}. Für jeden der {open.Count} offenen Befunde, geordnet nach Prüfgebiet: betroffene Objekte, Risiko, Maßnahmen und Referenzen. Die vollständigen Daten stehen in der Befund-JSON.",
                $"Appendix to the report \"AD Security {ProfileName} Check\" of {Date(_report.CompletedAt)}. For each of the {open.Count} open findings, ordered by audit area: affected objects, risk, remediation and references. The complete data is in the findings JSON."))).Append("</p>");
            foreach (var (area, result) in open)
            {
                AppendixEntry(area, result);
            }

            EndChapter();
        }

        private void AppendixEntry(AuditArea area, Finding result)
        {
            var definition = result.Definition;
            var (css, de, en) = Status(result.Outcome);
            var cvss = definition.CvssScore > 0 ? $" · CVSS {definition.CvssScore.ToString("0.0", CultureInfo.InvariantCulture)}" : string.Empty;
            _sb.Append("<div class=\"row ax\"><div class=\"id\">").Append(E(result.Definition.Id)).Append("<br>").Append(E(area.Id)).Append("</div><div><span class=\"sq ")
                .Append(css).Append("\"></span></div><div><h4>").Append(E(Loc.T(result.Definition.Title))).Append("</h4>")
                .Append("<p class=\"desc\">").Append(E(Loc.T(result.Summary))).Append("</p>");
            if (result.FindingDetails.Count > 0)
            {
                _sb.Append("<div class=\"k\">").Append(E(L($"Betroffene Objekte ({result.DisplayedAffectedCount})", $"Affected objects ({result.DisplayedAffectedCount})"))).Append("</div><div class=\"objs\">");
                foreach (var detail in result.FindingDetails.Take(6))
                {
                    _sb.Append(E(Loc.T(detail))).Append("<br>");
                }

                if (result.FindingDetails.Count > 6)
                {
                    _sb.Append(E(L($"… {result.FindingDetails.Count - 6} weitere in der Befund-JSON", $"… {result.FindingDetails.Count - 6} more in the findings JSON")));
                }

                _sb.Append("</div>");
            }

            var risk = !string.IsNullOrWhiteSpace(definition.RiskAndImpact) ? definition.RiskAndImpact : result.TechnicalBackground;
            if (!string.IsNullOrWhiteSpace(risk))
            {
                _sb.Append("<div class=\"k\">").Append(L("Risiko", "Risk")).Append("</div><div class=\"md\">").Append(Short(MarkdownLite.ToHtml(Loc.T(risk)), 160)).Append("</div>");
            }

            _sb.Append("</div><div class=\"rec\"><span class=\"lbl\">").Append(E($"{L(de, en)} · {Severity(result.Definition.Severity)}{cvss}")).Append("</span>");
            var mitigation = !string.IsNullOrWhiteSpace(definition.MitigationGuidance) ? definition.MitigationGuidance : result.Remediation;
            if (!string.IsNullOrWhiteSpace(mitigation))
            {
                _sb.Append("<div class=\"md\">").Append(Short(MarkdownLite.ToHtml(Loc.T(mitigation)), 420)).Append("</div>");
            }

            var reference = new[] { result.BestPracticeReference }.Concat(definition.AdditionalReferences).FirstOrDefault(r => !string.IsNullOrWhiteSpace(r));
            if (reference is not null || definition.MitreAttackTechniques.Count > 0)
            {
                _sb.Append("<div class=\"refs\">").Append(E(reference ?? string.Empty));
                if (definition.MitreAttackTechniques.Count > 0)
                {
                    _sb.Append(reference is null ? string.Empty : "<br>").Append("MITRE ATT&amp;CK: ").Append(E(string.Join(", ", definition.MitreAttackTechniques)));
                }

                _sb.Append("</div>");
            }

            _sb.Append("</div></div>");
        }

        /// <summary>
        /// Keeps a narrative text short enough for the appendix: the HTML up to the end of the first paragraph or list item after
        /// <paramref name="limit"/> characters of text; open lists are closed. The full text is in the findings JSON.
        /// </summary>
        private static string Short(string html, int limit)
        {
            var text = 0;
            var inTag = false;
            for (var i = 0; i < html.Length; i++)
            {
                var c = html[i];
                if (c == '<')
                {
                    inTag = true;
                }
                else if (c == '>')
                {
                    inTag = false;
                    if (text >= limit && (EndsWith(html, i, "</p>") || EndsWith(html, i, "</li>") || EndsWith(html, i, "</pre>")))
                    {
                        var cut = html[..(i + 1)];
                        foreach (var list in new[] { "ol", "ul" })
                        {
                            var open = CountOf(cut, "<" + list) - CountOf(cut, "</" + list + ">");
                            for (var k = 0; k < open; k++)
                            {
                                cut += "</" + list + ">";
                            }
                        }

                        return cut;
                    }
                }
                else if (!inTag)
                {
                    text++;
                }
            }

            return html;

            static bool EndsWith(string s, int index, string tag) => index + 1 >= tag.Length && string.CompareOrdinal(s, index + 1 - tag.Length, tag, 0, tag.Length) == 0;

            static int CountOf(string s, string token)
            {
                var count = 0;
                for (var at = s.IndexOf(token, StringComparison.Ordinal); at >= 0; at = s.IndexOf(token, at + token.Length, StringComparison.Ordinal))
                {
                    count++;
                }

                return count;
            }
        }

        // ---------------------------------------------------------- closing page

        private void Closing() => FixedPage("closing", () =>
        {
            var b = _assets.Branding;
            _sb.Append("<div class=\"spectrum\"></div><div class=\"page-body\"><div><div class=\"kicker\">").Append(E($"{b.Product} · {ProfileName}")).Append("</div>");
            _sb.Append("<div class=\"statement\">").Append(E(L("Kennen.", "Know."))).Append("<br>").Append(E(L("Schützen.", "Protect."))).Append("<br><span>")
                .Append(E(L("Ihr Active Directory.", "Your directory."))).Append("</span></div></div>");
            _sb.Append("<div class=\"closing-foot\"><div><div class=\"k\">").Append(L("Adresse", "Address")).Append("</div>").Append(E(b.Company));
            foreach (var line in b.Address)
            {
                _sb.Append("<br>").Append(E(line));
            }

            _sb.Append("</div><div><div class=\"k\">").Append(L("Kontakt", "Contact")).Append("</div>").Append(E(b.Phone)).Append("<br>").Append(E(b.Email)).Append("<br>").Append(E(b.Web)).Append("</div>");
            _sb.Append("<div><div class=\"k\">").Append(L("Bericht", "Report")).Append("</div>").Append(E(_customer)).Append("<br>").Append(E(Date(_report.CompletedAt))).Append("<br>")
                .Append(E($"{_report.ProfileTitle}")).Append("</div>");
            _sb.Append("<img class=\"logo small\" alt=\"").Append(E(b.Company)).Append("\" src=\"").Append(_assets.Logo).Append("\"></div></div>");
            _sb.Append("<div class=\"page-foot\"><span>").Append(L("Vertraulich", "Confidential")).Append("</span><span class=\"page-no\"></span></div>");
        });
    }
}
