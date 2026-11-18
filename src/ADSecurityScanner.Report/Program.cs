using ADSecurityScanner.Report.Model;
using ADSecurityScanner.Report.Rendering;

namespace ADSecurityScanner.Report;

/// <summary>
/// The report renderer of the AD-Security-Scanner. Its only input is a findings file (JSON) of the basic or advanced scanner; it knows nothing
/// else about the scanner. For each file it writes the report (HTML in A4 landscape, printed to PDF from the browser), the technical appendix
/// and the interactive dashboard.
/// </summary>
internal static class Program
{
    /// <summary>Exit codes: 0 done, 1 error, 2 invalid command line.</summary>
    private static int Main(string[] args)
    {
        try
        {
            return Run(args);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
    }

    private static int Run(string[] args)
    {
        if (args.Length == 0 || args.Any(a => a is "--help" or "-h" or "-?"))
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }

        var inputs = new List<string>();
        string? outputDir = null;
        string? customer = null;
        string? author = null;
        var parts = new HashSet<string> { "report", "appendix", "dashboard" };
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--output-dir" when i + 1 < args.Length:
                    outputDir = args[++i];
                    break;
                case "--customer" when i + 1 < args.Length:
                    customer = args[++i];
                    break;
                case "--author" when i + 1 < args.Length:
                    author = args[++i];
                    break;
                case "--only" when i + 1 < args.Length:
                    parts = args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(p => p.ToLowerInvariant()).ToHashSet();
                    if (parts.Count == 0 || parts.Any(p => p is not ("report" or "appendix" or "dashboard")))
                    {
                        return Usage("--only takes report, appendix and dashboard, separated by commas.");
                    }

                    break;
                default:
                    if (args[i].StartsWith("--", StringComparison.Ordinal))
                    {
                        return Usage($"Unknown option or missing value: '{args[i]}'.");
                    }

                    inputs.Add(args[i]);
                    break;
            }
        }

        if (inputs.Count == 0)
        {
            return Usage("No findings file given.");
        }

        var options = new ReportOptions(customer, author);
        foreach (var input in inputs)
        {
            var data = FindingsReader.Read(input);
            var directory = outputDir ?? Path.GetDirectoryName(Path.GetFullPath(input)) ?? ".";
            Directory.CreateDirectory(directory);
            var name = Path.GetFileName(input);
            var stem = name.EndsWith("-Findings.json", StringComparison.OrdinalIgnoreCase) ? name[..^"-Findings.json".Length] : Path.GetFileNameWithoutExtension(name);
            var german = string.Equals(data.Language, "de", StringComparison.OrdinalIgnoreCase);

            if (parts.Contains("report"))
            {
                Write(new ReportRenderer(), data, Path.Combine(directory, stem + "-Report.html"), options, ReportPart.Main);
            }

            if (parts.Contains("appendix"))
            {
                Write(new ReportRenderer(), data, Path.Combine(directory, stem + (german ? "-Anhang.html" : "-Appendix.html")), options, ReportPart.Appendix);
            }

            if (parts.Contains("dashboard"))
            {
                var path = Path.Combine(directory, stem + "-Dashboard.html");
                new DashboardRenderer().WriteToFileAsync(data, path, options).GetAwaiter().GetResult();
                Console.WriteLine($"Dashboard written to {path}");
            }
        }

        return 0;

        static void Write(ReportRenderer renderer, ScanData data, string path, ReportOptions options, ReportPart part)
        {
            renderer.WriteToFileAsync(data, path, options, part).GetAwaiter().GetResult();
            Console.WriteLine($"{(part == ReportPart.Main ? "Report" : "Technical appendix")} written to {path}");
        }
    }

    private static int Usage(string message)
    {
        Console.Error.WriteLine($"[ERROR] {message}");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("AD-Security-Scanner report renderer");
        Console.WriteLine();
        Console.WriteLine("Usage: AD-Security-Scanner-Report <findings.json> [<findings.json> ...] [--output-dir <folder>] [--customer <name>] [--author <name>] [--only report,appendix,dashboard]");
        Console.WriteLine();
        Console.WriteLine("  <findings.json>  findings file of the AD-Security-Scanner Basic or Advanced (layout version 3.x); the language of the file is the language of the documents");
        Console.WriteLine("  --output-dir     folder of the documents (default: the folder of the findings file)");
        Console.WriteLine("  --customer       name of the customer on the cover (default: the domain)");
        Console.WriteLine("  --author         author on the cover");
        Console.WriteLine("  --only           write only some documents: report (HTML for printing to PDF), appendix (technical appendix), dashboard (interactive)");
        Console.WriteLine();
        Console.WriteLine("Exit codes: 0 done, 1 error, 2 invalid command line.");
    }
}
