using System.Globalization;
using System.Text.Json;

namespace ADSecurityScanner.Report.Model;

/// <summary>Reads a findings file of the scanner (schema 3.x) into <see cref="ScanData"/>.</summary>
public static class FindingsReader
{
    /// <summary>The major version of the file layout the renderer understands.</summary>
    public const int SupportedMajorVersion = 3;

    /// <exception cref="InvalidDataException">The file is not a findings file of the scanner or has an unsupported version.</exception>
    public static ScanData Read(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var document = JsonDocument.Parse(stream);
            return Parse(document.RootElement);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"'{path}' is not valid JSON: {ex.Message}", ex);
        }
        catch (KeyNotFoundException ex)
        {
            throw new InvalidDataException($"'{path}' is not a findings file of the AD-Security-Scanner: {ex.Message}", ex);
        }
    }

    public static ScanData Parse(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("metadata", out var meta) || !root.TryGetProperty("findings", out var findings))
        {
            throw new InvalidDataException("The file has no 'metadata' and 'findings': it is not a findings file of the AD-Security-Scanner.");
        }

        var schema = Str(meta, "schemaVersion") ?? "0";
        if (!int.TryParse(schema.Split('.')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major) || major != SupportedMajorVersion)
        {
            throw new InvalidDataException($"The findings file has the layout version {schema}; this renderer reads version {SupportedMajorVersion}.x. Create the file again with a matching scanner.");
        }

        var profile = string.Equals(Str(meta, "profile"), "basic", StringComparison.OrdinalIgnoreCase) ? ScanProfile.Basic : ScanProfile.Advanced;
        var posture = root.GetProperty("posture");
        var areas = root.GetProperty("auditAreas").EnumerateArray().Select(Area).ToList();
        var plan = root.GetProperty("actionPlan");

        return new ScanData(
            Str(meta, "language") ?? "en",
            profile,
            Str(meta, "profileTitle") ?? (profile == ScanProfile.Basic ? "Basic AD Security Check" : "Advanced AD Security Check"),
            Str(meta, "domain") ?? string.Empty,
            meta.TryGetProperty("completedAt", out var completed) && completed.ValueKind == JsonValueKind.String ? completed.GetDateTimeOffset() : DateTimeOffset.UtcNow,
            meta.GetProperty("tool").TryGetProperty("version", out var version) ? version.GetString() ?? "unknown" : "unknown",
            Bool(meta, "simulation"),
            Bool(meta, "passiveMode"),
            new PostureScore(Int(posture, "index") ?? 0, Str(posture, "grade") ?? "N/A", Int(posture, "coverage") ?? 0),
            Strings(meta, "collectionWarnings"),
            areas,
            findings.EnumerateArray().Select(Finding).ToList(),
            new ActionPlan(Int(plan, "indexNow") ?? 0, plan.GetProperty("phases").EnumerateArray().Select(Phase).ToList()));
    }

    private static AuditAreaResult Area(JsonElement a) => new(
        new AuditArea(
            Str(a, "id") ?? string.Empty,
            Int(a, "order") ?? 0,
            Text(a.GetProperty("title")),
            a.TryGetProperty("shortTitle", out var shortTitle) ? Text(shortTitle) : Text(a.GetProperty("title")),
            Text(a.GetProperty("summary")),
            Strings(a, "profiles").Select(p => string.Equals(p, "basic", StringComparison.OrdinalIgnoreCase) ? ScanProfile.Basic : ScanProfile.Advanced).ToList(),
            a.TryGetProperty("manualReview", out var manual) ? manual.EnumerateArray().Select(Text).ToList() : new List<AuditText>()),
        Str(a, "status") ?? "na",
        Int(a, "index"),
        Int(a, "checks") ?? 0,
        Int(a, "assessed") ?? 0,
        Int(a, "passed") ?? 0,
        Int(a, "failed") ?? 0,
        Int(a, "warnings") ?? 0,
        Int(a, "accepted") ?? 0,
        Int(a, "notAssessed") ?? 0,
        Strings(a, "checkIds"));

    private static Finding Finding(JsonElement f)
    {
        var severity = Enum.TryParse<CheckSeverity>(Str(f, "severity"), ignoreCase: true, out var s) ? s : CheckSeverity.Low;
        var outcome = Enum.TryParse<CheckOutcome>(Str(f, "outcome"), ignoreCase: true, out var o) ? o : CheckOutcome.Error;
        var definition = new FindingDefinition(
            Str(f, "id") ?? string.Empty,
            Str(f, "title") ?? string.Empty,
            Str(f, "category") ?? string.Empty,
            severity,
            Dec(f, "cvssScore"),
            Dec(f, "postureWeight"),
            Str(f, "riskAndImpact") ?? string.Empty,
            Str(f, "mitigationGuidance") ?? string.Empty,
            Strings(f, "additionalReferences"),
            Strings(f, "mitreAttackTechniques"),
            Str(f, "auditArea"),
            Strings(f, "auditAreas"));
        var paths = new List<AttackPath>();
        if (f.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object && data.TryGetProperty("attackPaths", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            paths.AddRange(list.EnumerateArray().Select(p => new AttackPath(
                Str(p, "entry") ?? string.Empty,
                Str(p, "entryKind") ?? string.Empty,
                Int(p, "length") ?? 0,
                p.GetProperty("steps").EnumerateArray().Select(x => new AttackPathStep(Str(x, "from") ?? string.Empty, Str(x, "fromKind") ?? string.Empty, Str(x, "relation") ?? string.Empty, Str(x, "to") ?? string.Empty, Str(x, "toKind") ?? string.Empty)).ToList(),
                Int(p, "exposedUsers") ?? 0)));
        }

        return new Finding(
            definition,
            outcome,
            Str(f, "summary") ?? string.Empty,
            Str(f, "mitigationSteps") ?? string.Empty,
            Str(f, "technicalBackground") ?? string.Empty,
            Str(f, "referenceUrl") ?? string.Empty,
            Int(f, "affectedCount") ?? 0,
            Strings(f, "details"),
            paths);
    }

    private static PlanPhase Phase(JsonElement p) => new(
        Int(p, "number") ?? 0,
        Str(p, "title") ?? string.Empty,
        Str(p, "when") ?? string.Empty,
        Int(p, "indexAfter") ?? 0,
        p.GetProperty("packages").EnumerateArray().Select(k => new PlanPackage(
            Str(k, "id") ?? string.Empty,
            Str(k, "title") ?? string.Empty,
            Str(k, "goal") ?? string.Empty,
            Str(k, "owner") ?? string.Empty,
            Str(k, "effort") ?? string.Empty,
            Int(k, "failed") ?? 0,
            Int(k, "warnings") ?? 0,
            Int(k, "objects") ?? 0,
            Int(k, "indexBefore") ?? 0,
            Int(k, "indexAfter") ?? 0,
            Strings(k, "findings"))).ToList());

    private static AuditText Text(JsonElement e) => new(Str(e, "de") ?? string.Empty, Str(e, "en") ?? string.Empty);

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int? Int(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : null;

    private static decimal Dec(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDecimal() : 0m;

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private static List<string> Strings(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString() ?? string.Empty).ToList()
            : new List<string>();
}
