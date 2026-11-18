using System.Globalization;

namespace ADSecurityScanner.Report.Model;

// The model of the renderer: exactly what the findings JSON of the scanner contains (docs/findings-contract.md), nothing of the scanner itself.

public enum CheckOutcome { Pass, Warning, Fail, NotApplicable, Error, Accepted }

public enum CheckSeverity { Low, Medium, High, Critical }

public enum ScanProfile { Basic, Advanced }

/// <summary>A text in both languages (the audit areas carry both in the findings file).</summary>
public sealed record AuditText(string De, string En);

public sealed record AuditArea(string Id, int Order, AuditText Title, AuditText Short, AuditText Summary, IReadOnlyList<ScanProfile> Profiles, IReadOnlyList<AuditText> ManualReview)
{
    public bool IsIn(ScanProfile profile) => Profiles.Contains(profile);
}

public sealed record AuditAreaResult(
    AuditArea Area,
    string Status,
    int? Index,
    int Checks,
    int Assessed,
    int Passed,
    int Failed,
    int Warnings,
    int Accepted,
    int NotAssessed,
    IReadOnlyList<string> CheckIds);

/// <summary>The static part of a finding (what the scanner calls the check definition).</summary>
public sealed record FindingDefinition(
    string Id,
    string Title,
    string Category,
    CheckSeverity Severity,
    decimal CvssScore,
    decimal PostureWeight,
    string RiskAndImpact,
    string MitigationGuidance,
    IReadOnlyList<string> AdditionalReferences,
    IReadOnlyList<string> MitreAttackTechniques,
    string? AuditAreaId,
    IReadOnlyList<string> AuditAreaIds);

public sealed record Finding(
    FindingDefinition Definition,
    CheckOutcome Outcome,
    string Summary,
    string Remediation,
    string TechnicalBackground,
    string BestPracticeReference,
    int DisplayedAffectedCount,
    IReadOnlyList<string> FindingDetails,
    IReadOnlyList<AttackPath> AttackPaths);

public sealed record AttackPathStep(string From, string FromKind, string Relation, string To, string ToKind);

public sealed record AttackPath(string Entry, string EntryKind, int Length, IReadOnlyList<AttackPathStep> Steps, int ExposedUsers);

/// <summary>What the person who renders adds to the findings: the name of the customer and the author on the cover.</summary>
public sealed record ReportOptions(string? Customer = null, string? Author = null);

public sealed record PostureScore(int Index, string Grade, int Coverage);

public sealed record PlanPackage(string Id, string Title, string Goal, string Owner, string Effort, int Failed, int Warnings, int Objects, int IndexBefore, int IndexAfter, IReadOnlyList<string> Findings);

public sealed record PlanPhase(int Number, string Title, string When, int IndexAfter, IReadOnlyList<PlanPackage> Packages);

public sealed record ActionPlan(int IndexNow, IReadOnlyList<PlanPhase> Phases);

/// <summary>One findings file, read completely.</summary>
public sealed record ScanData(
    string Language,
    ScanProfile Profile,
    string ProfileTitle,
    string Domain,
    DateTimeOffset CompletedAt,
    string ToolVersion,
    bool Simulation,
    bool Passive,
    PostureScore Posture,
    IReadOnlyList<string> CollectionWarnings,
    IReadOnlyList<AuditAreaResult> Areas,
    IReadOnlyList<Finding> Findings,
    ActionPlan Plan)
{
    /// <summary>Id of the check whose findings carry the attack paths.</summary>
    public const string AttackPathCheckId = "PC-PATH-001";

    /// <summary>The audit area a finding belongs to in this profile; <c>null</c> when it belongs to none.</summary>
    public AuditArea? AreaOf(FindingDefinition definition) =>
        Areas.FirstOrDefault(a => string.Equals(a.Area.Id, definition.AuditAreaId, StringComparison.OrdinalIgnoreCase))?.Area;

    /// <summary>The index as the report shows it: <c>null</c> when too little could be assessed for a grade.</summary>
    public int? Index => Posture.Grade == "N/A" ? null : Posture.Index;
}

/// <summary>The scoring functions the report needs (the grade table is part of the scoring model of the scanner).</summary>
public static class PostureScoring
{
    public static string Grade(int index) => index switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 50 => "D",
        _ => "F"
    };

    public static decimal Weight(FindingDefinition definition) => definition.PostureWeight;
}

/// <summary>The language of the document that is rendered; set from <c>metadata.language</c> of the findings file. The texts are already in that language.</summary>
public static class Loc
{
    private static readonly AsyncLocal<string?> Current = new();

    public static bool IsGerman => string.Equals(Current.Value, "de", StringComparison.OrdinalIgnoreCase);

    public static string T(string text) => text;

    public static string Fragment(string text) => text;

    public static IDisposable Use(string? language)
    {
        var previous = Current.Value;
        Current.Value = language;
        return new Scope(previous);
    }

    private sealed class Scope(string? previous) : IDisposable
    {
        public void Dispose() => Current.Value = previous;
    }
}

internal static class Culture
{
    public static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
}
