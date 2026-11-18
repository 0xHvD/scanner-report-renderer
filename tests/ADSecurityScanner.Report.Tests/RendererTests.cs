using System.Text.RegularExpressions;
using ADSecurityScanner.Report.Model;
using ADSecurityScanner.Report.Rendering;
using Xunit;

namespace ADSecurityScanner.Report.Tests;

public class RendererTests
{
    private static string Fixture(string language) => Path.Combine(AppContext.BaseDirectory, "Fixtures", $"sample-{language}-Findings.json");

    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    public void The_findings_file_is_read_completely(string language)
    {
        var data = FindingsReader.Read(Fixture(language));

        Assert.Equal(language, data.Language);
        Assert.Equal(ScanProfile.Advanced, data.Profile);
        Assert.NotEmpty(data.Areas);
        Assert.NotEmpty(data.Findings);
        Assert.NotEmpty(data.Plan.Phases);
        Assert.Contains(data.Findings, f => f.Outcome == CheckOutcome.Fail);
        Assert.Contains(data.Findings, f => f.AttackPaths.Count > 0);
    }

    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    public void Report_appendix_and_dashboard_are_rendered_in_the_language_of_the_file(string language)
    {
        var data = FindingsReader.Read(Fixture(language));
        var options = new ReportOptions("Muster GmbH", "Tester");
        var renderer = new ReportRenderer();

        var report = renderer.Render(data, options);
        var appendix = renderer.Render(data, options, ReportPart.Appendix);
        var dashboard = new DashboardRenderer().Render(data, options);

        foreach (var html in new[] { report, appendix, dashboard })
        {
            Assert.StartsWith("<!doctype html>", html);
            Assert.Contains($"lang=\"{language}\"", html);
            Assert.Contains("Muster GmbH", html);
            Assert.DoesNotContain("<script src=", html);   // self-contained: no external resource
        }

        Assert.Contains(language == "de" ? "Maßnahmenplan" : "Action plan", report);
        Assert.Contains(language == "de" ? "Technischer<br>Anhang" : "Technical<br>appendix", appendix);
        Assert.Contains("dashboard-data", dashboard);
    }

    [Fact]
    public void Without_options_the_domain_names_the_customer()
    {
        var data = FindingsReader.Read(Fixture("en"));

        var html = new ReportRenderer().Render(data);

        Assert.Contains(data.Domain, html);
    }

    [Fact]
    public void Findings_text_is_html_encoded()
    {
        var data = FindingsReader.Read(Fixture("en"));
        var first = data.Findings.First(f => f.Outcome == CheckOutcome.Fail && f.Definition.Id != ScanData.AttackPathCheckId);
        var hostile = data with { Findings = data.Findings.Select(f => f == first ? f with { Summary = "<script>alert('x')</script>" } : f).ToList() };

        var report = new ReportRenderer().Render(hostile);
        var appendix = new ReportRenderer().Render(hostile, null, ReportPart.Appendix);
        var dashboard = new DashboardRenderer().Render(hostile);

        Assert.DoesNotContain("<script>alert('x')</script>", report);
        Assert.DoesNotContain("<script>alert('x')</script>", appendix);
        Assert.DoesNotContain("<script>alert('x')</script>", dashboard);
    }

    [Fact]
    public void No_document_names_another_tool_or_the_former_project_name()
    {
        foreach (var language in new[] { "en", "de" })
        {
            var data = FindingsReader.Read(Fixture(language));
            var documents = new[] { new ReportRenderer().Render(data), new ReportRenderer().Render(data, null, ReportPart.Appendix), new DashboardRenderer().Render(data) };

            foreach (var html in documents)
            {
                Assert.DoesNotMatch(new Regex("castlepong|pingcastle|purple knight|audittap", RegexOptions.IgnoreCase), html);
            }
        }
    }

    [Fact]
    public void A_file_of_another_layout_version_is_refused_with_a_clear_message()
    {
        var path = Path.Combine(Path.GetTempPath(), "adsecscan-report-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{\"metadata\":{\"schemaVersion\":\"2.0\"},\"findings\":[]}");

            var ex = Assert.Throws<InvalidDataException>(() => FindingsReader.Read(path));

            Assert.Contains("2.0", ex.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void A_file_that_is_no_findings_file_is_refused()
    {
        var path = Path.Combine(Path.GetTempPath(), "adsecscan-report-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{\"hello\":1}");

            Assert.Throws<InvalidDataException>(() => FindingsReader.Read(path));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
