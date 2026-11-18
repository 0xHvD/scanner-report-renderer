using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Report.Rendering;

/// <summary>
/// Minimal, injection-safe Markdown renderer for the narrative blocks of a finding
/// (paragraphs, bullet/numbered lists, fenced code, inline code, bold and http(s) links).
/// All input is HTML-encoded before any markup is produced.
/// </summary>
internal static class MarkdownLite
{
    private static readonly Regex BoldPattern = new(@"\*\*(.+?)\*\*", RegexOptions.Compiled);
    private static readonly Regex CodePattern = new(@"`([^`]+)`", RegexOptions.Compiled);
    private static readonly Regex LinkPattern = new(@"\[([^\]]+)\]\((https?://[^)\s]+)\)", RegexOptions.Compiled);
    private static readonly Regex BareUrlPattern = new(@"https?://[^\s<>""'`]+", RegexOptions.Compiled);
    private static readonly Regex ListItemPattern = new(@"^(\s*)([-*]|\d+[.)])\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex HeadingPattern = new(@"^#{1,6}\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex RulePattern = new(@"^(-{3,}|\*{3,})$", RegexOptions.Compiled);

    public static string ToHtml(string? markdown)
    {
        if (string.IsNullOrWhiteSpace(markdown))
        {
            return string.Empty;
        }

        var html = new StringBuilder();
        var lines = markdown.Replace("\r\n", "\n").Split('\n');
        var paragraph = new List<string>();
        var inCode = false;
        var codeBuffer = new StringBuilder();
        string? openList = null;

        void FlushParagraph()
        {
            if (paragraph.Count == 0)
            {
                return;
            }

            html.Append("<p>")
                .Append(string.Join("<br/>", paragraph.Select(Inline)))
                .AppendLine("</p>");
            paragraph.Clear();
        }

        void CloseList()
        {
            if (openList is not null)
            {
                html.AppendLine($"</{openList}>");
                openList = null;
            }
        }

        foreach (var rawLine in lines)
        {
            var line = rawLine.TrimEnd();

            var fence = line.TrimStart();
            if (inCode ? fence.TrimEnd() == "```" : fence.StartsWith("```", StringComparison.Ordinal))
            {
                if (inCode)
                {
                    html.Append("<pre class=\"code\"><code>")
                        .Append(WebUtility.HtmlEncode(codeBuffer.ToString().TrimEnd('\n')))
                        .AppendLine("</code></pre>");
                    codeBuffer.Clear();
                    inCode = false;
                }
                else
                {
                    FlushParagraph();
                    CloseList();
                    inCode = true;
                }

                continue;
            }

            if (inCode)
            {
                codeBuffer.AppendLine(rawLine);
                continue;
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                FlushParagraph();
                CloseList();
                continue;
            }

            var trimmed = line.TrimStart();
            var heading = HeadingPattern.Match(trimmed);
            if (heading.Success)
            {
                FlushParagraph();
                CloseList();
                html.Append("<div class=\"md-h\">").Append(Inline(heading.Groups[1].Value.Trim())).AppendLine("</div>");
                continue;
            }

            if (RulePattern.IsMatch(trimmed))
            {
                FlushParagraph();
                CloseList();
                html.AppendLine("<hr/>");
                continue;
            }

            var match = ListItemPattern.Match(line);
            if (match.Success)
            {
                FlushParagraph();
                var kind = char.IsDigit(match.Groups[2].Value[0]) ? "ol" : "ul";
                if (openList != kind)
                {
                    CloseList();
                    // a list that continues the numbering of an earlier one ("2." after bullets or a blank line) keeps its number
                    var number = kind == "ol" && int.TryParse(match.Groups[2].Value.TrimEnd('.', ')'), out var n) && n > 1 ? $" start=\"{n}\"" : string.Empty;
                    html.AppendLine($"<{kind}{number}>");
                    openList = kind;
                }

                var indent = Math.Min(match.Groups[1].Value.Length / 2, 6) * 12;
                html.Append("<li style=\"margin-left:").Append(indent).Append("px\">")
                    .Append(Inline(match.Groups[3].Value))
                    .AppendLine("</li>");
                continue;
            }

            if (openList is not null && line.StartsWith(' '))
            {
                // continuation line of a list item
                html.Append("<li class=\"cont\">").Append(Inline(trimmed)).AppendLine("</li>");
                continue;
            }

            CloseList();
            paragraph.Add(line);
        }

        if (inCode)
        {
            html.Append("<pre class=\"code\"><code>")
                .Append(WebUtility.HtmlEncode(codeBuffer.ToString().TrimEnd('\n')))
                .AppendLine("</code></pre>");
        }

        FlushParagraph();
        CloseList();
        return html.ToString();
    }

    /// <summary>
    /// Inline markup on the raw text: code spans, links and bare URLs are cut out first and put back after the rest has been
    /// encoded, so that an encoded entity ("&amp;quot;") can never become part of a URL and nothing inside code is formatted.
    /// </summary>
    private static string Inline(string text)
    {
        var parts = new List<string>();
        string Hold(string html)
        {
            parts.Add(html);
            return "\u0001" + (parts.Count - 1) + "\u0002";
        }

        var work = text.Replace("\u0001", string.Empty).Replace("\u0002", string.Empty);
        work = CodePattern.Replace(work, m => Hold("<code>" + WebUtility.HtmlEncode(m.Groups[1].Value) + "</code>"));
        work = LinkPattern.Replace(work, m => Hold(Anchor(m.Groups[2].Value, WebUtility.HtmlEncode(m.Groups[1].Value))));
        work = BareUrlPattern.Replace(work, m =>
        {
            var url = TrimUrl(m.Value, out var tail);
            return Hold(Anchor(url, WebUtility.HtmlEncode(url))) + tail;
        });

        var encoded = WebUtility.HtmlEncode(work);
        encoded = BoldPattern.Replace(encoded, "<strong>$1</strong>");
        return Regex.Replace(encoded, "\u0001(\\d+)\u0002", m => parts[int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture)]);
    }

    private static string Anchor(string url, string label) =>
        "<a href=\"" + WebUtility.HtmlEncode(url) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" + label + "</a>";

    /// <summary>Cuts trailing punctuation off a bare URL; a closing parenthesis stays when the URL contains the opening one.</summary>
    private static string TrimUrl(string url, out string tail)
    {
        var end = url.Length;
        while (end > 0)
        {
            var c = url[end - 1];
            var unbalancedParenthesis = c == ')' && url[..end].Count(x => x == ')') > url[..end].Count(x => x == '(');
            if (c is '.' or ',' or ';' or ':' or '!' or '?' or ']' or '}' || unbalancedParenthesis)
            {
                end--;
                continue;
            }

            break;
        }

        tail = WebUtility.HtmlEncode(url[end..]);
        return url[..end];
    }
}
