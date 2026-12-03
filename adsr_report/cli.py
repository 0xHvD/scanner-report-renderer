"""The command line of the report renderer. Exit codes: 0 done, 1 error, 2 invalid command line."""

from __future__ import annotations

import os
import sys
from typing import Optional, Sequence

from .model import BaselineData, InvalidDataError, ReportOptions, read_document_checked, schema_file_for
from .rendering import BaselineDashboardRenderer, BaselineReportRenderer, DashboardRenderer, ReportPart, ReportRenderer

_PARTS = ("report", "appendix", "dashboard")

#: How many departures from the schema are listed one by one.
_MAX_LISTED_VIOLATIONS = 20


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        return _run(args)
    except (InvalidDataError, OSError) as ex:
        print(f"[ERROR] {ex}", file=sys.stderr)
        return 1


def _run(args: list[str]) -> int:
    if not args or any(a in ("--help", "-h", "-?") for a in args):
        _print_usage()
        return 2 if not args else 0

    inputs: list[str] = []
    output_dir: Optional[str] = None
    customer: Optional[str] = None
    author: Optional[str] = None
    parts = set(_PARTS)
    i = 0
    while i < len(args):
        arg = args[i]
        has_value = i + 1 < len(args)
        if arg == "--output-dir" and has_value:
            i += 1
            output_dir = args[i]
        elif arg == "--customer" and has_value:
            i += 1
            customer = args[i]
        elif arg == "--author" and has_value:
            i += 1
            author = args[i]
        elif arg == "--only" and has_value:
            i += 1
            parts = {p.strip().lower() for p in args[i].split(",") if p.strip()}
            if not parts or any(p not in _PARTS for p in parts):
                return _usage("--only takes report, appendix and dashboard, separated by commas.")
        elif arg.startswith("--"):
            return _usage(f"Unknown option or missing value: '{arg}'.")
        else:
            inputs.append(arg)
        i += 1

    if not inputs:
        return _usage("No findings file given.")

    options = ReportOptions(customer, author)
    for source in inputs:
        data, violations = read_document_checked(source)
        _warn_violations(source, violations, schema_file_for(data.schema_version))
        # the file says which scanner wrote it: the Active Directory scanner or the baseline scanner
        baseline = isinstance(data, BaselineData)
        report_renderer = BaselineReportRenderer() if baseline else ReportRenderer()
        dashboard_renderer = BaselineDashboardRenderer() if baseline else DashboardRenderer()
        directory = output_dir if output_dir is not None else (os.path.dirname(os.path.abspath(source)) or ".")
        os.makedirs(directory, exist_ok=True)
        name = os.path.basename(source)
        stem = name[: -len("-Findings.json")] if name.lower().endswith("-findings.json") else os.path.splitext(name)[0]
        german = data.language.lower() == "de"

        if "report" in parts:
            report_renderer.write_to_file(data, os.path.join(directory, stem + "-Report.html"), options, ReportPart.MAIN)
            print(f"Report written to {os.path.join(directory, stem + '-Report.html')}")

        if "appendix" in parts:
            path = os.path.join(directory, stem + ("-Anhang.html" if german else "-Appendix.html"))
            report_renderer.write_to_file(data, path, options, ReportPart.APPENDIX)
            print(f"Technical appendix written to {path}")

        if "dashboard" in parts:
            path = os.path.join(directory, stem + "-Dashboard.html")
            dashboard_renderer.write_to_file(data, path, options)
            print(f"Dashboard written to {path}")

    return 0


def _warn_violations(source: str, violations: list[str], schema_file: str) -> None:
    """Lists where the file departs from the schema of its layout. The documents are written anyway; what is missing gets the defaults of
    the reader."""
    if not violations:
        return
    print(f"[WARN] '{source}' departs from the schema of the findings file ({schema_file}) in {len(violations)} place(s); "
          "the documents are written anyway, with defaults for what is missing:", file=sys.stderr)
    for violation in violations[:_MAX_LISTED_VIOLATIONS]:
        print(f"[WARN]   {violation}", file=sys.stderr)
    if len(violations) > _MAX_LISTED_VIOLATIONS:
        print(f"[WARN]   ... and {len(violations) - _MAX_LISTED_VIOLATIONS} more", file=sys.stderr)


def _usage(message: str) -> int:
    print(f"[ERROR] {message}", file=sys.stderr)
    _print_usage()
    return 2


def _print_usage() -> None:
    print("r-tec Security Scanner report renderer")
    print()
    print("Usage: r-tec-Security-Scanner-Report <findings.json> [<findings.json> ...] [--output-dir <folder>] [--customer <name>] [--author <name>] [--only report,appendix,dashboard]")
    print()
    print("  <findings.json>  findings file of the AD-Security Scanner, Basic or Advanced (layout version 3.x), or of the Baseline-Security Scanner (layout version 1.x); the language of the file is the language of the documents")
    print("  --output-dir     folder of the documents (default: the folder of the findings file)")
    print("  --customer       name of the customer on the cover (default: the domain)")
    print("  --author         author on the cover")
    print("  --only           write only some documents: report (HTML for printing to PDF), appendix (technical appendix), dashboard (interactive)")
    print()
    print("Exit codes: 0 done, 1 error, 2 invalid command line.")
