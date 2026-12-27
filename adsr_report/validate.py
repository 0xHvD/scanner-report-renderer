"""Checks findings files against the schema of their layout, without writing documents:

    python -m adsr_report.validate <file>-Findings.json [...]

A file of format 4.0 is checked against findings.schema.json, a file of layout 3.4 / 1.4 and later against findings-legacy.schema.json;
an older layout is not checked. Prints one line per file and one line per departure (all of them, not cut short). Exit codes: 0 every file
follows its schema, 1 a file departs from it or cannot be read, 2 invalid command line. The scanner repository uses it to check the files
its scanners write against the same validator the renderer uses."""

from __future__ import annotations

import json
import sys
from decimal import Decimal

from .model import findings_schema
from .model.reader import refuse_constant
from .rendering.text import plural


def main(argv: list[str] | None = None) -> int:
    paths = sys.argv[1:] if argv is None else argv
    if not paths or any(p in ("-h", "--help") for p in paths):
        print("Usage: python -m adsr_report.validate <file>-Findings.json [...]", file=sys.stderr)
        return 2 if not paths else 0

    failed = False
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8-sig") as stream:
                document = json.load(stream, parse_float=Decimal, parse_constant=refuse_constant)
        except (OSError, ValueError, RecursionError) as ex:
            print(f"[ERROR] {path}: cannot be read: {ex}")
            failed = True
            continue

        meta = document.get("metadata") if isinstance(document, dict) else None
        version = meta.get("schemaVersion") if isinstance(meta, dict) else None
        if findings_schema.major_of(document) is None:
            print(f"[FAIL] {path}: is not a findings file: metadata.schemaVersion is missing or no version")
            failed = True
            continue
        if not findings_schema.is_described(document):
            print(f"[SKIP] {path}: layout {version} is older than every schema and is not checked")
            continue
        found = findings_schema.document_violations(document)
        schema_file = findings_schema.schema_file_for(version if isinstance(version, str) else None)
        if found:
            failed = True
            print(f"[FAIL] {path}: layout {version}, {plural(len(found), '1 departure', '{n} departures')} from {schema_file}")
            for violation in found:
                print(f"[FAIL]   {violation}")
        else:
            print(f"[OK]   {path}: layout {version}, follows {schema_file}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
