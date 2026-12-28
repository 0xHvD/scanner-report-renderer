"""The schemas of the findings file of every scanner and a small validator for them.

resources/findings.schema.json describes format 4.0, the one layout of every scanner; resources/findings-legacy.schema.json describes the
layouts before it (AD-Security Scanner 3.x, Baseline-Security Scanner 1.x). Both are copies of the files of the same name in docs/schema of
the scanner repository. The validator knows the keywords of JSON Schema 2020-12 that the schemas use and nothing more, so that the renderer
needs no package beyond the standard library. A schema with another keyword is refused (SchemaError): extend the validator before you use
a new keyword. `format` is an annotation and is not checked."""

from __future__ import annotations

import functools
import importlib.resources
import json
import re
from decimal import Decimal
from typing import Any, Iterator

from .document import layout_at_least

#: The schema of format 4.0 in adsr_report/resources; the same file as docs/schema/findings.schema.json of the scanner repository.
SCHEMA_FILE = "findings.schema.json"

#: The schema of the layouts before 4.0 (3.x, 1.x); the same file as docs/schema/findings-legacy.schema.json of the scanner repository.
LEGACY_SCHEMA_FILE = "findings-legacy.schema.json"

SCHEMA_FILES = (SCHEMA_FILE, LEGACY_SCHEMA_FILE)

# importlib.resources, not __file__: the resources must also load from a zip application (.pyz).
_RESOURCES = importlib.resources.files("adsr_report") / "resources"

#: The pointer of the test of the legacy schema that tells a baseline document from a findings document (layouts 3.x and 1.x).
BASELINE_DOCUMENT = "#/$defs/isBaselineDocument"

#: The first major layout of format 4.0: one layout for every scanner, the kind of document in metadata.documentKind.
FORMAT_4_MAJOR = 4

#: The first layout of each kind of legacy document that the legacy schema describes; older files are read without a check.
FIRST_FINDINGS_LAYOUT = (3, 4)
FIRST_BASELINE_LAYOUT = (1, 4)

_ANNOTATIONS = {"$schema", "$id", "$comment", "$defs", "title", "description", "format", "default", "examples"}
_KEYWORDS = {"$ref", "type", "enum", "const", "required", "properties", "additionalProperties", "items", "minItems", "maxItems",
             "minLength", "pattern", "minimum", "maximum", "allOf", "not", "if", "then", "else"}


class SchemaError(Exception):
    """The schema uses a keyword or a reference the validator does not know."""


@functools.lru_cache(maxsize=None)
def schema(name: str = SCHEMA_FILE) -> dict:
    """A schema as read from the resources of the renderer: format 4.0 (SCHEMA_FILE) or the legacy layouts (LEGACY_SCHEMA_FILE)."""
    try:
        with (_RESOURCES / name).open("r", encoding="utf-8-sig") as stream:
            return json.load(stream)
    except OSError as ex:
        raise RuntimeError(f"The schema of the findings file ({name}) is missing from the resources of the renderer.") from ex


def violations(document: Any, pointer: str = "#", name: str = SCHEMA_FILE) -> list[str]:
    """Every place where the document departs from the schema `name` (or from its part at `pointer`), as `<JSON path>: <what is wrong>`,
    in the order of the document; empty when it follows the schema."""
    return violations_of(schema(name), document, pointer)


def violations_of(root: dict, document: Any, pointer: str = "#") -> list[str]:
    """Like violations(), against a schema given as a dict: the shared validator cases (tests/fixtures/format-4.0/validator-cases.json) use
    small schemas of their own."""
    found = list(_check(root, _resolve(root, pointer), document, "$"))
    return list(dict.fromkeys(found))


def matches(document: Any, pointer: str = "#", name: str = SCHEMA_FILE) -> bool:
    """True when the document follows the schema `name` (or its part at `pointer`)."""
    root = schema(name)
    return next(_check(root, _resolve(root, pointer), document, "$"), None) is None


def major_of(document: Any) -> int | None:
    """The major number of metadata.schemaVersion, or None when the file has none."""
    meta = document.get("metadata") if isinstance(document, dict) else None
    version = meta.get("schemaVersion") if isinstance(meta, dict) else None
    found = re.match(r"^(\d+)(?:\.|$)", version) if isinstance(version, str) else None
    return int(found.group(1)) if found else None


def schema_file_for(schema_version: str | None) -> str:
    """The schema that describes a layout: format 4.0 and later, else the legacy schema."""
    found = re.match(r"^(\d+)(?:\.|$)", schema_version or "")
    return SCHEMA_FILE if found and int(found.group(1)) >= FORMAT_4_MAJOR else LEGACY_SCHEMA_FILE


def is_baseline_document(document: Any) -> bool:
    """The kind of document. Format 4.0 names it (metadata.documentKind baseline); a legacy file is a baseline document by the test of the
    legacy schema: it has `baselines` (a list) and no `findings`."""
    major = major_of(document)
    if major is not None and major >= FORMAT_4_MAJOR:
        meta = document.get("metadata")
        return isinstance(meta, dict) and meta.get("documentKind") == "baseline"
    return matches(document, BASELINE_DOCUMENT, LEGACY_SCHEMA_FILE)


def is_described(document: Any) -> bool:
    """True when a schema describes the layout of the file: format 4.0 and later, or a legacy layout 3.4 / 1.4 and later."""
    meta = document.get("metadata") if isinstance(document, dict) else None
    version = meta.get("schemaVersion") if isinstance(meta, dict) else None
    if not isinstance(version, str):
        return False
    if schema_file_for(version) == SCHEMA_FILE:
        return True
    first = FIRST_BASELINE_LAYOUT if is_baseline_document(document) else FIRST_FINDINGS_LAYOUT
    return layout_at_least(version, *first)


def document_violations(document: Any) -> list[str]:
    """The places where a findings file departs from the schema of its layout: format 4.0 and later by SCHEMA_FILE, 3.4 / 1.4 and later
    by LEGACY_SCHEMA_FILE. A file of a layout older than 3.4 / 1.4 is not checked: no schema describes it, and the renderer reads it by the
    rules of its layout."""
    if not is_described(document):
        return []
    return violations(document, name=schema_file_for(document["metadata"]["schemaVersion"]))


def check_schema(name: str | None = None) -> None:
    """Raises SchemaError when a schema (both when `name` is None) uses a keyword the validator does not know or a reference that leads
    nowhere."""
    if name is None:
        for each in SCHEMA_FILES:
            check_schema(each)
        return
    check_schema_of(schema(name))


def check_schema_of(root: dict) -> None:
    """Like check_schema(), for a schema given as a dict."""

    def walk(node: Any, where: str) -> None:
        if isinstance(node, bool):
            return
        if not isinstance(node, dict):
            raise SchemaError(f"{where} is not a schema")
        unknown = set(node) - _KEYWORDS - _ANNOTATIONS
        if unknown:
            raise SchemaError(f"{where} uses keywords the validator does not know: {', '.join(sorted(unknown))}")
        if "$ref" in node:
            _resolve(root, node["$ref"])
        for key in ("additionalProperties", "items", "not", "if", "then", "else"):
            if key in node:
                walk(node[key], f"{where}/{key}")
        for key in ("properties", "$defs"):
            for name, sub in node.get(key, {}).items():
                walk(sub, f"{where}/{key}/{name}")
        for i, sub in enumerate(node.get("allOf", [])):
            walk(sub, f"{where}/allOf/{i}")

    walk(root, "#")


# ------------------------------------------------------------------ the validator

def _resolve(root: dict, pointer: str) -> Any:
    if not pointer.startswith("#"):
        raise SchemaError(f"Only references into the schema itself are supported: {pointer}")
    node: Any = root
    for part in [p for p in pointer[1:].split("/") if p]:
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise SchemaError(f"The reference {pointer} leads nowhere.")
        node = node[part]
    return node


def _check(root: dict, node: Any, value: Any, path: str) -> Iterator[str]:
    """Yields the violations of `value` against the schema `node`, lazily (matches() stops at the first one)."""
    if node is True:
        return
    if node is False:
        yield f"{path}: is not allowed here"
        return
    unknown = set(node) - _KEYWORDS - _ANNOTATIONS
    if unknown:
        raise SchemaError(f"The schema uses keywords the validator does not know: {', '.join(sorted(unknown))}")

    if "$ref" in node:
        yield from _check(root, _resolve(root, node["$ref"]), value, path)

    if "type" in node:
        types = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_is_type(value, t) for t in types):
            yield f"{path}: is {_type_name(value)}, expected {' or '.join(types)}"
            return
    if "const" in node and not _same(value, node["const"]):
        yield f"{path}: is {_show(value)}, expected {_show(node['const'])}"
    if "enum" in node and not any(_same(value, option) for option in node["enum"]):
        yield f"{path}: is {_show(value)}, expected one of {', '.join(_show(o) for o in node['enum'])}"

    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            yield f"{path}: is empty" if node["minLength"] == 1 else f"{path}: is shorter than {node['minLength']} characters"
        if "pattern" in node and not re.search(node["pattern"], value):
            yield f"{path}: is {_show(value)}, which does not match {node['pattern']}"
    if _is_type(value, "number"):
        if "minimum" in node and value < node["minimum"]:
            yield f"{path}: is {value}, the minimum is {node['minimum']}"
        if "maximum" in node and value > node["maximum"]:
            yield f"{path}: is {value}, the maximum is {node['maximum']}"

    if isinstance(value, dict):
        for name in node.get("required", []):
            if name not in value:
                yield f"{path}: lacks the required field '{name}'"
        properties = node.get("properties", {})
        for name, sub in properties.items():
            if name in value:
                yield from _check(root, sub, value[name], _member(path, name))
        if "additionalProperties" in node:
            for name in value:
                if name not in properties:
                    yield from _check(root, node["additionalProperties"], value[name], _member(path, name))

    if isinstance(value, list):
        if "minItems" in node and len(value) < node["minItems"]:
            yield f"{path}: has {len(value)} entries, at least {node['minItems']} expected"
        if "maxItems" in node and len(value) > node["maxItems"]:
            yield f"{path}: has {len(value)} entries, at most {node['maxItems']} expected"
        if "items" in node:
            for i, item in enumerate(value):
                yield from _check(root, node["items"], item, f"{path}[{i}]")

    for sub in node.get("allOf", []):
        yield from _check(root, sub, value, path)
    if "not" in node and next(_check(root, node["not"], value, path), None) is None:
        yield f"{path}: must not match {_name(node['not'])}"
    if "if" in node:
        branch = "then" if next(_check(root, node["if"], value, path), None) is None else "else"
        if branch in node:
            yield from _check(root, node[branch], value, path)


def _is_type(value: Any, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        # 55.0 is not taken for 55: the readers of the renderer refuse it as well
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float, Decimal)) and not isinstance(value, bool)
    if name == "string":
        return isinstance(value, str)
    if name == "array":
        return isinstance(value, list)
    if name == "object":
        return isinstance(value, dict)
    raise SchemaError(f"Unknown type in the schema: {name}")


def _same(a: Any, b: Any) -> bool:
    """Equality of JSON values: true is not 1, 1.0 is 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_type(a, "number") and _is_type(b, "number"):
        return Decimal(str(a)) == Decimal(str(b))
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return type(a) is type(b) and a == b


def _type_name(value: Any) -> str:
    for name in ("null", "boolean", "integer", "number", "string", "array", "object"):
        if _is_type(value, name):
            return "a number with a fraction" if name == "number" else name
    return type(value).__name__


def _show(value: Any) -> str:
    if isinstance(value, str):
        return repr(value if len(value) <= 60 else value[:57] + "...")
    return json.dumps(value, default=str)


def _name(node: Any) -> str:
    ref = node.get("$ref") if isinstance(node, dict) else None
    return ref.rsplit("/", 1)[-1] if isinstance(ref, str) else "the schema of 'not'"


def _member(path: str, name: str) -> str:
    return f"{path}.{name}" if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$-]*", name) else f"{path}[{json.dumps(name)}]"
