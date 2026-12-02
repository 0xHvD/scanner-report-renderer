"""The one schema of the findings file of every scanner (resources/findings.schema.json) and a small validator for it.

The validator knows the keywords of JSON Schema 2020-12 that the schema uses and nothing more, so that the renderer needs no package
beyond the standard library. A schema with another keyword is refused (SchemaError): extend the validator before you use a new keyword.
`format` is an annotation and is not checked."""

from __future__ import annotations

import functools
import json
import re
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator

from .report_content import layout_at_least

#: The file of the schema in adsr_report/resources; the same file as docs/schema/findings.schema.json of the scanner repository.
SCHEMA_FILE = "findings.schema.json"

_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "resources" / SCHEMA_FILE

#: The pointer of the test that tells a baseline document from a findings document.
BASELINE_DOCUMENT = "#/$defs/isBaselineDocument"

#: The first layout of each kind of document that the schema describes; older files are read without a check.
FIRST_FINDINGS_LAYOUT = (3, 4)
FIRST_BASELINE_LAYOUT = (1, 4)

_ANNOTATIONS = {"$schema", "$id", "$comment", "$defs", "title", "description", "format", "default", "examples"}
_KEYWORDS = {"$ref", "type", "enum", "const", "required", "properties", "additionalProperties", "items", "minItems", "maxItems",
             "minLength", "pattern", "minimum", "maximum", "allOf", "not", "if", "then", "else"}


class SchemaError(Exception):
    """The schema uses a keyword or a reference the validator does not know."""


@functools.lru_cache(maxsize=1)
def schema() -> dict:
    """The schema as read from the resources of the renderer."""
    try:
        with open(_SCHEMA_PATH, "r", encoding="utf-8-sig") as stream:
            return json.load(stream)
    except OSError as ex:
        raise RuntimeError(f"The schema of the findings file ({SCHEMA_FILE}) is missing from the resources of the renderer.") from ex


def violations(document: Any, pointer: str = "#") -> list[str]:
    """Every place where the document departs from the schema (or from the part at `pointer`), as `<JSON path>: <what is wrong>`, in the
    order of the document; empty when it follows the schema."""
    root = schema()
    found = list(_check(root, _resolve(root, pointer), document, "$"))
    return list(dict.fromkeys(found))


def matches(document: Any, pointer: str = "#") -> bool:
    """True when the document follows the schema (or the part at `pointer`)."""
    root = schema()
    return next(_check(root, _resolve(root, pointer), document, "$"), None) is None


def is_baseline_document(document: Any) -> bool:
    """The kind of document by the test of the schema: a baseline document has `baselines` (a list) and no `findings`."""
    return matches(document, BASELINE_DOCUMENT)


def document_violations(document: Any) -> list[str]:
    """The places where a findings file departs from the schema. A file of a layout older than the schema (3.3, 1.3 and before) is not
    checked: the schema does not describe it, and the renderer reads it by the rules of its layout."""
    meta = document.get("metadata") if isinstance(document, dict) else None
    version = meta.get("schemaVersion") if isinstance(meta, dict) else None
    first = FIRST_BASELINE_LAYOUT if is_baseline_document(document) else FIRST_FINDINGS_LAYOUT
    if not isinstance(version, str) or not layout_at_least(version, *first):
        return []
    return violations(document)


def check_schema() -> None:
    """Raises SchemaError when the schema uses a keyword the validator does not know or a reference that leads nowhere."""
    root = schema()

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
