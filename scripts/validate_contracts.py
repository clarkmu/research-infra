#!/usr/bin/env python3
"""Validate the machine-readable contracts in contracts/.

Checks:
  * every JSON Schema is a valid Draft 2020-12 schema, with a unique $id under the
    contracts base URI;
  * every example in contracts/examples/valid/<schema>/ validates, and every example in
    contracts/examples/invalid/<schema>/ ({"why", "instance"}) is rejected;
  * every schema has at least one valid and one invalid example;
  * fs_path values in examples are consistent (text present iff raw is UTF-8, and equal);
  * OpenAPI documents are 3.1.x, every operation has a unique operationId and responses,
    and every $ref (local or into contracts/schemas) resolves.

Needs only jsonschema >= 4.10 and PyYAML. It runs offline, and no network fetch is
attempted: remote $refs are refused. Exit status 0 means all checks passed.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from urllib.parse import urldefrag

import jsonschema
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
SCHEMAS = CONTRACTS / "schemas"
EXAMPLES = CONTRACTS / "examples"
OPENAPI = CONTRACTS / "openapi"
BASE = "https://contracts.research-infra.invalid/schemas/"
HTTP_METHODS = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}


def load_schemas() -> dict[str, dict]:
    schemas = {}
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        schemas[path.name] = json.loads(path.read_text())
    return schemas


def _offline(uri):
    raise jsonschema.exceptions.RefResolutionError(f"remote reference refused (offline): {uri}")


def validator_for(name: str, schemas: dict[str, dict]) -> Draft202012Validator:
    store = {BASE + n: s for n, s in schemas.items()}
    resolver = jsonschema.RefResolver(BASE + name, schemas[name], store=store,
                                      handlers={"http": _offline, "https": _offline})
    return Draft202012Validator(schemas[name], resolver=resolver)


def check_schemas(schemas: dict[str, dict]) -> list[str]:
    errors, ids = [], set()
    for name, schema in schemas.items():
        try:
            Draft202012Validator.check_schema(schema)
        except jsonschema.exceptions.SchemaError as exc:
            errors.append(f"{name}: invalid schema: {exc.message}")
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append(f"{name}: $schema must be Draft 2020-12")
        if schema.get("$id") != BASE + name:
            errors.append(f"{name}: $id must be {BASE + name}")
        if schema.get("$id") in ids:
            errors.append(f"{name}: duplicate $id")
        ids.add(schema.get("$id"))
        if not schema.get("description") and name != "common.schema.json":
            errors.append(f"{name}: missing description (authority statement)")
    return errors


def _fs_paths(value):
    if isinstance(value, dict):
        if "raw" in value and set(value) <= {"raw", "text"}:
            yield value
        for v in value.values():
            yield from _fs_paths(v)
    elif isinstance(value, list):
        for v in value:
            yield from _fs_paths(v)


def check_fs_path(value: dict) -> str | None:
    raw = base64.urlsafe_b64decode(value["raw"] + "=" * (-len(value["raw"]) % 4))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "text must be absent for non-UTF-8 raw bytes" if "text" in value else None
    if "text" in value and value["text"] != text:
        return f"text {value['text']!r} does not match raw {text!r}"
    if "text" not in value and raw:
        return "text must be present when raw is valid UTF-8"
    return None


def check_examples(schemas: dict[str, dict]) -> tuple[list[str], int]:
    errors, count = [], 0
    stems = {n[: -len(".schema.json")] for n in schemas} - {"common"}
    for kind in ("valid", "invalid"):
        for directory in sorted((EXAMPLES / kind).iterdir()):
            if directory.name not in stems:
                errors.append(f"examples/{kind}/{directory.name}: no such schema")
    for stem in sorted(stems):
        v = validator_for(stem + ".schema.json", schemas)
        valid = sorted((EXAMPLES / "valid" / stem).glob("*.json"))
        invalid = sorted((EXAMPLES / "invalid" / stem).glob("*.json"))
        if not valid:
            errors.append(f"{stem}: no valid example")
        if not invalid:
            errors.append(f"{stem}: no invalid example")
        for path in valid:
            count += 1
            instance = json.loads(path.read_text())
            for err in v.iter_errors(instance):
                errors.append(f"valid/{stem}/{path.name}: {err.json_path}: {err.message}")
            for fp in _fs_paths(instance):
                problem = check_fs_path(fp)
                if problem:
                    errors.append(f"valid/{stem}/{path.name}: fs_path {fp}: {problem}")
        for path in invalid:
            count += 1
            doc = json.loads(path.read_text())
            if set(doc) != {"why", "instance"}:
                errors.append(f"invalid/{stem}/{path.name}: must be {{why, instance}}")
                continue
            if v.is_valid(doc["instance"]):
                errors.append(f"invalid/{stem}/{path.name}: was accepted ({doc['why']})")
    return errors, count


def _resolve_pointer(document, pointer: str):
    node = document
    if pointer in ("", "/"):
        return node
    for part in pointer.lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def _refs(node):
    if isinstance(node, dict):
        if isinstance(node.get("$ref"), str):
            yield node["$ref"]
        for v in node.values():
            yield from _refs(v)
    elif isinstance(node, list):
        for v in node:
            yield from _refs(v)


def check_openapi(schemas: dict[str, dict]) -> tuple[list[str], int]:
    errors, operations = [], 0
    for path in sorted(OPENAPI.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        name = path.name
        if not str(doc.get("openapi", "")).startswith("3.1."):
            errors.append(f"{name}: openapi must be 3.1.x")
        for key in ("info", "paths", "components"):
            if key not in doc:
                errors.append(f"{name}: missing {key}")
        seen = set()
        for route, item in doc.get("paths", {}).items():
            if not route.startswith("/v1/"):
                errors.append(f"{name}: {route}: routes are versioned under /v1/")
            for method, op in item.items():
                if method not in HTTP_METHODS:
                    continue
                operations += 1
                op_id = op.get("operationId")
                if not op_id:
                    errors.append(f"{name}: {method.upper()} {route}: missing operationId")
                elif op_id in seen:
                    errors.append(f"{name}: duplicate operationId {op_id}")
                seen.add(op_id)
                if not op.get("responses"):
                    errors.append(f"{name}: {op_id}: no responses")
                for param in op.get("parameters", []):
                    if "$ref" not in param and param.get("in") == "path" and not param.get("required"):
                        errors.append(f"{name}: {op_id}: path parameter {param.get('name')} must be required")
                for placeholder in [p[1:-1] for p in route.split("/") if p.startswith("{")]:
                    names = set()
                    for param in op.get("parameters", []):
                        if "$ref" in param:
                            param = _resolve_pointer(doc, urldefrag(param["$ref"])[1])
                        if param.get("in") == "path":
                            names.add(param["name"])
                    if placeholder not in names:
                        errors.append(f"{name}: {op_id}: path parameter {{{placeholder}}} not declared")
        for ref in set(_refs(doc)):
            target, fragment = urldefrag(ref)
            try:
                if not target:
                    _resolve_pointer(doc, fragment)
                else:
                    if "://" in target:
                        raise ValueError("remote reference")
                    file = (path.parent / target).resolve()
                    if file.parent != SCHEMAS.resolve() or file.name not in schemas:
                        raise ValueError("not a contracts/schemas file")
                    _resolve_pointer(schemas[file.name], fragment)
            except (KeyError, IndexError, ValueError) as exc:
                errors.append(f"{name}: unresolved $ref {ref}: {exc}")
    return errors, operations


def main() -> int:
    schemas = load_schemas()
    errors = check_schemas(schemas)
    example_errors, examples = check_examples(schemas)
    api_errors, operations = check_openapi(schemas)
    errors += example_errors + api_errors
    for e in errors:
        print("FAIL", e)
    print(f"{len(schemas)} schemas, {examples} examples, {operations} OpenAPI operations: "
          f"{'OK' if not errors else str(len(errors)) + ' failure(s)'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
