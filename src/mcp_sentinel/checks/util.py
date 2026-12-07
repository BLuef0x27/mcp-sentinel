"""Shared helpers for the detection modules."""

from __future__ import annotations

from typing import Any, Iterator


def iter_string_fields(schema: dict[str, Any], prefix: str = "input_schema") -> Iterator[tuple[str, str]]:
    """Yield (json_path, text) for every human-readable string in a JSON schema.

    MCP tool descriptions can hide instructions not only in the top-level
    ``description`` but inside per-property ``description`` fields, ``title``,
    ``enum`` values and ``default`` strings. A poisoning payload buried three
    levels deep in ``properties.config.properties.mode.description`` is still
    read by the model, so we flatten the whole tree.
    """
    yield from _walk(schema, prefix)


def _walk(node: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}"
            if key in ("description", "title") and isinstance(value, str):
                yield child, value
            elif key == "default" and isinstance(value, str):
                yield child, value
            elif key == "enum" and isinstance(value, list):
                for i, item in enumerate(value):
                    if isinstance(item, str):
                        yield f"{child}[{i}]", item
            else:
                yield from _walk(value, child)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            yield from _walk(item, f"{path}[{i}]")


def iter_string_properties(schema: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (property_name, subschema) for every top-level string input property."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return
    for name, sub in props.items():
        if isinstance(sub, dict) and _is_string_type(sub):
            yield name, sub


def _is_string_type(sub: dict[str, Any]) -> bool:
    t = sub.get("type")
    if t == "string":
        return True
    if isinstance(t, list) and "string" in t:
        return True
    # Untyped properties default to accepting strings in most MCP servers.
    return "type" not in sub and "enum" not in sub


def required_fields(schema: dict[str, Any]) -> set[str]:
    req = schema.get("required")
    return set(req) if isinstance(req, list) else set()


def truncate(text: str, limit: int = 160) -> str:
    """Escape control characters and cap length for safe display in reports."""
    cleaned = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned
