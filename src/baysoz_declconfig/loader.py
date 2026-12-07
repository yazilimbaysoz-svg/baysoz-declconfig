"""Parsing, duplicate-key detection, and environment substitution.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

ENV_TOKEN = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$")

_EXPERIMENTAL_MARKERS = ("/development",)


@dataclass
class EnvReference:
    """A valid environment substitution token found in the document."""

    pointer: str
    variable: str
    has_default: bool
    resolved: bool


@dataclass
class EnvDefect:
    """A syntactically malformed environment substitution token."""

    pointer: str
    token: str
    line: int | None = None


@dataclass
class LoadedDocument:
    """A parsed document plus provenance required for deterministic reporting."""

    path: str
    data: Any = None
    source_format: str = "yaml"
    raw_text: str = ""
    line_map: dict[str, int] = field(default_factory=dict)
    duplicates: list[tuple[str, int | None, str]] = field(default_factory=list)
    env_references: list[EnvReference] = field(default_factory=list)
    env_defects: list[EnvDefect] = field(default_factory=list)
    substituted_pointers: set[str] = field(default_factory=set)
    parse_error: str | None = None
    parse_line: int | None = None

    def line_for(self, pointer: str) -> int | None:
        """Return the best available line for a JSON pointer, walking ancestors."""
        current = pointer
        while current:
            if current in self.line_map:
                return self.line_map[current]
            index = current.rfind("/")
            if index <= 0:
                break
            current = current[:index]
        return self.line_map.get("")


def escape_pointer_token(token: object) -> str:
    """Escape a single RFC 6901 JSON pointer token."""
    return str(token).replace("~", "~0").replace("/", "~1")


def child_pointer(pointer: str, token: object) -> str:
    return f"{pointer}/{escape_pointer_token(token)}"


def _index_yaml_node(
    node: yaml.Node,
    pointer: str,
    line_map: dict[str, int],
    duplicates: list[tuple[str, int | None, str]],
) -> None:
    line_map.setdefault(pointer, node.start_mark.line + 1)
    if isinstance(node, yaml.MappingNode):
        seen: set[str] = set()
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                key = str(key_node.value)
            else:
                key = "<complex>"
            child = child_pointer(pointer, key)
            line_map[child] = key_node.start_mark.line + 1
            if key in seen:
                duplicates.append((pointer, key_node.start_mark.line + 1, key))
            seen.add(key)
            _index_yaml_node(value_node, child, line_map, duplicates)
    elif isinstance(node, yaml.SequenceNode):
        for index, item in enumerate(node.value):
            _index_yaml_node(item, child_pointer(pointer, index), line_map, duplicates)


def _load_yaml(document: LoadedDocument) -> None:
    try:
        node = yaml.compose(document.raw_text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        document.parse_error = str(error).splitlines()[0]
        document.parse_line = mark.line + 1 if mark is not None else None
        return

    if node is not None:
        _index_yaml_node(node, "", document.line_map, document.duplicates)

    try:
        document.data = yaml.safe_load(document.raw_text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        document.parse_error = str(error).splitlines()[0]
        document.parse_line = mark.line + 1 if mark is not None else None


def _load_json(document: LoadedDocument) -> None:
    duplicate_keys: list[tuple[str, int | None, str]] = []

    def object_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _value in pairs:
            if key in seen:
                duplicate_keys.append(("", None, key))
            seen.add(key)
        return dict(pairs)

    try:
        document.data = json.loads(document.raw_text, object_pairs_hook=object_hook)
    except json.JSONDecodeError as error:
        document.parse_error = f"{error.msg} at line {error.lineno} column {error.colno}"
        document.parse_line = error.lineno
        return
    document.line_map[""] = 1
    document.duplicates.extend(duplicate_keys)


def _substitute_string(
    text: str,
    pointer: str,
    env: dict[str, str],
    document: LoadedDocument,
) -> str:
    result: list[str] = []
    cursor = 0
    while True:
        start = text.find("${", cursor)
        if start == -1:
            result.append(text[cursor:])
            break
        end = text.find("}", start + 2)
        if end == -1:
            document.env_defects.append(
                EnvDefect(pointer, text[start:], document.line_for(pointer))
            )
            result.append(text[cursor:])
            break
        result.append(text[cursor:start])
        token = text[start : end + 1]
        match = ENV_TOKEN.match(token)
        if match is None:
            document.env_defects.append(EnvDefect(pointer, token, document.line_for(pointer)))
            result.append(token)
        else:
            variable = match.group(1)
            default = match.group(2)
            document.substituted_pointers.add(pointer)
            if variable in env:
                result.append(env[variable])
                resolved = True
            elif default is not None:
                result.append(default)
                resolved = True
            else:
                result.append(token)
                resolved = False
            document.env_references.append(
                EnvReference(pointer, variable, default is not None, resolved)
            )
        cursor = end + 1
    return "".join(result)


def _apply_environment(
    value: Any, pointer: str, env: dict[str, str], document: LoadedDocument
) -> Any:
    if isinstance(value, str):
        if "${" not in value:
            return value
        return _substitute_string(value, pointer, env, document)
    if isinstance(value, dict):
        return {
            key: _apply_environment(item, child_pointer(pointer, key), env, document)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _apply_environment(item, child_pointer(pointer, index), env, document)
            for index, item in enumerate(value)
        ]
    return value


def detect_format(path: str, text: str) -> str:
    """Choose a parser based on file extension, with a JSON fallback for stdin."""
    lowered = path.lower()
    if lowered.endswith(".json"):
        return "json"
    if lowered.endswith((".yaml", ".yml")):
        return "yaml"
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")) and path == "-":
        return "json"
    return "yaml"


def load_document(
    path: str,
    text: str,
    *,
    env: dict[str, str] | None = None,
) -> LoadedDocument:
    """Parse a declarative configuration document and apply environment substitution."""
    environment = dict(env or {})
    document = LoadedDocument(path=path, raw_text=text, source_format=detect_format(path, text))
    if document.source_format == "json":
        _load_json(document)
    else:
        _load_yaml(document)

    if document.parse_error is None:
        document.data = _apply_environment(document.data, "", environment, document)
    return document


def is_experimental_key(key: object) -> bool:
    token = str(key)
    return any(marker in token for marker in _EXPERIMENTAL_MARKERS)
