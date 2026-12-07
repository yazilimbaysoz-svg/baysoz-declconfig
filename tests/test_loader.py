"""Loader-level tests: parsing, duplicate keys, line maps, and substitution.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from baysoz_declconfig.loader import (
    child_pointer,
    detect_format,
    escape_pointer_token,
    load_document,
)

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_detect_format() -> None:
    assert detect_format("otel.yaml", "") == "yaml"
    assert detect_format("otel.yml", "") == "yaml"
    assert detect_format("otel.json", "") == "json"
    assert detect_format("-", '  {"a": 1}') == "json"
    assert detect_format("-", "a: 1\n") == "yaml"
    assert detect_format("unknown.conf", "a: 1") == "yaml"


def test_json_duplicate_keys_detected() -> None:
    document = load_document("dup.json", '{"a": 1, "a": 2}')
    assert document.parse_error is None
    assert document.duplicates == [("", None, "a")]


def test_yaml_duplicate_keys_detected() -> None:
    document = load_document("dup.yaml", "a: 1\na: 2\n")
    assert document.parse_error is None
    assert document.duplicates == [("", 2, "a")]


def test_parse_error_reports_line() -> None:
    document = load_document("broken.yaml", "a: [unclosed\n")
    assert document.parse_error is not None
    assert document.parse_line is not None


def test_json_parse_error_reports_line() -> None:
    document = load_document("broken.json", '{"a": }')
    assert document.parse_error is not None
    assert document.parse_line == 1


def test_line_map_and_ancestor_lookup() -> None:
    document = load_document("lines.yaml", "a:\n  b: 1\n")
    assert document.line_map["/a"] == 1
    assert document.line_map["/a/b"] == 2
    assert document.line_for("/a/b/c") == 2
    assert document.line_for("/missing") == 1


def test_pointer_helpers_escape_rfc6901() -> None:
    assert escape_pointer_token("a/b~c") == "a~1b~0c"
    assert child_pointer("/a", "b/c") == "/a/b~1c"


def test_environment_substitution_and_references() -> None:
    document = load_document(
        "env.yaml",
        fixture_text("env_substitution.yaml"),
        env={"OTEL_RESOURCE_ATTRIBUTES": "service.name=checkout"},
    )
    assert document.parse_error is None
    assert isinstance(document.data, dict)
    attributes = document.data["resource"]["attributes"]
    assert attributes[0]["value"] == "checkout"
    assert attributes[1]["value"] == "${DEPLOY_ENV}"
    variables = {reference.variable: reference for reference in document.env_references}
    assert variables["SERVICE_NAME"].resolved is True
    assert variables["SERVICE_NAME"].has_default is True
    assert variables["DEPLOY_ENV"].resolved is False
    assert variables["OTLP_ENDPOINT"].resolved is True
    assert variables["OTEL_RESOURCE_ATTRIBUTES"].resolved is True
    tokens = {defect.token for defect in document.env_defects}
    assert "${1INVALID}" in tokens
    assert "${UNCLOSED" in tokens
    assert "/resource/attributes/0/value" in document.substituted_pointers


def test_environment_default_value_without_env() -> None:
    document = load_document("env.yaml", "a: ${MISSING:-fallback}\n")
    assert document.data == {"a": "fallback"}
    assert document.env_references[0].resolved is True
    assert document.env_references[0].has_default is True


def test_no_substitution_leaves_mapping_untouched() -> None:
    document = load_document("plain.yaml", "a:\n  - 1\n  - two\n")
    assert document.data == {"a": [1, "two"]}
    assert document.env_references == []
    assert document.env_defects == []
