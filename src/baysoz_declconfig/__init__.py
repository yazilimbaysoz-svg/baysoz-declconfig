"""Baysöz Labs OpenTelemetry declarative-configuration conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-declconfig
"""

from __future__ import annotations

from .loader import LoadedDocument, load_document
from .model import (
    ATTRIBUTION,
    PROJECT_URL,
    RULES,
    FileReport,
    Finding,
    Report,
    Rule,
    Severity,
)
from .validator import validate

__version__ = "1.0.0"

__all__ = [
    "ATTRIBUTION",
    "PROJECT_URL",
    "RULES",
    "FileReport",
    "Finding",
    "LoadedDocument",
    "Report",
    "Rule",
    "Severity",
    "__version__",
    "load_document",
    "validate",
    "validate_configuration",
]


def validate_configuration(
    text: str,
    *,
    path: str = "<memory>",
    env: dict[str, str] | None = None,
    target_version: str | None = None,
    allow_missing_env: bool = False,
) -> list[Finding]:
    """Validate declarative configuration text and return deterministic findings."""
    document: LoadedDocument = load_document(path, text, env=env)
    return validate(
        document,
        target_version=target_version,
        allow_missing_env=allow_missing_env,
    )
