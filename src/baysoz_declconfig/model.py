"""Core result types for the Baysöz Labs declarative-configuration oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
PROJECT_URL = "https://github.com/yazilimbaysoz-svg/baysoz-declconfig"
TOOL_NAME = "baysoz-declconfig"


class Severity(str, Enum):
    """Ordered finding severity."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"error": 0, "warning": 1, "info": 2}[self.value]

    @property
    def sarif_level(self) -> str:
        return {"error": "error", "warning": "warning", "info": "note"}[self.value]


class Category(str, Enum):
    """Rule family used for reporting and documentation."""

    CONFORMANCE = "conformance"
    SECURITY = "security"
    HYGIENE = "hygiene"


@dataclass(frozen=True)
class Rule:
    """Static metadata for a deterministic rule."""

    rule_id: str
    severity: Severity
    category: Category
    title: str
    description: str


@dataclass
class Finding:
    """A single deterministic result produced by the oracle."""

    rule_id: str
    severity: Severity
    message: str
    file: str
    pointer: str = ""
    line: int | None = None
    hint: str = ""

    def sort_key(self) -> tuple[str, int, int, str]:
        return (self.file, self.line or 0, self.severity.rank, self.rule_id)


@dataclass
class FileReport:
    """Findings for one analyzed document."""

    path: str
    findings: list[Finding] = field(default_factory=list)
    source_format: str = "yaml"

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts


@dataclass
class Report:
    """Aggregate report for one or more documents."""

    files: list[FileReport] = field(default_factory=list)
    version: str = "1.0.0"

    @property
    def findings(self) -> list[Finding]:
        merged = [finding for report in self.files for finding in report.findings]
        return sorted(merged, key=Finding.sort_key)

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for report in self.files:
            for key, value in report.counts().items():
                counts[key] += value
        return counts

    def worst_severity(self) -> Severity | None:
        findings = self.findings
        if not findings:
            return None
        return min(findings, key=lambda finding: finding.severity.rank).severity


RULES: dict[str, Rule] = {}


def _register(rule: Rule) -> None:
    RULES[rule.rule_id] = rule


def rule(
    rule_id: str,
    severity: Severity,
    category: Category,
    title: str,
    description: str,
) -> None:
    _register(Rule(rule_id, severity, category, title, description))


# Conformance: document envelope -------------------------------------------------
rule(
    "OTC001",
    Severity.ERROR,
    Category.CONFORMANCE,
    "file_format missing",
    "Every declarative configuration must declare the required file_format version.",
)
rule(
    "OTC002",
    Severity.ERROR,
    Category.CONFORMANCE,
    "file_format malformed",
    "file_format must be a string such as 1.2 or 0.4 (optionally with a pre-release tag).",
)
rule(
    "OTC003",
    Severity.ERROR,
    Category.CONFORMANCE,
    "file_format incompatible",
    "The declared file_format major version is incompatible with the requested target.",
)
rule(
    "OTC004",
    Severity.ERROR,
    Category.CONFORMANCE,
    "document root is not a mapping",
    "The top-level declarative configuration value must be a YAML/JSON object.",
)
rule(
    "OTC010",
    Severity.ERROR,
    Category.CONFORMANCE,
    "duplicate mapping key",
    "Duplicate keys are silently collapsed by many parsers and must be rejected.",
)
rule(
    "OTC011",
    Severity.ERROR,
    Category.CONFORMANCE,
    "document parse failure",
    "The document could not be parsed as YAML or JSON.",
)

# Conformance: environment substitution -----------------------------------------
rule(
    "OTC012",
    Severity.ERROR,
    Category.CONFORMANCE,
    "malformed environment substitution",
    "Environment substitution tokens must use ${VAR} or ${VAR:-default} syntax.",
)
rule(
    "OTC013",
    Severity.WARNING,
    Category.CONFORMANCE,
    "undefined environment variable",
    "An environment substitution references a variable that is not defined and has no default.",
)

# Conformance: signal providers -------------------------------------------------
rule(
    "OTC020",
    Severity.ERROR,
    Category.CONFORMANCE,
    "tracer_provider.processors missing",
    "A tracer_provider must declare a non-empty processors list.",
)
rule(
    "OTC021",
    Severity.ERROR,
    Category.CONFORMANCE,
    "logger_provider.processors missing",
    "A logger_provider must declare a non-empty processors list.",
)
rule(
    "OTC022",
    Severity.ERROR,
    Category.CONFORMANCE,
    "meter_provider.readers missing",
    "A meter_provider must declare a non-empty readers list.",
)
rule(
    "OTC023",
    Severity.ERROR,
    Category.CONFORMANCE,
    "processor or reader exporter missing",
    "Every span processor, log processor, and metric reader must reference an exporter.",
)
rule(
    "OTC024",
    Severity.ERROR,
    Category.CONFORMANCE,
    "ambiguous processor or reader type",
    "A processor or reader object must select exactly one implementation type.",
)
rule(
    "OTC025",
    Severity.WARNING,
    Category.CONFORMANCE,
    "empty signal pipeline",
    "No tracer, logger, or meter provider is configured to export telemetry.",
)

# Conformance: samplers ---------------------------------------------------------
rule(
    "OTC030",
    Severity.ERROR,
    Category.CONFORMANCE,
    "ambiguous sampler",
    "A sampler object must select exactly one sampler implementation.",
)
rule(
    "OTC031",
    Severity.WARNING,
    Category.CONFORMANCE,
    "unknown sampler key",
    "The sampler contains a key that is not part of the declarative data model.",
)
rule(
    "OTC032",
    Severity.ERROR,
    Category.CONFORMANCE,
    "sampler ratio out of range",
    "Sampling ratios must be numbers between 0.0 and 1.0 inclusive.",
)
rule(
    "OTC033",
    Severity.ERROR,
    Category.CONFORMANCE,
    "rule-based sampler missing sampler",
    "Every composable rule-based sampler rule must declare a sampler.",
)

# Conformance: exporters --------------------------------------------------------
rule(
    "OTC040",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid exporter endpoint",
    "OTLP exporter endpoints must be absolute URLs with a supported scheme.",
)
rule(
    "OTC042",
    Severity.ERROR,
    Category.CONFORMANCE,
    "conflicting TLS configuration",
    "TLS insecure mode cannot be combined with certificate or key material.",
)
rule(
    "OTC043",
    Severity.ERROR,
    Category.CONFORMANCE,
    "malformed header entry",
    "Exporter header entries must be objects with non-empty name and value strings.",
)
rule(
    "OTC044",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid OTLP/HTTP encoding",
    "OTLP/HTTP encoding must be protobuf or json.",
)
rule(
    "OTC045",
    Severity.WARNING,
    Category.CONFORMANCE,
    "unknown compression algorithm",
    "Compression should be one of gzip, none, deflate, or zstd.",
)
rule(
    "OTC046",
    Severity.ERROR,
    Category.CONFORMANCE,
    "batch size exceeds queue size",
    "max_export_batch_size must not exceed max_queue_size.",
)
rule(
    "OTC047",
    Severity.ERROR,
    Category.CONFORMANCE,
    "non-positive numeric constraint",
    "Limits, sizes, and timeouts must satisfy the documented minimum.",
)

# Conformance: propagators ------------------------------------------------------
rule(
    "OTC050",
    Severity.ERROR,
    Category.CONFORMANCE,
    "empty propagator composite",
    "A composite propagator must contain at least one propagator entry.",
)
rule(
    "OTC051",
    Severity.WARNING,
    Category.CONFORMANCE,
    "unknown propagator",
    "The composite propagator contains an unsupported propagator key.",
)
rule(
    "OTC052",
    Severity.ERROR,
    Category.CONFORMANCE,
    "conflicting propagator forms",
    "composite and composite_list are mutually exclusive propagator forms.",
)
rule(
    "OTC053",
    Severity.ERROR,
    Category.CONFORMANCE,
    "ambiguous propagator entry",
    "Each composite propagator entry must select exactly one propagator.",
)

# Conformance: resources and attributes -----------------------------------------
rule(
    "OTC060",
    Severity.ERROR,
    Category.CONFORMANCE,
    "duplicate resource attribute",
    "Resource attribute names must be unique after environment substitution.",
)
rule(
    "OTC061",
    Severity.ERROR,
    Category.CONFORMANCE,
    "attribute type mismatch",
    "An explicit attribute type must match the runtime shape of its value.",
)
rule(
    "OTC062",
    Severity.ERROR,
    Category.CONFORMANCE,
    "attribute filter overlap",
    "The same attribute cannot appear in both included and excluded filters.",
)
rule(
    "OTC063",
    Severity.WARNING,
    Category.CONFORMANCE,
    "invalid attribute name",
    "Attribute names must be non-empty and free of leading or trailing whitespace.",
)

# Conformance: metrics views and readers ---------------------------------------
rule(
    "OTC070",
    Severity.ERROR,
    Category.CONFORMANCE,
    "incomplete view",
    "A view must declare both a selector and a stream.",
)
rule(
    "OTC071",
    Severity.ERROR,
    Category.CONFORMANCE,
    "ambiguous aggregation",
    "A view aggregation must select exactly one aggregation type.",
)
rule(
    "OTC072",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid view attribute keys",
    "View attribute key filters must contain unique, non-empty strings.",
)
rule(
    "OTC073",
    Severity.ERROR,
    Category.CONFORMANCE,
    "negative cardinality limit",
    "Cardinality limits must be non-negative integers.",
)
rule(
    "OTC080",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid metric reader timing",
    "Metric reader interval and timeout values must satisfy the documented minimum.",
)
rule(
    "OTC081",
    Severity.WARNING,
    Category.CONFORMANCE,
    "metric timeout exceeds interval",
    "A periodic reader timeout greater than or equal to its interval can starve exports.",
)
rule(
    "OTC082",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid exemplar filter",
    "exemplar_filter must be always_on, always_off, or trace_based.",
)

# Conformance: enums and scalar fields -----------------------------------------
rule(
    "OTC100",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid log level",
    "log_level must be a documented OpenTelemetry severity number name.",
)
rule(
    "OTC101",
    Severity.ERROR,
    Category.CONFORMANCE,
    "invalid attribute type",
    "Attribute type must be a documented scalar or array attribute type.",
)

# Security ----------------------------------------------------------------------
rule(
    "OTC041",
    Severity.WARNING,
    Category.SECURITY,
    "insecure remote exporter",
    "Plaintext OTLP endpoints should not be used for non-loopback destinations.",
)
rule(
    "OTC048",
    Severity.ERROR,
    Category.SECURITY,
    "credentials in endpoint URL",
    "Endpoint URLs must not embed userinfo credentials.",
)
rule(
    "OTC092",
    Severity.WARNING,
    Category.SECURITY,
    "hardcoded header credential",
    "Exporter header values that look like credentials should come from environment substitution.",
)
rule(
    "OTC095",
    Severity.WARNING,
    Category.SECURITY,
    "TLS material path is not a file",
    "Referenced TLS files must be absolute or clearly relative paths, not inline secrets.",
)

# Hygiene -----------------------------------------------------------------------
rule(
    "OTC090",
    Severity.ERROR,
    Category.HYGIENE,
    "invalid field type",
    "A known field has a value with the wrong JSON/YAML type.",
)
rule(
    "OTC091",
    Severity.WARNING,
    Category.HYGIENE,
    "unknown field",
    "A known declarative object contains a field outside the supported data model.",
)
rule(
    "OTC093",
    Severity.INFO,
    Category.HYGIENE,
    "experimental feature in use",
    "The configuration uses an explicitly experimental declarative field.",
)
