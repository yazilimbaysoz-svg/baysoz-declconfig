"""Deterministic conformance and security rules for OTel declarative config.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .loader import LoadedDocument, child_pointer, is_experimental_key
from .model import RULES, Finding, Severity

VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:-([0-9A-Za-z][0-9A-Za-z.-]*))?$")

TOP_LEVEL = {
    "file_format",
    "disabled",
    "log_level",
    "attribute_limits",
    "logger_provider",
    "meter_provider",
    "propagator",
    "tracer_provider",
    "resource",
    "instrumentation/development",
    "distribution",
}

SEVERITY_NAMES = {
    "trace",
    "trace2",
    "trace3",
    "trace4",
    "debug",
    "debug2",
    "debug3",
    "debug4",
    "info",
    "info2",
    "info3",
    "info4",
    "warn",
    "warn2",
    "warn3",
    "warn4",
    "error",
    "error2",
    "error3",
    "error4",
    "fatal",
    "fatal2",
    "fatal3",
    "fatal4",
}

ATTRIBUTE_TYPES = {
    "string",
    "bool",
    "int",
    "double",
    "string_array",
    "bool_array",
    "int_array",
    "double_array",
}

SAMPLER_KEYS = {
    "always_off",
    "always_on",
    "always_record",
    "composite/development",
    "jaeger_remote/development",
    "parent_based",
    "probability/development",
    "trace_id_ratio_based",
}

COMPOSABLE_SAMPLER_KEYS = {
    "always_off",
    "always_on",
    "parent_threshold",
    "probability",
    "rule_based",
}

SPAN_PROCESSOR_KEYS = {"batch", "simple"}
LOG_PROCESSOR_KEYS = {"batch", "simple", "event_to_span_event_bridge/development"}
METRIC_READER_KEYS = {"periodic", "pull"}

PUSH_EXPORTER_KEYS = {
    "otlp_http",
    "otlp_grpc",
    "otlp_file/development",
    "console",
}
PULL_EXPORTER_KEYS = {"prometheus/development"}

OTLP_KEYS = {
    "endpoint",
    "tls",
    "headers",
    "headers_list",
    "compression",
    "max_request_size",
    "max_response_size",
    "timeout",
    "encoding",
}

TLS_KEYS = {"ca_file", "key_file", "cert_file", "insecure"}

PROPAGATOR_KEYS = {"tracecontext", "baggage", "b3", "b3multi"}

SPAN_LIMIT_KEYS = {
    "attribute_value_length_limit",
    "attribute_value_depth_limit",
    "attribute_count_limit",
    "event_count_limit",
    "link_count_limit",
    "event_attribute_count_limit",
    "link_attribute_count_limit",
}
LOG_LIMIT_KEYS = {
    "attribute_value_length_limit",
    "attribute_value_depth_limit",
    "attribute_count_limit",
}
CARDINALITY_KEYS = {
    "default",
    "counter",
    "gauge",
    "histogram",
    "observable_counter",
    "observable_gauge",
    "observable_up_down_counter",
    "up_down_counter",
}
SELECTOR_KEYS = {
    "instrument_name",
    "instrument_type",
    "unit",
    "meter_name",
    "meter_version",
    "meter_schema_url",
}
STREAM_KEYS = {
    "name",
    "description",
    "aggregation",
    "aggregation_cardinality_limit",
    "attribute_keys",
    "enabled/development",
}
AGGREGATION_KEYS = {
    "default",
    "drop",
    "explicit_bucket_histogram",
    "base2_exponential_bucket_histogram",
    "last_value",
    "sum",
}
INSTRUMENT_TYPES = set(CARDINALITY_KEYS) - {"default"}

SENSITIVE_HEADER = re.compile(
    r"(?i)^(authorization|proxy-authorization|api[-_]?key|apikey|token|"
    r"secret|password|passwd|access[-_]?key|private[-_]?key|"
    r"x[-_]api[-_]key)$"
)
CREDENTIAL_VALUE = re.compile(r"(?i)^(bearer\s+|basic\s+|sk-|ghp_|xox[baprs]-)")

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "null":
        return value is None
    return True


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def redact_url(text: str) -> str:
    """Remove userinfo credentials before echoing a URL in a finding."""
    return re.sub(r"//([^/@]+)@", "//***@", text)


class Validator:
    """Walk a parsed declarative configuration and emit findings."""

    def __init__(
        self,
        document: LoadedDocument,
        *,
        target_version: str | None = None,
        allow_missing_env: bool = False,
    ) -> None:
        self.document = document
        self.target_version = target_version
        self.allow_missing_env = allow_missing_env
        self.findings: list[Finding] = []

    def run(self) -> list[Finding]:
        if self.document.parse_error is not None:
            self._add(
                "OTC011",
                f"failed to parse document: {self.document.parse_error}",
                "",
                "Fix the syntax error before conformance analysis can proceed.",
                line=self.document.parse_line,
            )
            return self.findings

        self._check_duplicates()
        self._check_environment()

        data = self.document.data
        if not isinstance(data, dict):
            self._add(
                "OTC004",
                f"document root must be a mapping, found {type(data).__name__}",
                "",
                "Wrap the configuration in a YAML/JSON object with file_format.",
            )
            return self.findings

        self._check_top_level(data)
        return sorted(self.findings, key=Finding.sort_key)

    # -- helpers ---------------------------------------------------------------

    def _add(
        self,
        rule_id: str,
        message: str,
        pointer: str = "",
        hint: str = "",
        *,
        severity: Severity | None = None,
        line: int | None = None,
    ) -> None:
        selected = severity or RULES[rule_id].severity
        resolved_line = line if line is not None else self.document.line_for(pointer)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=selected,
                message=message,
                file=self.document.path,
                pointer=pointer,
                line=resolved_line,
                hint=hint,
            )
        )

    def _is_substituted(self, pointer: str) -> bool:
        current = pointer
        while current:
            if current in self.document.substituted_pointers:
                return True
            index = current.rfind("/")
            if index <= 0:
                break
            current = current[:index]
        return False

    def _check_type(
        self,
        pointer: str,
        value: Any,
        expected: str | tuple[str, ...],
        label: str,
        *,
        allow_none: bool = True,
    ) -> bool:
        if value is None and allow_none:
            return True
        if self._is_substituted(pointer):
            return True
        options = (expected,) if isinstance(expected, str) else expected
        if any(_type_ok(value, option) for option in options):
            return True
        self._add(
            "OTC090",
            f"{label} must be of type {' or '.join(options)}, found {type(value).__name__}",
            pointer,
            "Use the type documented by the OpenTelemetry configuration data model.",
        )
        return False

    def _expect_object(
        self,
        pointer: str,
        value: Any,
        allowed: set[str],
        label: str,
        *,
        unknown_rule: str = "OTC091",
    ) -> dict[str, Any] | None:
        if not self._check_type(pointer, value, "object", label):
            return None
        if not isinstance(value, dict):
            return None
        for key in value:
            child = child_pointer(pointer, key)
            if is_experimental_key(key):
                self._add(
                    "OTC093",
                    f"experimental field '{key}' declared in {label}",
                    child,
                    "Track the upstream specification and pin the SDK version that supports it.",
                )
                continue
            if str(key) in allowed:
                continue
            self._add(
                unknown_rule,
                f"unknown field '{key}' in {label}",
                child,
                "Remove the field or confirm it is a namespaced vendor extension.",
            )
        return value

    def _check_enum(
        self,
        pointer: str,
        value: Any,
        allowed: set[str],
        rule_id: str,
        label: str,
    ) -> None:
        if value is None or self._is_substituted(pointer):
            return
        if not isinstance(value, str):
            self._check_type(pointer, value, "string", label)
            return
        if value not in allowed:
            self._add(
                rule_id,
                f"{label} '{value}' is not one of: {', '.join(sorted(allowed))}",
                pointer,
                "Use one of the documented enumeration values.",
            )

    def _check_non_negative_int(
        self,
        pointer: str,
        value: Any,
        label: str,
        *,
        minimum: int = 0,
    ) -> None:
        if value is None or self._is_substituted(pointer):
            return
        if not self._check_type(pointer, value, "integer", label):
            return
        if isinstance(value, int) and not isinstance(value, bool) and value < minimum:
            self._add(
                "OTC047",
                f"{label} must be >= {minimum}, found {value}",
                pointer,
                "Correct the limit to the documented minimum.",
            )

    # -- envelope --------------------------------------------------------------

    def _check_duplicates(self) -> None:
        seen: set[tuple[str, str]] = set()
        for pointer, line, key in self.document.duplicates:
            marker = (pointer, key)
            if marker in seen:
                continue
            seen.add(marker)
            self._add(
                "OTC010",
                f"duplicate key '{key}' collapses silently during parsing",
                pointer,
                "Remove the duplicate key; keep a single authoritative value.",
                line=line,
            )

    def _check_environment(self) -> None:
        for defect in self.document.env_defects:
            self._add(
                "OTC012",
                f"malformed environment substitution token '{defect.token}'",
                defect.pointer,
                "Use ${VAR} or ${VAR:-default} syntax.",
                line=defect.line,
            )
        if self.allow_missing_env:
            return
        seen: set[tuple[str, str]] = set()
        for reference in self.document.env_references:
            if reference.resolved:
                continue
            marker = (reference.pointer, reference.variable)
            if marker in seen:
                continue
            seen.add(marker)
            self._add(
                "OTC013",
                f"environment variable '{reference.variable}' is undefined and has no default",
                reference.pointer,
                "Define the variable, add a :-default, or pass --allow-missing-env.",
                severity=Severity.WARNING,
            )

    def _check_top_level(self, data: dict[str, Any]) -> None:
        for key in data:
            if str(key) not in TOP_LEVEL:
                child = child_pointer("", key)
                if is_experimental_key(key):
                    self._add(
                        "OTC093",
                        f"experimental top-level field '{key}'",
                        child,
                        "Pin the SDK to a release that implements the experimental schema.",
                    )
                else:
                    self._add(
                        "OTC091",
                        f"unknown top-level field '{key}'",
                        child,
                        "Remove the field or confirm it is a namespaced vendor extension.",
                    )

        self._check_file_format(data)

        if "disabled" in data:
            self._check_type("/disabled", data["disabled"], "boolean", "disabled")

        if "log_level" in data:
            self._check_enum("/log_level", data["log_level"], SEVERITY_NAMES, "OTC100", "log_level")

        if data.get("attribute_limits") is not None:
            self._attribute_limits(
                "/attribute_limits", data["attribute_limits"], "attribute_limits"
            )

        if data.get("resource") is not None:
            self._resource("/resource", data["resource"])

        if data.get("propagator") is not None:
            self._propagator("/propagator", data["propagator"])

        if data.get("tracer_provider") is not None:
            self._tracer_provider("/tracer_provider", data["tracer_provider"])

        if data.get("logger_provider") is not None:
            self._logger_provider("/logger_provider", data["logger_provider"])

        if data.get("meter_provider") is not None:
            self._meter_provider("/meter_provider", data["meter_provider"])

        if "instrumentation/development" in data:
            self._add(
                "OTC093",
                "experimental instrumentation/development section is in use",
                "/instrumentation/development",
                "Pin the SDK version that implements the language-specific schema.",
            )
            self._instrumentation(
                "/instrumentation/development", data["instrumentation/development"]
            )

        if "distribution" in data:
            self._check_type("/distribution", data["distribution"], "object", "distribution")

        providers = ("tracer_provider", "logger_provider", "meter_provider")
        if not any(data.get(name) is not None for name in providers):
            self._add(
                "OTC025",
                "no tracer, logger, or meter provider is configured",
                "",
                "A production SDK config normally exports at least one signal.",
                severity=Severity.WARNING,
            )

    def _check_file_format(self, data: dict[str, Any]) -> None:
        if "file_format" not in data or data["file_format"] is None:
            self._add(
                "OTC001",
                "required file_format field is missing",
                "",
                'Add file_format, for example: file_format: "1.2".',
            )
            return
        raw = data["file_format"]
        if not isinstance(raw, str):
            self._add("OTC002", "file_format must be a string", "/file_format")
            return
        match = VERSION_RE.match(raw)
        if match is None:
            self._add(
                "OTC002",
                f"file_format '{raw}' is not a valid major.minor version",
                "/file_format",
                "Use a value such as 1.2, 0.4, or 1.0-rc.2.",
            )
            return
        if self.target_version is None:
            return
        target = VERSION_RE.match(self.target_version)
        if target is None:
            return
        major, minor = int(match.group(1)), int(match.group(2))
        target_major, target_minor = int(target.group(1)), int(target.group(2))
        if major != target_major:
            self._add(
                "OTC003",
                f"file_format major {major} is incompatible with target {self.target_version}",
                "/file_format",
                "Upgrade or downgrade the configuration to the SDK's supported major version.",
            )
        elif minor > target_minor:
            self._add(
                "OTC003",
                f"file_format {raw} is newer than target {self.target_version}",
                "/file_format",
                "Confirm the SDK accepts this minor version before rollout.",
                severity=Severity.WARNING,
            )

    # -- limits ----------------------------------------------------------------

    def _attribute_limits(self, pointer: str, value: Any, label: str) -> None:
        obj = self._expect_object(pointer, value, LOG_LIMIT_KEYS, label)
        if obj is None:
            return
        for key, item in obj.items():
            minimum = 1 if key == "attribute_value_depth_limit" else 0
            self._check_non_negative_int(
                child_pointer(pointer, key), item, f"{label}.{key}", minimum=minimum
            )

    def _span_limits(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, SPAN_LIMIT_KEYS, "limits")
        if obj is None:
            return
        for key, item in obj.items():
            minimum = 1 if key == "attribute_value_depth_limit" else 0
            self._check_non_negative_int(
                child_pointer(pointer, key), item, f"limits.{key}", minimum=minimum
            )

    # -- resource --------------------------------------------------------------

    def _resource(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {
                "attributes",
                "attribute_filter",
                "detection/development",
                "schema_url",
                "attributes_list",
            },
            "resource",
        )
        if obj is None:
            return
        if "schema_url" in obj:
            self._check_type(
                "/resource/schema_url", obj["schema_url"], "string", "resource.schema_url"
            )
        if "attributes_list" in obj:
            self._check_type(
                "/resource/attributes_list",
                obj["attributes_list"],
                "string",
                "resource.attributes_list",
            )
        attributes = obj.get("attributes")
        if attributes is not None:
            if not self._check_type(
                "/resource/attributes", attributes, "array", "resource.attributes"
            ):
                attributes = None
        if isinstance(attributes, list):
            seen: set[str] = set()
            for index, attribute in enumerate(attributes):
                item_pointer = child_pointer("/resource/attributes", index)
                item = self._expect_object(
                    item_pointer, attribute, {"name", "value", "type"}, "resource attribute"
                )
                if item is None:
                    continue
                name = item.get("name")
                if not self._check_type(
                    child_pointer(item_pointer, "name"), name, "string", "attribute.name"
                ):
                    continue
                if not isinstance(name, str):
                    continue
                if name.strip() != name or not name:
                    self._add(
                        "OTC063",
                        f"attribute name '{name}' is empty or has surrounding whitespace",
                        child_pointer(item_pointer, "name"),
                        "Use a canonical dotted attribute name without leading or trailing spaces.",
                    )
                if name in seen:
                    self._add(
                        "OTC060",
                        f"duplicate resource attribute name '{name}'",
                        child_pointer(item_pointer, "name"),
                        "Keep a single value per resource attribute name.",
                    )
                seen.add(name)
                self._check_attribute_value(item_pointer, item)

        if obj.get("attribute_filter") is not None:
            self._include_exclude(
                "/resource/attribute_filter",
                obj["attribute_filter"],
                "resource.attribute_filter",
                overlap_rule="OTC062",
            )

        if obj.get("detection/development") is not None:
            self._add(
                "OTC093",
                "experimental resource detection configuration is in use",
                "/resource/detection/development",
                "Pin the SDK version that implements resource detectors.",
            )
            self._resource_detection(
                "/resource/detection/development", obj["detection/development"]
            )

    def _check_attribute_value(self, item_pointer: str, item: dict[str, Any]) -> None:
        if "value" not in item:
            self._add(
                "OTC090",
                "resource attribute is missing required 'value'",
                item_pointer,
                "Every attribute requires both name and value.",
            )
            return
        value = item["value"]
        value_pointer = child_pointer(item_pointer, "value")
        if isinstance(value, dict):
            self._add("OTC090", "attribute value must be a scalar or a flat array", value_pointer)
            return
        declared = item.get("type")
        if declared is None:
            return
        type_pointer = child_pointer(item_pointer, "type")
        if not isinstance(declared, str):
            self._check_type(type_pointer, declared, "string", "attribute.type")
            return
        if declared not in ATTRIBUTE_TYPES:
            self._add(
                "OTC101",
                f"attribute type '{declared}' is not a documented type",
                type_pointer,
                "Use one of: " + ", ".join(sorted(ATTRIBUTE_TYPES)) + ".",
            )
            return
        if value is None or self._is_substituted(value_pointer):
            return
        if not self._value_matches_type(value, declared):
            self._add(
                "OTC061",
                f"attribute value does not match declared type '{declared}'",
                value_pointer,
                "Align the value shape with the declared attribute type.",
            )

    @staticmethod
    def _value_matches_type(value: Any, declared: str) -> bool:
        scalar = {
            "string": lambda item: isinstance(item, str),
            "bool": lambda item: isinstance(item, bool),
            "int": lambda item: isinstance(item, int) and not isinstance(item, bool),
            "double": lambda item: _is_number(item),
        }
        if declared in scalar:
            return scalar[declared](value)
        if not isinstance(value, list):
            return False
        base = declared.removesuffix("_array")
        if base == "double":
            return all(_is_number(item) for item in value)
        if base == "int":
            return all(isinstance(item, int) and not isinstance(item, bool) for item in value)
        if base == "bool":
            return all(isinstance(item, bool) for item in value)
        if base == "string":
            return all(isinstance(item, str) for item in value)
        return False

    def _include_exclude(
        self,
        pointer: str,
        value: Any,
        label: str,
        *,
        overlap_rule: str,
        key_rule: str | None = None,
    ) -> None:
        obj = self._expect_object(pointer, value, {"included", "excluded"}, label)
        if obj is None:
            return
        included = self._string_list(
            child_pointer(pointer, "included"), obj.get("included"), f"{label}.included", key_rule
        )
        excluded = self._string_list(
            child_pointer(pointer, "excluded"), obj.get("excluded"), f"{label}.excluded", key_rule
        )
        for name in sorted(set(included) & set(excluded)):
            self._add(
                overlap_rule,
                f"'{name}' appears in both included and excluded {label}",
                pointer,
                "Remove the name from one side; inclusion and exclusion must be disjoint.",
            )

    def _string_list(
        self,
        pointer: str,
        value: Any,
        label: str,
        key_rule: str | None,
    ) -> list[str]:
        if value is None:
            return []
        if not self._check_type(pointer, value, "array", label, allow_none=False):
            return []
        result: list[str] = []
        seen: set[str] = set()
        if not isinstance(value, list):
            return result
        for index, item in enumerate(value):
            item_pointer = child_pointer(pointer, index)
            if not self._check_type(
                item_pointer, item, "string", f"{label}[{index}]", allow_none=False
            ):
                continue
            if not isinstance(item, str):
                continue
            if key_rule is not None:
                if not item.strip():
                    self._add(key_rule, f"{label} contains an empty string", item_pointer)
                elif item in seen:
                    self._add(key_rule, f"{label} contains duplicate '{item}'", item_pointer)
            seen.add(item)
            result.append(item)
        return result

    def _resource_detection(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, {"detectors"}, "resource detection")
        if obj is None or obj.get("detectors") is None:
            return
        detectors = obj["detectors"]
        if not self._check_type(
            child_pointer(pointer, "detectors"), detectors, "array", "detectors"
        ):
            return
        if not isinstance(detectors, list):
            return
        known = {"container", "host", "process", "service"}
        for index, detector in enumerate(detectors):
            item_pointer = child_pointer(child_pointer(pointer, "detectors"), index)
            item = self._expect_object(item_pointer, detector, known, "resource detector")
            if item is None:
                continue
            if len(item) != 1:
                self._add(
                    "OTC024",
                    "a resource detector entry must select exactly one detector",
                    item_pointer,
                )

    # -- propagator ------------------------------------------------------------

    def _propagator(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, {"composite", "composite_list"}, "propagator")
        if obj is None:
            return
        if "composite" in obj and "composite_list" in obj:
            self._add(
                "OTC052",
                "propagator declares both composite and composite_list",
                pointer,
                "Choose one form; composite_list is the environment-substituted shorthand.",
            )
        if "composite_list" in obj:
            self._check_type(
                child_pointer(pointer, "composite_list"),
                obj["composite_list"],
                "string",
                "propagator.composite_list",
            )
        composite = obj.get("composite")
        if composite is None:
            return
        list_pointer = child_pointer(pointer, "composite")
        if not self._check_type(
            list_pointer, composite, "array", "propagator.composite", allow_none=False
        ):
            return
        if not isinstance(composite, list):
            return
        if not composite:
            self._add(
                "OTC050",
                "composite propagator list is empty",
                list_pointer,
                "Add at least tracecontext or baggage.",
            )
        for index, entry in enumerate(composite):
            entry_pointer = child_pointer(list_pointer, index)
            item = self._expect_object(
                entry_pointer,
                entry,
                PROPAGATOR_KEYS,
                "composite propagator entry",
                unknown_rule="OTC051",
            )
            if item is None:
                continue
            if not item:
                self._add(
                    "OTC051",
                    "composite propagator entry is empty",
                    entry_pointer,
                    "Select exactly one propagator, for example tracecontext.",
                )
                continue
            if len(item) > 1:
                self._add(
                    "OTC053",
                    "composite propagator entry selects multiple propagators",
                    entry_pointer,
                    "Each entry must map exactly one propagator key.",
                )

    # -- tracer provider -------------------------------------------------------

    def _tracer_provider(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {"processors", "limits", "sampler", "id_generator", "tracer_configurator/development"},
            "tracer_provider",
        )
        if obj is None:
            return
        processors = obj.get("processors")
        processors_pointer = child_pointer(pointer, "processors")
        if processors is None:
            self._add(
                "OTC020",
                "tracer_provider.processors is required",
                pointer,
                "Declare at least one span processor.",
            )
        elif not self._check_type(
            processors_pointer, processors, "array", "processors", allow_none=False
        ):
            processors = None
        if isinstance(processors, list):
            if not processors:
                self._add(
                    "OTC020",
                    "tracer_provider.processors must not be empty",
                    processors_pointer,
                )
            for index, processor in enumerate(processors):
                self._span_processor(child_pointer(processors_pointer, index), processor)
        if obj.get("limits") is not None:
            self._span_limits(child_pointer(pointer, "limits"), obj["limits"])
        if obj.get("sampler") is not None:
            self._sampler(child_pointer(pointer, "sampler"), obj["sampler"])
        if obj.get("id_generator") is not None:
            generator = self._expect_object(
                child_pointer(pointer, "id_generator"),
                obj["id_generator"],
                {"random"},
                "id_generator",
            )
            if generator is not None and len(generator) != 1:
                self._add(
                    "OTC024",
                    "id_generator must select exactly one generator",
                    child_pointer(pointer, "id_generator"),
                )

    def _span_processor(self, pointer: str, value: Any) -> None:
        self._processor(pointer, value, SPAN_PROCESSOR_KEYS, "span processor", pull=False)

    def _log_processor(self, pointer: str, value: Any) -> None:
        self._processor(pointer, value, LOG_PROCESSOR_KEYS, "log processor", pull=False)

    def _processor(
        self,
        pointer: str,
        value: Any,
        allowed: set[str],
        label: str,
        *,
        pull: bool,
    ) -> None:
        obj = self._expect_object(pointer, value, allowed, label)
        if obj is None:
            return
        selected = [key for key in obj if str(key) in allowed]
        if len(selected) != 1:
            self._add(
                "OTC024",
                f"{label} must select exactly one implementation, found {len(selected)}",
                pointer,
                "Use one of: " + ", ".join(sorted(allowed)) + ".",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind in {"batch", "simple"}:
            body_obj = self._expect_object(
                body_pointer,
                body,
                {
                    "exporter",
                    "schedule_delay",
                    "export_timeout",
                    "max_queue_size",
                    "max_export_batch_size",
                },
                f"{label}.{kind}",
            )
            if body_obj is not None:
                self._check_processor_body(body_pointer, body_obj, f"{label}.{kind}", pull=pull)
        elif kind == "event_to_span_event_bridge/development":
            self._expect_object(body_pointer, body, set(), f"{label}.{kind}")

    def _check_processor_body(
        self,
        pointer: str,
        body: dict[str, Any],
        label: str,
        *,
        pull: bool,
    ) -> None:
        exporter_pointer = child_pointer(pointer, "exporter")
        if "exporter" not in body or body["exporter"] is None:
            self._add(
                "OTC023",
                f"{label} requires an exporter",
                pointer,
                "Attach exactly one exporter to the processor or reader.",
            )
        else:
            self._exporter(exporter_pointer, body["exporter"], pull=pull)
        for key in ("schedule_delay", "export_timeout", "max_queue_size", "max_export_batch_size"):
            if key in body:
                self._check_non_negative_int(
                    child_pointer(pointer, key), body[key], f"{label}.{key}"
                )
        batch = body.get("max_export_batch_size")
        queue = body.get("max_queue_size")
        if _is_number(batch) and _is_number(queue) and batch > queue:
            self._add(
                "OTC046",
                f"{label}.max_export_batch_size ({batch}) exceeds max_queue_size ({queue})",
                child_pointer(pointer, "max_export_batch_size"),
                "Keep the export batch at or below the queue capacity.",
            )

    # -- log/ meter providers --------------------------------------------------

    def _logger_provider(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {"processors", "limits", "logger_configurator/development"},
            "logger_provider",
        )
        if obj is None:
            return
        processors = obj.get("processors")
        processors_pointer = child_pointer(pointer, "processors")
        if processors is None:
            self._add(
                "OTC021",
                "logger_provider.processors is required",
                pointer,
                "Declare at least one log record processor.",
            )
        elif not self._check_type(
            processors_pointer, processors, "array", "processors", allow_none=False
        ):
            processors = None
        if isinstance(processors, list):
            if not processors:
                self._add(
                    "OTC021", "logger_provider.processors must not be empty", processors_pointer
                )
            for index, processor in enumerate(processors):
                self._log_processor(child_pointer(processors_pointer, index), processor)
        if obj.get("limits") is not None:
            limits_pointer = child_pointer(pointer, "limits")
            limits = self._expect_object(limits_pointer, obj["limits"], LOG_LIMIT_KEYS, "limits")
            if limits is not None:
                for key, item in limits.items():
                    minimum = 1 if key == "attribute_value_depth_limit" else 0
                    self._check_non_negative_int(
                        child_pointer(limits_pointer, key), item, f"limits.{key}", minimum=minimum
                    )

    def _meter_provider(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {
                "readers",
                "views",
                "exemplar_filter",
                "meter_configurator/development",
                "view_matching_mode/development",
            },
            "meter_provider",
        )
        if obj is None:
            return
        readers = obj.get("readers")
        readers_pointer = child_pointer(pointer, "readers")
        if readers is None:
            self._add(
                "OTC022",
                "meter_provider.readers is required",
                pointer,
                "Declare at least one metric reader.",
            )
        elif not self._check_type(readers_pointer, readers, "array", "readers", allow_none=False):
            readers = None
        if isinstance(readers, list):
            if not readers:
                self._add("OTC022", "meter_provider.readers must not be empty", readers_pointer)
            for index, reader in enumerate(readers):
                self._metric_reader(child_pointer(readers_pointer, index), reader)
        views = obj.get("views")
        if views is not None:
            views_pointer = child_pointer(pointer, "views")
            if self._check_type(
                views_pointer, views, "array", "views", allow_none=False
            ) and isinstance(views, list):
                for index, view in enumerate(views):
                    self._view(child_pointer(views_pointer, index), view)
        if "exemplar_filter" in obj:
            self._check_enum(
                child_pointer(pointer, "exemplar_filter"),
                obj["exemplar_filter"],
                {"always_on", "always_off", "trace_based"},
                "OTC082",
                "exemplar_filter",
            )
        if "view_matching_mode/development" in obj:
            self._check_enum(
                child_pointer(pointer, "view_matching_mode/development"),
                obj["view_matching_mode/development"],
                {"independent", "composable"},
                "OTC090",
                "view_matching_mode/development",
            )

    def _metric_reader(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, METRIC_READER_KEYS, "metric reader")
        if obj is None:
            return
        selected = [key for key in obj if str(key) in METRIC_READER_KEYS]
        if len(selected) != 1:
            self._add(
                "OTC024",
                f"metric reader must select exactly one implementation, found {len(selected)}",
                pointer,
                "Use exactly one of periodic or pull.",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind == "periodic":
            body_obj = self._expect_object(
                body_pointer,
                body,
                {
                    "interval",
                    "timeout",
                    "max_export_batch_size",
                    "exporter",
                    "producers",
                    "cardinality_limits",
                },
                "periodic reader",
            )
            if body_obj is None:
                return
            self._check_processor_body(body_pointer, body_obj, "periodic reader", pull=False)
            for key, minimum in (("interval", 0), ("timeout", 0), ("max_export_batch_size", 1)):
                if key in body_obj:
                    self._check_non_negative_int(
                        child_pointer(body_pointer, key),
                        body_obj[key],
                        f"periodic reader.{key}",
                        minimum=minimum,
                    )
            interval = body_obj.get("interval")
            timeout = body_obj.get("timeout")
            if (
                _is_number(interval)
                and _is_number(timeout)
                and interval > 0
                and timeout >= interval
            ):
                self._add(
                    "OTC081",
                    f"periodic reader timeout ({timeout}) is not below interval ({interval})",
                    child_pointer(body_pointer, "timeout"),
                    "Keep the export timeout strictly below the collection interval.",
                )
            self._cardinality_if_present(body_pointer, body_obj)
            self._producers_if_present(body_pointer, body_obj)
        elif kind == "pull":
            body_obj = self._expect_object(
                body_pointer, body, {"exporter", "producers", "cardinality_limits"}, "pull reader"
            )
            if body_obj is None:
                return
            self._check_processor_body(body_pointer, body_obj, "pull reader", pull=True)
            self._cardinality_if_present(body_pointer, body_obj)
            self._producers_if_present(body_pointer, body_obj)

    def _cardinality_if_present(self, pointer: str, body: dict[str, Any]) -> None:
        if body.get("cardinality_limits") is not None:
            self._cardinality_limits(
                child_pointer(pointer, "cardinality_limits"), body["cardinality_limits"]
            )

    def _producers_if_present(self, pointer: str, body: dict[str, Any]) -> None:
        producers = body.get("producers")
        if producers is None:
            return
        list_pointer = child_pointer(pointer, "producers")
        if not self._check_type(list_pointer, producers, "array", "producers", allow_none=False):
            return
        if not isinstance(producers, list):
            return
        for index, producer in enumerate(producers):
            item_pointer = child_pointer(list_pointer, index)
            item = self._expect_object(item_pointer, producer, {"opencensus"}, "metric producer")
            if item is not None and len(item) != 1:
                self._add(
                    "OTC024",
                    "a metric producer entry must select exactly one producer",
                    item_pointer,
                )

    def _cardinality_limits(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, CARDINALITY_KEYS, "cardinality_limits")
        if obj is None:
            return
        for key, item in obj.items():
            item_pointer = child_pointer(pointer, key)
            if not self._check_type(item_pointer, item, "int", f"cardinality_limits.{key}"):
                continue
            if item is not None and item < 0:
                self._add(
                    "OTC073",
                    f"cardinality limit '{key}' must be non-negative, found {item}",
                    item_pointer,
                )

    def _view(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, {"selector", "stream"}, "view")
        if obj is None:
            return
        missing = [key for key in ("selector", "stream") if obj.get(key) is None]
        if missing:
            self._add(
                "OTC070",
                f"view is missing required field(s): {', '.join(missing)}",
                pointer,
                "A view requires both a selector and a stream.",
            )
        if obj.get("selector") is not None:
            self._view_selector(child_pointer(pointer, "selector"), obj["selector"])
        if obj.get("stream") is not None:
            self._view_stream(child_pointer(pointer, "stream"), obj["stream"])

    def _view_selector(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, SELECTOR_KEYS, "view selector")
        if obj is None:
            return
        for key in ("instrument_name", "unit", "meter_name", "meter_version", "meter_schema_url"):
            if key in obj:
                self._check_type(child_pointer(pointer, key), obj[key], "string", f"selector.{key}")
        if "instrument_type" in obj:
            self._check_enum(
                child_pointer(pointer, "instrument_type"),
                obj["instrument_type"],
                INSTRUMENT_TYPES,
                "OTC090",
                "instrument_type",
            )

    def _view_stream(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, STREAM_KEYS, "view stream")
        if obj is None:
            return
        for key in ("name", "description"):
            if key in obj:
                self._check_type(child_pointer(pointer, key), obj[key], "string", f"stream.{key}")
        if "aggregation" in obj:
            self._aggregation(child_pointer(pointer, "aggregation"), obj["aggregation"])
        if "aggregation_cardinality_limit" in obj:
            self._check_non_negative_int(
                child_pointer(pointer, "aggregation_cardinality_limit"),
                obj["aggregation_cardinality_limit"],
                "stream.aggregation_cardinality_limit",
            )
        if obj.get("attribute_keys") is not None:
            self._include_exclude(
                child_pointer(pointer, "attribute_keys"),
                obj["attribute_keys"],
                "view attribute_keys",
                overlap_rule="OTC072",
                key_rule="OTC072",
            )

    def _aggregation(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, AGGREGATION_KEYS, "aggregation")
        if obj is None:
            return
        selected = [key for key in obj if str(key) in AGGREGATION_KEYS]
        if len(selected) != 1:
            self._add(
                "OTC071",
                f"aggregation must select exactly one type, found {len(selected)}",
                pointer,
                "Use exactly one aggregation key.",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind == "explicit_bucket_histogram":
            body_obj = self._expect_object(
                body_pointer, body, {"boundaries", "record_min_max"}, "explicit_bucket_histogram"
            )
            if body_obj is not None:
                self._check_boundaries(body_pointer, body_obj)
        elif kind == "base2_exponential_bucket_histogram":
            body_obj = self._expect_object(
                body_pointer,
                body,
                {"max_scale", "max_size", "record_min_max"},
                "base2_exponential_bucket_histogram",
            )
            if body_obj is not None:
                self._check_base2(body_pointer, body_obj)
        else:
            self._expect_object(body_pointer, body, set(), kind)

    def _check_boundaries(self, pointer: str, body: dict[str, Any]) -> None:
        boundaries = body.get("boundaries")
        if boundaries is not None:
            bpointer = child_pointer(pointer, "boundaries")
            if self._check_type(
                bpointer, boundaries, "array", "boundaries", allow_none=False
            ) and isinstance(boundaries, list):
                previous: float | None = None
                for index, item in enumerate(boundaries):
                    ip = child_pointer(bpointer, index)
                    if not _is_number(item):
                        self._add("OTC090", "histogram boundary must be numeric", ip)
                        continue
                    if previous is not None and item <= previous:
                        self._add(
                            "OTC047",
                            "histogram boundaries must be strictly increasing",
                            ip,
                            "Sort boundaries ascending and remove duplicates.",
                        )
                    previous = float(item)
        if "record_min_max" in body:
            self._check_type(
                child_pointer(pointer, "record_min_max"),
                body["record_min_max"],
                "boolean",
                "record_min_max",
            )

    def _check_base2(self, pointer: str, body: dict[str, Any]) -> None:
        if "max_scale" in body:
            scale = body["max_scale"]
            self._check_type(child_pointer(pointer, "max_scale"), scale, "integer", "max_scale")
            if isinstance(scale, int) and not isinstance(scale, bool) and not -10 <= scale <= 20:
                self._add(
                    "OTC047",
                    f"base2 max_scale must be between -10 and 20, found {scale}",
                    child_pointer(pointer, "max_scale"),
                )
        if "max_size" in body:
            self._check_non_negative_int(
                child_pointer(pointer, "max_size"), body["max_size"], "max_size", minimum=2
            )
        if "record_min_max" in body:
            self._check_type(
                child_pointer(pointer, "record_min_max"),
                body["record_min_max"],
                "boolean",
                "record_min_max",
            )

    # -- samplers --------------------------------------------------------------

    def _sampler(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, SAMPLER_KEYS, "sampler", unknown_rule="OTC031")
        if obj is None:
            return
        selected = [key for key in obj if str(key) in SAMPLER_KEYS]
        if len(selected) != 1:
            self._add(
                "OTC030",
                f"sampler must select exactly one implementation, found {len(selected)}",
                pointer,
                "Use exactly one sampler key.",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind in {"always_off", "always_on"}:
            self._expect_object(body_pointer, body, set(), kind)
        elif kind == "always_record":
            self._expect_object(body_pointer, body, {"root"}, "always_record")
            if isinstance(body, dict) and body.get("root") is not None:
                self._sampler(child_pointer(body_pointer, "root"), body["root"])
        elif kind == "trace_id_ratio_based":
            self._ratio_sampler(body_pointer, body, "trace_id_ratio_based")
        elif kind == "probability/development":
            self._ratio_sampler(body_pointer, body, "probability/development")
        elif kind == "parent_based":
            self._parent_sampler(body_pointer, body)
        elif kind == "composite/development":
            self._composable_sampler(body_pointer, body)
        elif kind == "jaeger_remote/development":
            self._jaeger_sampler(body_pointer, body)

    def _ratio_sampler(self, pointer: str, value: Any, label: str) -> None:
        obj = self._expect_object(pointer, value, {"ratio"}, label)
        if obj is None or obj.get("ratio") is None:
            return
        ratio = obj["ratio"]
        rpointer = child_pointer(pointer, "ratio")
        if not self._check_type(rpointer, ratio, "number", f"{label}.ratio"):
            return
        if _is_number(ratio) and not 0.0 <= float(ratio) <= 1.0:
            self._add(
                "OTC032",
                f"{label}.ratio must be between 0.0 and 1.0, found {ratio}",
                rpointer,
                "Clamp the sampling ratio to the inclusive [0, 1] interval.",
            )

    def _parent_sampler(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {
                "root",
                "remote_parent_sampled",
                "remote_parent_not_sampled",
                "local_parent_sampled",
                "local_parent_not_sampled",
            },
            "parent_based sampler",
        )
        if obj is None:
            return
        for key, item in obj.items():
            if item is not None:
                self._sampler(child_pointer(pointer, key), item)

    def _composable_sampler(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            COMPOSABLE_SAMPLER_KEYS,
            "composable sampler",
            unknown_rule="OTC031",
        )
        if obj is None:
            return
        selected = [key for key in obj if str(key) in COMPOSABLE_SAMPLER_KEYS]
        if len(selected) != 1:
            self._add(
                "OTC030",
                f"composable sampler must select exactly one implementation, found {len(selected)}",
                pointer,
                "Use exactly one composable sampler key.",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind in {"always_off", "always_on"}:
            self._expect_object(body_pointer, body, set(), kind)
        elif kind == "parent_threshold":
            body_obj = self._expect_object(body_pointer, body, {"root"}, "parent_threshold")
            if body_obj is not None:
                if body_obj.get("root") is None:
                    self._add(
                        "OTC090",
                        "parent_threshold sampler requires a root sampler",
                        body_pointer,
                    )
                else:
                    self._composable_sampler(child_pointer(body_pointer, "root"), body_obj["root"])
        elif kind == "probability":
            self._ratio_sampler(body_pointer, body, "probability")
        elif kind == "rule_based":
            self._rule_based_sampler(body_pointer, body)

    def _rule_based_sampler(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(pointer, value, {"rules"}, "rule_based sampler")
        if obj is None:
            return
        rules = obj.get("rules")
        if rules is None:
            return
        rpointer = child_pointer(pointer, "rules")
        if not self._check_type(rpointer, rules, "array", "rules", allow_none=False):
            return
        if not isinstance(rules, list):
            return
        for index, entry in enumerate(rules):
            item_pointer = child_pointer(rpointer, index)
            item = self._expect_object(
                item_pointer,
                entry,
                {"attribute_values", "attribute_patterns", "span_kinds", "parent", "sampler"},
                "rule_based sampler rule",
            )
            if item is None:
                continue
            if item.get("sampler") is None:
                self._add(
                    "OTC033",
                    "rule-based sampler rule is missing its sampler",
                    item_pointer,
                    "Every rule must declare the sampler applied when the rule matches.",
                )
            else:
                self._composable_sampler(child_pointer(item_pointer, "sampler"), item["sampler"])
            for key in ("attribute_values", "attribute_patterns"):
                if item.get(key) is not None:
                    self._sampler_matcher(child_pointer(item_pointer, key), item[key], key)

    def _sampler_matcher(self, pointer: str, value: Any, label: str) -> None:
        allowed = (
            {"key", "values"} if label == "attribute_values" else {"key", "included", "excluded"}
        )
        obj = self._expect_object(pointer, value, allowed, label)
        if obj is None:
            return
        if obj.get("key") is None:
            self._add("OTC090", f"{label} requires a key", pointer)
        else:
            self._check_type(child_pointer(pointer, "key"), obj["key"], "string", f"{label}.key")
        for key in ("values", "included", "excluded"):
            if obj.get(key) is not None:
                self._string_list(child_pointer(pointer, key), obj[key], f"{label}.{key}", None)

    def _jaeger_sampler(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer, value, {"endpoint", "interval", "initial_sampler"}, "jaeger_remote sampler"
        )
        if obj is None:
            return
        if obj.get("endpoint") is None:
            self._add("OTC090", "jaeger_remote requires an endpoint", pointer)
        else:
            self._check_type(
                child_pointer(pointer, "endpoint"), obj["endpoint"], "string", "endpoint"
            )
        if obj.get("initial_sampler") is None:
            self._add("OTC090", "jaeger_remote requires an initial_sampler", pointer)
        else:
            self._sampler(child_pointer(pointer, "initial_sampler"), obj["initial_sampler"])
        if obj.get("interval") is not None:
            self._check_non_negative_int(
                child_pointer(pointer, "interval"), obj["interval"], "interval"
            )

    # -- exporters -------------------------------------------------------------

    def _exporter(self, pointer: str, value: Any, *, pull: bool) -> None:
        allowed = PULL_EXPORTER_KEYS if pull else PUSH_EXPORTER_KEYS
        obj = self._expect_object(pointer, value, allowed, "exporter")
        if obj is None:
            return
        selected = [key for key in obj if str(key) in allowed]
        if len(selected) != 1:
            self._add(
                "OTC024",
                f"exporter must select exactly one implementation, found {len(selected)}",
                pointer,
                "Use exactly one exporter key.",
            )
            if not selected:
                return
        kind = str(selected[0])
        body_pointer = child_pointer(pointer, kind)
        body = obj[kind]
        if kind in {"otlp_http", "otlp_grpc"}:
            self._otlp_exporter(body_pointer, body, kind)
        elif kind == "otlp_file/development":
            file_obj = self._expect_object(
                body_pointer, body, {"output_stream"}, "otlp_file exporter"
            )
            if file_obj is not None and file_obj.get("output_stream") is not None:
                self._check_type(
                    child_pointer(body_pointer, "output_stream"),
                    file_obj["output_stream"],
                    "string",
                    "output_stream",
                )
        elif kind == "console":
            console_obj = self._expect_object(
                body_pointer,
                body,
                {"temporality_preference", "default_histogram_aggregation"},
                "console exporter",
            )
            if console_obj is not None:
                self._check_enum(
                    child_pointer(body_pointer, "temporality_preference"),
                    console_obj.get("temporality_preference"),
                    {"cumulative", "delta", "low_memory"},
                    "OTC090",
                    "temporality_preference",
                )
                self._check_enum(
                    child_pointer(body_pointer, "default_histogram_aggregation"),
                    console_obj.get("default_histogram_aggregation"),
                    {"explicit_bucket_histogram", "base2_exponential_bucket_histogram"},
                    "OTC090",
                    "default_histogram_aggregation",
                )
        elif kind == "prometheus/development":
            self._prometheus_exporter(body_pointer, body)

    def _otlp_exporter(self, pointer: str, value: Any, kind: str) -> None:
        allowed = set(OTLP_KEYS)
        if kind == "otlp_grpc":
            allowed.discard("encoding")
        obj = self._expect_object(pointer, value, allowed, kind)
        if obj is None:
            return

        if obj.get("endpoint") is not None:
            self._endpoint(pointer, obj["endpoint"], kind)
        if obj.get("tls") is not None:
            self._tls(child_pointer(pointer, "tls"), obj["tls"], kind, obj.get("endpoint"))
        if obj.get("headers") is not None:
            self._headers(child_pointer(pointer, "headers"), obj["headers"])
        if obj.get("headers_list") is not None:
            self._headers_list(child_pointer(pointer, "headers_list"), obj["headers_list"])
        if obj.get("compression") is not None:
            compression = obj["compression"]
            cpointer = child_pointer(pointer, "compression")
            if self._check_type(cpointer, compression, "string", "compression") and isinstance(
                compression, str
            ):
                if compression.lower() not in {"gzip", "none", "deflate", "zstd"}:
                    self._add(
                        "OTC045",
                        f"unknown compression algorithm '{compression}'",
                        cpointer,
                        "Use gzip, none, deflate, or zstd.",
                    )
        if kind == "otlp_http" and obj.get("encoding") is not None:
            self._check_enum(
                child_pointer(pointer, "encoding"),
                obj["encoding"],
                {"protobuf", "json"},
                "OTC044",
                "encoding",
            )
        for key, minimum in (("max_request_size", 0), ("max_response_size", 1), ("timeout", 0)):
            if key in obj:
                self._check_non_negative_int(
                    child_pointer(pointer, key), obj[key], key, minimum=minimum
                )

    def _endpoint(self, pointer: str, value: Any, kind: str) -> None:
        epointer = child_pointer(pointer, "endpoint")
        if not self._check_type(epointer, value, "string", "endpoint"):
            return
        if not isinstance(value, str):
            return
        if self._is_substituted(epointer):
            return
        if "://" not in value:
            if kind == "otlp_http":
                self._add(
                    "OTC040",
                    f"OTLP/HTTP endpoint '{redact_url(value)}' is missing an http or https scheme",
                    epointer,
                    "Use an absolute URL such as https://collector.example:4318/v1/traces.",
                )
            return
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            self._add(
                "OTC040",
                f"endpoint '{redact_url(value)}' is not a valid http(s) URL",
                epointer,
                "Provide an absolute URL with a host and http/https scheme.",
            )
            return
        if parts.username is not None or parts.password is not None:
            self._add(
                "OTC048",
                "endpoint URL embeds userinfo credentials",
                epointer,
                "Pass credentials through headers sourced from environment substitution.",
            )
        insecure = parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS
        if insecure:
            self._add(
                "OTC041",
                f"plaintext OTLP endpoint '{redact_url(value)}' targets a remote host",
                epointer,
                "Use https or tls.insecure only for trusted loopback traffic.",
            )

    def _tls(self, pointer: str, value: Any, kind: str, endpoint: Any) -> None:
        allowed = TLS_KEYS if kind == "otlp_grpc" else {"ca_file", "key_file", "cert_file"}
        obj = self._expect_object(pointer, value, allowed, "tls")
        if obj is None:
            return
        for key in ("ca_file", "key_file", "cert_file"):
            if key in obj:
                self._check_type(child_pointer(pointer, key), obj[key], "string", f"tls.{key}")
        if "insecure" in obj:
            insecure = obj["insecure"]
            if self._check_type(
                child_pointer(pointer, "insecure"), insecure, "boolean", "tls.insecure"
            ):
                if insecure is True:
                    material = [key for key in ("ca_file", "key_file", "cert_file") if obj.get(key)]
                    if material:
                        self._add(
                            "OTC042",
                            "tls.insecure is combined with CA or client certificate material",
                            child_pointer(pointer, "insecure"),
                            "Remove insecure: true when TLS material is configured.",
                        )
                    if isinstance(endpoint, str) and "://" in endpoint:
                        host = urlsplit(endpoint).hostname
                        if host and host not in LOOPBACK_HOSTS:
                            self._add(
                                "OTC041",
                                f"TLS is disabled for remote endpoint host '{host}'",
                                child_pointer(pointer, "insecure"),
                                "Enable TLS for remote OTLP collectors.",
                            )

    def _headers(self, pointer: str, value: Any) -> None:
        if not self._check_type(pointer, value, "array", "headers", allow_none=False):
            return
        if not isinstance(value, list):
            return
        seen: set[str] = set()
        for index, entry in enumerate(value):
            entry_pointer = child_pointer(pointer, index)
            item = self._expect_object(entry_pointer, entry, {"name", "value"}, "header")
            if item is None:
                continue
            name = item.get("name")
            header_value = item.get("value")
            name_pointer = child_pointer(entry_pointer, "name")
            value_pointer = child_pointer(entry_pointer, "value")
            if not self._check_type(name_pointer, name, "string", "header.name", allow_none=False):
                continue
            if not isinstance(header_value, (str, int, float, bool)) or header_value is None:
                self._add("OTC043", "header value must be a non-empty scalar", value_pointer)
                continue
            if not isinstance(name, str):
                continue
            if not name.strip() or not str(header_value).strip():
                self._add(
                    "OTC043",
                    "header name and value must be non-empty",
                    entry_pointer,
                    "Remove empty headers; they are forwarded verbatim.",
                )
            lowered = name.lower()
            if lowered in seen:
                self._add(
                    "OTC043",
                    f"duplicate header name '{name}'",
                    name_pointer,
                    "Keep a single value per header name.",
                )
            seen.add(lowered)
            text_value = str(header_value)
            if (
                SENSITIVE_HEADER.match(name)
                and "${" not in text_value
                and not self._is_substituted(value_pointer)
            ):
                if CREDENTIAL_VALUE.match(text_value) or len(text_value) >= 8:
                    self._add(
                        "OTC092",
                        f"header '{name}' appears to contain a hardcoded credential",
                        value_pointer,
                        "Source the value from ${VAR} so secrets stay out of version control.",
                    )

    def _headers_list(self, pointer: str, value: Any) -> None:
        if not self._check_type(pointer, value, "string", "headers_list"):
            return
        if not isinstance(value, str) or self._is_substituted(pointer):
            return
        for entry in value.split(","):
            if not entry.strip():
                continue
            if "=" not in entry:
                self._add(
                    "OTC043",
                    "headers_list entry is not in name=value form",
                    pointer,
                    "Use comma-separated name=value pairs.",
                )
                continue
            name, raw = entry.split("=", 1)
            if SENSITIVE_HEADER.match(name.strip()) and "${" not in raw and len(raw.strip()) >= 8:
                self._add(
                    "OTC092",
                    f"headers_list entry '{name.strip()}' looks like a hardcoded credential",
                    pointer,
                    "Use environment substitution for secret header values.",
                )

    def _prometheus_exporter(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer,
            value,
            {
                "host",
                "port",
                "scope_info_enabled",
                "target_info_enabled/development",
                "resource_constant_labels",
                "translation_strategy",
            },
            "prometheus exporter",
        )
        if obj is None:
            return
        if obj.get("host") is not None:
            self._check_type(child_pointer(pointer, "host"), obj["host"], "string", "host")
        if obj.get("port") is not None:
            self._check_non_negative_int(child_pointer(pointer, "port"), obj["port"], "port")
            port = obj["port"]
            if isinstance(port, int) and not isinstance(port, bool) and port > 65535:
                self._add("OTC047", f"port {port} exceeds 65535", child_pointer(pointer, "port"))
        for key in ("scope_info_enabled", "target_info_enabled/development"):
            if key in obj:
                self._check_type(child_pointer(pointer, key), obj[key], "boolean", key)
        if obj.get("resource_constant_labels") is not None:
            labels_pointer = child_pointer(pointer, "resource_constant_labels")
            self._expect_object(
                labels_pointer, obj["resource_constant_labels"], {"included", "excluded"}, "labels"
            )
        if obj.get("translation_strategy") is not None:
            self._check_enum(
                child_pointer(pointer, "translation_strategy"),
                obj["translation_strategy"],
                {
                    "underscore_escaping_with_suffixes",
                    "underscore_escaping_without_suffixes/development",
                    "no_utf8_escaping_with_suffixes/development",
                    "no_translation/development",
                },
                "OTC090",
                "translation_strategy",
            )

    # -- instrumentation -------------------------------------------------------

    def _instrumentation(self, pointer: str, value: Any) -> None:
        languages = {
            "general",
            "cpp",
            "dotnet",
            "erlang",
            "go",
            "java",
            "js",
            "php",
            "python",
            "ruby",
            "rust",
            "swift",
        }
        obj = self._expect_object(pointer, value, languages, "instrumentation")
        if obj is None or obj.get("general") is None:
            return
        general_pointer = child_pointer(pointer, "general")
        general = self._expect_object(
            general_pointer,
            obj["general"],
            {
                "http",
                "code",
                "db",
                "gen_ai",
                "messaging",
                "rpc",
                "sanitization",
                "stability_opt_in_list",
            },
            "general instrumentation",
        )
        if general is None:
            return
        if general.get("stability_opt_in_list") is not None:
            self._check_type(
                child_pointer(general_pointer, "stability_opt_in_list"),
                general["stability_opt_in_list"],
                "string",
                "stability_opt_in_list",
            )
        for key in ("http", "code", "db", "gen_ai", "messaging", "rpc"):
            if general.get(key) is not None:
                self._semconv_section(
                    child_pointer(general_pointer, key),
                    general[key],
                    key,
                    allow_nested=key == "http",
                )
        if general.get("sanitization") is not None:
            sanitization = self._expect_object(
                child_pointer(general_pointer, "sanitization"),
                general["sanitization"],
                {"url"},
                "sanitization",
            )
            if sanitization is not None and sanitization.get("url") is not None:
                url_section = self._expect_object(
                    child_pointer(child_pointer(general_pointer, "sanitization"), "url"),
                    sanitization["url"],
                    {"sensitive_query_parameters"},
                    "url sanitization",
                )
                if (
                    url_section is not None
                    and url_section.get("sensitive_query_parameters") is not None
                ):
                    self._string_list(
                        child_pointer(
                            child_pointer(child_pointer(general_pointer, "sanitization"), "url"),
                            "sensitive_query_parameters",
                        ),
                        url_section["sensitive_query_parameters"],
                        "sensitive_query_parameters",
                        None,
                    )

    def _semconv_section(self, pointer: str, value: Any, label: str, *, allow_nested: bool) -> None:
        allowed = {"semconv"}
        if allow_nested:
            allowed = {"semconv", "client", "server"}
        obj = self._expect_object(pointer, value, allowed, label)
        if obj is None:
            return
        if obj.get("semconv") is not None:
            self._semconv(child_pointer(pointer, "semconv"), obj["semconv"])
        for key in ("client", "server"):
            if obj.get(key) is not None:
                self._semconv_section(
                    child_pointer(pointer, key), obj[key], key, allow_nested=False
                )

    def _semconv(self, pointer: str, value: Any) -> None:
        obj = self._expect_object(
            pointer, value, {"version", "experimental", "dual_emit"}, "semconv"
        )
        if obj is None:
            return
        if obj.get("version") is not None:
            self._check_type(
                child_pointer(pointer, "version"), obj["version"], "string", "semconv.version"
            )
        for key in ("experimental", "dual_emit"):
            if key in obj:
                self._check_type(child_pointer(pointer, key), obj[key], "boolean", f"semconv.{key}")


def validate(
    document: LoadedDocument,
    *,
    target_version: str | None = None,
    allow_missing_env: bool = False,
) -> list[Finding]:
    """Validate a loaded document and return sorted findings."""
    return Validator(
        document,
        target_version=target_version,
        allow_missing_env=allow_missing_env,
    ).run()
