"""Rule-level tests for the declarative configuration oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from baysoz_declconfig import Severity, validate_configuration
from baysoz_declconfig.model import RULES

FIXTURES = Path(__file__).parent / "fixtures"

VALID_TRACER = """tracer_provider:
  processors:
    - simple:
        exporter:
          console: {}
"""


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def run(text: str, **kwargs: object) -> list:
    return validate_configuration(text, **kwargs)


def rule_ids(findings: list) -> list[str]:
    return [finding.rule_id for finding in findings]


def test_rule_registry_is_consistent() -> None:
    for rule_id, rule in RULES.items():
        assert rule.rule_id == rule_id
        assert rule.title
        assert rule.description
        assert isinstance(rule.severity, Severity)


def test_valid_minimal_is_clean() -> None:
    findings = run(fixture_text("valid_minimal.yaml"), env={"OTEL_TENANT": "tenant-alpha"})
    assert findings == []


def test_valid_json_is_clean() -> None:
    assert run(fixture_text("valid.json")) == []


def test_missing_file_format() -> None:
    findings = run("resource: {}\n")
    assert "OTC001" in rule_ids(findings)


def test_root_must_be_mapping() -> None:
    findings = run("- one\n- two\n")
    assert rule_ids(findings) == ["OTC004"]


def test_malformed_file_format() -> None:
    findings = run('file_format: "1"\n')
    assert "OTC002" in rule_ids(findings)


def test_file_format_major_mismatch() -> None:
    findings = run('file_format: "1.2"\n', target_version="2.0")
    matching = [finding for finding in findings if finding.rule_id == "OTC003"]
    assert matching and matching[0].severity is Severity.ERROR


def test_file_format_newer_minor_is_warning() -> None:
    findings = run('file_format: "1.4"\n', target_version="1.2")
    matching = [finding for finding in findings if finding.rule_id == "OTC003"]
    assert matching and matching[0].severity is Severity.WARNING


def test_duplicate_keys_are_rejected() -> None:
    findings = run(fixture_text("duplicate_keys.yaml"))
    assert "OTC010" in rule_ids(findings)


def test_malformed_and_undefined_environment() -> None:
    findings = run(
        fixture_text("env_substitution.yaml"),
        env={"OTEL_RESOURCE_ATTRIBUTES": "service.name=checkout"},
    )
    found = rule_ids(findings)
    assert "OTC012" in found
    assert "OTC013" in found


def test_allow_missing_environment_suppresses_undefined_only() -> None:
    findings = run(
        'file_format: "1.2"\na: ${MISSING}\nb: ${1BAD}\n',
        allow_missing_env=True,
    )
    found = rule_ids(findings)
    assert "OTC013" not in found
    assert "OTC012" in found


def test_tracer_provider_requires_processors() -> None:
    assert "OTC020" in rule_ids(run('file_format: "1.2"\ntracer_provider:\n  limits: {}\n'))


def test_logger_provider_requires_processors() -> None:
    assert "OTC021" in rule_ids(run('file_format: "1.2"\nlogger_provider:\n  limits: {}\n'))


def test_meter_provider_requires_readers() -> None:
    assert "OTC022" in rule_ids(run('file_format: "1.2"\nmeter_provider:\n  views: []\n'))


def test_processor_requires_exporter() -> None:
    text = 'file_format: "1.2"\ntracer_provider:\n  processors:\n    - simple: {}\n'
    assert "OTC023" in rule_ids(run(text))


def test_reader_requires_exporter() -> None:
    text = (
        'file_format: "1.2"\nmeter_provider:\n  readers:\n    - periodic:\n        interval: 1000\n'
    )
    assert "OTC023" in rule_ids(run(text))


def test_ambiguous_processor() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  processors:\n'
        "    - batch:\n        exporter: {console: {}}\n"
        "      simple:\n        exporter: {console: {}}\n"
    )
    assert "OTC024" in rule_ids(run(text))


def test_empty_signal_pipeline_warns() -> None:
    findings = run('file_format: "1.2"\n')
    matching = [finding for finding in findings if finding.rule_id == "OTC025"]
    assert matching and matching[0].severity is Severity.WARNING


def test_ambiguous_sampler() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  sampler:\n'
        "    always_on:\n    always_off:\n  processors:\n"
        "    - simple:\n        exporter: {console: {}}\n"
    )
    assert "OTC030" in rule_ids(run(text))


def test_sampler_ratio_out_of_range() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  sampler:\n'
        "    trace_id_ratio_based:\n      ratio: 1.5\n  processors:\n"
        "    - simple:\n        exporter: {console: {}}\n"
    )
    assert "OTC032" in rule_ids(run(text))


def test_composable_rule_requires_sampler() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  sampler:\n'
        "    composite/development:\n      rule_based:\n        rules:\n"
        "          - attribute_values:\n              key: http.route\n"
        "              values: [/checkout]\n  processors:\n"
        "    - simple:\n        exporter: {console: {}}\n"
    )
    assert "OTC033" in rule_ids(run(text))


def test_unknown_sampler_key() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  sampler:\n'
        "    bogus_sampler: {}\n  processors:\n"
        "    - simple:\n        exporter: {console: {}}\n"
    )
    assert "OTC031" in rule_ids(run(text))


def _exporter(block: str) -> str:
    return (
        'file_format: "1.2"\ntracer_provider:\n  processors:\n'
        f"    - simple:\n        exporter:\n          {block}\n"
    )


def test_exporter_endpoint_requires_scheme_for_http() -> None:
    assert "OTC040" in rule_ids(run(_exporter("otlp_http:\n            endpoint: collector:4318")))


def test_insecure_remote_endpoint_warns() -> None:
    findings = run(_exporter("otlp_http:\n            endpoint: http://collector.example:4318"))
    matching = [finding for finding in findings if finding.rule_id == "OTC041"]
    assert matching and matching[0].severity is Severity.WARNING


def test_loopback_http_is_allowed() -> None:
    findings = run(_exporter("otlp_http:\n            endpoint: http://localhost:4318"))
    assert "OTC041" not in rule_ids(findings)


def test_endpoint_userinfo_credentials_rejected() -> None:
    text = _exporter("otlp_grpc:\n            endpoint: https://user:pass@example.com:4317")
    assert "OTC048" in rule_ids(run(text))


def test_tls_insecure_conflicts_with_material() -> None:
    text = _exporter(
        "otlp_grpc:\n            endpoint: https://collector.example:4317\n"
        "            tls:\n              insecure: true\n              ca_file: /etc/ca.pem"
    )
    assert "OTC042" in rule_ids(run(text))


def test_invalid_encoding_and_compression() -> None:
    text = _exporter(
        "otlp_http:\n            endpoint: https://collector.example:4318\n"
        "            encoding: xml\n            compression: snappy"
    )
    found = rule_ids(run(text))
    assert "OTC044" in found
    assert "OTC045" in found


def test_malformed_headers() -> None:
    text = _exporter(
        "otlp_http:\n            endpoint: https://collector.example:4318\n"
        "            headers:\n              - name: x\n"
        '              - name: ""\n                value: ""'
    )
    found = rule_ids(run(text))
    assert found.count("OTC043") >= 2


def test_batch_size_exceeds_queue() -> None:
    text = (
        'file_format: "1.2"\ntracer_provider:\n  processors:\n'
        "    - batch:\n        max_queue_size: 8\n        max_export_batch_size: 32\n"
        "        exporter: {console: {}}\n"
    )
    assert "OTC046" in rule_ids(run(text))


def test_negative_numeric_constraint() -> None:
    text = _exporter(
        "otlp_http:\n            endpoint: https://collector.example:4318\n"
        "            timeout: -1\n            max_response_size: 0"
    )
    assert rule_ids(run(text)).count("OTC047") >= 2


def test_hardcoded_header_secret() -> None:
    secret = "sk-" + "live-" + "9f8e7d6c5b4a"
    text = _exporter(
        "otlp_http:\n            endpoint: https://collector.example:4318\n"
        f"            headers:\n              - name: x-api-key\n                value: {secret}"
    )
    findings = run(text)
    matching = [finding for finding in findings if finding.rule_id == "OTC092"]
    assert matching and matching[0].severity is Severity.WARNING


def test_environment_sourced_secret_is_not_flagged() -> None:
    text = _exporter(
        "otlp_http:\n            endpoint: https://collector.example:4318\n"
        "            headers:\n              - name: authorization\n                value: ${AUTH}"
    )
    findings = run(text, env={"AUTH": "Bearer " + "redacted-value-123"})
    assert "OTC092" not in rule_ids(findings)


def test_propagator_rules() -> None:
    base = 'file_format: "1.2"\npropagator:\n'
    assert "OTC050" in rule_ids(run(base + "  composite: []\n"))
    assert "OTC052" in rule_ids(run(base + "  composite: []\n  composite_list: tracecontext\n"))
    assert "OTC051" in rule_ids(run(base + "  composite:\n    - bogus:\n"))
    assert "OTC053" in rule_ids(run(base + "  composite:\n    - tracecontext:\n      baggage:\n"))


def test_resource_rules() -> None:
    text = (
        'file_format: "1.2"\nresource:\n  attributes:\n'
        "    - name: service.name\n      value: 42\n      type: string\n"
        "    - name: service.name\n      value: duplicate\n"
        '    - name: " padded"\n      value: x\n'
        "  attribute_filter:\n    included: [http.route]\n    excluded: [http.route]\n"
    )
    found = rule_ids(run(text))
    assert {"OTC060", "OTC061", "OTC062", "OTC063"}.issubset(set(found))


def test_invalid_attribute_type_enum() -> None:
    text = (
        'file_format: "1.2"\nresource:\n  attributes:\n'
        "    - name: service.name\n      value: x\n      type: decimal\n"
    )
    assert "OTC101" in rule_ids(run(text))


def test_view_rules() -> None:
    text = (
        'file_format: "1.2"\nmeter_provider:\n  readers:\n'
        "    - pull:\n        exporter: {prometheus/development: {}}\n"
        "  views:\n    - stream: {}\n"
        "    - selector: {}\n      stream:\n        aggregation:\n"
        "          sum: {}\n          last_value: {}\n"
        "        attribute_keys:\n          included: [a, a]\n"
    )
    found = rule_ids(run(text))
    assert {"OTC070", "OTC071", "OTC072"}.issubset(set(found))


def test_negative_cardinality_limit() -> None:
    text = (
        'file_format: "1.2"\nmeter_provider:\n  readers:\n'
        "    - periodic:\n        interval: 1000\n"
        "        exporter: {console: {}}\n"
        "        cardinality_limits:\n          default: -1\n"
    )
    assert "OTC073" in rule_ids(run(text))


def test_reader_timing_and_exemplar() -> None:
    text = (
        'file_format: "1.2"\nmeter_provider:\n  exemplar_filter: sometimes\n'
        "  readers:\n    - periodic:\n        interval: 100\n        timeout: 100\n"
        "        exporter: {console: {}}\n"
    )
    found = rule_ids(run(text))
    assert "OTC081" in found
    assert "OTC082" in found


def test_invalid_log_level_and_type() -> None:
    findings = run('file_format: "1.2"\nlog_level: verbose\ndisabled: "no"\n')
    found = rule_ids(findings)
    assert "OTC100" in found
    assert "OTC090" in found


def test_unknown_and_experimental_fields() -> None:
    text = (
        'file_format: "1.2"\nmystery: true\n'
        "tracer_provider:\n  processors: []\n"
        "  tracer_configurator/development: {}\n"
    )
    found = rule_ids(run(text))
    assert "OTC091" in found
    assert "OTC093" in found


def test_adversarial_fixture_covers_major_families() -> None:
    found = set(rule_ids(run(fixture_text("adversarial.yaml"))))
    expected = {
        "OTC060",
        "OTC061",
        "OTC062",
        "OTC063",
        "OTC050",
        "OTC052",
        "OTC041",
        "OTC044",
        "OTC045",
        "OTC046",
        "OTC032",
        "OTC030",
        "OTC081",
        "OTC071",
        "OTC072",
        "OTC023",
        "OTC048",
        "OTC042",
        "OTC092",
    }
    assert expected.issubset(found)


def test_validation_is_deterministic() -> None:
    text = fixture_text("adversarial.yaml")
    first = [(finding.rule_id, finding.pointer, finding.line) for finding in run(text)]
    second = [(finding.rule_id, finding.pointer, finding.line) for finding in run(text)]
    assert first == second


def test_malformed_structures_do_not_crash() -> None:
    samples = [
        'file_format: "1.2"\ntracer_provider: 5\n',
        'file_format: "1.2"\ntracer_provider:\n  processors: not-a-list\n',
        'file_format: "1.2"\ntracer_provider:\n  processors:\n    - 7\n',
        'file_format: "1.2"\nmeter_provider:\n  readers:\n    - periodic: 9\n',
        'file_format: "1.2"\nresource:\n  attributes: {}\n',
        'file_format: "1.2"\npropagator:\n  composite:\n    - 5\n',
        'file_format: "1.2"\nmeter_provider:\n  views:\n    - selector: 1\n      stream: 2\n',
        "[]\n",
        "null\n",
    ]
    for sample in samples:
        findings = run(sample)
        assert isinstance(findings, list)


def test_endpoint_credentials_are_redacted_in_messages() -> None:
    text = _exporter("otlp_http:\n            endpoint: http://user:secret@collector.example:4318")
    findings = run(text)
    messages = " ".join(finding.message for finding in findings)
    assert "secret" not in messages
    assert "***@" in messages
    assert "OTC048" in rule_ids(findings)
