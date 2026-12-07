"""Reporter tests: text, JSON, and SARIF 2.1.0 contracts.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_declconfig import ATTRIBUTION, FileReport, Report, load_document, validate
from baysoz_declconfig.model import RULES
from baysoz_declconfig.report import (
    exit_code_for,
    render,
    render_json,
    render_rules,
    render_sarif,
    render_text,
    severity_order,
    verdict_for,
)

FIXTURES = Path(__file__).parent / "fixtures"


def make_report(name: str, *, env: dict[str, str] | None = None) -> Report:
    path = str(FIXTURES / name)
    text = Path(path).read_text(encoding="utf-8")
    document = load_document(path, text, env=env or {})
    findings = validate(document)
    return Report(
        files=[FileReport(path=path, findings=findings, source_format=document.source_format)]
    )


def test_verdict_thresholds() -> None:
    clean = make_report("valid_minimal.yaml", env={"OTEL_TENANT": "tenant"})
    dirty = make_report("adversarial.yaml")
    assert verdict_for(clean, "error") == "PASS"
    assert verdict_for(dirty, "error") == "FAIL"
    assert verdict_for(dirty, "none") == "PASS"
    assert exit_code_for(clean, "error") == 0
    assert exit_code_for(dirty, "error") == 1


def test_text_report_attributes_baysoz_labs() -> None:
    rendered = render_text(make_report("adversarial.yaml"), "error")
    assert ATTRIBUTION in rendered
    assert "baysoz-declconfig" in rendered
    assert "verdict: FAIL" in rendered


def test_json_report_is_valid_and_stable() -> None:
    report = make_report("adversarial.yaml")
    payload = json.loads(render_json(report, "error"))
    assert payload["tool"]["attribution"] == ATTRIBUTION
    assert payload["verdict"] == "FAIL"
    assert payload["summary"]["errors"] > 0
    assert payload["files"][0]["source_format"] == "yaml"
    first_rule = payload["files"][0]["findings"][0]["rule_id"]
    assert first_rule in RULES
    assert render_json(report, "error") == render_json(report, "error")


def test_sarif_report_contract() -> None:
    report = make_report("adversarial.yaml")
    payload = json.loads(render_sarif(report, "error"))
    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-2.1.0.json")
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "baysoz-declconfig"
    assert "Baysöz Labs" in driver["fullName"]
    assert driver["properties"]["attribution"] == ATTRIBUTION
    assert [rule["id"] for rule in driver["rules"]] == sorted(RULES)
    assert run["results"]
    for result in run["results"]:
        assert result["ruleId"] in RULES
        assert result["level"] in {"error", "warning", "note"}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert run["properties"]["attribution"] == ATTRIBUTION


def test_text_renderer_includes_pointer_and_line() -> None:
    rendered = render_text(make_report("adversarial.yaml"), "error")
    assert "at /" in rendered
    assert "line " in rendered


def test_clean_text_report() -> None:
    rendered = render_text(
        make_report("valid_minimal.yaml", env={"OTEL_TENANT": "tenant"}), "error"
    )
    assert "clean: no findings" in rendered
    assert "verdict: PASS" in rendered


def test_render_dispatch() -> None:
    report = make_report("adversarial.yaml")
    assert render(report, "text", "error").startswith("baysoz-declconfig")
    assert json.loads(render(report, "json", "error"))["verdict"] == "FAIL"
    assert json.loads(render(report, "sarif", "error"))["version"] == "2.1.0"


def test_rule_catalog_rendering() -> None:
    catalog = render_rules()
    assert ATTRIBUTION in catalog
    assert "OTC041" in catalog
    assert "OTC092" in catalog


def test_severity_order_is_ranked() -> None:
    ordered = severity_order()
    assert [severity.value for severity in ordered] == ["error", "warning", "info"]
