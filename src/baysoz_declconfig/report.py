"""Deterministic text, JSON, and SARIF 2.1.0 renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from .model import (
    ATTRIBUTION,
    PROJECT_URL,
    RULES,
    TOOL_NAME,
    Finding,
    Report,
    Severity,
)


def verdict_for(report: Report, fail_on: str) -> str:
    """Return PASS or FAIL for a report and a configured failure threshold."""
    if fail_on == "none":
        return "PASS"
    threshold = {"error": 0, "warning": 1, "info": 2}[fail_on]
    for finding in report.findings:
        if finding.severity.rank <= threshold:
            return "FAIL"
    return "PASS"


def exit_code_for(report: Report, fail_on: str) -> int:
    return 0 if verdict_for(report, fail_on) == "PASS" else 1


def _summary(report: Report) -> dict[str, int]:
    counts = report.counts()
    return {
        "errors": counts["error"],
        "warnings": counts["warning"],
        "infos": counts["info"],
        "files": len(report.files),
        "total": sum(counts.values()),
    }


def render_text(report: Report, fail_on: str) -> str:
    """Render a human-readable report with stable ordering."""
    lines: list[str] = []
    verdict = verdict_for(report, fail_on)
    lines.append(f"{TOOL_NAME} {report.version} - {ATTRIBUTION}")
    lines.append(f"analyzed {len(report.files)} document(s), fail-on={fail_on}")
    lines.append("")
    for file_report in report.files:
        lines.append(file_report.path)
        if not file_report.findings:
            lines.append("  clean: no findings")
        for finding in file_report.findings:
            location = f"line {finding.line}" if finding.line else "line ?"
            lines.append(
                f"  {location}: {finding.severity.value:<7} {finding.rule_id}  {finding.message}"
            )
            if finding.pointer:
                lines.append(f"    at {finding.pointer}")
        lines.append("")
    summary = _summary(report)
    lines.append(
        "summary: "
        f"{summary['errors']} error(s), {summary['warnings']} warning(s), "
        f"{summary['infos']} info - verdict: {verdict}"
    )
    lines.append(f"{ATTRIBUTION} | {PROJECT_URL}")
    return "\n".join(lines) + "\n"


def render_json(report: Report, fail_on: str) -> str:
    """Render a stable machine-readable JSON report."""
    payload = {
        "tool": {
            "name": TOOL_NAME,
            "version": report.version,
            "attribution": ATTRIBUTION,
            "url": PROJECT_URL,
        },
        "attribution": ATTRIBUTION,
        "verdict": verdict_for(report, fail_on),
        "fail_on": fail_on,
        "summary": _summary(report),
        "files": [
            {
                "path": file_report.path,
                "source_format": file_report.source_format,
                "findings": [
                    {
                        "rule_id": finding.rule_id,
                        "severity": finding.severity.value,
                        "category": RULES[finding.rule_id].category.value,
                        "message": finding.message,
                        "pointer": finding.pointer,
                        "line": finding.line,
                        "hint": finding.hint,
                    }
                    for finding in file_report.findings
                ],
            }
            for file_report in report.files
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _sarif_rule(rule_id: str) -> dict[str, object]:
    rule = RULES[rule_id]
    return {
        "id": rule.rule_id,
        "name": rule.rule_id,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "defaultConfiguration": {"level": rule.severity.sarif_level},
        "properties": {
            "category": rule.category.value,
            "attribution": ATTRIBUTION,
        },
    }


def _sarif_result(finding: Finding) -> dict[str, object]:
    line = finding.line or 1
    return {
        "ruleId": finding.rule_id,
        "level": finding.severity.sarif_level,
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file},
                    "region": {"startLine": line},
                }
            }
        ],
        "properties": {
            "pointer": finding.pointer,
            "hint": finding.hint,
            "category": RULES[finding.rule_id].category.value,
        },
    }


def render_sarif(report: Report, fail_on: str) -> str:
    """Render a schema-valid SARIF 2.1.0 log with stable rule ordering."""
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "fullName": f"Baysöz Labs {TOOL_NAME}",
                        "version": report.version,
                        "informationUri": PROJECT_URL,
                        "properties": {"attribution": ATTRIBUTION},
                        "rules": [_sarif_rule(rule_id) for rule_id in sorted(RULES)],
                    }
                },
                "results": [_sarif_result(finding) for finding in report.findings],
                "properties": {
                    "attribution": ATTRIBUTION,
                    "verdict": verdict_for(report, fail_on),
                    "failOn": fail_on,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render(report: Report, fmt: str, fail_on: str) -> str:
    """Dispatch to the requested renderer."""
    if fmt == "json":
        return render_json(report, fail_on)
    if fmt == "sarif":
        return render_sarif(report, fail_on)
    return render_text(report, fail_on)


def render_rules() -> str:
    """Render the deterministic rule catalog."""
    lines = [f"{TOOL_NAME} rule catalog - {ATTRIBUTION}", ""]
    for rule_id in sorted(RULES):
        rule = RULES[rule_id]
        lines.append(
            f"{rule.rule_id}  {rule.severity.value:<7} {rule.category.value:<11} {rule.title}"
        )
        lines.append(f"  {rule.description}")
    lines.append("")
    lines.append(ATTRIBUTION)
    return "\n".join(lines) + "\n"


def severity_order() -> list[Severity]:
    return sorted(Severity, key=lambda severity: severity.rank)
