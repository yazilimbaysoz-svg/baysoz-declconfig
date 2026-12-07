"""CLI integration tests executed in-process for determinism and speed.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from baysoz_declconfig.cli import main

FIXTURES = Path(__file__).parent / "fixtures"

VALID = """file_format: "1.2"
resource:
  attributes:
    - name: service.name
      value: ${OTEL_SERVICE:-checkout}
tracer_provider:
  processors:
    - simple:
        exporter:
          otlp_http:
            endpoint: http://localhost:4318/v1/traces
"""

WARNING_ONLY = """file_format: "1.2"
tracer_provider:
  processors:
    - simple:
        exporter:
          otlp_http:
            endpoint: http://collector.example.com:4318
"""


def write(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def test_version_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--version"])
    assert caught.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-declconfig 1.0.0" in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_help_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    output = capsys.readouterr().out
    assert "OpenTelemetry declarative-configuration" in output
    assert "baysozlabs@proton.me" in output


def test_clean_file_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "otel.yaml", VALID)
    assert main([path]) == 0
    output = capsys.readouterr().out
    assert "verdict: PASS" in output


def test_invalid_file_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(FIXTURES / "adversarial.yaml")
    assert main([path]) == 1
    output = capsys.readouterr().out
    assert "verdict: FAIL" in output
    assert "OTC041" in output


def test_json_output_is_parseable(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(FIXTURES / "adversarial.yaml")
    assert main([path, "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "FAIL"
    assert payload["tool"]["attribution"].startswith("Baysöz Labs")


def test_sarif_output_is_parseable(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(FIXTURES / "adversarial.yaml")
    assert main([path, "--format", "sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--rules"]) == 0
    output = capsys.readouterr().out
    assert "OTC001" in output
    assert "OTC092" in output
    assert "baysozlabs@proton.me" in output


def test_missing_file_is_operational_error(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as caught:
        main([str(tmp_path / "missing.yaml")])
    assert caught.value.code == 2


def test_invalid_target_version_is_usage_error() -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--target-version", "v1", "-"])
    assert caught.value.code == 2


def test_stdin_input(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(VALID))
    assert main(["-"]) == 0
    assert "verdict: PASS" in capsys.readouterr().out


def test_env_file_resolution(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "otel.yaml", VALID)
    env_file = write(tmp_path, "env.txt", "OTEL_SERVICE=payments\n")
    assert main([path, "--env-file", env_file]) == 0
    assert "verdict: PASS" in capsys.readouterr().out


def test_env_override_wins(tmp_path: Path) -> None:
    path = write(tmp_path, "otel.yaml", VALID)
    env_file = write(tmp_path, "env.txt", "OTEL_SERVICE=payments\n")
    assert main([path, "--env-file", env_file, "--env", "OTEL_SERVICE=orders"]) == 0


def test_env_file_without_equals_is_usage_error(tmp_path: Path) -> None:
    env_file = write(tmp_path, "env.txt", "BROKEN\n")
    with pytest.raises(SystemExit) as caught:
        main(["-", "--env-file", env_file])
    assert caught.value.code == 2


def test_multiple_files_report_both(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = write(tmp_path, "clean.yaml", VALID)
    dirty = str(FIXTURES / "adversarial.yaml")
    assert main([clean, dirty]) == 1
    output = capsys.readouterr().out
    assert "clean.yaml" in output
    assert "adversarial.yaml" in output


def test_fail_on_thresholds(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "warning-only.yaml", WARNING_ONLY)
    assert main([path, "--fail-on", "error"]) == 0
    capsys.readouterr()
    assert main([path, "--fail-on", "warning"]) == 1
    capsys.readouterr()
    assert main([path, "--fail-on", "none"]) == 0


def test_cli_output_is_deterministic(capsys: pytest.CaptureFixture[str]) -> None:
    path = str(FIXTURES / "adversarial.yaml")
    main([path])
    first = capsys.readouterr().out
    main([path])
    second = capsys.readouterr().out
    assert first == second


def test_target_version_enforced_on_clean_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "otel.yaml", VALID)
    assert main([path, "--target-version", "2.0"]) == 1
    assert "OTC003" in capsys.readouterr().out
