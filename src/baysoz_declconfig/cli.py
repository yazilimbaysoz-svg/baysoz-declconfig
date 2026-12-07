"""Command-line interface for the Baysöz Labs declarative-config oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .loader import load_document
from .model import ATTRIBUTION, PROJECT_URL, TOOL_NAME, FileReport, Report
from .report import exit_code_for, render, render_rules
from .validator import VERSION_RE, validate

EPILOG = (
    f"{ATTRIBUTION}\n"
    f"{PROJECT_URL}\n"
    "Offline, deterministic OpenTelemetry declarative-configuration oracle."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Offline OpenTelemetry declarative-configuration conformance and security oracle "
            f"by {ATTRIBUTION}."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help="YAML or JSON configuration files; use - to read standard input (default: -).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="lowest severity that causes a non-zero exit (default: error).",
    )
    parser.add_argument(
        "--target-version",
        metavar="MAJOR.MINOR",
        help="enforce compatibility with a specific declarative file_format version.",
    )
    parser.add_argument(
        "--env-file",
        action="append",
        default=[],
        metavar="PATH",
        help="load KEY=VALUE pairs used to resolve ${VAR} substitutions; may repeat.",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="set an environment substitution value; may repeat and overrides --env-file.",
    )
    parser.add_argument(
        "--allow-missing-env",
        action="store_true",
        help="do not report undefined ${VAR} substitutions as warnings.",
    )
    parser.add_argument(
        "--rules",
        "--list-rules",
        dest="rules",
        action="store_true",
        help="print the deterministic rule catalog and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {__version__} - {ATTRIBUTION}",
    )
    return parser


def _read_env_file(parser: argparse.ArgumentParser, path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        parser.error(f"cannot read env file '{path}': {error}")
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            parser.error(f"env file '{path}' line {number} is not KEY=VALUE")
        key, value = stripped.split("=", 1)
        if not key.strip():
            parser.error(f"env file '{path}' line {number} has an empty key")
        values[key.strip()] = value
    return values


def _parse_env_assignments(parser: argparse.ArgumentParser, entries: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for entry in entries:
        if "=" not in entry:
            parser.error(f"--env value '{entry}' is not KEY=VALUE")
        key, value = entry.split("=", 1)
        if not key.strip():
            parser.error("--env key must not be empty")
        values[key.strip()] = value
    return values


def _build_environment(parser: argparse.ArgumentParser, args: argparse.Namespace) -> dict[str, str]:
    environment = dict(os.environ)
    for path in args.env_file:
        environment.update(_read_env_file(parser, path))
    environment.update(_parse_env_assignments(parser, args.env))
    return environment


def _analyze(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Report:
    environment = _build_environment(parser, args)
    report = Report(version=__version__)
    paths = args.files or ["-"]
    for path in paths:
        if path == "-":
            text = sys.stdin.read()
        else:
            try:
                text = Path(path).read_text(encoding="utf-8")
            except OSError as error:
                parser.error(f"cannot read '{path}': {error}")
            except UnicodeDecodeError as error:
                parser.error(f"cannot decode '{path}' as UTF-8: {error}")
        document = load_document(path, text, env=environment)
        findings = validate(
            document,
            target_version=args.target_version,
            allow_missing_env=args.allow_missing_env,
        )
        file_report = FileReport(
            path=path,
            findings=findings,
            source_format=document.source_format,
        )
        report.files.append(file_report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.target_version is not None and VERSION_RE.match(args.target_version) is None:
        parser.error("--target-version must look like MAJOR.MINOR, for example 1.2")

    if args.rules:
        sys.stdout.write(render_rules())
        return 0

    report = _analyze(parser, args)
    sys.stdout.write(render(report, args.format, args.fail_on))
    return exit_code_for(report, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
