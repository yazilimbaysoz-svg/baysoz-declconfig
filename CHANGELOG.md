# Changelog

All notable changes to `baysoz-declconfig` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

---

## [1.0.0] — 2026-12-07

### Added

- Offline OpenTelemetry declarative-configuration validator for YAML and JSON.
- RFC 6901 JSON pointers for every finding, with YAML source-line anchoring.
- Duplicate mapping-key detection for YAML (`yaml.compose`) and JSON
  (`object_pairs_hook`).
- Environment substitution scanner for `${VAR}` and `${VAR:-default}`, with malformed-token
  and undefined-variable findings.
- `file_format` parsing and `--target-version` compatibility gate.
- 42 conformance rules covering:
  - tracer, logger, and meter provider topology;
  - span and log processors, metric readers, and exporter attachment;
  - always-on/off, parent-based, ratio-based, composable, and rule-based samplers;
  - OTLP HTTP/gRPC endpoints, TLS, headers, compression, encoding, and size limits;
  - propagator composition and ambiguity;
  - resource attributes, attribute type matching, filters, and duplicate names;
  - metric views, aggregations, histogram boundaries, attribute keys, and cardinality;
  - experimental instrumentation and resource detection sections;
  - log level and attribute-type enumerations.
- 4 security rules covering insecure remote transport, TLS conflicts, endpoint userinfo,
  and hardcoded header credentials.
- 3 hygiene rules covering invalid field types, unknown fields, and experimental usage.
- Text, JSON, and SARIF 2.1.0 reporters with stable ordering.
- Exit-code thresholds: `error`, `warning`, `info`, and `none`.
- CLI support for multiple files, stdin, `--env-file`, `--env`, and `--rules`.
- Full rule catalog (49 rules) exposed to SARIF and the CLI.

### Security

- YAML is parsed with `SafeLoader` only.
- No network access at runtime.
- Header values are never echoed in findings.
- URL userinfo is redacted as `***@`.
- CI runs with read-only repository permissions.

### Documentation

- `README.md` with badges, install, architecture, and real CLI output.
- `docs/MARKET_RESEARCH.md` with ecosystem evidence and gap analysis.
- `docs/ARCHITECTURE.md` with component, rule, output, and security contracts.
- `PLAN.md`, `SECURITY.md`, `CHANGELOG.md`, and MIT `LICENSE`.

### Quality

- 81 automated tests across loader, validator, reporters, and CLI.
- Ruff `E,F,W,S,B` clean.
- Semgrep `p/default` clean.
- Supreme Grand Jury Tribunal: unanimous pass on live adversarial execution.

---

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-declconfig
