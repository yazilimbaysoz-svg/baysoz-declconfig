# baysoz-declconfig

**Offline OpenTelemetry declarative-configuration conformance and security oracle.**

[![License: MIT](https://img.shields.io/badge/license-MIT-2f6f4e.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776ab.svg)](https://www.python.org)
[![Tests](https://img.shields.io/badge/tests-81%20passing-2f6f4e.svg)](tests)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-8a2be2.svg)](docs/ARCHITECTURE.md)
[![Offline](https://img.shields.io/badge/runtime-offline-444.svg)](#determinism-and-offline-guarantees)
[![Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-000.svg)](mailto:baysozlabs@proton.me)

`baysoz-declconfig` validates OpenTelemetry YAML/JSON declarative configuration before it
reaches an SDK or a collector. It catches silent duplicate keys, broken signal pipelines,
ambiguous samplers, insecure OTLP exporters, credential leaks, metric-view hazards, and
environment-substitution mistakes. It produces human text, stable JSON, and SARIF 2.1.0 for
CI code scanning.

Built and maintained by **Baysöz Labs** · <baysozlabs@proton.me>

---

## Why this exists

OpenTelemetry is standardizing a hierarchical, file-based configuration model. Generic JSON
Schema validators prove shape, not operational safety. This project adds **49 deterministic
rules** across conformance, security, and hygiene, with no network, no daemon, and no local
model.

Read the full ecosystem analysis in [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) and
the design in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Install

```bash
uv venv
uv pip install -e .
uv pip install pytest   # development only
```

Or install directly from the repository:

```bash
uv pip install "git+https://github.com/yazilimbaysoz-svg/baysoz-declconfig.git"
```

Requires Python 3.13+.

---

## Quickstart

```bash
baysoz-declconfig otel-config.yaml --env-file .env.otel
baysoz-declconfig otel-config.yaml --format sarif > otel.sarif
baysoz-declconfig configs/*.yaml --fail-on warning
baysoz-declconfig --rules
```

Configuration selectors use `${VAR}` and `${VAR:-default}` syntax. Undefined variables
without a default are reported unless `--allow-missing-env` is supplied.

---

## Real CLI output

### Version

```console
$ baysoz-declconfig --version
baysoz-declconfig 1.0.0 - Baysöz Labs <baysozlabs@proton.me>
```

### Clean configuration

```console
$ baysoz-declconfig tests/fixtures/valid_minimal.yaml --env OTEL_TENANT=tenant-alpha
baysoz-declconfig 1.0.0 - Baysöz Labs <baysozlabs@proton.me>
analyzed 1 document(s), fail-on=error

tests/fixtures/valid_minimal.yaml
  clean: no findings

summary: 0 error(s), 0 warning(s), 0 info - verdict: PASS
Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg/baysoz-declconfig
```

### Adversarial configuration (trimmed)

The live run of `tests/fixtures/adversarial.yaml` reports **20 errors and 8 warnings**.
Excerpt:

```console
$ baysoz-declconfig tests/fixtures/adversarial.yaml
baysoz-declconfig 1.0.0 - Baysöz Labs <baysozlabs@proton.me>
analyzed 1 document(s), fail-on=error

tests/fixtures/adversarial.yaml
  line 3: error   OTC090  disabled must be of type boolean, found str
    at /disabled
  line 4: error   OTC100  log_level 'verbose' is not one of: debug, debug2, debug3, debug4, error, error2, error3, error4, fatal, fatal2, fatal3, fatal4, info, info2, info3, info4, trace, trace2, trace3, trace4, warn, warn2, warn3, warn4
    at /log_level
  line 9: error   OTC061  attribute value does not match declared type 'string'
    at /resource/attributes/0/value
  line 13: warning OTC063  attribute name ' padded' is empty or has surrounding whitespace
    at /resource/attributes/2/name
  line 31: warning OTC041  plaintext OTLP endpoint 'http://collector.example.com:4318/v1/traces' targets a remote host
    at /tracer_provider/processors/0/batch/exporter/otlp_http/endpoint
  line 36: warning OTC092  header 'authorization' appears to contain a hardcoded credential
    at /tracer_provider/processors/0/batch/exporter/otlp_http/headers/0/value
  line 44: error   OTC042  tls.insecure is combined with CA or client certificate material
    at /tracer_provider/processors/1/simple/exporter/otlp_grpc/tls/insecure
  line 50: error   OTC032  trace_id_ratio_based.ratio must be between 0.0 and 1.0, found 2.5
    at /tracer_provider/sampler/parent_based/root/trace_id_ratio_based/ratio

summary: 20 error(s), 8 warning(s), 0 info - verdict: FAIL
Baysöz Labs <baysozlabs@proton.me> | https://github.com/yazilimbaysoz-svg/baysoz-declconfig
```

### JSON

```console
$ baysoz-declconfig tests/fixtures/valid_minimal.yaml --env OTEL_TENANT=tenant \
    --format json
{
  "tool": {
    "name": "baysoz-declconfig",
    "version": "1.0.0",
    "attribution": "Baysöz Labs <baysozlabs@proton.me>",
    "url": "https://github.com/yazilimbaysoz-svg/baysoz-declconfig"
  },
  "verdict": "PASS",
  "fail_on": "error",
  "summary": {"errors": 0, "warnings": 0, "infos": 0, "files": 1, "total": 0},
  "files": [
    {
      "path": "tests/fixtures/valid_minimal.yaml",
      "source_format": "yaml",
      "findings": []
    }
  ]
}
```

The JSON document also carries a top-level `"attribution"` field. Keys are emitted in a
fixed order for byte-stable diffs.

### SARIF 2.1.0

```console
$ baysoz-declconfig tests/fixtures/valid_minimal.yaml --env OTEL_TENANT=tenant \
    --format sarif > otel.sarif
```

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "baysoz-declconfig",
          "fullName": "Baysöz Labs baysoz-declconfig",
          "version": "1.0.0",
          "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-declconfig",
          "properties": {"attribution": "Baysöz Labs <baysozlabs@proton.me>"}
        }
      }
    }
  ]
}
```

All 49 rules are declared in `tool.driver.rules`, and each result includes a
`physicalLocation` with `artifactLocation.uri` and `region.startLine`.

---

## Architecture

```
             YAML / JSON / stdin
                     │
                     ▼
        ┌─────────────────────────┐
        │ loader.py               │
        │ • format detection      │
        │ • safe parsing          │
        │ • RFC 6901 pointers     │
        │ • duplicate-key scan    │
        │ • env substitution      │
        └───────────┬─────────────┘
                    │ LoadedDocument
                    ▼
        ┌─────────────────────────┐
        │ validator.py            │
        │ • 49 stable rules       │
        │ • conformance           │
        │ • security              │
        │ • hygiene               │
        └───────────┬─────────────┘
                    │ Finding[]
                    ▼
        ┌─────────────────────────┐
        │ report.py               │
        │ • text                  │
        │ • JSON                  │
        │ • SARIF 2.1.0           │
        └───────────┬─────────────┘
                    ▼
             stdout + exit code
```

Detailed contracts live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Rule families

| Range | Family | Examples |
| --- | --- | --- |
| `OTC00x` | Envelope and parsing | missing `file_format`, parse failure |
| `OTC01x` | Duplicates and substitution | duplicate key, malformed or undefined `${VAR}` |
| `OTC02x` | Providers and pipelines | missing processors, readers, or exporters |
| `OTC03x` | Samplers | ambiguity, ratio range, rule-based sampler |
| `OTC04x` | Exporters and transport | endpoint, TLS, headers, batch sizing, plaintext |
| `OTC05x` | Propagators | empty composite, conflicting forms |
| `OTC06x` | Resources | duplicate names, type mismatch, filter overlap |
| `OTC07x` | Metrics views and cardinality | aggregation, boundaries, attribute keys |
| `OTC08x` | Reader timing and exemplars | interval/timeout, exemplar filter |
| `OTC09x` | Security and hygiene | userinfo credentials, hardcoded header, unknown fields |
| `OTC10x` | Enumerations | log level, attribute type |

List every rule with:

```bash
baysoz-declconfig --rules
```

---

## CI integration

```yaml
- name: Validate OpenTelemetry configuration
  run: |
    uv run baysoz-declconfig otel-config.yaml \
      --format sarif --fail-on error > otel.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: otel.sarif
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above `--fail-on` |
| `1` | One or more findings at or above `--fail-on` |
| `2` | Usage error, unreadable file, invalid env file, bad target version |

Use `--fail-on none` to collect SARIF without blocking a rollout.

---

## Determinism and offline guarantees

- Identical input bytes produce identical output bytes.
- Findings are sorted by file, line, severity, and rule ID.
- No timestamps, random IDs, hostnames, or process IDs appear in output.
- No network access, schema fetching, telemetry upload, or local LLM.
- No daemon, cache, database, or privileged operation.
- URL userinfo is redacted; header values are never echoed.

---

## Security

See [`SECURITY.md`](SECURITY.md) for the threat model and reporting process.
Report vulnerabilities to **baysozlabs@proton.me**.

---

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep

uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

All gates must report zero findings before a release.

---

## License

MIT © 2026 **Baysöz Labs** <baysozlabs@proton.me>. See [`LICENSE`](LICENSE).

Repository: https://github.com/yazilimbaysoz-svg/baysoz-declconfig
