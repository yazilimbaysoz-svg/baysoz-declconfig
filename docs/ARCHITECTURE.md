# Architecture — `baysoz-declconfig`

**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Version:** 1.0.0
**Runtime:** Python 3.13+ · PyYAML · no network · no daemon

---

## 1. Design goals

1. **Deterministic.** Identical bytes in, identical bytes out. No timestamps, no random
   ordering, no environment-dependent message text.
2. **Offline.** The runtime performs zero network operations and reads only the files the
   operator passes plus optional environment files.
3. **Auditable.** Every finding has a stable rule ID, severity, category, pointer, line when
   available, and remediation hint.
4. **Composable.** One library call, one CLI invocation, three output contracts.
5. **Conservative.** Schema extension points are warnings, not hard failures. Security
   findings are explicit and never print secret values.

---

## 2. Component map

```
src/baysoz_declconfig/
├── __init__.py      Public API and version
├── __main__.py      python -m entry point
├── cli.py           Argument parsing, file I/O, exit codes
├── loader.py        YAML/JSON parsing, RFC 6901 pointers, duplicate keys, env substitution
├── model.py         Severity, Category, Rule, Finding, FileReport, Report, rule registry
├── report.py        Text, JSON, SARIF 2.1.0 renderers and verdict logic
└── validator.py     49 deterministic conformance, security, and hygiene rules
```

### 2.1 Data flow

```
operator files / stdin
        │
        ▼
  detect_format ──► YAML compose + safe_load ──► line map + duplicate keys
        │                   │
        │                   └─► environment substitution
        ▼
   LoadedDocument ──► Validator.run() ──► [Finding, ...]
        │                                   │
        └──────────────┬────────────────────┘
                       ▼
                 FileReport / Report
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
     text            JSON           SARIF 2.1.0
                       │
                       ▼
                 exit code 0/1
```

---

## 3. Loader contract

### 3.1 Parsing

- YAML uses `yaml.compose` with `SafeLoader` for the structural node tree and
  `yaml.safe_load` for Python values. No unsafe constructors are reachable.
- JSON uses `json.loads` with an `object_pairs_hook` that records duplicate keys.
- `detect_format` selects JSON for `.json`, YAML for `.yaml`/`.yml`, and sniffs stdin for a
  leading `{` or `[`.

### 3.2 Pointers and lines

Every value receives an RFC 6901 JSON pointer. YAML mapping children are anchored to the
**key's** source line, so a finding on `/tracer_provider` points at the line where
`tracer_provider:` appears, not at its first nested child. Unknown pointers fall back to the
nearest ancestor and then to line 1.

### 3.3 Duplicate keys

YAML mapping nodes are walked directly. A repeated scalar key is recorded with its pointer
and line. JSON duplicate keys are recorded by the object hook. Duplicates become `OTC010`.

### 3.4 Environment substitution

Tokens are scanned left-to-right. Supported grammar:

```
${VAR}
${VAR:-default}
```

Any other `${...}` form is `OTC012`. A valid token with no value and no default is `OTC013`
unless `--allow-missing-env` is set. Every field that contains a token is marked as
substituted, which suppresses type complaints and secret heuristics for that value.

---

## 4. Validation engine

`Validator` is a single-pass depth-first walker over a small, explicit model of the
declarative data model. It does not execute YAML tags, import referenced files, or resolve
network schemas.

### 4.1 Rule families

| Prefix range | Family | Examples |
| --- | --- | --- |
| `OTC00x` | Envelope and parsing | missing or malformed `file_format`, parse failure |
| `OTC01x` | Duplicate keys and substitution | duplicate key, malformed token, undefined variable |
| `OTC02x` | Signal providers and pipelines | missing processors or readers, missing exporter |
| `OTC03x` | Samplers | ambiguity, ratio range, rule-based sampler |
| `OTC04x` | Exporters and transport | endpoint URL, TLS conflict, headers, batch sizing, insecure transport |
| `OTC05x` | Propagators | empty composite, conflicting forms, ambiguous entry |
| `OTC06x` | Resources | duplicate names, type mismatch, filter overlap, invalid names |
| `OTC07x` | Metrics views and cardinality | incomplete view, aggregation ambiguity, attribute keys, limits |
| `OTC08x` | Reader timing and exemplars | interval/timeout, exemplar filter |
| `OTC09x` | Security and hygiene | credentials in URL, hardcoded header, unknown/experimental fields |
| `OTC10x` | Enumerations | log level, attribute type |

### 4.2 Severity policy

- **Error** — the document cannot be safely consumed as written. Examples: missing
  `file_format`, two samplers in one object, ratio `2.5`, no exporter on a processor.
- **Warning** — the document is structurally valid but operationally risky. Examples:
  plaintext remote endpoint, hardcoded header credential, timeout at or above interval,
  unknown non-experimental field.
- **Info** — awareness only. Example: an experimental `/development` section is in use.

The CLI default is `--fail-on error`. Teams can raise the bar to `warning` or `info`, or
disable failure with `none`.

### 4.3 Determinism contract

- Rules run in a fixed traversal order.
- Findings are sorted by `(file, line, severity rank, rule id)`.
- Messages never embed timestamps, hostnames, process IDs, or random values.
- URL userinfo is redacted as `***@` before a URL is echoed.
- Header values are never printed.
- JSON and SARIF serialize with `indent=2` and a fixed key order.

---

## 5. Output contracts

### 5.1 Text

Human-readable, line-oriented, stable. Starts with the tool version and attribution, lists
each document, and ends with a summary and verdict.

### 5.2 JSON

```json
{
  "tool": {"name": "...", "version": "...", "attribution": "...", "url": "..."},
  "verdict": "PASS|FAIL",
  "fail_on": "error",
  "summary": {"errors": 0, "warnings": 0, "infos": 0, "files": 1, "total": 0},
  "files": [{"path": "...", "source_format": "yaml", "findings": []}]
}
```

### 5.3 SARIF 2.1.0

- `runs[0].tool.driver.name` is `baysoz-declconfig`.
- `runs[0].tool.driver.fullName` contains `Baysöz Labs`.
- All 49 rules are declared in `tool.driver.rules` in sorted order.
- Each result maps severity to SARIF level: `error`, `warning`, `note`.
- Each result carries an `artifactLocation.uri` and `region.startLine`.
- Attribution is embedded in `tool.driver.properties.attribution` and run properties.

---

## 6. CLI and exit codes

| Condition | Exit code |
| --- | --- |
| No finding at or above `--fail-on` | `0` |
| One or more findings at or above `--fail-on` | `1` |
| Usage error, missing file, invalid env file, bad target version | `2` |

`--fail-on none` always exits `0` while still reporting findings. This is useful for
observability dashboards that collect SARIF without blocking a rollout.

---

## 7. Security model

- Configuration is treated as **untrusted data**, never code.
- `yaml.safe_load` and `yaml.compose(SafeLoader)` prohibit arbitrary object construction.
- No `eval`, `exec`, `subprocess`, shell, or dynamic import of user values.
- No network access in library or CLI execution.
- No secrets are stored, transmitted, or printed. Sensitive header values are described by
  name only; URL userinfo is redacted.
- The tool is intended to run inside CI with read-only repository permissions.

---

## 8. Extension guide

To add a rule:

1. Register stable metadata in `model.py` using `rule(...)`.
2. Implement the check in `validator.py` under the appropriate provider or section.
3. Emit findings through `self._add(rule_id, message, pointer, hint)`.
4. Add a focused unit test in `tests/test_validator.py`.
5. Add an adversarial fixture case when the rule is security-sensitive.
6. Document the rule in `CHANGELOG.md` and update the rule count if it changes.

Rules must be deterministic, offline, and side-effect free.

---

## 9. Performance

The engine is linear in the number of mapping keys and list items. Typical SDK
configurations are a few kilobytes; validation completes in milliseconds. There are no
caches to warm, no services to start, and no network timeouts.

---

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-declconfig
