# PLAN — `baysoz-declconfig`

**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Status:** Released 1.0.0
**Last updated:** 2026-12-07

---

## 1. Mission

Deliver an offline, deterministic, SARIF-native conformance and security oracle for
OpenTelemetry declarative configuration, with zero heavy services and zero local LLMs.

---

## 2. Work breakdown

### Phase 0 — Research and selection

- [x] Inspect `existing-repos.json` and all 89 prior projects.
- [x] Mine live GitHub repositories, schema artifacts, and examples.
- [x] Reject redundant or toy options (collector clone, generic linter, dashboards).
- [x] Select OpenTelemetry declarative configuration as the portfolio gap.
- [x] Record evidence in `docs/MARKET_RESEARCH.md`.

**Exit criteria:** documented gap, real upstream standard, non-overlapping scope.

### Phase 1 — Project skeleton

- [x] Enterprise layout: `docs/`, `src/`, `tests/`, `.github/workflows/`.
- [x] `pyproject.toml` with PEP 517 build, PEP 621 metadata, console entry point.
- [x] MIT `LICENSE` with Baysöz Labs attribution.
- [x] `.gitignore`, `README.md`, `CHANGELOG.md`, `SECURITY.md`, `PLAN.md`.
- [x] `docs/ARCHITECTURE.md`.

**Exit criteria:** editable install under `uv`; `--version` and `--help` work.

### Phase 2 — Loader and data model

- [x] YAML and JSON parsing with explicit format detection.
- [x] RFC 6901 pointer generation.
- [x] YAML source-line mapping anchored to keys.
- [x] Duplicate mapping-key detection for YAML and JSON.
- [x] Environment substitution scanner (`${VAR}`, `${VAR:-default}`).
- [x] Malformed-token and undefined-variable tracking.
- [x] Substitution provenance to suppress false type and secret findings.

**Exit criteria:** loader unit tests pass, including malformed input.

### Phase 3 — Conformance and security rules

- [x] Envelope, `file_format`, and target-version compatibility.
- [x] Tracer, logger, and meter provider topology.
- [x] Processors, readers, exporters, and pipeline completeness.
- [x] Samplers, including experimental composable and rule-based forms.
- [x] OTLP HTTP/gRPC endpoints, TLS, headers, compression, encoding, and limits.
- [x] Propagators and composite entries.
- [x] Resource attributes, type matching, filters, and names.
- [x] Metric views, aggregations, boundaries, attribute keys, and cardinality.
- [x] Experimental instrumentation and resource detection sections.
- [x] Secret-adjacent security rules with redaction.

**Exit criteria:** 49 stable rules; adversarial fixture triggers every major family.

### Phase 4 — Reporters and CLI

- [x] Text renderer with stable ordering and verdict.
- [x] JSON renderer with tool metadata and attribution.
- [x] SARIF 2.1.0 renderer with full rule catalog.
- [x] Exit-code thresholds: error, warning, info, none.
- [x] Multiple files, stdin, env files, inline env overrides.
- [x] Rule catalog command.
- [x] Baysöz Labs attribution in all outputs.

**Exit criteria:** byte-identical repeated runs; SARIF parses as JSON and follows the
2.1.0 envelope.

### Phase 5 — Quality gates

- [x] `uv venv && uv pip install -e . && uv pip install pytest`.
- [x] `uv run pytest -q` — 81 tests.
- [x] `ruff check --select E,F,W,S,B .` — zero findings.
- [x] `semgrep --config p/default --error .` — zero findings.
- [x] CI workflow mirrors the local gates.

**Exit criteria:** all gates green on a clean checkout.

### Phase 6 — Supreme Grand Jury Tribunal

- [x] Execute the built CLI against canonical valid fixtures.
- [x] Execute against adversarial YAML covering security, topology, sampler, metric, and
      environment failures.
- [x] Execute JSON and SARIF paths.
- [x] Execute duplicate-key and malformed-substitution fixtures.
- [x] Verify no stubs, no placeholders, no network calls, no hidden services.
- [x] Require unanimous pass.

**Exit criteria:** unanimous tribunal approval.

### Phase 7 — Release

- [x] Create public GitHub repository.
- [x] Push `main` with description and topics.
- [x] Publish factory result metadata.

**Exit criteria:** public URL resolves; repository contains all required artifacts.

---

## 3. Quality gates (definition of done)

| Gate | Command | Required result |
| --- | --- | --- |
| Install | `uv venv && uv pip install -e .` | Success |
| Tests | `uv run pytest -q` | All pass |
| Lint | `uv run ruff check --select E,F,W,S,B .` | Zero findings |
| Security | `uv run semgrep --config p/default --error .` | Zero findings |
| CLI smoke | `uv run baysoz-declconfig --version` | Attribution present |
| Determinism | run twice, diff output | Byte-identical |
| Tribunal | live adversarial execution | Unanimous pass |

---

## 4. Supreme Grand Jury Tribunal protocol

1. The tribunal receives the installed wheel or editable environment, not the source tree
   alone.
2. It constructs fresh adversarial inputs it has not seen in the test suite.
3. It verifies that each expected failure is reported with a stable rule ID and a coherent
   line or pointer.
4. It verifies that canonical valid inputs produce zero findings.
5. It verifies that secrets are not echoed and that URLs are redacted.
6. It verifies that repeated execution is byte-identical.
7. It returns **PASS** only on unanimous agreement that there are no hallucinations,
   stubs, or unreachable claims.

---

## 5. Post-release roadmap

- Add optional JSON Schema cross-check mode for strict Draft 2020-12 validation.
- Add configurable rule severity profiles for large platform teams.
- Add a fixture generator for SDK conformance test suites.
- Add multi-document merge analysis once upstream merge semantics stabilize.
- Add machine-readable rule stability tiers (stable, experimental, deprecated).

Any future change must preserve the offline, deterministic, zero-service contract.

---

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-declconfig
