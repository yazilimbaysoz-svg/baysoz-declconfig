# Market Research — OpenTelemetry Declarative Configuration

**Program:** Systems Observability, Principal Engineering Division
**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Project:** `baysoz-declconfig`
**Research date:** 2026-12-07
**Status:** Approved for build

---

## 1. Executive decision

Build an offline, deterministic, SARIF-native **OpenTelemetry declarative-configuration
conformance and security oracle** in Python 3.13+.

The project targets the standard defined by the OpenTelemetry configuration data model and
the JSON Schema repository `open-telemetry/opentelemetry-configuration`. It validates
`file_format` documents, environment substitution, signal pipelines, samplers, OTLP
exporters, propagators, resources, metrics views, and experimental SDK sections.

The product is deliberately **not** a collector, agent, database, dashboard, or hosted
service. It is a CI-grade static oracle: one process, no network, no daemon, no local model.

---

## 2. Evidence base

The following signals were inspected directly during this research cycle.

### 2.1 Repository and ecosystem inspection

| Artifact | Observed signal | Interpretation |
| --- | --- | --- |
| `open-telemetry/opentelemetry-configuration` | ~105 GitHub stars; 113 KB compiled JSON Schema; 49 exported schema definitions; examples pinned to `file_format: "1.2"` | The standard is real, versioned, and large enough to merit dedicated tooling, but its tooling surface is still thin relative to its importance. |
| `open-telemetry/opentelemetry-collector` | ~7.8k GitHub stars | Collector configuration is a mature, crowded tooling area. Re-implementing collector validation would be redundant. |
| `prometheus/prometheus` | ~68k GitHub stars | Metrics configuration and exposition are heavily tooled; another generic metrics linter would be noise. |
| `open-telemetry/opentelemetry-proto` | ~834 GitHub stars | OTLP wire formats are already covered by the existing Baysöz portfolio (`baysoz-rwcanon`, `baysoz-openmetricscanon`, `baysoz-profilecanon`). |
| `open-telemetry/opentelemetry-configuration` schema inventory | Providers, samplers, processors, readers, views, exporters, propagators, resource detectors, instrumentation and distribution sections | The data model has enough semantic surface for deep, high-signal rules beyond generic JSON Schema validation. |

### 2.2 Portfolio gap analysis

All 89 repositories listed in `existing-repos.json` were reviewed. The existing Baysöz Labs
observability portfolio already covers:

- SBOM, VEX, CBOM and provenance reconciliation;
- OTLP remote-write, OpenMetrics, profiles, span and resource semantic conventions;
- OTTL, relabeling, alert routing, SLO burn and cardinality inspection;
- GitOps, Kubernetes CRDs, admission CEL, network policies and Vault ACLs;
- DNS, CORS, gRPC authorization, JOSE, OIDC and MCP trust boundaries;
- HTTP/2, cache, compose, archive, GraphQL cost and SSRF oracles.

Two neighbours deserve explicit comparison:

| Existing project | Overlap | Why this project is distinct |
| --- | --- | --- |
| `baysoz-otelenv` | OpenTelemetry environment variables | It validates environment-variable conformance, not the YAML/JSON declarative file format, its object graph, samplers, views, or merge semantics. |
| `baysoz-ottlproof` | OpenTelemetry transform language | OTTL is a statement language inside a processor. It does not validate provider or exporter topology. |
| `baysoz-rwcanon` / `baysoz-openmetricscanon` | OTLP and exposition wire formats | Both validate bytes on the wire. Neither validates how an SDK is configured before bytes exist. |

**Conclusion:** declarative configuration is a separate standard with a separate failure
mode. It is not covered by the existing portfolio.

---

## 3. The concrete problem

OpenTelemetry SDKs are moving from a flat set of environment variables to a hierarchical,
file-based declarative configuration. That migration creates a new class of production
incidents that generic schema validators do not catch.

### 3.1 Pain points observed in the data model

1. **Silent key collapse.** YAML parsers quietly keep the last duplicate mapping key. A
   duplicated `file_format` or `exporter` stanza can change behaviour without any error.
2. **Environment substitution ambiguity.** `${VAR}` and `${VAR:-default}` are evaluated by
   the SDK. An undefined variable without a default can silently produce an empty endpoint
   or an invalid boolean.
3. **Signal topology errors.** A `tracer_provider` without `processors`, a processor without
   an exporter, or a `meter_provider` without readers can yield a running service that
   emits no telemetry.
4. **Sampler ambiguity and range errors.** Multiple sampler keys in one object, ratios
   outside `[0.0, 1.0]`, or rule-based samplers without a sampler are accepted by naive
   parsers but are semantically invalid.
5. **Exporter security regressions.** Plaintext remote OTLP, disabled TLS against a remote
   collector, userinfo embedded in endpoint URLs, and hardcoded authorization headers are
   common review misses.
6. **Metric view and cardinality hazards.** Multiple aggregation types, duplicate attribute
   keys, non-monotonic histogram boundaries, and negative cardinality limits can create
   runaway series or dropped data.
7. **Cross-language drift.** SDKs implement the schema at different speeds. A file accepted
   by one SDK can fail in another. A target-version gate is needed before rollout.
8. **Experimental churn.** Sections such as `instrumentation/development` and
   `composite/development` are moving targets. Teams need explicit, deterministic signals
   when they depend on unstable fields.

### 3.2 Why generic tools fall short

| Tool class | Strength | Missing capability |
| --- | --- | --- |
| JSON Schema validators (`ajv`, `check-jsonschema`) | Structural type checking | No OTel semantics, no environment-aware analysis, no security rules, no SARIF contract |
| `otelcol validate` | Collector pipeline checks | Collector configuration is not the SDK declarative data model |
| OPA / Conftest | Arbitrary policy | Requires bespoke Rego, no OTel rule catalog, heavier integration |
| Ad-hoc CI scripts | Cheap to start | No stable rule IDs, no deterministic ordering, no SARIF, hard to audit |
| Online schema explorers | Documentation | Not offline, not CI-enforceable, not adversarial |

This project fills the gap with **named rules, stable severities, deterministic output,
environment-aware parsing, and SARIF 2.1.0**.

---

## 4. Why this is timely for 2026–2027

1. **Declarative configuration is becoming the default.** Multi-language SDKs need one
   reviewable artifact instead of dozens of environment variables.
2. **Configuration is now supply-chain surface.** A config file controls where telemetry
   goes and which credentials are attached. It deserves the same scrutiny as code.
3. **GitOps review needs machine-readable findings.** Pull requests need SARIF annotations,
   not prose.
4. **AI-assisted configuration generation raises the stakes.** Generated YAML is plausible
   but frequently subtly wrong. A deterministic oracle is the counterweight.
5. **Policy-as-code budgets are tightening.** Teams want a small, auditable rule catalog
   with no hosted dependency and no data exfiltration.

The project stays deliberately narrow: deep OpenTelemetry semantics, zero heavy services,
zero network calls at runtime, zero local language models.

---

## 5. Target users

- **Platform and observability teams** standardizing SDK configuration across services.
- **SDK maintainers** who need a conformance fixture suite for new declarative features.
- **SRE and security engineers** reviewing exporter endpoints and credential handling.
- **CI owners** who need SARIF output for GitHub code scanning and equivalent systems.
- **Vendors and integrators** shipping OpenTelemetry distributions under their own defaults.

---

## 6. Product scope

### In scope

- YAML and JSON declarative configuration documents.
- Duplicate-key detection with line numbers for YAML.
- Environment substitution parsing and optional resolution.
- Document envelope, `file_format`, and target-version compatibility.
- Tracer, logger, and meter provider topology.
- Span and log processors, metric readers, and exporter attachment.
- Samplers: always-on/off, parent-based, ratio-based, and experimental composable samplers.
- OTLP HTTP and gRPC exporter endpoints, TLS, headers, compression, encoding, and limits.
- Propagator composition.
- Resource attributes, attribute types, filters, and duplicate names.
- Metric views, aggregations, histogram boundaries, attribute keys, and cardinality limits.
- Experimental instrumentation and resource detection sections.
- Text, JSON, and SARIF 2.1.0 output with stable ordering.
- Exit-code thresholds for error, warning, info, or none.

### Out of scope

- Running an OpenTelemetry Collector or SDK.
- Network calls, telemetry uploads, or remote schema fetching.
- Secret storage, secret scanning across a repository, or credential rotation.
- Full JSON Schema Draft 2020-12 evaluation of every vendor extension.
- Local LLM inference, embeddings, or generative remediation.

---

## 7. Differentiation

| Capability | `baysoz-declconfig` | Generic schema validator | Collector validator |
| --- | --- | --- | --- |
| OTel declarative data model | Yes | Partial | No |
| Semantic cross-field rules | Yes | No | Collector-specific |
| Security rules for endpoints and headers | Yes | No | Partial |
| Environment substitution awareness | Yes | No | No |
| YAML duplicate-key detection | Yes | Varies | No |
| Deterministic SARIF 2.1.0 | Yes | No | No |
| Offline and dependency-light | Yes | Varies | Yes |
| Stable rule IDs | Yes | No | No |

---

## 8. Success metrics

1. **Zero findings** on the canonical getting-started and migration examples after
   environment values are supplied.
2. **High adversarial recall** across duplicate keys, malformed substitution, insecure
   endpoints, ambiguous samplers, broken pipelines, and metric view hazards.
3. **Byte-identical output** for repeated runs on the same input.
4. **Sub-second execution** for typical configuration files on a developer laptop.
5. **81+ automated tests** covering loader, rules, reporters, and CLI behaviour.
6. **Clean static and security gates**: Ruff `E,F,W,S,B` and Semgrep `p/default`.
7. **Unanimous Supreme Grand Jury Tribunal pass** on live adversarial fixtures.

---

## 9. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| The upstream schema evolves | `--target-version` gate; experimental fields are informational; rule catalog is versioned in `CHANGELOG.md` |
| False positives erode trust | Conservative defaults for extension points; warnings separated from errors; canonical examples in the test suite |
| Secret leakage in findings | URLs are redacted before being echoed; header values are never printed |
| Tool becomes another generic linter | Scope is limited to the OpenTelemetry declarative data model and its security-relevant fields |
| Python packaging friction | `uv`-first workflow, PEP 517 build, zero runtime services |

---

## 10. Decision

**Proceed.** The ecosystem need is real, the portfolio gap is clear, the standard is
substantial enough for meaningful rules, and the implementation can be delivered offline
with deterministic, auditable behaviour.

---

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-declconfig
