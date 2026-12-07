# Security Policy — `baysoz-declconfig`

**Maintainer:** Baysöz Labs
**Contact:** baysozlabs@proton.me
**Repository:** https://github.com/yazilimbaysoz-svg/baysoz-declconfig

---

## 1. Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes are issued for the latest 1.x release line.

---

## 2. Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version or commit;
- a minimal configuration or invocation that reproduces the issue;
- observed behaviour and expected behaviour;
- whether the issue can cause code execution, secret disclosure, denial of service, or a
  false-negative security finding.

Please do not open a public issue before a fix is available. Baysöz Labs will acknowledge
the report and coordinate a disclosure window.

---

## 3. Security posture

`baysoz-declconfig` is designed to be safe against hostile configuration input.

- **No code execution.** YAML is parsed with `SafeLoader`; JSON is parsed with the standard
  library. No `eval`, `exec`, `pickle`, shell, or dynamic import of user values.
- **No network access.** The library and CLI make no outbound connections. There is no
  schema fetching, telemetry upload, update check, or LLM call.
- **No persistence.** The tool reads files and writes to stdout/stderr only. It does not
  create caches, databases, sockets, or daemons.
- **No secret echo.** Header values are never printed. URLs are redacted before being
  echoed in findings, replacing userinfo with `***@`.
- **No privileged operations.** The process does not need root, capabilities, or elevated
  filesystem access.

---

## 4. Threat model

| Threat | In scope | Mitigation |
| --- | --- | --- |
| Malicious YAML tags causing object construction | Yes | `SafeLoader` only |
| Huge or deeply nested input causing a hang | Partial | Linear traversal; operators should apply CI timeouts |
| Credentials leaked into CI logs | Yes | Header values never echoed; URL userinfo redacted |
| False negative on an insecure endpoint | Yes | Dedicated `OTC041`, `OTC042`, `OTC048`, `OTC092` rules |
| False positive blocking a valid rollout | Yes | Conservative severities; `--fail-on` threshold; extension fields warn |
| Supply-chain compromise of a dependency | Yes | Single runtime dependency (`PyYAML`); pinned CI tool install |
| Execution of referenced TLS files | No | Paths are treated as strings, never opened |
| Secret storage or scanning of a repository | No | Out of scope; use a dedicated secret scanner |

---

## 5. Security-relevant rules

| Rule | Severity | Concern |
| --- | --- | --- |
| `OTC041` | warning | Plaintext remote OTLP endpoint, or TLS disabled for a remote host |
| `OTC042` | error | `tls.insecure` combined with CA or client certificate material |
| `OTC048` | error | Endpoint URL embeds userinfo credentials |
| `OTC092` | warning | Exporter header appears to contain a hardcoded credential |
| `OTC095` | warning | TLS material path is not a file reference |

Run `baysoz-declconfig --rules` for the complete catalog.

---

## 6. Supply chain

- Runtime dependency: `PyYAML>=6.0.2`.
- Build backend: `hatchling`.
- Development tools: `pytest`, `ruff`, `semgrep`.
- CI runs with `permissions: contents: read`.
- No publish token is embedded in the repository.
- Dependency and action versions are visible in `pyproject.toml` and the CI workflow.

---

## 7. Limitations

This tool is a static configuration oracle. It does not:

- prove that a collector or SDK will accept a document;
- validate vendor-specific extension semantics beyond what is modelled;
- detect secrets outside exporter headers and endpoint URLs;
- replace runtime admission control, network policy, or least-privilege credentials.

A clean report means the document satisfies this rule catalog. It is not a security
guarantee for the entire telemetry pipeline.

---

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-declconfig
