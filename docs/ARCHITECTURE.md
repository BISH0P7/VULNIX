# VULNIX Architecture

**Status:** initial design  
**Last updated:** 2026-12-30

This document describes the intended architecture. It is a design baseline, not a claim that the components are already implemented.

## 1. High-level flow

A scan should follow a predictable pipeline:

1. **Input selection** — accept one or more filesystem paths and explicit scan options.
2. **Target validation** — normalize paths, reject unsupported targets, and apply ignore rules.
3. **File discovery** — enumerate eligible files without following unsafe paths or unexpectedly traversing outside the target.
4. **Scanner execution** — run enabled scanners against the discovered files and supported manifests.
5. **Normalization** — convert scanner-specific results into a common finding model.
6. **Filtering and deduplication** — apply severity and ignore filters, then merge duplicate findings deterministically.
7. **Reporting** — render terminal output and JSON without exposing secret values.
8. **Exit decision** — return documented exit codes suitable for local use and CI.

## 2. Module boundaries

| Module | Responsibility |
| --- | --- |
| CLI | Parse arguments and coordinate a scan |
| Config | Load validated project and command-line settings |
| Engine | Manage discovery, scanner execution, normalization, and filtering |
| Models | Define stable scan, file, rule, and finding data structures |
| Scanners | Implement focused checks for a specific risk category |
| Reporters | Render normalized findings for humans and automation |

Scanners should not print directly to the terminal, mutate scanned files, or make network requests unless a future feature explicitly requires and documents that behavior.

## 3. Finding model

A normalized finding is expected to include:

- Stable rule identifier
- Short title and explanation
- Severity and confidence
- Relative file path and line range when available
- Redacted evidence or a safe fingerprint
- Actionable remediation guidance
- Scanner and rule version metadata

Raw credentials must never be included in findings, logs, snapshots, or test failure output. Secret findings should use a non-reversible fingerprint where deduplication is needed.

## 4. Scanner design

### Secret scanner

- Begin with high-confidence patterns and private-key markers.
- Add entropy or context heuristics only as supplementary signals.
- Redact matched values immediately.
- Include tests for false positives, multiline files, and encoding edge cases.
- Never validate a discovered credential by attempting to use it.

### Dependency scanner

- Parse supported lockfiles and manifests as data; do not install packages.
- Resolve advisory information from a documented vulnerability data source in a later milestone.
- Cache advisory data safely and make network behavior explicit.
- Clearly distinguish an unknown advisory state from a clean result.

### Configuration scanner

- Start with static checks for common CI and container configuration risks.
- Treat configuration files as untrusted input.
- Never execute workflow steps, build scripts, Dockerfiles, or project hooks.

## 5. Security boundaries

VULNIX is itself a security-sensitive application. The implementation must:

- Operate read-only on scan targets.
- Avoid shelling out to tools with interpolated repository-controlled arguments.
- Avoid executing repository code, package lifecycle scripts, or CI workflows.
- Apply file-size, file-count, and scan-time limits.
- Handle symlinks and path traversal deliberately.
- Keep network access disabled unless the user enables a feature that needs it.
- Avoid storing raw secret material.
- Produce deterministic, auditable output.

## 6. Testing strategy

- **Unit tests:** rule behavior, parsers, path handling, redaction, and severity mapping.
- **Integration tests:** full scan pipeline using temporary fixture repositories.
- **Regression tests:** every confirmed bug or false-positive class gets a fixture.
- **Security tests:** path traversal, symlink handling, oversized files, malformed manifests, and secret leakage in reports.
- **CI:** run formatting, linting, type checks, and tests on supported Python versions.

Test fixtures must use synthetic values only, never live tokens or private keys.

## 7. Initial milestones

1. Repository scaffold, project metadata, and architecture documentation.
2. Shared finding model, configuration, and file discovery.
3. First high-confidence secret detection rules.
4. JSON and terminal reporting with redaction guarantees.
5. Dependency manifest parsing and advisory integration.
6. Static CI/container configuration checks.
7. GitHub Actions integration and release automation.

A milestone is complete only when implementation, tests, documentation, and known limitations are all present.
