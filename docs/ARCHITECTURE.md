# VULNIX Architecture

**Version:** 0.2.0  
**Status:** implemented CLI foundation; early development

## Execution model

VULNIX is a read-only Python CLI. It treats scanned repositories as untrusted data and never executes project code, package scripts, Dockerfiles, or GitHub Actions workflows.

| Module | Responsibility |
| --- | --- |
| cli.py | Argument parsing, scanner orchestration, exit codes, terminal/JSON/SARIF output |
| secrets.py | Local secret-pattern scanning and redacted evidence |
| dependencies.py | Supported dependency inventory and opt-in OSV batch queries |
| configuration.py | Static Dockerfile and GitHub Actions workflow checks |

## Commands

- `vulnix scan PATH`: local secret scan.
- `vulnix audit PATH`: secret scan plus Dockerfile and GitHub Actions configuration checks.
- `vulnix deps PATH`: local exact-version dependency inventory.
- `vulnix deps PATH --online`: optional OSV advisory lookup; transmits package coordinates only.

## Supported coverage

Secret rules include private-key headers, AWS access-key identifiers, GitHub token formats, Slack token formats, and context-based credential assignments.

Dependency inventory supports requirements text files, PEP 621 and Poetry declarations in pyproject.toml, poetry.lock, and npm package-lock.json. Only exact versions are included. OSV checks are opt-in.

Configuration checks cover Docker latest tags, root execution, absent USER instruction, remote ADD, likely credential ARG/ENV values, missing explicit workflow permissions, version-tagged (rather than SHA-pinned) action references, pull_request_target usage, and a heuristic for event data used near shell run declarations.

## Safety constraints

- No target file writes and no execution of target code.
- No symlink traversal; common generated/vendor folders are skipped.
- File sizes and secret-scan file count are bounded.
- Secret values are redacted before findings are constructed.
- No network activity unless the OSV option is explicitly selected.
- OSV requests contain package names, versions, and ecosystem labels, never source files or lockfile contents.

## Known limitations

This is not a complete SAST engine, malware scanner, container image scanner, IaC scanner, or proof of exploitability. Docker and workflow rules are static heuristics; they may miss issues or report false positives. Dependency results depend on supported manifest formats and OSV data. An empty report does not prove a project is secure.

## Quality gates

The GitHub Actions workflow runs the test suite and Ruff lint checks on Python 3.11, 3.12, and 3.13. Tests use temporary repositories and synthetic credentials only.
