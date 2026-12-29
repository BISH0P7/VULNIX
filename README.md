# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source, read-only security scanner for software repositories. It detects exposed credentials, inventories pinned dependencies, optionally checks known dependency advisories, and statically audits common Docker and GitHub Actions configuration risks.

> **Version 0.2.0 — early development.** The CLI and included checks are implemented, but coverage is intentionally limited to the rules and file formats documented below. Findings are review signals, not proof of exploitability or a guarantee that a repository is secure.

## Capabilities

- **Secrets:** private-key headers, AWS access-key identifiers, GitHub token formats, Slack token formats, and likely hard-coded credential assignments.
- **Dependencies:** exact-version inventory from requirements files, PEP 621/Poetry pyproject entries, poetry.lock, and npm package-lock.json.
- **Advisories:** opt-in OSV checks for supported ecosystems.
- **Docker:** checks for latest-tag base images, explicit root user, missing USER instruction, remote ADD, and likely secrets in ARG/ENV.
- **GitHub Actions:** checks for missing explicit permissions, unpinned action references, pull_request_target usage, and a heuristic for event data interpolated into shell commands.
- **Reports:** terminal, JSON, and SARIF 2.1.0 output for local/CI workflows.

## Install

Requires Python 3.11 or newer. VULNIX has no runtime third-party dependencies.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

## Commands

Run all local scanners (secrets, Docker, GitHub Actions):

```bash
vulnix audit .
vulnix audit . --format json
vulnix audit . --format sarif
```

Run only secret scanning:

```bash
vulnix scan .
vulnix scan . --format json
vulnix scan . --format sarif
```

Inventory pinned dependencies locally; this makes no network requests:

```bash
vulnix deps .
vulnix deps . --format json
```

Check dependency coordinates against OSV. This explicitly sends package names, versions, and ecosystem identifiers to api.osv.dev. It does not upload source files or lockfiles:

```bash
vulnix deps . --online
vulnix deps . --online --format json
```

The dependency inventory reports only versions it can resolve exactly. It does not guess versions from ranges such as `requests>=2`. Supported inputs: requirements*.txt, PEP 621/Poetry entries in pyproject.toml, poetry.lock, and npm package-lock.json.

## Exit codes

- `0`: no findings returned by the selected scanner.
- `1`: one or more findings or advisory matches.
- `2`: invalid target or scan failure.

## Safety and limitations

1. Scanning is read-only. VULNIX does not execute repository code, install packages, run Docker, or execute CI workflows.
2. Secret scanning, dependency inventory, and configuration checks run locally.
3. Secret values are redacted from evidence before findings are created. Do not treat the scanner as a substitute for secret rotation.
4. Network access is disabled by default. The optional OSV mode sends package coordinates only.
5. Symlinks, common generated/vendor directories, binary files, oversized files, and excessive file counts are skipped.
6. Dependency support is limited to the manifest/lockfile formats listed above. Unpinned and unsupported dependency declarations are not resolved.
7. Docker and workflow checks are static heuristics. They can produce false positives and false negatives; YAML is not executed or fully semantically evaluated.
8. An empty report does not prove that a repository is secure. Review the rules, findings, and supported file coverage.

## Tests and development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
```

Test fixtures must use synthetic credentials only.

## License

MIT. VULNIX is an independent open-source project and is not affiliated with GitHub.
