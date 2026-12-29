# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source, read-only security scanner for modern software repositories. It detects exposed secrets and inventories pinned dependencies, with optional known-vulnerability checks through the OSV database.

> **Current release: 0.1.0 — early development.** Secret scanning and dependency inventory are implemented. Online OSV advisory checks are opt-in. Docker/configuration auditing, GitHub integration, and the web dashboard are not implemented yet. Findings are signals to investigate, not proof of exploitability.

## Features

- Detects private-key headers, AWS access-key identifiers, GitHub token formats, Slack token formats, and likely hard-coded credential assignments.
- Inventories exact-version dependencies from requirements files, pyproject.toml, poetry.lock, and package-lock.json.
- Optionally checks inventoried package coordinates against OSV for known vulnerability advisories.
- Scans local repository files without executing repository code.
- Skips common generated/vendor directories, symlinks, binary files, and oversized files.
- Redacts matched secret values from terminal evidence and JSON output.
- Supports readable terminal output and JSON for automation.

## Install

VULNIX requires Python 3.11 or newer.

\`\`\`bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
\`\`\`

## Usage

Scan a repository for exposed secrets:

\`\`\`bash
vulnix scan
vulnix scan /path/to/project
vulnix scan . --format json
\`\`\`

Inventory exact-version dependencies locally (no network requests):

\`\`\`bash
vulnix deps
vulnix deps /path/to/project
vulnix deps . --format json
\`\`\`

Check dependencies for known OSV advisories. This explicitly sends package names, versions, and ecosystem identifiers to api.osv.dev; it does not upload source files or lockfiles:

\`\`\`bash
vulnix deps . --online
vulnix deps . --online --format json
\`\`\`

The dependency inventory intentionally reports only dependencies with exact versions it can resolve. Ranged requirements such as requests>=2 are not guessed or treated as pinned versions. Currently supported inputs are Python requirements files, PEP 621/Poetry entries in pyproject.toml, poetry.lock, and npm package-lock.json.

## Exit codes

- 0: no findings / no matching advisories.
- 1: one or more potential secrets or known vulnerability advisories were found.
- 2: invalid target or scan failure.

## Development and tests

\`\`\`bash
python -m pip install -e ".[dev]"
pytest
ruff check .
\`\`\`

## Safety boundaries

1. VULNIX is read-only and never executes code from a scanned repository.
2. Secret scanning and dependency inventory run locally.
3. Secret values are never included in findings or output.
4. OSV checks are opt-in and transmit package coordinates only.
5. Files are treated as untrusted input; symlinks, binary files, and oversized manifests are skipped.
6. Dependency matching reports advisories returned by OSV; it does not prove exploitability or test vulnerable software.
7. Review findings and follow the advisory's remediation guidance. Never commit real credentials or private keys, including in test fixtures.

## Roadmap

| Capability | Status |
| --- | --- |
| Secret scanning CLI | Implemented |
| Dependency inventory | Implemented |
| Optional OSV vulnerability checks | Implemented |
| GitHub Actions integration | Planned |
| Docker and configuration checks | Planned |
| Web dashboard | Planned |

## License

VULNIX is released under the MIT License. VULNIX is an independent open-source project and is not affiliated with GitHub.
