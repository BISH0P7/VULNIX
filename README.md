# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source security scanner for modern software repositories. It helps developers identify exposed secrets and will expand to dependency and configuration auditing.

> **Current release: 0.1.0 — early development.** The CLI currently implements local secret scanning only. Dependency auditing, configuration checks, and GitHub integration are not implemented. Findings are heuristic signals, not proof that a credential is active.

## Features in 0.1.0

- Detects private-key headers, AWS access-key identifiers, GitHub token formats, Slack token formats, and likely hard-coded credential assignments.
- Scans local repository text files recursively without executing repository code.
- Skips common generated/vendor directories, symlinks, binary files, and files larger than 1 MB.
- Redacts matched values from evidence and JSON output.
- Supports readable terminal output and JSON for automation.
- Runs locally; does not upload source code or validate credentials.

## Install

VULNIX requires Python 3.11 or newer.

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

## Usage

Scan the current directory:

```bash
vulnix scan
```

Scan a specific repository:

```bash
vulnix scan /path/to/project
```

Generate machine-readable JSON:

```bash
vulnix scan . --format json
```

Exit codes: `0` means no findings, `1` means one or more potential secrets were found, and `2` means the target or scan could not be processed.

## Development and tests

```bash
python -m pip install -e ".[dev]"
pytest
```

## Safety boundaries

1. VULNIX is read-only and never executes code from a scanned repository.
2. Scanning is local; source code and detected values are not transmitted.
3. Matched values are never included in findings or output.
4. Files are treated as untrusted input; symlinks, binary files, and oversized files are skipped.
5. Rules are heuristic. Review findings and rotate any credential that may have been exposed.
6. Never commit real credentials or private keys, including in test fixtures.

## Roadmap

| Capability | Status |
| --- | --- |
| Secret scanning CLI | Implemented in 0.1.0 |
| JSON reporting | Implemented in 0.1.0 |
| Dependency auditing | Planned |
| CI / GitHub Actions integration | Planned |
| Docker and configuration checks | Planned |
| Web dashboard | Planned |

## License

VULNIX is released under the [MIT License](LICENSE). VULNIX is an independent open-source project and is not affiliated with GitHub.
