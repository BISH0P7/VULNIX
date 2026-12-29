# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source security scanner for modern software repositories. Its goal is to help developers identify exposed secrets, vulnerable dependencies, and risky project configurations before they become security incidents.

> **Project status: early development.** This repository currently contains project documentation and the initial architecture. Scanning capabilities are not implemented yet. Do not treat VULNIX as a security control until the relevant checks are implemented, tested, and documented.

## Goals

- **Developer-first:** clear findings with file locations, evidence, severity, and remediation guidance.
- **Safe by default:** read-only analysis; never execute repository code during a scan.
- **Reproducible:** deterministic results where possible, with tests and documented rule behavior.
- **Integratable:** usable locally and from continuous-integration workflows.
- **Extensible:** a modular rule system that can grow without coupling every check to the CLI.

## Planned capabilities

| Area | Purpose | Status |
| --- | --- | --- |
| Secret detection | Identify likely credentials and private keys committed to source | Planned |
| Dependency auditing | Find known-vulnerable direct and transitive dependencies | Planned |
| Configuration checks | Detect risky repository, CI, and container configuration | Planned |
| Reporting | Produce readable terminal output and machine-readable JSON | Planned |
| GitHub Actions | Run scans in pull-request and push workflows | Planned |

Features will only be marked complete when they have implementation, tests, and user documentation.

## Planned architecture

```text
vulnix/
├── README.md
├── LICENSE
├── pyproject.toml
├── .gitignore
├── docs/
│   └── ARCHITECTURE.md
├── src/
│   └── vulnix/
│       ├── __init__.py
│       ├── cli.py
│       ├── config.py
│       ├── models/
│       ├── engine/
│       ├── scanners/
│       │   ├── secrets/
│       │   ├── dependencies/
│       │   └── configuration/
│       └── reporters/
└── tests/
    ├── unit/
    └── integration/
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design boundaries and security principles.

## Development

VULNIX targets Python 3.11 and newer.

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
pytest
```

The initial scaffold is documentation-first. The CLI and scanners will be added in later milestones.

## Development principles

1. Never execute code from a scanned repository.
2. Do not transmit scanned source code or detected secrets to external services by default.
3. Redact secret values from logs and reports.
4. Treat repository files and scanner inputs as untrusted data.
5. Make findings explainable and avoid claiming certainty where a rule is heuristic.
6. Keep tests deterministic and include safe fixtures rather than real credentials.

## Contributing

Contributions are welcome once the first implementation milestones are opened. Please discuss substantial changes in an issue before submitting a pull request. Never submit real credentials, private keys, or confidential source code in issues or tests.

## License

VULNIX is released under the [MIT License](LICENSE).

---

VULNIX is an independent open-source project and is not affiliated with GitHub.
