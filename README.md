# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source security toolkit with a Python CLI and a cross-platform application. It detects exposed credentials, inventories dependencies, optionally checks known advisories, and statically audits common Docker and GitHub Actions risks.

## Products

| Surface | Technology | Location |
|---|---|---|
| CLI | Python 3.11+ | Repository root |
| Web app | React + TypeScript + Vite | [app/](app/) |
| Android | Capacitor | [app/README.md](app/README.md) |
| Desktop | Tauri 2 | [app/README.md](app/README.md) |

The application uses a shared TypeScript scanner across browser, Android and desktop. It processes selected source files and ZIP archives locally. Optional OSV checks send package coordinates only. No demo findings are seeded.

## CLI quick start

```bash
python -m pip install -e .
vulnix audit .
vulnix deps . --online
```

## App quick start

```bash
cd app
npm install
npm run dev
```

For Android and desktop build requirements, see [app/README.md](app/README.md).

## Scanner coverage

- Secrets: private-key headers, AWS access-key IDs, GitHub tokens, Slack tokens and common hard-coded credential assignments.
- Dependencies: pinned Python and npm dependency inventory; optional OSV advisory lookups.
- Docker: latest tags, root execution, remote ADD, secret-like ARG/ENV and missing USER.
- GitHub Actions: missing permissions, unpinned action tags, pull_request_target and likely shell injection.
- Reports: terminal, JSON and SARIF from the CLI; JSON and SARIF from the app.

## Safety and limitations

VULNIX is read-only and does not execute scanned code, install packages, run containers or workflows. Secret evidence is redacted. The app skips binary and oversized files and common generated/vendor directories. Configuration checks are heuristics and may produce false positives or false negatives. An empty report is not proof that a project is secure.

The Python CLI and app scanner have overlapping but not identical coverage. Review each product's documentation before relying on its output.

## Development

CLI tests: `python -m pip install -e ".[dev]" && python -m pytest && python -m ruff check .`

App tests/build: `cd app && npm install && npm test && npm run build`

## License

MIT.
