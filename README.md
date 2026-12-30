# VULNIX

**Find vulnerabilities. Secure your code. Ship with confidence.**

VULNIX is an open-source security toolkit for reviewing source code, dependencies, and common build/deployment configuration risks. It includes a Python command-line scanner and an installable application for Android and desktop.

## Get VULNIX

Official builds are published on the [GitHub Releases page](https://github.com/BISH0P7/VULNIX/releases).

| Platform | Release asset |
|---|---|
| Android | `VULNIX.apk` |
| Windows | `VULNIX-Setup.exe` |
| Linux | Native package produced by the Linux release build |
| macOS | Native package produced by the macOS release build |
| Python CLI | Install from a source checkout (instructions below) |

Releases are created from version tags (`v*`). Do not treat workflow artifacts from an unverified or failed build as a stable release.

## What it scans

- **Secrets:** private-key headers, AWS access-key IDs, GitHub token patterns, Slack token patterns, and common hard-coded credential assignments.
- **Dependencies:** pinned Python and npm dependency inventory, with optional OSV advisory lookups.
- **Docker:** risky base-image tags, root execution, remote `ADD`, secret-like build arguments/environment variables, and missing `USER`.
- **GitHub Actions:** missing permissions, unpinned action references, `pull_request_target` usage, and likely shell-injection patterns.
- **Reports:** terminal output, JSON, and SARIF from the CLI; JSON and SARIF from the app.

The application supports scanning local folders, ZIP archives, and public GitHub repository URLs. GitHub repository scanning retrieves eligible source files for local analysis; repository code is not executed. Private repositories require a local ZIP or folder export.

## Python CLI quick start

Requires Python 3.11 or newer.

```bash
python -m pip install -e .
vulnix audit .
vulnix scan .
vulnix deps . --online
```

For development and tests:

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
```

## Build the application from source

The application UI is packaged inside the native Android and desktop shells. It is not published as a hosted web application.

### Shared setup

Requires Node.js 22.

```bash
cd app
npm install
npm test
npm run build
```

### Android

Requires Java 21 and Android SDK platform 35/build tools.

```bash
npx cap add android
npx cap sync android
cd android
./gradlew assembleDebug
```

The debug APK is written under `app/android/app/build/outputs/apk/debug/`.

### Desktop

Requires Rust stable and the platform prerequisites documented by [Tauri](https://v2.tauri.app/start/prerequisites/).

```bash
cd app
npm install
python scripts/generate-tauri-icons.py
npm run desktop:build
```

The desktop bundler creates native packages for the host operating system. CI builds Windows, Linux, and macOS separately.

## Privacy and safety

- Scanning is read-only: VULNIX does not execute scanned repository code, install dependencies, run containers, or run workflows.
- Local folder and ZIP scans are processed in the app runtime.
- Public GitHub repository scanning downloads selected source files from GitHub for local analysis. Avoid scanning repositories you are not authorised to inspect.
- Optional OSV lookups send package coordinates (ecosystem, package name, and version), not source files.
- Secret evidence is redacted in findings.
- The scanner skips binary, oversized, and common generated/vendor files where applicable.

## Limitations

VULNIX uses static rules and heuristics. It can produce false positives and false negatives; an empty report is not proof that a project is secure. The Python CLI and application scanner do not have identical rule coverage. Review findings manually before making security decisions.

## Contributing

Bug reports and focused pull requests are welcome. Include reproduction steps, expected behaviour, and relevant test coverage. Never submit real credentials, private keys, or confidential source code in an issue.

## License

MIT. See [LICENSE](LICENSE).
