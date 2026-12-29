# VULNIX App Architecture

## Product surfaces

- **Web:** Vite-built browser application and installable PWA manifest.
- **Android:** Capacitor wrapper around the same React application.
- **Desktop:** Tauri 2 native shell around the same React application.
- **CLI:** Existing Python command line scanner remains independently usable.

## Design

The app uses one TypeScript scanning engine shared by all UI surfaces. It processes user-selected files and ZIP archives in the local runtime, enforces per-file and total-file limits, skips common generated/vendor paths and binary files, and redacts credential evidence before it becomes a finding. It does not execute project code.

The UI is a compact dark security workbench: navigation, scan intake, posture summary, findings explorer, rule coverage and privacy settings. No demo findings or seeded repository data are included.

## Data flow

`File selection → local extraction → static rules → redacted findings → local JSON/SARIF export`

Optional OSV checks send package coordinates only to the public OSV API. They are off by default. Source code and archive contents are not uploaded.

## Current detection scope

Secret patterns: private-key headers, AWS access-key IDs, GitHub token formats, Slack token formats and common credential assignments.

Configuration patterns: Docker latest tags, root user, remote ADD, secret-looking ARG/ENV; GitHub Actions missing permissions, tag-pinned actions, pull_request_target and likely event-expression shell interpolation.

Dependency inventory/advisories: npm package-lock, requirements pins, Poetry lock and simple pyproject pinned requirements. The OSV integration is an opt-in advisory signal, not a full dependency resolver.

## Limitations and next engineering work

Browser file APIs differ by platform. The app accepts folder selections where supported, individual files, and ZIP archives. Large files and common generated/vendor directories are skipped. YAML and TOML checks are intentionally heuristic; there is no package installation, dynamic analysis, container execution, or cloud upload. Desktop signing, Android store signing, and hosted web deployment require platform-specific credentials or hosting configuration.
