# VULNIX Native App

VULNIX is packaged as an installable Android application and native desktop application. The React + TypeScript interface is embedded inside Capacitor (Android) and Tauri (desktop); this repository does not publish a hosted web-app product.

## Requirements

- Node.js 22
- Java 21 and Android SDK platform 35 for Android builds
- Rust stable and the [Tauri platform prerequisites](https://v2.tauri.app/start/prerequisites/) for desktop builds

## Install dependencies and test

```sh
cd app
npm install
npm test
npm run build
```

## Android

```sh
npx cap add android
npx cap sync android
cd android
./gradlew assembleDebug
```

The debug APK is generated at `android/app/build/outputs/apk/debug/app-debug.apk`. CI names the release candidate `VULNIX.apk`.

## Desktop

Generate the platform icon assets and build on the target operating system:

```sh
python scripts/generate-tauri-icons.py
npm run desktop:build
```

Tauri creates native bundles under `src-tauri/target/release/bundle/`. Windows CI produces `VULNIX-Setup.exe`; Linux and macOS builds produce their native bundle formats.

## Scanning and privacy

The app supports local folder and ZIP scans, plus public GitHub repository URL scans. GitHub scanning retrieves eligible source files and analyses them in the app; it does not execute repository code. Private repositories must be supplied as a local folder or ZIP.

Optional OSV checks send dependency coordinates only. Source files are not uploaded to a VULNIX backend. Findings and reports are handled locally.

## Tests

```sh
npm test
npm run build
```
