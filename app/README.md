# VULNIX App

The cross-platform VULNIX security workbench. The React + TypeScript interface is shared by the browser, Android (Capacitor), and desktop (Tauri).

## Run the web app

```sh
cd app
npm install
npm run dev
```

## Build web

```sh
npm run build
npm run preview
```

The web build is a static site in `dist/`. It can be hosted on any static host. The manifest and SVG app icon are included.

## Android

Install Android Studio / Android SDK and Java 17, then:

```sh
npm install
npm run build
npx cap add android
npx cap sync android
npx cap open android
```

Build an APK from Android Studio, or from the generated Android project with Gradle:

```sh
cd android
./gradlew assembleDebug
```

The Android project is generated from the checked-in Capacitor configuration so native project files remain reproducible.

## Desktop

Install Rust and the platform prerequisites from https://v2.tauri.app/start/prerequisites/, then:

```sh
npm install
npm run desktop:dev
npm run desktop:build
```

Tauri bundles native installers for the host OS. Use the desktop release workflow to build Windows, macOS and Linux artifacts.

## Privacy

The app analyses selected files in the local runtime. It does not upload source code. Optional OSV lookups transmit only package names, versions and ecosystem labels. Reports are generated locally. Files are not persisted by VULNIX.
