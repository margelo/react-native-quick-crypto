# Make RNQC usable without React Native

Issue #1101. One package, `react-native-quick-crypto`, generated with nitrogen `"environment": "bare"`, plus a thin React Native layer. Branch off `next`, PR into `next`.

Outcome: the shared JS entry imports no React Native module, an RN entry installs `react-native-nitro-modules` first and re-exports the shared entry, Android is a real RN library with a Kotlin package class, the iOS autolinking metadata exists, and a bare-host install path is documented.

## Live tracker

- [x] Phase 1: shared JS without React Native, RN entry, `exports`.
- [x] Phase 2: Android RN library cleanup (Kotlin package, Gradle, CMake).
- [x] Phase 3: iOS autolinking metadata (`react-native.config.js`, `swiftpmConfig`).
- [x] Phase 4: bare-host documentation.
- [ ] Qualification: tsc, lint, format, Jest, Android example build and launch.
- [ ] Independent review (Opus).
- [ ] Move plan to `plans/done/`, deliver PR against `next`.

## Decisions

From #1100 and the issue: one package, no rename; nitrogen `bare`; Nitro peers optional and exactly pinned (already done in #1108).

## Assumptions

- Already done in #1108 and verified by recon at 217c9cb5: `nitro.json` `"environment": "bare"`, optional exact Nitro peers, `nitro-core-config.cmake` shim wired by `nitro-core_DIR`, `cpp-adapter.cpp` calling `registerAllNatives()`, Android manifest and namespace.
- iOS split with #1103: per the #1102 plan (owner list) and #1103's scope (SwiftPM packaging, `Package.swift`, CocoaPods stub, example SwiftPM conversion), this issue adds only `react-native.config.js` and `swiftpmConfig`. `Package.swift`, the podspec stub and iOS build/run proof belong to #1103.
- The RN export condition points at built `lib/` output so consumers need no decorators Babel parser; `source` stays for the monorepo. The example's `parserOpts` workaround is dropped if Metro resolves built output.
- `@craftzdog/react-native-buffer` stays in the shared code; only the `react-native-quick-base64` install moves into the RN entry.
- The Kotlin package class lives in `com.margelo.nitro.crypto` (the generated `QuickCryptoOnLoad` is `internal` there), so no `nitro.json` namespace change or regeneration.
- `Platform` gates in `src/utils/conversion.ts` (RN < 0.78 / < 0.79) are always true on RN 0.88+, the Nitro Modules v1 minimum, so they are removed.
- `exports["."]` conditions: `types`, `source` (src, monorepo), `react-native` (`lib/module/index.rn.js`), `default` (`lib/commonjs/index.js`). No `import`/`require` conditions: the module build keeps ESM syntax without `"type": "module"`, so Node must get CommonJS. Top-level `react-native` field points at `lib/module/index.rn` for Metro without package exports. Deep exports kept: `./jest`, `./app.plugin.js`, `./package.json`.
- The RN entry wraps the shared `install()` and adds the `react-native-quick-base64` globals, so RN callers get the same globals as before.
- `base64-js` is not added: `@craftzdog/react-native-buffer` already depends on it and falls back to it off RN.
- The example's SLH-DSA test deep import of `src/specs/keyObjectHandle.nitro` is replaced by a named export `NativeKeyObjectHandle` from the entry (the existing `KeyObjectHandle` name is already a type).
- The example's decorators `parserOpts` is left in place: Metro behavior with the new exports map was not run, and with the `source` condition absent Metro should use built `lib/`, so it is likely droppable. Verify in the example build, then drop. Contributors now need `bun prepare` for JS changes to reach the example.
- `react-native` peer is `>=0.88.0` and optional, with `react` and `react-native-quick-base64` optional too.
- Android package class keeps FQCN `com.margelo.nitro.quickcrypto.QuickCryptoPackage` (Kotlin, `BaseReactPackage`, calls `QuickCryptoOnLoad.initializeNative()` from a companion init), so RN CLI autolinking and `react-native.config.js` need no change; `internal` is module-scoped, so it imports from `com.margelo.nitro.crypto`.
- `android/settings.gradle` removed (dead for a library). Gradle applies `com.facebook.react` unconditionally, uses `react-android`, drops `IS_NEW_ARCHITECTURE_ENABLED`, and takes the Kotlin classpath version from the host root `kotlinVersion` or `QuickCrypto_kotlinVersion` (2.2.0). Fallback SDK/NDK match the example (SDK 36, min 24, NDK 28.2.13676358).
- CMake drops the direct `ReactAndroid::*` links; the `nitro-core::NitroModules` shim already links `ReactAndroid::jsi` and `ReactAndroid::reactnative`.

## Evidence

- macOS, 217c9cb5: read-only Fable recon verified the state above.
- macOS, this commit: `bun --filter=react-native-quick-crypto prepare` exit 0 (lib/module/index.rn.js, lib/commonjs/index.js, lib/typescript/index.rn.d.ts emitted); root `bun tsc`, `bun lint`, `bun format` exit 0; package `bun run test` 3 suites, 19 tests pass; `bun run circular` clean; `require.resolve('react-native-quick-crypto/jest')` and root resolve from example succeed.
- macOS, Android (arm64-v8a build), this commit: `cd example && bun run build:android` exit 0 (BUILD SUCCESSFUL, `react-native-quick-crypto:compileDebugKotlin` and `buildCMakeDebug[arm64-v8a]` ran); `llvm-nm -D --defined-only libQuickCrypto.so | grep -c -E ' (EVP_|ERR_get_error)'` = 0; `libQuickCrypto.so` packaged in the debug APK.

- macOS, phase 4: `cd docs && bun run types:check` passed; new guide `docs/content/docs/guides/bare-host.mdx` registered in `guides/meta.json`. Nitro link target checked against `~/dev/nitro-v1-src/docs/sidebars.ts` (`guides/entry-point`).

## Unverified

- Android runtime load of `QuickCryptoPackage` (no emulator was running).
- Metro resolution of `lib/module/index.rn.js` in the example app and removal of `parserOpts`.

- Bare-host runtime load of the package (Buffer falls back to `base64-js` off RN). Settled by #1104's bare-host smoke test.
- iOS build and run. Settled by #1103.
