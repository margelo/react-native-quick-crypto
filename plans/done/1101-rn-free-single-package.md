# Make RNQC usable without React Native

Issue #1101. One package, `react-native-quick-crypto`, generated with nitrogen `"environment": "bare"`, plus a thin React Native layer. Branch off `next`, PR into `next`.

Outcome: the shared JS entry imports no React Native module, an RN entry installs `react-native-nitro-modules` first and re-exports the shared entry, Android is a real RN library with a Kotlin package class, the iOS autolinking metadata exists, and a bare-host install path is documented.

## Live tracker

- [x] Phase 1: shared JS without React Native, RN entry, `exports`.
- [x] Phase 2: Android RN library cleanup (Kotlin package, Gradle, CMake).
- [x] Phase 3: iOS autolinking metadata (`react-native.config.js`, `swiftpmConfig`).
- [x] Phase 4: bare-host documentation.
- [x] Qualification: tsc, lint, format, Jest, Android example build and launch.
- [x] Independent review (Opus).
- [x] Move plan to `plans/done/`, deliver PR against `next`.

## Decisions

From #1100 and the issue: one package, no rename; nitrogen `bare`; Nitro peers optional and exactly pinned (already done in #1108).

## Assumptions

- Already done in #1108 and verified by recon at 217c9cb5: `nitro.json` `"environment": "bare"`, optional exact Nitro peers, `nitro-core-config.cmake` shim wired by `nitro-core_DIR`, `cpp-adapter.cpp` calling `registerAllNatives()`, Android manifest and namespace.
- iOS split with #1103: per the #1102 plan (owner list) and #1103's scope (SwiftPM packaging, `Package.swift`, CocoaPods stub, example SwiftPM conversion), this issue adds only `react-native.config.js` and `swiftpmConfig`. `Package.swift`, the podspec stub and iOS build/run proof belong to #1103.
- The RN export condition points at built `lib/` output so consumers need no decorators Babel parser. The example's decorators `parserOpts` is dropped because Metro resolves the built RN entry.
- `@craftzdog/react-native-buffer` stays in the shared code; only the `react-native-quick-base64` install moves into the RN entry. Review found the Buffer still statically requires `react-native-quick-base64` (which imports `react-native`) behind a runtime `navigator.product` check, and `base64-js` is only its dev dependency. Chosen: add `base64-js` as an RNQC dependency and document a bundler alias of `react-native-quick-base64` to `base64-js` for bare hosts. Replacing the Buffer in shared code (perf and `instanceof` impact on RN) is left for #1104 if the bare-host smoke test needs it.
- `Platform` gates in `src/utils/conversion.ts` (RN < 0.78 / < 0.79) are always true on RN 0.88+, the Nitro Modules v1 minimum, so they are removed.
- `exports["."]` conditions: a nested `react-native` condition first (`types` → `index.rn.d.ts`, `source` → `src/index.rn.ts`, `default` → `lib/module/index.rn.js`), so a Metro config with the `source` condition still gets the RN entry; then `types`, `source`, `default` (`lib/commonjs/index.js`). No `import`/`require` conditions: the module build keeps ESM syntax without `"type": "module"`, so Node must get CommonJS. Top-level `react-native` field points at `lib/module/index.rn` for Metro without package exports. Deep exports kept: `./jest`, `./app.plugin.js`, `./package.json`.
- The RN entry wraps the shared `install()` and adds the `react-native-quick-base64` globals, so RN callers get the same globals as before.
- The example's SLH-DSA test deep import of `src/specs/keyObjectHandle.nitro` is replaced by a named export `NativeKeyObjectHandle` from the entry (the existing `KeyObjectHandle` name is already a type).
- Contributors now need `bun prepare` for package JS changes to reach the example (Metro's default conditions don't include `source`).
- `NativeKeyObjectHandle` is also set on the CommonJS `module.exports` object, because `src/index.ts` replaces `module.exports` with the `QuickCrypto` object. The RN default export is `{ ...QuickCrypto, install }` so `QuickCrypto.install()` sets the base64 globals.
- `nitro-core` stays an optional peer, as the issue and the Nitro Modules v1 README specify (review suggested making it required).
- `react-native` peer is `>=0.88.0` and optional, with `react` and `react-native-quick-base64` optional too.
- Android package class keeps FQCN `com.margelo.nitro.quickcrypto.QuickCryptoPackage` (Kotlin, `BaseReactPackage`, calls `QuickCryptoOnLoad.initializeNative()` from a companion init), so RN CLI autolinking and `react-native.config.js` need no change; `internal` is module-scoped, so it imports from `com.margelo.nitro.crypto`.
- `android/settings.gradle` removed (dead for a library). Gradle applies `com.facebook.react` unconditionally, uses `react-android`, drops `IS_NEW_ARCHITECTURE_ENABLED`, and takes the Kotlin classpath version from the host root `kotlinVersion` or `QuickCrypto_kotlinVersion` (2.2.0). Fallback SDK/NDK match the example (SDK 36, min 24, NDK 28.2.13676358).
- CMake drops the direct `ReactAndroid::*` links; the `nitro-core::NitroModules` shim already links `ReactAndroid::jsi` and `ReactAndroid::reactnative`.

## Evidence

- macOS, 217c9cb5: read-only Fable recon verified the state above.
- macOS, this commit: `bun --filter=react-native-quick-crypto prepare` exit 0 (lib/module/index.rn.js, lib/commonjs/index.js, lib/typescript/index.rn.d.ts emitted); root `bun tsc`, `bun lint`, `bun format` exit 0; package `bun run test` 3 suites, 19 tests pass; `bun run circular` clean; `require.resolve('react-native-quick-crypto/jest')` and root resolve from example succeed.
- macOS, Android (arm64-v8a build), this commit: `cd example && bun run build:android` exit 0 (BUILD SUCCESSFUL, `react-native-quick-crypto:compileDebugKotlin` and `buildCMakeDebug[arm64-v8a]` ran); `llvm-nm -D --defined-only libQuickCrypto.so | grep -c -E ' (EVP_|ERR_get_error)'` = 0; `libQuickCrypto.so` packaged in the debug APK.
- macOS, phase 4: `cd docs && bun run types:check` passed; new guide `docs/content/docs/guides/bare-host.mdx` registered in `guides/meta.json`. Nitro link target checked against `~/dev/nitro-v1-src/docs/sidebars.ts` (`guides/entry-point`).

- macOS, Android emulator API 36 arm64 (runner-owned, isolated Metro), 5bd8a696: `bun run e2e:android` built, installed and ran the example: 2210/2211 passed; the one failure, SLH-DSA raw private key validation, was `NativeKeyObjectHandle` undefined at runtime (review finding 1). Artifacts: `example/build/e2e/android/2026-11-28T23-16-49-337Z-1876/`.
- Independent review (Opus) at 5bd8a696: fixed `NativeKeyObjectHandle` runtime export, RN default `install`, nested `react-native` condition with `index.rn.d.ts` types, bare-host doc accuracy (Android load, Buffer alias, polyfills), plan accuracy; added `base64-js`. Skipped: required `nitro-core` peer (issue specifies optional).
- macOS, 2dde0605: root `bun tsc`, `bun lint`, package Jest (3 suites, 19 tests), `cd docs && bun run types:check` passed; pre-commit hook (lint-staged, clang-format, tsc, bob prepare) passed.
- macOS, Android emulator API 36 arm64 (runner-owned, isolated Metro), 2dde0605: `bun run e2e:android` passed 42 suites, 2211 tests, 0 failures, with the example's decorators `parserOpts` removed. Artifacts: `example/build/e2e/android/2026-11-28T23-24-08-781Z-29697/`.

## Unverified

- Bare-host bundling and runtime load of the package (Buffer alias, `util`/`string_decoder` polyfills). Settled by #1104's bare-host smoke test.
- iOS build and run. Settled by #1103.
