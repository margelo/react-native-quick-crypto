# Make RNQC usable without React Native

Issue #1101. One package, `react-native-quick-crypto`, generated with nitrogen `"environment": "bare"`, plus a thin React Native layer. Branch off `next`, PR into `next`.

Outcome: the shared JS entry imports no React Native module, an RN entry installs `react-native-nitro-modules` first and re-exports the shared entry, Android is a real RN library with a Kotlin package class, the iOS autolinking metadata exists, and a bare-host install path is documented.

## Live tracker

- [ ] Phase 1: shared JS without React Native, RN entry, `exports`.
- [ ] Phase 2: Android RN library cleanup (Kotlin package, Gradle, CMake).
- [ ] Phase 3: iOS autolinking metadata (`react-native.config.js`, `swiftpmConfig`).
- [ ] Phase 4: bare-host documentation.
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

## Evidence

- macOS, 217c9cb5: read-only Fable recon verified the state above.

## Unverified

- Bare-host runtime load of the package (Buffer falls back to `base64-js` off RN). Settled by #1104's bare-host smoke test.
- iOS build and run. Settled by #1103.
