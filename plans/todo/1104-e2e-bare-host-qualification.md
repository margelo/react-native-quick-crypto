# E2E qualification for Nitro Modules v1: RN app plus a bare-host smoke test

Issue #1104. Run the full RN example-app E2E suite on iOS and Android for the Nitro Modules v1 port on `next`, fix failures, and add a bare-host (Hermes, no React Native) smoke test covering hash, cipher, sign/verify and random, starting from the `multiformats` SHA-2 scenario in #1099. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the full suite passes on both platforms and the bare-host check passes on Android and iOS, with evidence recorded per `docs/local-e2e.md`.

## Live tracker

- [x] Phase 1: Shared JS entry works under a plain bundler (`src/index.ts` ESM/CJS mix, `setImmediate` guard); bare smoke-test source (hash incl. `multiformats@13.4.2` SHA-2, AES-256-GCM, Ed25519/P-256 sign/verify, random) plus bundling config; bundle builds with no `react-native` module.
- [x] Phase 2: Bare host driver script + iOS simulator run (Nitro standalone test runner, cloned at the pinned SHA into an ignored dir, RNQC overlay). `scripts/bare-host.sh ios`; Android mode is a stub for Phase 3.
- [ ] Phase 3: Android bare host (Gradle module overlay, emulator `connectedDebugAndroidTest`).
- [ ] Phase 4: RN qualification: `bun run e2e:ios`, then `bun run e2e:android`; fix failures.
- [ ] Phase 5: Docs (`bare-host.mdx` callout and recipe).
- [ ] Independent review and fixes.
- [ ] Move plan, push, open PR into `next`.

## Decisions

- Bare host: Nitro's `tests/standalone` test runner with a repo-owned overlay driver script. (User, 2026-11-28.)
- Nitro checkout: the driver clones margelo/nitro at the SHA matching the pinned nightly (`43e09c161`) into an ignored build directory. (User, 2026-11-28.)
- JS entry: fix the shared `src/index.ts` so a plain bundler works; the harness keeps only the base64 alias and a minimal prelude. #1099 has nothing to borrow here (separate hash-only package; its multiformats scenario is prose only). (User, 2026-11-28.)

## Assumptions

- Attestation (`agentscm/local-validation`) covers PRs into `main` only (`.github/workflows/local-validation.yml`, as recorded in #1103); "evidence per `docs/local-e2e.md`" here means the artifact contract (SHA, command, result, platform, run directory) recorded in this plan and the PR.
- RN E2E runs once, after the `src/` change, rather than a baseline before it.

- Bare smoke test lives in `example/test/bare/` (the example already pins chai and the e2e runner lives under `example/test/`; the package `test/` dir is picked up by Jest). `bundle.mjs` is plain JS because the example `tsc` has no Bun types. Output lands in the ignored `example/test/bare/build/bare-tests.js`; it bundles RNQC from `src/` (aliasing `react-native-quick-crypto`, `crypto`, `node:crypto` to `src/index.ts`) so `#nitro/*` resolves.
- `multiformats/hashes/sha2` is aliased to its Node build (`sha2.js`): the `browser` condition would otherwise pick `sha2-browser.js`, which calls `crypto.subtle.digest` and would not exercise `createHash`.
- The prelude stubs `global`, `self`, `Event` and `EventTarget`; the last two are needed at load only by chai 6 (example's version; Nitro's runner uses chai 5.3.3, so Phase 2 may drop them by aliasing chai).
- `src/index.ts` no longer assigns `module.exports`; `install` and `NativeKeyObjectHandle` now live on the default `QuickCrypto` object, so `default.install` and named exports behave as before.
- Bare host (Phase 2): `scripts/bare-host.sh ios` fetches margelo/nitro at `43e09c161101c115720a1467a24e2d778131bfb8` (hardcoded; must move with the Nitro peer pin) into the ignored `build/bare-host/nitro`, inits only the Hermes submodule, applies `example/test/bare/host/rnqc-overlay.patch` (root `Package.swift`, `TestRuntime.cpp` `std::call_once` + `registerHybridClasses()`, iOS `build.mjs` header flags, `bundle.ts` plugin hook), rsyncs the package's shipped native files in as a local Swift package, copies the smoke test plus prelude into the runner's `js/`, and bundles with the shared `example/test/bare/aliases.mjs` plugin. The runner's chai is 5.3.3, so the `Event`/`EventTarget` stubs are unneeded there; they stay because `bun run bare:bundle` uses the example's chai 6.
- The prelude also gained `console`, `AbortController`/`AbortSignal` and `kCustomPromisifiedSymbol` stubs (bare Hermes lacks them; the bundled stream polyfills and Bun's `util` polyfill read them at load). The bundle is post-processed with `@babel/plugin-transform-async-generator-functions` (added to the example as an exact-pinned dev dependency, 7.29.0, the version bun.lock already resolved) because Hermes rejects async generators and `for await`.
- iOS bare host is arm64 simulator only (the overlay's Hermes header path is the `ios-arm64-simulator` slice). `BARE_HOST_HERMES_SEED` only skips the cold Hermes build.

## Evidence

- Phase 1, commit fcf8c298 (macOS): `bun tsc` pass; `bun lint` pass; `bun format` pass; `cd packages/react-native-quick-crypto && bun run test` 3 suites / 19 tests pass; pre-commit hooks (lint-staged, clang-format, tsc, bob build) pass.
- Phase 1, `cd example && bun run bare:bundle` builds `test/bare/build/bare-tests.js`; `node --check` parses it; no `react-native` package module in the bundle (only `react-native-quick-crypto`/`-buffer`/`-nitro` strings). Evaluating it in a bare Node `vm` context gets through all module-load globals and stops at the expected missing native `NitroModulesProxy`/utils; the tests themselves have not run (native only). Test vectors (GCM case 16, RFC 8032 test 1, SHA-2 "abc") were cross-checked against Node's crypto.

- Phase 2, code commit d779f3a0 (macOS arm64, Xcode 27.2, bun 1.4.2 although Nitro pins 1.3.14): `scripts/bare-host.sh ios` (warm, Hermes XCFramework seeded) on the iPhone Duo simulator, iOS 27.2, arm64, exit 0: `BARE_HOST_RESULT PASS`, "Swift tests: 26 passed, 0 failed, 0 skipped" (14 runner contract tests plus the 12 Nitro JS suites and `[PASS] quick-crypto.test.ts`), no `duplicate symbol` in the build log. Cases run and passed (all 15 in the runner manifest): hashEmptyInput, hashIncrementalEqualsOneShot, hashRejectsReuseAfterDigest, multiformatsSha256OnSubarray, multiformatsSha512OnSubarray, aes256GcmEncryptMatchesVector, aes256GcmDecryptRoundTrip, aes256GcmRejectsTamperedTag, ed25519MatchesRfc8032Vector, ed25519RejectsTamperedSignature, p256SignVerify, randomBytesSync, randomBytesCallback, randomFillSyncFillsView, getRandomValuesFillsView. Result file `build/bare-host/result-ios.txt`.
- Phase 2 cold path: the same script with an empty `BARE_HOST_DIR` and no seed (fresh clone, Hermes built from source) passed identically, 8m09s, at the Phase 2 working tree equal to d779f3a0's content.
- Phase 2 negative check: corrupting the empty-input SHA-256 vector made the run exit 1 with `quick-crypto.hashEmptyInput: AssertionError ...` and `BARE_HOST_RESULT FAIL`.
- Phase 2: `shellcheck scripts/bare-host.sh`, `bun tsc`, `bun lint`, `bun format` pass; pre-commit hooks pass. No `src/` or C++ change, so the package Jest suite was not run.

## Unverified

- Bare smoke tests ran on iOS Hermes (Phase 2) but not on Android (Phase 3). The bare iOS run is arm64 simulator only, Debug, and on bun 1.4.2 rather than Nitro's pinned 1.3.14.
