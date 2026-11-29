# E2E qualification for Nitro Modules v1: RN app plus a bare-host smoke test

Issue #1104. Run the full RN example-app E2E suite on iOS and Android for the Nitro Modules v1 port on `next`, fix failures, and add a bare-host (Hermes, no React Native) smoke test covering hash, cipher, sign/verify and random, starting from the `multiformats` SHA-2 scenario in #1099. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the full suite passes on both platforms and the bare-host check passes on Android and iOS, with evidence recorded per `docs/local-e2e.md`.

## Live tracker

- [x] Phase 1: Shared JS entry works under a plain bundler (`src/index.ts` ESM/CJS mix, `setImmediate` guard); bare smoke-test source (hash incl. `multiformats@13.4.2` SHA-2, AES-256-GCM, Ed25519/P-256 sign/verify, random) plus bundling config; bundle builds with no `react-native` module.
- [ ] Phase 2: Bare host driver script + iOS simulator run (Nitro standalone test runner, cloned at the pinned SHA into an ignored dir, RNQC overlay).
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

## Evidence

- Phase 1, commit fcf8c298 (macOS): `bun tsc` pass; `bun lint` pass; `bun format` pass; `cd packages/react-native-quick-crypto && bun run test` 3 suites / 19 tests pass; pre-commit hooks (lint-staged, clang-format, tsc, bob build) pass.
- Phase 1, `cd example && bun run bare:bundle` builds `test/bare/build/bare-tests.js`; `node --check` parses it; no `react-native` package module in the bundle (only `react-native-quick-crypto`/`-buffer`/`-nitro` strings). Evaluating it in a bare Node `vm` context gets through all module-load globals and stops at the expected missing native `NitroModulesProxy`/utils; the tests themselves have not run (native only). Test vectors (GCM case 16, RFC 8032 test 1, SHA-2 "abc") were cross-checked against Node's crypto.

## Unverified

- The bare smoke tests have not executed on Hermes/native (Phase 2/3). The `process.nextTick` microtask fallback is unexercised until then.
