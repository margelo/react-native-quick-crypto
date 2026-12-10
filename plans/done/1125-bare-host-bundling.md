# 1125 + 1126: bundle the published package on bare hosts

Base: `next` (RNQC 2.0). One PR closes #1125 and #1126 (merges into `next` don't auto-close; close by hand).

## Problem

- #1125: bob writes `lib/commonjs/package.json` (`{"type":"commonjs"}`), which starts a new package scope, so the root `imports` map (`#nitro/*`) does not apply to the 28 `lib/commonjs/specs/*.nitro.js` files. `exports["."].default` points there, so the published package does not bundle on bare hosts (Bun, Rolldown) and Node can't resolve it either.
- #1126: `hash.ts`, `hmac.ts`, `cipher.ts` import `readable-stream`, whose `main` requires `stream` and whose internals require `process/` (`module.exports = global.process`). Bundlers that ignore the `browser` field (Nitro UI: Rolldown, `mainFields: ['module','main']`) fail on `stream`, and the bundle throws on bare Hermes without `global`.

## Outcome

A Nitro UI app (or any bare host) bundles the published package, including `createHash()` as a stream, without its own `stream` alias or `global` polyfill. The bare-host guide says what is still required.

## Live tracker

- [x] Phase 1 (#1125): stop shipping `lib/commonjs/package.json`.
- [x] Phase 2 (#1126): import `readable-stream/lib/ours/browser.js` directly; RNQC sets `globalThis.global ??= globalThis` in a module evaluated before readable-stream; drop the now-unneeded `stream` alias/`global` line from `example-nitro`; update the bare-host guide (incl. #1127's removal of RNQC's own `global` read).
- [x] Phase 3: packed-artifact regression check (pack, install, Node `#nitro/*` resolution, Rolldown neutral bundle with `mainFields: ['module','main']`), wired into CI.
- [x] Qualification: tsc/lint/format, regression check, example app hash/hmac/cipher streams on iOS, example-nitro if feasible.
- [x] Independent review.
- [x] Move plan to `plans/done/`, `/pr`.

## Decisions

- One PR for #1125 and #1126 (user, 2026-12-09).
- #1126 fix is in-package: direct `browser.js` import + RNQC-owned `global` alias. Rejected: shipping a nitro-ui bundler plugin (ties RNQC to alpha plugin API), docs-only (Nitro UI aliases need a patched bundler) (user, 2026-12-09).
- #1125 fix: delete the nested file at build (recon reproduced: Node resolves, `bun build` bundles). Rejected: pointing `default` at ESM (bob's non-esm module output breaks Node), nested `imports` map (targets can't leave scope), `nitro-ui` condition (deferred; not needed).

## Assumptions

- Phase 1 done inline by the orchestrator (one-line script change), not by a phase subagent.

- Metro already resolves `readable-stream` to `lib/ours/browser.js` via the `browser` field, so the RN path is unchanged. Confirmed in Phase 2: example Metro's `resolverMainFields` is `['react-native','browser','main']`; readable-stream 4.7.0 has no `exports` or `react-native` field, so its `browser` field maps `lib/ours/index.js` to `lib/ours/browser.js`, the file now imported directly.
- Phase 2 types: `src/readable-stream-browser.d.ts` (ambient, not emitted) types the subpath as `readable-stream`'s `Stream`; `src/utils/stream.ts` annotates its export with the `readable-stream` type so emitted `lib/typescript` references only `readable-stream`.
- `example/test/bare/prelude.ts` still sets `global`; left alone (bare-host harness, not clearly RNQC-only).
- Phase 3 `scripts/check-bare-bundle.mjs` (Node ESM; logic is Node-side, not shell) builds via `bun run prepare`, packs with `npm pack --ignore-scripts` (release-it uses npm; `prepack` only downloads iOS OpenSSL headers, irrelevant here), extracts into a temp `node_modules/react-native-quick-crypto`, and symlinks the package's runtime dependencies from the repo install (no network; Rolldown follows symlinks to real paths). Rolldown is the one nitro-ui-bundler pins (resolved example-nitro -> nitro-ui-cli -> nitro-ui-bundler -> rolldown), so no new dependency; CI's root `bun install` already installs it. Externals: `nitro-core`, `react-native-nitro-modules`, `react-native-quick-base64`, `react-native`. Config copies buildOptions (`platform: 'neutral'`, `mainFields: ['module','main']`) minus RNQC-irrelevant plugins/alias.
- The CI job (`bare_bundle` in `validate-js.yml`) has not run on GitHub yet; ubuntu's preinstalled Node must satisfy Rolldown's engines.
- `src/index.ts` imports `./utils/globalAlias` first so `global` exists before any shared-entry module (buffer, util polyfills) loads; `utils/stream.ts` keeps its own import. `index.rn.ts` imports nitro-modules then `./index`, unchanged.
- Global-less load check: second Rolldown build (IIFE) stubs `nitro-core`, `react-native-nitro-modules`, `react-native-quick-base64`, `react-native` with a callable Proxy and evaluates it in a `node:vm` context with only `process` (`{env:{}}`), `setImmediate`, `console`, `AbortController`, `AbortSignal`. Loading needed no globals beyond the bare-host guide's list. The stubbed `createHash` call is not asserted (needs native).

## Evidence

- Phase 1 (parent c01b1352 + prepare edit): `bun run prepare` leaves no `lib/commonjs/package.json`; Node `createRequire(lib/commonjs/x.js).resolve('#nitro/ECDH')` -> `nitrogen/generated/shared/javascript/ECDH.cjs`. macOS, Node 22.
- Phase 2 (HEAD before commit 95577d30 + working tree): `bun tsc` (root) and `bun run lint` (package) clean; `bun run prepare` emits `require("./globalAlias")` before `require("readable-stream/lib/ours/browser.js")` in `lib/commonjs/utils/stream.js` (same order in `lib/module`), and `lib/typescript/utils/stream.d.ts` references only `readable-stream`. Rolldown 1.0.0-rc.12 probe (`platform: 'neutral'`, `mainFields: ['module','main']`, nitro-modules/react-native external) of `lib/module/index.js`: bundles, no `stream` require, `globalThis.global ??= globalThis` placed before `process/`; control (plain `import 'readable-stream'`) still requires `stream`. macOS, Node 26.
- Phase 3 (parent 7b35851b + working tree): `node scripts/check-bare-bundle.mjs` -> OK (30 `#nitro/*` specifiers resolve, 720713-byte bundle, no `stream` import). Negative controls: (a) `lib/commonjs/package.json` restored (bob build without the del-cli step) -> FAIL on the tarball assertion, exit 1; (b) `hash.ts` importing `readable-stream` again -> FAIL, Rolldown UNRESOLVED_IMPORT `stream` in readable-stream `lib/ours/index.js`, exit 1. Both reverted. macOS, Node 26, Rolldown 1.3.4.
- Phase 3 follow-up (parent 456a72de + working tree): `node scripts/check-bare-bundle.mjs` -> OK (30 specifiers, 720737-byte bundle, no stream import, loads without `global`). Negative control: removing both `globalAlias` imports -> FAIL `ReferenceError: global is not defined`, exit 1; reverted. macOS, Node 26.
- Review of e8cbbe7d (Opus, no correctness bugs). Applied: Fix 1 (single stubbed IIFE Rolldown build; `UNRESOLVED_IMPORT` collected and failing, covers `stream`), Fix 2 (dropped the Node `#nitro/*` scan; the bundle resolves through the installed tarball's `lib/commonjs`), Fix 3 (CI runs `--skip-build`; root `prepare` runs on `bun install`, not exercised in CI yet), Fix 5 (bare-host guide no longer lists `global` as host-supplied). Skipped: 4 (CI Node unpinned; ubuntu-latest's Node meets Rolldown's engines, bun runs the script if not), 6 (pre-existing `util`/`string_decoder` docs line, out of scope), 7 (pre-existing: `@types/readable-stream` is a devDependency, not made worse here), 8 (`source`-condition consumers compiling an untyped subpath; rare, same gap as 7), 9 (`window.global` on web hosts lacking it; matches RN, low risk), 10 (index.ts globalAlias import is deliberate: covers any dependency that reads `global` at load).
- Review fixes (parent e8cbbe7d + working tree): `node scripts/check-bare-bundle.mjs --skip-build` -> OK. Negative controls, all exit 1: (a) nested `lib/commonjs/package.json` -> tarball assertion; with that assertion disabled, still FAIL via Rolldown `UNRESOLVED_IMPORT '#nitro/KeyObjectHandle'` from the installed `lib/commonjs`; (b) `hash.ts` importing `readable-stream` -> `UNRESOLVED_IMPORT 'stream'`; (c) `globalAlias` imports removed -> `ReferenceError: global is not defined`. All reverted. macOS, Node 26.

- Qualification at 890f63dd (after `bun install --frozen-lockfile`; the local install was stale at react-native-buffer 6.1.2): `bun run e2e:ios` passed, 42 suites / 2217 tests (rnqc-owned iPhone 18 Pro simulator, iOS 27.2); then `bun run e2e:android` passed, 42 suites / 2217 tests (rnqc-owned pixel_10_pro emulator, API 36 arm64-v8a).
- 890f63dd: `node scripts/check-bare-bundle.mjs --skip-build` OK with react-native-quick-base64 bundled, not external.
- 890f63dd: `nitro-ui bundle --release --platform ios` in example-nitro builds; `nitro-ui ios --release` on a dedicated iPhone 18 Pro iOS 27.2 simulator launches with no `global` line in globals.ts and lists all 2217 tests (RNQC loaded). The suite was not run in-app: agent-device's shared daemon was in a locked state owned elsewhere.
- example-nitro keeps its `stream` alias: its benchmarks import crypto-browserify, whose readable-stream 2.x requires `stream`. RNQC itself no longer needs it.

## Unverified

- Rolldown/Nitro UI bundling of the packed artifact: settled locally by the Phase 3 check; the CI job itself is unrun.
- Runtime of the RN path after the import change: settled by example-app hash/cipher stream tests.
