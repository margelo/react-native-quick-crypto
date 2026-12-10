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
- [ ] Phase 3: packed-artifact regression check (pack, install, Node `#nitro/*` resolution, Rolldown neutral bundle with `mainFields: ['module','main']`), wired into CI.
- [ ] Qualification: tsc/lint/format, regression check, example app hash/hmac/cipher streams on iOS, example-nitro if feasible.
- [ ] Independent review.
- [ ] Move plan to `plans/done/`, `/pr`.

## Decisions

- One PR for #1125 and #1126 (user, 2026-12-09).
- #1126 fix is in-package: direct `browser.js` import + RNQC-owned `global` alias. Rejected: shipping a nitro-ui bundler plugin (ties RNQC to alpha plugin API), docs-only (Nitro UI aliases need a patched bundler) (user, 2026-12-09).
- #1125 fix: delete the nested file at build (recon reproduced: Node resolves, `bun build` bundles). Rejected: pointing `default` at ESM (bob's non-esm module output breaks Node), nested `imports` map (targets can't leave scope), `nitro-ui` condition (deferred; not needed).

## Assumptions

- Phase 1 done inline by the orchestrator (one-line script change), not by a phase subagent.

- Metro already resolves `readable-stream` to `lib/ours/browser.js` via the `browser` field, so the RN path is unchanged. Confirmed in Phase 2: example Metro's `resolverMainFields` is `['react-native','browser','main']`; readable-stream 4.7.0 has no `exports` or `react-native` field, so its `browser` field maps `lib/ours/index.js` to `lib/ours/browser.js`, the file now imported directly.
- Phase 2 types: `src/readable-stream-browser.d.ts` (ambient, not emitted) types the subpath as `readable-stream`'s `Stream`; `src/utils/stream.ts` annotates its export with the `readable-stream` type so emitted `lib/typescript` references only `readable-stream`.
- `example/test/bare/prelude.ts` still sets `global`; left alone (bare-host harness, not clearly RNQC-only).

## Evidence

- Phase 1 (parent c01b1352 + prepare edit): `bun run prepare` leaves no `lib/commonjs/package.json`; Node `createRequire(lib/commonjs/x.js).resolve('#nitro/ECDH')` -> `nitrogen/generated/shared/javascript/ECDH.cjs`. macOS, Node 22.
- Phase 2 (HEAD before commit 95577d30 + working tree): `bun tsc` (root) and `bun run lint` (package) clean; `bun run prepare` emits `require("./globalAlias")` before `require("readable-stream/lib/ours/browser.js")` in `lib/commonjs/utils/stream.js` (same order in `lib/module`), and `lib/typescript/utils/stream.d.ts` references only `readable-stream`. Rolldown 1.0.0-rc.12 probe (`platform: 'neutral'`, `mainFields: ['module','main']`, nitro-modules/react-native external) of `lib/module/index.js`: bundles, no `stream` require, `globalThis.global ??= globalThis` placed before `process/`; control (plain `import 'readable-stream'`) still requires `stream`. macOS, Node 26.

## Unverified

- Rolldown/Nitro UI bundling of the packed artifact: settled by the Phase 3 check.
- Runtime of the RN path after the import change: settled by example-app hash/cipher stream tests.
