# E2E qualification for Nitro Modules v1: RN app plus a bare-host smoke test

Issue #1104. Run the full RN example-app E2E suite on iOS and Android for the Nitro Modules v1 port on `next`, fix failures, and add a bare-host (Hermes, no React Native) smoke test covering hash, cipher, sign/verify and random, starting from the `multiformats` SHA-2 scenario in #1099. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the full suite passes on both platforms and the bare-host check passes on Android and iOS, with evidence recorded per `docs/local-e2e.md`.

## Live tracker

- [ ] Phase 1: Shared JS entry works under a plain bundler (`src/index.ts` ESM/CJS mix, `setImmediate` guard); bare smoke-test source (hash incl. `multiformats@13.4.2` SHA-2, AES-256-GCM, Ed25519/P-256 sign/verify, random) plus bundling config; bundle builds with no `react-native` module.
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

## Evidence

## Unverified
