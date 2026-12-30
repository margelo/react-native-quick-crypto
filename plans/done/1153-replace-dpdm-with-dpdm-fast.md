# 1153 — Replace dpdm with dpdm-fast for circular dependency checks

## Problem

`packages/react-native-quick-crypto/package.json` currently declares `"dpdm": "^4.0.1"` in `devDependencies` to power the `circular` script (`dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform src/index.ts`), invoked locally and by `.github/workflows/validate-js.yml`.

`dpdm@4.0.1` pulls a nested copy of `typescript` (`^5.9.3`, separate from the repository's pinned `typescript@5.8.3`), plus `glob@^13.0.0`, `fs-extra`, `yargs`, `ora`, `chalk`, and `tslib` into `bun.lock`. Upstream `dpdm@5.0.0` updates `glob` to `^15.0.8` but hard-pins `"typescript": "7.1.2"` and `node >= 22.12.0`, further coupling circular-import checks to nested TypeScript compiler versions. In addition, `dpdm` was grouped in `plans/done/security-audit.md` (line 1282) with `nitrogen`, `react-native-builder-bob`, and `del-cli` as dev-tooling sources of glob libraries in `bun audit` (with `dpdm@4.0.1` specifically contributing four `glob@^13.0.0` / `minimatch` / `brace-expansion` advisory paths), and takes ~381 ms per invocation on the 41-file library graph.

## Intended outcome

1. Replace `"dpdm": "^4.0.1"` with `"dpdm-fast": "2.0.2"` (exact pin) in `packages/react-native-quick-crypto/package.json` and update `bun.lock` atomically, removing `dpdm`'s JS transitive dependency tree and nested `typescript` copy while keeping the drop-in `dpdm` CLI script and `.github/workflows/validate-js.yml` invocation unchanged.
2. Verify exact dependency-graph parity (`41` local files, `149` local edge records / `126` unique directed file pairs, `0` circular dependencies), positive cycle-detection exit behavior (`exit 1` on a synthetic two-file cycle), frozen lockfile installation, removal of all `dpdm` advisory paths from `bun audit`, and passing workspace TypeScript/lint/format/prepare checks.
3. Complete independent local review, finalize the tracker under `plans/done/1153-replace-dpdm-with-dpdm-fast.md`, open the PR closing `#1153`, and run final-HEAD `agentscm/local-validation` mobile E2E attestation and screenshot publication per `docs/local-e2e.md`.

## Live tracker

- [x] Phase 1: Replace `"dpdm": "^4.0.1"` with `"dpdm-fast": "2.0.2"` in `packages/react-native-quick-crypto/package.json`, regenerate `bun.lock`, and verify graph parity, cycle failure exit code, frozen install, `bun audit` diff, and workspace checks.
- [x] Qualify branch across affected toolchains (`bun circular`, `bun tsc`, `bun lint`, `bun format`, `bun prepare`, and `git diff --check`).
- [x] Complete independent local review and resolve any findings.
- [x] Move tracker to `plans/done/1153-replace-dpdm-with-dpdm-fast.md` and remove `.agents/progress/claude-progress.md`.
- [ ] Push branch, open PR closing `#1153`, run `./scripts/attest-pr.sh` on final committed PR head, and publish screenshots via `./scripts/local-validation/post-screenshots.sh --post` (owner: `boorad`).

## Decisions

- **Adopt `dpdm-fast` pinned to exact `"2.0.2"`:** Approved after evaluating the architectural and supply-chain tradeoffs. Although total workspace `bun audit` advisory count remains `299 -> 299` today (because `expo`, `react-native-builder-bob`, `jest`, and `del-cli` still retain `glob`), switching to `dpdm-fast` eliminates `dpdm`'s entire JS transitive tree (including its nested `typescript` copy and all four `dpdm` advisory paths), speeds up `bun circular` ~12× (`~381 ms -> ~32 ms`) with verified graph parity, and exact-pins `"2.0.2"` so future lockfile refreshes cannot silently pull unreviewed native N-API binaries.

## Assumptions

- Preserve `"circular": "dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform src/index.ts"` in `packages/react-native-quick-crypto/package.json` and `cd packages/react-native-quick-crypto && bun circular` in `.github/workflows/validate-js.yml` (lines 77–79) unchanged because `dpdm-fast` provides the `dpdm` binary with identical CLI flags and exit codes.
- Pin `"2.0.2"` without a `^` range, matching the exact-pin convention used by 10 of 12 `devDependencies` in `packages/react-native-quick-crypto/package.json` and all 18 root `devDependencies` in `package.json`.
- Leave `plans/done/security-audit.md` unchanged as historical April 2026 audit documentation; report the accurate `bun audit` result (`299 -> 299` workspace advisories, four `dpdm` paths removed) in this plan and the PR description rather than overstating net advisory count reduction.
- Use branch `refactor/1153-replace-dpdm-with-dpdm-fast` (matching `/implement`'s `fix|feat|refactor` branch prefix rule) and conventional commit `perf(tooling): replace dpdm with dpdm-fast`.

## Evidence

- macOS arm64 (Bun 1.5.0, Node 24.21.0), Astra recon against `origin/main` at `3d4d0a64c5a662ad26f82142316b0aa8a26a4350`:
  - `dpdm@4.0.1` vs `dpdm-fast@2.0.1` vs `dpdm-fast@2.0.2` on archived `origin/main` `packages/react-native-quick-crypto`: identical sorted local file list (`41` files), identical directed local edge multiset (`149` edge records, `126` unique directed file pairs, `0` added, `0` dropped), `0` circular dependencies, `exit 0` on repository entry `src/index.ts`, `exit 1` on a synthetic two-file cycle fixture, and median runtime improvement `381 ms -> 32 ms` (`2.0.2`).
  - Registry inspection of `dpdm-fast@2.0.2` and all 8 optional platform packages (`darwin-x64`, `darwin-arm64`, `linux-x64-gnu`, `linux-x64-musl`, `linux-arm64-gnu`, `linux-arm64-musl`, `win32-x64-msvc`, `win32-arm64-msvc`): MIT license, zero runtime JS dependencies, zero install lifecycle scripts (`preinstall`/`install`/`postinstall`), npm registry signatures and GitHub Actions SLSA provenance matching `GrinZero/dpdm-fast` tag `v2.0.2`.
  - Isolated trial lockfile `bun audit`: `299` total advisories (`7` critical, `154` high, `107` moderate, `31` low) before and after; all 4 `dpdm` advisory paths removed while `glob@13.0.0` (`GHSA-3g3m-2fjr-6pw4`) remains via `expo` and other dev-tooling roots.

- Phase 1 commit `d0d4b9ff8085de17001c18cf7db20d0f5fba4fb6` (parent `aaf06fa3bd56c32443b8797a743dc7739258642e`), `Darwin 27.2.0 arm64`, Bun `1.5.0`, Node `v24.21.0`:
  - `bun install` and `bun install --frozen-lockfile` passed at `d0d4b9ff8085de17001c18cf7db20d0f5fba4fb6`, including package `prepare` (`bob build`) on both runs. `git diff origin/main...d0d4b9ff -- bun.lock` confirmed removal of `dpdm@4.0.1`, its nested `typescript@5.9.3`, and `fs-extra@11.3.3`, addition of `dpdm-fast@2.0.2` and all eight pinned platform packages matching npm registry SHA-512 digests, and unchanged resolutions for all surviving workspace packages.
  - `(cd packages/react-native-quick-crypto && bun run circular)` exited `0` in ~50 ms wall time at `d0d4b9ff8085de17001c18cf7db20d0f5fba4fb6` with `41` analyzed files and `0` cycles.
  - From `packages/react-native-quick-crypto`, `bun dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform --output "$g" src/index.ts` exited `0` with `41` files under `src/`, `149` local edge records, and `126` unique directed local pairs, matching recon; synthetic two-file cycle fixture `bun dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform "$d/a.ts"` exited `1` (fixture removed).
  - `bun audit` reported `299` advisories (`7` critical, `154` high, `107` moderate, `31` low) with `0` `dpdm` paths.
  - `bun tsc`, `bun lint`, `bun format`, `git diff --check`, and pre-commit hooks passed.

- Independent local review at `d0d4b9ff8085de17001c18cf7db20d0f5fba4fb6`:
  - Verified `origin/main...d0d4b9ff` diff, npm tarball SHA-512 digests across `dpdm-fast@2.0.2` and all 8 optional platform packages, unchanged runtime `dependencies` and publish `files` allowlist, `git diff --check`, and macOS `cd packages/react-native-quick-crypto && bun circular`.
  - Disposable Debian Linux x64 container with CI-pinned Bun `1.3.8` and Node `24.24.0`: clean `bun install --frozen-lockfile` (including `prepare` / `bob build` with Husky disabled on archive) passed; `cd packages/react-native-quick-crypto && bun circular` resolved `dpdm-fast-linux-x64-gnu@2.0.2`, analyzed `41` files with `0` cycles (`exit 0`), and exited `1` on a synthetic cycle fixture.

## Unverified

- **Hosted Ubuntu GitHub Actions `validate-js.yml` execution (owner: `boorad`):** Local Debian Linux x64 container verification passed at `d0d4b9ff8085de17001c18cf7db20d0f5fba4fb6`; hosted workflow execution is settled when `Validate JS` completes on the open PR.
- **Final-HEAD mobile E2E attestation and screenshot comment (`agentscm/local-validation`, owner: `boorad`):** Both `packages/react-native-quick-crypto/package.json` and `bun.lock` are outside `.github/local-validation/policy.json` `exempt_paths`, and `bun.lock` is a declared `dependency_files` input in `.github/local-validation/recipe.json`. Settled by running `./scripts/attest-pr.sh` and `./scripts/local-validation/post-screenshots.sh --post` against the final pushed PR head during `/pr`.
- **Full Rust source / binary reproducibility audit and non-exercised OS/arch targets of `GrinZero/dpdm-fast@v2.0.2` (owner: `boorad`):** Windows, macOS x64, Linux arm64, and Linux musl have static lockfile/registry digest coverage only, and upstream Rust source / reproducible-build verification was not performed; bounded by exact `"2.0.2"` pinning, absence of install hooks, and dev-only CLI execution.
