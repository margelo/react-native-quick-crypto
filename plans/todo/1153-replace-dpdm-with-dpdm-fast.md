# 1153 — Replace dpdm with dpdm-fast for circular dependency checks

## Problem

`packages/react-native-quick-crypto/package.json` currently declares `"dpdm": "^4.0.1"` in `devDependencies` to power the `circular` script (`dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform src/index.ts`), invoked locally and by `.github/workflows/validate-js.yml`.

`dpdm@4.0.1` pulls a nested copy of `typescript` (`^5.9.3`, separate from the repository's pinned `typescript@5.8.3`), plus `glob@^13.0.0`, `fs-extra`, `yargs`, `ora`, `chalk`, and `tslib` into `bun.lock`. Upstream `dpdm@5.0.0` updates `glob` to `^15.0.8` but hard-pins `"typescript": "7.1.2"` and `node >= 22.12.0`, further coupling circular-import checks to nested TypeScript compiler versions. In addition, `dpdm` was identified in `plans/done/security-audit.md` (line 1282) as one of four dev-tooling roots pulling `glob@13` advisory paths into `bun audit`, and takes ~381 ms per invocation on the 41-file library graph.

## Intended outcome

1. Replace `"dpdm": "^4.0.1"` with `"dpdm-fast": "2.0.2"` (exact pin) in `packages/react-native-quick-crypto/package.json` and update `bun.lock` atomically, removing `dpdm`'s JS transitive dependency tree and nested `typescript` copy while keeping the drop-in `dpdm` CLI script and `.github/workflows/validate-js.yml` invocation unchanged.
2. Verify exact dependency-graph parity (`41` local files, `149` local edge records / `126` unique directed file pairs, `0` circular dependencies), positive cycle-detection exit behavior (`exit 1` on a synthetic two-file cycle), frozen lockfile installation, removal of all `dpdm` advisory paths from `bun audit`, and passing workspace TypeScript/lint/format/prepare checks.
3. Complete independent local review, finalize the tracker under `plans/done/1153-replace-dpdm-with-dpdm-fast.md`, open the PR closing `#1153`, and run final-HEAD `agentscm/local-validation` mobile E2E attestation and screenshot publication per `docs/local-e2e.md`.

## Live tracker

- [x] Phase 1: Replace `"dpdm": "^4.0.1"` with `"dpdm-fast": "2.0.2"` in `packages/react-native-quick-crypto/package.json`, regenerate `bun.lock`, and verify graph parity, cycle failure exit code, frozen install, `bun audit` diff, and workspace checks.
- [ ] Qualify branch across affected toolchains (`bun circular`, `bun tsc`, `bun lint`, `bun format`, `bun prepare`, and `git diff --check`).
- [ ] Complete independent local review and resolve any findings.
- [ ] Move tracker to `plans/done/1153-replace-dpdm-with-dpdm-fast.md` and remove `.agents/progress/claude-progress.md`.
- [ ] Push branch, open PR closing `#1153`, run `./scripts/attest-pr.sh` on final committed PR head, and publish screenshots via `./scripts/local-validation/post-screenshots.sh --post`.

## Decisions

- **Adopt `dpdm-fast` pinned to exact `"2.0.2"`:** Approved after evaluating the architectural and supply-chain tradeoffs. Although total workspace `bun audit` advisory count remains `299 -> 299` today (because `expo`, `react-native-builder-bob`, `jest`, and `del-cli` still retain `glob`), switching to `dpdm-fast` eliminates `dpdm`'s entire JS transitive tree (including its nested `typescript` copy and all 4 `dpdm` -> `glob@13` audit paths), speeds up `bun circular` ~12× (`~381 ms -> ~32 ms`) with verified graph parity, and exact-pins `"2.0.2"` so future lockfile refreshes cannot silently pull unreviewed native N-API binaries.

## Assumptions

- Preserve `"circular": "dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform src/index.ts"` in `packages/react-native-quick-crypto/package.json` and `bun --filter='react-native-quick-crypto' circular` / `bun circular` in `.github/workflows/validate-js.yml` unchanged because `dpdm-fast` provides the `dpdm` binary with identical CLI flags and exit codes.
- Pin `"2.0.2"` without a `^` range, matching the exact-pin convention used by 10 of 12 `devDependencies` in `packages/react-native-quick-crypto/package.json` and all 18 root `devDependencies` in `package.json`.
- Leave `plans/done/security-audit.md` unchanged as historical April 2026 audit documentation; report the accurate `bun audit` result (`299 -> 299` workspace advisories, 4 `dpdm` paths removed) in this plan and the PR description rather than overstating net advisory count reduction.
- Use branch `refactor/1153-replace-dpdm-with-dpdm-fast` (matching `/implement`'s `fix|feat|refactor` branch prefix rule) and conventional commit `perf(tooling): replace dpdm with dpdm-fast`.

## Evidence

- macOS arm64 (Bun 1.5.0, Node 24.21.0), Astra recon against `origin/main` at `3d4d0a64c5a662ad26f82142316b0aa8a26a4350`:
  - `dpdm@4.0.1` vs `dpdm-fast@2.0.1` vs `dpdm-fast@2.0.2` on archived `origin/main` `packages/react-native-quick-crypto`: identical sorted local file list (`41` files), identical directed local edge multiset (`149` edge records, `126` unique directed file pairs, `0` added, `0` dropped), `0` circular dependencies, `exit 0` on repository entry `src/index.ts`, `exit 1` on a synthetic two-file cycle fixture, and median runtime improvement `381 ms -> 32 ms` (`2.0.2`).
  - Registry inspection of `dpdm-fast@2.0.2` and all 8 optional platform packages (`darwin-x64`, `darwin-arm64`, `linux-x64-gnu`, `linux-x64-musl`, `linux-arm64-gnu`, `linux-arm64-musl`, `win32-x64-msvc`, `win32-arm64-msvc`): MIT license, zero runtime JS dependencies, zero install lifecycle scripts (`preinstall`/`install`/`postinstall`), npm registry signatures and GitHub Actions SLSA provenance matching `GrinZero/dpdm-fast` tag `v2.0.2`.
  - Isolated trial lockfile `bun audit`: `299` total advisories (`7` critical, `154` high, `107` moderate, `31` low) before and after; all 4 `dpdm` advisory paths removed while `glob@13.0.0` (`GHSA-3g3m-2fjr-6pw4`) remains via `expo` and other dev-tooling roots.

- Phase 1 candidate based on `aaf06fa3bd56c32443b8797a743dc7739258642e`, `uname -mrs` = `Darwin 27.2.0 arm64`, Bun `1.5.0`, Node `v24.21.0`.
  - `bun install` and `bun install --frozen-lockfile` passed, including package `prepare` on both runs. `git diff -- bun.lock` showed the removal of `dpdm@4.0.1` and its nested TypeScript, the addition of `dpdm-fast@2.0.2` and all eight pinned platform packages, and relocation of existing transitive versions.
  - `cd packages/react-native-quick-crypto && /usr/bin/time -p bun run circular` exited 0 in 0.05 s wall time with 41 analyzed files and zero cycles.
  - From the package directory, `bun dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform --output "$g" src/index.ts` exited 0. The exported graph contained 41 files under `src/`, 149 local edge records, and 126 unique directed local pairs, matching recon. `git diff --exit-code 3d4d0a64 -- packages/react-native-quick-crypto/src packages/react-native-quick-crypto/tsconfig.json .github/workflows/validate-js.yml` confirmed the analyzed sources, configuration, and workflow match the recon baseline.
  - From the package directory, `bun dpdm --circular --no-tree --no-warning --exit-code circular:1 --transform "$d/a.ts"` reported the synthetic two-file cycle and exited 1. The fixture directory was removed.
  - `bun audit` exited 1 with 299 advisories (7 critical, 154 high, 107 moderate, 31 low), matching recon, with zero `dpdm` paths.
  - `bun tsc`, `bun lint`, `bun format`, and `git diff --check` passed.

## Unverified

- **Ubuntu CI `validate-js.yml` execution (`dpdm-fast-linux-x64-gnu@2.0.2`):** Settled when GitHub Actions `validate-js.yml` completes `bun install` and `bun circular` on the open PR.
- **Final-HEAD mobile E2E attestation and screenshot comment (`agentscm/local-validation`):** Both `packages/react-native-quick-crypto/package.json` and `bun.lock` are outside `.github/local-validation/policy.json` `exempt_paths`, and `bun.lock` is a declared `dependency_files` input in `.github/local-validation/recipe.json`. Settled by running `./scripts/attest-pr.sh` and `./scripts/local-validation/post-screenshots.sh --post` against the final pushed PR head during `/pr`.
- **Full Rust source / binary reproducibility audit of `GrinZero/dpdm-fast@v2.0.2`:** Only npm registry metadata, absence of install hooks, and SLSA provenance metadata were inspected; settled if an independent Rust source review or reproducible-build verification is ever performed, and bounded in the meantime by exact `"2.0.2"` pinning and dev-only CLI execution.
