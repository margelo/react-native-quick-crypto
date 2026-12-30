# 1170 — Migrate local-validation off removed AgentSCM v0.5.0 reusable workflow to AgentSCM Hub

## Problem

`.github/workflows/local-validation.yml` on `main` and `next` pins `agentscm/agentscm/.github/workflows/local-validation-reconcile.yml@7d9929aaa79cf0964170de89d2515fe4908c6b45` (`v0.5.0`). Upstream removed that commit and reusable workflow and moved signed PR verification to AgentSCM Hosted (`>= 0.16.0`) with a separate `agentscm-local-validation` companion (`>= 0.18.0`) not shipped in public `agentscm` `v0.20.0`–`v0.21.0` release assets. As a result, every `.github/workflows/local-validation.yml` run fails at workflow resolution before starting any job, leaving the required `agentscm/local-validation` check in ruleset `657234` stuck waiting for status. In addition, `docs/local-e2e.md`, `AGENTS.md`, `.agents/commands/pr.md`, and `.agents/rules/test-verification.md` still contain stale `0.5.0` pins, legacy PR-comment `local-validation post` flows, and outdated claims that `agentscm/local-validation` is not yet required.

## Intended outcome

1. Add a tested RNQC Hub attestation producer (`scripts/attest-pr.sh`) requiring `agentscm >= 0.21.0` plus a compatible `agentscm-local-validation` companion (`>= 0.19.0` with `run`, `verify`, `submit`, and `status`), reading trusted `.github/local-validation/*` inputs from `origin/main` via `git archive`, running and verifying the existing `rnqc-local-e2e-v1` recipe on a clean pushed PR head, submitting to the connected AgentSCM Hub, and confirming Hub status publication.
2. Update `scripts/local-validation/post-screenshots.sh` to verify retained local attestation evidence against `origin/main` trusted configuration and verify Hub publication via `agentscm local-validation status` instead of requiring a legacy `<!-- agentscm-local-validation:v1 ... -->` PR comment, with expanded mock and real-binary disposable-fixture tests in `scripts/local-validation/test-scripts.sh`.
3. Remove the broken `.github/workflows/local-validation.yml` workflow and update `docs/local-e2e.md`, `AGENTS.md`, `.agents/commands/pr.md`, and `.agents/rules/test-verification.md` to reflect AgentSCM `>= 0.21.0` Hub submission, live ruleset `657234` enforcement on `main`, and the GitHub App writer cutover (`integration_id: 15368` -> `5649185`) once organization admin installation completes.
4. Deliver the primary PR targeting `main` and a companion alignment PR targeting `next`.

## Live tracker

- [x] Phase 1: Add `scripts/attest-pr.sh`, update `scripts/local-validation/post-screenshots.sh` for Hub status and archived `origin/main` trust inputs, and expand `scripts/local-validation/test-scripts.sh`.
- [x] Phase 2: Remove `.github/workflows/local-validation.yml` and update `docs/local-e2e.md`, `AGENTS.md`, `.agents/commands/pr.md`, `.agents/rules/test-verification.md`, `.agents/commands/review.md`, and `.agents/commands/address-pr-feedback.md`.
- [ ] Qualify branch checks across shell, workflow/trust configuration, and documentation consistency.
- [ ] Complete independent local review and resolve findings.
- [ ] Move tracker to `plans/done/1170-migrate-local-validation-workflow.md` and remove `.agents/progress/claude-progress.md`.
- [ ] Deliver primary PR targeting `main` and companion alignment PR targeting `next` (with explicit Hub App cutover and attestation status).

## Decisions

- **Verification delivery model (Option A):** Migrate RNQC to AgentSCM Hub (`https://app.agentscm.ai`) with `scripts/attest-pr.sh` (`agentscm local-validation submit`), `post-screenshots.sh` verifying Hub `local-validation status`, removal of `.github/workflows/local-validation.yml`, and documented ruleset `657234` writer cutover from GitHub Actions (`15368`) to the AgentSCM GitHub App (`5649185`) once a `margelo` organization admin installs the App. Do not mutate ruleset `657234` before the GitHub App installation is active on `margelo/react-native-quick-crypto`.
- **Checkout cleanup:** Deleted leftover untracked `example-nitro/` and `packages/react-native-quick-crypto/.build/` generated build directories from a prior `next` checkout before branching `fix/1170-migrate-local-validation-workflow` cleanly from `origin/main`.
- **Branch alignment scope:** Open both the primary PR targeting `main` and a companion alignment PR targeting `next` in this workflow.

## Assumptions

- Because `agentscm` `0.21.0` dispatches `local-validation` to a separate `agentscm-local-validation` companion binary that currently reports `agentscm 0.19.0` on workstation installs, both `scripts/attest-pr.sh` and `scripts/local-validation/post-screenshots.sh` enforce `agentscm --version >= 0.21.0` on the CLI launcher and `agentscm local-validation --version >= 0.19.0` (plus required subcommand `--help` probes) on the companion rather than assuming identical version strings.
- `scripts/attest-pr.sh` fails closed (`exit 1`) when the signing key or Hub connection is missing so callers never mistake an unconfigured workstation for a completed attestation.
- `scripts/attest-pr.sh` archives `.github/local-validation` from `origin/main` without requiring `.github/workflows/local-validation.yml` to exist in the archive, while `git diff --quiet "$base" origin/main -- .github/local-validation .github/workflows/local-validation.yml` continues guarding against mid-run trust or workflow changes both before and after `.github/workflows/local-validation.yml` is removed.
- `post-screenshots.sh` requires Hub `agentscm/local-validation` check state `"success"` (not `"exempt"`, `"pending"`, or `"failure"`) for the exact PR `head_sha` before uploading images or mutating PR comments.

- The installed verifier reports `passed` and `failed` in `.outcome`. The producer checks that field alongside the verification state, exit code, commit, and envelope digest. A successful verification reports `validated` in `.reason`.

## Evidence

- macOS arm64, recon on `origin/main` (`7b45a54ce7c0fa8a09c424275ed2b95bbfc0581f`) and `origin/next` (`2bee47f2d4be57ec3064aee7806d45b50cb93fab`): confirmed zero diff across `.github/workflows/local-validation.yml`, `.github/local-validation/*`, `scripts/local-validation/*`, `docs/local-e2e.md`, `AGENTS.md`, `.agents/commands/pr.md`, and `.agents/rules/test-verification.md`; verified live ruleset `657234`, local `agentscm 0.21.0` + `agentscm-local-validation 0.19.0` CLI interfaces, and baseline `bash -n`, `shellcheck`, `actionlint`, and `jq` checks.

- macOS arm64, Phase 1 commit `06dc8b2f8d9b308aa2c02c1bb3dcd881e69e95e9` (candidate based on `c2e0c9250d4ac5eae20e7141507c43e330004bd1`): `for script in scripts/attest-pr.sh scripts/local-validation/{post-screenshots,test-scripts}.sh; do bash -n "$script" || exit; done`, `shellcheck scripts/attest-pr.sh scripts/local-validation/{post-screenshots,test-scripts}.sh`, `git diff --check`, and `./scripts/local-validation/test-scripts.sh` passed. The fixture suite exercised mocked Hub and screenshot posting, plus real signing and verification with AgentSCM launcher 0.21.0 and companion 0.19.0 in a disposable repository without the legacy workflow.

- macOS 27.2.1 arm64, Phase 2 candidate based on `06dc8b2f8d9b308aa2c02c1bb3dcd881e69e95e9`: `test ! -e .github/workflows/local-validation.yml && ./scripts/local-validation/test-scripts.sh` passed both mocked regression suites and real disposable-repository signing and verification. `git diff --check`, `git diff --cached --check`, and `git diff HEAD --exit-code -- .github/local-validation` passed. Checked documented commands, flags, and paths against the Phase 1 scripts. The stale-pin scan (`git grep -nE '0[.]5[.]0|local-validation-reconcile|agentscm-0[.]5[.]0' -- .github docs scripts AGENTS.md .agents`) matched only the mocked obsolete-launcher rejection fixture. Read-only `gh api repos/margelo/react-native-quick-crypto/rulesets/657234` confirmed active enforcement, strict updates, both branch protections and bypass actors, and GitHub Actions writer `15368`.

## Unverified

- **AgentSCM GitHub App installation and ruleset `657234` writer cutover:** Waiting on a `margelo` organization admin to install the AgentSCM GitHub App (`integration_id: 5649185`) on `margelo/react-native-quick-crypto`. Settled once the App is installed, this checkout is connected via `agentscm client setup`, Hub status publication is observed on an open `main` PR (signed attestation and `exempt_paths`-only PR), and ruleset `657234` `required_status_checks` `integration_id` is updated from `15368` to `5649185`.
- **Final-HEAD mobile E2E attestation and Hub submission:** Settled by running the trusted producer on the final clean committed HEAD (and submitting to Hub + publishing screenshots once the `margelo` App installation and Hub connection are active).
