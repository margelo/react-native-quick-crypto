# Local iOS and Android E2E attestations

RNQC runs its iOS and Android device suites on a maintainer workstation. [AgentSCM Hub](https://app.agentscm.ai) verifies submitted attestations and path exemptions against trusted configuration from `main` without executing pull request code. The AgentSCM GitHub App (`integration_id: 5649185`) publishes `agentscm/local-validation` on the exact PR head once the repository is connected. This migration removes the legacy `.github/workflows/local-validation.yml` Actions verifier. Other GitHub workflows may still execute PR code.

A signed `success` represents an enrolled key's AgentSCM `worker_asserted` record for the repository, head commit, tree, base ref, merge-base, recipe, policy and registry. An unsigned `success` with the description `not required: only exempt paths changed` means the Hub verified a path exemption.

## Gate definition

The trusted files are read from `main`:

- `.github/local-validation/recipe.json` requires both `bun run e2e:ios` and `bun run e2e:android`, in that order. Either command failing stops the run and produces a signed failure.
- `.github/local-validation/policy.json` binds the recipe digest, repository identity, 30-day maximum age and policy epoch. PostgreSQL and S3 are not RNQC dependencies and are not required.
- `.github/local-validation/registry.json` enrolls the public `boorad` Ed25519 key for `command/v1`. Its validity is 2026-10-23 10:38:40 UTC through 2027-10-23 11:38:40 UTC. The public record was reused with explicit authorization; no private key was copied. Revocation requires a reviewed registry change and epoch update.
- `.github/local-validation/recipe.json` also declares `bun.lock` and `package.json` as `dependency_files` and Bun and Node version `toolchain_probes`, so the signed evidence binds RNQC's JavaScript inputs instead of AgentSCM's Rust defaults.
- `policy.json` declares `exempt_paths`. A pull request whose every changed path matches one of them gets `success` with `not required: only exempt paths changed`, without an attestation. This means it was exempted, not tested on devices. AgentSCM’s `--config-dir` and `--verifier-workflow` rules keep changes to `.github/local-validation/**` and `.github/workflows/local-validation.yml` non-exempt, including deletion of the workflow.

The producer requires the AgentSCM launcher (`~/.agentscm/bin/agentscm`) at version 0.21.0 or later and the `agentscm-local-validation` companion at version 0.19.0 or later, with `run`, `verify`, `submit` and `status`. Optional `constituents`, per-command `test_selection` and policy `check_id` fields remain unset. The recipe digest remains `26f049bbae90a3ed7a8e13367d20d3e65c5135c06c707f85a5c103d3d80352dd`.

## Trust and coverage limits

The attestation is worker-asserted. A valid signature proves that the enrolled private-key holder signed the bound record; it does not independently prove that the commands ran, that the host was uncompromised or that screenshots depict the run.

Recipe commands run as the signing user, not in a sandbox. AgentSCM clears the environment and passes only `PATH`, `HOME`, `USER`, `TMPDIR`, `LANG`, `CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR` and `AGENTSCM_TEST_*`. The E2E runner must therefore work without `ANDROID_HOME`, `ANDROID_SDK_ROOT`, `JAVA_HOME` or `DEVELOPER_DIR`. Its macOS fallbacks are `$HOME/Library/Android/sdk` and `/Applications/Android Studio.app/Contents/jbr/Contents/Home`; custom installations are unsupported by this recipe until the runner can discover them without those environment variables.

AgentSCM always writes these upstream fixed omissions into the signed envelope: `ignored tests`, `windows`, `container smoke`, `hub end-to-end` and `live execution`. The latter three are AgentSCM-oriented labels and do not describe additional RNQC suites; they remain present because the upstream evidence profile hardcodes them. With this policy the envelope also honestly lists `postgres tests` and `s3 tests` as omitted even though RNQC does not require those services. RNQC's positive coverage is only the exact two recipe commands on the signing host and the simulator/emulator versions recorded by the E2E results.

The base branch tip is not bound. The merge-base is bound, and retargeting changes the expected base context, but a later fast-forward of `main` does not invalidate an attestation when the merge-base is unchanged. Requiring branches to be up to date in the ruleset mitigates this limit. Pull requests that share one head commit across different bases also share commit statuses; only pull requests targeting `main` are supported by this rollout.

## Artifact contract

Each runner invocation writes one run directory:

```text
example/build/e2e/<platform>/<run-id>/result.json
example/build/e2e/<platform>/<run-id>/<platform>-test-result.png
```

Before exiting, the runner hashes each artifact that exists and prints this exact single-line format to standard output:

```text
ARTIFACT_SHA256 sha256=<64 lowercase hex> path=<absolute artifact path>
```

The result line ends in `/result.json`; the screenshot line ends in `/ios-test-result.png` or `/android-test-result.png`. A missing artifact is reported as `ARTIFACT_SHA256 missing path=<absolute artifact path>` and cannot satisfy screenshot posting. AgentSCM retains each command's stdout and commits its SHA-256 in the signed record. The separate screenshot helper recomputes each artifact hash, confirms the matching hash/path-suffix line is present in the matching retained stdout, and confirms the retained stdout hash matches the signed record. This binds the hashes, not the mutable image-hosting URL, to the attestation.

The runner must write and close `result.json` and the PNG before hashing them. A successful result has `schemaVersion: 1`, `status: "passed"`, the matching `platform`, and `revision.commit` equal to the attested head. `example/build/` is ignored, so these outputs do not dirty the Git tree.

## Install and connect AgentSCM

Install or update the AgentSCM launcher and local-validation companion through your AgentSCM distribution. With `~/.agentscm/bin` on your PATH, verify both versions, sign in to the Hub and connect the RNQC checkout from the repository root:

```bash
agentscm --version                   # 0.21.0 or later
agentscm local-validation --version  # 0.19.0 or later
agentscm login
agentscm client setup --agent codex  # or claude, t3code, cursor, mcp, etc.
```

The producer also uses Git, the GitHub CLI (`gh`) and `jq`. `./scripts/local-validation/test-scripts.sh` tests both `scripts/attest-pr.sh` and `post-screenshots.sh` with mocked services, including invalid evidence and Hub publication cases. It also runs the installed launcher and companion to sign and verify a fixture in a disposable Git repository using a generated test key. The tests leave the enrolled signing key, live PR comments and ruleset untouched.

## Produce and submit an attestation

Push the reviewed, clean final commit to an open PR targeting `main`. The remote PR's `head.sha` must equal local `HEAD`. Run the producer from the RNQC checkout:

```bash
./scripts/attest-pr.sh --pr 123
```

The script also accepts a positional PR number and uses the current branch's PR when called without arguments. It requires a connected Hub entry in `${XDG_CONFIG_HOME:-~/.config}/agentscm/connections.json`. It reads the signing key from `AGENTSCM_KEY_FILE` or defaults to `boorad.ed25519` under `AGENTSCM_LV_DIR`, which defaults to `${XDG_CONFIG_HOME:-~/.config}/agentscm/local-validation`. It retains the signed envelope, record, and command stdout and stderr in `AGENTSCM_STATE_DIR`, defaulting to `rnqc-attestations` under the same local-validation directory. Keep the key and state owner-private and outside the checkout. Keep GitHub and ImgBB credentials out of recipe-command environment variables.

The script fetches `origin/main` after confirming `origin` points to `github.com/margelo/react-native-quick-crypto`, verifies that all three trust inputs are regular Git blobs at that pinned base commit, and uses `git archive` to extract `.github/local-validation/` into a temporary directory. Before each of `run`, `verify` and `submit`, it checks the clean worktree and exact PR head again and fetches `origin/main` to detect changes to the archived trust files or verifier workflow path. PR changes to trust configuration cannot qualify themselves. Proposed trust changes must first land on `main` through the trusted review process.

When an executable `~/.agentscm/bin/heavy-job-queue-*` is available, the script serializes `local-validation run --base-ref main` through it unless `AGENTSCM_NO_QUEUE=1`. It uses `local-validation verify` to match the run's exit code and verify `.state`, `.outcome`, `.commit` and `.envelope_sha256`. A failed iOS command omits Android and produces a signed failure. Before calling `local-validation submit`, the script re-resolves the Hub connection to pick up token rotation and rejects a changed Hub URL. A verified signed failure is submitted and the wrapper exits with an error.

For a passing run the script polls `local-validation status` for up to `${AGENTSCM_STATUS_WAIT_SECS:-30}` seconds. Completion requires `published_head` to equal `HEAD` and the `agentscm/local-validation` check to report `state: "success"` with `issuer_id` and `key_id` equal to the verified local envelope's `.payload.issuer_id` and `.payload.key_id` (Hub status confirms the published head and enrolled signer rather than exposing the selected envelope digest). The script prints `attestation=<sha256>` and `state_dir=<dir>`, plus `ios_artifacts=<dir>` and `android_artifacts=<dir>` when the corresponding result paths appear in retained stdout. Use these values in the screenshot command. Do not post statuses manually.

## Post screenshot evidence

Screenshot posting is a separate required delivery step for every PR with mobile E2E evidence because Hub submission carries the signed envelope and record. `/pr` authorizes publishing both final-run screenshots without another confirmation. A missing credential, artifact, or failed upload remains an explicit delivery blocker; policy-exempt PRs without mobile runs report screenshots as not applicable. The helper uploads to ImgBB using the same 30-day expiry as the removed hosted-E2E action and creates or updates one PR comment bound to the PR head and attestation digest. It does nothing without the explicit `--post` flag.

Store the local ImgBB API key outside the checkout at `~/.config/rnqc/imgbb-api-key`, as one non-empty line. Create an owner-private file and enter the key in your editor so it does not enter shell history:

```bash
mkdir -p "$HOME/.config/rnqc"
chmod 700 "$HOME/.config/rnqc"
touch "$HOME/.config/rnqc/imgbb-api-key"
chmod 600 "$HOME/.config/rnqc/imgbb-api-key"
nano "$HOME/.config/rnqc/imgbb-api-key"
```

This is the repository's documented local credential location, not an automatically discovered default: pass `--imgbb-api-key-file "$HOME/.config/rnqc/imgbb-api-key"` explicitly. Never commit the file or paste its contents into PRs, logs, or chat. A GitHub Actions secret is not automatically available to the local publisher.

Use the digest and directories printed by the producer:

```bash
./scripts/local-validation/post-screenshots.sh --post \
  --pr 123 \
  --attestation "$ATTESTATION" \
  --state-dir "$STATE_DIR" \
  --ios-artifacts "$IOS_ARTIFACTS" \
  --android-artifacts "$ANDROID_ARTIFACTS" \
  --imgbb-api-key-file "$HOME/.config/rnqc/imgbb-api-key"
```

Optional flags are `--agentscm-bin FILE`, `--hub-url URL`, `--hub-token-file FILE`, `--repository OWNER/NAME`, `--github-token-file FILE` and `--imgbb-api-key-file FILE`. The helper accepts `GH_TOKEN` and `IMGBB_API_KEY` in place of the corresponding file flags. It keeps tokens and ImgBB deletion URLs out of its output.

Before uploading to ImgBB or creating or updating the PR comment, the helper verifies `origin` matches the canonical GitHub repository, fetches `origin/main`, verifies regular Git blobs at that pinned base commit, and archives `.github/local-validation/`. It verifies the retained envelope and record against those archived files for the open PR head targeting `main`, copies private snapshots of both platform results and screenshots, and checks those snapshots against the signed stdout `ARTIFACT_SHA256` commitments. Hub `local-validation status` must report `published_head` equal to the PR head and `state: "success"` for `agentscm/local-validation`, with `issuer_id` and `key_id` matching the retained envelope's `.payload.issuer_id` and `.payload.key_id` (rejecting `exempt`, `pending`, `failure`, and signer mismatches). The helper rechecks the open PR head and base immediately before uploading the verified snapshots and again before creating or updating the PR comment, keeping the ImgBB API key out of process arguments.

## Hub verification and required check

Hub verifies `worker_asserted` attestations on PR heads targeting `main` against the trusted recipe, policy, registry and PR context. PRs whose changed paths are all exempt automatically get `success` with `not required: only exempt paths changed`. Strict up-to-date enforcement mitigates reuse of a receipt after the base advances without changing the bound merge-base.

Ruleset `657234` has actively required `agentscm/local-validation` on `main` since 2026-10-26. It requires branches to be up to date and protects against deletion and non-fast-forward updates. The configured status writer is GitHub Actions (`integration_id: 15368`) pending the Hub cutover.

The ruleset has two bypass actors. `DeployKey` allows the Release workflow's write deploy key (`RELEASE_DEPLOY_KEY`) to push the release commit and tag to `main`. `RepositoryRole` ID `5` allows repository admins to bypass. Both bypasses apply to the entire ruleset, including deletion and non-fast-forward protections. GitHub does not support `GITHUB_TOKEN` as a ruleset bypass actor. Additional write deploy keys would also bypass the ruleset.

### GitHub App writer cutover

1. **App installation (`margelo` org admin):** Install the AgentSCM GitHub App (`integration_id: 5649185`) on `margelo/react-native-quick-crypto` with permission to read pull requests and write commit statuses and PR summaries.
2. **Hub enablement (`boorad`):** Connect the checkout with `agentscm client setup --agent <agent>`, confirm the Hub workspace is entitled to organization CI skipping, and enable validation summaries for `margelo/react-native-quick-crypto` on the Hub connection.
3. **Live publication check (`boorad`):** Before changing ruleset `657234`, verify that App `5649185` publishes `agentscm/local-validation` `success` on both an `exempt_paths`-only PR targeting `main` and a signed mobile E2E attestation submitted through `./scripts/attest-pr.sh`. Keep any companion `next` PR on a distinct head commit because Hub holds shared heads across open PRs `pending`.
4. **Ruleset writer switch (`boorad`):** In ruleset `657234`, change the `required_status_checks` entry for `agentscm/local-validation` from `integration_id: 15368` to `integration_id: 5649185`. Preserve strict up-to-date enforcement and the deletion and non-fast-forward protections. Confirm that a non-exempt, unattested PR remains blocked and Hub-verified PRs are mergeable without admin bypass.
