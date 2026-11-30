# 1105: Release RNQC 2.0 alpha from `next`

Issue #1105. Publish RNQC 2.0 (on Nitro Modules v1) as `react-native-quick-crypto@2.0.0-alpha.N` under the npm `next` dist-tag, built from the `next` branch. `latest` stays on 1.x. Before that: make the release tooling publish prereleases under `next`, bring README/docs in line with RNQC 2.0, and get Expo working as far as Expo SDK 58 allows. Branch is off `origin/next`; the PR targets `next`.

## Live tracker

- [ ] Phase 1: release tooling for prereleases. `release.yml` `npm-tag` input, `makeLatest=false` for prereleases, CONTRIBUTING release steps.
- [ ] Phase 2: Expo spike using a scratch Expo SDK 58 app and the packed RNQC tarball, iOS via Expo's SwiftPM preview plugin, plus Android. Package hygiene (`expo` peer floor, Podfile-less `withXCode`).
- [ ] Phase 3: docs pass. README, docs mdx, troubleshooting, 1.x→2.0 migration, Expo wording from Phase 2.
- [ ] Qualification: targeted checks from the diff.
- [ ] Independent review.
- [ ] Plan moved to `plans/done/`, PR into `next`.
- [ ] Release `2.0.0-alpha.0` under `next` after merge. Outward-facing; needs maintainer go-ahead.

## Decisions

- Versions are `2.0.0-alpha.N` (not `2.0.0-next.N` as the issue says), with npm dist-tag `next`. Maintainer, 2026-11-30.
- RNQC 2.0 is a semver major (RN 0.88 minimum, Nitro Modules v1 peer, iOS SwiftPM only, `exports` map), not 1.2.x. Maintainer, 2026-11-30.
- Do a docs pass, and do whatever is possible to get Expo working. Maintainer, 2026-11-30.

## Assumptions

- The npm tag is a `release.yml` workflow input (default `latest`), not package config, so nothing has to be reverted when `next` merges to `main`.
- Releases go through the existing `release.yml` workflow dispatched on `--ref next`.
- The docs site keeps deploying from `main` only, so it stays on 1.x until the merge. The README on `next` gets the 2.0 content.
- The GitHub release for a prerelease is marked prerelease and not "Latest".

## Evidence

(none yet)

## Unverified

- Expo SDK 58 iOS through Expo's SwiftPM preview plugin (Phase 2 settles it).
- Whether npm trusted publishing (OIDC) accepts a dispatch from `next`. Settled by the release workflow dry run, then the real run.
- A clean-room install of the packed tarball in a fresh app (Phase 2 settles it for Expo).
