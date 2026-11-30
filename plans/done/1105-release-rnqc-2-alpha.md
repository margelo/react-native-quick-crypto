# 1105: Release RNQC 2.0 alpha from `next`

Issue #1105. Publish RNQC 2.0 (on Nitro Modules v1) as `react-native-quick-crypto@2.0.0-alpha.N` under the npm `next` dist-tag, built from the `next` branch. `latest` stays on 1.x. Before that: make the release tooling publish prereleases under `next`, bring README/docs in line with RNQC 2.0, and get Expo working as far as Expo SDK 58 allows. Branch is off `origin/next`; the PR targets `next`.

## Live tracker

- [x] Phase 1: release tooling for prereleases. `release.yml` `npm-tag` input, `makeLatest=false` for prereleases, CONTRIBUTING release steps.
- [x] Phase 2: Expo spike using a scratch Expo SDK 58 app and the packed RNQC tarball, iOS via Expo's SwiftPM preview plugin, plus Android. Package hygiene (`expo` peer floor, Podfile-less `withXCode`).
- [x] Phase 3: docs pass. README, docs mdx, troubleshooting, 1.x→2.0 migration, Expo wording from Phase 2.
- [x] Qualification: targeted checks from the diff.
- [x] Independent review.
- [x] Plan moved to `plans/done/`, PR into `next`.
- [ ] Release `2.0.0-alpha.0` under `next` after merge. Outward-facing; owner: maintainer. #1105 stays open until the alpha is installable from npm.

## Decisions

- Versions are `2.0.0-alpha.N` (not `2.0.0-next.N` as the issue says), with npm dist-tag `next`. Maintainer, 2026-11-30.
- RNQC 2.0 is a semver major (RN 0.88 minimum, Nitro Modules v1 peer, iOS SwiftPM only, `exports` map), not 1.2.x. Maintainer, 2026-11-30.
- Do a docs pass, and do whatever is possible to get Expo working. Maintainer, 2026-11-30.

## Assumptions

- The npm tag is a `release.yml` workflow input (default `latest`), not package config, so nothing has to be reverted when `next` merges to `main`.
- Releases go through the existing `release.yml` workflow dispatched on `--ref next`.
- The docs site keeps deploying from `main` only, so it stays on 1.x until the merge. The README on `next` gets the 2.0 content.
- Expo SDK 58 (RN 0.88) is the floor, so the `expo` peer is `>=58.0.0`; older Expo cannot run RNQC 2.0 anyway (RN 0.88 minimum).
- RNQC 2.0 docs use one install line everywhere: `react-native-quick-crypto@next`, the exact Nitro Modules v1 pin, and `react-native-quick-base64@3.0.3` (peer floor is `>=3.0.3`). iOS wording: `npx react-native spm add --deintegrate` to convert a CocoaPods app, `spm update` once on SwiftPM (subcommands checked against `setup-apple-spm.js`).
- "No interop between Nitro Modules 0.x and v1" comes from the #1100 research (issue body), not re-tested.
- The GitHub release for a prerelease is marked prerelease and not "Latest".

## Evidence

Spike (scratch Expo SDK 58.1.0 app, RN 0.88.1, packed RNQC tarball from `next` @ e32dd50d, `bun add` of the tarball + nitro nightly.138 + quick-base64 3.0.3, `react-native-quick-crypto` in app.json plugins; App.tsx checks sha256('abc') and randomBytes(16), renders and logs `RNQC_PASS`):

- iOS, Release, own simulator `rnqc-expo-spike` (iPhone 17, iOS 26.2), Xcode 27.2: `expo prebuild -p ios --no-install`, then `setup-apple-spm.js add --deintegrate --yes --config-command ...`, then `xcodebuild -project app.xcodeproj -scheme app -configuration Release`. App launched, `RNQC_PASS` on screen. PASS.
- iOS, same simulator, with `"experiments": {"swiftPackageManager": true}`: `expo prebuild -p ios` (SwiftPM set up automatically, re-run keeps it), then `expo run:ios --device <udid> --configuration Release --no-bundler`. Build succeeded, `RNQC_PASS`. PASS.
- Android, Release APK (`./gradlew assembleRelease -PreactNativeArchitectures=arm64-v8a`), AVD Pixel_8_Pro on port 5590 (API 36 arm64), logcat `ReactNativeJS: RNQC_PASS`. PASS. AVD shut down.
- Repo changes (uncommitted at time of writing, see commit): `bun install` (clean), `bun tsc` and `bun lint` (root, exit 0), `cd packages/react-native-quick-crypto && bun run test` (3 suites, 19 tests pass). macOS.

- Phase 1: commit e32dd50d. `actionlint .github/workflows/release.yml` ok; `release-it 2.0.0-alpha.0 --npm.tag=next --dry-run --ci` printed `npm publish . --tag next`; pre-commit hooks passed. macOS.
- Phase 3 (docs): README, `introduction/{complete-setup,quick-start,releases}.mdx`, `guides/migration.mdx` (new 1.x to 2.0 section), `.docs/troubleshooting.md`. `cd docs && bun run types:check` passed; `git diff --check` clean; repo-wide grep for `pod install`, `Podfile`, `expo install`, unpinned Nitro install and `0.75` leaves only labelled 1.x statements. Prettier is not configured for md/mdx (lint-staged covers ts/js only), so not run. macOS.

- Qualification, HEAD d3558518 plus review fixes (macOS): `bun install --frozen-lockfile` ok; `cd example && npx react-native bundle --platform ios|android --dev false --entry-file index.ts` both succeed (about 3.9 MB each) after the `bun.lock` re-hoist from the `expo` devDependency bump. No library runtime code changed, so the #1104 E2E evidence stays current. `agentscm/local-validation` does not apply to PRs into `next`.
- Review fixes: `actionlint .github/workflows/release.yml` ok; the new npm-tag guard, run under bash against six cases, refuses `latest` for `next`-branch, `-beta`, and `prerelease` inputs and allows `latest main 1.1.11`, `latest main patch`, `next next 2.0.0-alpha.0`.

## Review

Independent review (Opus), base `origin/next`, at d3558518:
- Fix: `npm-tag` defaulted to free-text `latest`, so a dispatch from `next` with the default would publish the alpha as npm `latest`. Now a `latest`/`next` choice plus a guard step that refuses `latest` off `main` or for prerelease versions.
- Fix: `bare-host.mdx` install line lacked `@next` and the Nitro pin.
- Fix: README links to the docs site pointed at pages that only exist after `next` merges (the site deploys from `main`). They now point at `blob/next` sources.
- Fix: CONTRIBUTING says releases from `next` need an explicit version (`prerelease` would give `1.1.11-0`).
- Resolved: the "58.0.11+" cutoff for Expo's SwiftPM support was a recon inference; `scripts/spm/plugin.js` ships from `expo@58.0.0`. Docs keep "SDK 58"; only 58.1.0 was run.
- Skip: libsodium-under-Expo advice (already listed as unverified); no unit test for the Podfile-less guard (spike covered it).

## Follow-ups

- When `next` merges to `main`: point the README migration and bare-host links back at `margelo.github.io`, and drop `@next` from install lines once 2.0 is `latest`.

## Expo findings

Expo SDK 58+ works with RNQC 2.0 on both platforms. Prerequisites: `expo >= 58`, `react-native-nitro-modules@1.0.0-alpha.nightly.138.g43e09c161101` exact, `react-native-quick-base64@3.0.3`.

Install:
```
bun add react-native-quick-crypto@next react-native-nitro-modules@1.0.0-alpha.nightly.138.g43e09c161101 react-native-quick-base64@3.0.3
```
app.json: `"plugins": ["react-native-quick-crypto"]`.

iOS (Swift Package Manager only; CocoaPods is not supported by RNQC 2.0). Recommended, one-step:
1. In app.json add `"experiments": { "swiftPackageManager": true }`. This is Expo's SwiftPM preview (expo SDK 58.0.11+).
2. `npx expo prebuild -p ios` (WITHOUT `--no-install`; with it Expo prints the `setup-apple-spm.js` command to finish manually). Prebuild sets up SwiftPM; re-running `prebuild` (it clears ios/) keeps SwiftPM because of the flag.
3. `npx expo run:ios` (add `--configuration Release` for bundled JS).

Without the flag: `npx expo prebuild -p ios --no-install`, then from the app root
`node node_modules/react-native/scripts/setup-apple-spm.js add --deintegrate --yes --config-command '["npx","expo-modules-autolinking","react-native-config","--json","--platform","ios"]'`
and build with `xcodebuild -project ios/<app>.xcodeproj`. In that mode a re-run of `expo prebuild` wipes ios/ and the SwiftPM conversion must be repeated, and `expo run:ios` refuses ("experiments.swiftPackageManager is not enabled"). So the flag is the supported path.

The RNQC iOS dependencies (OpenSSL xcframework, libsodium optional) resolve through SwiftPM; no RNQC-side change was needed. `Package.swift` sibling detection worked unchanged under node_modules.

Android: `npx expo prebuild -p android` then `npx expo run:android` / Gradle. Autolinking worked with no extra steps. Needs JAVA_HOME to a JDK 17 (Android Studio's jbr works). Use `-PreactNativeArchitectures=<abi>` to match the emulator ABI (arm64-v8a on Apple silicon).

Notes: Expo's SwiftPM support is a preview in SDK 58 (CocoaPods remains Expo's default). Expo Go cannot be used (native module); use a development build or `expo run`. The `withXCode` Podfile patch is now skipped when no Podfile exists. Spike did not exercise EAS Build or dev-client Metro flows.

## Unverified

- Expo: EAS Build, dev-client with Metro, physical devices, Intel/x86_64 Android emulators (Phase 2 covered Release builds on one simulator and one arm64 AVD only).
- Libsodium (`SODIUM_ENABLED`) under Expo SwiftPM was not tried.
- Expo SDK 58 patch releases before 58.1.0.
- Whether npm trusted publishing (OIDC) accepts a dispatch from `next`. Settled by the release workflow dry run, then the real run.
