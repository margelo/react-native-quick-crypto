# Native packaging for Nitro Modules v1

Issue #1103. Ship RNQC 2.0 through Swift Package Manager on Apple (prefixed static OpenSSL as a binary target, metadata-only CocoaPods stub for RN autolinking), keep Android's private static OpenSSL behind `--exclude-libs`, bring libsodium and blake3 along, move the example app's iOS build to Swift Package Manager, and update the E2E runner and CI. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the example app builds on iOS and Android, and a bare Nitro Modules v1 host (no React Native) links the same package with no duplicate-symbol errors.

## Live tracker

- [ ] Phase 1: Apple package. `Package.swift` (OpenSSL binary target, cpp/ncrypto/blake3/fastpbkdf2/simdutf sources, prefix force-include, RN/bare switch), simdutf rename, blake3 simulator handling, podspec stub, OpenSSL header fetch script, `files`/`.gitignore`.
- [ ] Phase 2: libsodium on Apple. Build script + workflow, `libsodium-apple-1.0.22` release asset with pinned checksum, opt-in second binary target via `SODIUM_ENABLED`, Expo plugin and docs.
- [ ] Phase 3: Example iOS on SwiftPM (`react-native spm add --deintegrate`, persisted scaffolds for podspec-only deps), E2E runner, runner tests, CI/scripts that assumed Pods.
- [ ] Phase 4: Bare-host link proof (Nitro Modules v1 standalone test runner, no React Native) on Apple and Android symbol checks; `bare-host.mdx`.
- [ ] Qualification: `bun run e2e:ios`, `bun run e2e:android`.
- [ ] Independent review and fixes.
- [ ] Move plan, push, open PR into `next`.

## Decisions

- libsodium on Apple: keep it, opt-in, as a prebuilt xcframework release asset with a pinned checksum; `Package.swift` reads `SODIUM_ENABLED`. (User, 2026-11-28.)
- Claude builds the libsodium xcframework locally with libsodium's `dist-build/apple-xcframework.sh` and publishes it as a GitHub release (`libsodium-apple-1.0.22`), mirroring `openssl-apple-3.6.2`; a rebuild workflow is added too. (User, 2026-11-28.)

## Assumptions

- simdutf on Apple: rename RNQC's vendored copy at compile time (`-Dsimdutf=rnqc_simdutf`) rather than depend on Nitro's `simdutf-swift`; keeps one source across platforms. User was unsure; recommendation taken, cheap to revisit.
- `Package.swift` is hand-written with RN/bare detection, as in the #1100 spike; nitrogen's `addNitrogenTargets` hardcodes RN-only paths.
- OpenSSL headers reach SwiftPM through `ios/openssl` shipped in the npm tarball and a checksum-verified fetch script for checkouts (spike approach); no new OpenSSL asset.
- Podspec-only example deps get `react-native spm scaffold` manifests persisted as bun patches, per RN's tool guidance.
- CocoaPods full builds are not restored: margelo/nitro#2054 is still open. The podspec is a metadata stub.
- Android RN packaging (static OpenSSL, `--exclude-libs,ALL`) already landed in #1101/#1102; only re-verified here.

## Evidence

## Unverified
