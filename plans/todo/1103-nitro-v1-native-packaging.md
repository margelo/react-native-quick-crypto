# Native packaging for Nitro Modules v1

Issue #1103. Ship RNQC 2.0 through Swift Package Manager on Apple (prefixed static OpenSSL as a binary target, metadata-only CocoaPods stub for RN autolinking), keep Android's private static OpenSSL behind `--exclude-libs`, bring libsodium and blake3 along, move the example app's iOS build to Swift Package Manager, and update the E2E runner and CI. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the example app builds on iOS and Android, and a bare Nitro Modules v1 host (no React Native) links the same package with no duplicate-symbol errors.

## Live tracker

- [x] Phase 1: Apple package. `Package.swift` (OpenSSL binary target, cpp/ncrypto/blake3/fastpbkdf2/simdutf sources, prefix force-include, RN/bare switch), simdutf rename, blake3 simulator handling, podspec stub, OpenSSL header fetch script, `files`/`.gitignore`.
- [x] Phase 2: libsodium on Apple. Build script + workflow, `libsodium-apple-1.0.22` release asset with pinned checksum, opt-in second binary target via `SODIUM_ENABLED`, Expo plugin and docs.
- [x] Phase 3: Example iOS on SwiftPM (`react-native spm add --deintegrate`, persisted scaffolds for podspec-only deps), E2E runner, runner tests, CI/scripts that assumed Pods.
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
- simdutf on Apple needs two measures, not one. `-Dsimdutf=rnqc_simdutf` renames every C++ symbol (nm: 439 `rnqc_simdutf` globals in `simdutf.o`). But `simdutf.cpp` also `#include`s `simdutf_c.cpp`, which exports unprefixed C symbols (`_simdutf_validate_utf8`, 548 `simdutf_` globals before the fix) that are the same names simdutf-swift's `SimdUTFCAPI.cpp` exports. `apple/simdutf-shadow/simdutf_c.h` (first on the header path, `#include_next`s the real header, then sets `SIMDUTF_FEATURE_DETECT_ENCODING` to 0) compiles that C API out; RNQC only uses the C++ API. After the fix `nm -gU simdutf.o` shows zero `_simdutf_*` C symbols.
- blake3 on x86_64 simulator: SwiftPM has no per-arch source excludes, and `blake3_neon.c` includes `<arm_neon.h>` unconditionally, so `apple/blake3_neon.c` wraps it in `#if defined(__aarch64__)`. `BLAKE3_NO_AVX512/AVX2/SSE41/SSE2` are defined for all architectures (they only affect x86). `swift build --triple x86_64-apple-ios16.0-simulator` succeeds.
- RN detection: `Package.swift` checks for `../NitroModules/Package.swift` (RN autolinking's `libs/NitroModules` sibling). Verified with a scratch host that path-depends on `libs/QuickCrypto` (a symlink to the package) and a stub `libs/NitroModules`: `QuickCryptoAutolinking.mm` compiled. Running `swift package dump-package` from the symlink does not detect RN (SwiftPM resolves the path), so that check is only valid for the bare branch.
- Bare branch: `nitro-core` ships no manifest, so bare mode declares no Nitro dependency. A bare host declares its own target over these sources (and the same binary target) and supplies Nitro Modules headers; Phase 4 proves and documents it.
- The nitrogen-generated `apple/swift/QuickCryptoModule.swift` and `QuickCryptoAppleCxx` are not compiled: RNQC has no Swift hybrids, and `module.modulemap` is excluded as in the spike. `FOLLY_*` defines from the podspec were dropped; Nitro Modules v1 does not use folly.
- OpenSSL pin: the single source of truth is the `QuickCryptoOpenSSL` binary target in `Package.swift`; `scripts/prepare-openssl-apple.sh` parses its url and checksum.
- libsodium on Apple: `scripts/build-libsodium-apple.sh` builds its own slice set (iOS, tvOS, visionOS, macOS; device and simulator, arm64 + x86_64 where applicable; no watchOS, arm64e or Catalyst) rather than libsodium's `dist-build/apple-xcframework.sh`, to match OpenSSL's slices. Headers ship inside each xcframework slice (`Headers/sodium.h`, `Headers/sodium/`), so SwiftPM adds them to the include path and the sodium ciphers need no source change. The ncrypto `version.h` collision does not arise: only `Headers/` is on the path, never `Headers/sodium/`. `SODIUM_ENABLED` is read as exactly `"1"` (as the podspec did). libsodium symbols are unprefixed (unchanged from the CocoaPods build).
- Expo plugin: the Podfile edit is replaced by writing `export SODIUM_ENABLED=1` to `ios/.xcode.env`. That reaches RN build phases only; package resolution needs the variable in the `xcodebuild`/Xcode launch environment, which the docs state. `withXCode.ts` is unchanged (its Podfile patches are for Expo's own Podfile).
- SwiftPM caches manifest evaluation, so changing `SODIUM_ENABLED` needs a package re-resolve and clean (documented).
- Example iOS (Phase 3): `react-native spm add --deintegrate` injects the packages into the existing `.xcodeproj`; the committed project builds with `-project` (no workspace, Pods, Gemfile or `.ruby-version`). `ios/Podfile` stays as a comment-only file because `@react-native-community/cli` finds the iOS project through it (without it `project.ios` is null and `spm update`/the Sync build phase fail). `build/generated`, `build/xcframeworks`, `Package.resolved` are generated and ignored; `bun spm` (example script, root alias) regenerates them after install and first runs `prepare-openssl-apple.sh`.
- `SODIUM_ENABLED=1` is set by the example scripts (`spm`, `build:ios`, `ios`) and the E2E runner's `xcodebuild` environment; `.xcode.env` is not used for it.
- Podspec-only example deps are persisted as bun patches (`patches/*.patch`, `patchedDependencies` in the root `package.json`). The scaffolder output needed hand fixes: react-native-quick-base64 (missing `cpp/` sources and header path; its vendored simdutf 8.2.0 collides with Nitro's simdutf-swift, so its C++ namespace is renamed with `-Dsimdutf=rnqc_base64_simdutf` and its C API is gated out through `RNQC_NO_SIMDUTF_C_API`, one `#if` edited in `cpp/simdutf.cpp`), react-native-screens (`rnscreens/` flat header include path), react-native-vector-icons (scaffolded `resources` rule is invalid argument order; the package no longer bundles fonts and the app target copies `MaterialCommunityIcons.ttf`, the only font it uses, into its own resources so `UIAppFonts` still resolves it). Re-running `react-native spm scaffold` overwrites the patched `Package.swift` files (they keep the scaffolder marker); re-apply the patches instead.
- `prepare-openssl-apple.sh` read every `checksum:` line in `Package.swift`; with the sodium target there are two, so it now reads only the first (the OpenSSL target must stay first). Fixed in Phase 3.
- No CI workflow built the example on iOS, so no Pods/DerivedData caches existed to retarget or add; `update-lockfiles.yml` (only regenerated `Podfile.lock`) was deleted and the Ruby/CocoaPods step removed from `release.yml`.

## Evidence

Phase 1 (working tree before commit; SHA below once committed), macOS arm64, Xcode 27.2, Swift 6.4.2:
- `swift package dump-package` in the package dir (bare branch): resolves.
- `swift build --triple arm64-apple-ios16.0-simulator --sdk <iphonesimulator> -Xcxx -I<nitro-core headers> -Xcxx -I<jsi>` on the bare branch: Build complete (compiles and archives all C/C++ TUs plus the downloaded OpenSSL binary target). Same for `x86_64-apple-ios16.0-simulator`.
- Same build through a scratch RN-shaped host (`libs/QuickCrypto` symlink, stub `libs/NitroModules`, `--target QuickCrypto`): Build complete, `QuickCryptoAutolinking.mm` compiled.
- `scripts/check-nitro-v1-compile.sh --target ios`: all 108 TUs passed.
- `scripts/prepare-openssl-apple.sh`: downloads, verifies the sha256, extracts headers byte-identical to the previous podspec download; second run is a no-op.
- `npm pack --dry-run --ignore-scripts`: includes `Package.swift`, `nitro.json`, `apple/`, `ios/openssl/include`, prefix header; the xcframework is not shipped.

Phase 2 (commit below), macOS arm64, Xcode 27.2, Swift 6.4.2:
- `scripts/build-libsodium-apple.sh` (libsodium 1.0.22, tarball sha256 pinned and verified): 7 slices, zip `QuickCryptoSodium-1.0.22.zip`, sha256 and `swift package compute-checksum` both `34afc8c748aeb1a1362a7a6b13309a8c168fe39073b046db34be7fe4c9a46be0`.
- Published once: https://github.com/margelo/react-native-quick-crypto/releases/tag/libsodium-apple-1.0.22 (target `main`, not Latest, not prerelease). Re-downloading the asset with curl gives the same sha256.
- `SODIUM_ENABLED=1 swift build --triple {arm64,x86_64}-apple-ios16.0-simulator` (same method as Phase 1, with the published URL and checksum seeded into SwiftPM's artifact cache): Build complete. `nm -u` on the three sodium cipher objects shows `crypto_secretbox_{detached,open_detached}`, `crypto_aead_xchacha20poly1305_ietf_{en,de}crypt_detached`, `crypto_stream_xsalsa20_xor_ic`, `sodium_memzero`; all 6 unique `crypto_*/sodium_*` undefined symbols resolve in the xcframework's simulator `libsodium.a` (thinned per arch) and no QuickCrypto object defines any `crypto_*`/`sodium_*` symbol.
- Same build without `SODIUM_ENABLED`: Build complete, no sodium artifact fetched, no `crypto_secretbox` reference.
- `SODIUM_ENABLED=1 scripts/check-nitro-v1-compile.sh --target ios`: all 108 TUs passed (headers from the local xcframework build).
- `bun tsc`, `bun lint`, prettier on `withSodiumIos.ts`: pass. No Node-side plugin tests exist, so the package Jest suite was not run.

Phase 3 (conversion 38441cd5, then runner/CI/docs commit), macOS arm64, Xcode 27.2 (27B52), Swift 6.4.2, simulator iPhone 18 Pro / iOS 27.2:
- `cd example && bun run build:ios` (`xcodebuild -project ... -sdk iphonesimulator`, `SODIUM_ENABLED=1`, no `-destination`, so arm64 and x86_64 both linked): BUILD SUCCEEDED, no duplicate-symbol errors (the only failures on the way were the three scaffold fixes and the base64/simdutf collision above). The app binary exports `_crypto_secretbox_detached` and `_sodium_memzero` and bundles `MaterialCommunityIcons.ttf`, so `SODIUM_ENABLED` does reach manifest evaluation under `xcodebuild`.
- SwiftPM's HTTP download of the OpenSSL and sodium release zips worked under `xcodebuild` in this session (the Phase 2 hang did not recur).
- `bun run e2e:ios` from the repo root (runner-owned simulator, isolated Metro port, port 8081 was another project's): `E2E_RESULT status=passed suites=42 failed_suites=0 tests=2211 failures=0`, artifacts `example/build/e2e/ios/2026-11-29T00-43-50-749Z-66950` (working tree dirty, uncommitted at the time). Raw smoke evidence only, not the attested qualification.
- `node --test example/test/e2e/*.test.mjs`: 13 pass. `bun tsc`, `bun lint`, `bun format`: pass (example tsconfig now excludes `ios/build`, which holds symlinked package sources).
- Fresh-install check: deleting the three patched packages from `node_modules/.bun` and running `bun install --frozen-lockfile` restores `Package.swift` and `react-native-spm-prefix.h` (and the simdutf edit) from `patches/`.
- Android not rebuilt: no shared Android script changed; the base64 patch only adds iOS manifest files and a macro-guarded `#if` that is inert for CMake.

## Unverified

- Phase 2/3: SwiftPM's HTTP download hung in Phase 2 (fresh cache) but worked under `xcodebuild` in Phase 3; a clean-machine CI run has not happened.
- Phase 3: Xcode launched from the Dock will not see shell `SODIUM_ENABLED` exports (documented); only command-line `xcodebuild`/the runner were exercised.
- Phase 3: release (`-configuration Release`) builds of the example, device builds, and the `bun spm` flow on a clean checkout without a prior `ios/build` were not exercised (a `rm -rf ios/build` re-run was).
- Phase 2: the build-libsodium-apple workflow has not been run on GitHub; the script was run locally.
