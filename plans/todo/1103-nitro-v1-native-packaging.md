# Native packaging for Nitro Modules v1

Issue #1103. Ship RNQC 2.0 through Swift Package Manager on Apple (prefixed static OpenSSL as a binary target, metadata-only CocoaPods stub for RN autolinking), keep Android's private static OpenSSL behind `--exclude-libs`, bring libsodium and blake3 along, move the example app's iOS build to Swift Package Manager, and update the E2E runner and CI. Branch is off `next`; the PR targets `next` (squash-merge).

Done when the example app builds on iOS and Android, and a bare Nitro Modules v1 host (no React Native) links the same package with no duplicate-symbol errors.

## Live tracker

- [x] Phase 1: Apple package. `Package.swift` (OpenSSL binary target, cpp/ncrypto/blake3/fastpbkdf2/simdutf sources, prefix force-include, RN/bare switch), simdutf rename, blake3 simulator handling, podspec stub, OpenSSL header fetch script, `files`/`.gitignore`.
- [x] Phase 2: libsodium on Apple. Build script + workflow, `libsodium-apple-1.0.22` release asset with pinned checksum, opt-in second binary target via `SODIUM_ENABLED`, Expo plugin and docs.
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
- simdutf on Apple needs two measures, not one. `-Dsimdutf=rnqc_simdutf` renames every C++ symbol (nm: 439 `rnqc_simdutf` globals in `simdutf.o`). But `simdutf.cpp` also `#include`s `simdutf_c.cpp`, which exports unprefixed C symbols (`_simdutf_validate_utf8`, 548 `simdutf_` globals before the fix) that are the same names simdutf-swift's `SimdUTFCAPI.cpp` exports. `apple/simdutf-shadow/simdutf_c.h` (first on the header path, `#include_next`s the real header, then sets `SIMDUTF_FEATURE_DETECT_ENCODING` to 0) compiles that C API out; RNQC only uses the C++ API. After the fix `nm -gU simdutf.o` shows zero `_simdutf_*` C symbols.
- blake3 on x86_64 simulator: SwiftPM has no per-arch source excludes, and `blake3_neon.c` includes `<arm_neon.h>` unconditionally, so `apple/blake3_neon.c` wraps it in `#if defined(__aarch64__)`. `BLAKE3_NO_AVX512/AVX2/SSE41/SSE2` are defined for all architectures (they only affect x86). `swift build --triple x86_64-apple-ios16.0-simulator` succeeds.
- RN detection: `Package.swift` checks for `../NitroModules/Package.swift` (RN autolinking's `libs/NitroModules` sibling). Verified with a scratch host that path-depends on `libs/QuickCrypto` (a symlink to the package) and a stub `libs/NitroModules`: `QuickCryptoAutolinking.mm` compiled. Running `swift package dump-package` from the symlink does not detect RN (SwiftPM resolves the path), so that check is only valid for the bare branch.
- Bare branch: `nitro-core` ships no manifest, so bare mode declares no Nitro dependency. A bare host declares its own target over these sources (and the same binary target) and supplies Nitro Modules headers; Phase 4 proves and documents it.
- The nitrogen-generated `apple/swift/QuickCryptoModule.swift` and `QuickCryptoAppleCxx` are not compiled: RNQC has no Swift hybrids, and `module.modulemap` is excluded as in the spike. `FOLLY_*` defines from the podspec were dropped; Nitro Modules v1 does not use folly.
- OpenSSL pin: the single source of truth is the `QuickCryptoOpenSSL` binary target in `Package.swift`; `scripts/prepare-openssl-apple.sh` parses its url and checksum.
- libsodium on Apple: `scripts/build-libsodium-apple.sh` builds its own slice set (iOS, tvOS, visionOS, macOS; device and simulator, arm64 + x86_64 where applicable; no watchOS, arm64e or Catalyst) rather than libsodium's `dist-build/apple-xcframework.sh`, to match OpenSSL's slices. Headers ship inside each xcframework slice (`Headers/sodium.h`, `Headers/sodium/`), so SwiftPM adds them to the include path and the sodium ciphers need no source change. The ncrypto `version.h` collision does not arise: only `Headers/` is on the path, never `Headers/sodium/`. `SODIUM_ENABLED` is read as exactly `"1"` (as the podspec did). libsodium symbols are unprefixed (unchanged from the CocoaPods build).
- Expo plugin: the Podfile edit is replaced by writing `export SODIUM_ENABLED=1` to `ios/.xcode.env`. That reaches RN build phases only; package resolution needs the variable in the `xcodebuild`/Xcode launch environment, which the docs state. `withXCode.ts` is unchanged (its Podfile patches are for Expo's own Podfile).
- SwiftPM caches manifest evaluation, so changing `SODIUM_ENABLED` needs a package re-resolve and clean (documented).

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

## Unverified

- Phase 1: a real link of the package into an app (duplicate-symbol behaviour against Nitro Modules v1's simdutf-swift, RN autolinking through `react-native spm`) is settled by Phase 3 (example on SwiftPM); only compile and symbol-level evidence exists so far.
- Phase 2: the three sodium cipher suites have not run on a device or simulator (Phase 3 / qualification, example with `SODIUM_ENABLED=1`). The final link of an app against the xcframework (duplicate `crypto_*`/`sodium_*` behaviour) is also Phase 3.
- Phase 2: SwiftPM's own HTTP download hung in this session for both the sodium and the OpenSSL release URLs (fresh cache, 90 s), while curl downloads them in under a second; the successful builds used the verified zip seeded into SwiftPM's artifact cache. Treat first-time URL resolution under `xcodebuild` as something Phase 3 must observe.
- Phase 2: that `SODIUM_ENABLED` reaches manifest evaluation under `xcodebuild` itself (it does under `swift build`, which uses the same build engine, with the process environment); Phase 3 to confirm in the example app. Xcode launched from the Dock will not see shell exports.
- Phase 2: the build-libsodium-apple workflow has not been run on GitHub; the script was run locally.
