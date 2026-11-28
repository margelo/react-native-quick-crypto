# Port the Nitro specs to Nitro Modules v1

Issue #1102. Port the 28 `.nitro.ts` specs (30 HybridObjects) to Nitro Modules v1 (`margelo/nitro@43e09c1`, npm `1.0.0-alpha.nightly.138.g43e09c161101`), regenerate with nitrogen v1, port the C++ hybrid objects, and replace the 66 `createHybridObject` call sites (65 in the package, 1 in the example). This is the first PR into the new `next` branch, created from `main` at 5f9560e2.

Done when RNQC compiles against Nitro Modules v1 on Android (real example build) and iOS (every translation unit passes a syntax-only compile for the simulator target), and `scripts/check-ncrypto-openssl-deprecations.sh` passes.

## Live tracker

- [x] Phase 1: JS/toolchain flip. Bump Nitro packages, rewrite `nitro.json`, port specs, regenerate, replace call sites, fix bob, Metro and tsconfig for decorators and `#nitro/*`.
- [x] Phase 2: C++ foundation and stateless modules, plus the standalone compile script.
- [x] Phase 3: C++ stateful modules. The compile script passes for every TU on both targets.
  - [x] 3a: cipher (base, CCM, ChaCha20, ChaCha20-Poly1305, GCM, OCB, XChaCha20-Poly1305, XSalsa20, XSalsa20-Poly1305, factory), Hash, Hmac, Kmac, Blake3, SignHandle, VerifyHandle, X509Certificate.
  - [x] 3b: keypair modules (DhKeyPair, DiffieHellman, DsaKeyPair, EcKeyPair, ECDH, EdKeyPair, MlDsaKeyPair, MlKemKeyPair, RsaKeyPair, SlhDsaKeyPair).
- [x] Phase 4: Android compile proof (cpp-adapter, nitro-core cmake shim, Gradle build of the library) and the deprecation script.
- [x] Independent review and fixes.
- [x] Move plan, push `next` and the branch, open PR into `next`.

## Phase 3 remaining TUs (after 3a)

`scripts/check-nitro-v1-compile.sh` (both targets) fails on exactly these 3b TUs, each because its header still includes the unported `"HybridXSpec.hpp"`:

- Hand-written (10): `dh/{HybridDhKeyPair,HybridDiffieHellman}`, `dsa/HybridDsaKeyPair`, `ec/HybridEcKeyPair`, `ecdh/HybridECDH`, `ed25519/HybridEdKeyPair`, `mldsa/HybridMlDsaKeyPair`, `mlkem/HybridMlKemKeyPair`, `rsa/HybridRsaKeyPair`, `slhdsa/HybridSlhDsaKeyPair`.
- Generated SpecClass TUs that go green once the matching impl header is ported (10 per target): DhKeyPair, DiffieHellman, DsaKeyPair, ECDH, EcKeyPair, EdKeyPair, MlDsaKeyPair, MlKemKeyPair, RsaKeyPair, SlhDsaKeyPair.

Phase 3 callers of ported helpers: `KeyObjectData::CreateSecret`/`GetSymmetricKey` and `GetPublicOrPrivateKey`/`GetPrivateKey` now take/return value `ArrayBuffer`/`std::optional<ArrayBuffer>`; `ToNativeArrayBuffer(...)` returns `ArrayBuffer` (deep copy); `dataOrEmpty(const ArrayBuffer&)` is the null-safe pointer helper.

## Decisions

- Compile proof: real Android example build and an iOS syntax-only compile script. iOS link and run are deferred to #1103/#1104. (User, 2026-11-28.)
- Generate with `"environment": "bare"` now. Specs import from `nitro-core`. (User, 2026-11-28.)
- Decision 4 from #1100: statics for stateless members, constructors for stateful classes.

## Assumptions

- Static modules: Argon2, Certificate, Hkdf, Pbkdf2, Prime, Random, Scrypt, TurboShake, RsaCipher, CipherFactory (`createCipher`). Mixed classes get statics for their member-free methods: Hash (`getSupportedHashAlgorithms`, `getOpenSSLVersion`), Cipher (`getSupportedCiphers`, `getCipherInfo`), Blake3 (`getVersion`), EcKeyPair (`getSupportedCurves`), ECDH (`convertKey`), Utils (`timingSafeEqual`). Everything else gets a zero-argument constructor and keeps its existing `init`-style methods.
- Raw JSI methods use an extended nested `Class` that overrides `getHybridClass()`, so they stay instance methods (Utils, KeyObjectHandle).
- `ToNativeArrayBuffer`-style helpers deep-copy (`ArrayBuffer::copy`), never `asOwning()`, so that JS cannot mutate bytes that native code is reading.
- No JS runtime install of `react-native-nitro-modules` in #1102. The RN entry point is #1101's job.
- Keep bob's three targets with `configFile: true` and a package `babel.config.js` that enables the decorators parser. The entry-point redesign is #1101's job.
- Package peers: `react-native-nitro-modules` and `nitro-core` are pinned to exactly `1.0.0-alpha.nightly.138.g43e09c161101` (review fix; decision 7 from #1100 pins RNQC 2.0 to an exact Nitro Modules v1 nightly, and generated bindings are tied to that nightly's headers) and both optional (`peerDependenciesMeta`, per #1100). Both are also pinned exactly as package devDependencies; the example pins `nitro-core` and `react-native-nitro-modules` exactly.
- Static-only specs declare no constructor. `Cipher` also has no constructor (instances only come from `CipherFactory.createCipher`) and keeps instance methods plus two statics.
- Raw JSI methods (`Utils.stringToBuffer`/`bufferToString`, `KeyObjectHandle.importSlhDsaRawPrivateKey`) are not in the specs, so JS reaches them through `in`/`typeof` type guards (`hasStringConverter`, `isSlhDsaPrivateKeyFactoryHandle`) instead of casts. The example deep-imports the spec class (`react-native-quick-crypto/src/specs/keyObjectHandle.nitro`) to construct the handle; #1101 should replace that with the real entry point.
- The package `babel.config.js` now uses the bob preset (bob targets `commonjs` and `module` run with `configFile: true`); Jest does not read it.
- Phase 2 compile script: `scripts/check-nitro-v1-compile.sh [--target ios|android|all] [--list] [files...]`. It needs the iOS OpenSSL headers (`ios/openssl`, fetched by the podspec at `pod install`) and, for Android, the `openssl-static` prefab headers from the Gradle cache (`OPENSSL_ANDROID_INCLUDE` overrides, else falls back to the iOS headers). `cpp-adapter.cpp` is excluded until Phase 4 and the Swift or `.mm` generated files are not compiled. libsodium is off unless `SODIUM_ENABLED=1`.
- `ArrayBuffer::data()` is `nullptr` for empty buffers, so Phase 2 passes OpenSSL, ncrypto and fastpbkdf2 a non-null `dataOrEmpty(...)` pointer where the old copy was always non-null. Empty results use `ArrayBuffer::empty()` (RsaCipher, Certificate); every other `wrap` keeps its original deleter (none of the Phase 2 wrap sites cleansed; no cleanse deleter was removed).
- v1 structs lost their default constructors, so `KeyDetail{}` became an all-`nullopt` `emptyKeyDetail()` helper in `HybridKeyObjectHandle.cpp`.
- `KeyObjectData::Data::symmetric_key` is a `const std::optional<ArrayBuffer>` (no default `ArrayBuffer`); `KeyObjectHandle.init` and `initJwk` still deep-copy into it before `CreateSecret`.
- The nested `Class` for `KeyObjectHandle` and `Utils` keeps the spec `name`, extends `Spec::Class`, and overrides `getHybridClass()`; the registered class stays `Spec::Class` whose generated constructor builds the extended instance.
- Phase 3a: `HybridCipher` is not `final`; subclasses override `init(const ArrayBuffer&, const ArrayBuffer&)` and `HybridCipherFactory::createCipher` stays `static inline` returning `shared_ptr<HybridCipherSpec>` (subclasses reached via `static_pointer_cast`). `getSupportedCiphers`/`getCipherInfo` are plain statics; the public default constructor stays because the factory instantiates the base. Spec parameters `std::optional<double>` became `const std::optional<double>&`.
- Phase 3a: zero-length results (`CCM` decrypt final, `ChaCha20` final, libsodium update/final empties) use `ArrayBuffer::empty()` instead of a wrapped zero-length or null-pointer buffer. No `wrap` site in 3a used a cleansing deleter, so none was removed; the destructor wipes (`secureZero`, `sodium_memzero`) are untouched. `CRYPTO_memcmp` is not used by these ciphers (OpenSSL and libsodium verify tags internally), so no comparison changed.
- Phase 3a: `data()` of empty `ArrayBuffer`s feeding OpenSSL, libsodium memcpy and blake3 goes through `dataOrEmpty(...)`. Kmac and Hmac key handling is unchanged (empty KMAC key still rejected; empty HMAC key still replaced by the dummy byte). `HybridBlake3::update` lost its `if (!data)` null check because `ArrayBuffer` is a value type.
- Phase 3b: mechanical port only. `EdKeyPair` async methods (`generateKeyPair`, `sign`, `verify`) capture `shared_cast` self instead of bare `this`; the Dh, Dsa, Ec and Rsa `generateKeyPair` lambdas still capture bare `this` as before. `KeyObject` has no default constructor in v1, so the placeholder returns in `EcKeyPair::importKey` use `KeyObject keyObj(false)` (JS ignores the value). `getSupportedCurves` and `convertKey` are plain statics. Buffers feeding OpenSSL use `dataOrEmpty`; no cleansing deleter existed in these files, so none changed.
- Phase 4: `cpp-adapter.cpp` calls the generated `margelo::nitro::crypto::registerAllNatives()` (header `QuickCrypto/private/QuickCryptoOnLoad.hpp`). `android/cmake/nitro-core/nitro-core-config.cmake` (shipped via package `files`) maps `nitro-core::NitroModules` onto `react-native-nitro-modules::NitroModules` plus ReactAndroid jsi/reactnative and the Folly defines, wired by `set(nitro-core_DIR ...)` in `CMakeLists.txt`. OpenSSL prefab, libsodium, blake3 and `--exclude-libs,ALL` are unchanged. `QuickCryptoPackage.java` and `build.gradle` needed no change: the generated Kotlin `QuickCryptoOnLoad.initializeNative()` is not called, and the package still loads the library via `System.loadLibrary`.
- The PR targets `next`, so the `agentscm/local-validation` attestation does not apply (`docs/local-e2e.md`).

## Evidence

- Phase 1 (macOS, commit 435b2de1): `bun install`; `bun --filter="react-native-quick-crypto" specs` (nitrogen v1: Generated 30/30 HybridObjects); `bun tsc` (root, both workspaces) exit 0; `bun lint` exit 0; `bun format` exit 0; `bun --filter="react-native-quick-crypto" prepare` (tsc + bob build, commonjs/module/typescript) exit 0; `cd packages/react-native-quick-crypto && bun run test` 3 suites, 19 tests passed; `bun run circular` no cycles. Native does not compile at this commit (C++ unported).

- Phase 2 (macOS, Xcode iphonesimulator SDK, NDK 29.0.14206865, commit f9d82ee8): `scripts/check-nitro-v1-compile.sh` with no files on `arm64-apple-ios16.0-simulator` and `aarch64-linux-android26`. Every Phase 2 TU passes on both (all `cpp/{argon2,certificate,hkdf,keys,pbkdf2,prime,random,scrypt,turboshake,utils}`, `cpp/cipher/HybridRsaCipher.cpp`, generated shared, Apple and Android Class TUs for the ported modules, `QuickCryptoAutolinking.cpp`, `QuickCryptoOnLoad.cpp`, ncrypto sources). 63 of 108 TUs pass per target; the 45 failures are the Phase 3 list above. Negative control: `scripts/check-nitro-v1-compile.sh cpp/hash/HybridHash.cpp` exits 1 (`'HybridHashSpec.hpp' file not found`). `clang-format -i` on modified C++ files. `OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3.6 scripts/check-ncrypto-openssl-deprecations.sh` exit 0 (OpenSSL 3.6.2); without the override the script picks Homebrew `openssl@4` (4.1 deprecations in unmodified `ncrypto.cpp`) and fails, unrelated to this diff. No TypeScript changed.

- Phase 3a (macOS, Xcode iphonesimulator SDK, NDK 29.0.14206865, working tree on top of df3344ab, committed as the Phase 3a commit): `scripts/check-nitro-v1-compile.sh` with no files on `arm64-apple-ios16.0-simulator` and `aarch64-linux-android26`: 88 of 108 TUs pass per target; the 20 failures per target are exactly the Phase 3b list above (10 hand-written, 10 generated SpecClass). All 3a TUs and their generated Spec/SpecClass TUs pass on both targets. `SODIUM_ENABLED=1 scripts/check-nitro-v1-compile.sh cpp/cipher/X*.cpp` (XChaCha20-Poly1305, XSalsa20, XSalsa20-Poly1305 with the libsodium branches compiled in) passes on both targets. `clang-format -i` on modified C++ files. No runtime run.

- Phase 3b (macOS, Xcode iphonesimulator SDK, NDK 29.0.14206865, working tree on top of df289542, committed as the Phase 3b commit): `scripts/check-nitro-v1-compile.sh` with no files: all 108 TUs pass on `arm64-apple-ios16.0-simulator` and all 108 on `aarch64-linux-android26`. Same run with `SODIUM_ENABLED=1`: 108/108 on both. `clang-format -i` on modified C++. `OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3.6 scripts/check-ncrypto-openssl-deprecations.sh` exit 0. Grep of `packages/react-native-quick-crypto/cpp` for `HybridObject(TAG)`, `HybridObject("`, `shared_ptr<ArrayBuffer>`, `NativeArrayBuffer>`, `loadHybridMethods`, `shared_ptr<Promise`: zero matches. No runtime run.

- Phase 4 (macOS, NDK 28.2.13676358 via the example Gradle build, abi arm64-v8a, working tree on top of 4f5aa8b7, committed as the Phase 4 commit): `cd example && bun run build:android` compiled and linked `libQuickCrypto.so` (`:react-native-quick-crypto:assembleDebug` succeeded, AAR bundled) but the overall build failed on `:react-native-mmkv:buildCMakeDebug[arm64-v8a]`. `./gradlew assembleDebug --continue` shows that is the only failing task. `llvm-nm -D --defined-only` on `packages/react-native-quick-crypto/android/build/intermediates/stripped_native_libs/debug/stripDebugDebugSymbols/out/lib/arm64-v8a/libQuickCrypto.so`: exports `JNI_OnLoad` and weak Nitro template instantiations, zero `ERR_*`/`EVP_*`/`SSL_*`/`OPENSSL_*` symbols and no undefined `ERR_get_error` (OpenSSL stays static and hidden, parity with `--exclude-libs,ALL`). `clang-format -i` on `cpp-adapter.cpp`. `scripts/check-ncrypto-openssl-deprecations.sh` reused: passed at 4f5aa8b7 (`OPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3.6`) and no ncrypto or other C++ changed. No TypeScript changed; `package.json` only gained `android/cmake` in `files`.

- Phase 4 follow-up (macOS, arm64-v8a, on top of e6a4be5b): removed the unused `react-native-mmkv` example dependency (no source references; its Nitro v0 generated code cannot compile against Nitro Modules v1). `cd example && bun run build:android`: BUILD SUCCESSFUL; `app-debug.apk` contains `lib/arm64-v8a/libQuickCrypto.so` and `libNitroModules.so`; `llvm-nm -D --defined-only` on the APK's `libQuickCrypto.so` shows zero `ERR_*`/`EVP_*`/`SSL_*`/`OPENSSL_*` exports.
- Final (macOS, f7c7ca40): `scripts/check-nitro-v1-compile.sh` (no args) passed 108/108 TUs on `arm64-apple-ios16.0-simulator` and 108/108 on `aarch64-linux-android26`.
- Review (Opus, independent, at 4668d3ab): no blocking correctness or memory-safety defects in the ArrayBuffer, Promise or raw-JSI port; regenerated nitrogen output matched the committed files exactly. Fixes applied in the review-fix commit: `shared_cast` capture for the Dh/Dsa/Ec/Rsa `generateKeyPair` lambdas; the compile script also requires its `ok` count to equal the TU count; `import type` restored in `src/utils/types.ts`; exact Nitro peer pins; known `next` breakage listed under Unverified. Skipped: shipped `.d.ts` `#nitro/*` resolution under `skipLibCheck: false` (Nitrogen's own pattern), pre-existing worker/getter race and Prettier nit in `example/babel.config.cjs`, hard-coded defines in the CMake shim (validated in #1100). After the fixes: `scripts/check-nitro-v1-compile.sh` on the four changed TUs passed on both targets.

## Unverified

- iOS link and runtime: settled by #1103 (SwiftPM packaging) and #1104 (E2E).
- Android runtime: settled by #1101 (RN entry and runtime install) and #1104.
- Known breakage on `next` until follow-ups land (review findings, by design of the split):
  - `pod install` fails: `QuickCrypto.podspec` still loads the deleted `nitrogen/generated/ios/QuickCrypto+autolinking.rb`. Owner: #1103.
  - The example app fails at JS startup: specs import `nitro-core`, which throws until an RN entry imports `react-native-nitro-modules` first. Owner: #1101.
  - RN apps bundling `"react-native": "src/index"` need the Babel decorators parser for the `.nitro.ts` specs; the example sets `parserOpts`. #1101 must point the RN entry at built output so consumers don't need it, then drop the example's `parserOpts`. Owner: #1101.
  - The `react-native` peer is still `*`; Nitro Modules v1 needs RN 0.88+. Owner: #1101 or #1105.
