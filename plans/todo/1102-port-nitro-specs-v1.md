# Port the Nitro specs to Nitro Modules v1

Issue #1102. Port the 28 `.nitro.ts` specs (30 HybridObjects) to Nitro Modules v1 (`margelo/nitro@43e09c1`, npm `1.0.0-alpha.nightly.138.g43e09c161101`), regenerate with nitrogen v1, port the C++ hybrid objects, and replace the 66 `createHybridObject` call sites (65 in the package, 1 in the example). This is the first PR into the new `next` branch, created from `main` at 5f9560e2.

Done when RNQC compiles against Nitro Modules v1 on Android (real example build) and iOS (every translation unit passes a syntax-only compile for the simulator target), and `scripts/check-ncrypto-openssl-deprecations.sh` passes.

## Live tracker

- [x] Phase 1: JS/toolchain flip. Bump Nitro packages, rewrite `nitro.json`, port specs, regenerate, replace call sites, fix bob, Metro and tsconfig for decorators and `#nitro/*`.
- [x] Phase 2: C++ foundation and stateless modules, plus the standalone compile script.
- [x] Phase 3: C++ stateful modules. The compile script passes for every TU on both targets.
  - [x] 3a: cipher (base, CCM, ChaCha20, ChaCha20-Poly1305, GCM, OCB, XChaCha20-Poly1305, XSalsa20, XSalsa20-Poly1305, factory), Hash, Hmac, Kmac, Blake3, SignHandle, VerifyHandle, X509Certificate.
  - [x] 3b: keypair modules (DhKeyPair, DiffieHellman, DsaKeyPair, EcKeyPair, ECDH, EdKeyPair, MlDsaKeyPair, MlKemKeyPair, RsaKeyPair, SlhDsaKeyPair).
- [x] Phase 4: Android compile proof (cpp-adapter, nitro-core cmake shim, Gradle build of the library) and the deprecation script. The full example `bun run build:android` is blocked by `react-native-mmkv` (see Unverified).
- [ ] Independent review and fixes.
- [ ] Move plan, push `next` and the branch, open PR into `next`.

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
- Phase 1 package peers: `react-native-nitro-modules` and `nitro-core` are `>=1.0.0-alpha.nightly.138` and both optional (`peerDependenciesMeta`, per #1100). Both are also pinned exactly as package devDependencies; the example pins `nitro-core` and `react-native-nitro-modules` exactly.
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

## Unverified

- Example APK: `react-native-mmkv@4.3.2` (a benchmark dependency of the example) ships Nitro v0 generated code, so its CMake build fails against the v1 `react-native-nitro-modules` (`NitroModules/HybridObjectRegistry.hpp` not found, `HybridObject` constructor and `loadHybridMethods` mismatches). No APK was produced, so `libQuickCrypto.so` inside an APK is unchecked; the library AAR contains it. Needs a decision outside #1102: bump or drop mmkv in the example, or accept the library build as the compile proof.

- iOS link and runtime: settled by #1103 (SwiftPM packaging) and #1104 (E2E).
- Android runtime: settled by #1101 (RN entry and runtime install) and #1104.
