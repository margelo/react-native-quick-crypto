# Port the Nitro specs to Nitro Modules v1

Issue #1102. Port the 28 `.nitro.ts` specs (30 HybridObjects) to Nitro Modules v1 (`margelo/nitro@43e09c1`, npm `1.0.0-alpha.nightly.138.g43e09c161101`), regenerate with nitrogen v1, port the C++ hybrid objects, and replace the 66 `createHybridObject` call sites (65 in the package, 1 in the example). This is the first PR into the new `next` branch, created from `main` at 5f9560e2.

Done when RNQC compiles against Nitro Modules v1 on Android (real example build) and iOS (every translation unit passes a syntax-only compile for the simulator target), and `scripts/check-ncrypto-openssl-deprecations.sh` passes.

## Live tracker

- [ ] Phase 1: JS/toolchain flip. Bump Nitro packages, rewrite `nitro.json`, port specs, regenerate, replace call sites, fix bob, Metro and tsconfig for decorators and `#nitro/*`.
- [ ] Phase 2: C++ foundation and stateless modules, plus the standalone compile script.
- [ ] Phase 3: C++ stateful modules. The compile script passes for every TU on both targets.
- [ ] Phase 4: Android compile proof (cpp-adapter, nitro-core cmake shim, `bun run build:android`) and the deprecation script.
- [ ] Independent review and fixes.
- [ ] Move plan, push `next` and the branch, open PR into `next`.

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
- The PR targets `next`, so the `agentscm/local-validation` attestation does not apply (`docs/local-e2e.md`).

## Evidence

## Unverified

- iOS link and runtime: settled by #1103 (SwiftPM packaging) and #1104 (E2E).
- Android runtime: settled by #1101 (RN entry and runtime install) and #1104.
