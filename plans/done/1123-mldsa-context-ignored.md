# 1123 — ML-DSA / EdDSA signature context is accepted and ignored

## Problem

A `context` given to `crypto.sign`/`crypto.verify` or to `subtle.sign`/`subtle.verify` (ML-DSA, Ed448) is validated, or simply ignored, and never reaches OpenSSL. The result is a signature made with an empty context, and nothing reports it.

## Outcome

The context reaches OpenSSL (`OSSL_SIGNATURE_PARAM_CONTEXT_STRING`) as it does in Node.js. A context longer than 255 bytes is refused. A non-empty context on a key type that has no context support throws.

## Live tracker

- [x] Phase 1: native plumbing + `crypto.sign`/`crypto.verify` context (spec, C++, signVerify.ts, tests)
- [x] Phase 2: `subtle.sign`/`subtle.verify` context for ML-DSA and Ed448 (subtle.ts, tests)
- [x] Qualification: tsc/lint/format, clang-format, iOS + Android native runs of the sign suites
- [x] Independent review
- [x] Plan moved to done, PR via /pr

## Decisions

(none — recon raised no structural fork that Node.js compatibility did not settle)

## Assumptions

- Follow Node.js `crypto_sig.cc`: an empty context means no context; more than 255 bytes throws `ERR_OUT_OF_RANGE` before any key check; a non-empty context on an unsupported key type throws "Context parameter is unsupported".
- Ed25519 with a context signs as Ed25519ctx (`OSSL_SIGNATURE_PARAM_INSTANCE`), as Node does. In WebCrypto, an Ed25519 context is not forwarded (Node `cfrg.js:272`).
- SLH-DSA gets context through the shared one-shot path in `crypto.sign`, and in `subtle.sign`/`verify` through the shared `mldsaSignVerify` path.
- Streaming `Sign.sign`/`Verify.verify` also forward `context`. Node never reads it there, but Node's streaming API cannot sign with these key types, and dropping it silently is this issue's bug.
- Context support is matched by key type name (`EVP_PKEY_is_a` / `EVP_PKEY_get0_type_name`), because `EVP_PKEY_id` returns -1 for provider-only ML-DSA/SLH-DSA keys (found on device; Node's `EVPKeyPointer::id` does the same fallback).
- A failed verify clears the OpenSSL error queue (as Node's `ClearErrorOnReturn` does). Otherwise the queued error surfaces as a later RSA-OAEP failure (found on device).
- Tests generate ML-DSA keys through `subtle.generateKey`, because RNQC's `generateKeyPairSync` has no ML-DSA support (outside this issue).
- `context` must be an ArrayBufferView (Node `sig.js` `getContext`).
- `context` rides on the four sign/verify Nitro methods. The sync `crypto.sign`/`verify` use the streaming handle's `sign`/`verify`, which forward it.
- The `MlDsa` keypair class is left unchanged. It is not exported from the package index, and nothing calls its `sign`/`verify`.

- Phase 2: `subtle` forwards `algorithm.context` only for Ed448 and ML-DSA/SLH-DSA, through the one-shot `sign`/`verify` with the CryptoKey's KeyObject; an empty context takes the old no-context path (Ed448 keeps the `Ed` class); over 255 bytes raises OperationError with cause `ERR_OUT_OF_RANGE`. Ed25519 is unchanged.

## Evidence

(SHA — tool/test — result — platform)

- 09c8c50b — `bun tsc`, `bun lint`, prettier, clang-format, standalone `clang++ -fsyntax-only` of `initDigestSignVerify` against Homebrew OpenSSL — pass — macOS host. Native build and new sign suite cases not yet run (coordinator).
- 7df5c49d (Phase 2, `fix(subtle)`) — `bun tsc`, `bun lint`, prettier, `bun --filter=react-native-quick-crypto prepare` (rebuilds lib types the example tsc reads) — pass — macOS host. New subtle.sign/verify context cases not yet run in the app (coordinator).
- 8276a60a (`fix(sign): forward context in streaming`) — `bun tsc`, `bun lint`, prettier, `clang-format -i SignUtils.hpp` — pass — macOS host. New streaming, SLH-DSA and over-255 subtle cases not yet run in the app (coordinator).

- 8276a60a — `bun run e2e:ios` — failed 11/2244: ML-DSA context refused natively (EVP_PKEY_id), subtle SLH-DSA context stripped by normalization, ML-DSA tests relied on the unsupported `generateKeyPairSync('ml-dsa-44')` — iOS 27.2 simulator (iPhone 18 Pro). Fixed in 9aaabdaf.
- 9aaabdaf — `bun run e2e:ios` — failed 1/2244: RSA-OAEP picked up an error left by a failed verify. Fixed in 144648e7.
- 144648e7 — `bun run e2e:ios` — passed 2244/2244, 43 suites (22 context tests) — iOS 27.2 simulator, iPhone 18 Pro.
- 144648e7 — `bun run e2e:android` — passed 2244/2244, 43 suites — Android API 36 emulator (arm64-v8a).
- ea1b913c — `bun tsc`, `bun lint` — pass — macOS host. It adds only a type annotation, so the 144648e7 runtime evidence still holds. The final attestation run binds the delivered HEAD.
- Independent review: a Fable crypto review of 7df5c49d (findings 2–6 fixed in 8276a60a; streaming Ask resolved by forwarding the context) and an Opus focused review of 9aaabdaf..144648e7 (return-type fix in ea1b913c).

## Unverified

- None for this diff.

## Follow-ups (outside this issue, owner: maintainer)

- `isOneShotVariant` in `HybridSignHandle.cpp`/`HybridVerifyHandle.cpp` switches on `EVP_PKEY_id`, which misses provider-only PQC keys. Signing ML-DSA/SLH-DSA works today only because those calls pass a null digest.
- `HybridRsaCipher.cpp` reads `ERR_get_error()` without clearing the queue on entry, so it can report another operation's stale error.
- `generateKeyPairSync` / `generateKeyPair` have no ML-DSA support, although the `'ml-dsa-*'` type names exist.
