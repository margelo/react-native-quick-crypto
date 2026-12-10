# 1123 — ML-DSA / EdDSA signature context is accepted and ignored

## Problem

A `context` given to `crypto.sign`/`crypto.verify` or to `subtle.sign`/`subtle.verify` (ML-DSA, Ed448) is validated, or simply ignored, and never reaches OpenSSL. The result is a signature made with an empty context, and nothing reports it.

## Outcome

The context reaches OpenSSL (`OSSL_SIGNATURE_PARAM_CONTEXT_STRING`) as it does in Node.js. A context longer than 255 bytes is refused. A non-empty context on a key type that has no context support throws.

## Live tracker

- [x] Phase 1: native plumbing + `crypto.sign`/`crypto.verify` context (spec, C++, signVerify.ts, tests)
- [x] Phase 2: `subtle.sign`/`subtle.verify` context for ML-DSA and Ed448 (subtle.ts, tests)
- [ ] Qualification: tsc/lint/format, clang-format, iOS + Android native runs of the sign suites
- [ ] Independent review
- [ ] Plan moved to done, PR via /pr

## Decisions

(none — recon raised no structural fork that Node.js compatibility did not settle)

## Assumptions

- Follow Node.js `crypto_sig.cc`: an empty context means no context; more than 255 bytes throws `ERR_OUT_OF_RANGE` before any key check; a non-empty context on an unsupported key type throws "Context parameter is unsupported".
- Ed25519 with a context signs as Ed25519ctx (`OSSL_SIGNATURE_PARAM_INSTANCE`), as Node does. In WebCrypto, an Ed25519 context is not forwarded (Node `cfrg.js:272`).
- SLH-DSA gets context through the shared one-shot path in `crypto.sign`, and in `subtle.sign`/`verify` through the shared `mldsaSignVerify` path.
- Streaming `Sign.sign`/`Verify.verify` also forward `context`. Node never reads it there, but Node's streaming API cannot sign with these key types, and dropping it silently is this issue's bug.
- `context` must be an ArrayBufferView (Node `sig.js` `getContext`).
- `context` rides on the four sign/verify Nitro methods. The sync `crypto.sign`/`verify` use the streaming handle's `sign`/`verify`, which forward it.
- The `MlDsa` keypair class is left unchanged. It is not exported from the package index, and nothing calls its `sign`/`verify`.

- Phase 2: `subtle` forwards `algorithm.context` only for Ed448 and ML-DSA/SLH-DSA, through the one-shot `sign`/`verify` with the CryptoKey's KeyObject; an empty context takes the old no-context path (Ed448 keeps the `Ed` class); over 255 bytes raises OperationError with cause `ERR_OUT_OF_RANGE`. Ed25519 is unchanged.

## Evidence

(SHA — tool/test — result — platform)

- 09c8c50b — `bun tsc`, `bun lint`, prettier, clang-format, standalone `clang++ -fsyntax-only` of `initDigestSignVerify` against Homebrew OpenSSL — pass — macOS host. Native build and new sign suite cases not yet run (coordinator).
- 7df5c49d (Phase 2, `fix(subtle)`) — `bun tsc`, `bun lint`, prettier, `bun --filter=react-native-quick-crypto prepare` (rebuilds lib types the example tsc reads) — pass — macOS host. New subtle.sign/verify context cases not yet run in the app (coordinator).
- Review-fix commit (`fix(sign): forward context in streaming`, see git log) — `bun tsc`, `bun lint`, prettier, `clang-format -i SignUtils.hpp` — pass — macOS host. New streaming, SLH-DSA and over-255 subtle cases not yet run in the app (coordinator).

## Unverified

- OpenSSL 3.6.2 behaviour of `EVP_DigestSignInit_ex` with context params on iOS/Android — settled by the example-app sign suites passing on both platforms.
