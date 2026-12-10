# 1123 — ML-DSA / EdDSA signature context is accepted and ignored

## Problem

A `context` given to `crypto.sign`/`crypto.verify` or to `subtle.sign`/`subtle.verify` (ML-DSA, Ed448) is validated, or simply ignored, and never reaches OpenSSL. The result is a signature made with an empty context, and nothing reports it.

## Outcome

The context reaches OpenSSL (`OSSL_SIGNATURE_PARAM_CONTEXT_STRING`) as it does in Node.js. A context longer than 255 bytes is refused. A non-empty context on a key type that has no context support throws.

## Live tracker

- [x] Phase 1: native plumbing + `crypto.sign`/`crypto.verify` context (spec, C++, signVerify.ts, tests)
- [ ] Phase 2: `subtle.sign`/`subtle.verify` context for ML-DSA and Ed448 (subtle.ts, tests)
- [ ] Qualification: tsc/lint/format, clang-format, iOS + Android native runs of the sign suites
- [ ] Independent review
- [ ] Plan moved to done, PR via /pr

## Decisions

(none — recon raised no structural fork that Node.js compatibility did not settle)

## Assumptions

- Follow Node.js `crypto_sig.cc`: an empty context means no context; more than 255 bytes throws `ERR_OUT_OF_RANGE` before any key check; a non-empty context on an unsupported key type throws "Context parameter is unsupported".
- Ed25519 with a context signs as Ed25519ctx (`OSSL_SIGNATURE_PARAM_INSTANCE`), as Node does. In WebCrypto, an Ed25519 context is not forwarded (Node `cfrg.js:272`).
- SLH-DSA in `crypto.sign` gets context through the shared one-shot path, as Node does. `subtle` SLH-DSA stays unsupported (out of scope).
- Only the one-shot `crypto.sign`/`crypto.verify` read `context`. The public streaming `Sign.sign`/`Verify.verify` ignore it, as in Node.
- `context` must be an ArrayBufferView (Node `sig.js` `getContext`).
- `context` rides on the four sign/verify Nitro methods. The sync `crypto.sign`/`verify` still use the streaming handle, through internal `Sign.signWithContext`/`Verify.verifyWithContext`; public `Sign.sign`/`Verify.verify` drop it.
- The `MlDsa` keypair class is left unchanged. It is not exported from the package index, and nothing calls its `sign`/`verify`.

## Evidence

(SHA — tool/test — result — platform)

- Phase 1 commit — `bun tsc`, `bun lint`, prettier, clang-format, standalone `clang++ -fsyntax-only` of `initDigestSignVerify` against Homebrew OpenSSL — pass — macOS host. Native build and new sign suite cases not yet run (coordinator).

## Unverified

- OpenSSL 3.6.2 behaviour of `EVP_DigestSignInit_ex` with context params on iOS/Android — settled by the example-app sign suites passing on both platforms.
