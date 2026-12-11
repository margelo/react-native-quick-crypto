# 1142: clear stale OpenSSL errors on entry

## Problem

`HybridRsaCipher` builds error messages from `ERR_get_error()` (the oldest queued entry) and never clears the queue on entry. An error left by an earlier operation on the same thread is reported as the RSA failure. Seen on iOS in #1140: `provider signature failure` replaced `data too large for key size`. The same pattern exists in the symmetric ciphers, sign/verify handles, scrypt, and the hash/hmac/kmac/hkdf/random modules.

## Outcome

Each affected native entry point opens with `ncrypto::ClearErrorOnReturn`, which clears the queue on entry and on return, as Node does in `crypto_cipher.cc` and `crypto_sig.cc`. A failing operation reports its own error and leaves nothing for the next one.

## Live tracker

- [x] Phase 1 (`0ca5275a`): guard the five `HybridRsaCipher` methods; regression test that leaves an error queued, then checks the RSA-OAEP long-plaintext message
- [x] Phase 2 (`a02f731f`): guard the other entry points that report `ERR_get_error()` (cipher family, sign/verify handles including async bodies, scrypt, hash, hmac, kmac, hkdf, random)
- [x] Qualify: clang-format, tsc, lint, prettier, iOS native build
- [x] Independent local review (fixes in `2c48eacd`)
- [x] Move plan to done
- [ ] `/pr`: attested `bun run e2e:ios` then `bun run e2e:android` on the final HEAD, push, PR, attestation, screenshots

## Decisions

None needed: the issue names the fix and asks for the sweep.

## Assumptions

- `ClearErrorOnReturn` (clear on entry and exit) instead of `MarkPopErrorOnReturn`. RNQC entry points do not leave the queue clean, so a mark/pop alone would still read stale entries.
- The guard goes inside the body that calls OpenSSL (the `*Sync` body or async lambda), since the error queue is per-thread.
- Recon by a Fable subagent; implementation inline: one-line guards across a few files.
- Out of scope: the loose `(err & 0xFF) == 0x04` match in `publicDecrypt`, and folding duplicated error-string blocks into `getOpenSSLError()`.
- After phase 2 the regression test passes from either the sign-side or the RSA-side guard; it still fails on `main`. The RSA-side fix alone was shown by the OpenSSL reproduction under Evidence.
- `verifyData`'s explicit `ERR_clear_error()` calls are redundant under the guard and were left in place.
- Untracked `example-nitro/` and `packages/react-native-quick-crypto/.build/` existed before this branch; they are unrelated and not staged.

## Review

Independent Opus reviewer on `a02f731f`: no blocking findings.
- Fix (`2c48eacd`): guard `HybridEdKeyPair::diffieHellman`, Ed/ML-DSA/ML-KEM/SLH-DSA `getPublicKey`/`getPrivateKey`, and argon2 `hashImpl`; `createHash` uses the guard instead of an entry-only clear.
- Skip: the test does not isolate which guard makes it pass (see Assumptions).
- Skip: loose `(err & 0xFF) == 0x04` match in `publicDecrypt` (out of scope; the entry clear removes its stale-error case).

## Evidence

- macOS, OpenSSL 3.6.2 (Homebrew), C program in the session scratchpad: `EVP_PKEY_CTX_set_rsa_padding(OAEP)` on a sign context fails and leaves `illegal or unsupported padding mode`; a following 512-byte OAEP encrypt then reports that error via `ERR_get_error()`. With `ERR_clear_error()` between them it reports `data too large for key size`.
- `0ca5275a`: `bunx eslint` and `prettier` on the test file clean; example `tsc --noEmit` exit 0; pre-commit hooks passed.
- `a02f731f`: `cd example && bun run build:ios` BUILD SUCCEEDED (iOS simulator, Debug); pre-commit hooks passed.
- `a02f731f`, reviewer: `clang-format --dry-run --Werror` on changed C++, `bun tsc` both packages, prettier and ESLint on the test file pass.
- `2c48eacd`: `bun run build:ios` BUILD SUCCEEDED; pre-commit hooks passed.

## Unverified

- Android native build, and iOS and Android runtime of the new and existing tests: settled by the `/pr` attested E2E run on the final HEAD (owner: this session).
