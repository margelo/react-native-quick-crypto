# 1142: clear stale OpenSSL errors on entry

## Problem

`HybridRsaCipher` builds error messages from `ERR_get_error()` (the oldest queued entry) and never clears the queue on entry. An error left by an earlier operation on the same thread is reported as the RSA failure. Seen on iOS in #1140: `provider signature failure` replaced `data too large for key size`. The same pattern exists in the symmetric ciphers, sign/verify handles, scrypt, and the hash/hmac/kmac/hkdf/random modules.

## Outcome

Each affected native entry point opens with `ncrypto::ClearErrorOnReturn`, which clears the queue on entry and on return, as Node does in `crypto_cipher.cc` and `crypto_sig.cc`. A failing operation reports its own error and leaves nothing for the next one.

## Live tracker

- [ ] Phase 1: guard the five `HybridRsaCipher` methods; regression test that leaves an error queued, then checks the RSA-OAEP long-plaintext message
- [ ] Phase 2: guard the other entry points that report `ERR_get_error()` (cipher family, sign/verify handles including async bodies, scrypt, hash, hmac, kmac, hkdf, random)
- [ ] Qualify: clang-format, tsc, lint, prettier, native build
- [ ] Independent local review
- [ ] Move plan to done
- [ ] `/pr`: attested `bun run e2e:ios` then `bun run e2e:android` on the final HEAD, push, PR, attestation, screenshots

## Decisions

None needed: the issue names the fix and asks for the sweep.

## Assumptions

- `ClearErrorOnReturn` (clear on entry and exit) instead of `MarkPopErrorOnReturn`. RNQC entry points do not leave the queue clean, so a mark/pop alone would still read stale entries.
- The guard goes inside the body that calls OpenSSL (the `*Sync` body or async lambda), since the error queue is per-thread.
- Recon by a Fable subagent; implementation inline: one-line guards across a few files.
- Out of scope: the loose `(err & 0xFF) == 0x04` match in `publicDecrypt`, and folding duplicated error-string blocks into `getOpenSSLError()`.
- Untracked `example-nitro/` and `packages/react-native-quick-crypto/.build/` existed before this branch; they are unrelated and not staged.

## Evidence

## Unverified

- iOS and Android runtime of the new test: settled by the `/pr` attested E2E run on the final HEAD (owner: this session).
