# 1141: one-shot sign/verify detects ML-DSA and SLH-DSA keys

## Problem

`isOneShotVariant` in `HybridSignHandle.cpp` and `HybridVerifyHandle.cpp` switched on `EVP_PKEY_id`, which is `-1` for provider-only keys (ML-DSA, SLH-DSA). A digest with those keys took the RSA/ECDSA path and failed with a misleading error.

## Outcome

One name-based `isOneShotVariant` in `SignUtils.hpp` (the former `supportsContextString`) plus `useOneShot`, which rejects a digest for pure signature schemes with `Unsupported crypto operation`, as Node.js does.

## Live tracker

- [x] Recon (Node behavior checked with Node v26.13.1)
- [x] Implement C++ change and tests
- [x] Qualify: tsc, lint, clang-format, prettier
- [x] Independent local review
- [x] Move plan to done
- [ ] `/pr`: attested `bun run e2e:ios` then `bun run e2e:android` on the final HEAD, push, PR, attestation, screenshots

## Decisions

- User chose to throw like Node for every pure signature key, Ed25519/Ed448 included. This breaks callers passing a digest with Ed25519, which RNQC used to ignore.

## Assumptions

- One message, `Unsupported crypto operation`, for both streaming and one-shot paths. Node's one-shot `crypto.sign('sha256', …)` surfaces OpenSSL's `invalid digest` instead; RNQC errors carry no Node codes, so one message is kept.
- Recon and implementation done inline instead of by subagents: the change is two small C++ files and two test files.

## Review

Independent Opus reviewer on `fbe3de1b`: no code findings block.
- Fix: native runtime evidence missing; owned by the `/pr` attestation run.
- Fix: PR body states the Ed25519/Ed448 breaking change.
- Skip: Ed448 not in the new test (same `EVP_PKEY_is_a` path as Ed25519).
- Skip: pre-existing "Ed key" wording in one-shot sign errors.
- Skip: one error message for one-shot and streaming (see Assumptions).

## Evidence

- `fbe3de1b`, macOS: `bun tsc` (both packages) exit 0; `bunx eslint` on the two test files clean; `clang-format --dry-run --Werror` and `prettier --check` on changed files pass; pre-commit hooks passed.
- `fbe3de1b`: reviewer confirmed WebCrypto paths never pass a digest with Ed/ML-DSA/SLH-DSA keys, and no other example test passes one.

## Unverified

- iOS and Android runtime of the new and changed tests: settled by the `/pr` attested E2E run on the final HEAD (owner: this session).
