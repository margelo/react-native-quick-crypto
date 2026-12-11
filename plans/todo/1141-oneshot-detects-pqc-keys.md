# 1141: one-shot sign/verify detects ML-DSA and SLH-DSA keys

## Problem

`isOneShotVariant` in `HybridSignHandle.cpp` and `HybridVerifyHandle.cpp` switched on `EVP_PKEY_id`, which is `-1` for provider-only keys (ML-DSA, SLH-DSA). A digest with those keys took the RSA/ECDSA path and failed with a misleading error.

## Outcome

One name-based `isOneShotVariant` in `SignUtils.hpp` (the former `supportsContextString`) plus `useOneShot`, which rejects a digest for pure signature schemes with `Unsupported crypto operation`, as Node.js does.

## Live tracker

- [x] Recon (Node behavior checked with Node v26.13.1)
- [x] Implement C++ change and tests
- [ ] Qualify: tsc, lint, clang-format, iOS example-app run
- [ ] Independent local review
- [ ] Move plan to done, `/pr`

## Decisions

- User chose to throw like Node for every pure signature key, Ed25519/Ed448 included. This breaks callers passing a digest with Ed25519, which RNQC used to ignore.

## Assumptions

- One message, `Unsupported crypto operation`, for both streaming and one-shot paths. Node's one-shot `crypto.sign('sha256', …)` surfaces OpenSSL's `invalid digest` instead; RNQC errors carry no Node codes, so one message is kept.
- Recon and implementation done inline instead of by subagents: the change is two small C++ files and two test files.

## Evidence

## Unverified
