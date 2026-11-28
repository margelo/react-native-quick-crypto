# Upgrade the example to React Native 0.88

Upgrade the example to React Native 0.88.1 and Nitro Modules 0.36.5 while retaining CocoaPods and the existing generated specs.

## Live tracker

- [x] Update dependencies and example UTF-8 encoding.
- [ ] Update iOS and Android integration and verify affected builds.
- [ ] Document compatibility and qualify TypeScript, lint and formatting.
- [ ] Complete independent review and move plan.
- [ ] Sign serial iOS and Android results on final HEAD and deliver PR.

## Decisions

Keep the published Nitro peer at `>=0.31.2` for older apps. Document the Nitro 0.36 minimum for React Native 0.88+.

## Assumptions

Hosted workflows have no Pods, DerivedData or Gradle cache keys to refresh.

## Evidence

- macOS, base 235beaae, read-only recon verified all 15 requested pins against the npm registry and inspected feasibility commit 8668666c.
- macOS, phase 1 candidate based on 6753f786: `bun install --frozen-lockfile` passed with the exact dependency lock from feasibility commit 8668666c under Bun 1.4.2.
- macOS, phase 1 candidate based on 6753f786: `bun tsc`, `bun lint`, and `bun format` passed. Focused example checks cover non-ASCII UTF-8 bytes and decoding a sliced `Uint8Array` view; native execution remains part of final iOS and Android qualification.

## Unverified

- Verify source-built pods, simulator architectures and release compilation during native integration.
- Verify launch and test results on both platforms with the final attestation producer.
