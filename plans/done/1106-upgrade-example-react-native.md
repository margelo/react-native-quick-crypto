# Upgrade the example to React Native 0.88

Upgrade the example to React Native 0.88.1 and Nitro Modules 0.36.5 while retaining CocoaPods and the existing generated specs.

## Live tracker

- [x] Update dependencies and example UTF-8 encoding.
- [x] Update iOS and Android integration and verify affected builds.
- [x] Document compatibility and qualify TypeScript, lint and formatting.
- [x] Complete independent review and move plan.
- [ ] Sign serial iOS and Android results on final HEAD and deliver PR.

## Decisions

Keep the published Nitro peer at `>=0.31.2` for older apps. Document the Nitro 0.36 minimum for React Native 0.88+.

## Assumptions

Hosted workflows have no Pods, DerivedData or Gradle cache keys to refresh; repository search during phase 3 confirmed no mobile cache keys exist.

## Evidence

- macOS, base 235beaae, read-only recon verified all 15 requested pins against the npm registry and inspected feasibility commit 8668666c.
- macOS, phase 1 commit e973dcb7: `bun install --frozen-lockfile` passed with the exact dependency lock from feasibility commit 8668666c under Bun 1.4.2.
- macOS, phase 1 commit e973dcb7: `bun tsc`, `bun lint`, and `bun format` passed. Focused example checks cover non-ASCII UTF-8 bytes and decoding a sliced `Uint8Array` view; native execution remains part of final iOS and Android qualification.
- macOS, phase 2 commit 7bd72c6d: `cd example && bun run pods` passed with CocoaPods 1.15.2 and source-built React Native core and dependencies (`RCT_USE_RN_DEP=0`, `RCT_USE_PREBUILT_RNCORE=0`).
- macOS, phase 2 commit 7bd72c6d: `cd example && bun run build:android` passed for an arm64-v8a debug APK with Gradle 9.4.1; `cd example/android && ./gradlew assembleRelease --no-daemon --console=plain -PreactNativeArchitectures=arm64-v8a` passed for the release variant.
- macOS, phase 2 commit 7bd72c6d: `cd example && bun run build:ios` passed a generic iOS Simulator Debug compile for arm64 and x86_64 with Xcode 27.2 after removing the stale forced prefix-header setting. No simulator was booted or used.
- macOS, phase 2 commit 7bd72c6d: `cd example/ios && xcodebuild -quiet -workspace QuickCryptoExample.xcworkspace -scheme QuickCryptoExample -configuration Release -sdk iphonesimulator CC=clang CPLUSPLUS=clang++ LD=clang LDPLUSPLUS=clang++ COMPILER_INDEX_STORE_ENABLE=NO` passed a generic iOS Simulator Release compile for arm64 and x86_64 with Xcode 27.2. No simulator was booted or used.
- macOS, phase 3 candidate based on 7bd72c6d: `cd docs && bun run types:check` and `git diff --check` passed. Installation commands and local documentation routes were checked against the repository, the published Nitro peer remains `>=0.31.2`, and a focused workflow search confirmed there are no hosted Pods, DerivedData or Gradle cache keys to refresh. Phase 1 static checks and phase 2 native build results remain current because this phase changes documentation and the plan only.

- Independent review at 207ba933 led to ef678585, aligning the example Node engine, accepting generated batch-file line endings, and correcting a Podfile comment. Regenerating pods after review changed only the Podfile checksum.

## Unverified

- Delivery owner: implementing agent. Verify launch and test results on both platforms with the final attestation producer.
