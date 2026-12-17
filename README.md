<a href="https://margelo.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./.docs/img/banner-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./.docs/img/banner-light.png" />
    <img alt="react-native-quick-crypto" src="./.docs/img/banner-light.png" />
  </picture>
</a>

# ⚡️ react-native-quick-crypto

A fast implementation of Node's `crypto` module.

## Features

Unlike any other current JS-based polyfills, react-native-quick-crypto is written in C/C++ JSI and provides much greater performance - especially on mobile devices.
QuickCrypto can be used as a drop-in replacement for your Web3/Crypto apps or CRDT-based local first databases to speed up common cryptography functions.

- 🏎️ Hundreds of times faster than all JS-based solutions
- ⚡️ Lightning fast implementation with Nitro Modules (pure C++ and JSI) instead of JS
- 🧪 Well tested in JS and C++ (OpenSSL)
- 💰 Made for crypto apps and wallets
- 🔢 Secure native compiled cryptography
- 🔁 Easy drop-in replacement for [crypto-browserify](https://github.com/browserify/crypto-browserify) or [react-native-crypto](https://github.com/tradle/react-native-crypto)

## Versions

| Version | RN Architecture | Modules |
| ------- | ------ | ------- |
| `2.x`     | new [->](https://github.com/reactwg/react-native-new-architecture/blob/main/docs/enable-apps.md)  | Nitro Modules v1 [->](https://github.com/mrousavy/nitro) |
| `1.x`     | new  | Nitro Modules 0.x |
| `0.x`     | old, new 🤞  | Bridge & JSI |

| Version | React Native | iOS build | npm tag |
| ------- | ------------ | --------- | ------- |
| `2.x`     | `0.88`+ | Swift Package Manager only (Xcode 27) | `next` (alpha) |
| `1.x`     | `0.75`+ | CocoaPods | `latest` |
| `0.x`     | older versions | CocoaPods | |

> RNQC 2.0 is in alpha. `npm install react-native-quick-crypto` still installs `1.x`; use `react-native-quick-crypto@next` for RNQC 2.0. If you need React Native earlier than `0.88`, stay on `1.x` (or `0.x` for versions before `0.75`).

## Migration

The `crypto.*` and `subtle.*` API is the same in `1.x` and `2.x`. Moving to RNQC 2.0 changes the toolchain: React Native `0.88`+, Nitro Modules v1, Swift Package Manager on iOS, and a package `exports` map that no longer resolves deep imports. See the [migration guide](https://github.com/margelo/react-native-quick-crypto/blob/next/docs/content/docs/guides/migration.mdx#migrating-from-rnqc-1x-to-20) for the steps. If you find any API discrepancies, please open an issue in this repo.

RNQC 2.0 also runs outside React Native, in any host that provides a JSI runtime. See the [bare host guide](https://github.com/margelo/react-native-quick-crypto/blob/next/docs/content/docs/guides/bare-host.mdx).

## Benchmarks

There is a benchmark suite in the Example app in this repo that has benchmarks of algorithms against their pure JS counterparts.  This is not meant to disparage the other libraries.  On the contrary, they perform amazingly well when used in a server-side Node environment.  This library exists because React Native does not have that environment nor the Node Crypto API implementation at hand.  So the benchmark suite is there to show you the speedup vs. the alternative of using a pure JS library on React Native.

---

## Installation

<h3>
  React Native  <a href="#"><img src="./.docs/img/react-native.png" height="15" /></a>
</h3>

```sh
bun add react-native-quick-crypto@next react-native-nitro-modules@1.0.0-nightly.141.gd8c0fd3b1c0d react-native-quick-base64@3.0.3
```

RNQC 2.0 runs on Nitro Modules v1 and needs React Native 0.88 or newer. Install `react-native-nitro-modules@1.0.0-nightly.141.gd8c0fd3b1c0d` exactly: RNQC's generated bindings are tied to that Nitro Modules v1 build, and the peer dependency is pinned to it. To stay on RNQC 1.x, install `react-native-quick-crypto` without a tag.

On iOS, RNQC 2.0 builds through Swift Package Manager only (Xcode 27); CocoaPods builds are not supported. If your app still uses CocoaPods, convert it once:

```sh
npx react-native spm add --deintegrate
```

If your app is already on Swift Package Manager, run `npx react-native spm update` after adding or removing native dependencies.

<h3>
  Expo  <a href="#">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./.docs/img/expo/dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="./.docs/img/expo/light.png" />
      <img alt="Expo" src="./.docs/img/expo/light.png" height="12" />
      </picture>
  </a>
</h3>

Requires Expo SDK 58 or newer. Expo Go cannot be used because RNQC is a native module; use a development build.

```sh
bun add react-native-quick-crypto@next react-native-nitro-modules@1.0.0-nightly.141.gd8c0fd3b1c0d react-native-quick-base64@3.0.3
```

Add the config plugin and Expo's Swift Package Manager preview flag to `app.json`:

```json
{
  "expo": {
    "plugins": ["react-native-quick-crypto"],
    "experiments": { "swiftPackageManager": true }
  }
}
```

Then generate the native projects and run:

```sh
npx expo prebuild
npx expo run:ios
npx expo run:android
```

Expo's Swift Package Manager support is a preview in SDK 58.

Optional: override `global.Buffer` and `global.crypto` in your application as early as possible for example in index.js.

```ts
import { install } from 'react-native-quick-crypto';

install();
```

## Replace `crypto-browserify`

If you are using a library that depends on `crypto`, instead of polyfilling it with `crypto-browserify` (or `react-native-crypto`) you can use `react-native-quick-crypto` for a fully native implementation. This way you can get much faster crypto operations with just a single-line change!

### Using metro config

Use the [`resolveRequest`](https://facebook.github.io/metro/docs/resolution#resolverequest-customresolver) configuration option in your `metro.config.js`

```js
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (moduleName === 'crypto') {
    // when importing crypto, resolve to react-native-quick-crypto
    return context.resolveRequest(
      context,
      'react-native-quick-crypto',
      platform,
    )
  }
  // otherwise chain to the standard Metro resolver.
  return context.resolveRequest(context, moduleName, platform)
}
```

### Using babel-plugin-module-resolver

You need to install `babel-plugin-module-resolver`, it's a babel plugin that will alias any imports in the code with the values you pass to it. It tricks any module that will try to import certain dependencies with the native versions we require for React Native.

```sh
bun add --dev babel-plugin-module-resolver
```

Then, in your `babel.config.js`, add the plugin to swap the `crypto`, `stream` and `buffer` dependencies:

```diff
module.exports = {
  presets: ['module:metro-react-native-babel-preset'],
  plugins: [
+   [
+     'module-resolver',
+     {
+       alias: {
+         'crypto': 'react-native-quick-crypto',
+         'stream': 'readable-stream',
+         'buffer': 'react-native-quick-crypto',
+       },
+     },
+   ],
    ...
  ],
};
```

> **Note:** `react-native-quick-crypto` re-exports `Buffer` from `@craftzdog/react-native-buffer`, so you can use either as the buffer alias. Using `react-native-quick-crypto` ensures a single Buffer instance across your app.

Then restart your bundler using `bun start --reset-cache`.

## Usage

For example, to hash a string with SHA256 you can do the following:

```ts
import QuickCrypto from 'react-native-quick-crypto';

const hashed = QuickCrypto.createHash('sha256')
  .update('Damn, Margelo writes hella good software!')
  .digest('hex');
```

More details can be found on the [documentation](https://margelo.github.io/react-native-quick-crypto/).

### Streaming SHA-256 from C++20

Native callers can hash chunks in place without creating a JavaScript runtime. Link the `QuickCryptoHash` SwiftPM product on Apple platforms or the `QuickCrypto` CMake target in a Nitro UI Android build. For host tools with OpenSSL installed, add the package's `native` directory with `add_subdirectory` and link `QuickCryptoHash`.

```cpp
#include <QuickCrypto/Sha256.hpp>

margelo::nitro::crypto::Sha256 hash;
hash.update(firstChunk);
hash.update(secondChunk);
auto bytes = hash.digest();
```

Each update consumes a `std::span<const std::uint8_t>` before it returns. The digest is a 32-byte array. Start a new instance for the next stream. Reusing a finalized stream throws `std::logic_error`. A provider failure throws `std::runtime_error` and closes the stream.

This C++ API is available in Nitro UI builds only, not React Native Android, and may change before 2.0 is final.

## Limitations

Not all cryptographic algorithms are supported yet. See the [implementation coverage](./.docs/implementation-coverage.md) document for more details. If you need a specific algorithm, please open a `feature request` issue and we'll see what we can do.

## Community Discord

[Join the Margelo Community Discord](https://discord.gg/6CSHz2qAvA) to chat about react-native-quick-crypto or other Margelo libraries.

## Adopting at scale

`react-native-quick-crypto` was built at Margelo, an elite app development agency. For enterprise support or other business inquiries, contact us at <a href="mailto:hello@margelo.com?subject=Adopting react-native-quick-crypto at scale">hello@margelo.com</a>!

## Contributing

See the [contributing guide](CONTRIBUTING.md) to learn how to contribute to the repository and the development workflow.

For more detailed guides, check out our documentation website:
- [Contributing Guide]([prod-docs]/docs/guides/contributing)
- [Writing Documentation]([prod-docs]/docs/guides/writing-documentation)

## License

- react-native-quick-crypto is licensed under MIT.
- react-native-quick-crypto is heavily inspired by NodeJS Crypto, which is licensed under [nodejs/LICENSE](https://github.com/nodejs/node/blob/main/LICENSE).
