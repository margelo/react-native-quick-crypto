import { fileURLToPath } from 'node:url';

const rnqcEntry = fileURLToPath(
  new URL(
    '../../../packages/react-native-quick-crypto/src/index.ts',
    import.meta.url,
  ),
);
const aliases = {
  'react-native-quick-base64': import.meta
    .resolve('base64-js')
    .replace('file://', ''),
  'react-native-quick-crypto': rnqcEntry,
  crypto: rnqcEntry,
  'node:crypto': rnqcEntry,
  // multiformats' "browser" build would use WebCrypto; force its Node build,
  // which imports `crypto` (aliased to RNQC above).
  'multiformats/hashes/sha2': fileURLToPath(
    new URL(
      '../../node_modules/multiformats/dist/src/hashes/sha2.js',
      import.meta.url,
    ),
  ),
};

// Bun bundler plugin shared by `bun run bare:bundle` and the bare-host driver.
export const aliasPlugin = {
  name: 'rnqc-bare-aliases',
  setup(build) {
    build.onResolve({ filter: /.*/ }, ({ path }) => {
      const target = aliases[path];
      return target === undefined ? undefined : { path: target };
    });
  },
};
