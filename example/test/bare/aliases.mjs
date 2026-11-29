import { fileURLToPath } from 'node:url';

const rnqcEntry = fileURLToPath(
  new URL(
    '../../../packages/react-native-quick-crypto/src/index.ts',
    import.meta.url,
  ),
);
const aliases = {
  'react-native-quick-base64': fileURLToPath(import.meta.resolve('base64-js')),
  'react-native-quick-crypto': rnqcEntry,
  crypto: rnqcEntry,
  'node:crypto': rnqcEntry,
  // The bundler's "browser" condition would pick multiformats' WebCrypto build;
  // resolving from Node/Bun here picks its Node build, which imports `crypto`
  // (aliased to RNQC above).
  'multiformats/hashes/sha2': fileURLToPath(
    import.meta.resolve('multiformats/hashes/sha2'),
  ),
};

// Bun bundler plugin used by the bare-host driver (scripts/bare-host.sh).
export const aliasPlugin = {
  name: 'rnqc-bare-aliases',
  setup(build) {
    build.onResolve({ filter: /.*/ }, ({ path }) => {
      const target = aliases[path];
      return target === undefined ? undefined : { path: target };
    });
  },
};
