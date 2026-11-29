import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('./', import.meta.url));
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

const aliasPlugin = {
  name: 'rnqc-bare-aliases',
  setup(build) {
    build.onResolve({ filter: /.*/ }, ({ path }) => {
      const target = aliases[path];
      return target === undefined ? undefined : { path: target };
    });
  },
};

await Bun.write(
  `${here}build/entry.ts`,
  `import '../prelude';\nimport * as suite from '../quick-crypto.test';\nObject.assign(globalThis, { rnqcBareTests: suite });\n`,
);
const result = await Bun.build({
  entrypoints: [`${here}build/entry.ts`],
  outdir: `${here}build`,
  naming: 'bare-tests.js',
  target: 'browser', // Module resolution only; this does not downlevel JS for Hermes.
  format: 'iife',
  sourcemap: 'external',
  minify: false,
  plugins: [aliasPlugin],
});
if (!result.success)
  throw new AggregateError(result.logs, 'Bare bundle failed');
console.log(`Bundled ${here}build/bare-tests.js`);
