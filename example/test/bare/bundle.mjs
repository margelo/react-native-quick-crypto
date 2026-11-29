import { fileURLToPath } from 'node:url';
import { aliasPlugin } from './aliases.mjs';

const here = fileURLToPath(new URL('./', import.meta.url));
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
