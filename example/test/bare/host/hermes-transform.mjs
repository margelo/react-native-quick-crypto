// Hermes lacks async generators and `for await` (Metro transforms them for
// React Native); the bundled stream polyfills use both. Lower just those so a
// bare Hermes host can evaluate the bundle.
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';

const require = createRequire(import.meta.url);
const babel = require('@babel/core');

const [file] = process.argv.slice(2);
if (file === undefined)
  throw new Error('usage: hermes-transform.mjs <bundle.js>');
const result = babel.transformSync(readFileSync(file, 'utf8'), {
  filename: file,
  babelrc: false,
  configFile: false,
  compact: false,
  sourceMaps: false,
  plugins: [require('@babel/plugin-transform-async-generator-functions')],
});
writeFileSync(file, result.code);
console.log(`Transformed ${file} for Hermes`);
