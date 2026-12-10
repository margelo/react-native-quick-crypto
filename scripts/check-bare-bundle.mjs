#!/usr/bin/env node
//
// Regression check for #1125 and #1126, run against the packed artifact.
//
// Builds the package, packs it like release-it's npm publish (without the
// network-fetching prepack), installs the tarball into a temp dir and checks:
//   1. the tarball ships no lib/commonjs/package.json (it hides the `imports` map),
//   2. every `#nitro/*` require in lib/commonjs resolves under Node,
//   3. a Nitro UI-style Rolldown build (platform 'neutral', mainFields
//      ['module','main'], no react-native/browser handling) of
//      `createHash('sha256')` succeeds and leaves no `stream` import.
//
// Rolldown comes from the nitro-ui-bundler installed by `bun install` (the
// example-nitro workspace), so the check uses the same version as Nitro UI.
// Runtime dependencies are symlinked from the repo's install instead of a
// network install; Rolldown follows the symlinks to their real paths.
//
// Usage: node scripts/check-bare-bundle.mjs [--skip-build]

import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import vm from 'node:vm';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkgDir = join(root, 'packages/react-native-quick-crypto');
const pkgName = 'react-native-quick-crypto';
const tmp = mkdtempSync(join(tmpdir(), 'rnqc-bare-bundle-'));

// Packages that only exist natively (or in the host); they are not bundled.
const external = [
  'nitro-core',
  'react-native-nitro-modules',
  'react-native-quick-base64',
  'react-native',
];

function fail(message) {
  console.error(`check-bare-bundle: FAIL: ${message}`);
  process.exitCode = 1;
}

function run(cmd, args, cwd) {
  return execFileSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
}

function listFiles(dir) {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => join(e.parentPath, e.name));
}

async function main() {
  if (!process.argv.includes('--skip-build'))
    run('bun', ['run', 'prepare'], pkgDir);

  // 1. Pack and inspect the tarball.
  const [{ filename, files }] = JSON.parse(
    run(
      'npm',
      ['pack', '--ignore-scripts', '--json', '--pack-destination', tmp],
      pkgDir,
    ),
  );
  if (files.some(f => f.path === 'lib/commonjs/package.json')) {
    return fail(
      'tarball contains lib/commonjs/package.json; it starts a new package scope and breaks the `#nitro/*` imports map (#1125)',
    );
  }

  // 2. Install: extracted tarball plus symlinks to the repo's resolved dependencies.
  const installed = join(tmp, 'node_modules', pkgName);
  mkdirSync(installed, { recursive: true });
  run(
    'tar',
    ['-xzf', join(tmp, filename), '-C', installed, '--strip-components=1'],
    tmp,
  );
  const { dependencies } = JSON.parse(
    readFileSync(join(installed, 'package.json'), 'utf8'),
  );
  const fromPkg = createRequire(join(pkgDir, 'package.json'));
  for (const dep of Object.keys(dependencies)) {
    const target = realpathSync(
      dirname(fromPkg.resolve(`${dep}/package.json`)),
    );
    const link = join(tmp, 'node_modules', dep);
    mkdirSync(dirname(link), { recursive: true });
    symlinkSync(target, link);
  }

  // 3. Node resolves every `#nitro/*` the CommonJS build requires.
  const fromCjs = createRequire(join(installed, 'lib/commonjs/x.js'));
  const nitroSpecs = new Set();
  for (const file of listFiles(join(installed, 'lib/commonjs')).filter(f =>
    f.endsWith('.js'),
  )) {
    for (const [, spec] of readFileSync(file, 'utf8').matchAll(
      /require\("(#nitro\/[^"]+)"\)/g,
    )) {
      nitroSpecs.add(spec);
    }
  }
  if (nitroSpecs.size === 0)
    return fail(
      'found no #nitro/* requires in lib/commonjs; the check is stale',
    );
  for (const spec of nitroSpecs) {
    try {
      fromCjs.resolve(spec);
    } catch (e) {
      return fail(
        `Node cannot resolve ${spec} from lib/commonjs (#1125): ${e.message.split('\n')[0]}`,
      );
    }
  }

  // 4. Nitro UI-style Rolldown bundle.
  const fromExample = createRequire(join(root, 'example-nitro/package.json'));
  const bundlerDir = dirname(
    createRequire(fromExample.resolve('nitro-ui-cli/package.json')).resolve(
      'nitro-ui-bundler/package.json',
    ),
  );
  const rolldownPath = createRequire(join(bundlerDir, 'package.json')).resolve(
    'rolldown',
  );
  const { rolldown } = await import(pathToFileURL(rolldownPath).href);

  const entry = join(tmp, 'entry.js');
  writeFileSync(
    entry,
    `import { createHash } from '${pkgName}';\nglobalThis.digest = createHash('sha256').update('x').digest('hex');\n`,
  );
  const problems = [];
  const bundle = await rolldown({
    input: entry,
    platform: 'neutral',
    resolve: { mainFields: ['module', 'main'] },
    external,
    transform: {
      define: { __DEV__: 'true', 'process.env.NODE_ENV': '"development"' },
    },
    onLog(level, log, handler) {
      if (log.code === 'UNRESOLVED_IMPORT') problems.push(log.message);
      else handler(level, log);
    },
  });
  const { output } = await bundle.generate({ format: 'esm' });
  await bundle.close();
  if (problems.length > 0) {
    return fail(
      `Rolldown could not resolve imports (#1125/#1126):\n  ${problems.join('\n  ')}`,
    );
  }
  const code = output.map(o => (o.type === 'chunk' ? o.code : '')).join('\n');
  if (
    /\brequire\(\s*["']stream["']\s*\)|(?:from|import\()\s*["']stream["']/.test(
      code,
    )
  ) {
    return fail(
      'bundle still imports `stream`; readable-stream is not using its browser build (#1126)',
    );
  }

  // 5. Load the bundle in a context with no `global`, as on bare Hermes. Native
  // packages are stubbed; only the globals the bare-host guide lists are provided.
  const stub = `const s = new Proxy(function () {}, { has: () => true, get: (_, k) => k === 'toString' || k === 'valueOf' ? () => '' : k === '__esModule' || typeof k === 'symbol' ? undefined : s, apply: () => s, construct: () => s });\nmodule.exports = s;`;
  const stubNative = {
    name: 'stub-native',
    resolveId: id => (external.includes(id) ? `\0stub:${id}` : null),
    load: id => (id.startsWith('\0stub:') ? stub : null),
  };
  const iifeBundle = await rolldown({
    input: entry,
    platform: 'neutral',
    resolve: { mainFields: ['module', 'main'] },
    plugins: [stubNative],
    transform: {
      define: { __DEV__: 'true', 'process.env.NODE_ENV': '"development"' },
    },
    onLog: () => {},
  });
  const iife = (await iifeBundle.generate({ format: 'iife' })).output[0].code;
  await iifeBundle.close();
  const context = vm.createContext({
    process: { env: {} },
    setImmediate,
    console,
    AbortController,
    AbortSignal,
  });
  try {
    vm.runInContext(iife, context, { filename: 'bundle.js' });
  } catch (e) {
    return fail(
      `loading the bundle without \`global\` threw (#1126): ${e instanceof Error ? e.stack : e}`,
    );
  }
  console.log(
    `check-bare-bundle: OK (${nitroSpecs.size} #nitro/* specifiers resolve, bundle ${code.length} bytes, no stream import, loads without global)`,
  );
}

try {
  await main();
} catch (e) {
  fail(e instanceof Error ? e.stack : String(e));
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
