import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { basePath, siteOrigin } from '@/lib/basePath';
import { getLLMSummary, source } from '@/lib/source';

export const revalidate = false;

const pkg: unknown = JSON.parse(
  readFileSync(
    join(process.cwd(), '../packages/react-native-quick-crypto/package.json'),
    'utf8',
  ),
);

function peerVersion(name: string, pattern: RegExp): string {
  const peers =
    typeof pkg === 'object' && pkg !== null && 'peerDependencies' in pkg
      ? pkg.peerDependencies
      : undefined;
  const range =
    typeof peers === 'object' && peers !== null && name in peers
      ? (peers as Record<string, unknown>)[name]
      : undefined;
  const version = typeof range === 'string' ? pattern.exec(range)?.[1] : null;
  if (!version) {
    throw new Error(`llms.txt: unexpected peerDependencies.${name}`);
  }
  return version;
}

const nitro = peerVersion(
  'react-native-nitro-modules',
  /^(\d+\.\d+\.\d+(?:-[\w.]+)?)$/,
);
const base64 = peerVersion('react-native-quick-base64', /^>=(\d+\.\d+\.\d+)$/);
const site = `${siteOrigin}${basePath}`;

export async function GET(): Promise<Response> {
  const pages = source.getPages().map(getLLMSummary);

  const lines = [
    '# React Native Quick Crypto',
    '',
    '> Drop-in replacement for Node.js crypto on React Native, powered by OpenSSL 3.6+ and Nitro Modules.',
    '',
    `Full text of every page: ${site}/llms-full.txt`,
    '',
    '## Agent install recipe (RNQC 2.x)',
    '',
    'Requires React Native 0.88+ or Expo SDK 58+, Xcode 27. iOS builds through Swift Package Manager only.',
    '',
    '1. Install with the project package manager, pinning Nitro exactly:',
    `   \`react-native-quick-crypto@next react-native-nitro-modules@${nitro} react-native-quick-base64@${base64}\``,
    '2. Bare React Native, iOS: `npx react-native spm add --deintegrate` once if the app uses CocoaPods; otherwise `npx react-native spm update`.',
    '3. Expo: add `"plugins": ["react-native-quick-crypto"]` and `"experiments": { "swiftPackageManager": true }` to app.json, then `npx expo prebuild`.',
    "4. Optional global polyfill, first lines of the entry file: `import { install } from 'react-native-quick-crypto'; install();`",
    '5. Optional: alias `crypto` to `react-native-quick-crypto` in metro.config.js `resolver.resolveRequest`.',
    '',
    'Do not:',
    `- use a caret/range or a different version for react-native-nitro-modules; the generated bindings require exactly ${nitro}.`,
    '- run `pod install` or edit the Podfile for RNQC; the QuickCrypto.podspec is a discovery stub, not a build target.',
    '- expect Expo Go to work; a dev client or prebuild is required.',
    `- follow this recipe in a JSI host without React Native; use ${site}/docs/guides/bare-host instead.`,
    '',
    '## Docs',
    '',
    ...pages.map(p => `- [${p.title}](${site}${p.url}): ${p.description}`),
  ];

  return new Response(lines.join('\n'), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
