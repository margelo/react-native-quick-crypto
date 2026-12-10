// Runs in nitro-ui's Bun-hosted bundler, not in the app.
declare const Bun: { resolveSync(specifier: string, from: string): string };

interface Context {
  root: string;
}

interface ResolvePlugin {
  name: string;
  resolveId(source: string): string | null;
}

// Resolves each specifier in app.json's alias map from the app root.
export default function aliasPlugin(
  { root }: Context,
  aliases: Record<string, string>,
): ResolvePlugin {
  const resolved = new Map(
    Object.entries(aliases).map(([from, to]) => [
      from,
      Bun.resolveSync(to, root),
    ]),
  );
  return {
    name: 'rnqc-alias',
    resolveId: source => resolved.get(source) ?? null,
  };
}
