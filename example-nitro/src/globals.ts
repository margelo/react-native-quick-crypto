// Node-style globals React Native provides and Nitro UI's Hermes doesn't (RNQC defines `global`
// itself). Runs after the Nitro UI runtime
// (which replaces globalThis.process) and before RNQC evaluates.
type Process = {
  version?: string;
  nextTick?: (fn: (...args: unknown[]) => void, ...args: unknown[]) => void;
};
const g = globalThis as Record<string, unknown>;
g.self ??= globalThis;
g.process ??= {};
const proc = g.process as Process;
proc.version ??= 'v22.0.0';
proc.nextTick ??= (fn, ...args) => queueMicrotask(() => fn(...args));
