// Bare hosts (e.g. Hermes without a React Native runtime) lack `global`, which readable-stream's
// dependencies read at load time. Must be imported before readable-stream.
(globalThis as { global?: typeof globalThis }).global ??= globalThis;
