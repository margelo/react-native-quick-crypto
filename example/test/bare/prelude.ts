// Globals a bare Hermes host lacks. EventTarget/Event are only needed at load
// time by chai 6 (chai 5, used by Nitro's runner, does not need them).
class StubEvent {
  constructor(readonly type: string) {}
}
class StubEventTarget {
  addEventListener(): void {}
  removeEventListener(): void {}
  dispatchEvent(): boolean {
    return true;
  }
}
const root = globalThis as Record<string, unknown>;
root.global ??= globalThis;
root.self ??= globalThis;
root.Event ??= StubEvent;
root.EventTarget ??= StubEventTarget;
// Bare Hermes has no console (nitro-core warns through it on a version skew).
const noop = (): void => {};
root.console ??= {
  log: noop,
  info: noop,
  warn: noop,
  error: noop,
  debug: noop,
};

// React Native supplies AbortController; a bare Hermes host does not, and the
// bundled stream polyfills read it at load time. Minimal, listener-only version.
type AbortListener = () => void;
class StubAbortSignal {
  aborted = false;
  reason: unknown = undefined;
  private listeners: AbortListener[] = [];
  addEventListener(_type: string, listener: AbortListener): void {
    this.listeners.push(listener);
  }
  removeEventListener(_type: string, listener: AbortListener): void {
    this.listeners = this.listeners.filter(l => l !== listener);
  }
  abort(reason: unknown): void {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = reason;
    this.listeners.forEach(l => l());
  }
}
class StubAbortController {
  signal = new StubAbortSignal();
  abort(reason?: unknown): void {
    this.signal.abort(reason);
  }
}
root.AbortSignal ??= StubAbortSignal;
root.AbortController ??= StubAbortController;

// Bun's browser-target `util` polyfill reads this as an implicit global.
root.kCustomPromisifiedSymbol ??= Symbol.for('nodejs.util.promisify.custom');
