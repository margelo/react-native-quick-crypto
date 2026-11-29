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
