// Same polyfills as the React Native example's index.ts. They live in their own module
// because Rolldown evaluates imports eagerly; RN's Metro inlineRequires hid the ordering.
import { install } from 'react-native-quick-crypto';
import { Buffer } from 'buffer';
import 'event-target-polyfill';

install();

class TextEncoderPolyfill {
  encode(input: string): Uint8Array {
    return new Uint8Array(Buffer.from(input, 'utf8'));
  }
}
class TextDecoderPolyfill {
  constructor(private encoding: BufferEncoding = 'utf-8') {}
  decode(input: Uint8Array): string {
    return Buffer.from(
      input.buffer,
      input.byteOffset,
      input.byteLength,
    ).toString(this.encoding);
  }
}
const g = globalThis as Record<string, unknown>;
g.TextEncoder ??= TextEncoderPolyfill;
g.TextDecoder ??= TextDecoderPolyfill;
// RNQC's React Native install() sets these from react-native-quick-base64. Assigned, not
// ??=, because a single-script bundle hoists same-named test helpers onto globalThis.
g.base64ToArrayBuffer = (s: string, removeLinebreaks = false): ArrayBuffer => {
  const b = Buffer.from(
    removeLinebreaks ? s.replace(/[\r\n]/g, '') : s,
    'base64',
  );
  return b.buffer.slice(
    b.byteOffset,
    b.byteOffset + b.byteLength,
  ) as ArrayBuffer;
};
g.base64FromArrayBuffer = (b: ArrayBuffer, urlSafe = false): string => {
  const s = Buffer.from(b).toString('base64');
  return urlSafe ? s.replace(/\+/g, '-').replace(/\//g, '_') : s;
};
g.structuredClone ??= <T>(obj: T): T => JSON.parse(JSON.stringify(obj)) as T;
