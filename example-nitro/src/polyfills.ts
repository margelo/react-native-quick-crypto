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
g.structuredClone ??= <T>(obj: T): T => JSON.parse(JSON.stringify(obj)) as T;
