import { Buffer } from '@craftzdog/react-native-buffer';
import { Prime as NativePrime } from './specs/prime.nitro';
import type { BinaryLike } from './utils';
import { binaryLikeToArrayBuffer } from './utils';

export interface GeneratePrimeOptions {
  safe?: boolean;
  bigint?: boolean;
  add?: ArrayBuffer | Buffer | Uint8Array;
  rem?: ArrayBuffer | Buffer | Uint8Array;
}

export interface CheckPrimeOptions {
  checks?: number;
}

function toOptionalArrayBuffer(
  value?: ArrayBuffer | Buffer | Uint8Array,
): ArrayBuffer | undefined {
  if (value == null) return undefined;
  if (value instanceof ArrayBuffer) return value;
  return binaryLikeToArrayBuffer(value);
}

function bufferToBigInt(buf: Buffer): bigint {
  let result = 0n;
  for (let i = 0; i < buf.length; i++) {
    result = (result << 8n) | BigInt(buf[i]!);
  }
  return result;
}

function bigIntToBuffer(value: bigint): ArrayBuffer {
  if (value === 0n) return new Uint8Array([0]).buffer;
  const hex = value.toString(16);
  const paddedHex = hex.length % 2 ? '0' + hex : hex;
  const bytes = new Uint8Array(paddedHex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(paddedHex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes.buffer;
}

export function generatePrimeSync(
  size: number,
  options?: GeneratePrimeOptions,
): Buffer | bigint {
  const safe = options?.safe ?? false;
  const add = toOptionalArrayBuffer(options?.add);
  const rem = toOptionalArrayBuffer(options?.rem);
  const result = Buffer.from(
    NativePrime.generatePrimeSync(size, safe, add, rem),
  );
  if (options?.bigint) {
    return bufferToBigInt(result);
  }
  return result;
}

type GeneratePrimeCallback = (
  err: Error | null,
  prime: Buffer | bigint,
) => void;

export function generatePrime(
  size: number,
  options: GeneratePrimeOptions | GeneratePrimeCallback,
  callback?: GeneratePrimeCallback,
): void {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const safe = options?.safe ?? false;
  const add = toOptionalArrayBuffer(options?.add);
  const rem = toOptionalArrayBuffer(options?.rem);
  const wantBigint = options?.bigint ?? false;

  NativePrime.generatePrime(size, safe, add, rem)
    .then(ab => {
      const result = Buffer.from(ab);
      if (wantBigint) {
        callback?.(null, bufferToBigInt(result));
      } else {
        callback?.(null, result);
      }
    })
    .catch((err: Error) => callback?.(err, Buffer.alloc(0)));
}

export function checkPrimeSync(
  candidate: BinaryLike | bigint,
  options?: CheckPrimeOptions,
): boolean {
  const checks = options?.checks ?? 0;
  const buf =
    typeof candidate === 'bigint'
      ? bigIntToBuffer(candidate)
      : binaryLikeToArrayBuffer(candidate);
  return NativePrime.checkPrimeSync(buf, checks);
}

type CheckPrimeCallback = (err: Error | null, result: boolean) => void;

export function checkPrime(
  candidate: BinaryLike | bigint,
  options: CheckPrimeOptions | CheckPrimeCallback,
  callback?: CheckPrimeCallback,
): void {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const checks = options.checks ?? 0;
  const buf =
    typeof candidate === 'bigint'
      ? bigIntToBuffer(candidate)
      : binaryLikeToArrayBuffer(candidate);

  NativePrime.checkPrime(buf, checks)
    .then(result => callback?.(null, result))
    .catch((err: Error) => callback?.(err, false));
}
