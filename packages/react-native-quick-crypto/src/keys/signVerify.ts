import { Buffer } from '@craftzdog/react-native-buffer';
import { NitroModules } from 'react-native-nitro-modules';
import type {
  SignHandle as SignHandleSpec,
  VerifyHandle as VerifyHandleSpec,
} from '../specs/sign.nitro';
import { KeyObject, CryptoKey } from './classes';
import { isCryptoKey } from './utils';
import type { BinaryLike, KeyObjectHandle } from '../utils';
import {
  binaryLikeToArrayBuffer as toAB,
  isStringOrBuffer,
  KFormatType,
  KeyEncoding,
} from '../utils';
import { constants } from '../constants';

type KeyInput = BinaryLike | KeyObject | CryptoKey | KeyInputObject;

interface KeyInputObject {
  key: BinaryLike | KeyObject | CryptoKey;
  format?: 'pem' | 'der';
  type?: 'pkcs1' | 'pkcs8' | 'spki' | 'sec1';
  passphrase?: BinaryLike;
  padding?: number;
  saltLength?: number;
  dsaEncoding?: 'der' | 'ieee-p1363';
  context?: ArrayBufferView;
}

interface SignOptions {
  padding?: number;
  saltLength?: number;
  dsaEncoding?: 'der' | 'ieee-p1363';
  context?: ArrayBuffer;
}

const MAX_CONTEXT_LENGTH = 255;

function contextToArrayBuffer(context: unknown): ArrayBuffer | undefined {
  if (context === undefined) return undefined;
  if (!ArrayBuffer.isView(context)) {
    throw Object.assign(
      new TypeError(
        'The "options.context" property must be an instance of Buffer, TypedArray, or DataView.',
      ),
      { code: 'ERR_INVALID_ARG_TYPE' },
    );
  }
  if (context.byteLength > MAX_CONTEXT_LENGTH) {
    throw Object.assign(
      new RangeError(
        `context string must be at most ${MAX_CONTEXT_LENGTH} bytes`,
      ),
      { code: 'ERR_OUT_OF_RANGE' },
    );
  }
  return toAB(context);
}

interface PreparedKey {
  keyObject: KeyObject;
  options?: SignOptions;
}

function prepareKey(key: KeyInput, isPublic: boolean): PreparedKey {
  // Already a KeyObject
  if (key instanceof KeyObject) {
    if (isPublic) {
      if (key.type === 'secret') {
        throw new Error('Cannot use secret key for signature verification');
      }
    } else {
      if (key.type !== 'private') {
        throw new Error('Key must be a private key for signing');
      }
    }
    return { keyObject: key };
  }

  // CryptoKey - extract KeyObject
  if (isCryptoKey(key)) {
    const cryptoKey = key as CryptoKey;
    return prepareKey(cryptoKey.keyObject, isPublic);
  }

  // Raw string or buffer - create KeyObject
  if (isStringOrBuffer(key)) {
    const isPem = typeof key === 'string' && key.includes('-----BEGIN');
    const format = isPem ? KFormatType.PEM : undefined;
    const type = isPublic ? 'public' : 'private';
    const keyData = toAB(key);
    const keyObject = KeyObject.createKeyObject(type, keyData, format);
    return { keyObject };
  }

  // KeyInputObject with options
  if (typeof key === 'object' && 'key' in key) {
    const keyObj = key as KeyInputObject;
    const {
      key: data,
      format,
      type,
      padding,
      saltLength,
      dsaEncoding,
      context,
    } = keyObj;
    const options: SignOptions = {
      padding,
      saltLength,
      dsaEncoding,
      context: contextToArrayBuffer(context),
    };

    // Nested KeyObject
    if (data instanceof KeyObject) {
      return {
        keyObject: data,
        options,
      };
    }

    // Nested CryptoKey
    if (isCryptoKey(data)) {
      return {
        keyObject: (data as CryptoKey).keyObject,
        options,
      };
    }

    if (!isStringOrBuffer(data)) {
      throw new Error('Invalid key data type');
    }

    // Determine format
    const isPem =
      format === 'pem' ||
      (typeof data === 'string' && data.includes('-----BEGIN'));
    const kFormat = isPem
      ? KFormatType.PEM
      : format === 'der'
        ? KFormatType.DER
        : undefined;

    // Determine encoding type
    let kType: KeyEncoding | undefined;
    if (type === 'pkcs8') kType = KeyEncoding.PKCS8;
    else if (type === 'pkcs1') kType = KeyEncoding.PKCS1;
    else if (type === 'sec1') kType = KeyEncoding.SEC1;
    else if (type === 'spki') kType = KeyEncoding.SPKI;

    const keyType = isPublic ? 'public' : 'private';
    // Always convert to ArrayBuffer to avoid Nitro bridge string truncation bug
    const keyData = toAB(data);
    const keyObject = KeyObject.createKeyObject(
      keyType,
      keyData,
      kFormat,
      kType,
    );

    return {
      keyObject,
      options,
    };
  }

  throw new Error('Invalid key input');
}

function dsaEncodingToNumber(
  dsaEncoding?: 'der' | 'ieee-p1363',
): number | undefined {
  if (dsaEncoding === 'der') return 0;
  if (dsaEncoding === 'ieee-p1363') return 1;
  return undefined;
}

function getSaltLength(options?: SignOptions): number | undefined {
  if (
    options?.padding === constants.RSA_PKCS1_PSS_PADDING &&
    options?.saltLength === undefined
  ) {
    return constants.RSA_PSS_SALTLEN_MAX_SIGN;
  }
  return options?.saltLength;
}

type NativeKeyArgs = [
  keyHandle: KeyObjectHandle,
  padding: number | undefined,
  saltLength: number | undefined,
  dsaEncoding: number | undefined,
  context: ArrayBuffer | undefined,
];

function nativeKeyArgs(key: KeyInput, isPublic: boolean): NativeKeyArgs {
  const { keyObject, options } = prepareKey(key, isPublic);
  return [
    keyObject.handle,
    options?.padding,
    getSaltLength(options),
    dsaEncodingToNumber(options?.dsaEncoding),
    options?.context,
  ];
}

export class Sign {
  private handle: SignHandleSpec;

  constructor(algorithm: string) {
    this.handle = NitroModules.createHybridObject<SignHandleSpec>('SignHandle');
    this.handle.init(algorithm);
  }

  update(data: BinaryLike): this {
    const dataBuffer = toAB(data);
    this.handle.update(dataBuffer);
    return this;
  }

  sign(privateKey: KeyInput, outputEncoding?: BufferEncoding): Buffer;
  sign(privateKey: KeyInput, outputEncoding?: BufferEncoding): Buffer | string {
    if (privateKey === null || privateKey === undefined) {
      throw new Error('Private key is required');
    }

    const [keyHandle, padding, saltLength, dsaEncoding] = nativeKeyArgs(
      privateKey,
      false,
    );
    const signature = this.handle.sign(
      keyHandle,
      padding,
      saltLength,
      dsaEncoding,
    );

    const buf = Buffer.from(signature);
    if (outputEncoding) {
      return buf.toString(outputEncoding);
    }
    return buf;
  }

  /** @internal one-shot `crypto.sign`; unlike `sign`, honours `options.context` */
  signWithContext(privateKey: KeyInput): Buffer {
    return Buffer.from(this.handle.sign(...nativeKeyArgs(privateKey, false)));
  }
}

export class Verify {
  private handle: VerifyHandleSpec;

  constructor(algorithm: string) {
    this.handle =
      NitroModules.createHybridObject<VerifyHandleSpec>('VerifyHandle');
    this.handle.init(algorithm);
  }

  update(data: BinaryLike): this {
    const dataBuffer = toAB(data);
    this.handle.update(dataBuffer);
    return this;
  }

  verify(
    publicKey: KeyInput,
    signature: BinaryLike,
    signatureEncoding?: BufferEncoding,
  ): boolean {
    if (publicKey === null || publicKey === undefined) {
      throw new Error('Public key is required');
    }

    const [keyHandle, padding, saltLength, dsaEncoding] = nativeKeyArgs(
      publicKey,
      true,
    );

    return this.handle.verify(
      keyHandle,
      this.signatureToArrayBuffer(signature, signatureEncoding),
      padding,
      saltLength,
      dsaEncoding,
    );
  }

  /** @internal one-shot `crypto.verify`; unlike `verify`, honours `options.context` */
  verifyWithContext(publicKey: KeyInput, signature: BinaryLike): boolean {
    const [keyHandle, ...options] = nativeKeyArgs(publicKey, true);
    return this.handle.verify(keyHandle, toAB(signature), ...options);
  }

  private signatureToArrayBuffer(
    signature: BinaryLike,
    signatureEncoding?: BufferEncoding,
  ): ArrayBuffer {
    if (signatureEncoding && typeof signature === 'string') {
      return toAB(Buffer.from(signature, signatureEncoding));
    }
    return toAB(signature);
  }
}

export function createSign(algorithm: string): Sign {
  return new Sign(algorithm);
}

export function createVerify(algorithm: string): Verify {
  return new Verify(algorithm);
}

type SignCallback = (err: Error | null, signature?: Buffer) => void;
type VerifyCallback = (err: Error | null, result?: boolean) => void;

async function signOneShot(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
): Promise<Buffer> {
  if (key === null || key === undefined) {
    throw new Error('Private key is required');
  }
  const handle = NitroModules.createHybridObject<SignHandleSpec>('SignHandle');
  const signature = await handle.signOneShot(
    algorithm ?? '',
    toAB(data),
    ...nativeKeyArgs(key, false),
  );
  return Buffer.from(signature);
}

async function verifyOneShot(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  signature: BinaryLike,
): Promise<boolean> {
  if (key === null || key === undefined) {
    throw new Error('Key is required');
  }
  const [keyHandle, ...options] = nativeKeyArgs(key, true);
  const handle =
    NitroModules.createHybridObject<VerifyHandleSpec>('VerifyHandle');
  return handle.verifyOneShot(
    algorithm ?? '',
    toAB(data),
    keyHandle,
    toAB(signature),
    ...options,
  );
}

export function sign(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
): Buffer;
export function sign(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  callback: SignCallback,
): void;
export function sign(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  callback?: SignCallback,
): Buffer | void {
  if (callback) {
    signOneShot(algorithm, data, key).then(
      signature => process.nextTick(callback, null, signature),
      (err: Error) => process.nextTick(callback, err),
    );
    return;
  }

  if (key === null || key === undefined) {
    throw new Error('Private key is required');
  }
  const signer = new Sign(algorithm ?? '');
  signer.update(data);
  return signer.signWithContext(key);
}

export function verify(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  signature: BinaryLike,
): boolean;
export function verify(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  signature: BinaryLike,
  callback: VerifyCallback,
): void;
export function verify(
  algorithm: string | null | undefined,
  data: BinaryLike,
  key: KeyInput,
  signature: BinaryLike,
  callback?: VerifyCallback,
): boolean | void {
  if (callback) {
    verifyOneShot(algorithm, data, key, signature).then(
      result => process.nextTick(callback, null, result),
      (err: Error) => process.nextTick(callback, err),
    );
    return;
  }

  if (key === null || key === undefined) {
    throw new Error('Key is required');
  }
  const verifier = new Verify(algorithm ?? '');
  verifier.update(data);
  return verifier.verifyWithContext(key, signature);
}
