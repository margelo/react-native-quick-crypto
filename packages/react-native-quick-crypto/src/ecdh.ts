import { NitroModules } from 'react-native-nitro-modules';
import type { ECDH as ECDHInterface } from './specs/ecdh.nitro';
import { Buffer } from '@craftzdog/react-native-buffer';
import { toArrayBuffer } from './utils/conversion';

const POINT_CONVERSION_COMPRESSED = 2;
const POINT_CONVERSION_UNCOMPRESSED = 4;
const POINT_CONVERSION_HYBRID = 6;

type ECDHKeyFormat = 'uncompressed' | 'compressed' | 'hybrid';

export class ECDH {
  private static _convertKeyHybrid: ECDHInterface | undefined;
  private static get convertKeyHybrid(): ECDHInterface {
    if (!this._convertKeyHybrid) {
      this._convertKeyHybrid =
        NitroModules.createHybridObject<ECDHInterface>('ECDH');
    }
    return this._convertKeyHybrid;
  }

  private _hybrid: ECDHInterface;
  private _curveName: string;

  constructor(curveName: string) {
    this._curveName = curveName;
    this._hybrid = NitroModules.createHybridObject<ECDHInterface>('ECDH');
    this._hybrid.init(curveName);
  }

  generateKeys(encoding?: null, format?: ECDHKeyFormat): Buffer;
  generateKeys(encoding: BufferEncoding, format?: ECDHKeyFormat): string;
  generateKeys(
    encoding?: BufferEncoding | null,
    format?: ECDHKeyFormat,
  ): Buffer | string {
    this._hybrid.generateKeys();
    return this.encodePublicKey(encoding, format);
  }

  computeSecret(
    otherPublicKey: ArrayBufferView | string,
    inputEncoding?: BufferEncoding | null,
  ): Buffer;
  computeSecret(
    otherPublicKey: ArrayBufferView | string,
    inputEncoding: BufferEncoding | null | undefined,
    outputEncoding: BufferEncoding,
  ): string;
  computeSecret(
    otherPublicKey: ArrayBufferView | string,
    inputEncoding?: BufferEncoding | null,
    outputEncoding?: BufferEncoding,
  ): Buffer | string {
    let keyBuf: ArrayBufferView;
    if (typeof otherPublicKey === 'string') {
      keyBuf = Buffer.from(otherPublicKey, inputEncoding ?? undefined);
    } else if (ArrayBuffer.isView(otherPublicKey)) {
      keyBuf = otherPublicKey;
    } else {
      throw new TypeError('Invalid otherPublicKey type');
    }

    const secret = Buffer.from(
      this._hybrid.computeSecret(toArrayBuffer(keyBuf)),
    );
    return outputEncoding ? secret.toString(outputEncoding) : secret;
  }

  getPrivateKey(): Buffer;
  getPrivateKey(encoding: BufferEncoding): string;
  getPrivateKey(encoding?: BufferEncoding): Buffer | string {
    const key = Buffer.from(this._hybrid.getPrivateKey());
    return encoding ? key.toString(encoding) : key;
  }

  setPrivateKey(privateKey: Buffer | string, encoding?: BufferEncoding): void {
    let keyBuf: Buffer;
    if (Buffer.isBuffer(privateKey)) {
      keyBuf = privateKey;
    } else {
      keyBuf = Buffer.from(privateKey, encoding);
    }
    this._hybrid.setPrivateKey(toArrayBuffer(keyBuf));
  }

  getPublicKey(encoding?: null, format?: ECDHKeyFormat): Buffer;
  getPublicKey(encoding: BufferEncoding, format?: ECDHKeyFormat): string;
  getPublicKey(
    encoding?: BufferEncoding | null,
    format?: ECDHKeyFormat,
  ): Buffer | string {
    return this.encodePublicKey(encoding, format);
  }

  private encodePublicKey(
    encoding?: BufferEncoding | null,
    format?: ECDHKeyFormat,
  ): Buffer | string {
    return ECDH.convertKey(
      Buffer.from(this._hybrid.getPublicKey()),
      this._curveName,
      undefined,
      encoding ?? undefined,
      format,
    );
  }

  setPublicKey(publicKey: Buffer | string, encoding?: BufferEncoding): void {
    let keyBuf: Buffer;
    if (Buffer.isBuffer(publicKey)) {
      keyBuf = publicKey;
    } else {
      keyBuf = Buffer.from(publicKey, encoding);
    }
    this._hybrid.setPublicKey(toArrayBuffer(keyBuf));
  }

  static convertKey(
    key: Buffer | string,
    curve: string,
    inputEncoding?: BufferEncoding,
    outputEncoding?: BufferEncoding,
    format?: ECDHKeyFormat,
  ): Buffer | string {
    let keyBuf: Buffer;
    if (Buffer.isBuffer(key)) {
      keyBuf = key;
    } else {
      keyBuf = Buffer.from(key, inputEncoding);
    }

    let formatNum: number;
    switch (format) {
      case 'compressed':
        formatNum = POINT_CONVERSION_COMPRESSED;
        break;
      case 'hybrid':
        formatNum = POINT_CONVERSION_HYBRID;
        break;
      case 'uncompressed':
      case undefined:
        formatNum = POINT_CONVERSION_UNCOMPRESSED;
        break;
      default:
        throw new TypeError(
          `Invalid point conversion format: ${format as string}`,
        );
    }

    const result = Buffer.from(
      ECDH.convertKeyHybrid.convertKey(toArrayBuffer(keyBuf), curve, formatNum),
    );

    if (outputEncoding) {
      return result.toString(outputEncoding);
    }
    return result;
  }
}

export function createECDH(curveName: string): ECDH {
  return new ECDH(curveName);
}
