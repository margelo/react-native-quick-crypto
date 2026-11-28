import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/EcKeyPair';

//  Nitro-compatible interfaces defined locally
interface KeyObject {
  extractable: boolean;
}

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridEcKeyPair',
    include: '"HybridEcKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridEcKeyPair',
    include: '"HybridEcKeyPair.hpp"',
  },
})
export declare class EcKeyPair extends HybridObject {
  constructor();
  // generateKeyPair functions
  generateKeyPair(): Promise<void>;
  generateKeyPairSync(): void;

  // importKey
  importKey(
    format: string,
    keyData: ArrayBuffer,
    algorithm: string,
    extractable: boolean,
    keyUsages: string[],
  ): KeyObject;

  // exportKey
  exportKey(key: KeyObject, format: string): ArrayBuffer;

  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;

  setCurve(curve: string): void;

  // ECDSA sign/verify operations
  sign(data: ArrayBuffer, hashAlgorithm: string): ArrayBuffer;
  verify(
    data: ArrayBuffer,
    signature: ArrayBuffer,
    hashAlgorithm: string,
  ): boolean;

  static getSupportedCurves(): string[];
}
