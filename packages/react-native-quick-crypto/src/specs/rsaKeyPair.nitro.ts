import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/RsaKeyPair';

// Nitro-compatible interfaces defined locally
interface KeyObject {
  extractable: boolean;
}

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridRsaKeyPair',
    include: '"HybridRsaKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridRsaKeyPair',
    include: '"HybridRsaKeyPair.hpp"',
  },
})
export declare class RsaKeyPair extends HybridObject {
  constructor();
  // generateKeyPair functions
  generateKeyPair(): Promise<void>;
  generateKeyPairSync(): void;

  // RSA-specific setters
  setModulusLength(modulusLength: number): void;
  setPublicExponent(publicExponent: ArrayBuffer): void;
  setHashAlgorithm(hashAlgorithm: string): void;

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
}
