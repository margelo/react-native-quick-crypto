import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/MlKemKeyPair';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridMlKemKeyPair',
    include: '"HybridMlKemKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridMlKemKeyPair',
    include: '"HybridMlKemKeyPair.hpp"',
  },
})
export declare class MlKemKeyPair extends HybridObject {
  constructor();
  setVariant(variant: string): void;

  generateKeyPair(
    publicFormat: number,
    publicType: number,
    privateFormat: number,
    privateType: number,
  ): Promise<void>;

  generateKeyPairSync(
    publicFormat: number,
    publicType: number,
    privateFormat: number,
    privateType: number,
  ): void;

  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;

  setPublicKey(keyData: ArrayBuffer, format: number, type: number): void;
  setPrivateKey(keyData: ArrayBuffer, format: number, type: number): void;

  encapsulate(): Promise<ArrayBuffer>;
  encapsulateSync(): ArrayBuffer;

  decapsulate(ciphertext: ArrayBuffer): Promise<ArrayBuffer>;
  decapsulateSync(ciphertext: ArrayBuffer): ArrayBuffer;
}
