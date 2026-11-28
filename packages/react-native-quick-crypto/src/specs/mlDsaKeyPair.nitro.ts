import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/MlDsaKeyPair';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridMlDsaKeyPair',
    include: '"HybridMlDsaKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridMlDsaKeyPair',
    include: '"HybridMlDsaKeyPair.hpp"',
  },
})
export declare class MlDsaKeyPair extends HybridObject {
  constructor();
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

  sign(message: ArrayBuffer): Promise<ArrayBuffer>;
  signSync(message: ArrayBuffer): ArrayBuffer;

  verify(signature: ArrayBuffer, message: ArrayBuffer): Promise<boolean>;
  verifySync(signature: ArrayBuffer, message: ArrayBuffer): boolean;

  setVariant(variant: string): void;
}
