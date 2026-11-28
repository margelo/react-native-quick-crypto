import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/DsaKeyPair';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridDsaKeyPair',
    include: '"HybridDsaKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridDsaKeyPair',
    include: '"HybridDsaKeyPair.hpp"',
  },
})
export declare class DsaKeyPair extends HybridObject {
  constructor();
  generateKeyPair(): Promise<void>;
  generateKeyPairSync(): void;

  setModulusLength(modulusLength: number): void;
  setDivisorLength(divisorLength: number): void;

  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;
}
