import { Android, Apple, type HybridObject } from 'nitro-core';
export * from '#nitro/DhKeyPair';

@Apple({
  language: 'c++',
  implementation: {
    className: 'HybridDhKeyPair',
    include: '"HybridDhKeyPair.hpp"',
  },
})
@Android({
  language: 'c++',
  implementation: {
    className: 'HybridDhKeyPair',
    include: '"HybridDhKeyPair.hpp"',
  },
})
export declare class DhKeyPair extends HybridObject {
  constructor();
  generateKeyPair(): Promise<void>;
  generateKeyPairSync(): void;

  setPrimeLength(primeLength: number): void;
  setPrime(prime: ArrayBuffer): void;
  setGenerator(generator: number): void;

  getPublicKey(): ArrayBuffer;
  getPrivateKey(): ArrayBuffer;
}
